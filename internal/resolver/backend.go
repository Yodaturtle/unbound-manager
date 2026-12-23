package resolver

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/config"
	"unbound-dns-manager/internal/dnsmodel"
	"unbound-dns-manager/internal/dnsquery"
	"unbound-dns-manager/internal/netguard"
	"unbound-dns-manager/internal/option"
	"unbound-dns-manager/internal/service"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/store"
)

// Name identifies the backend in the database and the API.
const Name = "resolver"

const (
	monitorInterval = 10 * time.Second
	statsInterval   = time.Minute
)

// Backend manages the bundled resolver. The database holds the configuration;
// the resolver receives it as files and through its control channel.
type Backend struct {
	db       *store.DB
	settings *settings.Store
	cfg      config.Resolver
	control  *Control
	dataDir  string
	version  string
	log      *slog.Logger

	// apply serializes changes to the generated files and the service.
	applyMu      sync.Mutex
	policies     []PolicyFile
	policyStale  bool
	appliedBase  string
	appliedLocal LocalData

	mu        sync.Mutex
	dirty     bool
	applyErr  error
	reachable bool
	status    service.Status
	listSize  int
	updating  bool
	last      map[string]int64
	wake      chan struct{}
}

func New(db *store.DB, st *settings.Store, cfg config.Resolver, dataDir, version string, log *slog.Logger) *Backend {
	return &Backend{db: db, settings: st, cfg: cfg, dataDir: dataDir, version: version, log: log.With("component", "resolver"),
		control: &Control{Addr: net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.ControlPort)), Dir: cfg.Dir}, policyStale: true, dirty: true, wake: make(chan struct{}, 1)}
}

func (b *Backend) Name() string { return Name }

func (b *Backend) Rules() dnsmodel.Rules {
	return dnsmodel.Rules{WildcardCoversZone: true, UniformForwards: true}
}

func (b *Backend) Available() bool { return b.cfg.Available() }

func (b *Backend) Address() (string, int) { return b.cfg.Host, b.cfg.Port }

func (b *Backend) Dataset(ctx context.Context) (*dnsmodel.Dataset, error) {
	objects, err := b.db.Objects(ctx, Name)
	if err != nil {
		return nil, err
	}
	return store.Dataset(objects)
}

// Prepare creates the control certificates and an initial access rule.
func (b *Backend) Prepare(ctx context.Context) error {
	if err := EnsureCertificates(b.cfg.Dir); err != nil {
		return fmt.Errorf("resolver directory %s: %w", b.cfg.Dir, err)
	}
	var seeded int
	if err := b.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings WHERE key = ?`, settings.ResolverOptions).Scan(&seeded); err != nil {
		return err
	}
	if seeded > 0 {
		return nil
	}
	if err := b.db.Tx(ctx, func(tx *sql.Tx) error {
		return store.PutObject(tx, Name, dnsmodel.KindACL, "lan", &dnsmodel.ACL{ID: "lan", Enabled: true, Name: "LAN", Action: "allow",
			Networks: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"}})
	}); err != nil {
		return err
	}
	return b.settings.Set(ctx, map[string]string{settings.ResolverOptions: "{}"})
}

func (b *Backend) options() Options { return ParseOptions(b.settings.Get(settings.ResolverOptions)) }

func (b *Backend) Options(context.Context) (option.Schema, map[string]any, error) {
	return Schema, b.options().Values, nil
}

func (b *Backend) Mode() string { return b.options().Mode }

func (b *Backend) SetOptions(ctx context.Context, in map[string]any) error {
	clean, err := Schema.Validate(in)
	if err != nil {
		return err
	}
	if p, ok := clean["dns64_prefix"].(string); ok {
		if n, err := netip.ParsePrefix(p); err != nil || !n.Addr().Is6() {
			return apperr.Bad("invalid_network").With("value", p).On("dns64_prefix")
		}
	}
	o := b.options()
	for k, v := range clean {
		o.Values[k] = v
	}
	return b.saveOptions(ctx, o)
}

// SetMode switches between recursion and forwarding.
func (b *Backend) SetMode(ctx context.Context, mode string) error {
	if mode != ModeRecursive && mode != ModeForward {
		return apperr.Bad("invalid_mode")
	}
	if mode == ModeForward {
		ds, err := b.Dataset(ctx)
		if err != nil {
			return err
		}
		if !hasDefaultForward(ds) {
			return apperr.Conflict("forward_required")
		}
	}
	o := b.options()
	o.Mode = mode
	return b.saveOptions(ctx, o)
}

func hasDefaultForward(ds *dnsmodel.Dataset) bool {
	for _, f := range ds.Forwards {
		if f.Enabled && f.Domain == "" {
			return true
		}
	}
	return false
}

func (b *Backend) saveOptions(ctx context.Context, o Options) error {
	ds, err := b.Dataset(ctx)
	if err != nil {
		return err
	}
	b.applyMu.Lock()
	in := Input{Data: ds, Options: o, DefaultTTL: b.settings.Int(settings.DefaultTTL), Blocklists: b.policies}
	b.applyMu.Unlock()
	trial, err := os.CreateTemp("", "trial-*.conf")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(trial.Name()) }()
	_, err = trial.WriteString(Render(in))
	if err = errors.Join(err, trial.Close()); err != nil {
		return err
	}
	if err := CheckConfig(ctx, b.cfg, trial.Name()); err != nil {
		return apperr.Conflict("resolver_config").With("message", err.Error())
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return err
	}
	if err := b.settings.Set(ctx, map[string]string{settings.ResolverOptions: string(raw)}); err != nil {
		return err
	}
	b.applyNow(ctx)
	return nil
}

// Commit stores the operations and hands the result to the resolver.
func (b *Backend) Commit(ctx context.Context, _ store.Actor, ops []dnsmodel.Op) error {
	ds, err := b.Dataset(ctx)
	if err != nil {
		return err
	}
	for _, op := range ops {
		// The last default server must not disappear while everything is forwarded.
		if op.Kind == dnsmodel.KindForward && b.Mode() == ModeForward {
			after := map[string]*dnsmodel.Forward{}
			for id, f := range ds.Forwards {
				after[id] = f
			}
			for _, o := range ops {
				if f, ok := o.Object.(*dnsmodel.Forward); ok {
					after[o.ID] = f
				} else if o.Kind == dnsmodel.KindForward {
					delete(after, o.ID)
				}
			}
			if !hasDefaultForward(&dnsmodel.Dataset{Forwards: after}) {
				return apperr.Conflict("forward_required")
			}
			break
		}
	}
	lists := false
	err = b.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, op := range ops {
			lists = lists || op.Kind == dnsmodel.KindBlocklist
			var err error
			if op.Action == "delete" || op.Action == "forget" {
				err = store.DeleteObject(tx, Name, op.Kind, op.ID)
			} else {
				err = store.PutObject(tx, Name, op.Kind, op.ID, op.Object)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	b.Changed(lists)
	b.applyNow(ctx)
	if lists {
		b.Wake() // downloads new sources
	}
	return nil
}

// Changed marks the configuration as outdated.
func (b *Backend) Changed(lists bool) {
	b.applyMu.Lock()
	b.policyStale = b.policyStale || lists
	b.applyMu.Unlock()
	b.mu.Lock()
	b.dirty = true
	b.mu.Unlock()
}

func (b *Backend) Wake() {
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

func (b *Backend) applyNow(ctx context.Context) {
	b.mu.Lock()
	b.dirty = true
	b.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
	defer cancel()
	b.apply(ctx)
}

func (b *Backend) managerNetworks() []netip.Prefix {
	conn, err := net.Dial("udp", net.JoinHostPort(b.cfg.Host, strconv.Itoa(b.cfg.Port)))
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	ap, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil {
		return nil
	}
	a := ap.Addr().Unmap().WithZone("")
	return []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}
}

func (b *Backend) apply(ctx context.Context) {
	b.applyMu.Lock()
	defer b.applyMu.Unlock()
	err := b.applyLocked(ctx)
	b.mu.Lock()
	defer b.mu.Unlock()
	if err != nil && ctx.Err() == nil && (b.applyErr == nil || b.applyErr.Error() != err.Error()) {
		if errors.Is(err, ErrUnreachable) {
			b.log.Warn("waiting for the resolver", "error", err.Error())
		} else {
			b.log.Error("configuration not applied", "error", err.Error(), "detail", detail(err))
		}
	}
	b.applyErr = err
	b.dirty = err != nil
	b.reachable = !errors.Is(err, ErrUnreachable)
}

func detail(err error) string {
	var a *apperr.Error
	if errors.As(err, &a) && a.Params["message"] != nil {
		return fmt.Sprint(a.Params["message"])
	}
	return ""
}

func (b *Backend) applyLocked(ctx context.Context) error {
	ds, err := b.Dataset(ctx)
	if err != nil {
		return err
	}
	reload := b.policyStale || b.appliedBase == ""
	if b.policyStale {
		files, total, err := WritePolicies(b.cfg.Dir, b.dataDir, ds.Blocklists)
		if err != nil {
			return err
		}
		b.policies = files
		b.mu.Lock()
		b.listSize = total
		b.mu.Unlock()
	}
	in := Input{Data: ds, Options: b.options(), DefaultTTL: b.settings.Int(settings.DefaultTTL), ManagerNetworks: b.managerNetworks(), Blocklists: b.policies}
	text := Render(in)
	next := filepath.Join(b.cfg.Dir, ".next-"+policyFile)
	if err := os.WriteFile(next, []byte(text), 0o600); err != nil {
		return err
	}
	defer func() { _ = os.Remove(next) }()
	if err := CheckConfig(ctx, b.cfg, next); err != nil {
		return apperr.Conflict("resolver_config").With("message", err.Error())
	}
	if err := os.Rename(next, filepath.Join(b.cfg.Dir, policyFile)); err != nil {
		return err
	}
	b.policyStale = false
	base, local := withoutData(text), BuildLocalData(in)
	if !reload && base == b.appliedBase {
		if err = b.updateData(ctx, b.appliedLocal, local); err == nil {
			b.appliedLocal = local
			return nil
		}
		if errors.Is(err, ErrUnreachable) {
			b.appliedBase = ""
			return err
		}
		b.log.Warn("direct update failed, reloading", "error", err.Error())
	}
	b.appliedBase = ""
	// Reloading starts the counters again.
	if err := b.recordStats(ctx); err != nil {
		return err
	}
	if _, err := b.control.Run(ctx, "reload_keep_cache"); err != nil {
		return err
	}
	b.mu.Lock()
	b.last = map[string]int64{}
	b.mu.Unlock()
	if err := b.waitReady(ctx); err != nil {
		return err
	}
	b.appliedBase, b.appliedLocal = base, local
	return nil
}

func withoutData(text string) string {
	var b strings.Builder
	for _, l := range strings.SplitAfter(text, "\n") {
		if !strings.HasPrefix(l, "  local-data: ") {
			b.WriteString(l)
		}
	}
	return b.String()
}

// updateData changes individual names without interrupting the service.
func (b *Backend) updateData(ctx context.Context, before, after LocalData) error {
	var add []string
	for _, n := range sortedKeys(before.Names) {
		if !slices.Equal(before.Names[n], after.Names[n]) {
			if _, err := b.control.Run(ctx, "local_data_remove "+n); err != nil {
				return err
			}
		}
	}
	for _, n := range sortedKeys(after.Names) {
		if !slices.Equal(before.Names[n], after.Names[n]) {
			add = append(add, after.Names[n]...)
		}
	}
	if len(add) == 0 {
		return nil
	}
	_, err := b.control.Run(ctx, "local_datas", add...)
	return err
}

func (b *Backend) waitReady(ctx context.Context) error {
	var err error
	for range 60 {
		select {
		case <-ctx.Done():
			return errors.Join(ErrUnreachable, err)
		case <-time.After(250 * time.Millisecond):
		}
		if _, err = b.control.Run(ctx, "status"); err == nil {
			return nil
		}
	}
	return err
}

// Run monitors the resolver, records counters and updates the blocklists.
func (b *Backend) Run(ctx context.Context) {
	t := time.NewTicker(monitorInterval)
	defer t.Stop()
	var lastStats time.Time
	for {
		b.monitor(ctx)
		b.updateSources(ctx, false)
		if time.Since(lastStats) >= statsInterval {
			lastStats = time.Now()
			if err := b.recordStats(ctx); err != nil && !errors.Is(err, ErrUnreachable) {
				b.log.Warn("counters not recorded", "error", err.Error())
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-b.wake:
		}
	}
}

func (b *Backend) monitor(ctx context.Context) {
	s, err := b.readStatus(ctx)
	b.mu.Lock()
	restarted := err == nil && b.reachable && s.Uptime < b.status.Uptime
	came := err == nil && !b.reachable
	b.reachable = err == nil
	b.status = s
	dirty := b.dirty
	b.mu.Unlock()
	if came || restarted {
		// The process may have started with files that are being replaced.
		b.applyMu.Lock()
		b.appliedBase = ""
		b.applyMu.Unlock()
	}
	if dirty || came || restarted {
		b.apply(ctx)
	}
}

func (b *Backend) readStatus(ctx context.Context) (service.Status, error) {
	out, err := b.control.Run(ctx, "status")
	if err != nil {
		return service.Status{}, err
	}
	s := service.Status{Running: true}
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(l, ":")
		v = strings.TrimSpace(v)
		switch k {
		case "version":
			s.Version = v
		case "uptime":
			s.Uptime, _ = strconv.Atoi(strings.Fields(v + " 0")[0])
		}
	}
	return s, nil
}

func (b *Backend) ServiceStatus(ctx context.Context) (service.Status, error) {
	s, err := b.readStatus(ctx)
	if err != nil {
		return s, b.translate(err)
	}
	return s, nil
}

func (b *Backend) translate(err error) error {
	if errors.Is(err, ErrUnreachable) {
		return apperr.Unavailable("resolver_unreachable").Wrap(err)
	}
	return err
}

// State describes whether the resolver runs the stored configuration.
type State struct {
	Reachable bool          `json:"reachable"`
	Applied   bool          `json:"applied"`
	Updating  bool          `json:"updating"`
	Error     *apperr.Error `json:"error,omitempty"`
}

func (b *Backend) State() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := State{Reachable: b.reachable, Applied: !b.dirty, Updating: b.updating}
	if b.applyErr != nil && !errors.As(b.translate(b.applyErr), &s.Error) {
		s.Error = apperr.Unavailable("resolver_error").With("message", b.applyErr.Error())
	}
	return s
}

// Step is the result of one part of a check.
type Step struct {
	Key    string         `json:"key"`
	OK     bool           `json:"ok"`
	Error  *apperr.Error  `json:"error,omitempty"`
	Params map[string]any `json:"params,omitempty"`
	// Warning marks a failure that does not prevent the activation.
	Warning bool `json:"warning,omitempty"`
}

func step(key string, err error, params map[string]any) Step {
	s := Step{Key: key, OK: err == nil, Params: params}
	if err != nil && !errors.As(err, &s.Error) {
		s.Error = apperr.Unavailable("resolver_error").With("message", err.Error())
	}
	return s
}

// Check verifies control channel, configuration and name resolution.
func (b *Backend) Check(ctx context.Context) []Step {
	if !b.Available() {
		return []Step{step("resolver_control", apperr.Conflict("resolver_missing"), nil)}
	}
	s, err := b.ServiceStatus(ctx)
	steps := []Step{step("resolver_control", err, map[string]any{"version": s.Version})}
	if err != nil {
		return steps
	}
	b.apply(ctx)
	var applyErr error
	if st := b.State(); st.Error != nil {
		applyErr = st.Error
	}
	steps = append(steps, step("resolver_config", applyErr, nil))
	res, err := dnsquery.Lookup(ctx, b.cfg.Host, b.cfg.Port, "localhost", "A")
	if err == nil && len(res.Answers) == 0 {
		err = apperr.Unavailable("dns_unexpected").With("rcode", res.RCode)
	}
	steps = append(steps, step("resolver_answer", err, nil))
	res, err = dnsquery.Lookup(ctx, b.cfg.Host, b.cfg.Port, ".", "NS")
	if err == nil && (res.RCode != "NOERROR" || len(res.Answers) == 0) {
		err = apperr.Unavailable("dns_unexpected").With("rcode", res.RCode)
	}
	last := step("resolver_resolution", err, nil)
	last.Warning = !last.OK // local names are answered without an uplink
	return append(steps, last)
}

func (b *Backend) Control(ctx context.Context, action string) error {
	var err error
	switch action {
	case "restart":
		// The supervisor starts the process again.
		if _, err = b.control.Run(ctx, "stop"); err == nil {
			time.Sleep(2 * time.Second)
			err = b.waitReady(ctx)
		}
	case "flush":
		_, err = b.control.Run(ctx, "flush_zone .")
	default:
		return apperr.Bad("unknown_action")
	}
	return b.translate(err)
}

// FlushName removes a name and everything below it from the cache.
func (b *Backend) FlushName(ctx context.Context, name string) error {
	n, ok := dnsmodel.NormalizeName(name)
	if !ok {
		return apperr.Bad("invalid_domain").On("name")
	}
	_, err := b.control.Run(ctx, "flush_zone "+n)
	return b.translate(err)
}

var counters = []string{"queries", "cache_hits", "blocked", "nxdomain", "servfail"}

func (b *Backend) readCounters(ctx context.Context) (map[string]int64, error) {
	out, err := b.control.Run(ctx, "stats_noreset")
	if err != nil {
		return nil, err
	}
	c := map[string]int64{}
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			continue
		}
		switch {
		case k == "total.num.queries":
			c["queries"] = n
		case k == "total.num.cachehits":
			c["cache_hits"] = n
		case k == "num.answer.rcode.NXDOMAIN":
			c["nxdomain"] = n
		case k == "num.answer.rcode.SERVFAIL":
			c["servfail"] = n
		case strings.HasPrefix(k, "num.rpz.action.") && k != "num.rpz.action.rpz-passthru":
			c["blocked"] += n
		}
	}
	return c, nil
}

// CleanLogs applies the retention period of the service log.
func (b *Backend) CleanLogs() {
	if days := b.settings.Int(settings.RetainLog); days > 0 && b.Available() {
		CleanLogs(b.cfg.Dir, days)
	}
}

func (b *Backend) recordStats(ctx context.Context) error {
	now, err := b.readCounters(ctx)
	if err != nil {
		return err
	}
	b.mu.Lock()
	last := b.last
	b.last = now
	b.mu.Unlock()
	if last == nil {
		return nil
	}
	args := []any{store.Time(time.Now().Truncate(time.Hour))}
	total := int64(0)
	for _, k := range counters {
		d := now[k] - last[k]
		if d < 0 { // the counters started again
			d = now[k]
		}
		total += d
		args = append(args, d)
	}
	if total == 0 {
		return nil
	}
	_, err = b.db.ExecContext(ctx, `INSERT INTO resolver_stats (hour, queries, cache_hits, blocked, nxdomain, servfail) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (hour) DO UPDATE SET queries = queries + excluded.queries, cache_hits = cache_hits + excluded.cache_hits, blocked = blocked + excluded.blocked,
		nxdomain = nxdomain + excluded.nxdomain, servfail = servfail + excluded.servfail`, args...)
	return err
}

func (b *Backend) Stats(ctx context.Context) (*service.Stats, error) {
	if err := b.recordStats(ctx); err != nil && !errors.Is(err, ErrUnreachable) {
		return nil, err
	}
	since := time.Now().Add(-23 * time.Hour).Truncate(time.Hour)
	s := &service.Stats{Enabled: true, Since: store.Time(since), Top: []service.Count{}, TopBlocked: []service.Count{}, History: []service.Point{}}
	b.mu.Lock()
	s.ListSize = int64(b.listSize)
	b.mu.Unlock()
	rows, err := store.Query(ctx, b.db, func(r *sql.Rows) (service.Point, error) {
		var p service.Point
		var nx, sf int64
		err := r.Scan(&p.Time, &p.Total, &p.Cached, &p.Blocked, &nx, &sf)
		s.Total, s.Cached, s.Blocked, s.NXDomain, s.ServFail = s.Total+p.Total, s.Cached+p.Cached, s.Blocked+p.Blocked, s.NXDomain+nx, s.ServFail+sf
		return p, err
	}, `SELECT hour, queries, cache_hits, blocked, nxdomain, servfail FROM resolver_stats WHERE hour >= ? ORDER BY hour`, s.Since)
	if err != nil {
		return nil, err
	}
	byHour := map[string]service.Point{}
	for _, p := range rows {
		byHour[p.Time] = p
	}
	for i := range 24 {
		h := store.Time(since.Add(time.Duration(i) * time.Hour))
		p, ok := byHour[h]
		if !ok {
			p = service.Point{Time: h}
		}
		s.History = append(s.History, p)
	}
	return s, nil
}

func (b *Backend) ResetStats(ctx context.Context) error {
	_, err := b.db.ExecContext(ctx, `DELETE FROM resolver_stats`)
	return err
}

func (b *Backend) Logs(_ context.Context, search, severity string, since time.Time) ([]service.LogLine, error) {
	out := []service.LogLine{}
	files := logFiles(b.cfg.Dir)
	if since.IsZero() {
		files = files[max(0, len(files)-3):]
	}
	for _, name := range files {
		if !since.IsZero() && filepath.Base(name) < logPrefix+since.Local().Format(time.DateOnly) {
			continue
		}
		f, err := os.Open(name) // #nosec G304 -- files of a fixed pattern
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			l := parseLogLine(sc.Text())
			if search != "" && !strings.Contains(strings.ToLower(l.Message), strings.ToLower(search)) || severity != "" && l.Level != severity {
				continue
			}
			if !since.IsZero() && l.Time != "" && l.Time < store.Time(since) {
				continue
			}
			out = append(out, l)
		}
		if err := errors.Join(sc.Err(), f.Close()); err != nil {
			return nil, err
		}
	}
	slices.Reverse(out)
	return out[:min(len(out), 1000)], nil
}

// parseLogLine splits "[1700000000] unbound[7:0] notice: text".
func parseLogLine(s string) service.LogLine {
	l := service.LogLine{Message: s}
	stamp, rest, ok := strings.Cut(strings.TrimPrefix(s, "["), "] ")
	t, err := strconv.ParseInt(stamp, 10, 64)
	if !ok || err != nil {
		return l
	}
	l.Time, l.Message = store.Time(time.Unix(t, 0)), rest
	if _, text, ok := strings.Cut(rest, "] "); ok {
		if level, msg, ok := strings.Cut(text, ": "); ok {
			l.Level, l.Message = level, msg
		}
	}
	return l
}

func (b *Backend) Table(ctx context.Context, name string) (service.Table, error) {
	commands := map[string]string{"cache": "dump_cache", "servers": "dump_infra", "data": "list_local_data", "zones": "list_local_zones", "insecure": "list_insecure", "counters": "stats_noreset"}
	cmd, ok := commands[name]
	if !ok {
		return service.Table{}, apperr.NotFound("not_found")
	}
	out, err := b.control.Run(ctx, cmd)
	if err != nil {
		return service.Table{}, b.translate(err)
	}
	t := service.Table{Rows: [][]string{}}
	add := func(row ...string) {
		t.Total++
		if len(t.Rows) < 5000 {
			t.Rows = append(t.Rows, row)
		}
	}
	lines := strings.Split(out, "\n")
	switch name {
	case "cache", "data":
		t.Columns = []string{"name", "ttl", "type", "value"}
		for _, l := range lines {
			f := strings.Fields(l)
			if name == "cache" && strings.HasPrefix(l, "START_MSG") {
				break
			}
			if len(f) >= 5 && f[2] == "IN" && f[0] != "msg" {
				add(strings.TrimSuffix(f[0], "."), f[1], f[3], strings.Join(f[4:], " "))
			}
		}
	case "zones":
		t.Columns = []string{"name", "type"}
		for _, l := range lines {
			if f := strings.Fields(l); len(f) == 2 {
				add(strings.TrimSuffix(f[0], "."), f[1])
			}
		}
	case "counters":
		t.Columns = []string{"key", "value"}
		for _, l := range lines {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
				add(k, v)
			}
		}
	case "servers":
		t.Columns = []string{"address", "zone", "detail"}
		for _, l := range lines {
			if f := strings.Fields(l); len(f) >= 3 {
				add(f[0], strings.TrimSuffix(f[1], "."), strings.Join(f[2:], " "))
			}
		}
	default:
		t.Columns = []string{"name"}
		for _, l := range lines {
			if l = strings.TrimSpace(l); l != "" {
				add(strings.TrimSuffix(l, "."))
			}
		}
	}
	return t, nil
}

// Schedule is the daily update time of the blocklists ("HH:MM", empty = off).
func (b *Backend) Schedule(context.Context) (string, error) {
	return b.settings.Get(settings.BlocklistSchedule), nil
}

func (b *Backend) SetSchedule(ctx context.Context, at string) error {
	if at != "" {
		if _, err := time.Parse("15:04", at); err != nil {
			return apperr.Bad("invalid_time").On("time")
		}
	}
	return b.settings.Set(ctx, map[string]string{settings.BlocklistSchedule: at})
}

func (b *Backend) Sources(ctx context.Context) ([]Source, error) {
	return store.Query(ctx, b.db, func(r *sql.Rows) (Source, error) {
		var s Source
		err := r.Scan(&s.URL, &s.etag, &s.FetchedAt, &s.Entries, &s.Error)
		return s, err
	}, `SELECT url, etag, fetched_at, entries, error FROM blocklist_sources ORDER BY url`)
}

// UpdateBlocklists downloads all sources in the background.
func (b *Backend) UpdateBlocklists(ctx context.Context) error {
	b.mu.Lock()
	running := b.updating
	b.mu.Unlock()
	if !running {
		go b.updateSources(context.WithoutCancel(ctx), true)
	}
	return nil
}

// due reports whether the daily update time has passed since the last download.
func due(schedule, fetched string, now time.Time) bool {
	if schedule == "" {
		return false
	}
	at, err := time.Parse("15:04", schedule)
	if err != nil {
		return false
	}
	planned := time.Date(now.Year(), now.Month(), now.Day(), at.Hour(), at.Minute(), 0, 0, now.Location())
	if planned.After(now) {
		planned = planned.AddDate(0, 0, -1)
	}
	return store.ParseTime(fetched).Before(planned)
}

func (b *Backend) updateSources(ctx context.Context, force bool) {
	b.mu.Lock()
	if b.updating {
		b.mu.Unlock()
		return
	}
	b.updating = true
	b.mu.Unlock()
	defer func() { b.mu.Lock(); b.updating = false; b.mu.Unlock() }()
	if err := b.downloadSources(ctx, force); err != nil && ctx.Err() == nil {
		b.log.Error("blocklists not updated", "error", err.Error())
	}
}

func (b *Backend) downloadSources(ctx context.Context, force bool) error {
	ds, err := b.Dataset(ctx)
	if err != nil {
		return err
	}
	known, err := b.Sources(ctx)
	if err != nil {
		return err
	}
	state := map[string]*Source{}
	for i := range known {
		state[known[i].URL] = &known[i]
	}
	wanted := map[string]bool{}
	for _, l := range ds.Blocklists {
		if l.Enabled {
			for _, u := range l.URLs {
				wanted[u] = true
			}
		}
	}
	for u, s := range state {
		if !wanted[u] {
			if _, err := b.db.ExecContext(ctx, `DELETE FROM blocklist_sources WHERE url = ?`, u); err != nil {
				return err
			}
			_ = os.Remove(cacheFile(b.dataDir, s.URL))
		}
	}
	targets, err := config.ParsePrefixes(b.settings.Get(settings.BlocklistTargets))
	if err != nil {
		return err
	}
	policy := netguard.Policy{Allow: targets}
	schedule, changed := b.settings.Get(settings.BlocklistSchedule), false
	for _, u := range sortedKeys(wanted) {
		s := state[u]
		if s == nil {
			s = &Source{URL: u}
		} else if !force && !due(schedule, s.FetchedAt, time.Now()) {
			continue
		}
		etag, entries := s.etag, s.Entries
		if err := download(ctx, b.dataDir, b.version, policy, s); err != nil {
			s.Error = "internal"
			var a *apperr.Error
			if errors.As(err, &a) {
				s.Error = a.Code
			}
			// The next attempt happens at the next scheduled time.
			s.FetchedAt = store.Now()
			b.log.Warn("blocklist not updated", "url", u, "error", err.Error())
		} else if etag == "" || etag != s.etag || entries != s.Entries {
			changed = true
		}
		if _, err := b.db.ExecContext(ctx, `INSERT INTO blocklist_sources (url, etag, fetched_at, entries, error) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (url) DO UPDATE SET etag = excluded.etag, fetched_at = excluded.fetched_at, entries = excluded.entries, error = excluded.error`,
			s.URL, s.etag, s.FetchedAt, s.Entries, s.Error); err != nil {
			return err
		}
	}
	if changed {
		b.Changed(true)
		b.applyNow(ctx)
	}
	return nil
}

// Lookup sends a test query and explains where the answer comes from.
func (b *Backend) Lookup(ctx context.Context, name, qtype string) (*dnsquery.Result, error) {
	res, err := dnsquery.Lookup(ctx, b.cfg.Host, b.cfg.Port, name, qtype)
	if err != nil {
		return nil, err
	}
	res.Resolver = Name
	ds, err := b.Dataset(ctx)
	if err != nil {
		return nil, err
	}
	ld := BuildLocalData(Input{Data: ds, Options: b.options()})
	_, own := ld.Names[res.Name]
	res.Local = own || res.Local
	if !own && (res.RCode == "NXDOMAIN" || len(res.Answers) > 0) {
		if res.Blocked, err = FindBlocked(b.cfg.Dir, ds.Blocklists, res.Name); err != nil {
			return nil, err
		}
		if res.Blocked != "" {
			res.Local = false
		}
	}
	sort.SliceStable(res.Answers, func(i, j int) bool { return res.Answers[i].Type < res.Answers[j].Type })
	return res, nil
}
