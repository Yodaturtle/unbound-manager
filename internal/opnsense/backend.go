package opnsense

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/dnsmodel"
	"unbound-dns-manager/internal/netguard"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/store"
	"unbound-dns-manager/internal/trust"
)

// Name identifies the backend in the database and the API.
const Name = "opnsense"

const (
	refreshInterval = 45 * time.Second
	maxAttempts     = 8
)

// Backend keeps a local copy of the firewall configuration. Changes are shown
// immediately and transferred in the background, one after another.
type Backend struct {
	db        *store.DB
	settings  *settings.Store
	trust     *trust.Store
	log       *slog.Logger
	policy    netguard.Policy
	userAgent string

	// work serializes transfers and refreshes.
	work sync.Mutex
	wake chan struct{}

	mu           sync.Mutex
	client       *Client
	lastError    error
	lastRefresh  time.Time
	applyPending map[string]bool
	busy         bool
}

func New(db *store.DB, st *settings.Store, tr *trust.Store, log *slog.Logger, policy netguard.Policy, version string) *Backend {
	b := &Backend{db: db, settings: st, trust: tr, log: log.With("component", "opnsense"), policy: policy, userAgent: "unbound-dns-manager/" + version,
		wake: make(chan struct{}, 1), applyPending: map[string]bool{}}
	// Transferred changes stay marked across restarts until they are active.
	for _, kind := range strings.Fields(st.Get(settings.OPNsenseApply)) {
		b.applyPending[kind] = true
	}
	return b
}

func (b *Backend) Name() string          { return Name }
func (b *Backend) Rules() dnsmodel.Rules { return dnsmodel.Rules{} }

func (b *Backend) Configured() bool {
	return b.settings.Get(settings.OPNsenseURL) != "" && b.settings.Get(settings.OPNsenseKey) != "" && b.settings.Get(settings.OPNsenseSecret) != ""
}

// PrivateAllowed reports whether the firewall may have a private address. An
// address from the environment was chosen by the operator.
func (b *Backend) PrivateAllowed() bool {
	return b.settings.FromEnv(settings.OPNsenseURL) || b.settings.Get(settings.OPNsensePrivate) == "true"
}

// Reset drops the cached connection after settings or certificates changed.
func (b *Backend) Reset() {
	b.mu.Lock()
	b.client = nil
	b.mu.Unlock()
	b.Wake()
}

func (b *Backend) Client(ctx context.Context) (*Client, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.client != nil {
		return b.client, nil
	}
	if !b.Configured() {
		return nil, apperr.Conflict("opnsense_not_configured")
	}
	policy := b.policy
	if b.PrivateAllowed() {
		policy = policy.WithHost(b.settings.Get(settings.OPNsenseURL))
	}
	transport := policy.Transport()
	if err := b.trust.Protect(ctx, transport); err != nil {
		return nil, err
	}
	timeout := time.Duration(b.settings.Int(settings.OPNsenseTimeout)) * time.Second
	b.client = NewClient(b.settings.Get(settings.OPNsenseURL), b.settings.Get(settings.OPNsenseKey), b.settings.Get(settings.OPNsenseSecret), timeout, transport, b.userAgent)
	return b.client, nil
}

// Step is the result of one part of a connection check.
type Step struct {
	Key    string         `json:"key"`
	OK     bool           `json:"ok"`
	Error  *apperr.Error  `json:"error,omitempty"`
	Params map[string]any `json:"params,omitempty"`
}

func step(key string, err error, params map[string]any) Step {
	s := Step{Key: key, OK: err == nil, Params: params}
	if err != nil && !errors.As(err, &s.Error) {
		s.Error = apperr.Unavailable("internal")
	}
	return s
}

// Check verifies the connection and the privileges of the API user.
func (b *Backend) Check(ctx context.Context) []Step {
	c, err := b.Client(ctx)
	if err != nil {
		return []Step{step("configuration", err, nil)}
	}
	var status struct {
		Status string `json:"status"`
	}
	err = c.get(ctx, "/api/unbound/service/status", nil, &status)
	steps := []Step{step("connection", err, map[string]any{"status": status.Status})}
	if err != nil {
		return steps
	}
	for _, kind := range dnsmodel.RemoteKinds {
		rows, err := c.fetch(ctx, kind)
		steps = append(steps, step("read_"+kind, err, map[string]any{"count": len(rows)}))
	}
	var model map[string]any
	steps = append(steps, step("read_options", c.get(ctx, "/api/unbound/settings/get", nil, &model), nil))
	return steps
}

func (b *Backend) Wake() {
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

// Run transfers queued changes and refreshes the local copy until ctx ends.
func (b *Backend) Run(ctx context.Context, active func() bool) {
	// A request that was interrupted by a restart may already be effective.
	_, _ = b.db.ExecContext(ctx, `UPDATE sync_queue SET status = CASE action WHEN 'add' THEN 'uncertain' ELSE 'queued' END WHERE status = 'running'`)
	for {
		wait := refreshInterval
		if active() && b.Configured() {
			b.cycle(ctx)
			// A postponed transfer must not wait for the next refresh.
			var next string
			err := b.db.QueryRowContext(ctx, `SELECT next_attempt_at FROM sync_queue WHERE status IN ('queued', 'uncertain') ORDER BY next_attempt_at LIMIT 1`).Scan(&next)
			if err == nil {
				wait = min(wait, max(time.Second, time.Until(store.ParseTime(next))))
			}
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-b.wake:
			t.Stop()
		}
	}
}

func (b *Backend) cycle(ctx context.Context) {
	b.work.Lock()
	defer b.work.Unlock()
	b.mu.Lock()
	b.busy = true
	b.mu.Unlock()
	err := b.transfer(ctx)
	if err == nil {
		err = b.refresh(ctx, dnsmodel.RemoteKinds)
	}
	b.mu.Lock()
	b.busy = false
	if err != nil && (b.lastError == nil || b.lastError.Error() != err.Error()) {
		b.log.Warn("synchronization failed", "error", err.Error())
	}
	b.lastError = err
	b.mu.Unlock()
}

// Refresh reads the current state immediately.
func (b *Backend) Refresh(ctx context.Context) error {
	b.work.Lock()
	defer b.work.Unlock()
	err := b.refresh(ctx, dnsmodel.RemoteKinds)
	b.mu.Lock()
	b.lastError = err
	b.mu.Unlock()
	return err
}

type queued struct {
	ID       int64  `json:"id"`
	Kind     string `json:"kind"`
	Action   string `json:"action"`
	ObjectID string `json:"objectId"`
	Label    string `json:"label"`
	Status   string `json:"status"`
	Error    string `json:"error"`
	Attempts int    `json:"attempts"`
	Created  string `json:"createdAt"`
	Username string `json:"username"`
	data     string
	next     string
}

func (b *Backend) queue(ctx context.Context) ([]queued, error) {
	return store.Query(ctx, b.db, func(r *sql.Rows) (queued, error) {
		var q queued
		err := r.Scan(&q.ID, &q.Kind, &q.Action, &q.ObjectID, &q.Label, &q.Status, &q.Error, &q.Attempts, &q.Created, &q.Username, &q.data, &q.next)
		return q, err
	}, `SELECT id, kind, action, object_id, label, status, error, attempts, created_at, username, data, next_attempt_at FROM sync_queue ORDER BY id`)
}

// Status describes the synchronization for the user interface.
type Status struct {
	Pending     int           `json:"pending"`
	Failed      int           `json:"failed"`
	Busy        bool          `json:"busy"`
	LastRefresh string        `json:"lastRefresh"`
	Error       *apperr.Error `json:"error,omitempty"`
	Queue       []queued      `json:"queue"`
}

func (b *Backend) Status(ctx context.Context) (Status, error) {
	q, err := b.queue(ctx)
	if err != nil {
		return Status{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	s := Status{Busy: b.busy, Queue: q}
	if !b.lastRefresh.IsZero() {
		s.LastRefresh = store.Time(b.lastRefresh)
	}
	if b.lastError != nil && !errors.As(b.lastError, &s.Error) {
		s.Error = apperr.Unavailable("internal")
	}
	for _, e := range q {
		if e.Status == "failed" {
			s.Failed++
		} else {
			s.Pending++
		}
	}
	return s, nil
}

// Dataset returns the local copy including changes that are still queued.
func (b *Backend) Dataset(ctx context.Context) (*dnsmodel.Dataset, error) {
	objects, err := b.db.Objects(ctx, Name)
	if err != nil {
		return nil, err
	}
	ds, err := store.Dataset(objects)
	if err != nil {
		return nil, err
	}
	q, err := b.queue(ctx)
	if err != nil {
		return nil, err
	}
	for _, e := range q {
		s := &dnsmodel.Sync{State: "pending"}
		if e.Status == "failed" {
			s = &dnsmodel.Sync{State: "error", Error: e.Error}
		}
		switch e.Kind {
		case dnsmodel.KindRecord:
			if o := ds.Records[e.ObjectID]; o != nil {
				o.Sync = worse(o.Sync, s)
			}
		case dnsmodel.KindAlias:
			if o := ds.Links[e.ObjectID]; o != nil {
				o.Sync = worse(o.Sync, s)
			}
		case dnsmodel.KindForward:
			if o := ds.Forwards[e.ObjectID]; o != nil {
				o.Sync = worse(o.Sync, s)
			}
		case dnsmodel.KindACL:
			if o := ds.ACLs[e.ObjectID]; o != nil {
				o.Sync = worse(o.Sync, s)
			}
		case dnsmodel.KindBlocklist:
			if o := ds.Blocklists[e.ObjectID]; o != nil {
				o.Sync = worse(o.Sync, s)
			}
		}
	}
	return ds, nil
}

func worse(a, b *dnsmodel.Sync) *dnsmodel.Sync {
	if a != nil && a.State == "error" {
		return a
	}
	return b
}

func label(v any) string {
	switch t := v.(type) {
	case *dnsmodel.Record:
		return t.Name() + " " + t.Type
	case *dnsmodel.Link:
		return t.Name()
	case *dnsmodel.Forward:
		return t.Server
	case *dnsmodel.ACL:
		return t.Name
	case *dnsmodel.Blocklist:
		return t.Name
	}
	return ""
}

// decode restores the typed object of a queue entry or stored row.
func decode(kind, data string) (any, error) {
	var v any
	switch kind {
	case dnsmodel.KindRecord:
		v = &dnsmodel.Record{}
	case dnsmodel.KindAlias:
		v = &dnsmodel.Link{}
	case dnsmodel.KindForward:
		v = &dnsmodel.Forward{}
	case dnsmodel.KindACL:
		v = &dnsmodel.ACL{}
	case dnsmodel.KindBlocklist:
		v = &dnsmodel.Blocklist{}
	default:
		return nil, errors.New("unknown kind " + kind)
	}
	return v, json.Unmarshal([]byte(data), v)
}

// Commit stores the operations locally and queues them for the firewall.
func (b *Backend) Commit(ctx context.Context, actor store.Actor, ops []dnsmodel.Op) error {
	if !b.Configured() {
		return apperr.Conflict("opnsense_not_configured")
	}
	err := b.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, op := range ops {
			if err := b.enqueue(tx, actor, op); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		b.Wake()
	}
	return err
}

func (b *Backend) enqueue(tx *sql.Tx, actor store.Actor, op dnsmodel.Op) error {
	if op.Kind == dnsmodel.KindZone {
		if op.Action == "delete" {
			return store.DeleteObject(tx, Name, op.Kind, op.ID)
		}
		return store.PutObject(tx, Name, op.Kind, op.ID, op.Object)
	}
	var waiting int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM sync_queue WHERE kind = ? AND object_id = ? AND action = 'add' AND status IN ('queued', 'failed')`, op.Kind, op.ID).Scan(&waiting); err != nil {
		return err
	}
	insert := func(action string, data []byte, text string) error {
		_, err := tx.Exec(`INSERT INTO sync_queue (kind, action, object_id, data, label, created_at, username) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			op.Kind, action, op.ID, string(data), text, store.Now(), actor.Username)
		return err
	}
	switch op.Action {
	case "delete", "forget":
		if waiting != 0 {
			// The object never reached the firewall.
			if _, err := tx.Exec(`DELETE FROM sync_queue WHERE kind = ? AND object_id = ?`, op.Kind, op.ID); err != nil {
				return err
			}
			return store.DeleteObject(tx, Name, op.Kind, op.ID)
		}
		var data string
		if err := tx.QueryRow(`SELECT data FROM objects WHERE backend = ? AND kind = ? AND id = ?`, Name, op.Kind, op.ID).Scan(&data); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE objects SET deleted = 1 WHERE backend = ? AND kind = ? AND id = ?`, Name, op.Kind, op.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM sync_queue WHERE kind = ? AND object_id = ? AND status <> 'running'`, op.Kind, op.ID); err != nil {
			return err
		}
		if op.Action == "forget" {
			return nil
		}
		v, err := decode(op.Kind, data)
		if err != nil {
			return err
		}
		return insert("delete", []byte(data), label(v))
	}
	raw, err := json.Marshal(op.Object)
	if err != nil {
		return err
	}
	if err := store.PutObject(tx, Name, op.Kind, op.ID, op.Object); err != nil {
		return err
	}
	if op.Action == "set" && waiting != 0 {
		_, err := tx.Exec(`UPDATE sync_queue SET data = ?, label = ?, status = 'queued', error = '', attempts = 0, next_attempt_at = '' WHERE id = ?`, string(raw), label(op.Object), waiting)
		return err
	}
	if op.Action == "set" {
		// Only the latest state matters for changes that are still waiting.
		if _, err := tx.Exec(`DELETE FROM sync_queue WHERE kind = ? AND object_id = ? AND action = 'set' AND status IN ('queued', 'failed')`, op.Kind, op.ID); err != nil {
			return err
		}
	}
	return insert(op.Action, raw, label(op.Object))
}

func (b *Backend) remoteID(ctx context.Context, kind, id string) (string, error) {
	var remoteID string
	err := b.db.QueryRowContext(ctx, `SELECT remote_id FROM objects WHERE backend = ? AND kind = ? AND id = ?`, Name, kind, id).Scan(&remoteID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return remoteID, err
}

func (b *Backend) transfer(ctx context.Context) error {
	c, err := b.Client(ctx)
	if err != nil {
		return err
	}
	for ctx.Err() == nil {
		q, err := b.queue(ctx)
		if err != nil {
			return err
		}
		done, blocked := false, map[string]bool{}
		for _, e := range q {
			key := e.Kind + "/" + e.ObjectID
			if blocked[key] || e.Status == "failed" || e.next > store.Now() {
				blocked[key] = true
				continue
			}
			recordRemote := ""
			v, err := decode(e.Kind, e.data)
			if err != nil {
				return err
			}
			if l, ok := v.(*dnsmodel.Link); ok && e.Action != "delete" {
				if recordRemote, err = b.remoteID(ctx, dnsmodel.KindRecord, l.RecordID); err != nil {
					return err
				}
				if recordRemote == "" {
					// The record has to exist first.
					blocked[key] = true
					continue
				}
			}
			if err := b.execute(ctx, c, e, v, recordRemote); err != nil {
				return err
			}
			done = true
			break
		}
		if !done {
			break
		}
	}
	return b.apply(ctx, c)
}

// execute sends one queue entry. It returns an error only when the firewall
// is not usable, so that the remaining entries wait as well.
func (b *Backend) execute(ctx context.Context, c *Client, e queued, v any, recordRemote string) error {
	id, err := b.remoteID(ctx, e.Kind, e.ObjectID)
	if err != nil {
		return err
	}
	if e.Status == "uncertain" {
		if id, err = b.adopt(ctx, c, e, v, recordRemote); err != nil {
			return err
		}
	}
	if _, err := b.db.ExecContext(ctx, `UPDATE sync_queue SET status = 'running', attempts = attempts + 1 WHERE id = ?`, e.ID); err != nil {
		return err
	}
	action := e.Action
	if action == "add" && id != "" {
		action = "set"
	}
	if action != "add" && id == "" {
		// Nothing exists remotely, so there is nothing to change or delete.
		return b.finish(ctx, e, "")
	}
	id, err = c.send(ctx, e.Kind, action, id, v, recordRemote)
	if err == nil {
		b.log.Info("change transferred", "kind", e.Kind, "action", e.Action, "object", e.Label)
		if err := b.markPending(ctx, e.Kind); err != nil {
			return err
		}
		return b.finish(ctx, e, id)
	}
	status, next := "queued", store.Time(time.Now().Add(min(time.Minute, time.Duration(1<<min(e.Attempts, 6))*time.Second)))
	if !unreachable(err) || e.Attempts+1 >= maxAttempts {
		status, next = "failed", ""
	} else if action == "add" {
		status = "uncertain"
	}
	b.log.Warn("change not transferred", "kind", e.Kind, "action", e.Action, "object", e.Label, "error", err.Error())
	if _, dbErr := b.db.ExecContext(ctx, `UPDATE sync_queue SET status = ?, error = ?, next_attempt_at = ? WHERE id = ?`, status, errorText(err), next, e.ID); dbErr != nil {
		return dbErr
	}
	if unreachable(err) {
		return err
	}
	return nil
}

// errorText stores the code together with a message from the firewall.
func errorText(err error) string {
	var a *apperr.Error
	if errors.As(err, &a) {
		if m, ok := a.Params["message"].(string); ok {
			return a.Code + "|" + m
		}
		return a.Code
	}
	return "internal"
}

func (b *Backend) finish(ctx context.Context, e queued, remoteID string) error {
	return b.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM sync_queue WHERE id = ?`, e.ID); err != nil {
			return err
		}
		if e.Action == "delete" {
			return store.DeleteObject(tx, Name, e.Kind, e.ObjectID)
		}
		_, err := tx.Exec(`UPDATE objects SET remote_id = ?, remote_data = ? WHERE backend = ? AND kind = ? AND id = ?`, remoteID, e.data, Name, e.Kind, e.ObjectID)
		return err
	})
}

// adopt looks for an object whose creation was interrupted. It returns the
// identifier when the firewall already contains it.
func (b *Backend) adopt(ctx context.Context, c *Client, e queued, v any, recordRemote string) (string, error) {
	rows, err := c.fetch(ctx, e.Kind)
	if err != nil {
		return "", err
	}
	for _, r := range rows {
		if r.record != recordRemote || !same(v, r.value) {
			continue
		}
		var known int
		if err := b.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM objects WHERE backend = ? AND kind = ? AND remote_id = ?`, Name, e.Kind, r.id).Scan(&known); err != nil {
			return "", err
		}
		if known == 0 {
			return r.id, nil
		}
	}
	return "", nil
}

func same(local, remote any) bool {
	strip := func(v any) map[string]any {
		raw, _ := json.Marshal(v)
		m := map[string]any{}
		_ = json.Unmarshal(raw, &m)
		for _, k := range []string{"id", "sync", "recordId", "insecure"} {
			delete(m, k)
		}
		return m
	}
	a, _ := json.Marshal(strip(local))
	z, _ := json.Marshal(strip(remote))
	return string(a) == string(z)
}

// apply activates transferred changes in the running service.
func (b *Backend) apply(ctx context.Context, c *Client) error {
	b.mu.Lock()
	kinds := b.applyPending
	b.mu.Unlock()
	if len(kinds) == 0 {
		return nil
	}
	if kinds[dnsmodel.KindBlocklist] {
		if err := c.post(ctx, "/api/unbound/service/dnsbl", nil, nil, nil); err != nil {
			return err
		}
	}
	if len(kinds) > 1 || !kinds[dnsmodel.KindBlocklist] {
		if err := c.post(ctx, "/api/unbound/service/reconfigure", nil, nil, nil); err != nil {
			return err
		}
	}
	b.mu.Lock()
	b.applyPending = map[string]bool{}
	b.mu.Unlock()
	return b.settings.Set(ctx, map[string]string{settings.OPNsenseApply: ""})
}

func (b *Backend) markPending(ctx context.Context, kind string) error {
	b.mu.Lock()
	known := b.applyPending[kind]
	b.applyPending[kind] = true
	var kinds []string
	for k := range b.applyPending {
		kinds = append(kinds, k)
	}
	b.mu.Unlock()
	if known {
		return nil
	}
	return b.settings.Set(ctx, map[string]string{settings.OPNsenseApply: strings.Join(kinds, " ")})
}

func (b *Backend) refresh(ctx context.Context, kinds []string) error {
	c, err := b.Client(ctx)
	if err != nil {
		return err
	}
	// An object whose creation is unconfirmed would be taken for a new one of
	// the firewall. Its kind is read again once the transfer is clarified.
	open, err := store.Query(ctx, b.db, func(r *sql.Rows) (string, error) { var k string; err := r.Scan(&k); return k, err },
		`SELECT DISTINCT kind FROM sync_queue WHERE status = 'uncertain'`)
	if err != nil {
		return err
	}
	kinds = slices.DeleteFunc(slices.Clone(kinds), func(k string) bool { return slices.Contains(open, k) })
	fetched := map[string][]remote{}
	for _, kind := range kinds {
		if fetched[kind], err = c.fetch(ctx, kind); err != nil {
			return err
		}
	}
	err = b.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, kind := range kinds {
			if err := merge(tx, kind, fetched[kind]); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		b.mu.Lock()
		b.lastRefresh = time.Now()
		b.mu.Unlock()
	}
	return err
}

type localObject struct {
	id, remoteID string
	deleted      bool
}

func localObjects(tx *sql.Tx, kind string) (byRemote map[string]localObject, all []localObject, err error) {
	rows, err := tx.Query(`SELECT id, remote_id, deleted FROM objects WHERE backend = ? AND kind = ?`, Name, kind)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	byRemote = map[string]localObject{}
	for rows.Next() {
		var o localObject
		if err := rows.Scan(&o.id, &o.remoteID, &o.deleted); err != nil {
			return nil, nil, err
		}
		all = append(all, o)
		if o.remoteID != "" {
			byRemote[o.remoteID] = o
		}
	}
	return byRemote, all, rows.Err()
}

func pendingIDs(tx *sql.Tx, kind string) (map[string]bool, error) {
	rows, err := tx.Query(`SELECT DISTINCT object_id FROM sync_queue WHERE kind = ?`, kind)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// merge replaces the local copy of one kind. Objects with queued changes keep
// their local state.
func merge(tx *sql.Tx, kind string, rows []remote) error {
	byRemote, all, err := localObjects(tx, kind)
	if err != nil {
		return err
	}
	pending, err := pendingIDs(tx, kind)
	if err != nil {
		return err
	}
	var records map[string]localObject
	var pendingRecords map[string]bool
	if kind == dnsmodel.KindAlias {
		if records, _, err = localObjects(tx, dnsmodel.KindRecord); err != nil {
			return err
		}
		if pendingRecords, err = pendingIDs(tx, dnsmodel.KindRecord); err != nil {
			return err
		}
	}
	present := map[string]bool{}
	for _, r := range rows {
		present[r.id] = true
		o, known := byRemote[r.id]
		if !known {
			o = localObject{id: r.id, remoteID: r.id}
		}
		hidden := false
		if l, ok := r.value.(*dnsmodel.Link); ok {
			rec := records[r.record]
			l.RecordID = rec.id
			// Aliases disappear together with a record that is being deleted.
			hidden = rec.deleted && pendingRecords[rec.id]
		}
		setID(r.value, o.id)
		raw, err := json.Marshal(r.value)
		if err != nil {
			return err
		}
		if pending[o.id] {
			_, err = tx.Exec(`UPDATE objects SET remote_data = ? WHERE backend = ? AND kind = ? AND id = ?`, string(raw), Name, kind, o.id)
		} else {
			_, err = tx.Exec(`INSERT INTO objects (backend, kind, id, remote_id, data, remote_data, deleted) VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (backend, kind, id) DO UPDATE SET remote_id = excluded.remote_id, data = excluded.data, remote_data = excluded.remote_data, deleted = excluded.deleted`,
				Name, kind, o.id, r.id, string(raw), string(raw), hidden)
		}
		if err != nil {
			return err
		}
	}
	for _, o := range all {
		if !present[o.remoteID] && !pending[o.id] {
			if err := store.DeleteObject(tx, Name, kind, o.id); err != nil {
				return err
			}
		}
	}
	return nil
}

func setID(v any, id string) {
	switch t := v.(type) {
	case *dnsmodel.Record:
		t.ID = id
	case *dnsmodel.Link:
		t.ID = id
	case *dnsmodel.Forward:
		t.ID = id
	case *dnsmodel.ACL:
		t.ID = id
	case *dnsmodel.Blocklist:
		t.ID = id
	}
}

// Retry repeats failed transfers. An empty list repeats all of them.
func (b *Backend) Retry(ctx context.Context, ids []int64) error {
	q, err := b.queue(ctx)
	if err != nil {
		return err
	}
	for _, e := range q {
		if len(ids) > 0 && !slices.Contains(ids, e.ID) {
			continue
		}
		status := e.Status
		if status == "failed" {
			status = "queued"
			if e.Action == "add" && !strings.HasPrefix(e.Error, "opnsense_rejected") {
				status = "uncertain"
			}
		}
		if _, err := b.db.ExecContext(ctx, `UPDATE sync_queue SET status = ?, attempts = 0, next_attempt_at = '' WHERE id = ? AND status <> 'running'`, status, e.ID); err != nil {
			return err
		}
	}
	b.Wake()
	return nil
}

// Discard drops queued changes and restores the state of the firewall.
func (b *Backend) Discard(ctx context.Context, ids []int64) error {
	b.work.Lock()
	defer b.work.Unlock()
	q, err := b.queue(ctx)
	if err != nil {
		return err
	}
	err = b.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, e := range q {
			if !slices.Contains(ids, e.ID) {
				continue
			}
			if err := discardObject(tx, e.Kind, e.ObjectID); err != nil {
				return err
			}
		}
		return nil
	})
	b.Wake()
	return err
}

func discardObject(tx *sql.Tx, kind, id string) error {
	if _, err := tx.Exec(`DELETE FROM sync_queue WHERE kind = ? AND object_id = ?`, kind, id); err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE objects SET data = remote_data, deleted = 0 WHERE backend = ? AND kind = ? AND id = ? AND remote_data <> ''`, Name, kind, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	if kind == dnsmodel.KindRecord {
		// Aliases of a record that was never created cannot exist either.
		rows, err := tx.Query(`SELECT id FROM objects WHERE backend = ? AND kind = 'alias' AND json_extract(data, '$.recordId') = ?`, Name, id)
		if err != nil {
			return err
		}
		var links []string
		for rows.Next() {
			var l string
			if err := rows.Scan(&l); err != nil {
				_ = rows.Close()
				return err
			}
			links = append(links, l)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		for _, l := range links {
			if err := discardObject(tx, dnsmodel.KindAlias, l); err != nil {
				return err
			}
		}
	}
	return store.DeleteObject(tx, Name, kind, id)
}

// Forget removes the local copy, for example after the address changed.
func (b *Backend) Forget(ctx context.Context) error {
	b.work.Lock()
	defer b.work.Unlock()
	return b.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM sync_queue`); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM objects WHERE backend = ? AND kind <> ?`, Name, dnsmodel.KindZone)
		return err
	})
}
