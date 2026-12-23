package dnsmodel

import (
	"cmp"
	"slices"
	"sort"
	"strings"

	"github.com/google/uuid"

	"unbound-dns-manager/internal/apperr"
)

// MaxBatch limits the number of objects in a single request.
const MaxBatch = 1000

// Set bundles the changes for one kind of object.
type Set[T any] struct {
	Create []T      `json:"create"`
	Update []T      `json:"update"`
	Delete []string `json:"delete"`
}

func (s Set[T]) size() int { return len(s.Create) + len(s.Update) + len(s.Delete) }

type Rename struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type ZoneChanges struct {
	Set[Zone]
	Rename []Rename `json:"rename"`
}

// Changes is applied completely or not at all.
type Changes struct {
	Zones      ZoneChanges    `json:"zones"`
	Records    Set[Record]    `json:"records"`
	Aliases    Set[Alias]     `json:"aliases"`
	Forwards   Set[Forward]   `json:"forwards"`
	ACLs       Set[ACL]       `json:"acls"`
	Blocklists Set[Blocklist] `json:"blocklists"`
}

// Op is a single object change that a backend stores or transfers.
type Op struct {
	Kind   string
	Action string // add, set, delete
	ID     string
	Object any
}

// Rules contains backend-specific limits.
type Rules struct {
	// WildcardCoversZone is set when a wildcard also answers for the zone name.
	WildcardCoversZone bool
	// UniformForwards requires one protocol per forwarded domain.
	UniformForwards bool
}

type changer struct {
	ds    *Dataset
	rules Rules
	ops   []Op
	// aliasOf remembers which aliases belonged to a name before the change.
	aliasOf map[string][]Alias
	touched map[string]bool
}

func newID() string { return uuid.NewString() }

// Apply changes ds and returns the resulting operations in a safe order.
func (ds *Dataset) Apply(ch Changes, rules Rules) ([]Op, error) {
	total := ch.Zones.size() + len(ch.Zones.Rename) + ch.Records.size() + ch.Aliases.size() + ch.Forwards.size() + ch.ACLs.size() + ch.Blocklists.size()
	if total == 0 {
		return nil, apperr.Bad("nothing_to_change")
	}
	if total > MaxBatch {
		return nil, apperr.Bad("too_many_changes").With("max", MaxBatch)
	}
	c := &changer{ds: ds, rules: rules, aliasOf: map[string][]Alias{}, touched: map[string]bool{}}
	for _, a := range ds.Aliases() {
		c.aliasOf[a.Target] = append(c.aliasOf[a.Target], a)
	}
	steps := []func() error{
		func() error { return c.zones(ch.Zones) },
		func() error { return c.records(ch.Records) },
		func() error { return c.aliases(ch.Aliases, ch.Records.size() > 0) },
		func() error { return c.zoneDeletes(ch.Zones.Delete) },
		func() error {
			return applySimple(c, KindForward, ds.Forwards, ch.Forwards, func(f *Forward) *string { return &f.ID }, (*Forward).normalize)
		},
		func() error {
			return applySimple(c, KindACL, ds.ACLs, ch.ACLs, func(a *ACL) *string { return &a.ID }, (*ACL).normalize)
		},
		func() error {
			return applySimple(c, KindBlocklist, ds.Blocklists, ch.Blocklists, func(b *Blocklist) *string { return &b.ID }, (*Blocklist).normalize)
		},
		c.checkNames,
		c.checkForwards,
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return nil, err
		}
	}
	return c.ops, nil
}

func (c *changer) emit(kind, action, id string, obj any) {
	c.ops = append(c.ops, Op{Kind: kind, Action: action, ID: id, Object: obj})
}

func applySimple[T any](c *changer, kind string, store map[string]*T, set Set[T], id func(*T) *string, normalize func(*T) error) error {
	for _, d := range set.Delete {
		if store[d] == nil {
			return apperr.NotFound("not_found")
		}
		delete(store, d)
		c.emit(kind, "delete", d, nil)
	}
	for _, v := range set.Update {
		if err := normalize(&v); err != nil {
			return err
		}
		if store[*id(&v)] == nil {
			return apperr.NotFound("not_found")
		}
		store[*id(&v)] = &v
		c.emit(kind, "set", *id(&v), &v)
	}
	for _, v := range set.Create {
		if err := normalize(&v); err != nil {
			return err
		}
		*id(&v) = newID()
		store[*id(&v)] = &v
		c.emit(kind, "add", *id(&v), &v)
	}
	return nil
}

func (c *changer) zones(ch ZoneChanges) error {
	for _, r := range ch.Rename {
		from, ok := NormalizeName(r.From)
		if !ok {
			return apperr.Bad("invalid_zone").On("name")
		}
		to, ok := NormalizeName(r.To)
		if !ok {
			return apperr.Bad("invalid_zone").On("name")
		}
		if from == to {
			continue
		}
		z := c.ds.Zones[from]
		if z == nil {
			z = &Zone{Name: from}
		} else {
			delete(c.ds.Zones, from)
			c.emit(KindZone, "delete", from, nil)
		}
		if c.ds.Zones[to] == nil {
			moved := *z
			moved.Name = to
			c.ds.Zones[to] = &moved
			c.emit(KindZone, "add", to, &moved)
		}
		for _, id := range sortedKeys(c.ds.Records) {
			if rec := c.ds.Records[id]; rec.Zone == from {
				n := *rec
				n.Zone = to
				c.putRecord("set", &n)
			}
		}
		for _, id := range sortedKeys(c.ds.Links) {
			if l := c.ds.Links[id]; l.Zone == from {
				n := *l
				n.Zone, n.Sync = to, nil
				c.ds.Links[id] = &n
				c.touched[n.Name()] = true
				c.emit(KindAlias, "set", id, &n)
			}
		}
	}
	for _, z := range ch.Update {
		if err := z.normalize(); err != nil {
			return err
		}
		action := "set"
		if c.ds.Zones[z.Name] == nil {
			action = "add"
		}
		c.ds.Zones[z.Name] = &z
		c.emit(KindZone, action, z.Name, &z)
	}
	for _, z := range ch.Create {
		if err := z.normalize(); err != nil {
			return err
		}
		if contains(c.ds.ZoneNames(), z.Name) {
			return apperr.Conflict("zone_exists").With("name", z.Name).On("name")
		}
		c.ds.Zones[z.Name] = &z
		c.emit(KindZone, "add", z.Name, &z)
	}
	return nil
}

func (c *changer) zoneDeletes(names []string) error {
	for _, raw := range names {
		name, ok := NormalizeName(raw)
		if !ok || !contains(c.ds.ZoneNames(), name) {
			return apperr.NotFound("not_found")
		}
		for _, id := range sortedKeys(c.ds.Links) {
			if c.ds.Links[id].Zone == name {
				c.dropLink(id, false)
			}
		}
		for _, id := range sortedKeys(c.ds.Records) {
			if c.ds.Records[id].Zone == name {
				c.dropRecord(id)
			}
		}
		if c.ds.Zones[name] != nil {
			delete(c.ds.Zones, name)
			c.emit(KindZone, "delete", name, nil)
		}
	}
	return nil
}

func (c *changer) putRecord(action string, r *Record) {
	r.Sync = nil
	c.ds.Records[r.ID] = r
	c.touched[r.Name()] = true
	c.emit(KindRecord, action, r.ID, r)
}

// dropLink removes a link. implied marks links that vanish together with
// their record, which external services do on their own.
func (c *changer) dropLink(id string, implied bool) {
	delete(c.ds.Links, id)
	action := "delete"
	if implied {
		action = "forget"
	}
	c.emit(KindAlias, action, id, nil)
}

func (c *changer) dropRecord(id string) {
	for _, l := range sortedKeys(c.ds.Links) {
		if c.ds.Links[l].RecordID == id {
			c.dropLink(l, true)
		}
	}
	delete(c.ds.Records, id)
	c.emit(KindRecord, "delete", id, nil)
}

func (c *changer) records(set Set[Record]) error {
	for _, id := range set.Delete {
		if c.ds.Records[id] == nil {
			return apperr.NotFound("not_found")
		}
		c.dropRecord(id)
	}
	renamed := map[string]string{}
	for _, r := range set.Update {
		old := c.ds.Records[r.ID]
		if old == nil {
			return apperr.NotFound("not_found")
		}
		if err := r.Normalize(); err != nil {
			return err
		}
		if !r.IsAddress() && old.IsAddress() {
			for _, l := range sortedKeys(c.ds.Links) {
				if c.ds.Links[l].RecordID == r.ID {
					c.dropLink(l, false)
				}
			}
		}
		if old.IsAddress() && old.Name() != r.Name() {
			renamed[old.Name()] = r.Name()
		}
		c.putRecord("set", &r)
	}
	for _, from := range sortedKeys(renamed) {
		if len(c.ds.addressRecords(from)) == 0 {
			c.aliasOf[renamed[from]] = append(c.aliasOf[renamed[from]], c.aliasOf[from]...)
		}
	}
	for _, r := range set.Create {
		if err := r.Normalize(); err != nil {
			return err
		}
		r.ID = newID()
		c.putRecord("add", &r)
		if !r.IsAddress() {
			continue
		}
		// Aliases follow their target: a new address of the target name is
		// published under all of its aliases as well.
		for _, a := range c.aliasOf[r.Name()] {
			c.addLink(a, r.ID)
		}
	}
	return nil
}

func (c *changer) addLink(a Alias, recordID string) {
	l := &Link{ID: newID(), Enabled: a.Enabled, Host: a.Host, Zone: a.Zone, RecordID: recordID, Description: a.Description}
	c.ds.Links[l.ID] = l
	c.touched[l.Name()] = true
	c.emit(KindAlias, "add", l.ID, l)
}

func (c *changer) aliases(set Set[Alias], recordsChanged bool) error {
	groups := c.ds.linkGroups()
	for _, id := range set.Delete {
		links := groups[id]
		if links == nil && !recordsChanged {
			return apperr.NotFound("not_found")
		}
		// Without links the alias has vanished together with its record.
		for _, l := range links {
			if c.ds.Links[l.ID] != nil {
				c.dropLink(l.ID, false)
			}
		}
	}
	for _, a := range set.Update {
		links := groups[a.ID]
		if links == nil {
			return apperr.NotFound("not_found")
		}
		if err := a.normalize(); err != nil {
			return err
		}
		targets := c.ds.addressRecords(a.Target)
		if len(targets) == 0 {
			return apperr.Bad("target_not_found").With("name", a.Target).On("target")
		}
		// Existing links are reused so that unchanged targets keep their identity.
		var spare []*Link
		byRecord := map[string]*Link{}
		for _, l := range links {
			if c.ds.Links[l.ID] == nil {
				continue
			}
			if slices.ContainsFunc(targets, func(r *Record) bool { return r.ID == l.RecordID }) && byRecord[l.RecordID] == nil {
				byRecord[l.RecordID] = l
			} else {
				spare = append(spare, l)
			}
		}
		for _, t := range targets {
			l := byRecord[t.ID]
			if l == nil && len(spare) > 0 {
				l, spare = spare[0], spare[1:]
			}
			if l == nil {
				c.addLink(a, t.ID)
				continue
			}
			n := &Link{ID: l.ID, Enabled: a.Enabled, Host: a.Host, Zone: a.Zone, RecordID: t.ID, Description: a.Description}
			c.ds.Links[l.ID] = n
			c.touched[n.Name()] = true
			c.emit(KindAlias, "set", l.ID, n)
		}
		for _, l := range spare {
			c.dropLink(l.ID, false)
		}
	}
	for _, a := range set.Create {
		if err := a.normalize(); err != nil {
			return err
		}
		targets := c.ds.addressRecords(a.Target)
		if len(targets) == 0 {
			return apperr.Bad("target_not_found").With("name", a.Target).On("target")
		}
		for _, l := range c.ds.Links {
			if l.Name() == JoinName(a.Host, a.Zone) {
				return apperr.Conflict("alias_exists").With("name", l.Name()).On("host")
			}
		}
		for _, t := range targets {
			c.addLink(a, t.ID)
		}
	}
	return nil
}

// checkNames verifies the names that were created or changed.
func (c *changer) checkNames() error {
	if len(c.touched) == 0 {
		return nil
	}
	seen := map[string]bool{}
	owners := map[string]bool{}
	for _, id := range sortedKeys(c.ds.Records) {
		r := c.ds.Records[id]
		owners[r.Name()] = true
		if !c.touched[r.Name()] {
			continue
		}
		key := r.Name() + "|" + r.Type + "|" + r.Value
		if seen[key] {
			return apperr.Conflict("record_exists").With("name", r.Name()).With("type", r.Type).With("value", r.Value).On("host")
		}
		seen[key] = true
		if c.rules.WildcardCoversZone && r.IsAddress() && (r.Host == "*" || r.Host == "") {
			for _, o := range c.ds.Records {
				if o.Zone == r.Zone && o.Type == r.Type && o.Host != r.Host && (o.Host == "*" || o.Host == "") && o.Value != r.Value && o.Enabled && r.Enabled {
					return apperr.Conflict("wildcard_covers_zone").With("name", r.Zone).On("host")
				}
			}
		}
	}
	for _, l := range c.ds.Links {
		if c.touched[l.Name()] && owners[l.Name()] {
			return apperr.Conflict("name_in_use").With("name", l.Name()).On("host")
		}
	}
	return nil
}

func (c *changer) checkForwards() error {
	if !c.rules.UniformForwards {
		return nil
	}
	protocol := map[string]bool{}
	for _, id := range sortedKeys(c.ds.Forwards) {
		f := c.ds.Forwards[id]
		if !f.Enabled {
			continue
		}
		if tls, ok := protocol[f.Domain]; ok && tls != f.TLS {
			return apperr.Conflict("mixed_forward_protocols").On("tls")
		}
		protocol[f.Domain] = f.TLS
	}
	return nil
}

func (ds *Dataset) addressRecords(name string) []*Record {
	var out []*Record
	for _, id := range sortedKeys(ds.Records) {
		if r := ds.Records[id]; r.IsAddress() && r.Name() == name {
			out = append(out, r)
		}
	}
	return out
}

func aliasID(name, target string) string { return name + "|" + target }

func (ds *Dataset) linkGroups() map[string][]*Link {
	groups := map[string][]*Link{}
	for _, id := range sortedKeys(ds.Links) {
		l := ds.Links[id]
		target := ""
		if r := ds.Records[l.RecordID]; r != nil {
			target = r.Name()
		}
		key := aliasID(l.Name(), target)
		groups[key] = append(groups[key], l)
	}
	return groups
}

// Aliases returns the links grouped by alias and target name.
func (ds *Dataset) Aliases() []Alias {
	out := []Alias{}
	for key, links := range ds.linkGroups() {
		first := links[0]
		a := Alias{ID: key, Host: first.Host, Zone: first.Zone, Description: first.Description, Types: []string{}, Values: []string{}, Sync: first.Sync}
		_, a.Target, _ = strings.Cut(key, "|")
		for _, l := range links {
			a.Enabled = a.Enabled || l.Enabled
			if r := ds.Records[l.RecordID]; r != nil {
				if !contains(a.Types, r.Type) {
					a.Types = append(a.Types, r.Type)
				}
				a.Values = append(a.Values, r.Value)
			}
			a.Sync = worse(a.Sync, l.Sync)
		}
		slices.Sort(a.Types)
		// IPv4 comes first, whatever order the links were read in.
		slices.SortFunc(a.Values, func(x, y string) int {
			if x6, y6 := strings.Contains(x, ":"), strings.Contains(y, ":"); x6 != y6 {
				if x6 {
					return 1
				}
				return -1
			}
			return cmp.Compare(x, y)
		})
		a.Complete = len(links) >= len(ds.addressRecords(a.Target))
		out = append(out, a)
	}
	slices.SortFunc(out, func(x, y Alias) int { return cmp.Compare(x.ID, y.ID) })
	return out
}

func worse(a, b *Sync) *Sync {
	rank := func(s *Sync) int {
		switch {
		case s == nil:
			return 0
		case s.State == "error":
			return 3
		case s.State == "pending":
			return 2
		}
		return 1
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// ZoneNames returns stored zones and all zones that result from names.
func (ds *Dataset) ZoneNames() []string {
	set := map[string]bool{}
	for n := range ds.Zones {
		set[n] = true
	}
	for _, r := range ds.Records {
		set[r.Zone] = true
	}
	for _, l := range ds.Links {
		if l.Zone != "" {
			set[l.Zone] = true
		}
	}
	return sortedKeys(set)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
