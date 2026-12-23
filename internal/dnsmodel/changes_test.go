package dnsmodel

import (
	"slices"
	"testing"

	"unbound-dns-manager/internal/apperr"
)

func apply(t *testing.T, ds *Dataset, ch Changes) []Op {
	t.Helper()
	ops, err := ds.Apply(ch, Rules{WildcardCoversZone: true, UniformForwards: true})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	return ops
}

func wantCode(t *testing.T, ds *Dataset, ch Changes, code string) {
	t.Helper()
	_, err := ds.Apply(ch, Rules{WildcardCoversZone: true, UniformForwards: true})
	if got := apperr.CodeOf(err); err == nil || got != code {
		t.Fatalf("want error %q, got %v", code, err)
	}
}

func rec(host, zone, typ, value string) Record {
	return Record{Enabled: true, Host: host, Zone: zone, Type: typ, Value: value}
}

func create(r ...Record) Changes { return Changes{Records: Set[Record]{Create: r}} }

func (ds *Dataset) byName(name, typ string) *Record {
	for _, r := range ds.Records {
		if r.Name() == name && r.Type == typ {
			return r
		}
	}
	return nil
}

func TestRecordNormalization(t *testing.T) {
	ds := NewDataset()
	apply(t, ds, create(rec("NAS", "Home.Example.", "a", " 192.0.2.10 "), rec("@", "home.example", "AAAA", "2001:DB8:0:0::10"), rec("müller", "home.example", "A", "192.0.2.11")))
	if ds.byName("nas.home.example", "A") == nil || ds.byName("xn--mller-kva.home.example", "A") == nil {
		t.Fatal("names are not normalized")
	}
	if r := ds.byName("home.example", "AAAA"); r == nil || r.Value != "2001:db8::10" {
		t.Fatal("IPv6 address is not canonical")
	}
}

func TestInvalidRecords(t *testing.T) {
	bad := -1
	for code, r := range map[string]Record{
		"invalid_ipv4":     rec("a", "example.com", "A", "2001:db8::1"),
		"invalid_ipv6":     rec("a", "example.com", "AAAA", "192.0.2.1"),
		"invalid_host":     rec("a b", "example.com", "A", "192.0.2.1"),
		"invalid_zone":     rec("a", "exa mple", "A", "192.0.2.1"),
		"invalid_txt":      rec("a", "example.com", "TXT", "line\nbreak"),
		"invalid_type":     rec("a", "example.com", "NS", "x"),
		"invalid_target":   rec("a", "example.com", "MX", "-bad-"),
		"invalid_priority": {Zone: "example.com", Type: "MX", Value: "mail.example.com", Priority: 70000},
		"invalid_ttl":      {Zone: "example.com", Type: "A", Value: "192.0.2.1", TTL: &bad},
	} {
		wantCode(t, NewDataset(), create(r), code)
	}
}

func TestAliasesFollowTheirTarget(t *testing.T) {
	ds := NewDataset()
	apply(t, ds, create(rec("nas", "home.example", "A", "192.0.2.10")))
	apply(t, ds, Changes{Aliases: Set[Alias]{Create: []Alias{{Enabled: true, Host: "files", Zone: "home.example", Target: "nas.home.example"}}}})
	apply(t, ds, create(rec("nas", "home.example", "AAAA", "2001:db8::10")))
	a := ds.Aliases()
	if len(a) != 1 || !a[0].Complete || !slices.Equal(a[0].Types, []string{"A", "AAAA"}) {
		t.Fatalf("alias does not cover the new address: %+v", a)
	}
	for _, typ := range []string{"A", "AAAA"} {
		r := *ds.byName("nas.home.example", typ)
		r.Host = "storage"
		apply(t, ds, Changes{Records: Set[Record]{Update: []Record{r}}})
	}
	if a = ds.Aliases(); len(a) != 1 || a[0].Target != "storage.home.example" {
		t.Fatalf("alias lost its renamed target: %+v", a)
	}
	ops := apply(t, ds, Changes{Records: Set[Record]{Delete: []string{ds.byName("storage.home.example", "A").ID, ds.byName("storage.home.example", "AAAA").ID}}})
	if len(ds.Links) != 0 || ops[0].Action != "forget" {
		t.Fatal("aliases of a deleted target remain")
	}
}

func TestAliasUpdateKeepsLinks(t *testing.T) {
	ds := NewDataset()
	apply(t, ds, create(rec("a", "example.com", "A", "192.0.2.1"), rec("a", "example.com", "AAAA", "2001:db8::1"), rec("b", "example.com", "A", "192.0.2.2")))
	apply(t, ds, Changes{Aliases: Set[Alias]{Create: []Alias{{Enabled: true, Host: "www", Zone: "example.com", Target: "a.example.com"}}}})
	al := ds.Aliases()[0]
	al.Target = "b.example.com"
	ops := apply(t, ds, Changes{Aliases: Set[Alias]{Update: []Alias{al}}})
	if len(ops) != 2 || ops[0].Action != "set" || ops[1].Action != "delete" || len(ds.Links) != 1 {
		t.Fatalf("unexpected operations %+v", ops)
	}
	wantCode(t, ds, Changes{Aliases: Set[Alias]{Create: []Alias{{Host: "www", Zone: "example.com", Target: "a.example.com"}}}}, "alias_exists")
	wantCode(t, ds, Changes{Aliases: Set[Alias]{Create: []Alias{{Host: "x", Zone: "example.com", Target: "missing.example.com"}}}}, "target_not_found")
	wantCode(t, ds, Changes{Aliases: Set[Alias]{Create: []Alias{{Host: "b", Zone: "example.com", Target: "a.example.com"}}}}, "name_in_use")
}

func TestZones(t *testing.T) {
	ds := NewDataset()
	apply(t, ds, Changes{Zones: ZoneChanges{Set: Set[Zone]{Create: []Zone{{Name: "empty.example", Description: "x"}}}}})
	apply(t, ds, create(rec("a", "old.example", "A", "192.0.2.1")))
	apply(t, ds, Changes{Aliases: Set[Alias]{Create: []Alias{{Host: "b", Zone: "old.example", Target: "a.old.example"}}}})
	wantCode(t, ds, Changes{Zones: ZoneChanges{Set: Set[Zone]{Create: []Zone{{Name: "old.example"}}}}}, "zone_exists")
	apply(t, ds, Changes{Zones: ZoneChanges{Rename: []Rename{{From: "old.example", To: "new.example"}}}})
	if got := ds.ZoneNames(); !slices.Equal(got, []string{"empty.example", "new.example"}) {
		t.Fatalf("zones after rename: %v", got)
	}
	if a := ds.Aliases()[0]; a.Zone != "new.example" || a.Target != "a.new.example" {
		t.Fatalf("alias after rename: %+v", a)
	}
	apply(t, ds, Changes{Zones: ZoneChanges{Set: Set[Zone]{Delete: []string{"new.example"}}}})
	if len(ds.Records)+len(ds.Links) != 0 {
		t.Fatal("zone content remains")
	}
}

func TestConflicts(t *testing.T) {
	ds := NewDataset()
	apply(t, ds, create(rec("a", "example.com", "A", "192.0.2.1"), rec("", "example.com", "A", "192.0.2.9")))
	wantCode(t, ds, create(rec("a", "example.com", "A", "192.0.2.1")), "record_exists")
	ds = NewDataset()
	apply(t, ds, create(rec("", "example.com", "A", "192.0.2.9")))
	wantCode(t, ds, create(rec("*", "example.com", "A", "192.0.2.10")), "wildcard_covers_zone")
	wantCode(t, NewDataset(), Changes{Forwards: Set[Forward]{Create: []Forward{{Enabled: true, Server: "192.0.2.1"}, {Enabled: true, Server: "192.0.2.2", TLS: true}}}}, "mixed_forward_protocols")
	wantCode(t, NewDataset(), Changes{}, "nothing_to_change")
}

func TestSplitName(t *testing.T) {
	zones := []string{"example.com", "lab.example.com"}
	for name, want := range map[string][2]string{
		"a.lab.example.com": {"a", "lab.example.com"}, "example.com": {"", "example.com"}, "x.y.other.example": {"x", "y.other.example"},
	} {
		if h, z := SplitName(name, zones); h != want[0] || z != want[1] {
			t.Errorf("%s: %q %q", name, h, z)
		}
	}
}

// TestCombinedChange covers the dialog that edits a name with all its values.
func TestCombinedChange(t *testing.T) {
	ds := NewDataset()
	apply(t, ds, Changes{Records: Set[Record]{Create: []Record{rec("a", "example.com", "A", "192.0.2.1")}},
		Aliases: Set[Alias]{Create: []Alias{{Enabled: true, Host: "b", Zone: "example.com", Target: "a.example.com"}, {Enabled: true, Host: "c", Zone: "example.com", Target: "a.example.com"}}}})
	r := *ds.byName("a.example.com", "A")
	r.Host = "z"
	// Rename, add an address, remove one alias and add another in one step.
	apply(t, ds, Changes{Records: Set[Record]{Update: []Record{r}, Create: []Record{rec("z", "example.com", "AAAA", "2001:db8::1")}},
		Aliases: Set[Alias]{Delete: []string{"b.example.com|z.example.com"}, Create: []Alias{{Enabled: true, Host: "d", Zone: "example.com", Target: "z.example.com"}}}})
	var names []string
	for _, a := range ds.Aliases() {
		names = append(names, a.Host)
		if a.Target != "z.example.com" || !a.Complete {
			t.Errorf("alias %+v", a)
		}
	}
	if !slices.Equal(names, []string{"c", "d"}) {
		t.Errorf("aliases: %v", names)
	}
	// The only address changes its family.
	del := []string{ds.byName("z.example.com", "A").ID, ds.byName("z.example.com", "AAAA").ID}
	apply(t, ds, Changes{Records: Set[Record]{Delete: del, Create: []Record{rec("z", "example.com", "AAAA", "2001:db8::2")}}, Aliases: Set[Alias]{Delete: []string{"c.example.com|z.example.com"}}})
	if a := ds.Aliases(); len(a) != 1 || a[0].Host != "d" || a[0].Values[0] != "2001:db8::2" {
		t.Errorf("aliases after the change of the family: %+v", a)
	}
}
