// Package dnsmodel holds the resolver objects shared by all backends and the
// rules for changing them.
package dnsmodel

import (
	"strings"
)

// Kinds of stored objects.
const (
	KindZone      = "zone"
	KindRecord    = "record"
	KindAlias     = "alias"
	KindForward   = "forward"
	KindACL       = "acl"
	KindBlocklist = "blocklist"
)

// RemoteKinds lists the kinds that exist in an external service. Zones are a
// grouping that only this application knows.
var RemoteKinds = []string{KindRecord, KindAlias, KindForward, KindACL, KindBlocklist}

// Sync describes the transfer state of an object to an external service.
type Sync struct {
	State string `json:"state"` // synced, pending, error
	Error string `json:"error,omitempty"`
}

type Record struct {
	ID          string `json:"id"`
	Enabled     bool   `json:"enabled"`
	Host        string `json:"host"` // empty for the zone itself, "*" for the wildcard
	Zone        string `json:"zone"`
	Type        string `json:"type"`
	Value       string `json:"value"`
	Priority    int    `json:"priority"`
	TTL         *int   `json:"ttl"`
	PTR         bool   `json:"ptr"`
	Description string `json:"description"`
	Sync        *Sync  `json:"sync,omitempty"`
}

func (r *Record) IsAddress() bool { return r.Type == "A" || r.Type == "AAAA" }
func (r *Record) Name() string    { return JoinName(r.Host, r.Zone) }

// Link connects an additional name to exactly one record.
type Link struct {
	ID          string `json:"id"`
	Enabled     bool   `json:"enabled"`
	Host        string `json:"host"`
	Zone        string `json:"zone"`
	RecordID    string `json:"recordId"`
	Description string `json:"description"`
	Sync        *Sync  `json:"sync,omitempty"`
}

func (l *Link) Name() string { return JoinName(l.Host, l.Zone) }

// Alias is an additional name for a target name. It bundles the links to all
// records of the target.
type Alias struct {
	ID          string   `json:"id"`
	Enabled     bool     `json:"enabled"`
	Host        string   `json:"host"`
	Zone        string   `json:"zone"`
	Target      string   `json:"target"`
	Description string   `json:"description"`
	Types       []string `json:"types"`
	Values      []string `json:"values"`
	Complete    bool     `json:"complete"`
	Sync        *Sync    `json:"sync,omitempty"`
}

// Zone stores the properties of a name group. A zone may exist without records.
type Zone struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	DefaultTTL  *int   `json:"defaultTtl"`
	// Exclusive answers unknown names of the zone with NXDOMAIN instead of
	// resolving them. Only the bundled resolver supports it.
	Exclusive bool `json:"exclusive"`
}

type Forward struct {
	ID          string `json:"id"`
	Enabled     bool   `json:"enabled"`
	Domain      string `json:"domain"` // empty for all domains
	TLS         bool   `json:"tls"`
	Server      string `json:"server"`
	Port        int    `json:"port"`
	TLSName     string `json:"tlsName"`
	First       bool   `json:"first"`
	TCP         bool   `json:"tcp"`
	Insecure    bool   `json:"insecure"`
	Description string `json:"description"`
	Sync        *Sync  `json:"sync,omitempty"`
}

type ACL struct {
	ID          string   `json:"id"`
	Enabled     bool     `json:"enabled"`
	Name        string   `json:"name"`
	Action      string   `json:"action"`
	Networks    []string `json:"networks"`
	Description string   `json:"description"`
	Sync        *Sync    `json:"sync,omitempty"`
}

// Blocklist combines downloaded lists with individual domains.
type Blocklist struct {
	ID        string   `json:"id"`
	Enabled   bool     `json:"enabled"`
	Name      string   `json:"name"`
	Providers []string `json:"providers"` // list identifiers known to the external service
	URLs      []string `json:"urls"`
	Allow     []string `json:"allow"`
	Block     []string `json:"block"`
	Wildcards []string `json:"wildcards"`
	Networks  []string `json:"networks"`
	NXDomain  bool     `json:"nxdomain"`
	Address   string   `json:"address"`
	Sync      *Sync    `json:"sync,omitempty"`
}

// Dataset is the complete state of one backend.
type Dataset struct {
	Zones      map[string]*Zone
	Records    map[string]*Record
	Links      map[string]*Link
	Forwards   map[string]*Forward
	ACLs       map[string]*ACL
	Blocklists map[string]*Blocklist
}

func NewDataset() *Dataset {
	return &Dataset{
		Zones: map[string]*Zone{}, Records: map[string]*Record{}, Links: map[string]*Link{},
		Forwards: map[string]*Forward{}, ACLs: map[string]*ACL{}, Blocklists: map[string]*Blocklist{},
	}
}

// JoinName builds the full name of a host inside a zone.
func JoinName(host, zone string) string {
	switch {
	case host == "":
		return zone
	case zone == "":
		return host
	}
	return host + "." + zone
}

// SplitName assigns a full name to the longest matching zone. Without a match
// the first label becomes the host.
func SplitName(name string, zones []string) (host, zone string) {
	for _, z := range zones {
		if (name == z || strings.HasSuffix(name, "."+z)) && len(z) > len(zone) {
			zone = z
		}
	}
	if zone != "" {
		return strings.TrimSuffix(strings.TrimSuffix(name, zone), "."), zone
	}
	host, zone, _ = strings.Cut(name, ".")
	if zone == "" {
		return "", name
	}
	return host, zone
}
