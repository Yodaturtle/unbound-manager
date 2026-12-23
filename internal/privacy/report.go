// Package privacy describes which kinds of data the application processes.
// The register is part of the code; periods and connections are read from the
// current settings.
package privacy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"unbound-dns-manager/internal/i18n"
)

const Schema = "privacy-report/1"

// Fixed terms of the report structure.
var (
	Types     = []string{"content", "accounts", "communication", "files", "logs", "sessions", "technical", "environment"}
	Origins   = []string{"self", "admin", "identity_provider", "import", "system", "external", "other"}
	Storages  = []string{"database", "files", "log_file", "stdout", "browser", "cookie", "memory", "external", "other"}
	Retention = []string{"period", "forever", "with_object", "session", "environment", "none"}
	Deletions = []string{"automatic", "anonymized", "with_object", "manual", "environment", "none"}
	Transfers = []string{"identity_provider", "mail_service", "external_api", "own_application", "payment", "other"}
	Locations = []string{"eu", "third_country", "operator", "unknown"}
	notices   = []string{"forever", "environment", "third_party", "third_country", "disabled", "special", "minors", "unclassified"}
	flagOrder = []string{"forever", "environment", "third_party", "third_country", "disabled", "special", "minors", "free_text", "identifier"}
)

type Field struct {
	Name  string   `json:"name"`
	Flags []string `json:"flags"`
}

type Term struct {
	Term string `json:"term"`
	Text string `json:"text"`
}

type Period struct {
	Kind     string  `json:"kind"`
	Value    *int    `json:"value"`
	Unit     *string `json:"unit"`
	From     string  `json:"from"`
	FromText string  `json:"from_text"`
	Setting  string  `json:"setting"`
	Text     string  `json:"text"`
}

type Transfer struct {
	Recipient string `json:"recipient"`
	Kind      string `json:"kind"`
	Data      string `json:"data"`
	Purpose   string `json:"purpose"`
	Location  string `json:"location"`
	Country   string `json:"country"`
	State     string `json:"state"`
}

type Category struct {
	ID        string     `json:"id"`
	Title     string     `json:"title"`
	Type      string     `json:"type"`
	State     string     `json:"state"`
	Persons   []string   `json:"persons"`
	Fields    []Field    `json:"fields"`
	Purpose   string     `json:"purpose"`
	Origin    []Term     `json:"origin"`
	Storage   []Term     `json:"storage"`
	Retention Period     `json:"retention"`
	Deletion  Term       `json:"deletion"`
	Access    []string   `json:"access"`
	Transfer  []Transfer `json:"transfer"`
	Flags     []string   `json:"flags"`
	Note      string     `json:"note"`
}

type Report struct {
	Schema       string              `json:"schema"`
	Application  string              `json:"application"`
	Kind         string              `json:"kind"`
	Version      string              `json:"version"`
	Installation string              `json:"installation"`
	Created      string              `json:"created"`
	Scope        string              `json:"scope"`
	Categories   []Category          `json:"categories"`
	Notices      map[string][]string `json:"notices"`
}

// State contains the live values of the installation.
type State struct {
	Product, Instance, Version, URL string

	ChangeDays, LoginDays, StatsDays, ServiceLogDays int
	SessionMaxHours, SessionIdleHours                int

	AuthLogFile       bool
	FirewallHost      string // empty when not configured
	FirewallActive    bool
	ResolverAvailable bool
	ResolverActive    bool
	Forwards          []string // servers that receive queries
	Recursive         bool

	Provider        string // display name, empty when not configured
	ProviderHost    string
	ProviderProfile string
	ProviderActive  bool
	Directory       bool
	DeleteOrphans   bool
	OrphanDays      int

	// Unclassified lists database columns without an entry in Columns.
	Unclassified []string
}

type builder struct {
	st   State
	cat  *i18n.Catalog
	lang string
}

func (b *builder) t(key string, args ...any) string { return b.cat.T(b.lang, "privacy."+key, args...) }

func (b *builder) terms(terms ...string) []Term {
	out := []Term{}
	for _, t := range terms {
		term, key, _ := strings.Cut(t, ":")
		x := Term{Term: term}
		if key != "" {
			x.Text = b.t("text." + key)
		}
		out = append(out, x)
	}
	return out
}

func (b *builder) fields(names ...string) []Field {
	out := []Field{}
	for _, n := range names {
		name, flags, _ := strings.Cut(n, ":")
		f := Field{Name: b.t("field." + name), Flags: []string{}}
		if flags != "" {
			f.Flags = strings.Split(flags, ",")
		}
		out = append(out, f)
	}
	return out
}

func (b *builder) list(prefix string, keys ...string) []string {
	out := []string{}
	for _, k := range keys {
		out = append(out, b.t(prefix+"."+k))
	}
	return out
}

func (b *builder) period(days int, from, setting string) Period {
	place := b.t("place." + setting)
	if days == 0 {
		return Period{Kind: "forever", Setting: place, Text: b.t("period.forever", "setting", place)}
	}
	unit := "days"
	return Period{Kind: "period", Value: &days, Unit: &unit, From: from, Setting: place, Text: b.t("period.days_"+from, "count", days, "setting", place)}
}

func (b *builder) kept(kind, text string) Period {
	return Period{Kind: kind, Text: b.t("period." + text)}
}

func (b *builder) cleanup(days int) Term {
	if days == 0 {
		return Term{Term: "none", Text: b.t("deletion.forever")}
	}
	return Term{Term: "automatic", Text: b.t("deletion.daily")}
}

func onOff(on bool) string {
	if on {
		return "active"
	}
	return "disabled"
}

// Build creates the report in the given language.
func Build(st State, cat *i18n.Catalog, lang string) *Report {
	b := &builder{st: st, cat: cat, lang: lang}
	application := st.Product
	if st.Instance != "" && st.Instance != st.Product {
		application += " (" + st.Instance + ")"
	}
	r := &Report{Schema: Schema, Application: application, Kind: "application", Version: st.Version, Installation: st.URL, Created: time.Now().Format(time.RFC3339), Scope: b.t("scope"),
		Notices: map[string][]string{}}
	r.Categories = b.categories()
	slices.SortStableFunc(r.Categories, func(a, z Category) int { return slices.Index(Types, a.Type) - slices.Index(Types, z.Type) })
	for _, n := range notices {
		r.Notices[n] = []string{}
	}
	for i := range r.Categories {
		c := &r.Categories[i]
		c.Title, c.Purpose = b.t("category."+c.ID+".title"), b.t("category."+c.ID+".purpose")
		if c.Transfer == nil {
			c.Transfer = []Transfer{}
		}
		c.Flags = flags(c)
		for _, f := range c.Flags {
			if _, ok := r.Notices[f]; ok {
				r.Notices[f] = append(r.Notices[f], c.ID)
			}
		}
	}
	r.Notices["unclassified"] = append(r.Notices["unclassified"], st.Unclassified...)
	return r
}

func flags(c *Category) []string {
	set := map[string]bool{
		"forever":     c.Retention.Kind == "forever" || c.Deletion.Term == "none",
		"environment": c.Retention.Kind == "environment" || c.Deletion.Term == "environment",
		"disabled":    c.State == "disabled",
	}
	for _, t := range c.Transfer {
		if t.State == "active" {
			set["third_party"] = set["third_party"] || t.Kind != "own_application" && t.Location != "operator"
			set["third_country"] = set["third_country"] || t.Location == "third_country"
		}
	}
	for _, f := range c.Fields {
		for _, x := range f.Flags {
			set[x] = true
		}
	}
	out := []string{}
	for _, f := range flagOrder {
		if set[f] {
			out = append(out, f)
		}
	}
	return out
}

func (b *builder) categories() []Category {
	st := b.st
	provider := func(data, purpose string) []Transfer {
		if st.Provider == "" {
			return nil
		}
		location := "unknown"
		return []Transfer{{Recipient: st.Provider + " (" + st.ProviderHost + ")", Kind: "identity_provider", Data: b.t("transfer." + data), Purpose: b.t("transfer." + purpose), Location: location, State: onOff(st.ProviderActive)}}
	}
	firewall := func(data, purpose string) []Transfer {
		if st.FirewallHost == "" {
			return nil
		}
		return []Transfer{{Recipient: "OPNsense (" + st.FirewallHost + ")", Kind: "own_application", Data: b.t("transfer." + data), Purpose: b.t("transfer." + purpose), Location: "operator", State: onOff(st.FirewallActive)}}
	}
	accountsKept, accountsDeleted := b.kept("with_object", "account"), Term{Term: "manual", Text: b.t("deletion.account")}
	if st.DeleteOrphans && st.ProviderActive {
		accountsDeleted.Text = b.t("deletion.account_orphans", "count", st.OrphanDays)
	}
	sessionPeriod := Period{Kind: "period", Value: &st.SessionMaxHours, Unit: ptr("hours"), From: "created", Setting: b.t("place.session"),
		Text: b.t("period.session", "count", st.SessionMaxHours, "idle", st.SessionIdleHours, "setting", b.t("place.session"))}
	list := []Category{
		{ID: "dns_entries", Type: "content", State: "active", Persons: b.list("person", "device_users"),
			Fields: b.fields("host_name:identifier", "ip_address:identifier", "alias", "zone", "record_value:free_text", "description:free_text", "template_name:free_text", "networks:identifier"),
			Origin: b.terms("admin", "external:firewall", "import:previous_version"), Storage: b.terms("database", "files:resolver_config"),
			Retention: b.kept("with_object", "entry"), Deletion: Term{Term: "manual", Text: b.t("deletion.entry")},
			Access: b.list("access", "viewer", "editor", "admin", "operator"), Transfer: firewall("dns_entries", "manage_firewall")},
		{ID: "user_accounts", Type: "accounts", State: "active", Persons: b.list("person", "users"),
			Fields: b.fields("username:identifier", "display_name", "email", "password_hash", "role", "language", "created", "last_login", "provider_subject:identifier", "provider_link", "access_state"),
			Origin: b.terms("self:setup", "admin", "identity_provider", "import:previous_version"), Storage: b.terms("database"),
			Retention: accountsKept, Deletion: accountsDeleted, Access: b.list("access", "own", "admin", "operator"), Transfer: provider("login_request", "login")},
	}
	if st.Provider != "" {
		list = append(list, Category{ID: "directory_accounts", Type: "accounts", State: onOff(st.Directory && st.ProviderActive), Persons: b.list("person", "directory_members"),
			Fields: b.fields("username:identifier", "display_name", "email", "provider_subject:identifier", "groups_roles"), Origin: b.terms("identity_provider"), Storage: b.terms("memory"),
			Retention: b.kept("none", "display"), Deletion: Term{Term: "automatic", Text: b.t("deletion.display")}, Access: b.list("access", "admin")})
	}
	list = append(list,
		Category{ID: "change_log", Type: "logs", State: "active", Persons: b.list("person", "users"),
			Fields: b.fields("username:identifier", "ip_address:identifier", "time", "action", "changed_object:free_text"), Origin: b.terms("system"), Storage: b.terms("database"),
			Retention: b.period(st.ChangeDays, "created", "changes"), Deletion: b.cleanup(st.ChangeDays), Access: b.list("access", "admin", "operator")},
		Category{ID: "login_log", Type: "logs", State: "active", Persons: b.list("person", "users", "login_attempts"),
			Fields: b.fields("username:identifier", "ip_address:identifier", "time", "login_result"), Origin: b.terms("self:login_input", "system"), Storage: b.terms("database"),
			Retention: b.period(st.LoginDays, "created", "logins"), Deletion: b.cleanup(st.LoginDays), Access: b.list("access", "admin", "operator")},
		Category{ID: "login_file", Type: "logs", State: onOff(st.AuthLogFile), Persons: b.list("person", "users", "login_attempts"),
			Fields: b.fields("username:identifier", "ip_address:identifier", "time", "login_result"), Origin: b.terms("self:login_input", "system"), Storage: b.terms("log_file:auth_log"),
			Retention: b.kept("environment", "environment"), Deletion: Term{Term: "environment", Text: b.t("deletion.log_rotation")}, Access: b.list("access", "operator")},
		Category{ID: "application_log", Type: "logs", State: "active", Persons: b.list("person", "users"),
			Fields: b.fields("ip_address:identifier", "time", "request_path", "technical_message"), Origin: b.terms("system"), Storage: b.terms("memory"),
			Retention: b.kept("session", "memory"), Deletion: Term{Term: "automatic", Text: b.t("deletion.memory")}, Access: b.list("access", "admin")},
	)
	if st.ResolverAvailable {
		list = append(list, Category{ID: "service_log", Type: "logs", State: "active", Persons: b.list("person", "device_users"),
			Fields: b.fields("queried_name:identifier", "time", "technical_message"), Origin: b.terms("system"), Storage: b.terms("log_file:service_log"),
			Retention: b.period(st.ServiceLogDays, "created", "service_log"), Deletion: b.cleanup(st.ServiceLogDays), Access: b.list("access", "admin", "operator")})
	}
	list = append(list,
		Category{ID: "sessions", Type: "sessions", State: "active", Persons: b.list("person", "users"),
			Fields: b.fields("session_token:identifier", "account_link", "provider_token:identifier", "time"), Origin: b.terms("system", "identity_provider"), Storage: b.terms("database", "cookie:session_cookie"),
			Retention: sessionPeriod, Deletion: Term{Term: "automatic", Text: b.t("deletion.session")}, Access: b.list("access", "operator"), Transfer: provider("logout_request", "logout")},
		Category{ID: "browser_settings", Type: "sessions", State: "active", Persons: b.list("person", "users"),
			Fields: b.fields("appearance", "language", "table_views"), Origin: b.terms("self"), Storage: b.terms("browser"),
			Retention: b.kept("forever", "browser"), Deletion: Term{Term: "manual", Text: b.t("deletion.browser")}, Access: b.list("access", "own")},
	)
	if st.ResolverAvailable {
		var to []Transfer
		if st.Recursive {
			to = append(to, Transfer{Recipient: b.t("transfer.name_servers"), Kind: "other", Data: b.t("transfer.query"), Purpose: b.t("transfer.resolve"), Location: "unknown", State: onOff(st.ResolverActive)})
		}
		for _, f := range st.Forwards {
			to = append(to, Transfer{Recipient: f, Kind: "other", Data: b.t("transfer.query"), Purpose: b.t("transfer.resolve"), Location: "unknown", State: onOff(st.ResolverActive)})
		}
		list = append(list, Category{ID: "dns_queries", Type: "technical", State: onOff(st.ResolverActive), Persons: b.list("person", "device_users"),
			Fields: b.fields("ip_address:identifier", "queried_name"), Origin: b.terms("external:devices"), Storage: b.terms("memory:cache"),
			Retention: b.kept("none", "queries"), Deletion: Term{Term: "automatic", Text: b.t("deletion.cache")}, Access: b.list("access", "admin", "operator"), Transfer: to})
	}
	if st.FirewallHost != "" {
		list = append(list,
			Category{ID: "firewall_queries", Type: "technical", State: onOff(st.FirewallActive), Persons: b.list("person", "device_users"),
				Fields: b.fields("ip_address:identifier", "queried_name", "time", "query_result"), Origin: b.terms("external:firewall"), Storage: b.terms("external:firewall_data"),
				Retention: b.kept("none", "display"), Deletion: Term{Term: "automatic", Text: b.t("deletion.display")}, Access: b.list("access", "admin")},
			Category{ID: "firewall_leases", Type: "technical", State: onOff(st.FirewallActive), Persons: b.list("person", "device_users"),
				Fields: b.fields("host_name:identifier", "ip_address:identifier"), Origin: b.terms("external:firewall"), Storage: b.terms("external:firewall_data"),
				Retention: b.kept("none", "display"), Deletion: Term{Term: "automatic", Text: b.t("deletion.display")}, Access: b.list("access", "viewer", "editor", "admin")},
			Category{ID: "transfer_queue", Type: "technical", State: onOff(st.FirewallActive), Persons: b.list("person", "users", "device_users"),
				Fields: b.fields("username:identifier", "changed_object:free_text", "time"), Origin: b.terms("system"), Storage: b.terms("database"),
				Retention: b.kept("session", "queue"), Deletion: Term{Term: "automatic", Text: b.t("deletion.queue")}, Access: b.list("access", "viewer", "editor", "admin", "operator")})
	}
	return append(list,
		Category{ID: "container_log", Type: "environment", State: "active", Persons: b.list("person", "users", "device_users"),
			Fields: b.fields("ip_address:identifier", "time", "request_path", "technical_message"), Origin: b.terms("system"), Storage: b.terms("stdout"),
			Retention: b.kept("environment", "environment"), Deletion: Term{Term: "environment", Text: b.t("deletion.container")}, Access: b.list("access", "operator")},
		Category{ID: "surroundings", Type: "environment", State: "active", Persons: b.list("person", "users"),
			Fields: b.fields("ip_address:identifier", "user_agent:identifier", "request_path", "backup_content"), Origin: b.terms("system"), Storage: b.terms("other:surroundings"),
			Retention: b.kept("environment", "environment"), Deletion: Term{Term: "environment", Text: b.t("deletion.surroundings")}, Access: b.list("access", "operator")},
	)
}

func ptr[T any](v T) *T { return &v }

// Columns assigns every database column to a category. "-" marks data without
// a relation to a person.
var Columns = map[string]map[string]string{
	"schema_migrations":    {"*": "-"},
	"settings":             {"*": "-"},
	"users":                {"*": "user_accounts"},
	"identity_providers":   {"*": "-"},
	"identities":           {"*": "user_accounts"},
	"directory_entries":    {"*": "-"},
	"role_mappings":        {"*": "-"},
	"sessions":             {"*": "sessions"},
	"audit_events":         {"*": "change_log"},
	"objects":              {"*": "dns_entries"},
	"sync_queue":           {"*": "transfer_queue"},
	"templates":            {"*": "dns_entries"},
	"trusted_certificates": {"*": "-"},
	"blocklist_sources":    {"*": "-"},
	"resolver_stats":       {"*": "-"},
}

// Markdown renders the report with the same content as the user interface.
func Markdown(r *Report, cat *i18n.Catalog, lang string) string {
	b := &builder{cat: cat, lang: lang}
	var out strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&out, format+"\n", args...) }
	flagNames := func(l []string) string { return strings.Join(b.list("flag", l...), ", ") }
	created := r.Created
	if t, err := time.Parse(time.RFC3339, r.Created); err == nil {
		created = t.Format(b.t("time_format")) + " " + time.Now().Format("MST")
	}
	line("# %s\n", b.t("title"))
	for _, h := range [][2]string{{"application", r.Application}, {"kind", b.t("kind." + r.Kind)}, {"version", r.Version}, {"installation", r.Installation}, {"created", created}, {"schema", r.Schema}} {
		line("- **%s:** %s", b.t("head."+h[0]), h[1])
	}
	line("\n## %s\n\n%s", b.t("head.scope"), r.Scope)
	last := ""
	titles := map[string]string{}
	termList := func(prefix string, l []Term) string {
		var parts []string
		for _, t := range l {
			s := b.t(prefix + "." + t.Term)
			if t.Text != "" {
				s += " – " + t.Text
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, ", ")
	}
	for _, c := range r.Categories {
		titles[c.ID] = c.Title
		if c.Type != last {
			last = c.Type
			line("\n## %s", b.t("type."+c.Type))
		}
		line("\n### %s\n", c.Title)
		var fields, transfers []string
		for _, f := range c.Fields {
			s := f.Name
			if len(f.Flags) > 0 {
				s += " (" + flagNames(f.Flags) + ")"
			}
			fields = append(fields, s)
		}
		for _, t := range c.Transfer {
			place := b.t("location." + t.Location)
			if t.Country != "" {
				place += ": " + t.Country
			}
			s := fmt.Sprintf("%s (%s, %s): %s – %s", t.Recipient, b.t("transfer_kind."+t.Kind), place, t.Data, t.Purpose)
			if t.State == "disabled" {
				s += " (" + b.t("switched_off") + ")"
			}
			transfers = append(transfers, s)
		}
		if len(transfers) == 0 {
			transfers = []string{b.t("none")}
		}
		if len(c.Flags) > 0 {
			line("- **%s:** %s", b.t("part.flags"), flagNames(c.Flags))
		}
		for _, p := range [][2]string{{"persons", strings.Join(c.Persons, ", ")}, {"fields", strings.Join(fields, "; ")}, {"purpose", c.Purpose}, {"origin", termList("origin", c.Origin)},
			{"storage", termList("storage", c.Storage)}, {"retention", c.Retention.Text}, {"deletion", termList("deletion_term", []Term{c.Deletion})}, {"access", strings.Join(c.Access, ", ")}, {"transfer", strings.Join(transfers, "; ")}} {
			line("- **%s:** %s", b.t("part."+p[0]), p[1])
		}
		if c.Note != "" {
			line("- **%s:** %s", b.t("part.note"), c.Note)
		}
	}
	line("\n## %s\n", b.t("notices"))
	any := false
	for _, n := range notices {
		var names []string
		for _, id := range r.Notices[n] {
			if titles[id] != "" {
				names = append(names, titles[id])
			} else {
				names = append(names, id)
			}
		}
		if len(names) > 0 {
			any = true
			line("- **%s:** %s", b.t("flag."+n), strings.Join(names, ", "))
		}
	}
	if !any {
		line("%s", b.t("none"))
	}
	return out.String()
}

// JSON is the machine-readable form.
func (r *Report) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }
