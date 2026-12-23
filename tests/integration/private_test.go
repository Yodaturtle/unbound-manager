package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/netguard"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/store"
)

type checkResult struct {
	Steps []struct {
		Key   string        `json:"key"`
		Error *apperr.Error `json:"error"`
	} `json:"steps"`
}

func (c checkResult) code() string {
	if len(c.Steps) == 0 || c.Steps[0].Error == nil {
		return ""
	}
	return c.Steps[0].Error.Code
}

func TestPrivateTargets(t *testing.T) {
	own := ownAddress(t)
	if (netguard.Policy{}).Check("", own) == nil {
		t.Skip("the test machine has no private address")
	}
	a := startApp(t, "")
	admin := newBrowser(t, a.url)
	admin.must("POST", "/setup", obj{"username": "root", "password": "correct horse battery"}, nil)
	// Nothing listens on this port, so a permitted connection is refused.
	target := "https://" + own.String() + ":9"

	connection := func(private bool) string {
		admin.must("PUT", "/settings/connection", obj{"url": target, "key": "key", "secret": "secret", "timeout": 5, "private": private}, nil)
		var r checkResult
		admin.must("POST", "/backend/check", obj{"target": "opnsense", "transfer": ""}, &r)
		return r.code()
	}
	certificate := func(address string) string {
		var f failure
		admin.call("POST", "/certificates/fetch", obj{"url": address}, &f)
		return f.Error.Code
	}
	if c := connection(false); c != "target_private" {
		t.Errorf("firewall without permission: %s", c)
	}
	if c := certificate(target); c != "target_private" {
		t.Errorf("certificate without permission: %s", c)
	}
	if c := connection(true); c != "opnsense_unreachable" {
		t.Errorf("firewall with permission: %s", c)
	}
	if c := certificate(target); c != "server_unreachable" {
		t.Errorf("certificate with permission: %s", c)
	}
	if c := certificate("https://10.255.255.1"); c != "target_private" {
		t.Errorf("certificate of another host: %s", c)
	}

	provider := func(private bool) string {
		p := obj{"profile": "generic", "issuerUrl": target, "clientId": "app", "private": private}
		admin.must("PUT", "/settings/identity", obj{"provider": p, "secret": "secret", "maxSessionHours": 12}, nil)
		var v struct {
			Provider struct {
				State checkResult `json:"state"`
			} `json:"provider"`
		}
		admin.must("POST", "/identity/check", obj{}, &v)
		for _, s := range v.Provider.State.Steps {
			if s.Key == "discovery" && s.Error != nil {
				return s.Error.Code
			}
		}
		return ""
	}
	if c := provider(false); c != "target_private" {
		t.Errorf("provider without permission: %s", c)
	}
	if c := provider(true); c != "provider_unreachable" {
		t.Errorf("provider with permission: %s", c)
	}
}

// Connections of an earlier release keep working after the update.
func TestPrivateTargetsAfterUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "application.db")
	open := func() *store.DB {
		db, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	db := open()
	for _, q := range []string{
		`DELETE FROM schema_migrations WHERE version = 2`,
		`INSERT INTO settings (key, value, encrypted, updated_at) VALUES ('opnsense.url', 'https://firewall.example.com', 0, '')`,
		`INSERT INTO identity_providers (config) VALUES ('{"profile":"keycloak","serverUrl":"https://id.example.com"}')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	db = open()
	defer func() { _ = db.Close() }()
	var private, config string
	if err := db.QueryRow(`SELECT value FROM settings WHERE key = ?`, settings.OPNsensePrivate).Scan(&private); err != nil || private != "true" {
		t.Errorf("firewall: %q %v", private, err)
	}
	if err := db.QueryRow(`SELECT config FROM identity_providers`).Scan(&config); err != nil || !strings.Contains(config, `"private":true`) {
		t.Errorf("provider: %s %v", config, err)
	}
}
