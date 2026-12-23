// Package legacy takes over the data of releases before 0.5.
package legacy

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"

	"unbound-dns-manager/internal/opnsense"
	"unbound-dns-manager/internal/secretbox"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/store"
	"unbound-dns-manager/internal/trust"
)

const fileName = "unbound-manager.db"

func copyFile(from, to string) error {
	src, err := os.Open(from) // #nosec G304 -- fixed name in a configured directory
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	dst, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600) // #nosec G304 -- temporary directory
	if err == nil {
		_, err = io.Copy(dst, src)
		err = errors.Join(err, dst.Close())
	}
	return errors.Join(err, src.Close())
}

// Import copies accounts, connection settings, templates and certificates. The
// previous database is only read and stays unchanged.
func Import(ctx context.Context, dir string, db *store.DB, st *settings.Store, box *secretbox.Box, tr *trust.Store, log *slog.Logger) error {
	source := filepath.Join(dir, fileName)
	if _, err := os.Stat(source); err != nil || st.Get(settings.LegacyImported) != "" {
		return nil
	}
	tmp, err := os.MkdirTemp("", "import-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := copyFile(source+suffix, filepath.Join(tmp, fileName+suffix)); err != nil {
			return err
		}
	}
	raw, err := sql.Open("sqlite", filepath.Join(tmp, fileName))
	if err != nil {
		return err
	}
	defer func() { _ = raw.Close() }()
	old := &store.DB{DB: raw}

	users, templates, certificates := 0, 0, 0
	type account struct{ name, display, hash, created, last string }
	accounts, err := store.Query(ctx, old, func(r *sql.Rows) (account, error) {
		var a account
		err := r.Scan(&a.name, &a.display, &a.hash, &a.created, &a.last)
		return a, err
	}, `SELECT username, display_name, password_hash, created_at, COALESCE(last_login_at, '') FROM users ORDER BY id`)
	if err != nil {
		return err
	}
	type template struct {
		name, address string
		family        int
	}
	list, err := store.Query(ctx, old, func(r *sql.Rows) (template, error) {
		var t template
		err := r.Scan(&t.name, &t.address, &t.family)
		return t, err
	}, `SELECT name, address, family FROM ip_templates ORDER BY id`)
	if err != nil {
		log.Warn("templates of the previous version not readable", "error", err.Error())
	}
	values := map[string]string{}
	rows, err := store.Query(ctx, old, func(r *sql.Rows) ([3]string, error) {
		var v [3]string
		err := r.Scan(&v[0], &v[1], &v[2])
		return v, err
	}, `SELECT key, value, encrypted FROM settings`)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if r[2] == "1" {
			if r[1], err = box.Unseal(r[1]); err != nil {
				log.Warn("secret of the previous version not readable, please enter it again", "setting", r[0])
				continue
			}
		}
		values[r[0]] = r[1]
	}
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil || n > 0 {
			return err
		}
		for i, a := range accounts {
			// All accounts had full access. The first one becomes the emergency
			// administrator.
			if _, err := tx.Exec(`INSERT INTO users (username, display_name, password_hash, role, emergency, created_at, last_login_at) VALUES (?, ?, ?, 'admin', ?, ?, ?)`,
				a.name, a.display, a.hash, i == 0, a.created, a.last); err != nil {
				return err
			}
			users++
		}
		return nil
	}); err != nil {
		return err
	}
	for _, t := range list {
		n := store.Template{Name: t.name, IPv4: t.address}
		if t.family == 6 {
			n.IPv4, n.IPv6 = "", t.address
		}
		if err := db.SaveTemplate(ctx, &n); err != nil {
			log.Warn("template not imported", "name", t.name, "error", err.Error())
			continue
		}
		templates++
	}
	certs, err := store.Query(ctx, old, func(r *sql.Rows) (string, error) { var p string; err := r.Scan(&p); return p, err }, `SELECT pem FROM trusted_certificates`)
	if err != nil {
		log.Warn("certificates of the previous version not readable", "error", err.Error())
	}
	for _, p := range certs {
		added, err := tr.Import(ctx, []byte(p))
		if err != nil {
			log.Warn("certificate not imported", "error", err.Error())
		}
		certificates += len(added)
	}
	next := map[string]string{settings.LegacyImported: store.Now(), settings.Language: "de"}
	if v := values["instance.name"]; v != "" && v != "Unbound Manager" {
		next[settings.InstanceName] = v
	}
	if v, err := strconv.Atoi(values["records.default_ttl"]); err == nil && v >= 0 {
		next[settings.DefaultTTL] = strconv.Itoa(v)
	}
	if u, err := settings.NormalizeOrigin(values["opnsense.base_url"]); err == nil {
		next[settings.OPNsenseURL] = u
		next[settings.ActiveBackend] = opnsense.Name
		if values["opnsense.verify_tls"] == "0" {
			log.Warn("the certificate of the firewall was not verified so far; please confirm it in the connection settings")
		}
	}
	for from, to := range map[string]string{"opnsense.api_key": settings.OPNsenseKey, "opnsense.api_secret": settings.OPNsenseSecret} {
		if values[from] != "" {
			next[to] = values[from]
		}
	}
	if ms, err := strconv.Atoi(values["opnsense.timeout_ms"]); err == nil {
		next[settings.OPNsenseTimeout] = strconv.Itoa(min(max(ms/1000, 5), 60))
	}
	if err := st.Set(ctx, next); err != nil {
		return err
	}
	log.Info("data of the previous version imported", "users", users, "templates", templates, "certificates", certificates)
	return db.Audit(ctx, store.Actor{Username: "system"}, store.AreaSettings, "legacy.import", fileName, true, map[string]any{"users": users, "templates": templates, "certificates": certificates})
}
