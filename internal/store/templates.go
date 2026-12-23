package store

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"strings"

	"unbound-dns-manager/internal/apperr"
)

// Template is a named address pair for quick selection.
type Template struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	IPv4        string `json:"ipv4"`
	IPv6        string `json:"ipv6"`
	TTL         *int   `json:"ttl"`
	Description string `json:"description"`
}

func (db *DB) Templates(ctx context.Context) ([]Template, error) {
	return Query(ctx, db, func(r *sql.Rows) (Template, error) {
		var t Template
		err := r.Scan(&t.ID, &t.Name, &t.IPv4, &t.IPv6, &t.TTL, &t.Description)
		return t, err
	}, `SELECT id, name, ipv4, ipv6, ttl, description FROM templates ORDER BY name COLLATE NOCASE`)
}

func (t *Template) normalize() error {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" || len([]rune(t.Name)) > 80 {
		return apperr.Bad("name_required").On("name")
	}
	t.IPv4, t.IPv6 = strings.TrimSpace(t.IPv4), strings.TrimSpace(t.IPv6)
	if t.IPv4 == "" && t.IPv6 == "" {
		return apperr.Bad("address_required").On("ipv4")
	}
	if t.IPv4 != "" {
		a, err := netip.ParseAddr(t.IPv4)
		if err != nil || !a.Is4() {
			return apperr.Bad("invalid_ipv4").On("ipv4")
		}
		t.IPv4 = a.String()
	}
	if t.IPv6 != "" {
		a, err := netip.ParseAddr(t.IPv6)
		if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
			return apperr.Bad("invalid_ipv6").On("ipv6")
		}
		t.IPv6 = a.String()
	}
	if t.TTL != nil && (*t.TTL < 0 || *t.TTL > 2147483647) {
		return apperr.Bad("invalid_ttl").On("ttl")
	}
	t.Description = strings.TrimSpace(t.Description)
	return nil
}

// SaveTemplate creates the template when its ID is zero.
func (db *DB) SaveTemplate(ctx context.Context, t *Template) error {
	if err := t.normalize(); err != nil {
		return err
	}
	var other int64
	err := db.QueryRowContext(ctx, `SELECT id FROM templates WHERE name = ? AND id <> ?`, t.Name, t.ID).Scan(&other)
	if err == nil {
		return apperr.Conflict("template_exists").With("name", t.Name).On("name")
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if t.ID == 0 {
		res, err := db.ExecContext(ctx, `INSERT INTO templates (name, ipv4, ipv6, ttl, description) VALUES (?, ?, ?, ?, ?)`, t.Name, t.IPv4, t.IPv6, t.TTL, t.Description)
		if err != nil {
			return err
		}
		t.ID, err = res.LastInsertId()
		return err
	}
	res, err := db.ExecContext(ctx, `UPDATE templates SET name = ?, ipv4 = ?, ipv6 = ?, ttl = ?, description = ? WHERE id = ?`, t.Name, t.IPv4, t.IPv6, t.TTL, t.Description, t.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return apperr.NotFound("not_found")
	}
	return nil
}

func (db *DB) DeleteTemplates(ctx context.Context, ids []int64) error {
	return db.Tx(ctx, func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.Exec(`DELETE FROM templates WHERE id = ?`, id); err != nil {
				return err
			}
		}
		return nil
	})
}
