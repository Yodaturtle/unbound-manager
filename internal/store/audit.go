package store

import (
	"context"
	"database/sql"
	"encoding/json"
)

// Audit areas.
const (
	AreaDNS      = "dns"
	AreaResolver = "resolver"
	AreaSettings = "settings"
	AreaUsers    = "users"
	AreaLogin    = "login"
)

type AuditEvent struct {
	ID       int64           `json:"id"`
	At       string          `json:"at"`
	Area     string          `json:"area"`
	Action   string          `json:"action"`
	Object   string          `json:"object"`
	Detail   json.RawMessage `json:"detail"`
	Success  bool            `json:"success"`
	Username string          `json:"username"`
	ClientIP string          `json:"clientIp"`
}

// Actor identifies who triggered a change.
type Actor struct {
	UserID   int64
	Username string
	ClientIP string
}

func (db *DB) Audit(ctx context.Context, a Actor, area, action, object string, success bool, detail map[string]any) error {
	raw := []byte("{}")
	if detail != nil {
		var err error
		if raw, err = json.Marshal(detail); err != nil {
			return err
		}
	}
	_, err := db.ExecContext(ctx, `INSERT INTO audit_events (at, area, action, object, detail, success, username, client_ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		Now(), area, action, object, string(raw), success, a.Username, a.ClientIP)
	return err
}

type AuditFilter struct {
	Area, Search, Since string
	Offset, Limit       int
}

func (db *DB) AuditEvents(ctx context.Context, f AuditFilter) ([]AuditEvent, int, error) {
	like := "%" + f.Search + "%"
	where := `(? = '' OR (? = '-login' AND area <> 'login') OR area = ?) AND at >= ? AND (? = '' OR object LIKE ? OR username LIKE ? OR action LIKE ? OR detail LIKE ? OR client_ip LIKE ?)`
	args := []any{f.Area, f.Area, f.Area, f.Since, f.Search, like, like, like, like, like}
	var total int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE `+where, args...).Scan(&total); err != nil { // #nosec G202 -- constant clause
		return nil, 0, err
	}
	rows, err := Query(ctx, db, func(r *sql.Rows) (AuditEvent, error) {
		var e AuditEvent
		var detail string
		err := r.Scan(&e.ID, &e.At, &e.Area, &e.Action, &e.Object, &detail, &e.Success, &e.Username, &e.ClientIP)
		e.Detail = json.RawMessage(detail)
		return e, err
	}, `SELECT id, at, area, action, object, detail, success, username, client_ip FROM audit_events WHERE `+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, f.Limit, f.Offset)...) // #nosec G202 -- constant clause
	return rows, total, err
}
