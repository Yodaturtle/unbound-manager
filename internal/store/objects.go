package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"unbound-dns-manager/internal/dnsmodel"
)

// Object is a stored resolver object. RemoteData holds the last state known
// to exist in an external service.
type Object struct {
	Kind, ID, RemoteID, Data, RemoteData string
	Deleted                              bool
}

func scanObject(r *sql.Rows) (Object, error) {
	var o Object
	err := r.Scan(&o.Kind, &o.ID, &o.RemoteID, &o.Data, &o.RemoteData, &o.Deleted)
	return o, err
}

func (db *DB) Objects(ctx context.Context, backend string) ([]Object, error) {
	return Query(ctx, db, scanObject, `SELECT kind, id, remote_id, data, remote_data, deleted FROM objects WHERE backend = ?`, backend)
}

// Dataset builds the model of a backend from its visible objects.
func Dataset(objects []Object) (*dnsmodel.Dataset, error) {
	ds := dnsmodel.NewDataset()
	for _, o := range objects {
		if o.Deleted {
			continue
		}
		var err error
		switch o.Kind {
		case dnsmodel.KindZone:
			err = into(o, ds.Zones)
		case dnsmodel.KindRecord:
			err = into(o, ds.Records)
		case dnsmodel.KindAlias:
			err = into(o, ds.Links)
		case dnsmodel.KindForward:
			err = into(o, ds.Forwards)
		case dnsmodel.KindACL:
			err = into(o, ds.ACLs)
		case dnsmodel.KindBlocklist:
			err = into(o, ds.Blocklists)
		}
		if err != nil {
			return nil, fmt.Errorf("object %s/%s: %w", o.Kind, o.ID, err)
		}
	}
	return ds, nil
}

func into[T any](o Object, m map[string]*T) error {
	v := new(T)
	if err := json.Unmarshal([]byte(o.Data), v); err != nil {
		return err
	}
	m[o.ID] = v
	return nil
}

// PutObject stores the local state of an object.
func PutObject(tx *sql.Tx, backend, kind, id string, data any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO objects (backend, kind, id, data) VALUES (?, ?, ?, ?)
		ON CONFLICT (backend, kind, id) DO UPDATE SET data = excluded.data, deleted = 0`, backend, kind, id, string(raw))
	return err
}

func DeleteObject(tx *sql.Tx, backend, kind, id string) error {
	_, err := tx.Exec(`DELETE FROM objects WHERE backend = ? AND kind = ? AND id = ?`, backend, kind, id)
	return err
}

// ReplaceObjects overwrites all objects of a backend.
func ReplaceObjects(tx *sql.Tx, backend string, ds *dnsmodel.Dataset) error {
	if _, err := tx.Exec(`DELETE FROM objects WHERE backend = ?`, backend); err != nil {
		return err
	}
	return EachObject(ds, func(kind, id string, v any) error { return PutObject(tx, backend, kind, id, v) })
}

// EachObject visits all objects of a dataset.
func EachObject(ds *dnsmodel.Dataset, fn func(kind, id string, v any) error) error {
	for id, v := range ds.Zones {
		if err := fn(dnsmodel.KindZone, id, v); err != nil {
			return err
		}
	}
	for id, v := range ds.Records {
		if err := fn(dnsmodel.KindRecord, id, v); err != nil {
			return err
		}
	}
	for id, v := range ds.Links {
		if err := fn(dnsmodel.KindAlias, id, v); err != nil {
			return err
		}
	}
	for id, v := range ds.Forwards {
		if err := fn(dnsmodel.KindForward, id, v); err != nil {
			return err
		}
	}
	for id, v := range ds.ACLs {
		if err := fn(dnsmodel.KindACL, id, v); err != nil {
			return err
		}
	}
	for id, v := range ds.Blocklists {
		if err := fn(dnsmodel.KindBlocklist, id, v); err != nil {
			return err
		}
	}
	return nil
}
