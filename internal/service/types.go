// Package service defines the common view of a DNS service for all backends.
package service

import "encoding/json"

// Status is the live state of the DNS service.
type Status struct {
	Running bool   `json:"running"`
	Version string `json:"version,omitempty"`
	Uptime  int    `json:"uptime,omitempty"` // seconds
}

type Count struct {
	Name    string  `json:"name"`
	Count   int64   `json:"count"`
	Percent float64 `json:"percent"`
	List    string  `json:"list,omitempty"`
	Policy  string  `json:"policy,omitempty"`
}

type Point struct {
	Time    string `json:"time"`
	Total   int64  `json:"total"`
	Blocked int64  `json:"blocked"`
	Cached  int64  `json:"cached"`
}

// Stats summarizes queries. It never contains individual clients.
type Stats struct {
	Enabled    bool    `json:"enabled"`
	Since      string  `json:"since,omitempty"`
	Total      int64   `json:"total"`
	Blocked    int64   `json:"blocked"`
	Cached     int64   `json:"cached"`
	NXDomain   int64   `json:"nxdomain"`
	ServFail   int64   `json:"servfail"`
	ListSize   int64   `json:"listSize"`
	Top        []Count `json:"top"`
	TopBlocked []Count `json:"topBlocked"`
	History    []Point `json:"history"`
	// Queries reports whether single queries can be inspected.
	Queries bool `json:"queries"`
}

type LogLine struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// Table is a generic diagnostic listing.
type Table struct {
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
	Total   int        `json:"total"`
}

// RawTable converts loosely typed API data to a table.
func RawTable(raw json.RawMessage, limit int) Table {
	t := Table{Columns: []string{}, Rows: [][]string{}}
	var wrapper struct {
		Data json.RawMessage `json:"data"`
		Rows json.RawMessage `json:"rows"`
	}
	if json.Unmarshal(raw, &wrapper) == nil {
		if wrapper.Data != nil {
			raw = wrapper.Data
		} else if wrapper.Rows != nil {
			raw = wrapper.Rows
		}
	}
	var list []any
	if json.Unmarshal(raw, &list) == nil {
		t.Total = len(list)
		index := map[string]int{}
		for _, e := range list {
			if len(t.Rows) >= limit {
				break
			}
			m, ok := e.(map[string]any)
			if !ok {
				m = map[string]any{"value": e}
			}
			row := make([]string, len(t.Columns))
			for _, k := range orderedKeys(m) {
				if _, ok := index[k]; !ok {
					index[k] = len(t.Columns)
					t.Columns = append(t.Columns, k)
					row = append(row, "")
				}
				row[index[k]] = text(m[k])
			}
			t.Rows = append(t.Rows, row)
		}
		for i := range t.Rows {
			for len(t.Rows[i]) < len(t.Columns) {
				t.Rows[i] = append(t.Rows[i], "")
			}
		}
		return t
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) == nil {
		t.Columns = []string{"key", "value"}
		var walk func(prefix string, m map[string]any)
		walk = func(prefix string, m map[string]any) {
			for _, k := range orderedKeys(m) {
				if sub, ok := m[k].(map[string]any); ok {
					walk(prefix+k+".", sub)
					continue
				}
				t.Rows = append(t.Rows, []string{prefix + k, text(m[k])})
			}
		}
		walk("", m)
		t.Total = len(t.Rows)
	}
	return t
}
