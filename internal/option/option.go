// Package option describes service options so that every backend can offer its
// settings through the same form.
package option

import (
	"math"
	"strings"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/dnsmodel"
)

// Option types.
const (
	Bool   = "bool"
	Int    = "int"
	Select = "select"
	Text   = "text"
	List   = "list"
	Domain = "domains"
)

type Option struct {
	Key      string   `json:"key"`
	Group    string   `json:"group"`
	Type     string   `json:"type"`
	Default  any      `json:"default"`
	Min      int      `json:"min,omitempty"`
	Max      int      `json:"max,omitempty"`
	Unit     string   `json:"unit,omitempty"`
	Choices  []string `json:"choices,omitempty"`
	Advanced bool     `json:"advanced,omitempty"`
	// ShowIf names a boolean option that has to be enabled.
	ShowIf string `json:"showIf,omitempty"`
	// Optional allows an empty number, which leaves the service default.
	Optional bool `json:"optional,omitempty"`
}

// Schema is an ordered list of options.
type Schema []Option

func (s Schema) find(key string) *Option {
	for i := range s {
		if s[i].Key == key {
			return &s[i]
		}
	}
	return nil
}

// Validate checks changed values and converts them to their canonical type.
func (s Schema) Validate(in map[string]any) (map[string]any, error) {
	out := map[string]any{}
	for key, v := range in {
		o := s.find(key)
		if o == nil {
			return nil, apperr.Bad("unknown_option").With("name", key)
		}
		clean, ok := o.convert(v)
		if !ok {
			return nil, apperr.Bad("invalid_option").With("min", o.Min).With("max", o.Max).On(key)
		}
		out[key] = clean
	}
	return out, nil
}

func (o *Option) convert(v any) (any, bool) {
	switch o.Type {
	case Bool:
		b, ok := v.(bool)
		return b, ok
	case Int:
		if o.Optional && (v == nil || v == "") {
			return nil, true
		}
		if n, isInt := v.(int); isInt {
			v = float64(n)
		}
		f, ok := v.(float64)
		if !ok || f != math.Trunc(f) || f < float64(o.Min) || f > float64(o.Max) {
			return nil, false
		}
		return int(f), true
	case Select:
		t, ok := v.(string)
		if !ok {
			return nil, false
		}
		for _, c := range o.Choices {
			if c == t {
				return t, true
			}
		}
		return nil, false
	case Text:
		t, ok := v.(string)
		t = strings.TrimSpace(t)
		return t, ok && len(t) <= 255 && !strings.ContainsAny(t, "\"\\\r\n\x00")
	case List, Domain:
		raw, ok := v.([]any)
		if !ok || len(raw) > 200 {
			return nil, false
		}
		out := []string{}
		for _, e := range raw {
			t, ok := e.(string)
			if !ok {
				return nil, false
			}
			if t = strings.TrimSpace(t); t == "" {
				continue
			}
			if o.Type == Domain {
				if t, ok = dnsmodel.NormalizeName(t); !ok {
					return nil, false
				}
			} else if strings.ContainsAny(t, "\", \\\r\n\t") {
				return nil, false
			}
			out = append(out, t)
		}
		return out, true
	}
	return nil, false
}
