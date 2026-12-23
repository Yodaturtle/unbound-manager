// Package i18n reads the language packs shared with the web interface.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"strings"
)

const Fallback = "en"

type Catalog struct{ langs map[string]map[string]string }

func Load(fs embed.FS) (*Catalog, error) {
	c := &Catalog{langs: map[string]map[string]string{}}
	files, err := fs.ReadDir("locales")
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		raw, err := fs.ReadFile("locales/" + f.Name())
		if err != nil {
			return nil, err
		}
		var tree map[string]any
		if err := json.Unmarshal(raw, &tree); err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name(), err)
		}
		flat := map[string]string{}
		flatten("", tree, flat)
		c.langs[strings.TrimSuffix(f.Name(), ".json")] = flat
	}
	if c.langs[Fallback] == nil {
		return nil, fmt.Errorf("language pack %q is missing", Fallback)
	}
	return c, nil
}

func flatten(prefix string, tree map[string]any, out map[string]string) {
	for k, v := range tree {
		switch t := v.(type) {
		case map[string]any:
			flatten(prefix+k+".", t, out)
		case string:
			out[prefix+k] = t
		}
	}
}

func (c *Catalog) Has(lang string) bool { return c.langs[lang] != nil }

// Keys returns all flat keys of a language pack.
func (c *Catalog) Keys(lang string) map[string]string { return c.langs[lang] }

// T returns the text for key and replaces {name} placeholders. A missing key
// is returned in brackets so that it is noticed during development.
func (c *Catalog) T(lang, key string, args ...any) string {
	text, ok := c.langs[lang][key]
	if !ok {
		if text, ok = c.langs[Fallback][key]; !ok {
			return "[" + key + "]"
		}
	}
	for i := 0; i+1 < len(args); i += 2 {
		text = strings.ReplaceAll(text, "{"+fmt.Sprint(args[i])+"}", fmt.Sprint(args[i+1]))
	}
	return text
}
