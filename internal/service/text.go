package service

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
)

func orderedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func text(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case []any, map[string]any:
		raw, _ := json.Marshal(t)
		return string(raw)
	}
	return fmt.Sprint(v)
}
