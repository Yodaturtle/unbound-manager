package auth

import (
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
)

// LogFile writes one line per login event in a format for external blocking
// tools. An empty path disables it.
type LogFile struct {
	Path string
	Log  *slog.Logger
	mu   sync.Mutex
}

func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == '"' || r == '\\' || r == 0x2028 || r == 0x2029 {
			return '_'
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.ToValidUTF8(s, "_")
}

// Write appends an event. The file is opened for every line so that rotation
// by renaming works without a signal.
func (l *LogFile) Write(success bool, ip, user, detail string) {
	if l == nil || l.Path == "" {
		return
	}
	event, key := "auth_failed", "reason"
	if success {
		event, key = "auth_success", "method"
	}
	line := fmt.Sprintf("%s %s ip=%s user=\"%s\" %s=%s\n", time.Now().Format(time.RFC3339), event, clean(ip), clean(user), key, clean(detail))
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640) // #nosec G302,G304 -- path from the environment; a log reader needs group access
	if err == nil {
		_, err = f.WriteString(line)
		if e := f.Close(); err == nil {
			err = e
		}
	}
	if err != nil {
		l.Log.Error("login log cannot be written", "error", err.Error())
	}
}
