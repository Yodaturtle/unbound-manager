package auth

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	freeAttempts = 5
	maxWait      = 15 * time.Minute
	forgetAfter  = time.Hour
)

type attempts struct {
	count int
	last  time.Time
	until time.Time
}

// throttle delays further attempts after repeated failures, separately for
// each account and each address.
type throttle struct {
	mu   sync.Mutex
	seen map[string]*attempts
}

func newThrottle() *throttle { return &throttle{seen: map[string]*attempts{}} }

func throttleKeys(username, ip string) []string {
	if a, err := netip.ParseAddr(ip); err == nil && a.Is6() && !a.Is4In6() {
		if p, err := a.Prefix(64); err == nil {
			ip = p.String()
		}
	}
	return []string{"account:" + username, "address:" + ip}
}

// attempt returns the remaining delay, or registers an attempt. Attempts count
// as failures until success is called, so parallel requests cannot exceed the
// limit while passwords are still being checked.
func (t *throttle) attempt(keys []string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	var d time.Duration
	for _, k := range keys {
		if a := t.seen[k]; a != nil {
			d = max(d, a.until.Sub(now))
		}
	}
	if d > 0 {
		return d
	}
	for k, a := range t.seen {
		if now.Sub(a.last) > forgetAfter {
			delete(t.seen, k)
		}
	}
	for _, k := range keys {
		a := t.seen[k]
		if a == nil {
			a = &attempts{}
			t.seen[k] = a
		}
		a.count++
		a.last = now
		if over := a.count - freeAttempts; over >= 0 {
			a.until = now.Add(min(maxWait, time.Duration(1<<min(over+2, 10))*time.Second))
		}
	}
	return 0
}

// success clears the account. The address only gets this attempt back, because
// one valid login must not open the way for attempts on other accounts.
func (t *throttle) success(keys []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, k := range keys {
		a := t.seen[k]
		if a == nil {
			continue
		}
		if a.count--; a.count <= 0 || strings.HasPrefix(k, "account:") {
			delete(t.seen, k)
			continue
		}
		a.until = time.Time{}
	}
}
