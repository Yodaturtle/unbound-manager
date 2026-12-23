package auth

import (
	"net/netip"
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

// wait returns the remaining delay.
func (t *throttle) wait(keys []string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	var d time.Duration
	for _, k := range keys {
		if a := t.seen[k]; a != nil {
			d = max(d, time.Until(a.until))
		}
	}
	return d
}

func (t *throttle) fail(keys []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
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
}

// success clears the account. The address keeps its counter, because one valid
// login must not open the way for attempts on other accounts.
func (t *throttle) success(username string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.seen, "account:"+username)
}
