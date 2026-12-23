package integration

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	firstPassword  = "correct horse battery"
	secondPassword = "a new long password"
)

// pending sends a request whose body is completed later. The server has read
// the session by the time pending returns.
func (b *browser) pending(t *testing.T, base string) (finish func()) {
	t.Helper()
	r, w := io.Pipe()
	req, err := http.NewRequest("PUT", base+"/api/v1/me/language", r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	done := make(chan error, 1)
	go func() {
		res, err := b.c.Do(req)
		if err == nil {
			err = res.Body.Close()
		}
		done <- err
	}()
	if _, err := io.WriteString(w, `{"language":`); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	return func() {
		t.Helper()
		_, _ = io.WriteString(w, `"en"}`)
		_ = w.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func signedIn(t *testing.T, base, name, password string) *browser {
	t.Helper()
	b := newBrowser(t, base)
	b.must("POST", "/login", obj{"username": name, "password": password}, nil)
	return b
}

func (b *browser) expectState(t *testing.T, label string, want int) {
	t.Helper()
	if got := b.call("GET", "/state", nil, nil); got != want {
		t.Errorf("%s: want %d, got %d", label, want, got)
	}
}

func TestSessionsEndWithThePassword(t *testing.T) {
	a := startApp(t, "")
	current := newBrowser(t, a.url)
	current.must("POST", "/setup", obj{"username": "root", "password": firstPassword}, nil)

	other, busy := signedIn(t, a.url, "root", firstPassword), signedIn(t, a.url, "root", firstPassword)
	finish := busy.pending(t, a.url)
	current.must("PUT", "/me/password", obj{"current": firstPassword, "password": secondPassword}, nil)
	finish()
	current.expectState(t, "session that changed the password", http.StatusOK)
	other.expectState(t, "other session", http.StatusUnauthorized)
	busy.expectState(t, "other session with a request in progress", http.StatusUnauthorized)

	// The same applies when administrators set their own password in the user list.
	other = signedIn(t, a.url, "root", secondPassword)
	me := current.user()
	current.must("POST", "/users", obj{"id": me.ID, "username": "root", "displayName": "", "email": "", "role": "admin", "emergency": true, "disabled": false, "password": firstPassword}, nil)
	current.expectState(t, "session that set the password", http.StatusOK)
	other.expectState(t, "other session after setting the password", http.StatusUnauthorized)
}

func TestLogoutIsFinal(t *testing.T) {
	a := startApp(t, "")
	b := newBrowser(t, a.url)
	b.must("POST", "/setup", obj{"username": "root", "password": firstPassword}, nil)
	// A second client with the same cookie.
	base, err := url.Parse(a.url)
	if err != nil {
		t.Fatal(err)
	}
	copied := newBrowser(t, a.url)
	copied.c.Jar.SetCookies(base, b.c.Jar.Cookies(base))
	finish := copied.pending(t, a.url)
	b.must("POST", "/logout", obj{}, nil)
	finish()
	copied.expectState(t, "session after logout", http.StatusUnauthorized)
}

func TestParallelLoginAttempts(t *testing.T) {
	a := startApp(t, "")
	newBrowser(t, a.url).must("POST", "/setup", obj{"username": "root", "password": firstPassword}, nil)
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for range 60 {
		wg.Go(func() {
			res, err := http.Post(a.url+"/api/v1/login", "application/json", strings.NewReader(`{"username":"root","password":"wrong"}`))
			if err != nil {
				t.Error(err)
				return
			}
			_ = res.Body.Close()
			mu.Lock()
			codes[res.StatusCode]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if codes[http.StatusUnauthorized] > 5 || codes[http.StatusUnauthorized]+codes[http.StatusTooManyRequests] != 60 {
		t.Errorf("checked passwords: %v", codes)
	}
}
