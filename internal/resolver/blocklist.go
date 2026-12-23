package resolver

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/dnsmodel"
	"unbound-dns-manager/internal/netguard"
	"unbound-dns-manager/internal/store"
)

const maxListSize = 128 << 20

// parseList reads the usual list formats: hosts files, plain domains,
// wildcard domains and ||domain^ filter rules. Subdomains is true when a line
// also covers all names below the domain.
func parseList(r io.Reader, fn func(name string, subdomains bool)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '!' || line[0] == '[' || line[0] == ';' {
			continue
		}
		if rule, ok := strings.CutPrefix(line, "||"); ok {
			name, rest, found := strings.Cut(rule, "^")
			if found && rest == "" {
				if n, ok := dnsmodel.NormalizeName(strings.TrimPrefix(name, "*.")); ok && strings.Contains(n, ".") {
					fn(n, true)
				}
			}
			continue
		}
		if i := strings.IndexAny(line, "#"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if _, err := netip.ParseAddr(fields[0]); err == nil {
			fields = fields[1:]
		} else if len(fields) > 1 {
			continue
		}
		for _, f := range fields {
			sub := strings.HasPrefix(f, "*.")
			// Names without a dot are local host names of the list author.
			if n, ok := dnsmodel.NormalizeName(strings.TrimPrefix(f, "*.")); ok && strings.Contains(n, ".") && !strings.HasSuffix(n, ".localdomain") {
				if _, err := netip.ParseAddr(n); err != nil {
					fn(n, sub)
				}
			}
		}
	}
	return sc.Err()
}

func cacheFile(dataDir, url string) string {
	sum := sha256.Sum256([]byte(url))
	return filepath.Join(dataDir, "blocklists", hex.EncodeToString(sum[:16])+".txt")
}

// Source is the state of a downloaded list.
type Source struct {
	URL       string `json:"url"`
	FetchedAt string `json:"fetchedAt"`
	Entries   int    `json:"entries"`
	Error     string `json:"error"`
	etag      string
}

// download stores a list in the cache directory. An unchanged or failed
// download keeps the previous copy.
func download(ctx context.Context, dataDir, version string, policy netguard.Policy, src *Source) error {
	path := cacheFile(dataDir, src.URL)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	client := &http.Client{Transport: policy.Transport(), CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return errors.New("redirect to an unencrypted address")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "unbound-dns-manager/"+version)
	if _, err := os.Stat(path); err == nil && src.etag != "" {
		req.Header.Set("If-None-Match", src.etag)
	}
	res, err := client.Do(req)
	if err != nil {
		if errors.Is(err, netguard.ErrPrivate) {
			return apperr.Unavailable("target_private").Wrap(err)
		}
		if errors.Is(err, netguard.ErrBlocked) {
			return apperr.Unavailable("target_blocked").Wrap(err)
		}
		return apperr.Unavailable("list_unreachable").Wrap(err)
	}
	defer func() { _ = res.Body.Close() }()
	switch res.StatusCode {
	case http.StatusNotModified:
		src.FetchedAt, src.Error = store.Now(), ""
		return nil
	case http.StatusOK:
	default:
		return apperr.Unavailable("list_status").With("status", res.StatusCode)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	n, err := io.Copy(tmp, io.LimitReader(res.Body, maxListSize+1))
	if err == nil && n > maxListSize {
		err = apperr.Unavailable("list_too_large")
	}
	entries := 0
	if err == nil {
		if _, err = tmp.Seek(0, io.SeekStart); err == nil {
			err = parseList(tmp, func(string, bool) { entries++ })
		}
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if entries == 0 {
		return apperr.Unavailable("list_empty")
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	src.FetchedAt, src.Entries, src.etag, src.Error = store.Now(), entries, res.Header.Get("ETag"), ""
	return nil
}

// covered reports whether name equals one of the domains or lies below it.
func covered(name string, set map[string]bool) bool {
	for {
		if set[name] {
			return true
		}
		_, rest, ok := strings.Cut(name, ".")
		if !ok {
			return false
		}
		name = rest
	}
}

func policyHeader(w *bufio.Writer, zone string) {
	fmt.Fprintf(w, "$ORIGIN %s.\n$TTL 300\n@ SOA localhost. hostmaster.localhost. 1 3600 600 86400 300\n@ NS localhost.\n", zone)
}

// WritePolicies renders the enabled blocklists as response policy zones.
// Allowed names of blocklists without a network restriction apply everywhere
// and therefore form a zone of their own in front of all others.
func WritePolicies(dir, dataDir string, lists map[string]*dnsmodel.Blocklist) ([]PolicyFile, int, error) {
	target := filepath.Join(dir, "policy")
	if err := os.MkdirAll(target, 0o700); err != nil {
		return nil, 0, err
	}
	var enabled []*dnsmodel.Blocklist
	for _, id := range sortedKeys(lists) {
		if lists[id].Enabled {
			enabled = append(enabled, lists[id])
		}
	}
	sort.SliceStable(enabled, func(i, j int) bool { return enabled[i].Name < enabled[j].Name })
	global := map[string]bool{}
	for _, b := range enabled {
		if len(b.Networks) == 0 {
			for _, d := range b.Allow {
				global[d] = true
			}
		}
	}
	var files []PolicyFile
	keep := map[string]bool{}
	total := 0
	write := func(name, zone string, networks []string, body func(w *bufio.Writer)) error {
		path := filepath.Join(target, name)
		tmp, err := os.CreateTemp(target, ".tmp-*")
		if err != nil {
			return err
		}
		defer func() { _ = os.Remove(tmp.Name()) }()
		w := bufio.NewWriterSize(tmp, 1<<20)
		policyHeader(w, zone)
		body(w)
		if err := errors.Join(w.Flush(), tmp.Close()); err != nil {
			return err
		}
		keep[name] = true
		files = append(files, PolicyFile{Name: zone, File: path, Networks: networks})
		return os.Rename(tmp.Name(), path)
	}
	if len(global) > 0 {
		if err := write("allow.zone", "allow.policy", nil, func(w *bufio.Writer) {
			for _, d := range sortedKeys(global) {
				fmt.Fprintf(w, "%s CNAME rpz-passthru.\n*.%s CNAME rpz-passthru.\n", d, d)
			}
		}); err != nil {
			return nil, 0, err
		}
	}
	for _, b := range enabled {
		allow := map[string]bool{}
		for d := range global {
			allow[d] = true
		}
		for _, d := range b.Allow {
			allow[d] = true
		}
		names := map[string]bool{} // value: includes subdomains
		add := func(name string, sub bool) {
			if !covered(name, allow) {
				names[name] = names[name] || sub
			}
		}
		for _, d := range b.Block {
			add(d, false)
		}
		for _, d := range b.Wildcards {
			add(d, true)
		}
		for _, u := range b.URLs {
			f, err := os.Open(cacheFile(dataDir, u)) // #nosec G304 -- name is a hash
			if err != nil {
				continue // not downloaded yet
			}
			err = errors.Join(parseList(f, add), f.Close())
			if err != nil {
				return nil, 0, err
			}
		}
		// Entries below a blocked domain are redundant.
		wide := map[string]bool{}
		for n, sub := range names {
			if sub {
				wide[n] = true
			}
		}
		answer := []string{"CNAME ."}
		if !b.NXDomain {
			switch b.Address {
			case "", "0.0.0.0":
				answer = []string{"A 0.0.0.0", "AAAA ::"}
			default:
				answer = []string{"A " + b.Address}
			}
		}
		id := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				return r
			}
			return -1
		}, strings.ToLower(b.ID))
		if err := write(id+".zone", id+".policy", b.Networks, func(w *bufio.Writer) {
			if len(b.Networks) > 0 {
				for _, d := range b.Allow {
					fmt.Fprintf(w, "%s CNAME rpz-passthru.\n*.%s CNAME rpz-passthru.\n", d, d)
				}
			}
			for _, n := range sortedKeys(names) {
				if _, parent, ok := strings.Cut(n, "."); ok && covered(parent, wide) {
					continue
				}
				total++
				for _, a := range answer {
					fmt.Fprintf(w, "%s %s\n", n, a)
					if names[n] {
						fmt.Fprintf(w, "*.%s %s\n", n, a)
					}
				}
			}
		}); err != nil {
			return nil, 0, err
		}
	}
	existing, err := os.ReadDir(target)
	if err != nil {
		return nil, 0, err
	}
	for _, e := range existing {
		if !keep[e.Name()] {
			_ = os.Remove(filepath.Join(target, e.Name()))
		}
	}
	return files, total, nil
}

// FindBlocked names the blocklist that contains a domain, or returns "".
func FindBlocked(dir string, lists map[string]*dnsmodel.Blocklist, name string) (string, error) {
	want := map[string]bool{name: true}
	for rest := name; ; {
		_, parent, ok := strings.Cut(rest, ".")
		if !ok {
			break
		}
		want["*."+parent] = true
		rest = parent
	}
	for _, id := range sortedKeys(lists) {
		b := lists[id]
		if !b.Enabled {
			continue
		}
		f, err := os.Open(filepath.Join(dir, "policy", strings.ToLower(b.ID)+".zone")) // #nosec G304 -- identifier of a stored object
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			owner, data, ok := strings.Cut(sc.Text(), " ")
			if ok && want[owner] {
				_ = f.Close()
				if strings.Contains(data, "rpz-passthru") {
					return "", nil
				}
				return b.Name, nil
			}
		}
		err = errors.Join(sc.Err(), f.Close())
		if err != nil {
			return "", err
		}
	}
	return "", nil
}
