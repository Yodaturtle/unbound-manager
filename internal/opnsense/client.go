// Package opnsense manages the Unbound service of an OPNsense firewall through
// its REST API.
package opnsense

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/netguard"
)

const maxResponse = 32 << 20

type Client struct {
	base        string
	key, secret string
	http        *http.Client
	userAgent   string
}

func NewClient(base, key, secret string, timeout time.Duration, transport http.RoundTripper, userAgent string) *Client {
	return &Client{base: base, key: key, secret: secret, userAgent: userAgent, http: &http.Client{
		Transport: transport, Timeout: timeout,
		// The API never redirects. Following one could send credentials elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, body any, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.key, c.secret)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return connectionError(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return connectionError(err)
	}
	switch {
	case len(raw) > maxResponse:
		return apperr.Unavailable("opnsense_response")
	case res.StatusCode == http.StatusUnauthorized:
		return apperr.Unavailable("opnsense_credentials")
	case res.StatusCode == http.StatusForbidden:
		return apperr.Unavailable("opnsense_privileges").With("path", path)
	case res.StatusCode == http.StatusNotFound, res.StatusCode == http.StatusMethodNotAllowed:
		return apperr.Unavailable("opnsense_missing").With("path", path)
	case res.StatusCode >= 300:
		return apperr.Unavailable("opnsense_status").With("status", res.StatusCode).With("path", path)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return apperr.Unavailable("opnsense_response").Wrap(err)
	}
	return nil
}

func connectionError(err error) error {
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &unknown), errors.As(err, &host), errors.As(err, &invalid):
		return apperr.Unavailable("opnsense_certificate").Wrap(err)
	case errors.Is(err, netguard.ErrPrivate):
		return apperr.Unavailable("target_private").Wrap(err)
	case errors.Is(err, netguard.ErrBlocked):
		return apperr.Unavailable("target_blocked").Wrap(err)
	}
	return apperr.Unavailable("opnsense_unreachable").Wrap(err)
}

// unreachable reports errors after which a request may or may not have been
// processed or that affect all requests alike.
func unreachable(err error) bool {
	switch apperr.CodeOf(err) {
	case "opnsense_rejected":
		return false
	}
	return true
}

func (c *Client) get(ctx context.Context, path string, query url.Values, out any) error {
	return c.do(ctx, http.MethodGet, path, query, nil, out)
}

func (c *Client) post(ctx context.Context, path string, query url.Values, body, out any) error {
	if body == nil {
		body = map[string]any{}
	}
	return c.do(ctx, http.MethodPost, path, query, body, out)
}

type grid struct {
	Rows []map[string]any `json:"rows"`
}

func (c *Client) search(ctx context.Context, path string) ([]map[string]any, error) {
	var g grid
	err := c.post(ctx, path, nil, map[string]any{"current": 1, "rowCount": -1, "sort": map[string]any{}}, &g)
	return g.Rows, err
}

type mutation struct {
	Result      string          `json:"result"`
	Status      string          `json:"status"`
	UUID        string          `json:"uuid"`
	Validations json.RawMessage `json:"validations"`
}

// mutate sends a change and turns validation messages into an error.
func (c *Client) mutate(ctx context.Context, path string, body any) (string, error) {
	var m mutation
	if err := c.post(ctx, path, nil, body, &m); err != nil {
		return "", err
	}
	switch strings.ToLower(m.Result) {
	case "saved", "deleted", "ok", "":
		return m.UUID, nil
	}
	detail := m.Result
	var fields map[string]any
	if json.Unmarshal(m.Validations, &fields) == nil && len(fields) > 0 {
		var parts []string
		for k, v := range fields {
			parts = append(parts, fmt.Sprintf("%s: %v", k[strings.LastIndex(k, ".")+1:], v))
		}
		sort.Strings(parts)
		detail = strings.Join(parts, "; ")
	}
	return "", apperr.Bad("opnsense_rejected").With("message", detail)
}
