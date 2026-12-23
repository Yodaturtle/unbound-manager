// Package trust verifies server certificates against the system store, own
// certificate authorities and individually confirmed certificates.
package trust

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/netguard"
	"unbound-dns-manager/internal/store"
)

type Certificate struct {
	Fingerprint string `json:"fingerprint"`
	Subject     string `json:"subject"`
	Issuer      string `json:"issuer"`
	NotAfter    string `json:"notAfter"`
	IsCA        bool   `json:"isCa"`
	AddedAt     string `json:"addedAt,omitempty"`
}

func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

func describe(c *x509.Certificate) Certificate {
	return Certificate{Fingerprint: Fingerprint(c), Subject: c.Subject.String(), Issuer: c.Issuer.String(), NotAfter: store.Time(c.NotAfter), IsCA: c.IsCA}
}

type Store struct{ DB *store.DB }

func (s *Store) List(ctx context.Context) ([]Certificate, error) {
	return store.Query(ctx, s.DB, func(r *sql.Rows) (Certificate, error) {
		var c Certificate
		err := r.Scan(&c.Fingerprint, &c.Subject, &c.Issuer, &c.NotAfter, &c.IsCA, &c.AddedAt)
		return c, err
	}, `SELECT fingerprint, subject, issuer, not_after, is_ca, added_at FROM trusted_certificates ORDER BY subject`)
}

// Import stores all certificates of a PEM or DER file.
func (s *Store) Import(ctx context.Context, raw []byte) ([]Certificate, error) {
	var certs []*x509.Certificate
	rest := raw
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, apperr.Bad("invalid_certificate").Wrap(err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, apperr.Bad("invalid_certificate").Wrap(err)
		}
		certs = append(certs, c)
	}
	return s.Add(ctx, certs...)
}

func (s *Store) Add(ctx context.Context, certs ...*x509.Certificate) ([]Certificate, error) {
	out := []Certificate{}
	for _, c := range certs {
		d := describe(c)
		if _, err := s.DB.ExecContext(ctx, `INSERT OR IGNORE INTO trusted_certificates (fingerprint, pem, subject, issuer, not_after, is_ca, added_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			d.Fingerprint, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})), d.Subject, d.Issuer, d.NotAfter, d.IsCA, store.Now()); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

func (s *Store) Delete(ctx context.Context, fingerprint string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM trusted_certificates WHERE fingerprint = ?`, fingerprint)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return apperr.NotFound("not_found")
	}
	return nil
}

const handshakeTimeout = 10 * time.Second

// Protect makes a transport verify every server. The certificate has to be
// issued for the requested name or address by a trusted authority. A
// certificate that was confirmed individually is accepted by its fingerprint,
// which also covers self-signed certificates.
func (s *Store) Protect(ctx context.Context, t *http.Transport) error {
	pems, err := store.Query(ctx, s.DB, func(r *sql.Rows) (string, error) {
		var p string
		err := r.Scan(&p)
		return p, err
	}, `SELECT pem FROM trusted_certificates`)
	if err != nil {
		return err
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	pinned := map[string]bool{}
	for _, p := range pems {
		block, _ := pem.Decode([]byte(p))
		if block == nil {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		roots.AddCert(c)
		pinned[Fingerprint(c)] = true
	}
	dial := t.DialContext
	t.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		raw, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
		conn := tls.Client(raw, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: host,
			// The standard check knows no confirmed certificates. VerifyConnection
			// replaces it completely and runs for every connection.
			InsecureSkipVerify: true, // #nosec G402 -- see VerifyConnection
			VerifyConnection:   func(cs tls.ConnectionState) error { return verify(cs.PeerCertificates, host, roots, pinned) },
		})
		if err := conn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return conn, nil
	}
	return nil
}

// verify checks a certificate chain. The host is passed explicitly, because the
// connection state contains no name if the server is addressed by IP.
func verify(chain []*x509.Certificate, host string, roots *x509.CertPool, pinned map[string]bool) error {
	if len(chain) == 0 {
		return errors.New("server sent no certificate")
	}
	if host == "" {
		return errors.New("server name is missing")
	}
	leaf := chain[0]
	if pinned[Fingerprint(leaf)] {
		if now := time.Now(); now.After(leaf.NotAfter) || now.Before(leaf.NotBefore) {
			return x509.CertificateInvalidError{Cert: leaf, Reason: x509.Expired}
		}
		return nil
	}
	opts := x509.VerifyOptions{Roots: roots, DNSName: host, Intermediates: x509.NewCertPool()}
	for _, c := range chain[1:] {
		opts.Intermediates.AddCert(c)
	}
	_, err := leaf.Verify(opts)
	return err
}

// Fetch returns the certificate a server presents, so that an administrator
// can compare the fingerprint before trusting it.
func (s *Store) Fetch(ctx context.Context, rawURL string, policy netguard.Policy) (*x509.Certificate, Certificate, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, Certificate{}, apperr.Bad("https_required")
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := policy.Transport().DialContext(ctx, "tcp", host)
	if errors.Is(err, netguard.ErrPrivate) {
		return nil, Certificate{}, apperr.Unavailable("target_private").Wrap(err)
	}
	if err != nil {
		return nil, Certificate{}, apperr.Unavailable("server_unreachable").With("host", host).Wrap(err)
	}
	defer func() { _ = conn.Close() }()
	name := strings.Trim(u.Hostname(), "[]")
	tc := tls.Client(conn, &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) // #nosec G402 -- only reads the certificate, no data is sent
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, Certificate{}, apperr.Unavailable("server_unreachable").With("host", host).Wrap(err)
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, Certificate{}, apperr.Unavailable("server_unreachable").With("host", host)
	}
	return certs[0], describe(certs[0]), nil
}
