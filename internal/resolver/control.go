package resolver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const controlName = "unbound"

// Files of the control channel below the shared directory.
const (
	serverCertFile  = "tls/server.pem"
	serverKeyFile   = "tls/server.key"
	controlCertFile = "tls/control.pem"
	controlKeyFile  = "tls/control.key"
)

// Control talks to the remote-control interface of Unbound. Both sides
// authenticate with certificates issued for this installation.
type Control struct {
	Addr string
	Dir  string
}

// EnsureCertificates creates the key material of the control channel once.
func EnsureCertificates(dir string) error {
	complete := true
	for _, f := range []string{serverCertFile, serverKeyFile, controlCertFile, controlKeyFile} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			complete = false
		}
	}
	if complete {
		return nil
	}
	if err := os.MkdirAll(filepath.Join(dir, "tls"), 0o700); err != nil {
		return err
	}
	expiry := time.Now().AddDate(20, 0, 0)
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	server := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: controlName}, DNSNames: []string{controlName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: expiry, IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, server, server, &serverKey.PublicKey, serverKey)
	if err != nil {
		return err
	}
	controlKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	client := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "unbound-control"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: expiry,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, client, server, &controlKey.PublicKey, serverKey)
	if err != nil {
		return err
	}
	write := func(name, kind string, der []byte) error {
		return writeFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	for name, key := range map[string]*ecdsa.PrivateKey{serverKeyFile: serverKey, controlKeyFile: controlKey} {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		if err := write(name, "PRIVATE KEY", der); err != nil {
			return err
		}
	}
	if err := write(controlCertFile, "CERTIFICATE", clientDER); err != nil {
		return err
	}
	return write(serverCertFile, "CERTIFICATE", serverDER)
}

// writeFile replaces a file atomically.
func writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (c *Control) tlsConfig() (*tls.Config, error) {
	pair, err := tls.LoadX509KeyPair(filepath.Join(c.Dir, controlCertFile), filepath.Join(c.Dir, controlKeyFile))
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(filepath.Join(c.Dir, serverCertFile))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	return &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: pool, ServerName: controlName, MinVersion: tls.VersionTLS12}, nil
}

// ErrUnreachable reports that no control connection could be established.
var ErrUnreachable = errors.New("resolver is not reachable")

// Run executes a control command. Lines are sent as additional input.
func (c *Control) Run(ctx context.Context, command string, lines ...string) (string, error) {
	cfg, err := c.tlsConfig()
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 4 * time.Second}, Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", c.Addr)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	var req strings.Builder
	req.WriteString("UBCT1 " + command + "\n")
	for _, l := range lines {
		req.WriteString(l + "\n")
	}
	if len(lines) > 0 {
		req.WriteString("\x04\n")
	}
	if _, err := io.WriteString(conn, req.String()); err != nil {
		return "", err
	}
	raw, err := io.ReadAll(io.LimitReader(conn, 32<<20))
	out := string(raw)
	if err != nil && out == "" {
		return "", err
	}
	if msg, failed := strings.CutPrefix(out, "error"); failed {
		return out, fmt.Errorf("resolver rejected %q: %s", strings.SplitN(command, " ", 2)[0], strings.TrimSpace(msg))
	}
	return out, nil
}
