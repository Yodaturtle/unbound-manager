package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"unbound-dns-manager/internal/netguard"
	"unbound-dns-manager/internal/trust"
)

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newAuthority(t *testing.T) *authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &authority{cert: c, key: key}
}

func (a *authority) serve(t *testing.T, names []string, ips []net.IP, expires time.Duration) (string, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "server"}, DNSNames: names, IPAddresses: ips, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(expires), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, tpl, a.cert, key.Public(), a.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{raw}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL, c
}

func TestCertificateMatchesTheAddress(t *testing.T) {
	db, _, _ := newStore(t)
	tr := &trust.Store{DB: db}
	ca, foreign := newAuthority(t), newAuthority(t)
	if _, err := tr.Add(t.Context(), ca.cert); err != nil {
		t.Fatal(err)
	}
	local := []net.IP{net.IPv4(127, 0, 0, 1)}
	get := func(url string) error {
		transport := netguard.Policy{AllowLoopback: true}.Transport()
		if err := tr.Protect(t.Context(), transport); err != nil {
			t.Fatal(err)
		}
		defer transport.CloseIdleConnections()
		res, err := (&http.Client{Transport: transport}).Get(url)
		if err == nil {
			err = res.Body.Close()
		}
		return err
	}
	check := func(label, url string, accepted bool) {
		t.Helper()
		if err := get(url); (err == nil) != accepted {
			t.Errorf("%s: accepted must be %v, got %v", label, accepted, err)
		}
	}
	good, _ := ca.serve(t, nil, local, time.Hour)
	check("matching address", good, true)
	other, _ := ca.serve(t, []string{"other.example"}, nil, time.Hour)
	check("certificate for another name", other, false)
	unknown, leaf := foreign.serve(t, nil, local, time.Hour)
	check("unknown authority", unknown, false)
	if _, err := tr.Add(t.Context(), leaf); err != nil {
		t.Fatal(err)
	}
	check("confirmed certificate", unknown, true)
	old, expired := foreign.serve(t, []string{"other.example"}, nil, -time.Hour)
	if _, err := tr.Add(t.Context(), expired); err != nil {
		t.Fatal(err)
	}
	check("confirmed but expired certificate", old, false)
}
