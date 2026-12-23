// Command server runs the firewall simulation with sample data over HTTPS.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"time"

	"unbound-dns-manager/tests/firewallsim"
)

func main() {
	address := flag.String("listen", ":8443", "listen address")
	flag.Parse()
	s := firewallsim.New()
	add := func(host, zone, typ, value string) string {
		return s.Add("host", map[string]string{"enabled": "1", "hostname": host, "domain": zone, "rr": typ, "server": value, "ttl": "", "addptr": "1", "description": ""})
	}
	alias := func(host, zone, target string) {
		s.Add("alias", map[string]string{"enabled": "1", "hostname": host, "domain": zone, "host": target, "description": ""})
	}
	nas := add("nas", "home.example.org", "A", "192.0.2.10")
	nas6 := add("nas", "home.example.org", "AAAA", "2001:db8::10")
	proxy := add("proxy", "home.example.org", "A", "192.0.2.5")
	for _, n := range []string{"photos", "files", "media"} {
		alias(n, "home.example.org", nas)
		alias(n, "home.example.org", nas6)
	}
	for _, n := range []string{"cloud", "wiki", "git", "mail", "status", "home", "office", "vault"} {
		alias(n, "example.org", proxy)
	}
	for i, n := range []string{"printer", "switch", "router", "tv", "camera", "phone"} {
		add(n, "home.example.org", "A", fmt.Sprintf("192.0.2.%d", 20+i))
	}
	add("intranet", "lab.example.org", "A", "192.0.2.5")
	s.Add("host", map[string]string{"enabled": "1", "hostname": "", "domain": "example.org", "rr": "MX", "mx": "mail.example.org", "mxprio": "10", "ttl": "3600", "addptr": "0", "description": ""})
	s.Add("host", map[string]string{"enabled": "0", "hostname": "old", "domain": "home.example.org", "rr": "A", "server": "192.0.2.99", "ttl": "", "addptr": "1", "description": "Replaced device"})
	s.Add("dot", map[string]string{"enabled": "1", "type": "dot", "domain": "", "server": "198.51.100.53", "port": "853", "verify": "dns.example.net", "description": ""})
	s.Add("acl", map[string]string{"enabled": "1", "name": "Guests", "action": "refuse_non_local", "networks": "198.51.100.0/24", "description": ""})
	s.Add("blocklist", map[string]string{"enabled": "1", "description": "Advertising", "type": "ag", "lists": "", "allowlists": "", "blocklists": "ads.example.net", "wildcards": "", "source_nets": "", "nxdomain": "1", "address": ""})
	s.Leases = []map[string]any{{"address": "192.0.2.101", "hostname": "laptop", "if_descr": "LAN", "expire": time.Now().Add(time.Hour).Unix(), "state": "0"}, {"address": "192.0.2.102", "hostname": "tablet", "if_descr": "LAN", "expire": time.Now().Add(time.Hour).Unix(), "state": "0"}}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "firewall.example.org"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), DNSNames: []string{"firewall.example.org"}}
	raw, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: *address, Handler: s, ReadHeaderTimeout: 5 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{raw}, PrivateKey: key}}}}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
