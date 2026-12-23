// Package config reads infrastructure settings from the environment.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	ListenAddress  string
	DataDir        string
	LogLevel       string
	TrustedProxies []netip.Prefix
	AuthLogFile    string
	LegacyDataDir  string
	Resolver       Resolver
}

// Resolver describes the bundled resolver container. Dir is empty when the
// installation only manages an external service.
type Resolver struct {
	Dir         string
	StateDir    string
	Host        string
	Port        int
	ControlPort int
}

func (r Resolver) Available() bool { return r.Dir != "" }

// Value returns NAME, or the content of the file named by NAME_FILE.
func Value(name string) (string, bool, error) {
	if path := strings.TrimSpace(os.Getenv(name + "_FILE")); path != "" {
		raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304,G703 -- the operator chooses the secret file
		if err != nil {
			return "", false, fmt.Errorf("%s_FILE cannot be read: %w", name, err)
		}
		return strings.TrimSpace(string(raw)), true, nil
	}
	if v, ok := os.LookupEnv(name); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v), true, nil
	}
	return "", false, nil
}

func env(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func port(name string, fallback int) (int, error) {
	raw := env(name, "")
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("%s must be a port between 1 and 65535", name)
	}
	return n, nil
}

func Load() (*Config, error) {
	c := &Config{
		ListenAddress: env("LISTEN_ADDRESS", ":8080"),
		DataDir:       env("DATA_DIR", "/data"),
		LogLevel:      strings.ToLower(env("LOG_LEVEL", "info")),
		AuthLogFile:   env("AUTH_LOG_FILE", ""),
		LegacyDataDir: env("LEGACY_DATA_DIR", ""),
	}
	var err error
	if c.TrustedProxies, err = ParsePrefixes(env("TRUSTED_PROXIES", "")); err != nil {
		return nil, fmt.Errorf("TRUSTED_PROXIES: %w", err)
	}
	if c.Resolver, err = LoadResolver(); err != nil {
		return nil, err
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return nil, errors.New("LOG_LEVEL must be debug, info, warn or error")
	}
	return c, nil
}

func LoadResolver() (Resolver, error) {
	r := Resolver{
		Dir:      env("RESOLVER_DIR", ""),
		StateDir: env("RESOLVER_STATE_DIR", "/var/lib/unbound"),
		Host:     env("RESOLVER_HOST", "resolver"),
	}
	var err error
	if r.Port, err = port("RESOLVER_PORT", 53); err != nil {
		return r, err
	}
	r.ControlPort, err = port("RESOLVER_CONTROL_PORT", 8953)
	return r, err
}

// ParsePrefixes accepts single addresses and CIDR networks separated by commas.
func ParsePrefixes(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := ParsePrefix(part)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func ParsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return p, fmt.Errorf("%q is not a network", s)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an address", s)
	}
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen()), nil
}
