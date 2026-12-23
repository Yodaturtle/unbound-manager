package resolver

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"unbound-dns-manager/internal/config"
)

const (
	policyFile = "unbound.conf"
	logPrefix  = "resolver-"
	maxLogSize = 1 << 20
)

// trustAnchorSources are the places where distributions ship the root key.
var trustAnchorSources = []string{"/usr/share/dnssec-root/trusted-key.key", "/usr/share/dns/root.key"}

var bundles = []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem"}

func firstFile(paths []string) string {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// listenAddresses returns all usable addresses of the container. Binding each
// one separately guarantees that answers carry the address of the query.
func listenAddresses() ([]netip.Addr, error) {
	list, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range list {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if ip, ok := netip.AddrFromSlice(n.IP); ok && !ip.Unmap().IsLinkLocalUnicast() {
			out = append(out, ip.Unmap())
		}
	}
	return out, nil
}

// mainConfig contains everything that depends on the container. The policies
// written by the application are included.
func mainConfig(r config.Resolver, addrs []netip.Addr, anchor string) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	line("server:")
	line(`  directory: "%s"`, r.Dir)
	line(`  chroot: ""`)
	line(`  username: ""`)
	line(`  pidfile: ""`)
	line("  do-daemonize: no")
	line("  use-syslog: no")
	line("  log-time-ascii: no")
	line("  port: %d", r.Port)
	for _, a := range addrs {
		line("  interface: %s", a)
	}
	if anchor != "" {
		line(`  auto-trust-anchor-file: "%s"`, anchor)
	}
	if f := firstFile(bundles); f != "" {
		line(`  tls-cert-bundle: "%s"`, f)
	}
	line("remote-control:")
	line("  control-enable: yes")
	for _, a := range addrs {
		line("  control-interface: %s", a)
	}
	line("  control-port: %d", r.ControlPort)
	line("  control-use-cert: yes")
	line(`  server-key-file: "%s"`, filepath.Join(r.Dir, serverKeyFile))
	line(`  server-cert-file: "%s"`, filepath.Join(r.Dir, serverCertFile))
	line(`  control-key-file: "%s"`, filepath.Join(r.Dir, controlKeyFile))
	line(`  control-cert-file: "%s"`, filepath.Join(r.Dir, controlCertFile))
	line(`include: "%s"`, filepath.Join(r.Dir, policyFile))
	return b.String()
}

// CheckConfig validates a policy file with unbound-checkconf.
func CheckConfig(ctx context.Context, r config.Resolver, policyPath string) error {
	dir, err := os.MkdirTemp("", "check-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	main := filepath.Join(dir, "main.conf")
	body := fmt.Sprintf("server:\n  directory: \"%s\"\n  chroot: \"\"\n  username: \"\"\n  pidfile: \"\"\n  use-syslog: no\n  port: %d\n  interface: 127.0.0.1\ninclude: \"%s\"\n", r.Dir, r.Port, policyPath)
	if err := os.WriteFile(main, []byte(body), 0o600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "unbound-checkconf", main).CombinedOutput() // #nosec G204 -- fixed program, generated path
	if err != nil {
		text := strings.TrimSpace(strings.ReplaceAll(string(out), dir, ""))
		if text == "" {
			text = err.Error()
		}
		return errors.New(text)
	}
	return nil
}

// Supervise runs Unbound until ctx ends. It waits for the first configuration
// and restarts the process after a failure.
func Supervise(ctx context.Context, r config.Resolver, log *slog.Logger) error {
	if !r.Available() {
		return errors.New("RESOLVER_DIR is not set")
	}
	if err := os.MkdirAll(r.StateDir, 0o700); err != nil {
		return err
	}
	anchor := filepath.Join(r.StateDir, "root.key")
	if _, err := os.Stat(anchor); errors.Is(err, os.ErrNotExist) {
		src := firstFile(trustAnchorSources)
		if src == "" {
			return errors.New("no DNSSEC root key found")
		}
		raw, err := os.ReadFile(src) // #nosec G304 -- fixed system paths
		if err != nil {
			return err
		}
		if err := os.WriteFile(anchor, raw, 0o600); err != nil { // #nosec G703 -- directory chosen by the operator
			return err
		}
	}
	waiting := false
	for {
		if _, err := os.Stat(filepath.Join(r.Dir, policyFile)); err == nil {
			break
		}
		if !waiting {
			log.Info("waiting for the first configuration")
			waiting = true
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
	delay := time.Second
	for {
		addrs, err := listenAddresses()
		if err != nil {
			return err
		}
		main := filepath.Join(r.StateDir, "main.conf")
		if err := os.WriteFile(main, []byte(mainConfig(r, addrs, anchor)), 0o600); err != nil {
			return err
		}
		started := time.Now()
		err = runUnbound(ctx, main, r.Dir)
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(started) > time.Minute {
			delay = time.Second
		}
		log.Error("resolver process ended", "error", fmt.Sprint(err), "restart_in", delay.String())
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
		delay = min(delay*2, 30*time.Second)
	}
}

func runUnbound(ctx context.Context, main, dir string) error {
	cmd := exec.CommandContext(ctx, "unbound", "-d", "-p", "-c", main) // #nosec G204 -- fixed program, generated path
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 8 * time.Second
	out, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	cmd.Stdout = os.Stdout
	if err := cmd.Start(); err != nil {
		return err
	}
	copyLog(out, dir)
	return cmd.Wait()
}

// copyLog writes the process output to standard output and to one file per day
// that the user interface reads. A size limit protects the volume.
func copyLog(r io.Reader, dir string) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fmt.Println(sc.Text())
		path := filepath.Join(dir, logPrefix+time.Now().Format(time.DateOnly)+".log")
		if info, err := os.Stat(path); err == nil && info.Size() > maxLogSize {
			continue
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- fixed name below the shared directory
		if err != nil {
			continue
		}
		_, _ = f.WriteString(sc.Text() + "\n")
		_ = f.Close()
	}
}

// logFiles returns the daily log files in chronological order.
func logFiles(dir string) []string {
	files, _ := filepath.Glob(filepath.Join(dir, logPrefix+"*.log"))
	sort.Strings(files)
	return files
}

// CleanLogs removes log files that are older than the given number of days.
func CleanLogs(dir string, days int) {
	oldest := logPrefix + time.Now().AddDate(0, 0, -days).Format(time.DateOnly) + ".log"
	for _, f := range logFiles(dir) {
		if filepath.Base(f) < oldest {
			_ = os.Remove(f)
		}
	}
}
