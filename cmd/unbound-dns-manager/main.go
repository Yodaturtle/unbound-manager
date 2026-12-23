// Command unbound-dns-manager runs the web application, the resolver process,
// a health check or a password reset.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	product "unbound-dns-manager"
	"unbound-dns-manager/internal/auth"
	"unbound-dns-manager/internal/config"
	"unbound-dns-manager/internal/core"
	"unbound-dns-manager/internal/dnsquery"
	"unbound-dns-manager/internal/i18n"
	"unbound-dns-manager/internal/logbuf"
	"unbound-dns-manager/internal/netguard"
	"unbound-dns-manager/internal/opnsense"
	"unbound-dns-manager/internal/resolver"
	"unbound-dns-manager/internal/secretbox"
	"unbound-dns-manager/internal/server"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/store"
	"unbound-dns-manager/internal/trust"
)

func main() {
	command := "serve"
	if len(os.Args) > 1 {
		command = os.Args[1]
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var err error
	switch command {
	case "serve":
		err = serve(ctx)
	case "resolver":
		err = runResolver(ctx)
	case "healthcheck":
		err = healthcheck(ctx, len(os.Args) > 2 && os.Args[2] == "resolver")
	case "reset-password":
		username := ""
		if len(os.Args) > 2 {
			username = os.Args[2]
		}
		err = resetPassword(ctx, username)
	case "version":
		fmt.Println(product.Version)
	default:
		err = fmt.Errorf("unknown command %q (serve, resolver, healthcheck, reset-password, version)", command)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func level(name string) slog.Level {
	return map[string]slog.Level{"debug": slog.LevelDebug, "warn": slog.LevelWarn, "error": slog.LevelError}[name]
}

func runResolver(ctx context.Context) error {
	cfg, err := config.LoadResolver()
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	log.Info("resolver starting", "version", product.Version)
	return resolver.Supervise(ctx, cfg, log)
}

func healthcheck(ctx context.Context, dns bool) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if dns {
		cfg, err := config.LoadResolver()
		if err != nil {
			return err
		}
		_, err = dnsquery.Lookup(ctx, "127.0.0.1", cfg.Port, "localhost", "A")
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(cfg.ListenAddress)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort("127.0.0.1", port)+"/healthz", nil)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req) // #nosec G704 -- fixed local address
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return errors.New(res.Status)
	}
	return nil
}

func resetPassword(ctx context.Context, username string) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	path := filepath.Join(cfg.DataDir, "application.db")
	if _, err := os.Stat(path); err != nil {
		return err
	}
	db, err := store.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	u, password, err := (&auth.Service{DB: db}).ResetPassword(ctx, username)
	if err != nil {
		return err
	}
	fmt.Printf("username: %s\npassword: %s\n", u.Username, password)
	return nil
}

func serve(ctx context.Context) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logs := logbuf.New(1000)
	log := slog.New(logs.Wrap(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level(cfg.LogLevel)})))
	log.Info("starting", "version", product.Version)
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	db, err := store.Open(filepath.Join(cfg.DataDir, "application.db"))
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	box, err := secretbox.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	st, err := settings.New(db, box)
	if err != nil {
		return err
	}
	texts, err := i18n.Load(product.Locales)
	if err != nil {
		return err
	}
	certificates := &trust.Store{DB: db}
	res := resolver.New(db, st, cfg.Resolver, cfg.DataDir, product.Version, log)
	svc := &core.Service{DB: db, Settings: st, Log: log, OPNsense: opnsense.New(db, st, certificates, log, netguard.Policy{}, product.Version), Resolver: res}
	accounts := &auth.Service{DB: db, Settings: st, Box: box, Trust: certificates, Log: log.With("component", "auth"), LogFile: &auth.LogFile{Path: cfg.AuthLogFile, Log: log}}
	accounts.Init()
	if open, err := accounts.SetupRequired(ctx); err != nil {
		return err
	} else if open {
		log.Warn("setup is open: the first visitor creates the administrator account")
	}
	srv := &server.Server{Config: cfg, Core: svc, Auth: accounts, Trust: certificates, Box: box, Texts: texts, Logs: logs, Log: log}
	handler, err := srv.Handler()
	if err != nil {
		return err
	}
	go svc.OPNsense.Run(ctx, func() bool { return svc.IsActive(opnsense.Name) })
	if res.Available() {
		if err := res.Prepare(ctx); err != nil {
			return err
		}
		go res.Run(ctx)
	}
	go accounts.Run(ctx)
	go func() {
		for {
			if err := svc.Cleanup(ctx); err != nil && ctx.Err() == nil {
				log.Error("cleanup failed", "error", err.Error())
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(6 * time.Hour):
			}
		}
	}()

	web := &http.Server{Addr: cfg.ListenAddress, Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, WriteTimeout: 3 * time.Minute, IdleTimeout: 2 * time.Minute,
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
	failed := make(chan error, 1)
	go func() { failed <- web.ListenAndServe() }()
	log.Info("ready", "address", cfg.ListenAddress)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	log.Info("stopping")
	end, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return web.Shutdown(end)
}
