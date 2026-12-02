// Command nomad-andy is a job-level ACL proxy for HashiCorp Nomad.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nomad-andy/nomad-andy/internal/admin"
	"github.com/nomad-andy/nomad-andy/internal/audit"
	"github.com/nomad-andy/nomad-andy/internal/config"
	"github.com/nomad-andy/nomad-andy/internal/db"
	"github.com/nomad-andy/nomad-andy/internal/nomad"
	"github.com/nomad-andy/nomad-andy/internal/proxy"
	"github.com/nomad-andy/nomad-andy/internal/rules"
)

var version = "0.1.0"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err := config.LoadDotEnv(".env"); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	for _, name := range cfg.LegacyEnv {
		slog.Warn("deprecated environment variable in use; rename it to the ANDY_ form", "variable", name)
	}
	if cfg.SessionSecretGenerated {
		slog.Warn("ANDY_SESSION_SECRET is not set; using a random secret, sessions will not survive restarts")
	}

	database, err := db.Open(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer database.Close()

	nc, err := nomad.New(nomad.Options{
		Addr: cfg.NomadAddr, ProxyToken: cfg.NomadProxyToken, CACert: cfg.NomadCACert,
		SkipVerify: cfg.NomadSkipVerify, TokenCacheTT: cfg.TokenCacheTTL,
	})
	if err != nil {
		return err
	}

	engine := rules.NewEngine()
	store, err := rules.NewStore(database, engine)
	if err != nil {
		return fmt.Errorf("loading rules: %w", err)
	}
	auditLog := audit.New(database, cfg.AuditRetain)
	defer auditLog.Close()

	proxySrv := &http.Server{
		Addr:              cfg.ProxyAddr,
		Handler:           proxy.New(nc, engine, auditLog),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	adminSrv := &http.Server{
		Addr:              cfg.AdminAddr,
		Handler:           admin.New(cfg, nc, store, engine, auditLog, version).Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Surface configuration problems early, without refusing to start.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		h := nc.CheckHealth(ctx)
		switch {
		case !h.Reachable:
			slog.Warn("Nomad is not reachable", "addr", cfg.NomadAddr, "err", h.Error)
		case !h.ProxyTokenOK:
			slog.Warn("NOMAD_PROXY_TOKEN was rejected by Nomad", "err", h.ProxyError)
		case h.ProxyError != "":
			slog.Warn(h.ProxyError)
		default:
			slog.Info("connected to Nomad", "addr", cfg.NomadAddr, "leader", h.Leader, "proxyTokenType", h.ProxyType)
		}
	}()

	errCh := make(chan error, 2)
	serve := func(name string, srv *http.Server, cert, key string) {
		slog.Info("listening", "listener", name, "addr", srv.Addr, "tls", cert != "")
		var err error
		if cert != "" {
			err = srv.ListenAndServeTLS(cert, key)
		} else {
			err = srv.ListenAndServe()
		}
		if !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("%s listener: %w", name, err)
		}
	}
	go serve("proxy", proxySrv, cfg.ProxyTLSCert, cfg.ProxyTLSKey)
	go serve("admin", adminSrv, cfg.AdminTLSCert, cfg.AdminTLSKey)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	var runErr error
	select {
	case s := <-stop:
		slog.Info("shutting down", "signal", s.String())
	case runErr = <-errCh:
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = adminSrv.Shutdown(ctx)
	if err := proxySrv.Shutdown(ctx); err != nil {
		// Long-lived streams (logs, exec, events) do not end on their own.
		_ = proxySrv.Close()
	}
	return runErr
}
