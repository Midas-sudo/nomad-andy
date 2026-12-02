// Package config loads nomad-andy settings from the environment (and an
// optional .env file).
package config

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds every runtime setting of the application.
type Config struct {
	NomadAddr       string
	NomadProxyToken string
	NomadCACert     string
	NomadSkipVerify bool

	AdminPolicy          string
	AllowManagementAdmin bool

	ProxyAddr string
	AdminAddr string

	ProxyTLSCert string
	ProxyTLSKey  string
	AdminTLSCert string
	AdminTLSKey  string

	DataDir       string
	SessionSecret string
	// SessionSecretGenerated is true when no secret was configured and a
	// random one was created (sessions do not survive restarts).
	SessionSecretGenerated bool
	// LegacyEnv lists deprecated HANDY_* variables that were used in place of ANDY_*.
	LegacyEnv    []string
	SessionTTL   time.Duration
	CookieSecure bool

	TokenCacheTTL time.Duration
	AuditRetain   int

	// EnvLabel and EnvColor render the environment pill in the admin nav.
	// An empty label hides the pill.
	EnvLabel string
	EnvColor string
}

// LoadDotEnv reads KEY=VALUE pairs from path into the process environment
// without overriding variables that are already set. A missing file is not an
// error.
func LoadDotEnv(path string) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		} else if i := strings.Index(v, " #"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		if _, set := os.LookupEnv(k); !set {
			os.Setenv(k, v)
		}
	}
	return sc.Err()
}

// legacyEnv lists the deprecated HANDY_* names that were read because the
// ANDY_* equivalent was not set.
var legacyEnv []string

// lookupEnv reads an ANDY_* setting. When it is unset, the old HANDY_* name is
// used instead and recorded so the caller can warn about it.
func lookupEnv(key string) (string, bool) {
	if v, ok := os.LookupEnv(key); ok {
		return v, true
	}
	if strings.HasPrefix(key, "ANDY_") {
		old := "HANDY_" + strings.TrimPrefix(key, "ANDY_")
		if v, ok := os.LookupEnv(old); ok {
			legacyEnv = append(legacyEnv, old)
			return v, true
		}
	}
	return "", false
}

// getenv returns the value of lookupEnv, or "" when unset.
func getenv(key string) string {
	v, _ := lookupEnv(key)
	return v
}

func env(key, def string) string {
	if v, ok := lookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	v, ok := lookupEnv(key)
	if !ok || v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

func envDuration(key string, def time.Duration) (time.Duration, error) {
	v := getenv(key)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return d, nil
}

// Load builds a Config from the environment and validates it.
func Load() (*Config, error) {
	c := &Config{
		NomadAddr:            strings.TrimRight(env("NOMAD_ADDR", "http://127.0.0.1:4646"), "/"),
		NomadProxyToken:      os.Getenv("NOMAD_PROXY_TOKEN"),
		NomadCACert:          os.Getenv("NOMAD_CACERT"),
		NomadSkipVerify:      envBool("NOMAD_SKIP_VERIFY", false),
		AdminPolicy:          env("ANDY_ADMIN_POLICY", "policy-team-admin"),
		AllowManagementAdmin: envBool("ANDY_ALLOW_MANAGEMENT", false),
		ProxyAddr:            env("ANDY_PROXY_ADDR", ":14646"),
		AdminAddr:            env("ANDY_ADMIN_ADDR", ":8080"),
		ProxyTLSCert:         getenv("ANDY_PROXY_TLS_CERT"),
		ProxyTLSKey:          getenv("ANDY_PROXY_TLS_KEY"),
		AdminTLSCert:         getenv("ANDY_ADMIN_TLS_CERT"),
		AdminTLSKey:          getenv("ANDY_ADMIN_TLS_KEY"),
		DataDir:              env("ANDY_DATA_DIR", "./data"),
		SessionSecret:        getenv("ANDY_SESSION_SECRET"),
		EnvLabel:             strings.TrimSpace(getenv("ANDY_ENV_LABEL")),
		EnvColor:             strings.TrimSpace(getenv("ANDY_ENV_COLOR")),
	}
	var err error
	if c.TokenCacheTTL, err = envDuration("ANDY_TOKEN_CACHE_TTL", 15*time.Second); err != nil {
		return nil, err
	}
	if c.SessionTTL, err = envDuration("ANDY_SESSION_TTL", 12*time.Hour); err != nil {
		return nil, err
	}
	c.AuditRetain = 200000
	if v := getenv("ANDY_AUDIT_RETAIN"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 100 {
			return nil, fmt.Errorf("ANDY_AUDIT_RETAIN must be an integer >= 100")
		}
		c.AuditRetain = n
	}
	c.CookieSecure = envBool("ANDY_COOKIE_SECURE", c.AdminTLSCert != "")

	if c.SessionSecret == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		c.SessionSecret = hex.EncodeToString(b)
		c.SessionSecretGenerated = true
	}
	c.LegacyEnv = append([]string(nil), legacyEnv...)
	return c, c.Validate()
}

// Validate checks that the configuration is usable.
func (c *Config) Validate() error {
	if c.NomadProxyToken == "" {
		return errors.New("NOMAD_PROXY_TOKEN is required (a Nomad token with full access used to relay requests)")
	}
	if c.AdminPolicy == "" {
		return errors.New("ANDY_ADMIN_POLICY must not be empty")
	}
	if c.ProxyAddr == "" || c.AdminAddr == "" {
		return errors.New("ANDY_PROXY_ADDR and ANDY_ADMIN_ADDR must be set")
	}
	if sameAddr(c.ProxyAddr, c.AdminAddr) {
		return fmt.Errorf("ANDY_PROXY_ADDR and ANDY_ADMIN_ADDR must differ (both are %q)", c.ProxyAddr)
	}
	if (c.ProxyTLSCert == "") != (c.ProxyTLSKey == "") {
		return errors.New("ANDY_PROXY_TLS_CERT and ANDY_PROXY_TLS_KEY must be set together")
	}
	if (c.AdminTLSCert == "") != (c.AdminTLSKey == "") {
		return errors.New("ANDY_ADMIN_TLS_CERT and ANDY_ADMIN_TLS_KEY must be set together")
	}
	if len(c.EnvLabel) > 32 {
		return errors.New("ANDY_ENV_LABEL must be 32 characters or fewer")
	}
	if c.EnvColor != "" {
		norm, ok := normalizeHex(c.EnvColor)
		if !ok {
			return fmt.Errorf("ANDY_ENV_COLOR must be a hex color like #f59e0b (got %q)", c.EnvColor)
		}
		c.EnvColor = norm
	} else if c.EnvLabel != "" {
		c.EnvColor = "#f59e0b"
	}
	return nil
}

// normalizeHex accepts #RGB, #RRGGBB and the same forms without '#'.
func normalizeHex(s string) (string, bool) {
	s = strings.TrimPrefix(s, "#")
	if len(s) != 3 && len(s) != 6 {
		return "", false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
		default:
			return "", false
		}
	}
	return "#" + strings.ToLower(s), true
}

// sameAddr reports whether two listen addresses would collide.
func sameAddr(a, b string) bool {
	ha, pa, err1 := net.SplitHostPort(a)
	hb, pb, err2 := net.SplitHostPort(b)
	if err1 != nil || err2 != nil {
		return a == b
	}
	if pa != pb {
		return false
	}
	// Same port: collide if hosts are equal or either one is a wildcard.
	wild := func(h string) bool { return h == "" || h == "0.0.0.0" || h == "::" }
	return ha == hb || wild(ha) || wild(hb)
}
