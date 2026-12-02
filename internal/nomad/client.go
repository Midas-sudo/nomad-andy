// Package nomad is a minimal client for the upstream Nomad HTTP API.
package nomad

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nomad-andy/nomad-andy/internal/rules"
)

// ErrNoToken means the caller did not supply a token.
var ErrNoToken = errors.New("ACL token required")

// ErrInvalidToken means Nomad rejected the supplied token.
var ErrInvalidToken = errors.New("ACL token not found")

// HTTPError is a non-2xx answer from Nomad.
type HTTPError struct {
	Status int
	Body   string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("nomad returned %d: %s", e.Status, strings.TrimSpace(e.Body))
}

// JobRef identifies the job an allocation, evaluation or deployment belongs to.
type JobRef struct {
	Namespace string
	JobID     string
	ParentID  string
}

// Options configure a Client.
type Options struct {
	Addr         string
	ProxyToken   string
	CACert       string
	SkipVerify   bool
	TokenCacheTT time.Duration
}

// Client talks to the real Nomad cluster.
type Client struct {
	base       *url.URL
	proxyToken string
	transport  *http.Transport
	hc         *http.Client

	identities *ttlCache[rules.Identity]
	roles      *ttlCache[[]string]
	refs       *ttlCache[JobRef]

	mu    sync.Mutex
	stats Stats
}

// Stats are simple cache counters shown on the health page.
type Stats struct {
	TokenHits   uint64 `json:"tokenCacheHits"`
	TokenMisses uint64 `json:"tokenCacheMisses"`
	RefHits     uint64 `json:"refCacheHits"`
	RefMisses   uint64 `json:"refCacheMisses"`
}

// New builds a Client.
func New(o Options) (*Client, error) {
	u, err := url.Parse(o.Addr)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid NOMAD_ADDR %q", o.Addr)
	}
	tlsCfg := &tls.Config{InsecureSkipVerify: o.SkipVerify, MinVersion: tls.VersionTLS12}
	if o.CACert != "" {
		pem, err := os.ReadFile(o.CACert)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("NOMAD_CACERT %s contains no certificates", o.CACert)
		}
		tlsCfg.RootCAs = pool
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   10 * time.Second,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 0, // blocking queries and streams may take long
	}
	ttl := o.TokenCacheTT
	return &Client{
		base:       u,
		proxyToken: o.ProxyToken,
		transport:  tr,
		hc:         &http.Client{Transport: tr},
		identities: newTTLCache[rules.Identity](ttl),
		roles:      newTTLCache[[]string](ttl),
		refs:       newTTLCache[JobRef](10 * time.Minute),
	}, nil
}

// BaseURL is the upstream Nomad address.
func (c *Client) BaseURL() *url.URL { return c.base }

// Transport is the shared upstream transport (used by the reverse proxy).
func (c *Client) Transport() http.RoundTripper { return c.transport }

// ProxyToken is the privileged token injected into relayed requests.
func (c *Client) ProxyToken() string { return c.proxyToken }

// Stats returns cache counters.
func (c *Client) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

// Get performs a GET and decodes the JSON answer into out. token is the
// Nomad token to authenticate with; pass "" to use the privileged proxy token.
func (c *Client) Get(ctx context.Context, path string, q url.Values, token string, out any) error {
	if token == "" {
		token = c.proxyToken
	}
	u := *c.base
	u.Path = strings.TrimRight(c.base.Path, "/") + path
	if q != nil {
		u.RawQuery = q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Nomad-Token", token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return &HTTPError{Status: resp.StatusCode, Body: string(body)}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(body, out)
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

type tokenSelf struct {
	AccessorID string
	Name       string
	Type       string
	Policies   []string
	Roles      []struct{ ID, Name string }
}

// Resolve validates token against Nomad and returns the caller identity with
// roles expanded into policies. Results are cached for the configured TTL
// unless fresh is true.
func (c *Client) Resolve(ctx context.Context, token string, fresh bool) (rules.Identity, error) {
	if token == "" {
		return rules.Identity{}, ErrNoToken
	}
	key := hashToken(token)
	if !fresh {
		if id, ok := c.identities.get(key); ok {
			c.count(func(s *Stats) { s.TokenHits++ })
			return id, nil
		}
	}
	c.count(func(s *Stats) { s.TokenMisses++ })
	var ts tokenSelf
	if err := c.Get(ctx, "/v1/acl/token/self", nil, token, &ts); err != nil {
		var he *HTTPError
		if errors.As(err, &he) && isBadToken(he) {
			return rules.Identity{}, ErrInvalidToken
		}
		return rules.Identity{}, err
	}
	id := rules.Identity{AccessorID: ts.AccessorID, Name: ts.Name, Type: ts.Type}
	pol := map[string]bool{}
	for _, p := range ts.Policies {
		pol[p] = true
	}
	for _, r := range ts.Roles {
		id.Roles = append(id.Roles, r.Name)
		ps, err := c.rolePolicies(ctx, r.ID)
		if err != nil {
			return rules.Identity{}, fmt.Errorf("expanding role %s: %w", r.Name, err)
		}
		for _, p := range ps {
			pol[p] = true
		}
	}
	for p := range pol {
		id.Policies = append(id.Policies, p)
	}
	sort.Strings(id.Policies)
	sort.Strings(id.Roles)
	c.identities.set(key, id)
	return id, nil
}

// isBadToken reports whether Nomad's answer to token/self means "this token is
// not valid" (as opposed to Nomad being unavailable). Malformed secrets make
// recent Nomad versions answer 500 with a token-parsing message.
func isBadToken(he *HTTPError) bool {
	switch he.Status {
	case http.StatusForbidden, http.StatusUnauthorized, http.StatusNotFound:
		return true
	case http.StatusBadRequest, http.StatusInternalServerError:
		b := strings.ToLower(he.Body)
		return strings.Contains(b, "token") && (strings.Contains(b, "parse") || strings.Contains(b, "invalid") || strings.Contains(b, "not found"))
	}
	return false
}

func (c *Client) rolePolicies(ctx context.Context, roleID string) ([]string, error) {
	if ps, ok := c.roles.get(roleID); ok {
		return ps, nil
	}
	var role struct {
		Policies []struct{ Name string }
	}
	if err := c.Get(ctx, "/v1/acl/role/"+url.PathEscape(roleID), nil, "", &role); err != nil {
		return nil, err
	}
	var out []string
	for _, p := range role.Policies {
		out = append(out, p.Name)
	}
	c.roles.set(roleID, out)
	return out, nil
}

func (c *Client) count(f func(*Stats)) {
	c.mu.Lock()
	f(&c.stats)
	c.mu.Unlock()
}

// JobForAlloc finds the job owning an allocation.
func (c *Client) JobForAlloc(ctx context.Context, allocID string) (JobRef, error) {
	return c.lookupRef(ctx, "alloc/"+allocID, "/v1/allocation/"+url.PathEscape(allocID), func(b json.RawMessage) (JobRef, error) {
		var a struct {
			Namespace string
			JobID     string
			Job       *struct{ ParentID string }
		}
		if err := json.Unmarshal(b, &a); err != nil {
			return JobRef{}, err
		}
		r := JobRef{Namespace: a.Namespace, JobID: a.JobID}
		if a.Job != nil {
			r.ParentID = a.Job.ParentID
		}
		return r, nil
	})
}

// JobForEval finds the job owning an evaluation.
func (c *Client) JobForEval(ctx context.Context, evalID string) (JobRef, error) {
	return c.lookupRef(ctx, "eval/"+evalID, "/v1/evaluation/"+url.PathEscape(evalID), simpleRef)
}

// JobForDeployment finds the job owning a deployment.
func (c *Client) JobForDeployment(ctx context.Context, depID string) (JobRef, error) {
	return c.lookupRef(ctx, "dep/"+depID, "/v1/deployment/"+url.PathEscape(depID), simpleRef)
}

func simpleRef(b json.RawMessage) (JobRef, error) {
	var a struct{ Namespace, JobID string }
	if err := json.Unmarshal(b, &a); err != nil {
		return JobRef{}, err
	}
	return JobRef{Namespace: a.Namespace, JobID: a.JobID}, nil
}

func (c *Client) lookupRef(ctx context.Context, key, path string, parse func(json.RawMessage) (JobRef, error)) (JobRef, error) {
	if r, ok := c.refs.get(key); ok {
		c.count(func(s *Stats) { s.RefHits++ })
		return r, nil
	}
	c.count(func(s *Stats) { s.RefMisses++ })
	var raw json.RawMessage
	if err := c.Get(ctx, path, url.Values{"namespace": {"*"}}, "", &raw); err != nil {
		return JobRef{}, err
	}
	r, err := parse(raw)
	if err != nil {
		return JobRef{}, err
	}
	if r.JobID == "" {
		return JobRef{}, fmt.Errorf("%s has no job", path)
	}
	c.refs.set(key, r)
	return r, nil
}

// ---- admin lookups -------------------------------------------------------

// Policies lists ACL policy names.
func (c *Client) Policies(ctx context.Context) ([]NamedItem, error) {
	var raw []struct{ Name, Description string }
	if err := c.Get(ctx, "/v1/acl/policies", nil, "", &raw); err != nil {
		return nil, err
	}
	out := make([]NamedItem, 0, len(raw))
	for _, p := range raw {
		out = append(out, NamedItem{Name: p.Name, Description: p.Description})
	}
	return out, nil
}

// Roles lists ACL roles.
func (c *Client) Roles(ctx context.Context) ([]NamedItem, error) {
	var raw []struct{ ID, Name, Description string }
	if err := c.Get(ctx, "/v1/acl/roles", nil, "", &raw); err != nil {
		return nil, err
	}
	out := make([]NamedItem, 0, len(raw))
	for _, p := range raw {
		out = append(out, NamedItem{ID: p.ID, Name: p.Name, Description: p.Description})
	}
	return out, nil
}

// Namespaces lists Nomad namespaces.
func (c *Client) Namespaces(ctx context.Context) ([]NamedItem, error) {
	var raw []struct{ Name, Description string }
	if err := c.Get(ctx, "/v1/namespaces", nil, "", &raw); err != nil {
		return nil, err
	}
	out := make([]NamedItem, 0, len(raw))
	for _, p := range raw {
		out = append(out, NamedItem{Name: p.Name, Description: p.Description})
	}
	return out, nil
}

// TokenInfo is a non-secret view of an ACL token.
type TokenInfo struct {
	AccessorID string   `json:"accessorId"`
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Policies   []string `json:"policies"`
	Roles      []string `json:"roles"`
}

// Tokens lists ACL tokens (without secrets).
func (c *Client) Tokens(ctx context.Context) ([]TokenInfo, error) {
	var raw []struct {
		AccessorID string
		Name       string
		Type       string
		Policies   []string
		Roles      []struct{ Name string }
	}
	if err := c.Get(ctx, "/v1/acl/tokens", nil, "", &raw); err != nil {
		return nil, err
	}
	out := make([]TokenInfo, 0, len(raw))
	for _, t := range raw {
		ti := TokenInfo{AccessorID: t.AccessorID, Name: t.Name, Type: t.Type, Policies: t.Policies}
		for _, r := range t.Roles {
			ti.Roles = append(ti.Roles, r.Name)
		}
		out = append(out, ti)
	}
	return out, nil
}

// JobInfo summarizes a job for the UI.
type JobInfo struct {
	ID        string `json:"id"`
	ParentID  string `json:"parentId,omitempty"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Type      string `json:"type"`
	Status    string `json:"status"`
}

// Jobs lists jobs across all namespaces.
func (c *Client) Jobs(ctx context.Context) ([]JobInfo, error) {
	var raw []struct{ ID, ParentID, Name, Namespace, Type, Status string }
	if err := c.Get(ctx, "/v1/jobs", url.Values{"namespace": {"*"}}, "", &raw); err != nil {
		return nil, err
	}
	out := make([]JobInfo, 0, len(raw))
	for _, j := range raw {
		out = append(out, JobInfo{ID: j.ID, ParentID: j.ParentID, Name: j.Name, Namespace: j.Namespace, Type: j.Type, Status: j.Status})
	}
	return out, nil
}

// NamedItem is a generic named Nomad object.
type NamedItem struct {
	ID          string `json:"id,omitempty"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// Health checks connectivity and the proxy token.
type Health struct {
	Reachable    bool     `json:"reachable"`
	Error        string   `json:"error,omitempty"`
	Leader       string   `json:"leader,omitempty"`
	LatencyMs    int64    `json:"latencyMs"`
	ProxyTokenOK bool     `json:"proxyTokenOk"`
	ProxyType    string   `json:"proxyTokenType,omitempty"`
	ProxyName    string   `json:"proxyTokenName,omitempty"`
	ProxyPolicy  []string `json:"proxyTokenPolicies,omitempty"`
	ProxyError   string   `json:"proxyTokenError,omitempty"`
}

// CheckHealth probes Nomad.
func (c *Client) CheckHealth(ctx context.Context) Health {
	h := Health{}
	start := time.Now()
	var leader string
	if err := c.Get(ctx, "/v1/status/leader", nil, "", &leader); err != nil {
		h.Error = err.Error()
		return h
	}
	h.Reachable = true
	h.Leader = leader
	h.LatencyMs = time.Since(start).Milliseconds()
	var ts tokenSelf
	if err := c.Get(ctx, "/v1/acl/token/self", nil, "", &ts); err != nil {
		h.ProxyError = err.Error()
		return h
	}
	h.ProxyTokenOK = true
	h.ProxyType = ts.Type
	h.ProxyName = ts.Name
	h.ProxyPolicy = ts.Policies
	if ts.Type != "management" {
		h.ProxyError = "proxy token is not a management token; some requests may fail unless its policies grant full access"
	}
	return h
}

// ---- tiny TTL cache ------------------------------------------------------

type ttlEntry[V any] struct {
	v   V
	exp time.Time
}

type ttlCache[V any] struct {
	ttl time.Duration
	mu  sync.Mutex
	m   map[string]ttlEntry[V]
}

func newTTLCache[V any](ttl time.Duration) *ttlCache[V] {
	return &ttlCache[V]{ttl: ttl, m: map[string]ttlEntry[V]{}}
}

func (c *ttlCache[V]) get(k string) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if !ok || time.Now().After(e.exp) {
		if ok {
			delete(c.m, k)
		}
		var zero V
		return zero, false
	}
	return e.v, true
}

func (c *ttlCache[V]) set(k string, v V) {
	if c.ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) > 10000 {
		now := time.Now()
		for key, e := range c.m {
			if now.After(e.exp) {
				delete(c.m, key)
			}
		}
		if len(c.m) > 10000 {
			c.m = map[string]ttlEntry[V]{}
		}
	}
	c.m[k] = ttlEntry[V]{v: v, exp: time.Now().Add(c.ttl)}
}
