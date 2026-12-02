// Package admin serves the management REST API and web UI.
package admin

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nomad-andy/nomad-andy/internal/audit"
	"github.com/nomad-andy/nomad-andy/internal/authz"
	"github.com/nomad-andy/nomad-andy/internal/classify"
	"github.com/nomad-andy/nomad-andy/internal/config"
	"github.com/nomad-andy/nomad-andy/internal/nomad"
	"github.com/nomad-andy/nomad-andy/internal/rules"
	"github.com/nomad-andy/nomad-andy/internal/webui"
)

const revalidateEvery = time.Minute

type ctxKey struct{}

// Server is the admin HTTP handler.
type Server struct {
	cfg      *config.Config
	nomad    *nomad.Client
	store    *rules.Store
	engine   *rules.Engine
	audit    *audit.Logger
	authz    *authz.Authorizer
	sessions *Sessions
	limiter  *limiter
	version  string
	started  time.Time
}

// New builds the admin server.
func New(cfg *config.Config, nc *nomad.Client, store *rules.Store, engine *rules.Engine, al *audit.Logger, version string) *Server {
	return &Server{
		cfg: cfg, nomad: nc, store: store, engine: engine, audit: al,
		authz:    &authz.Authorizer{Nomad: nc, Engine: engine},
		sessions: NewSessions(cfg.SessionSecret, cfg.SessionTTL),
		limiter:  newLimiter(10, time.Minute),
		version:  version,
		started:  time.Now(),
	}
}

// Handler returns the routed handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.auth(s.logout))
	mux.HandleFunc("GET /api/session", s.auth(s.session))
	mux.HandleFunc("GET /api/meta", s.auth(s.meta))

	mux.HandleFunc("GET /api/rules", s.auth(s.listRules))
	mux.HandleFunc("POST /api/rules", s.auth(s.createRule))
	mux.HandleFunc("GET /api/rules/{id}", s.auth(s.getRule))
	mux.HandleFunc("PUT /api/rules/{id}", s.auth(s.updateRule))
	mux.HandleFunc("DELETE /api/rules/{id}", s.auth(s.deleteRule))

	mux.HandleFunc("GET /api/nomad/policies", s.auth(s.lookup(func(c context.Context) (any, error) { return s.nomad.Policies(c) })))
	mux.HandleFunc("GET /api/nomad/roles", s.auth(s.lookup(func(c context.Context) (any, error) { return s.nomad.Roles(c) })))
	mux.HandleFunc("GET /api/nomad/namespaces", s.auth(s.lookup(func(c context.Context) (any, error) { return s.nomad.Namespaces(c) })))
	mux.HandleFunc("GET /api/nomad/tokens", s.auth(s.lookup(func(c context.Context) (any, error) { return s.nomad.Tokens(c) })))
	mux.HandleFunc("GET /api/nomad/jobs", s.auth(s.jobs))

	mux.HandleFunc("POST /api/test", s.auth(s.test))
	mux.HandleFunc("GET /api/audit", s.auth(s.auditList))
	mux.HandleFunc("GET /api/health", s.auth(s.health))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeErr(w, http.StatusNotFound, "not found") })
	mux.Handle("/", webui.Handler())
	return secureHeaders(mux)
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// ---- helpers --------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) isAdmin(id rules.Identity) bool {
	if slices.Contains(id.Policies, s.cfg.AdminPolicy) {
		return true
	}
	return s.cfg.AllowManagementAdmin && id.Type == "management"
}

func sessionFrom(r *http.Request) *Session {
	sess, _ := r.Context().Value(ctxKey{}).(*Session)
	return sess
}

func (s *Server) adminAudit(r *http.Request, sess *Session, reason string) {
	s.audit.Log(audit.Entry{
		Kind: "admin", Accessor: sess.Identity.AccessorID, TokenName: sess.Identity.Name,
		Policies: strings.Join(sess.Identity.Policies, ","), Method: r.Method, Path: r.URL.Path,
		Decision: "allow", Reason: reason, Remote: clientIP(r),
	})
}

// auth wraps a handler with session, revalidation and CSRF checks.
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "not signed in")
			return
		}
		sess, ok := s.sessions.Lookup(c.Value)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		if time.Since(sess.LastValidated) > revalidateEvery {
			id, err := s.nomad.Resolve(r.Context(), sess.Token, true)
			switch {
			case err == nil && s.isAdmin(id):
				s.sessions.Touch(sess, id)
			case err != nil && !errors.Is(err, nomad.ErrInvalidToken) && !errors.Is(err, nomad.ErrNoToken):
				// Nomad is unreachable: keep the session but do not extend validation.
				slog.Warn("session revalidation failed", "err", err)
			default:
				s.sessions.Delete(sess.ID)
				writeErr(w, http.StatusUnauthorized, "session is no longer valid")
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(sess.CSRF)) != 1 {
				writeErr(w, http.StatusForbidden, "invalid CSRF token")
				return
			}
			if o := r.Header.Get("Origin"); o != "" {
				if u, err := url.Parse(o); err != nil || u.Host != r.Host {
					writeErr(w, http.StatusForbidden, "cross-origin request refused")
					return
				}
			}
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess)))
	}
}

// ---- session endpoints ----------------------------------------------------

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.limiter.Allowed(ip) {
		w.Header().Set("Retry-After", "60")
		writeErr(w, http.StatusTooManyRequests, "too many failed attempts, try again in a minute")
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if !decode(w, r, &body) {
		return
	}
	token := strings.TrimSpace(body.Token)
	fail := func(status int, msg string, id rules.Identity) {
		s.limiter.Fail(ip)
		s.audit.Log(audit.Entry{Kind: "admin", Accessor: id.AccessorID, TokenName: id.Name, Method: "POST", Path: "/api/login",
			Decision: "deny", Reason: msg, Remote: ip})
		writeErr(w, status, msg)
	}
	if token == "" {
		fail(http.StatusBadRequest, "a Nomad token is required", rules.Identity{})
		return
	}
	id, err := s.nomad.Resolve(r.Context(), token, true)
	switch {
	case errors.Is(err, nomad.ErrInvalidToken):
		fail(http.StatusUnauthorized, "Nomad rejected this token", rules.Identity{})
		return
	case err != nil:
		slog.Error("login: nomad error", "err", err)
		writeErr(w, http.StatusBadGateway, "could not reach Nomad to validate the token")
		return
	}
	if !s.isAdmin(id) {
		fail(http.StatusForbidden, "this token does not have the required policy: "+s.cfg.AdminPolicy, id)
		return
	}
	sess, cookie := s.sessions.Create(token, id)
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: cookie, Path: "/", HttpOnly: true, Secure: s.cfg.CookieSecure,
		SameSite: http.SameSiteStrictMode, Expires: sess.Expires,
	})
	s.audit.Log(audit.Entry{Kind: "admin", Accessor: id.AccessorID, TokenName: id.Name, Policies: strings.Join(id.Policies, ","),
		Method: "POST", Path: "/api/login", Decision: "allow", Reason: "signed in", Remote: ip})
	writeJSON(w, http.StatusOK, sessionBody(sess))
}

func sessionBody(sess *Session) map[string]any {
	return map[string]any{"identity": sess.Identity, "csrfToken": sess.CSRF, "expiresAt": sess.Expires}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	s.sessions.Delete(sess.ID)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, sessionBody(sessionFrom(r)))
}

func (s *Server) meta(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"capabilities": rules.AllCapabilities,
		"presets":      rules.Presets,
		"adminPolicy":  s.cfg.AdminPolicy,
		"proxyAddr":    s.cfg.ProxyAddr,
		"nomadAddr":    s.cfg.NomadAddr,
		"version":      s.version,
		"envLabel":     s.cfg.EnvLabel,
		"envColor":     s.cfg.EnvColor,
	})
}

// ---- rules ------------------------------------------------------------------

func (s *Server) listRules(w http.ResponseWriter, r *http.Request) {
	rs, err := s.store.List()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rs)
}

func (s *Server) getRule(w http.ResponseWriter, r *http.Request) {
	rule, err := s.store.Get(r.PathValue("id"))
	if errors.Is(err, rules.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "rule not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

func (s *Server) createRule(w http.ResponseWriter, r *http.Request) {
	var in rules.Rule
	if !decode(w, r, &in) {
		return
	}
	sess := sessionFrom(r)
	out, err := s.store.Create(in, actor(sess))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.adminAudit(r, sess, "created rule "+out.ID+": "+describe(out))
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) updateRule(w http.ResponseWriter, r *http.Request) {
	var in rules.Rule
	if !decode(w, r, &in) {
		return
	}
	sess := sessionFrom(r)
	out, err := s.store.Update(r.PathValue("id"), in, actor(sess))
	if errors.Is(err, rules.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "rule not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.adminAudit(r, sess, "updated rule "+out.ID+": "+describe(out))
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) deleteRule(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id := r.PathValue("id")
	if err := s.store.Delete(id); errors.Is(err, rules.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "rule not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.adminAudit(r, sess, "deleted rule "+id)
	w.WriteHeader(http.StatusNoContent)
}

func actor(sess *Session) string {
	if sess.Identity.Name != "" {
		return sess.Identity.Name + " (" + sess.Identity.AccessorID + ")"
	}
	return sess.Identity.AccessorID
}

func describe(r rules.Rule) string {
	caps := make([]string, len(r.Capabilities))
	for i, c := range r.Capabilities {
		caps[i] = string(c)
	}
	subj := string(r.SubjectKind)
	if r.SubjectValue != "" {
		subj += ":" + r.SubjectValue
	}
	return string(r.Effect) + " " + subj + " on " + r.Namespace + "/" + r.JobPattern + " [" + strings.Join(caps, ",") + "]"
}

// ---- Nomad lookups ----------------------------------------------------------

func (s *Server) lookup(f func(context.Context) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		v, err := f(ctx)
		if err != nil {
			slog.Error("nomad lookup failed", "path", r.URL.Path, "err", err)
			writeErr(w, http.StatusBadGateway, "Nomad lookup failed: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, v)
	}
}

func (s *Server) jobs(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	all, err := s.nomad.Jobs(ctx)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "Nomad lookup failed: "+err.Error())
		return
	}
	nsPat := r.URL.Query().Get("namespace")
	pat := r.URL.Query().Get("pattern")
	out := make([]nomad.JobInfo, 0, len(all))
	for _, j := range all {
		if nsPat != "" && !rules.Glob(nsPat, j.Namespace) {
			continue
		}
		if pat != "" && !rules.Glob(pat, j.ID) {
			continue
		}
		out = append(out, j)
	}
	sort.Slice(out, func(i, k int) bool {
		if out[i].Namespace != out[k].Namespace {
			return out[i].Namespace < out[k].Namespace
		}
		return out[i].ID < out[k].ID
	})
	writeJSON(w, http.StatusOK, out)
}

// ---- access tester ------------------------------------------------------------

type testSubject struct {
	Token      string   `json:"token"`
	AccessorID string   `json:"accessorId"`
	Name       string   `json:"name"`
	Policies   []string `json:"policies"`
	Roles      []string `json:"roles"`
}

type testRequest struct {
	Subject testSubject `json:"subject"`
	Method  string      `json:"method"`
	Path    string      `json:"path"`
	// JobID is the job carried in the request body, for register/plan calls.
	JobID        string `json:"jobId"`
	JobNamespace string `json:"jobNamespace"`
}

func (s *Server) test(w http.ResponseWriter, r *http.Request) {
	var in testRequest
	if !decode(w, r, &in) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	var id rules.Identity
	if t := strings.TrimSpace(in.Subject.Token); t != "" {
		var err error
		id, err = s.nomad.Resolve(ctx, t, true)
		if err != nil {
			if errors.Is(err, nomad.ErrInvalidToken) {
				writeErr(w, http.StatusBadRequest, "Nomad rejected the supplied token")
			} else {
				writeErr(w, http.StatusBadGateway, err.Error())
			}
			return
		}
	} else {
		id = rules.Identity{AccessorID: in.Subject.AccessorID, Name: in.Subject.Name, Type: "client", Policies: in.Subject.Policies, Roles: in.Subject.Roles}
	}

	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodGet
	}
	rawPath := strings.TrimSpace(in.Path)
	u, err := url.Parse(rawPath)
	if err != nil || !strings.HasPrefix(u.Path, "/v1/") {
		writeErr(w, http.StatusBadRequest, "path must look like /v1/job/<id>?namespace=<ns>")
		return
	}
	req := classify.Classify(method, u.Path, u.Query())
	var bodyJobs []authz.BodyJob
	if req.BodyJob && in.JobID != "" {
		bodyJobs = []authz.BodyJob{{ID: in.JobID, Namespace: in.JobNamespace}}
	}
	v := s.authz.Authorize(ctx, id, req, bodyJobs)

	resp := map[string]any{
		"identity": id,
		"classification": map[string]any{
			"kind": req.Kind, "endpoint": req.Endpoint, "capability": req.Cap, "namespace": req.Namespace,
			"jobId": req.JobID, "refId": req.RefID, "needsBodyJob": req.BodyJob,
		},
		"decision": map[string]any{
			"allow": v.Allow, "reason": v.Reason, "ruleId": v.RuleID, "matchedRules": v.Matched,
			"namespace": v.Namespace, "job": v.Job, "filtered": v.Filtered, "status": v.Status,
		},
	}
	switch req.Kind {
	case classify.KindJobList:
		if jobs, err := s.nomad.Jobs(ctx); err == nil {
			visible := []nomad.JobInfo{}
			qns := req.Namespace
			for _, j := range jobs {
				if qns != "*" && qns != j.Namespace {
					continue
				}
				if s.engine.Check(id, j.Namespace, j.ID, j.ParentID, rules.CapListJobs).Allow {
					visible = append(visible, j)
				}
			}
			resp["visibleJobs"] = visible
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---- audit & health ---------------------------------------------------------------

func (s *Server) auditList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	var caps []string
	for _, v := range q["capability"] {
		for _, c := range strings.Split(v, ",") {
			if c = strings.TrimSpace(c); c != "" {
				caps = append(caps, c)
			}
		}
	}
	entries, err := s.audit.List(r.Context(), audit.Query{
		Decision: q.Get("decision"), Kind: q.Get("kind"), Capabilities: caps, Text: q.Get("q"), Before: before, Limit: limit,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	rs := s.engine.Rules()
	enabled := 0
	for _, x := range rs {
		if x.Enabled {
			enabled++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nomad":         s.nomad.CheckHealth(ctx),
		"nomadAddr":     s.cfg.NomadAddr,
		"cache":         s.nomad.Stats(),
		"rules":         map[string]int{"total": len(rs), "enabled": enabled},
		"auditDropped":  s.audit.Dropped(),
		"version":       s.version,
		"uptimeSec":     int(time.Since(s.started).Seconds()),
		"tokenCacheTtl": s.cfg.TokenCacheTTL.String(),
	})
}
