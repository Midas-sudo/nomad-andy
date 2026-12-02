// Package proxy implements the Nomad-compatible API that authorizes each
// request against the job-level rules and relays it to the real Nomad.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"

	"github.com/nomad-andy/nomad-andy/internal/audit"
	"github.com/nomad-andy/nomad-andy/internal/authz"
	"github.com/nomad-andy/nomad-andy/internal/classify"
	"github.com/nomad-andy/nomad-andy/internal/nomad"
	"github.com/nomad-andy/nomad-andy/internal/rules"
)

const maxBodyBytes = 32 << 20

type ctxKey struct{}

// relayState travels with a request through the reverse proxy.
type relayState struct {
	token  string
	modify func(*http.Response) error
}

// Handler is the http.Handler serving the proxy listener.
type Handler struct {
	nomad  *nomad.Client
	engine *rules.Engine
	authz  *authz.Authorizer
	audit  *audit.Logger
	rp     *httputil.ReverseProxy
}

// New builds the proxy handler.
func New(nc *nomad.Client, engine *rules.Engine, al *audit.Logger) *Handler {
	h := &Handler{nomad: nc, engine: engine, audit: al, authz: &authz.Authorizer{Nomad: nc, Engine: engine}}
	base := nc.BaseURL()
	h.rp = &httputil.ReverseProxy{
		Transport:     nc.Transport(),
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			st, _ := pr.In.Context().Value(ctxKey{}).(*relayState)
			pr.SetURL(base)
			out := pr.Out
			out.Header.Del("Authorization")
			out.Header.Del("Cookie")
			out.Header.Del("Accept-Encoding") // keep bodies filterable
			out.Header.Del("X-Forwarded-For")
			if st != nil {
				out.Header.Set("X-Nomad-Token", st.token)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if st, _ := resp.Request.Context().Value(ctxKey{}).(*relayState); st != nil && st.modify != nil && resp.StatusCode == http.StatusOK {
				return st.modify(resp)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			slog.Error("upstream error", "path", r.URL.Path, "err", err)
			http.Error(w, "upstream Nomad is unreachable", http.StatusBadGateway)
		},
	}
	return h
}

// Token extracts the Nomad token from a request.
func Token(r *http.Request) string {
	if t := r.Header.Get("X-Nomad-Token"); t != "" {
		return t
	}
	if a := r.Header.Get("Authorization"); len(a) > 7 && strings.EqualFold(a[:7], "bearer ") {
		return strings.TrimSpace(a[7:])
	}
	return ""
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	}
	token := Token(r)
	entry := audit.Entry{Kind: "proxy", Method: r.Method, Path: r.URL.Path, Remote: remoteIP(r)}

	id, err := h.nomad.Resolve(r.Context(), token, false)
	if err != nil {
		switch {
		case errors.Is(err, nomad.ErrNoToken):
			h.finish(w, entry, http.StatusForbidden, "ACL token required", "deny", "no token supplied")
		case errors.Is(err, nomad.ErrInvalidToken):
			h.finish(w, entry, http.StatusForbidden, "ACL token not found", "deny", "token rejected by Nomad")
		default:
			slog.Error("token resolution failed", "err", err)
			h.finish(w, entry, http.StatusBadGateway, "could not validate token against Nomad", "deny", err.Error())
		}
		return
	}
	entry.Accessor, entry.TokenName, entry.Policies = id.AccessorID, id.Name, strings.Join(id.Policies, ",")

	req := classify.Classify(r.Method, r.URL.Path, r.URL.Query())
	entry.Namespace, entry.Capability = req.Namespace, string(req.Cap)
	entry.Job = req.JobID

	var bodyJobs []authz.BodyJob
	if req.BodyJob {
		var status int
		bodyJobs, status, err = readBodyJobs(w, r)
		if err != nil {
			h.finish(w, entry, status, err.Error(), "deny", err.Error())
			return
		}
	}

	v := h.authz.Authorize(r.Context(), id, req, bodyJobs)
	if v.Namespace != "" {
		entry.Namespace = v.Namespace
	}
	if v.Job != "" {
		entry.Job = v.Job
	}
	entry.RuleID = v.RuleID
	if !v.Allow {
		status := v.Status
		if status == 0 {
			status = http.StatusForbidden
		}
		msg := "Permission denied"
		if status != http.StatusForbidden {
			msg = v.Reason
		}
		h.finish(w, entry, status, msg, "deny", v.Reason)
		return
	}
	entry.Decision, entry.Reason = "allow", v.Reason
	h.audit.Log(entry)

	h.dispatch(w, r, id, token, req)
}

func (h *Handler) dispatch(w http.ResponseWriter, r *http.Request, id rules.Identity, token string, req classify.Request) {
	st := &relayState{token: h.nomad.ProxyToken()}
	switch req.Kind {
	case classify.KindSelf:
		st.token = token
	case classify.KindAgentSelf:
		h.agentSelf(w, r)
		return
	case classify.KindJobList:
		st.modify = h.filterList(id, rules.CapListJobs, "ID", "ParentID")
	case classify.KindAllocList, classify.KindEvalList, classify.KindDeployList:
		st.modify = h.filterList(id, req.Cap, "JobID", "")
	case classify.KindNamespaceList:
		st.modify = h.filterNamespaces(id)
	case classify.KindEvents:
		st.modify = h.filterEvents(id)
	}
	h.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, st)))
}

// finish writes a denial/error to the client and records it.
func (h *Handler) finish(w http.ResponseWriter, e audit.Entry, status int, msg, decision, reason string) {
	e.Decision, e.Reason = decision, reason
	h.audit.Log(e)
	http.Error(w, msg, status)
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// readBodyJobs extracts job identity from a register/plan body and restores
// the body for relaying.
func readBodyJobs(w http.ResponseWriter, r *http.Request) ([]authz.BodyJob, int, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		return nil, http.StatusRequestEntityTooLarge, errors.New("request body too large or unreadable")
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	var parsed struct {
		Job *struct {
			ID        *string
			Namespace *string
		}
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, http.StatusBadRequest, errors.New("request body is not valid JSON")
	}
	if parsed.Job == nil || parsed.Job.ID == nil || *parsed.Job.ID == "" {
		return nil, http.StatusBadRequest, errors.New("request body must contain a job with an ID")
	}
	bj := authz.BodyJob{ID: *parsed.Job.ID}
	if parsed.Job.Namespace != nil {
		bj.Namespace = *parsed.Job.Namespace
	}
	return []authz.BodyJob{bj}, 0, nil
}

// agentSelf answers /v1/agent/self with a minimal, non-sensitive subset.
func (h *Handler) agentSelf(w http.ResponseWriter, r *http.Request) {
	var full struct {
		Config map[string]json.RawMessage `json:"config"`
		Member struct{ Name string }      `json:"member"`
	}
	if err := h.nomad.Get(r.Context(), "/v1/agent/self", nil, "", &full); err != nil {
		http.Error(w, "upstream Nomad is unreachable", http.StatusBadGateway)
		return
	}
	cfg := map[string]json.RawMessage{}
	for _, k := range []string{"Region", "Datacenter", "Version"} {
		if v, ok := full.Config[k]; ok {
			cfg[k] = v
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"config": cfg,
		"member": map[string]string{"Name": full.Member.Name},
		"stats":  map[string]any{},
	})
}
