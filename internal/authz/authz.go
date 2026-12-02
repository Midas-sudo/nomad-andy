// Package authz turns a classified request plus a caller identity into an
// allow/deny verdict. It is shared by the proxy and the admin access tester.
package authz

import (
	"context"
	"errors"
	"net/http"

	"github.com/nomad-andy/nomad-andy/internal/classify"
	"github.com/nomad-andy/nomad-andy/internal/nomad"
	"github.com/nomad-andy/nomad-andy/internal/rules"
)

// BodyJob is a job carried in a request body (register, plan).
type BodyJob struct {
	ID        string
	Namespace string
}

// Verdict is the result of authorizing one request.
type Verdict struct {
	rules.Decision
	Namespace string
	Job       string
	// Filtered is true when the response is filtered rather than refused.
	Filtered bool
	// Status is the HTTP status to answer with when !Allow.
	Status int
}

// Authorizer evaluates requests.
type Authorizer struct {
	Nomad  *nomad.Client
	Engine *rules.Engine
}

func forbid(reason string) Verdict {
	return Verdict{Decision: rules.Decision{Allow: false, Reason: reason}, Status: http.StatusForbidden}
}

// Authorize decides whether id may perform req. bodyJobs must be supplied for
// requests whose classification has BodyJob set.
func (a *Authorizer) Authorize(ctx context.Context, id rules.Identity, req classify.Request, bodyJobs []BodyJob) Verdict {
	switch req.Kind {
	case classify.KindDeny:
		return forbid(req.DenyReason)

	case classify.KindSelf:
		return Verdict{Decision: rules.Decision{Allow: true, Reason: "caller may read its own token"}}

	case classify.KindAny, classify.KindAgentSelf:
		return a.verdict(a.Engine.Check(id, "", "", "", rules.CapAny), "", "", false)

	case classify.KindNamespaceList:
		v := a.verdict(a.Engine.Check(id, "", "", "", rules.CapAny), "", "", true)
		return v

	case classify.KindNamespace:
		if a.Engine.NamespaceVisible(id, req.Namespace) {
			return Verdict{Decision: rules.Decision{Allow: true, Reason: "namespace is covered by an allow rule"}, Namespace: req.Namespace}
		}
		return forbid("namespace " + req.Namespace + " is not covered by any rule")

	case classify.KindJobList, classify.KindAllocList, classify.KindEvalList, classify.KindDeployList, classify.KindEvents:
		return Verdict{
			Decision:  rules.Decision{Allow: true, Reason: "response is filtered to permitted jobs"},
			Namespace: req.Namespace, Filtered: true,
		}

	case classify.KindJob:
		return a.job(id, req, bodyJobs)

	case classify.KindAlloc, classify.KindEval, classify.KindDeployment:
		var ref nomad.JobRef
		var err error
		switch req.Kind {
		case classify.KindAlloc:
			ref, err = a.Nomad.JobForAlloc(ctx, req.RefID)
		case classify.KindEval:
			ref, err = a.Nomad.JobForEval(ctx, req.RefID)
		default:
			ref, err = a.Nomad.JobForDeployment(ctx, req.RefID)
		}
		if err != nil {
			var he *nomad.HTTPError
			if errors.As(err, &he) && he.Status == http.StatusNotFound {
				return Verdict{Decision: rules.Decision{Reason: "resource not found"}, Status: http.StatusNotFound}
			}
			return Verdict{Decision: rules.Decision{Reason: "could not resolve resource: " + err.Error()}, Status: http.StatusBadGateway}
		}
		return a.verdict(a.Engine.Check(id, ref.Namespace, ref.JobID, ref.ParentID, req.Cap), ref.Namespace, ref.JobID, false)
	}
	return forbid("unsupported request")
}

func (a *Authorizer) job(id rules.Identity, req classify.Request, bodyJobs []BodyJob) Verdict {
	type target struct{ ns, job string }
	var targets []target
	seen := map[target]bool{}
	add := func(ns, job string) {
		t := target{ns, job}
		if !seen[t] {
			seen[t] = true
			targets = append(targets, t)
		}
	}
	if req.JobID != "" {
		add(req.Namespace, req.JobID)
	}
	if req.BodyJob {
		if len(bodyJobs) == 0 {
			return Verdict{Decision: rules.Decision{Reason: "request body must contain a job with an ID"}, Status: http.StatusBadRequest}
		}
		for _, bj := range bodyJobs {
			if bj.ID == "" {
				return Verdict{Decision: rules.Decision{Reason: "request body must contain a job with an ID"}, Status: http.StatusBadRequest}
			}
			add(req.Namespace, bj.ID)
			if bj.Namespace != "" && bj.Namespace != "default" && bj.Namespace != req.Namespace {
				add(bj.Namespace, bj.ID)
			}
		}
	}
	if len(targets) == 0 {
		return forbid("no job in request")
	}
	var last Verdict
	for _, t := range targets {
		var d rules.Decision
		if req.BodyJob && t.job != req.JobID {
			// A job being created or replaced: match its literal ID only.
			d = a.Engine.CheckExact(id, t.ns, t.job, req.Cap)
		} else {
			d = a.Engine.Check(id, t.ns, t.job, "", req.Cap)
		}
		last = a.verdict(d, t.ns, t.job, false)
		if !d.Allow {
			return last
		}
	}
	return last
}

func (a *Authorizer) verdict(d rules.Decision, ns, job string, filtered bool) Verdict {
	v := Verdict{Decision: d, Namespace: ns, Job: job, Filtered: filtered}
	if !d.Allow {
		v.Status = http.StatusForbidden
	}
	return v
}
