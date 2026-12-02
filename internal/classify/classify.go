// Package classify maps incoming Nomad API requests to the resource and
// capability they need.
package classify

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/nomad-andy/nomad-andy/internal/rules"
)

// Kind is the class of a request.
type Kind string

const (
	KindDeny          Kind = "deny"           // unsupported endpoint
	KindAny           Kind = "any"            // needs only one allow rule
	KindSelf          Kind = "self"           // /v1/acl/token/self, relayed with the caller token
	KindAgentSelf     Kind = "agent-self"     // sanitized /v1/agent/self
	KindJob           Kind = "job"            // a specific job
	KindJobList       Kind = "job-list"       // filtered list of jobs
	KindAllocList     Kind = "alloc-list"     // filtered list of allocations
	KindEvalList      Kind = "eval-list"      // filtered list of evaluations
	KindDeployList    Kind = "deploy-list"    // filtered list of deployments
	KindAlloc         Kind = "alloc"          // resource belonging to an allocation
	KindEval          Kind = "eval"           // resource belonging to an evaluation
	KindDeployment    Kind = "deployment"     // resource belonging to a deployment
	KindEvents        Kind = "events"         // event stream (frame filtered)
	KindNamespaceList Kind = "namespace-list" // filtered list of namespaces
	KindNamespace     Kind = "namespace"      // a single namespace
)

// Request is the classification of an HTTP request.
type Request struct {
	Kind       Kind
	Endpoint   string
	Cap        rules.Capability
	Namespace  string // requested namespace, "default" when unspecified
	JobID      string // for KindJob
	RefID      string // allocation / evaluation / deployment ID
	BodyJob    bool   // request body carries a job that must also be authorized
	DenyReason string
}

func deny(reason string) Request { return Request{Kind: KindDeny, DenyReason: reason} }

func isWrite(m string) bool { return m == http.MethodPost || m == http.MethodPut }

// Classify inspects method, decoded URL path and query.
func Classify(method, path string, q url.Values) Request {
	ns := q.Get("namespace")
	if ns == "" {
		ns = "default"
	}
	path = strings.TrimRight(path, "/")
	if !strings.HasPrefix(path, "/v1/") {
		return deny("unsupported path")
	}
	p := strings.TrimPrefix(path, "/v1")

	r := classify(method, p, ns)
	if r.Namespace == "" {
		r.Namespace = ns
	}
	if r.Endpoint == "" {
		r.Endpoint = method + " /v1" + p
	}
	switch r.Kind {
	case KindJob:
		if ns == "*" {
			return deny("a wildcard namespace is only allowed on list endpoints")
		}
	}
	return r
}

func classify(method, p, ns string) Request {
	switch {
	case p == "/jobs":
		switch {
		case method == http.MethodGet:
			return Request{Kind: KindJobList, Cap: rules.CapListJobs}
		case isWrite(method):
			if ns == "*" {
				return deny("a wildcard namespace is only allowed on list endpoints")
			}
			return Request{Kind: KindJob, Cap: rules.CapSubmitJob, BodyJob: true}
		}
	case p == "/jobs/parse" && isWrite(method), p == "/validate/job" && isWrite(method):
		return Request{Kind: KindAny, Cap: rules.CapAny}
	case strings.HasPrefix(p, "/job/"):
		return classifyJob(method, strings.TrimPrefix(p, "/job/"))
	case p == "/allocations" && method == http.MethodGet:
		return Request{Kind: KindAllocList, Cap: rules.CapReadJob}
	case strings.HasPrefix(p, "/allocation/"):
		return classifyAlloc(method, strings.TrimPrefix(p, "/allocation/"))
	case strings.HasPrefix(p, "/client/allocation/"):
		return classifyClientAlloc(method, strings.TrimPrefix(p, "/client/allocation/"))
	case strings.HasPrefix(p, "/client/fs/"):
		return classifyFS(method, strings.TrimPrefix(p, "/client/fs/"))
	case p == "/evaluations" && method == http.MethodGet:
		return Request{Kind: KindEvalList, Cap: rules.CapReadJob}
	case strings.HasPrefix(p, "/evaluation/") && method == http.MethodGet:
		rest := strings.TrimPrefix(p, "/evaluation/")
		id, sub, _ := strings.Cut(rest, "/")
		if id != "" && (sub == "" || sub == "allocations") {
			return Request{Kind: KindEval, Cap: rules.CapReadJob, RefID: id}
		}
	case p == "/deployments" && method == http.MethodGet:
		return Request{Kind: KindDeployList, Cap: rules.CapReadJob}
	case strings.HasPrefix(p, "/deployment/"):
		return classifyDeployment(method, strings.TrimPrefix(p, "/deployment/"))
	case p == "/event/stream" && method == http.MethodGet:
		return Request{Kind: KindEvents, Cap: rules.CapReadJob}
	case p == "/status/leader" && method == http.MethodGet, p == "/regions" && method == http.MethodGet:
		return Request{Kind: KindAny, Cap: rules.CapAny}
	case p == "/agent/self" && method == http.MethodGet:
		return Request{Kind: KindAgentSelf, Cap: rules.CapAny}
	case p == "/namespaces" && method == http.MethodGet:
		return Request{Kind: KindNamespaceList, Cap: rules.CapAny}
	case strings.HasPrefix(p, "/namespace/") && method == http.MethodGet:
		name := strings.TrimPrefix(p, "/namespace/")
		if name != "" {
			return Request{Kind: KindNamespace, Cap: rules.CapAny, Namespace: name}
		}
	case p == "/acl/token/self" && method == http.MethodGet:
		return Request{Kind: KindSelf, Cap: rules.CapAny}
	}
	return deny("endpoint or method not supported by the proxy")
}

type jobRoute struct {
	suffix string
	read   rules.Capability // GET
	write  rules.Capability // POST / PUT
	del    rules.Capability // DELETE
	body   bool             // POST body carries the job
}

// Longest suffixes first. Job IDs may contain '/', so suffixes are matched
// from the end like Nomad does.
var jobRoutes = []jobRoute{
	{suffix: "/periodic/force", write: rules.CapSubmitJob},
	{suffix: "/allocations", read: rules.CapReadJob},
	{suffix: "/evaluations", read: rules.CapReadJob},
	{suffix: "/deployments", read: rules.CapReadJob},
	{suffix: "/deployment", read: rules.CapReadJob},
	{suffix: "/versions", read: rules.CapReadJob},
	{suffix: "/summary", read: rules.CapReadJob},
	{suffix: "/submission", read: rules.CapReadJob},
	{suffix: "/plan", write: rules.CapSubmitJob, body: true},
	{suffix: "/dispatch", write: rules.CapDispatchJob},
	{suffix: "/scale", read: rules.CapReadJob, write: rules.CapScaleJob},
	{suffix: "/evaluate", write: rules.CapSubmitJob},
	{suffix: "/revert", write: rules.CapSubmitJob},
	{suffix: "/stable", write: rules.CapSubmitJob},
}

func classifyJob(method, rest string) Request {
	if rest == "" {
		return deny("missing job ID")
	}
	for _, jr := range jobRoutes {
		if id, ok := strings.CutSuffix(rest, jr.suffix); ok && id != "" {
			var c rules.Capability
			switch {
			case method == http.MethodGet:
				c = jr.read
			case isWrite(method):
				c = jr.write
			}
			if c == "" {
				return deny("method not supported for this endpoint")
			}
			return Request{Kind: KindJob, Cap: c, JobID: id, BodyJob: jr.body && isWrite(method)}
		}
	}
	switch {
	case method == http.MethodGet:
		return Request{Kind: KindJob, Cap: rules.CapReadJob, JobID: rest}
	case isWrite(method):
		return Request{Kind: KindJob, Cap: rules.CapSubmitJob, JobID: rest, BodyJob: true}
	case method == http.MethodDelete:
		return Request{Kind: KindJob, Cap: rules.CapSubmitJob, JobID: rest}
	}
	return deny("method not supported for this endpoint")
}

func classifyAlloc(method, rest string) Request {
	id, sub, _ := strings.Cut(rest, "/")
	if id == "" {
		return deny("missing allocation ID")
	}
	switch {
	case sub == "" && method == http.MethodGet, sub == "services" && method == http.MethodGet:
		return Request{Kind: KindAlloc, Cap: rules.CapReadJob, RefID: id}
	case sub == "stop" && isWrite(method):
		return Request{Kind: KindAlloc, Cap: rules.CapAllocLifecycle, RefID: id}
	}
	return deny("endpoint or method not supported by the proxy")
}

func classifyClientAlloc(method, rest string) Request {
	id, sub, _ := strings.Cut(rest, "/")
	if id == "" {
		return deny("missing allocation ID")
	}
	switch {
	case (sub == "stats" || sub == "checks") && method == http.MethodGet:
		return Request{Kind: KindAlloc, Cap: rules.CapReadJob, RefID: id}
	case (sub == "restart" || sub == "signal") && isWrite(method):
		return Request{Kind: KindAlloc, Cap: rules.CapAllocLifecycle, RefID: id}
	case sub == "exec" && method == http.MethodGet:
		return Request{Kind: KindAlloc, Cap: rules.CapAllocExec, RefID: id}
	}
	return deny("endpoint or method not supported by the proxy")
}

func classifyFS(method, rest string) Request {
	if method != http.MethodGet {
		return deny("method not supported for this endpoint")
	}
	op, id, _ := strings.Cut(rest, "/")
	if id == "" {
		return deny("missing allocation ID")
	}
	switch op {
	case "logs":
		return Request{Kind: KindAlloc, Cap: rules.CapReadLogs, RefID: id}
	case "stream", "cat", "readat", "ls", "stat":
		return Request{Kind: KindAlloc, Cap: rules.CapReadFS, RefID: id}
	}
	return deny("endpoint not supported by the proxy")
}

func classifyDeployment(method, rest string) Request {
	switch {
	case method == http.MethodGet:
		if id, ok := strings.CutPrefix(rest, "allocations/"); ok && id != "" {
			return Request{Kind: KindDeployment, Cap: rules.CapReadJob, RefID: id}
		}
		if rest != "" && !strings.Contains(rest, "/") {
			return Request{Kind: KindDeployment, Cap: rules.CapReadJob, RefID: rest}
		}
	case isWrite(method):
		op, id, _ := strings.Cut(rest, "/")
		switch op {
		case "fail", "pause", "promote", "allocation-health":
			if id != "" {
				return Request{Kind: KindDeployment, Cap: rules.CapSubmitJob, RefID: id}
			}
		}
	}
	return deny("endpoint or method not supported by the proxy")
}
