package classify

import (
	"net/url"
	"testing"

	"github.com/nomad-andy/nomad-andy/internal/rules"
)

func TestClassify(t *testing.T) {
	tests := []struct {
		method, path, query string
		kind                Kind
		cap                 rules.Capability
		ns, job, ref        string
		body                bool
	}{
		{"GET", "/v1/jobs", "", KindJobList, rules.CapListJobs, "default", "", "", false},
		{"GET", "/v1/jobs", "namespace=*", KindJobList, rules.CapListJobs, "*", "", "", false},
		{"PUT", "/v1/jobs", "namespace=prod", KindJob, rules.CapSubmitJob, "prod", "", "", true},
		{"POST", "/v1/jobs/parse", "", KindAny, rules.CapAny, "default", "", "", false},
		{"POST", "/v1/validate/job", "", KindAny, rules.CapAny, "default", "", "", false},
		{"GET", "/v1/job/web", "", KindJob, rules.CapReadJob, "default", "web", "", false},
		{"POST", "/v1/job/web", "", KindJob, rules.CapSubmitJob, "default", "web", "", true},
		{"DELETE", "/v1/job/web", "purge=true", KindJob, rules.CapSubmitJob, "default", "web", "", false},
		{"GET", "/v1/job/web/allocations", "", KindJob, rules.CapReadJob, "default", "web", "", false},
		{"GET", "/v1/job/web/versions", "", KindJob, rules.CapReadJob, "default", "web", "", false},
		{"POST", "/v1/job/web/plan", "", KindJob, rules.CapSubmitJob, "default", "web", "", true},
		{"POST", "/v1/job/web/dispatch", "", KindJob, rules.CapDispatchJob, "default", "web", "", false},
		{"POST", "/v1/job/web/scale", "", KindJob, rules.CapScaleJob, "default", "web", "", false},
		{"GET", "/v1/job/web/scale", "", KindJob, rules.CapReadJob, "default", "web", "", false},
		{"POST", "/v1/job/web/periodic/force", "", KindJob, rules.CapSubmitJob, "default", "web", "", false},
		{"GET", "/v1/job/parent/dispatch-1-abc", "", KindJob, rules.CapReadJob, "default", "parent/dispatch-1-abc", "", false},
		{"GET", "/v1/job/parent/dispatch-1-abc/summary", "", KindJob, rules.CapReadJob, "default", "parent/dispatch-1-abc", "", false},
		{"GET", "/v1/allocations", "", KindAllocList, rules.CapReadJob, "default", "", "", false},
		{"GET", "/v1/allocation/abc", "", KindAlloc, rules.CapReadJob, "default", "", "abc", false},
		{"POST", "/v1/allocation/abc/stop", "", KindAlloc, rules.CapAllocLifecycle, "default", "", "abc", false},
		{"POST", "/v1/client/allocation/abc/restart", "", KindAlloc, rules.CapAllocLifecycle, "default", "", "abc", false},
		{"GET", "/v1/client/allocation/abc/exec", "", KindAlloc, rules.CapAllocExec, "default", "", "abc", false},
		{"GET", "/v1/client/fs/logs/abc", "task=t", KindAlloc, rules.CapReadLogs, "default", "", "abc", false},
		{"GET", "/v1/client/fs/cat/abc", "", KindAlloc, rules.CapReadFS, "default", "", "abc", false},
		{"GET", "/v1/evaluation/e1", "", KindEval, rules.CapReadJob, "default", "", "e1", false},
		{"GET", "/v1/evaluation/e1/allocations", "", KindEval, rules.CapReadJob, "default", "", "e1", false},
		{"GET", "/v1/deployment/d1", "", KindDeployment, rules.CapReadJob, "default", "", "d1", false},
		{"POST", "/v1/deployment/promote/d1", "", KindDeployment, rules.CapSubmitJob, "default", "", "d1", false},
		{"GET", "/v1/event/stream", "topic=Job", KindEvents, rules.CapReadJob, "default", "", "", false},
		{"GET", "/v1/status/leader", "", KindAny, rules.CapAny, "default", "", "", false},
		{"GET", "/v1/namespaces", "", KindNamespaceList, rules.CapAny, "default", "", "", false},
		{"GET", "/v1/namespace/prod", "", KindNamespace, rules.CapAny, "prod", "", "", false},
		{"GET", "/v1/acl/token/self", "", KindSelf, rules.CapAny, "default", "", "", false},
		{"GET", "/v1/agent/self", "", KindAgentSelf, rules.CapAny, "default", "", "", false},
	}
	for _, tc := range tests {
		q, _ := url.ParseQuery(tc.query)
		got := Classify(tc.method, tc.path, q)
		if got.Kind != tc.kind || got.Cap != tc.cap || got.Namespace != tc.ns || got.JobID != tc.job || got.RefID != tc.ref || got.BodyJob != tc.body {
			t.Errorf("%s %s?%s => %+v", tc.method, tc.path, tc.query, got)
		}
	}
}

func TestClassifyDenied(t *testing.T) {
	denied := []struct{ method, path, query string }{
		{"GET", "/v1/nodes", ""},
		{"GET", "/v1/acl/tokens", ""},
		{"POST", "/v1/acl/bootstrap", ""},
		{"GET", "/v1/operator/raft/configuration", ""},
		{"DELETE", "/v1/job/web/allocations", ""},
		{"GET", "/v1/job/", ""},
		{"POST", "/v1/client/allocation/abc/gc", ""},
		{"POST", "/v1/client/fs/logs/abc", ""},
		{"GET", "/v1/job/web", "namespace=*"},
		{"POST", "/v1/jobs", "namespace=*"},
		{"GET", "/ui/jobs", ""},
		{"GET", "/v1/evaluations/x", ""},
		{"GET", "/v1/client/fs/weird/abc", ""},
	}
	for _, tc := range denied {
		q, _ := url.ParseQuery(tc.query)
		if got := Classify(tc.method, tc.path, q); got.Kind != KindDeny {
			t.Errorf("%s %s?%s should be denied, got %+v", tc.method, tc.path, tc.query, got)
		}
	}
}
