// Package rules contains the job-level ACL rule model and the decision engine.
package rules

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Capability is a job-level permission that rules grant or deny.
type Capability string

const (
	CapListJobs       Capability = "list-jobs"
	CapReadJob        Capability = "read-job"
	CapSubmitJob      Capability = "submit-job"
	CapDispatchJob    Capability = "dispatch-job"
	CapScaleJob       Capability = "scale-job"
	CapReadLogs       Capability = "read-logs"
	CapReadFS         Capability = "read-fs"
	CapAllocExec      Capability = "alloc-exec"
	CapAllocLifecycle Capability = "alloc-lifecycle"

	// CapAny is an internal pseudo capability used for endpoints that only
	// require the caller to hold at least one allow rule.
	CapAny Capability = "any"
)

// CapabilityInfo describes a capability for the UI.
type CapabilityInfo struct {
	ID          Capability `json:"id"`
	Label       string     `json:"label"`
	Description string     `json:"description"`
	Group       string     `json:"group"`
}

// AllCapabilities lists every grantable capability in display order.
var AllCapabilities = []CapabilityInfo{
	{CapListJobs, "List jobs", "See the job in job listings", "Jobs"},
	{CapReadJob, "Read job", "Read the job, its versions, allocations, evaluations and deployments", "Jobs"},
	{CapSubmitJob, "Submit job", "Register, update, plan, stop and revert the job", "Jobs"},
	{CapDispatchJob, "Dispatch job", "Dispatch instances of a parameterized job", "Jobs"},
	{CapScaleJob, "Scale job", "Scale task groups of the job", "Jobs"},
	{CapReadLogs, "Read logs", "Read task logs of the job's allocations", "Allocations"},
	{CapReadFS, "Read filesystem", "Browse and read files in the job's allocations", "Allocations"},
	{CapAllocExec, "Exec into allocation", "Open an interactive exec session in the job's allocations", "Allocations"},
	{CapAllocLifecycle, "Allocation lifecycle", "Stop, restart and signal the job's allocations", "Allocations"},
}

// Presets are quick-select capability bundles shown in the UI.
var Presets = []struct {
	ID    string       `json:"id"`
	Label string       `json:"label"`
	Caps  []Capability `json:"capabilities"`
}{
	{"viewer", "Viewer", []Capability{CapListJobs, CapReadJob, CapReadLogs}},
	{"operator", "Operator", []Capability{CapListJobs, CapReadJob, CapReadLogs, CapReadFS, CapAllocLifecycle, CapAllocExec}},
	{"deployer", "Deployer", []Capability{CapListJobs, CapReadJob, CapSubmitJob, CapDispatchJob, CapScaleJob, CapReadLogs, CapReadFS}},
	{"full", "Full job access", nil}, // filled in init
}

func init() {
	for i := range Presets {
		if Presets[i].ID == "full" {
			for _, c := range AllCapabilities {
				Presets[i].Caps = append(Presets[i].Caps, c.ID)
			}
		}
	}
}

// ValidCapability reports whether c is a grantable capability.
func ValidCapability(c Capability) bool {
	for _, i := range AllCapabilities {
		if i.ID == c {
			return true
		}
	}
	return false
}

// Effect of a rule.
type Effect string

const (
	EffectAllow Effect = "allow"
	EffectDeny  Effect = "deny"
)

// SubjectKind selects what a rule applies to.
type SubjectKind string

const (
	SubjectPolicy   SubjectKind = "policy"
	SubjectRole     SubjectKind = "role"
	SubjectAccessor SubjectKind = "accessor"
	SubjectAny      SubjectKind = "any"
)

// Rule grants or denies capabilities on a set of jobs to a set of tokens.
type Rule struct {
	ID           string       `json:"id"`
	Description  string       `json:"description"`
	Effect       Effect       `json:"effect"`
	SubjectKind  SubjectKind  `json:"subjectKind"`
	SubjectValue string       `json:"subjectValue"`
	Namespace    string       `json:"namespace"`
	JobPattern   string       `json:"jobPattern"`
	Capabilities []Capability `json:"capabilities"`
	Enabled      bool         `json:"enabled"`
	CreatedAt    time.Time    `json:"createdAt"`
	UpdatedAt    time.Time    `json:"updatedAt"`
	CreatedBy    string       `json:"createdBy"`
	UpdatedBy    string       `json:"updatedBy"`
}

// Normalize trims fields, applies defaults and sorts capabilities.
func (r *Rule) Normalize() {
	r.Description = strings.TrimSpace(r.Description)
	r.SubjectValue = strings.TrimSpace(r.SubjectValue)
	r.Namespace = strings.TrimSpace(r.Namespace)
	r.JobPattern = strings.TrimSpace(r.JobPattern)
	if r.Effect == "" {
		r.Effect = EffectAllow
	}
	if r.Namespace == "" {
		r.Namespace = "default"
	}
	if r.JobPattern == "" {
		r.JobPattern = "*"
	}
	if r.SubjectKind == SubjectAny {
		r.SubjectValue = ""
	}
	seen := map[Capability]bool{}
	caps := r.Capabilities[:0:0]
	for _, c := range r.Capabilities {
		if !seen[c] {
			seen[c] = true
			caps = append(caps, c)
		}
	}
	sort.Slice(caps, func(i, j int) bool { return capOrder(caps[i]) < capOrder(caps[j]) })
	r.Capabilities = caps
}

func capOrder(c Capability) int {
	for i, i2 := range AllCapabilities {
		if i2.ID == c {
			return i
		}
	}
	return len(AllCapabilities)
}

// Validate returns an error describing the first problem found.
func (r *Rule) Validate() error {
	if r.Effect != EffectAllow && r.Effect != EffectDeny {
		return fmt.Errorf("effect must be %q or %q", EffectAllow, EffectDeny)
	}
	switch r.SubjectKind {
	case SubjectPolicy, SubjectRole, SubjectAccessor:
		if r.SubjectValue == "" {
			return fmt.Errorf("subject value is required for subject kind %q", r.SubjectKind)
		}
	case SubjectAny:
	default:
		return fmt.Errorf("subject kind must be one of policy, role, accessor, any")
	}
	if len(r.Capabilities) == 0 {
		return fmt.Errorf("at least one capability is required")
	}
	for _, c := range r.Capabilities {
		if !ValidCapability(c) {
			return fmt.Errorf("unknown capability %q", c)
		}
	}
	if len(r.Description) > 500 {
		return fmt.Errorf("description too long")
	}
	for _, p := range []string{r.Namespace, r.JobPattern, r.SubjectValue} {
		if len(p) > 256 {
			return fmt.Errorf("value too long")
		}
	}
	return nil
}

// Identity is the resolved Nomad token making a request.
type Identity struct {
	AccessorID string   `json:"accessorId"`
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Policies   []string `json:"policies"`
	Roles      []string `json:"roles"`
}

// Matches reports whether the rule's subject covers the identity.
func (r *Rule) subjectMatches(id Identity) bool {
	switch r.SubjectKind {
	case SubjectAny:
		return true
	case SubjectAccessor:
		return r.SubjectValue == id.AccessorID
	case SubjectPolicy:
		for _, p := range id.Policies {
			if p == r.SubjectValue {
				return true
			}
		}
	case SubjectRole:
		for _, p := range id.Roles {
			if p == r.SubjectValue {
				return true
			}
		}
	}
	return false
}

func (r *Rule) hasCap(c Capability) bool {
	for _, x := range r.Capabilities {
		if x == c {
			return true
		}
	}
	return false
}
