package rules

import (
	"strings"
	"sync/atomic"
)

// Glob matches s against pattern where '*' matches any (possibly empty)
// sequence of characters, including '/', and '?' matches exactly one character.
func Glob(pattern, s string) bool {
	p, i := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star = p
			mark = i
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p++
			i++
		case star >= 0:
			p = star + 1
			mark++
			i = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// JobCandidates returns the job IDs a rule pattern is matched against. Child
// jobs of parameterized and periodic jobs ("parent/dispatch-123",
// "parent/periodic-123") are also covered by rules written for the parent.
func JobCandidates(jobID, parentID string) []string {
	c := []string{jobID}
	if parentID != "" && parentID != jobID {
		return append(c, parentID)
	}
	for _, marker := range []string{"/dispatch-", "/periodic-"} {
		if i := strings.LastIndex(jobID, marker); i > 0 {
			return append(c, jobID[:i])
		}
	}
	return c
}

// Decision is the outcome of an authorization check.
type Decision struct {
	Allow   bool     `json:"allow"`
	Reason  string   `json:"reason"`
	RuleID  string   `json:"ruleId,omitempty"`
	Matched []string `json:"matchedRules,omitempty"`
}

// Engine evaluates requests against an immutable snapshot of the rules.
type Engine struct {
	snap atomic.Pointer[[]Rule]
}

// NewEngine returns an empty engine (everything denied).
func NewEngine() *Engine {
	e := &Engine{}
	empty := []Rule{}
	e.snap.Store(&empty)
	return e
}

// Set replaces the active rule snapshot.
func (e *Engine) Set(rules []Rule) {
	cp := make([]Rule, len(rules))
	copy(cp, rules)
	e.snap.Store(&cp)
}

// Rules returns the current snapshot (callers must not modify it).
func (e *Engine) Rules() []Rule { return *e.snap.Load() }

// Check decides whether id may exercise capability c on the job in namespace.
// parentID is the parent job of a dispatched/periodic child, if any.
func (e *Engine) Check(id Identity, namespace, jobID, parentID string, c Capability) Decision {
	return e.check(id, namespace, JobCandidates(jobID, parentID), jobID, c)
}

// CheckExact is like Check but only matches the literal job ID (used for jobs
// that are being created, where the parent heuristic must not apply).
func (e *Engine) CheckExact(id Identity, namespace, jobID string, c Capability) Decision {
	return e.check(id, namespace, []string{jobID}, jobID, c)
}

func (e *Engine) check(id Identity, namespace string, jobs []string, jobID string, c Capability) Decision {
	if c == CapAny {
		return e.hasAnyAllow(id)
	}
	var allow *Rule
	var matched []string
	for _, r := range e.Rules() {
		r := r
		if !r.Enabled || !r.hasCap(c) || !r.subjectMatches(id) || !Glob(r.Namespace, namespace) {
			continue
		}
		ok := false
		for _, j := range jobs {
			if Glob(r.JobPattern, j) {
				ok = true
				break
			}
		}
		if !ok {
			continue
		}
		matched = append(matched, r.ID)
		if r.Effect == EffectDeny {
			return Decision{Allow: false, RuleID: r.ID, Matched: matched, Reason: "denied by rule " + label(r)}
		}
		if allow == nil {
			allow = &r
		}
	}
	if allow != nil {
		return Decision{Allow: true, RuleID: allow.ID, Matched: matched, Reason: "allowed by rule " + label(*allow)}
	}
	return Decision{Allow: false, Reason: "no rule grants " + string(c) + " on " + namespace + "/" + jobID}
}

func label(r Rule) string {
	if r.Description != "" {
		return r.ID + " (" + r.Description + ")"
	}
	return r.ID
}

func (e *Engine) hasAnyAllow(id Identity) Decision {
	for _, r := range e.Rules() {
		if r.Enabled && r.Effect == EffectAllow && r.subjectMatches(id) {
			return Decision{Allow: true, RuleID: r.ID, Matched: []string{r.ID}, Reason: "caller has at least one allow rule"}
		}
	}
	return Decision{Allow: false, Reason: "caller has no allow rules"}
}

// NamespaceVisible reports whether the identity holds any allow rule whose
// namespace pattern covers ns.
func (e *Engine) NamespaceVisible(id Identity, ns string) bool {
	for _, r := range e.Rules() {
		if r.Enabled && r.Effect == EffectAllow && r.subjectMatches(id) && Glob(r.Namespace, ns) {
			return true
		}
	}
	return false
}
