package rules

import "testing"

func TestGlob(t *testing.T) {
	cases := []struct {
		pat, s string
		want   bool
	}{
		{"*", "", true},
		{"*", "anything/with/slash", true},
		{"payments-*", "payments-api", true},
		{"payments-*", "payment-api", false},
		{"*-api", "payments-api", true},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"a*b*c", "aXXbYYc", true},
		{"a*b*c", "aXXbYY", false},
		{"exact", "exact", true},
		{"exact", "exact2", false},
		{"", "", true},
		{"", "x", false},
		{"**", "x", true},
	}
	for _, c := range cases {
		if got := Glob(c.pat, c.s); got != c.want {
			t.Errorf("Glob(%q,%q)=%v want %v", c.pat, c.s, got, c.want)
		}
	}
}

func rule(id string, effect Effect, kind SubjectKind, val, ns, job string, caps ...Capability) Rule {
	return Rule{ID: id, Effect: effect, SubjectKind: kind, SubjectValue: val, Namespace: ns, JobPattern: job, Capabilities: caps, Enabled: true}
}

func TestEngine(t *testing.T) {
	e := NewEngine()
	e.Set([]Rule{
		rule("r1", EffectAllow, SubjectPolicy, "team-a", "default", "payments-*", CapReadJob, CapSubmitJob),
		rule("r2", EffectDeny, SubjectPolicy, "team-a", "*", "payments-secret", CapReadJob),
		rule("r3", EffectAllow, SubjectRole, "ops", "*", "*", CapReadLogs),
		rule("r4", EffectAllow, SubjectAccessor, "acc-1", "prod", "web", CapReadJob),
		rule("r5", EffectAllow, SubjectAny, "", "default", "public", CapReadJob),
	})
	r6 := rule("r6", EffectAllow, SubjectPolicy, "team-a", "*", "*", CapScaleJob)
	r6.Enabled = false
	e.Set(append(append([]Rule{}, e.Rules()...), r6))

	teamA := Identity{AccessorID: "acc-a", Policies: []string{"team-a"}}
	ops := Identity{AccessorID: "acc-o", Roles: []string{"ops"}}
	acc1 := Identity{AccessorID: "acc-1"}
	nobody := Identity{AccessorID: "acc-x"}

	tests := []struct {
		name   string
		id     Identity
		ns     string
		job    string
		parent string
		cap    Capability
		want   bool
	}{
		{"policy allow", teamA, "default", "payments-api", "", CapReadJob, true},
		{"policy wrong cap", teamA, "default", "payments-api", "", CapAllocExec, false},
		{"policy wrong ns", teamA, "prod", "payments-api", "", CapReadJob, false},
		{"policy wrong job", teamA, "default", "billing", "", CapReadJob, false},
		{"deny wins", teamA, "default", "payments-secret", "", CapReadJob, false},
		{"deny only on its cap", teamA, "default", "payments-secret", "", CapSubmitJob, true},
		{"role allow any ns", ops, "anything", "x", "", CapReadLogs, true},
		{"role other cap", ops, "anything", "x", "", CapReadJob, false},
		{"accessor allow", acc1, "prod", "web", "", CapReadJob, true},
		{"accessor other ns", acc1, "default", "web", "", CapReadJob, false},
		{"any subject", nobody, "default", "public", "", CapReadJob, true},
		{"default deny", nobody, "default", "payments-api", "", CapReadJob, false},
		{"disabled rule ignored", teamA, "default", "payments-api", "", CapScaleJob, false},
		{"child by parent id", teamA, "default", "payments-batch/dispatch-123-abc", "", CapReadJob, true},
		{"child by explicit parent", teamA, "default", "child", "payments-batch", CapReadJob, true},
		{"slash without marker is not a child", teamA, "default", "payments-x/other", "", CapReadJob, true}, // matches glob payments-*
		{"slash child of unrelated parent", teamA, "default", "billing/dispatch-1", "", CapReadJob, false},
	}
	for _, tc := range tests {
		got := e.Check(tc.id, tc.ns, tc.job, tc.parent, tc.cap)
		if got.Allow != tc.want {
			t.Errorf("%s: allow=%v want %v (%s)", tc.name, got.Allow, tc.want, got.Reason)
		}
	}

	// Exact checks never use the parent heuristic.
	if !e.Check(ops, "default", "web", "", CapAny).Allow {
		t.Error("CapAny: caller with allow rule should pass")
	}
	if e.Check(nobody, "default", "web", "", CapAny).Allow == false {
		t.Error("CapAny: 'any' subject rule applies to everyone")
	}
	e2 := NewEngine()
	e2.Set([]Rule{rule("p", EffectAllow, SubjectPolicy, "team-a", "default", "payments-batch", CapSubmitJob)})
	if !e2.Check(teamA, "default", "payments-batch/dispatch-1", "", CapSubmitJob).Allow {
		t.Error("Check should match dispatch children through the parent")
	}
	if e2.CheckExact(teamA, "default", "payments-batch/dispatch-1", CapSubmitJob).Allow {
		t.Error("CheckExact must not match a child through its parent")
	}
	if !e2.CheckExact(teamA, "default", "payments-batch", CapSubmitJob).Allow {
		t.Error("CheckExact should match the literal ID")
	}

	if !e.NamespaceVisible(acc1, "prod") || e.NamespaceVisible(acc1, "staging") {
		t.Error("NamespaceVisible mismatch")
	}
}

func TestRuleValidate(t *testing.T) {
	r := Rule{SubjectKind: SubjectPolicy, SubjectValue: "p", Capabilities: []Capability{CapReadJob, CapReadJob, CapListJobs}}
	r.Normalize()
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if r.Namespace != "default" || r.JobPattern != "*" || r.Effect != EffectAllow {
		t.Errorf("defaults not applied: %+v", r)
	}
	if len(r.Capabilities) != 2 || r.Capabilities[0] != CapListJobs {
		t.Errorf("capabilities not deduped/sorted: %v", r.Capabilities)
	}
	bad := []Rule{
		{SubjectKind: SubjectPolicy, Capabilities: []Capability{CapReadJob}, Effect: EffectAllow},
		{SubjectKind: SubjectAny, Effect: EffectAllow},
		{SubjectKind: SubjectAny, Capabilities: []Capability{"nope"}, Effect: EffectAllow},
		{SubjectKind: "weird", Capabilities: []Capability{CapReadJob}, Effect: EffectAllow},
		{SubjectKind: SubjectAny, Capabilities: []Capability{CapReadJob}, Effect: "maybe"},
	}
	for i, b := range bad {
		if err := b.Validate(); err == nil {
			t.Errorf("bad rule %d validated", i)
		}
	}
}
