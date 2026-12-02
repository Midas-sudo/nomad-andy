import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Globe, KeyRound, ShieldCheck, Users } from "lucide-react";
import { api, type JobInfo, type Meta, type NamedItem, type Rule, type RuleInput, type SubjectKind, type TokenInfo } from "../api";
import { Alert, Badge, Button, Card, Field, Input, PageHeader, SectionTitle, Select, Spinner, Toggle, cx } from "../components/ui";
import { summarize } from "../components/rulebits";

const empty: RuleInput = {
  description: "",
  effect: "allow",
  subjectKind: "policy",
  subjectValue: "",
  namespace: "default",
  jobPattern: "",
  capabilities: ["list-jobs", "read-job", "read-logs"],
  enabled: true,
};

function useDebounced<T>(v: T, ms = 300) {
  const [d, setD] = useState(v);
  useEffect(() => {
    const t = setTimeout(() => setD(v), ms);
    return () => clearTimeout(t);
  }, [v, ms]);
  return d;
}

const subjectOptions: { kind: SubjectKind; label: string; hint: string; icon: typeof Users }[] = [
  { kind: "policy", label: "Policy", hint: "Tokens that carry a Nomad ACL policy", icon: ShieldCheck },
  { kind: "role", label: "Role", hint: "Tokens that carry a Nomad ACL role", icon: Users },
  { kind: "accessor", label: "Single token", hint: "One specific token (by accessor ID)", icon: KeyRound },
  { kind: "any", label: "Everyone", hint: "Any token Nomad accepts", icon: Globe },
];

export default function RuleEditor() {
  const { id } = useParams();
  const editing = !!id;
  const nav = useNavigate();
  const qc = useQueryClient();
  const [form, setForm] = useState<RuleInput>(empty);
  const [loaded, setLoaded] = useState(!editing);

  const meta = useQuery({ queryKey: ["meta"], queryFn: () => api.get<Meta>("/api/meta"), staleTime: Infinity });
  const existing = useQuery({ queryKey: ["rule", id], queryFn: () => api.get<Rule>(`/api/rules/${id}`), enabled: editing });
  const policies = useQuery({ queryKey: ["nomad", "policies"], queryFn: () => api.get<NamedItem[]>("/api/nomad/policies"), staleTime: 60_000, retry: false });
  const roles = useQuery({ queryKey: ["nomad", "roles"], queryFn: () => api.get<NamedItem[]>("/api/nomad/roles"), staleTime: 60_000, retry: false });
  const tokens = useQuery({ queryKey: ["nomad", "tokens"], queryFn: () => api.get<TokenInfo[]>("/api/nomad/tokens"), staleTime: 60_000, retry: false });
  const namespaces = useQuery({ queryKey: ["nomad", "namespaces"], queryFn: () => api.get<NamedItem[]>("/api/nomad/namespaces"), staleTime: 60_000, retry: false });

  useEffect(() => {
    if (existing.data && !loaded) {
      const { id: _id, createdAt: _c, updatedAt: _u, createdBy: _cb, updatedBy: _ub, ...rest } = existing.data;
      void _id; void _c; void _u; void _cb; void _ub;
      setForm(rest);
      setLoaded(true);
    }
  }, [existing.data, loaded]);

  const set = <K extends keyof RuleInput>(k: K, v: RuleInput[K]) => setForm((f) => ({ ...f, [k]: v }));

  const labels = useMemo(() => Object.fromEntries((meta.data?.capabilities ?? []).map((c) => [c.id, c.label])), [meta.data]);
  const groups = useMemo(() => {
    const g: Record<string, NonNullable<Meta["capabilities"]>> = {};
    (meta.data?.capabilities ?? []).forEach((c) => (g[c.group] ??= []).push(c));
    return g;
  }, [meta.data]);

  // live preview of which existing jobs the scope matches
  const pat = useDebounced(form.jobPattern.trim() || "*");
  const ns = useDebounced(form.namespace.trim() || "default");
  const preview = useQuery({
    queryKey: ["jobs-preview", ns, pat],
    queryFn: () => api.get<JobInfo[]>(`/api/nomad/jobs?namespace=${encodeURIComponent(ns)}&pattern=${encodeURIComponent(pat)}`),
    retry: false,
  });

  const save = useMutation({
    mutationFn: () => {
      const body = { ...form, jobPattern: form.jobPattern.trim() || "*", namespace: form.namespace.trim() || "default", subjectValue: form.subjectKind === "any" ? "" : form.subjectValue.trim() };
      return editing ? api.put<Rule>(`/api/rules/${id}`, body) : api.post<Rule>("/api/rules", body);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["rules"] });
      qc.invalidateQueries({ queryKey: ["rule", id] });
      nav("/rules");
    },
  });

  const toggleCap = (c: string) =>
    set("capabilities", form.capabilities.includes(c) ? form.capabilities.filter((x) => x !== c) : [...form.capabilities, c]);

  const needsSubject = form.subjectKind !== "any";
  const valid = form.capabilities.length > 0 && (!needsSubject || form.subjectValue.trim() !== "");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (valid) save.mutate();
  };

  if (editing && !loaded) {
    if (existing.isError) return <Alert tone="danger" title="Rule not found">{(existing.error as Error).message}</Alert>;
    return <Spinner />;
  }

  const warnWide = form.effect === "allow" && form.jobPattern.trim() in { "": 1, "*": 1 } && form.namespace.trim() === "*";

  return (
    <form onSubmit={submit}>
      <PageHeader
        crumbs={
          <>
            <Link to="/rules" className="text-info-700 hover:underline">Rules</Link> / {editing ? "Edit rule" : "New rule"}
          </>
        }
        title={editing ? "Edit rule" : "New rule"}
        actions={
          <>
            <Button type="button" onClick={() => nav("/rules")}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={!valid || save.isPending}>
              <Check size={16} /> {save.isPending ? "Saving…" : "Save rule"}
            </Button>
          </>
        }
      />

      <div className="grid gap-5 lg:grid-cols-[1fr_340px]">
        <div className="space-y-5">
          {/* effect */}
          <Card className="p-5">
            <SectionTitle hint="Deny rules always win over allow rules.">Effect</SectionTitle>
            <div className="grid grid-cols-2 gap-3">
              {(["allow", "deny"] as const).map((e) => (
                <button
                  type="button"
                  key={e}
                  aria-pressed={form.effect === e}
                  onClick={() => set("effect", e)}
                  className={cx(
                    "rounded-md border p-3 text-left transition-colors",
                    form.effect === e
                      ? e === "allow"
                        ? "border-nomad-600 bg-nomad-50 ring-1 ring-nomad-600"
                        : "border-danger-600 bg-danger-50 ring-1 ring-danger-600"
                      : "border-line-strong hover:bg-page",
                  )}
                >
                  <div className="font-semibold">{e === "allow" ? "Allow" : "Deny"}</div>
                  <div className="text-[13px] text-ink-3">{e === "allow" ? "Grant the capabilities below" : "Explicitly block the capabilities below"}</div>
                </button>
              ))}
            </div>
          </Card>

          {/* who */}
          <Card className="p-5">
            <SectionTitle hint="Which callers does this rule apply to? Matched against the token used on the incoming request.">Who</SectionTitle>
            <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4">
              {subjectOptions.map((o) => (
                <button
                  type="button"
                  key={o.kind}
                  aria-pressed={form.subjectKind === o.kind}
                  onClick={() => setForm((f) => ({ ...f, subjectKind: o.kind, subjectValue: "" }))}
                  className={cx(
                    "rounded-md border p-3 text-left transition-colors",
                    form.subjectKind === o.kind ? "border-nomad-600 bg-nomad-50 ring-1 ring-nomad-600" : "border-line-strong hover:bg-page",
                  )}
                >
                  <o.icon size={18} className={form.subjectKind === o.kind ? "text-nomad-700" : "text-ink-3"} />
                  <div className="mt-1 font-semibold">{o.label}</div>
                  <div className="text-[12px] leading-snug text-ink-3">{o.hint}</div>
                </button>
              ))}
            </div>

            {form.subjectKind === "policy" && (
              <Field label="Policy name" hint={policies.isError ? "Could not list policies from Nomad; type the name." : "Pick a policy from Nomad or type a name."}>
                <Input list="policies-list" required placeholder="e.g. team-payments" value={form.subjectValue} onChange={(e) => set("subjectValue", e.target.value)} />
                <datalist id="policies-list">{policies.data?.map((p) => <option key={p.name} value={p.name} label={p.description} />)}</datalist>
              </Field>
            )}
            {form.subjectKind === "role" && (
              <Field label="Role name" hint={roles.isError ? "Could not list roles from Nomad; type the name." : "Pick a role from Nomad or type a name."}>
                <Input list="roles-list" required placeholder="e.g. payments-operators" value={form.subjectValue} onChange={(e) => set("subjectValue", e.target.value)} />
                <datalist id="roles-list">{roles.data?.map((p) => <option key={p.name} value={p.name} label={p.description} />)}</datalist>
              </Field>
            )}
            {form.subjectKind === "accessor" &&
              (tokens.data ? (
                <Field label="Token">
                  <Select required value={form.subjectValue} onChange={(e) => set("subjectValue", e.target.value)}>
                    <option value="">Select a token…</option>
                    {tokens.data.map((t) => (
                      <option key={t.accessorId} value={t.accessorId}>
                        {(t.name || "(unnamed)") + " — " + t.accessorId.slice(0, 8) + " — " + t.type}
                      </option>
                    ))}
                  </Select>
                </Field>
              ) : (
                <Field label="Token accessor ID" hint="Could not list tokens from Nomad; paste the accessor ID.">
                  <Input required className="mono" value={form.subjectValue} onChange={(e) => set("subjectValue", e.target.value)} />
                </Field>
              ))}
            {form.subjectKind === "any" && (
              <Alert tone="warning" title="Applies to every token">
                Any token that Nomad accepts will match this rule. Use it for shared, low-risk access only.
              </Alert>
            )}
          </Card>

          {/* where */}
          <Card className="p-5">
            <SectionTitle hint="Limit the rule to a namespace and to jobs by ID. Use * to match any characters, e.g. payments-*.">Which jobs</SectionTitle>
            <div className="grid gap-4 md:grid-cols-2">
              <Field label="Namespace" hint="Use * for all namespaces.">
                <Input list="ns-list" value={form.namespace} onChange={(e) => set("namespace", e.target.value)} placeholder="default" />
                <datalist id="ns-list">
                  <option value="*" />
                  {namespaces.data?.map((n) => <option key={n.name} value={n.name} />)}
                </datalist>
              </Field>
              <Field label="Job ID pattern" hint="Matches the job ID. Dispatch and periodic children also match their parent.">
                <Input className="mono" placeholder="* (all jobs)" value={form.jobPattern} onChange={(e) => set("jobPattern", e.target.value)} />
              </Field>
            </div>

            <div className="mt-4 rounded-md border border-line bg-page p-3">
              <div className="mb-2 flex items-center justify-between">
                <span className="text-[13px] font-semibold">Matching jobs right now</span>
                {preview.data && <Badge tone={preview.data.length ? "success" : "neutral"}>{preview.data.length}</Badge>}
              </div>
              {preview.isLoading && <div className="text-ink-3">Looking up jobs…</div>}
              {preview.isError && <div className="text-ink-3">Could not list jobs from Nomad.</div>}
              {preview.data && preview.data.length === 0 && (
                <div className="text-ink-3">No existing job matches. The rule will still apply to jobs created later.</div>
              )}
              {preview.data && preview.data.length > 0 && (
                <div className="flex max-h-40 flex-wrap gap-1.5 overflow-auto">
                  {preview.data.slice(0, 200).map((j) => (
                    <button
                      type="button"
                      key={j.namespace + "/" + j.id}
                      title="Use this exact job ID"
                      onClick={() => setForm((f) => ({ ...f, jobPattern: j.id, namespace: j.namespace }))}
                      className="rounded border border-line-strong bg-white px-2 py-0.5 text-[12px] hover:border-nomad-600"
                    >
                      <span className="mono">{j.id}</span>
                      <span className="ml-1.5 text-ink-3">{j.namespace}</span>
                    </button>
                  ))}
                  {preview.data.length > 200 && <span className="text-ink-3">+{preview.data.length - 200} more</span>}
                </div>
              )}
            </div>
            {warnWide && (
              <div className="mt-3">
                <Alert tone="warning" title="Very broad rule">This allows the selected capabilities on every job in every namespace.</Alert>
              </div>
            )}
          </Card>

          {/* what */}
          <Card className="p-5">
            <SectionTitle hint="What may matching callers do with the matching jobs?">Capabilities</SectionTitle>
            <div className="mb-4 flex flex-wrap items-center gap-2">
              <span className="text-[13px] text-ink-3">Presets:</span>
              {meta.data?.presets.map((p) => (
                <Button type="button" size="sm" key={p.id} onClick={() => set("capabilities", p.capabilities)}>
                  {p.label}
                </Button>
              ))}
              <Button type="button" size="sm" variant="tertiary" onClick={() => set("capabilities", [])}>
                Clear
              </Button>
            </div>
            <div className="grid gap-5 md:grid-cols-2">
              {Object.entries(groups).map(([g, caps]) => (
                <div key={g}>
                  <div className="mb-2 text-[12px] font-semibold uppercase tracking-wide text-ink-3">{g}</div>
                  <div className="space-y-2">
                    {caps.map((c) => (
                      <label key={c.id} className="flex cursor-pointer items-start gap-2.5 rounded-md border border-line p-2.5 hover:bg-page">
                        <input type="checkbox" className="mt-1 h-4 w-4" checked={form.capabilities.includes(c.id)} onChange={() => toggleCap(c.id)} />
                        <span>
                          <span className="block font-medium">{c.label} <span className="mono text-[12px] text-ink-3">{c.id}</span></span>
                          <span className="block text-[13px] text-ink-3">{c.description}</span>
                        </span>
                      </label>
                    ))}
                  </div>
                </div>
              ))}
            </div>
            {form.capabilities.length === 0 && <p className="mt-3 text-danger-600">Select at least one capability.</p>}
          </Card>
        </div>

        {/* side */}
        <div className="space-y-5 lg:sticky lg:top-6 lg:self-start">
          <Card className="p-5">
            <SectionTitle>Summary</SectionTitle>
            <p className={cx("rounded-md border p-3 leading-relaxed", form.effect === "allow" ? "border-nomad-100 bg-nomad-50" : "border-danger-100 bg-danger-50")}>
              {summarize(form, labels)}
            </p>
          </Card>
          <Card className="space-y-4 p-5">
            <Field label="Description" hint="Optional note shown in the rules list and audit log.">
              <Input maxLength={500} placeholder="Payments team can deploy their services" value={form.description} onChange={(e) => set("description", e.target.value)} />
            </Field>
            <div className="flex items-center justify-between">
              <div>
                <div className="font-semibold">Enabled</div>
                <div className="text-[13px] text-ink-3">Disabled rules are ignored.</div>
              </div>
              <Toggle checked={form.enabled} onChange={(v) => set("enabled", v)} label="Enabled" />
            </div>
          </Card>
          {save.isError && <Alert tone="danger" title="Could not save rule">{(save.error as Error).message}</Alert>}
        </div>
      </div>
    </form>
  );
}
