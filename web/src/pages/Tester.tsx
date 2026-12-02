import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import { CheckCircle2, Play, XCircle } from "lucide-react";
import { api, type NamedItem, type TestResult, type TokenInfo } from "../api";
import { Alert, Badge, Button, Card, Field, Input, PageHeader, SectionTitle, Segmented, Select, cx } from "../components/ui";

type Mode = "token" | "policy" | "role" | "accessor";

const examples = [
  { label: "List jobs", method: "GET", path: "/v1/jobs?namespace=*" },
  { label: "Read job", method: "GET", path: "/v1/job/example?namespace=default" },
  { label: "Stop job", method: "DELETE", path: "/v1/job/example?namespace=default" },
  { label: "Register job", method: "POST", path: "/v1/jobs?namespace=default" },
  { label: "Task logs", method: "GET", path: "/v1/client/fs/logs/<alloc-id>?task=web" },
  { label: "Exec", method: "GET", path: "/v1/client/allocation/<alloc-id>/exec" },
  { label: "Scale", method: "POST", path: "/v1/job/example/scale?namespace=default" },
];

export default function Tester() {
  const [mode, setMode] = useState<Mode>("policy");
  const [token, setToken] = useState("");
  const [value, setValue] = useState("");
  const [method, setMethod] = useState("GET");
  const [path, setPath] = useState("/v1/job/example?namespace=default");
  const [jobId, setJobId] = useState("");

  const policies = useQuery({ queryKey: ["nomad", "policies"], queryFn: () => api.get<NamedItem[]>("/api/nomad/policies"), staleTime: 60_000, retry: false });
  const roles = useQuery({ queryKey: ["nomad", "roles"], queryFn: () => api.get<NamedItem[]>("/api/nomad/roles"), staleTime: 60_000, retry: false });
  const tokens = useQuery({ queryKey: ["nomad", "tokens"], queryFn: () => api.get<TokenInfo[]>("/api/nomad/tokens"), staleTime: 60_000, retry: false });

  const run = useMutation({
    mutationFn: () => {
      const subject =
        mode === "token"
          ? { token }
          : mode === "policy"
            ? { policies: [value], name: `policy:${value}` }
            : mode === "role"
              ? { roles: [value], name: `role:${value}` }
              : { accessorId: value, name: "token" };
      return api.post<TestResult>("/api/test", { subject, method, path, jobId });
    },
  });

  const canRun = mode === "token" ? token.trim() !== "" : value.trim() !== "";
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (canRun) run.mutate();
  };
  const res = run.data;

  return (
    <>
      <PageHeader
        title="Access tester"
        subtitle="Simulate a request exactly as the proxy would authorize it, using the live rules. Nothing is sent to Nomad."
      />
      <div className="grid gap-5 lg:grid-cols-[420px_1fr]">
        <form onSubmit={submit}>
          <Card className="space-y-4 p-5">
            <SectionTitle>Request</SectionTitle>
            <Field label="Test as">
              <Segmented
                value={mode}
                onChange={(m) => {
                  setMode(m);
                  setValue("");
                }}
                options={[
                  { value: "policy", label: "Policy" },
                  { value: "role", label: "Role" },
                  { value: "accessor", label: "Token" },
                  { value: "token", label: "Paste secret" },
                ]}
              />
            </Field>
            {mode === "token" && (
              <Field label="Nomad token (secret ID)" hint="Resolved against Nomad to find the real policies and roles. It is not stored.">
                <Input type="password" autoComplete="off" className="mono" value={token} onChange={(e) => setToken(e.target.value)} />
              </Field>
            )}
            {mode === "policy" && (
              <Field label="Policy name">
                <Input list="t-policies" value={value} onChange={(e) => setValue(e.target.value)} placeholder="team-payments" />
                <datalist id="t-policies">{policies.data?.map((p) => <option key={p.name} value={p.name} />)}</datalist>
              </Field>
            )}
            {mode === "role" && (
              <Field label="Role name">
                <Input list="t-roles" value={value} onChange={(e) => setValue(e.target.value)} placeholder="payments-operators" />
                <datalist id="t-roles">{roles.data?.map((p) => <option key={p.name} value={p.name} />)}</datalist>
              </Field>
            )}
            {mode === "accessor" &&
              (tokens.data ? (
                <Field label="Token">
                  <Select value={value} onChange={(e) => setValue(e.target.value)}>
                    <option value="">Select a token…</option>
                    {tokens.data.map((t) => (
                      <option key={t.accessorId} value={t.accessorId}>
                        {(t.name || "(unnamed)") + " — " + t.accessorId.slice(0, 8)}
                      </option>
                    ))}
                  </Select>
                </Field>
              ) : (
                <Field label="Token accessor ID">
                  <Input className="mono" value={value} onChange={(e) => setValue(e.target.value)} />
                </Field>
              ))}

            <div className="grid grid-cols-[110px_1fr] gap-3">
              <Field label="Method">
                <Select value={method} onChange={(e) => setMethod(e.target.value)}>
                  {["GET", "POST", "PUT", "DELETE"].map((m) => <option key={m}>{m}</option>)}
                </Select>
              </Field>
              <Field label="Path and query">
                <Input className="mono" value={path} onChange={(e) => setPath(e.target.value)} />
              </Field>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {examples.map((x) => (
                <button
                  type="button"
                  key={x.label}
                  onClick={() => {
                    setMethod(x.method);
                    setPath(x.path);
                  }}
                  className="rounded border border-line-strong bg-white px-2 py-0.5 text-[12px] hover:border-nomad-600"
                >
                  {x.label}
                </button>
              ))}
            </div>
            <Field label="Job ID in request body" hint="Only needed when registering or planning a job (the proxy reads it from the JSON body).">
              <Input className="mono" value={jobId} onChange={(e) => setJobId(e.target.value)} placeholder="optional" />
            </Field>
            <Button type="submit" variant="primary" disabled={!canRun || run.isPending}>
              <Play size={15} /> {run.isPending ? "Evaluating…" : "Evaluate"}
            </Button>
          </Card>
        </form>

        <div className="space-y-5">
          {run.isError && <Alert tone="danger" title="Could not evaluate">{(run.error as Error).message}</Alert>}
          {!res && !run.isError && (
            <Card className="p-8 text-center text-ink-3">Choose who is calling and what they are calling, then evaluate.</Card>
          )}
          {res && (
            <>
              <Card className={cx("flex items-start gap-3 border-2 p-5", res.decision.allow ? "border-nomad-600 bg-nomad-50" : "border-danger-600 bg-danger-50")}>
                {res.decision.allow ? <CheckCircle2 size={28} className="text-nomad-700" /> : <XCircle size={28} className="text-danger-600" />}
                <div>
                  <div className="text-[18px] font-semibold">
                    {res.decision.allow ? (res.decision.filtered ? "Allowed (filtered response)" : "Allowed") : "Denied"}
                  </div>
                  <div className="text-ink-2">{res.decision.reason}</div>
                  {res.decision.ruleId && (
                    <div className="mt-1 text-[13px]">
                      Deciding rule: <Link to={`/rules/${res.decision.ruleId}`} className="mono text-info-700 hover:underline">{res.decision.ruleId}</Link>
                    </div>
                  )}
                </div>
              </Card>

              <Card className="p-5">
                <SectionTitle>How the request was understood</SectionTitle>
                <dl className="grid grid-cols-[150px_1fr] gap-y-2">
                  <dt className="text-ink-3">Endpoint</dt><dd className="mono">{res.classification.endpoint}</dd>
                  <dt className="text-ink-3">Category</dt><dd><Badge>{res.classification.kind}</Badge></dd>
                  <dt className="text-ink-3">Capability needed</dt><dd>{res.classification.capability ? <Badge mono>{res.classification.capability}</Badge> : "—"}</dd>
                  <dt className="text-ink-3">Namespace</dt><dd className="mono">{res.decision.namespace || res.classification.namespace}</dd>
                  <dt className="text-ink-3">Job</dt><dd className="mono">{res.decision.job || res.classification.jobId || "—"}</dd>
                  {res.classification.refId && (<><dt className="text-ink-3">Resource ID</dt><dd className="mono">{res.classification.refId}</dd></>)}
                  <dt className="text-ink-3">Caller</dt>
                  <dd>
                    {res.identity.name || res.identity.accessorId || "—"}
                    <div className="mt-1 flex flex-wrap gap-1">
                      {(res.identity.policies ?? []).map((p) => <Badge key={p}>policy: {p}</Badge>)}
                      {(res.identity.roles ?? []).map((p) => <Badge key={p}>role: {p}</Badge>)}
                    </div>
                  </dd>
                </dl>
                {res.classification.needsBodyJob && !jobId && (
                  <div className="mt-3"><Alert tone="info">This call carries a job in its body. Enter its job ID to evaluate the exact job.</Alert></div>
                )}
              </Card>

              {res.visibleJobs && (
                <Card className="p-5">
                  <SectionTitle hint="Jobs this caller would see in the list response.">Visible jobs ({res.visibleJobs.length})</SectionTitle>
                  {res.visibleJobs.length === 0 ? (
                    <p className="text-ink-3">The list would be empty.</p>
                  ) : (
                    <div className="flex max-h-64 flex-wrap gap-1.5 overflow-auto">
                      {res.visibleJobs.map((j) => (
                        <Badge key={j.namespace + j.id} mono>{j.namespace}/{j.id}</Badge>
                      ))}
                    </div>
                  )}
                </Card>
              )}
            </>
          )}
        </div>
      </div>
    </>
  );
}
