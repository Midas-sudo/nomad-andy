import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Plus, Search, Trash2 } from "lucide-react";
import { api, type Meta, type Rule } from "../api";
import { Alert, Badge, Button, Card, EmptyState, Input, Modal, PageHeader, Select, Spinner, Td, Th, Toggle, fmtTime } from "../components/ui";
import { EffectBadge, Subject } from "../components/rulebits";

export default function Rules() {
  const qc = useQueryClient();
  const nav = useNavigate();
  const rules = useQuery({ queryKey: ["rules"], queryFn: () => api.get<Rule[]>("/api/rules") });
  const meta = useQuery({ queryKey: ["meta"], queryFn: () => api.get<Meta>("/api/meta"), staleTime: Infinity });
  const [q, setQ] = useState("");
  const [effect, setEffect] = useState("");
  const [toDelete, setToDelete] = useState<Rule | null>(null);

  const labels = useMemo(() => Object.fromEntries((meta.data?.capabilities ?? []).map((c) => [c.id, c.label])), [meta.data]);

  const toggle = useMutation({
    mutationFn: (r: Rule) => api.put<Rule>(`/api/rules/${r.id}`, { ...r, enabled: !r.enabled }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["rules"] }),
  });
  const del = useMutation({
    mutationFn: (r: Rule) => api.del(`/api/rules/${r.id}`),
    onSuccess: () => {
      setToDelete(null);
      qc.invalidateQueries({ queryKey: ["rules"] });
    },
  });

  const filtered = (rules.data ?? []).filter((r) => {
    if (effect && r.effect !== effect) return false;
    const hay = `${r.description} ${r.subjectValue} ${r.subjectKind} ${r.namespace} ${r.jobPattern} ${r.capabilities.join(" ")}`.toLowerCase();
    return hay.includes(q.toLowerCase());
  });

  return (
    <>
      <PageHeader
        title="Access rules"
        subtitle="Nomad itself cannot scope ACLs to individual jobs. These rules decide which jobs a token may reach through the proxy. Anything not explicitly allowed is denied."
        actions={
          <Button variant="primary" onClick={() => nav("/rules/new")}>
            <Plus size={16} /> New rule
          </Button>
        }
      />

      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-line p-3">
          <div className="relative w-72">
            <Search size={15} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-3" />
            <Input className="pl-8" placeholder="Search rules" aria-label="Search rules" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <Select className="w-40" aria-label="Filter by effect" value={effect} onChange={(e) => setEffect(e.target.value)}>
            <option value="">All effects</option>
            <option value="allow">Allow</option>
            <option value="deny">Deny</option>
          </Select>
          <div className="ml-auto text-[13px] text-ink-3">
            {rules.data ? `${filtered.length} of ${rules.data.length} rules` : ""}
          </div>
        </div>

        {rules.isLoading && <Spinner />}
        {rules.isError && (
          <div className="p-4">
            <Alert tone="danger" title="Could not load rules">{(rules.error as Error).message}</Alert>
          </div>
        )}
        {rules.data && rules.data.length === 0 && (
          <EmptyState
            title="No rules yet"
            action={
              <Button variant="primary" onClick={() => nav("/rules/new")}>
                <Plus size={16} /> Create the first rule
              </Button>
            }
          >
            Until you add an allow rule, every request through the proxy is denied.
          </EmptyState>
        )}
        {rules.data && rules.data.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-[14px]">
              <thead>
                <tr>
                  <Th className="w-16">On</Th>
                  <Th>Effect</Th>
                  <Th>Who</Th>
                  <Th>Where</Th>
                  <Th>Capabilities</Th>
                  <Th>Updated</Th>
                  <Th className="w-24" />
                </tr>
              </thead>
              <tbody>
                {filtered.map((r) => (
                  <tr key={r.id} className={r.enabled ? "" : "bg-page/60 text-ink-3"}>
                    <Td>
                      <Toggle checked={r.enabled} label={`Enable rule ${r.id}`} onChange={() => toggle.mutate(r)} disabled={toggle.isPending} />
                    </Td>
                    <Td>
                      <EffectBadge effect={r.effect} />
                    </Td>
                    <Td>
                      <Subject kind={r.subjectKind} value={r.subjectValue} />
                      {r.description && <div className="mt-1 text-[13px] text-ink-3">{r.description}</div>}
                    </Td>
                    <Td>
                      <div className="mono">{r.jobPattern}</div>
                      <div className="text-[12px] text-ink-3">
                        namespace <span className="mono">{r.namespace}</span>
                      </div>
                    </Td>
                    <Td>
                      <div className="flex max-w-sm flex-wrap gap-1">
                        {r.capabilities.map((c) => (
                          <Badge key={c} tone={r.effect === "deny" ? "danger" : "neutral"}>
                            {labels[c] ?? c}
                          </Badge>
                        ))}
                      </div>
                    </Td>
                    <Td className="whitespace-nowrap text-[13px] text-ink-3">
                      {fmtTime(r.updatedAt)}
                      <div className="text-[12px]">{r.updatedBy}</div>
                    </Td>
                    <Td>
                      <div className="flex justify-end gap-1">
                        <Link to={`/rules/${r.id}`} aria-label={`Edit rule ${r.id}`} className="rounded p-1.5 text-ink-2 hover:bg-page">
                          <Pencil size={16} />
                        </Link>
                        <button aria-label={`Delete rule ${r.id}`} onClick={() => setToDelete(r)} className="rounded p-1.5 text-danger-600 hover:bg-danger-50">
                          <Trash2 size={16} />
                        </button>
                      </div>
                    </Td>
                  </tr>
                ))}
                {filtered.length === 0 && (
                  <tr>
                    <td colSpan={7}>
                      <EmptyState title="No rules match your filters" />
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {toDelete && (
        <Modal
          title="Delete rule"
          onClose={() => setToDelete(null)}
          footer={
            <>
              <Button onClick={() => setToDelete(null)}>Cancel</Button>
              <Button variant="critical" disabled={del.isPending} onClick={() => del.mutate(toDelete)}>
                {del.isPending ? "Deleting…" : "Delete rule"}
              </Button>
            </>
          }
        >
          <p>
            This removes the rule for <span className="mono">{toDelete.subjectValue || "any token"}</span> on <span className="mono">{toDelete.jobPattern}</span>. Affected
            tokens lose access immediately.
          </p>
          {del.isError && <div className="mt-3"><Alert tone="danger">{(del.error as Error).message}</Alert></div>}
        </Modal>
      )}
    </>
  );
}
