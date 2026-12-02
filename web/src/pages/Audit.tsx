import { useMemo, useState } from "react";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { api, type AuditEntry, type Meta } from "../api";
import { Alert, Badge, Button, Card, EmptyState, Input, MultiSelect, PageHeader, Select, Spinner, Td, Th, Toggle, fmtTime } from "../components/ui";

const PAGE = 100;
// Matches entries with no job-level capability: admin actions, namespace
// lookups, token self and unsupported endpoints.
const OTHER = "other";

export default function Audit() {
  const [decision, setDecision] = useState("");
  const [kind, setKind] = useState("");
  const [types, setTypes] = useState<string[]>([]);
  const [q, setQ] = useState("");
  const [live, setLive] = useState(false);

  const meta = useQuery({ queryKey: ["meta"], queryFn: () => api.get<Meta>("/api/meta"), staleTime: Infinity });
  const typeOptions = useMemo(
    () => [
      ...(meta.data?.capabilities ?? []).map((c) => ({ value: c.id, label: c.label, group: c.group })),
      { value: OTHER, label: "Other (admin, namespaces, token)", group: "Other" },
    ],
    [meta.data],
  );

  const query = useInfiniteQuery({
    queryKey: ["audit", decision, kind, types, q],
    initialPageParam: 0,
    queryFn: ({ pageParam }) => {
      const p = new URLSearchParams({ limit: String(PAGE) });
      if (decision) p.set("decision", decision);
      if (kind) p.set("kind", kind);
      types.forEach((t) => p.append("capability", t));
      if (q) p.set("q", q);
      if (pageParam) p.set("before", String(pageParam));
      return api.get<AuditEntry[]>(`/api/audit?${p}`);
    },
    getNextPageParam: (last) => (last.length === PAGE ? last[last.length - 1].id : undefined),
    refetchInterval: live ? 4000 : false,
  });
  const rows = query.data?.pages.flat() ?? [];

  return (
    <>
      <PageHeader title="Audit log" subtitle="Every request that reaches the proxy, and every change made in this console." />
      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-line p-3">
          <div className="relative w-72">
            <Search size={15} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-3" />
            <Input className="pl-8" placeholder="Search token, job, path, reason" aria-label="Search audit log" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <Select className="w-40" aria-label="Decision" value={decision} onChange={(e) => setDecision(e.target.value)}>
            <option value="">All decisions</option>
            <option value="allow">Allowed</option>
            <option value="deny">Denied</option>
          </Select>
          <Select className="w-40" aria-label="Source" value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="">All sources</option>
            <option value="proxy">Proxy requests</option>
            <option value="admin">Admin actions</option>
          </Select>
          <MultiSelect
            className="w-52"
            label="Request type"
            allLabel="All request types"
            noun="request types"
            options={typeOptions}
            value={types}
            onChange={setTypes}
          />
          <label className="ml-auto flex items-center gap-2 text-[13px] text-ink-2">
            Live <Toggle checked={live} onChange={setLive} label="Live refresh" />
          </label>
        </div>

        {query.isLoading && <Spinner />}
        {query.isError && <div className="p-4"><Alert tone="danger">{(query.error as Error).message}</Alert></div>}
        {query.data && rows.length === 0 && (
          <EmptyState title="No entries">
            {decision || kind || types.length || q ? "Nothing matches the current filters." : "Requests will appear here as soon as clients use the proxy."}
          </EmptyState>
        )}
        {rows.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-[13px]">
              <thead>
                <tr>
                  <Th>Time</Th>
                  <Th>Decision</Th>
                  <Th>Caller</Th>
                  <Th>Request</Th>
                  <Th>Job</Th>
                  <Th>Reason</Th>
                </tr>
              </thead>
              <tbody>
                {rows.map((e) => (
                  <tr key={e.id}>
                    <Td className="whitespace-nowrap text-ink-3">{fmtTime(e.time)}</Td>
                    <Td>
                      <Badge tone={e.decision === "allow" ? "success" : "danger"}>{e.decision === "allow" ? "Allow" : "Deny"}</Badge>
                      {e.kind === "admin" && <div className="mt-1"><Badge tone="info">admin</Badge></div>}
                    </Td>
                    <Td>
                      <div className="font-medium">{e.tokenName || (e.accessor ? e.accessor.slice(0, 8) : "anonymous")}</div>
                      <div className="text-[12px] text-ink-3">{e.policies || e.remote}</div>
                    </Td>
                    <Td>
                      <span className="mono font-semibold">{e.method}</span> <span className="mono break-all">{e.path}</span>
                      {e.capability && <div className="mt-0.5"><Badge mono>{e.capability}</Badge></div>}
                    </Td>
                    <Td>
                      {e.job ? <span className="mono">{e.namespace}/{e.job}</span> : <span className="text-ink-3">{e.namespace || "—"}</span>}
                    </Td>
                    <Td className="max-w-md text-ink-2">
                      {e.reason}
                      {e.ruleId && <div className="mono text-[12px] text-ink-3">{e.ruleId}</div>}
                    </Td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {query.hasNextPage && (
          <div className="border-t border-line p-3 text-center">
            <Button onClick={() => query.fetchNextPage()} disabled={query.isFetchingNextPage}>
              {query.isFetchingNextPage ? "Loading…" : "Load older entries"}
            </Button>
          </div>
        )}
      </Card>
    </>
  );
}
