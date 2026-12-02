import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, RefreshCw, XCircle } from "lucide-react";
import { api, type Health as HealthT, type Meta } from "../api";
import { Alert, Badge, Button, Card, PageHeader, SectionTitle, Spinner } from "../components/ui";

function Stat({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4 border-b border-line py-2.5 last:border-0">
      <span className="text-ink-3">{label}</span>
      <span className="text-right font-medium">{children}</span>
    </div>
  );
}

const ok = <CheckCircle2 size={16} className="text-nomad-700" />;
const bad = <XCircle size={16} className="text-danger-600" />;

function uptime(s: number) {
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m ${s % 60}s`;
}

export default function Health() {
  const h = useQuery({ queryKey: ["health"], queryFn: () => api.get<HealthT>("/api/health"), refetchInterval: 10_000 });
  const meta = useQuery({ queryKey: ["meta"], queryFn: () => api.get<Meta>("/api/meta"), staleTime: Infinity });
  const port = meta.data?.proxyAddr.split(":").pop() ?? "14646";

  return (
    <>
      <PageHeader
        title="Health"
        subtitle="Connectivity to Nomad and the state of the proxy."
        actions={<Button onClick={() => h.refetch()} disabled={h.isFetching}><RefreshCw size={15} className={h.isFetching ? "animate-spin" : ""} /> Refresh</Button>}
      />
      {h.isLoading && <Spinner />}
      {h.isError && <Alert tone="danger" title="Could not load health">{(h.error as Error).message}</Alert>}
      {h.data && (
        <div className="grid gap-5 md:grid-cols-2">
          <Card className="p-5">
            <SectionTitle>Nomad connection</SectionTitle>
            <Stat label="Address"><span className="mono">{h.data.nomadAddr}</span></Stat>
            <Stat label="Reachable"><span className="inline-flex items-center gap-1.5">{h.data.nomad.reachable ? ok : bad}{h.data.nomad.reachable ? `Yes (${h.data.nomad.latencyMs} ms)` : "No"}</span></Stat>
            {h.data.nomad.leader && <Stat label="Leader"><span className="mono">{h.data.nomad.leader}</span></Stat>}
            {h.data.nomad.error && <div className="mt-2"><Alert tone="danger">{h.data.nomad.error}</Alert></div>}
          </Card>

          <Card className="p-5">
            <SectionTitle hint="The privileged token used to relay approved requests.">Proxy token</SectionTitle>
            <Stat label="Valid"><span className="inline-flex items-center gap-1.5">{h.data.nomad.proxyTokenOk ? ok : bad}{h.data.nomad.proxyTokenOk ? "Yes" : "No"}</span></Stat>
            {h.data.nomad.proxyTokenType && <Stat label="Type"><Badge tone={h.data.nomad.proxyTokenType === "management" ? "success" : "warning"}>{h.data.nomad.proxyTokenType}</Badge></Stat>}
            {h.data.nomad.proxyTokenName && <Stat label="Name">{h.data.nomad.proxyTokenName}</Stat>}
            {h.data.nomad.proxyTokenError && <div className="mt-2"><Alert tone={h.data.nomad.proxyTokenOk ? "warning" : "danger"}>{h.data.nomad.proxyTokenError}</Alert></div>}
          </Card>

          <Card className="p-5">
            <SectionTitle>Proxy</SectionTitle>
            <Stat label="Version">{h.data.version}</Stat>
            <Stat label="Uptime">{uptime(h.data.uptimeSec)}</Stat>
            <Stat label="Rules">{h.data.rules.enabled} enabled / {h.data.rules.total} total</Stat>
            <Stat label="Token cache TTL">{h.data.tokenCacheTtl}</Stat>
            <Stat label="Token cache">{h.data.cache.tokenCacheHits} hits / {h.data.cache.tokenCacheMisses} misses</Stat>
            <Stat label="Resource cache">{h.data.cache.refCacheHits} hits / {h.data.cache.refCacheMisses} misses</Stat>
            <Stat label="Audit entries dropped">{h.data.auditDropped}</Stat>
          </Card>

          <Card className="p-5">
            <SectionTitle hint="Point Nomad clients at the proxy port instead of Nomad.">Client setup</SectionTitle>
            <pre className="mono overflow-x-auto rounded-md bg-chrome p-3 text-[12.5px] leading-relaxed text-nomad-300">{`export NOMAD_ADDR=http://<this-host>:${port}
export NOMAD_TOKEN=<your nomad token>
nomad job status`}</pre>
          </Card>
        </div>
      )}
    </>
  );
}
