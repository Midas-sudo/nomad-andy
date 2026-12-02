import { Globe, KeyRound, ShieldCheck, UserRound, Users } from "lucide-react";
import type { Rule, RuleInput, SubjectKind } from "../api";
import { Badge } from "./ui";

export const subjectMeta: Record<SubjectKind, { label: string; icon: typeof Users }> = {
  policy: { label: "Policy", icon: ShieldCheck },
  role: { label: "Role", icon: Users },
  accessor: { label: "Token", icon: KeyRound },
  any: { label: "Any token", icon: Globe },
};

export function Subject({ kind, value }: { kind: SubjectKind; value: string }) {
  const { label, icon: Icon } = subjectMeta[kind] ?? { label: kind, icon: UserRound };
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <Badge>
        <Icon size={12} />
        {label}
      </Badge>
      {kind !== "any" && <span className="mono break-all">{value}</span>}
      {kind === "any" && <span className="text-ink-3">every authenticated token</span>}
    </div>
  );
}

export function EffectBadge({ effect }: { effect: Rule["effect"] }) {
  return <Badge tone={effect === "allow" ? "success" : "danger"}>{effect === "allow" ? "Allow" : "Deny"}</Badge>;
}

export function summarize(r: Pick<RuleInput, "effect" | "subjectKind" | "subjectValue" | "namespace" | "jobPattern" | "capabilities">, labels: Record<string, string>) {
  const who =
    r.subjectKind === "any"
      ? "any authenticated token"
      : `tokens with ${r.subjectKind === "accessor" ? "accessor" : r.subjectKind} “${r.subjectValue || "…"}”`;
  const caps = r.capabilities.length ? r.capabilities.map((c) => labels[c]?.toLowerCase() ?? c).join(", ") : "nothing yet";
  const jobs = r.jobPattern.trim() === "" || r.jobPattern === "*" ? "all jobs" : `jobs matching “${r.jobPattern}”`;
  const ns = r.namespace === "*" ? "any namespace" : `namespace “${r.namespace}”`;
  return `${r.effect === "allow" ? "Allow" : "Deny"} ${who} to ${caps} on ${jobs} in ${ns}.`;
}
