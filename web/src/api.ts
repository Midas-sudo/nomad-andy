export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

let csrfToken = "";
export const setCsrf = (t: string) => {
  csrfToken = t;
};

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") headers["X-CSRF-Token"] = csrfToken;
  const res = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let data: unknown = undefined;
  try {
    data = text ? JSON.parse(text) : undefined;
  } catch {
    /* non-JSON body */
  }
  if (!res.ok) {
    const msg = (data as { error?: string } | undefined)?.error ?? (text || res.statusText);
    throw new ApiError(res.status, msg);
  }
  return data as T;
}

export const api = {
  get: <T>(p: string) => request<T>("GET", p),
  post: <T>(p: string, b?: unknown) => request<T>("POST", p, b ?? {}),
  put: <T>(p: string, b: unknown) => request<T>("PUT", p, b),
  del: <T>(p: string) => request<T>("DELETE", p),
};

// ---- types ----------------------------------------------------------------

export interface Identity {
  accessorId: string;
  name: string;
  type: string;
  policies: string[] | null;
  roles: string[] | null;
}

export interface Session {
  identity: Identity;
  csrfToken: string;
  expiresAt: string;
}

export type Effect = "allow" | "deny";
export type SubjectKind = "policy" | "role" | "accessor" | "any";

export interface Rule {
  id: string;
  description: string;
  effect: Effect;
  subjectKind: SubjectKind;
  subjectValue: string;
  namespace: string;
  jobPattern: string;
  capabilities: string[];
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
  createdBy: string;
  updatedBy: string;
}

export type RuleInput = Omit<Rule, "id" | "createdAt" | "updatedAt" | "createdBy" | "updatedBy">;

export interface CapabilityInfo {
  id: string;
  label: string;
  description: string;
  group: string;
}

export interface Meta {
  capabilities: CapabilityInfo[];
  presets: { id: string; label: string; capabilities: string[] }[];
  adminPolicy: string;
  proxyAddr: string;
  nomadAddr: string;
  version: string;
  envLabel: string;
  envColor: string;
}

export interface NamedItem {
  id?: string;
  name: string;
  description?: string;
}

export interface TokenInfo {
  accessorId: string;
  name: string;
  type: string;
  policies: string[] | null;
  roles: string[] | null;
}

export interface JobInfo {
  id: string;
  parentId?: string;
  name: string;
  namespace: string;
  type: string;
  status: string;
}

export interface AuditEntry {
  id: number;
  time: string;
  kind: string;
  accessor: string;
  tokenName: string;
  policies: string;
  method: string;
  path: string;
  namespace: string;
  job: string;
  capability: string;
  decision: "allow" | "deny";
  ruleId: string;
  reason: string;
  remote: string;
}

export interface TestResult {
  identity: Identity;
  classification: {
    kind: string;
    endpoint: string;
    capability: string;
    namespace: string;
    jobId: string;
    refId: string;
    needsBodyJob: boolean;
  };
  decision: {
    allow: boolean;
    reason: string;
    ruleId?: string;
    matchedRules?: string[];
    namespace: string;
    job: string;
    filtered: boolean;
    status: number;
  };
  visibleJobs?: JobInfo[];
}

export interface Health {
  nomad: {
    reachable: boolean;
    error?: string;
    leader?: string;
    latencyMs: number;
    proxyTokenOk: boolean;
    proxyTokenType?: string;
    proxyTokenName?: string;
    proxyTokenPolicies?: string[];
    proxyTokenError?: string;
  };
  nomadAddr: string;
  cache: { tokenCacheHits: number; tokenCacheMisses: number; refCacheHits: number; refCacheMisses: number };
  rules: { total: number; enabled: number };
  auditDropped: number;
  version: string;
  uptimeSec: number;
  tokenCacheTtl: string;
}
