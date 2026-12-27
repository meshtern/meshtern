export interface Actor {
  id: string;
  tenant: string;
  login: string;
  role: "admin" | "auditor" | "member" | "group_admin" | "support";
  groups: string[];
  scope: string[];
}

export interface Organization {
  id: string;
  name: string;
  status: "active" | "suspended";
}

export interface Platform {
  operator: string;
  tenants: Organization[];
  limit: number;
}

export interface Device {
  id: string;
  name: string;
  owner: string;
  version: string;
  os: string;
  status: string;
  tags: string[];
  compliant: number;
  transports: ("udp" | "tcp" | "wss")[];
  binding: number;
  approver: string | null;
  online: boolean;
  last_seen: number | null;
  memberships: { id: string; network: string; address: string }[];
}

export interface Network {
  id: string;
  name: string;
  pools: { cidr: string; group: string }[];
}

export interface Account {
  can_enroll: boolean;
  id: string;
  login: string;
  groups: string[];
  role: Actor["role"];
  active: number;
  expires: number | null;
  mfa: number;
  oidc: number;
}

export interface Group {
  name: string;
  policy: {
    approval: "auto" | "manual" | "deny";
    max_devices: number | null;
    group_limit: number | null;
    networks: string[];
    systems: string[];
    require_sso: boolean;
    require_mfa: boolean;
    exit: "hidden" | "locked" | "choose";
    force_exit: string | null;
    allow_fallback: boolean;
  };
}

export interface Resource {
  id: string;
  name: string;
  network: string;
  executors: string[];
  kind: "device" | "subnet" | "dns" | "exit";
  mapped: string | null;
  backend: string | null;
  alias_host: string | null;
  dns_priority: number;
  dns_subnets: string[];
  names: string[];
  balance: "primary" | "client_target" | "connection";
  mandatory: boolean;
}

export interface Service {
  protocol: "tcp" | "udp" | "icmp" | "icmpv6";
  port: number;
  last: number | null;
}

export interface Rule {
  id: string;
  disabled: boolean;
  host: string | null;
  network: string;
  resource: string;
  subjects: {
    users: string[];
    devices: string[];
    all_groups: string[];
    any_groups: string[];
    tags: string[];
    systems: string[];
    minimum_version: string | null;
    compliant: boolean;
  };
  services: Service[];
  starts: number | null;
  expires: number | null;
  schedule: { zone: string; days: number[]; start_minute: number; end_minute: number } | null;
  grade: "ordinary" | "sensitive" | "critical";
  lease_seconds: number | null;
  grace_seconds: number;
  via: {
    hops: string[];
    max_hops: number;
    bytes_per_second: number;
    quota_bytes: number;
    required: boolean;
  } | null;
}

export interface Inventory {
  actor: Actor;
  organization: string;
  policy_rev: number;
  networks: Network[];
  devices: Device[];
  accounts: Account[];
  groups: Group[];
  pending: {
    id: string; name: string; owner: string; os: string; networks: string[]; kind: string; fingerprint: string;
  }[];
  resources: Resource[];
  rules: Rule[];
  scheduled_rules: string[];
  credentials?: {
    id: string; owner: string; kind: string; networks: string[];
    expires: number; remaining: number; disabled: number;
  }[];
  delegations?: {
    id: string; operator: string; scopes: string[]; expires: number; revoked: number;
  }[];
}

export interface Audit {
  id: number;
  actor: string;
  at_ms: number;
  action: string;
  object: string;
}

export type Change =
  | { action: "put_rule"; rule: Rule }
  | { action: "remove_rule"; rule_id: string }
  | { action: "put_resource"; resource: Resource }
  | { action: "remove_resource"; resource_id: string };

interface Access {
  source: string;
  network: string;
  resource: string;
  service: Service;
  destination: string;
}

export interface Preview {
  base_policy_rev: number;
  gained: Access[];
  lost: Access[];
  retained: Access[];
  conflicts: string[];
  required_executors: number;
}

export interface Progress {
  operation_id: string;
  policy_rev: number;
  applied_executors: number;
  required_executors: number;
  state: "applied" | "pending" | "partial";
  targets: {
    device_id: string; network_id: string; view_seq: number | null;
    state: "applied" | "pending" | "offline" | "failed";
    last_applied_seq: number; lease_not_after: number | null;
    applied_at: number | null; reason: string | null;
  }[];
}

export interface Session {
  token: string;
  tenant?: string;
  delegation?: string;
}

export class Failure extends Error {
  constructor(readonly status: number, code: string) {
    super(code);
  }
}

interface Options {
  method?: "GET" | "POST" | "PUT" | "DELETE";
  body?: unknown;
  key?: string;
  revision?: number;
  signal?: AbortSignal;
}

export function client(auth?: Session) {
  const prefix = auth?.tenant ? `/tenants/${encodeURIComponent(auth.tenant)}` : "";
  return async function request<T = void>(path: string, options: Options = {}): Promise<T> {
    const headers = new Headers({ Accept: "application/json" });
    if (auth) headers.set("Authorization", `Bearer ${auth.token}`);
    if (auth?.delegation) headers.set("X-MeshTern-Delegation", auth.delegation);
    if (options.body !== undefined) headers.set("Content-Type", "application/json");
    if (options.key) headers.set("Idempotency-Key", options.key);
    if (options.revision !== undefined) headers.set("If-Match", `"${options.revision}"`);
    const response = await fetch(`/api/v1${prefix}${path}`, {
      method: options.method ?? (options.body !== undefined ? "POST" : "GET"),
      body: JSON.stringify(options.body),
      headers,
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
      signal: options.signal,
    });
    if (!response.ok) {
      const body = response.headers.get("content-type")?.includes("application/json")
        ? await response.json() : { code: "INVALID_INPUT" };
      throw new Failure(response.status, body.code);
    }
    const operation = response.headers.get("x-operation-id");
    if (operation) return request<T>(`/operations/${encodeURIComponent(operation)}`);
    return response.status === 204 ? undefined as T : response.json();
  };
}

export type Request = ReturnType<typeof client>;

export function serviceText(service: Service) {
  const end = service.last && service.last !== service.port ? `–${service.last}` : "";
  return `${service.protocol.toUpperCase()} ${service.port}${end}`;
}

export const lifetimes = { ordinary: 300, sensitive: 30, critical: 10 };
