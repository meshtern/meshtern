export interface Actor {
  id: string;
  tenant: string;
  login: string;
  role: "admin" | "auditor" | "member" | "group_admin" | "support" | "satellite_ops";
  permissions: string[];
  role_id: string;
  resource_scopes: Scopes;
  groups: string[];
  scope: string[];
}

export interface BootstrapStatus {
  public_url: string | null;
  initialized: boolean;
  suspended: boolean;
  organization: string | null;
  tenant: string | null;
  oidc: boolean;
  oidc_enabled: boolean;
  captcha_mode: Settings["captcha_mode"];
  captcha_required: boolean;
  captcha_url: string;
}

export interface Captcha {
  id: string;
  svg: string;
}

export interface AccountProfile extends Pick<Actor, "id" | "login" | "role" | "role_id" | "groups" | "resource_scopes"> {
  role_name: string;
  mfa: boolean;
  oidc: boolean;
  has_password: boolean;
  require_mfa: boolean;
  min_password_len: number;
  sessions: { id: string; method: string; mfa: boolean; expires: number; current: boolean }[];
}

export interface TotpSetup {
  secret: string;
  otpauth_uri: string;
}

export type LoginResult = Session | { mfa_required: true; mfa_token: string; organization: string };

export const protocols = ["udp", "tcp"] as const;

export interface Settings {
  organization: string;
  version: string;
  public_url: string | null;
  public_grpc: string | null;
  default_language: "zh-CN" | "en-US";
  default_timezone: string;
  captcha_mode: "off" | "on_failure" | "always";
  captcha_threshold: number;
  require_admin_mfa: boolean;
  min_password_len: number;
  session_ttl_hours: number;
  login_rate_per_min: number;
  trusted_proxies: string;
  default_transports: Device["transports"];
  default_approval: Group["policy"]["approval"];
  max_lease_secs: number;
  max_enrollment_key_ttl_secs: number;
  oidc_enabled: boolean;
  oidc_configured: boolean;
  auto_rotate_certs: boolean;
  audit_retention_days: number;
  updated_at: number;
}

export type CertMeta = {
  fingerprint: string;
  not_before: number;
  not_after: number;
  days_remaining: number;
  sans?: string[];
};

export type CertificateStatus = {
  ca: CertMeta;
  server: CertMeta & { sans: string[] };
  auto_rotate_certs: boolean;
  expiring_devices: {
    id: string;
    name: string;
    satellite: boolean;
    not_after: number;
    days_remaining: number;
    rotate_requested: boolean;
  }[];
  total_devices: number;
};

export type TimeRange = "24h" | "7d" | "30d";

interface RelayReading {
  ts_ms: number;
  relay_rx_bps?: number;
  relay_tx_bps?: number;
}

interface FleetReading extends RelayReading {
  p2p_peers: number;
  relay_peers: number;
  p2p_ratio: number;
}

interface SatelliteReading extends RelayReading {
  online: boolean;
  latency_ms: number | null;
  load_pct: number | null;
}

export interface Telemetry {
  range: TimeRange;
  fleet: FleetReading[];
  satellites: Record<string, SatelliteReading[]>;
}

export interface Bandwidth {
  rx_bps: number | null;
  tx_bps: number | null;
}

export interface Webhook {
  id: string;
  name: string;
  url: string | null;
  format: "generic" | "feishu" | "dingtalk" | "telegram" | "bark" | "gotify";
  has_secret: boolean;
  events: ("satellite.offline" | "device.pending" | "cert.renew_failed" | "auth.failed_burst" | "device.revoked")[];
  enabled: boolean;
  created_at: number;
  updated_at: number;
  last_status: number | null;
  last_error: string | null;
  last_sent_at: number | null;
}

export interface WebhookTestResult {
  ok: boolean;
  status: number | null;
  error: string | null;
}

export interface MetricsConfig {
  enabled: boolean;
  token?: string;
}

export type RouterServiceId = "http" | "https" | "ping" | `${"tcp" | "udp"}:${number}`;

export interface RouterInput {
  state: "disabled" | "ready" | "applied" | "blocked" | "no_lan" | "failed" | "manual";
  policy_managed?: boolean;
  services: RouterServiceId[];
  lan_addresses: string[];
}

export interface RouterGrant {
  source: string;
  service: RouterServiceId;
  state: "applied" | "no_lan" | "manual" | "blocked";
  lan_addresses: string[];
}

export interface Device extends Bandwidth {
  wireguard?: boolean;
  wireguard_gateway?: string | null;
  relay_rx_bytes: number | null;
  relay_tx_bytes: number | null;
  qos_throttled: number | null;
  satellite: boolean;
  subnet_router: boolean;
  id: string;
  name: string;
  hostname?: string;
  can_rename?: boolean;
  owner: string;
  version: string;
  client_version?: string | null;
  outdated?: boolean;
  os: string;
  status: string;
  tags: string[];
  compliant: number;
  transports: ("udp" | "tcp" | "wss")[];
  binding: number;
  cert_not_after?: number | null;
  rotate_requested?: boolean;
  approver: string | null;
  online: boolean;
  last_seen: number | null;
  memberships: { id: string; network: string; address: string; router_input?: RouterInput }[];
}

interface DiagnosticCheck {
  id: "control" | "policy_sync" | "transports" | "relay_fallback" | "compliance";
  status: "ok" | "warn" | "fail";
  code: string;
}

export interface DeviceDiagnostics {
  device_id: string;
  name: string;
  status: string;
  online: boolean;
  last_seen: number | null;
  last_seen_age_ms: number | null;
  policy_rev: number;
  target_rev: number;
  applied_rev: number | null;
  sync_lag: number;
  compliant: boolean;
  transports: string[];
  endpoint: string | null;
  qos_throttled: number;
  online_relays: number;
  pending_deliveries: number;
  failed_deliveries: { operation_id: string; network_id?: string; rev: number; reason: string; at: number }[];
  checks: DiagnosticCheck[];
}

export interface Network {
  id: string;
  name: string;
  pools: { cidr: string; group: string }[];
}

export interface Account {
  role_id: string;
  scope: string[];
  resource_scopes: Scopes;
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
  policy: Partial<Bandwidth> & {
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
  kind: "subnet" | "dns" | "exit";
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

export interface DeviceTarget {
  kind: "device";
  device_id: string;
  network: string;
  name?: string | null;
  names?: string[];
  mapped?: string | null;
  router_access?: "virtual" | "virtual_and_lan";
}

export type Target =
  | { kind: "self" | "mesh" }
  | { kind: "tag"; tag: string }
  | DeviceTarget
  | { kind: "subnet"; id: string; include_gateway?: boolean }
  | { kind: "dns" | "exit"; id: string };

export interface Rule {
  id: string;
  disabled: boolean;
  host: string | null;
  network: string;
  target: Target;
  bidirectional: boolean;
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

export interface Scopes {
  networks: string[];
  groups: string[];
  satellites: string[];
}

export interface Grant {
  id: string;
  name: string;
  description: string;
  permissions: string[];
  resource_scopes: Scopes;
}

export interface Role extends Grant {
  builtin: boolean;
  member_count: number;
  updated_at: number;
}

export interface Profile extends Grant {
  max_ttl_secs: number;
}

type Capability = "relay" | "p2p" | "gateway" | "exit";

export interface Satellite extends Omit<Device, "owner" | "approver" | "binding" | "compliant" | "satellite"> {
  wireguard_endpoint?: string | null;
  wireguard_public_key?: string | null;
  region: string;
  note: string;
  endpoint: string;
  capabilities: Record<Capability, boolean>;
  compliant: boolean;
}

export interface WireGuardPeer {
  device_id: string;
  name: string;
  address: string;
  network: string;
  gateway: string;
  gateway_name: string;
  public_key: string;
  endpoint: string | null;
  allowed_ips: string[];
  created_at: number;
  rotated_at: number;
  revoked_at: number | null;
}

export type WireGuardProvision = WireGuardPeer & { config: string; private_key_included: boolean };

export function isWireGuard(device: Pick<Device, "wireguard" | "os">) {
  return device.wireguard || device.os === "wireguard";
}

export interface DeployPlan {
  compose_yaml: string;
  cli_command: string;
  expires_at: number | null;
}

export interface OperationSummary {
  kind: "policy" | "revoke" | "device" | "network" | "group" | "other";
  added_rules: number;
  updated_rules: number;
  removed_rules: number;
  added_resources: number;
  updated_resources: number;
  removed_resources: number;
  labels: string[];
}

export interface Delivery {
  id: string;
  rev: number;
  accepted: number;
  actor_id?: string;
  actor_login?: string;
  required_executors?: number;
  applied_executors?: number;
  failed_executors?: number;
  offline_executors?: number;
  state?: "applied" | "pending" | "failed" | "no_targets";
  summary?: OperationSummary;
}

export interface Inventory {
  version: string;
  ca_fingerprint: string;
  endpoints: { control_port: number; public_grpc: string | null; public_url: string | null };
  settings: Pick<Settings, "default_transports" | "default_language" | "default_timezone" |
    "default_approval" | "max_lease_secs" | "max_enrollment_key_ttl_secs">;
  telemetry?: { fleet: FleetReading; satellites: Record<string, SatelliteReading> };
  satellites: Satellite[];
  roles?: Role[];
  permission_catalog: Record<string, string[]>;
  summary: {
    expiring_certs?: number;
    outdated_devices?: number;
    satellites_total: number;
    satellites_online: number;
    devices_total: number;
    devices_online: number;
    pending_enrollments: number;
    networks_total: number;
    resources_total: number;
    rules_total: number;
  };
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
  router_grants?: Record<string, RouterGrant[]>;
  credentials?: {
    id: string; owner: string; kind: string; networks: string[];
    expires: number; remaining: number; disabled: number;
  }[];
  delegations?: {
    id: string; operator: string; scopes: string[]; expires: number; revoked: number;
  }[];
}

export function deviceHostname(device: Pick<Device, "name" | "hostname">) {
  return device.hostname ?? device.name;
}

export function deviceLabel(device: Pick<Device, "name" | "memberships">, network?: string) {
  return [device.name, ...device.memberships.filter(member => !network || member.network === network)
    .map(member => member.address)].join(" · ");
}

export function deviceTargets(data: Inventory) {
  const networks = new Map(data.networks.map(net => [net.id, net.name]));
  return data.devices.filter(device => device.status === "active" && !isWireGuard(device)).flatMap(device =>
    device.memberships.map(member => ({
      id: `device:${member.network}:${device.id}`,
      name: `${device.name} · ${networks.get(member.network) ?? member.network} · ${member.address}`,
      target: { kind: "device" as const, network: member.network, device_id: device.id },
    })));
}

export function enrollmentUrls(endpoints: Inventory["endpoints"]) {
  return {
    server: endpoints.public_url ?? (location.protocol === "https:" ? location.origin : `https://${location.hostname}:3001`),
    grpc: endpoints.public_grpc ?? `https://${location.hostname}:${endpoints.control_port}`,
  };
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
  token?: string;
  actor: Actor;
  organization: string;
  expires: number;
}

export class Failure extends Error {
  constructor(readonly status: number, code: string, readonly detail = "") {
    super(code);
  }
}

interface Options {
  method?: "GET" | "POST" | "PUT" | "DELETE";
  body?: unknown;
  key?: string;
  revision?: number;
  signal?: AbortSignal;
  download?: string;
}

export function downloadBlob(blob: Blob, filename: string) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  // Keep the URL alive while the browser starts the download.
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

export function client(auth?: { token?: string; actor?: Pick<Actor, "tenant"> }) {
  const prefix = auth?.actor ? `/tenants/${encodeURIComponent(auth.actor.tenant)}` : "";
  return async function request<T = void>(path: string, options: Options = {}): Promise<T> {
    const headers = new Headers({ Accept: options.download ? "*/*" : "application/json" });
    if (auth?.token) headers.set("Authorization", `Bearer ${auth.token}`);
    if (options.body !== undefined) headers.set("Content-Type", "application/json");
    if (options.key) headers.set("Idempotency-Key", options.key);
    if (options.revision !== undefined) headers.set("If-Match", `"${options.revision}"`);
    const response = await fetch(`/api/v1${prefix}${path}`, {
      method: options.method ?? (options.body !== undefined ? "POST" : "GET"),
      body: JSON.stringify(options.body),
      headers,
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
      signal: options.signal,
    });
    if (!response.ok) {
      const body = response.headers.get("content-type")?.includes("application/json")
        ? await response.json() : { code: "INVALID_INPUT" };
      throw new Failure(response.status, body.code);
    }
    if (options.download) {
      downloadBlob(await response.blob(), options.download);
      return undefined as T;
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
