import { readFile } from "fs/promises";
import process from "process";

export type Service = {
  id: string;
  name: string;
  kind: "device" | "subnet" | "dns" | "exit";
  names: string[];
  address: string;
  services: { protocol: string; port: number; last: number | null }[];
  path: "direct" | "relay" | "unavailable";
  same_owner?: boolean;
  relay_name?: string | null;
  direct_kind?: "lan" | "public" | null;
  transport: "udp" | "tcp" | "wss" | null;
  latency_ms: number | null;
  reachable: boolean;
  active: boolean;
  mandatory: boolean;
};

export type Active = {
  state: "active";
  client_version?: string;
  server_version?: string | null;
  update_available?: boolean;
  tenant: string;
  organization: string;
  login: string;
  owner: string;
  device: string;
  network_name: string;
  network_id: string;
  available_networks: Choosing["networks"];
  connected: boolean;
  auto_connect: boolean;
  sign_out_locked: boolean;
  control_online: boolean;
  exit_control: "choose" | "locked" | "hidden";
  selected_exit: string | null;
  managed_unavailable: boolean;
  dns_available: boolean;
  exit_status: "local" | "managed" | "selected" | "managed_unavailable" | "fallback" | "blocked";
  error: string | null;
  denied: number;
  networks: {
    id: string;
    address: string;
    online: boolean;
    revision: number;
    sequence: number;
    confirmation_age_ms: number | null;
  }[];
  services: Service[];
};

export type Choosing = {
  state: "choose";
  organization: string;
  login: string;
  networks: { id: string; name: string }[];
};

export type SignedOut = {
  state: "signed_out";
  configured: boolean;
  server: string | null;
  grpc: string | null;
  organization?: string;
  captcha_required?: boolean;
};
export type Status = SignedOut | Choosing | Active;
export type Captcha = { state: "captcha"; id: string; svg: string; invalid: boolean };
export type DiagnosticCheck = {
  id: "control" | "tunnel" | "dns" | "target";
  status: "ok" | "warn" | "fail";
  code: string;
  latency_ms?: number | null;
};

export type Diagnostic = {
  error: string | null;
  control_online: boolean;
  connected: boolean;
  delivered: number;
  denied: number;
  retired: number;
  queue_drops: number;
  session_count: number;
  links: number;
  dns_available?: boolean;
  status: "no_target" | "resource_unavailable" | "resource_reachable" | "not_authorized" | "path_ready" | "path_unavailable" | "subnet_unavailable" | "address_conflict" | "no_common_transport" | "endpoint_conflict";
  checks?: DiagnosticCheck[];
  netcheck?: {
    addresses: string[];
    local_transports: string[];
    observed_endpoint: string | null;
    relays: { id: string; name: string; reachable: boolean; latency_ms: number | null; transport: string | null }[];
  };
  dns_probe?: {
    listen: string;
    query: string | null;
    resolved: string[];
    latency_ms: number | null;
    ok: boolean;
  };
  target_probe?: {
    name: string;
    address: string;
    path: Service["path"];
    direct_kind: "lan" | "public" | null;
    relay_name: string | null;
    transport: Service["transport"];
    tunnel_rtt_ms: number | null;
    local_transports: string[];
    peer_transports: string[];
    tcp_probe: { port: number; reachable: boolean; latency_ms: number | null } | null;
    reason: string;
  } | null;
};

export type Command =
  | { action: "status" | "connect" | "disconnect" | "sign_out" }
  | { action: "configure_server"; server: string; grpc?: string; ca?: string }
  | { action: "fetch_captcha"; if_required?: boolean }
  | { action: "sign_in"; tenant?: string; login: string; password: string;
      captcha_id?: string; captcha_answer?: string }
  | { action: "login_mfa"; code: string }
  | { action: "start_sso"; tenant?: string }
  | { action: "finish_sso"; code: string; mfa?: string }
  | { action: "join"; network: string }
  | { action: "switch_network"; network: string }
  | { action: "auto_connect"; enabled: boolean }
  | { action: "exit"; resource: string | null }
  | { action: "diagnose"; resource?: string };

export type Reply = Status | Diagnostic | Captcha | { state: "mfa" } | { state: "sso_required" }
  | { state: "pending"; request: string } | { state: "sso"; url: string };

export class Rejection extends Error {
  constructor(public status: number) {
    super(String(status));
  }
}

const programData = Object.entries(process.env).find(([key]) => key.toLowerCase() === "programdata")?.[1];

export async function call(command: Command) {
  if (!programData) throw new Error("Windows ProgramData is unavailable");
  const descriptor = await readFile(`${programData}/MeshTern/ipc/service.json`, "utf8");
  return post(command, JSON.parse(descriptor));
}

export async function post(command: Command, endpoint: { port: number; token: string }): Promise<Reply> {
  const response = await fetch(`http://127.0.0.1:${endpoint.port}/local/v1`, {
    method: "POST",
    headers: {
      Authorization: "Bearer " + endpoint.token,
      "Content-Type": "application/json",
    },
    signal: AbortSignal.timeout(command.action === "status" ? 5000 : 60000),
    credentials: "omit",
    redirect: "error",
    body: JSON.stringify(command),
  });
  if (!response.ok) throw new Rejection(response.status);
  return (await response.json()) as Reply;
}

export const sections = ["myDevices", "otherDevices", "subnetRoutes"] as const;
type Group = typeof sections[number];
type Port = Service["services"][number];

function portRange({ port, last }: Port) {
  return last != null && last !== port ? port + "–" + last : String(port);
}

export function serviceLabel(port: Port) {
  return port.protocol.toUpperCase() + " " + portRange(port);
}

export function serviceSummary(ports: Port[]) {
  const protocols = new Map<string, string[]>();
  for (const port of ports.slice(0, 3)) {
    const protocol = port.protocol.toUpperCase();
    const ranges = protocols.get(protocol) ?? [];
    ranges.push(portRange(port));
    protocols.set(protocol, ranges);
  }
  const summary = Array.from(protocols, ([protocol, ranges]) => protocol + " " + ranges.join(", ")).join(" · ");
  return ports.length > 3 ? summary + " +" + (ports.length - 3) : summary;
}

const uuid = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
const canonicalName = new RegExp("^" + uuid + "\\." + uuid + "\\.mesh$", "i");

export function isInternalCanonicalName(name: string) {
  return canonicalName.test(name);
}

export function displayNames(names: string[]) {
  return [...new Set(names.filter(name => !isInternalCanonicalName(name)))];
}

export function targets(services: Service[]) {
  const groups = new Map<string, { group: Group; grants: Service[] }>();
  for (const service of services) {
    if (service.kind !== "device" && service.kind !== "subnet") continue;
    const group = service.kind === "subnet" ? "subnetRoutes" : service.same_owner ? "myDevices" : "otherDevices";
    const key = JSON.stringify([group, service.id, service.address, service.name]);
    const target = groups.get(key);
    if (!target) {
      groups.set(key, { group, grants: [service] });
      continue;
    }
    target.grants.push(service);
  }
  return Array.from(groups, ([key, { group, grants }]) => ({
    ...(grants.find(grant => grant.reachable) ?? grants[0]),
    key, group, grants,
    names: displayNames(grants.flatMap(grant => grant.names)),
    services: grants.flatMap(grant => grant.services),
  }));
}

export function matchesTarget(item: Service, query: string) {
  if (!query || [item.id, item.name, item.address, ...item.names].some(value => value.toLowerCase().includes(query))) return true;
  const number = Number(query);
  return item.services.some(port => serviceLabel(port).toLowerCase().includes(query) ||
    (Number.isInteger(number) && port.port <= number && number <= (port.last ?? port.port)));
}

export function host(item: Service) {
  return item.names.find(name => !isInternalCanonicalName(name)) ?? address(item);
}

export function address(item: Service) {
  return item.address.replace(/\/(32|128)$/, "");
}

export function report(value: Diagnostic) {
  return JSON.stringify({
    status: value.status,
    error: value.error,
    control_online: value.control_online,
    connected: value.connected,
    dns_available: value.dns_available,
    checks: value.checks,
    netcheck: value.netcheck,
    dns_probe: value.dns_probe,
    target_probe: value.target_probe,
    links: value.links,
    sessions: value.session_count,
    delivered: value.delivered,
    denied: value.denied,
    retired: value.retired,
    queue_drops: value.queue_drops,
  }, (_, field) => typeof field === "string" && isInternalCanonicalName(field) ? null : field, 2);
}
