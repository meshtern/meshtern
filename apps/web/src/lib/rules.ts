import { en } from "@/i18n/en-US";
import {
  isWireGuard, lifetimes, serviceText, type Change, type Device, type DeviceTarget, type Resource,
  type RouterGrant, type RouterServiceId, type Rule, type Service,
} from "./api";

export const allTraffic: Service[] = [
  { protocol: "tcp", port: 1, last: 65535 },
  { protocol: "udp", port: 1, last: 65535 },
  { protocol: "icmp", port: 0, last: 255 },
  { protocol: "icmpv6", port: 0, last: 255 },
];

const routerServiceLimit = 64;
type RouterService = { id: RouterServiceId; label: string; service: Service };

export const routerServices = [
  { id: "http", label: "HTTP", service: { protocol: "tcp", port: 80, last: null } },
  { id: "https", label: "HTTPS", service: { protocol: "tcp", port: 443, last: null } },
  { id: "ping", label: "Ping", service: { protocol: "icmp", port: 8, last: null } },
] as const satisfies readonly RouterService[];

function routerPreset(item: Service) {
  return routerServices.find(({ service }) =>
    item.protocol === service.protocol && item.port === service.port && item.last === null);
}

export function routerService(item: Service): RouterService | undefined {
  const preset = routerPreset(item);
  if (preset) return preset;
  if ((item.protocol === "tcp" || item.protocol === "udp") && item.last === null &&
    Number.isInteger(item.port) && item.port >= 1 && item.port <= 65535)
    return { id: `${item.protocol}:${item.port}`, label: serviceText(item), service: item };
}

export function routerServiceLabel(id: RouterServiceId) {
  return routerServices.find(item => item.id === id)?.label ?? id.replace(":", " ").toUpperCase();
}

export function routerServiceFields(services: Service[], includePorts = true) {
  const selected = new Set(services.map(item => routerPreset(item)?.id));
  const ports = (protocol: "tcp" | "udp") => includePorts ? services
    .filter(item => item.protocol === protocol && item.last === null && !routerPreset(item))
    .map(item => item.port).join(", ") : "";
  return {
    presets: routerServices.filter(item => selected.has(item.id)).map(item => item.service),
    tcp: ports("tcp"), udp: ports("udp"),
  };
}

export function parseRouterServices(fields: ReturnType<typeof routerServiceFields>) {
  const services: Service[] = [...fields.presets];
  for (const protocol of ["tcp", "udp"] as const) {
    for (const port of fields[protocol].split(/[\s,，]+/).filter(Boolean)) {
      if (!/^[1-9]\d{0,4}$/.test(port)) return [];
      services.push({ protocol, port: Number(port), last: null });
    }
  }
  return services;
}

export function routerServiceError(services: Service[]): RuleError | undefined {
  if (!services.length || services.length > routerServiceLimit) return "jsonErrorRouterServices";
  if (services.some(item => Object.keys(item).some(key => !["protocol", "port", "last"].includes(key))))
    return "jsonErrorRouterServices";
  const ids = new Set(services.map(item => routerService(item)?.id));
  if (ids.has(undefined)) return "jsonErrorRouterServices";
  if (ids.size !== services.length) return "jsonErrorRouterDuplicate";
}

type RouterNode = Pick<Device, "id" | "os" | "wireguard" | "status" | "memberships">;

export function routerMembership(device: RouterNode, network: string) {
  if (device.status !== "active" || isWireGuard(device)) return;
  return device.memberships.find(member => member.network === network);
}

export function routerTargetMember(devices: RouterNode[], target: DeviceTarget, network: string) {
  if (network !== target.network) return;
  const device = devices.find(item => item.id === target.device_id);
  if (device?.os === "linux") return routerMembership(device, network);
}

type Route = Pick<Resource, "kind" | "network" | "executors" | "backend" | "mapped">;
type GatewayInventory = { devices: RouterNode[]; satellites: RouterNode[] };

function ipv4(address: string) {
  const parts = address.split(".");
  return parts.length === 4 && parts.every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
}

export function subnetGateway(data: GatewayInventory, route: Route, network: string) {
  if (route.kind !== "subnet" || route.network !== network || route.executors.length !== 1 ||
    !route.backend || route.mapped !== route.backend) return;
  const prefix = /^([\d.]+)\/([1-9]|[12]\d|3[0-2])$/.exec(route.backend);
  if (!prefix || !ipv4(prefix[1])) return;
  const address = prefix[1].split(".").reduce((value, part) => value * 256 + Number(part), 0);
  if (address % 2 ** (32 - Number(prefix[2]))) return;
  const id = route.executors[0];
  const node = data.devices.find(item => item.id === id) ?? data.satellites.find(item => item.id === id);
  if (node?.os === "linux") return routerMembership(node, network);
}

export function routerEndpoints(member: Device["memberships"][number], rule: Rule, grants: RouterGrant[]) {
  const input = member.router_input;
  if (!input || ["disabled", "ready", "failed"].includes(input.state) || rule.disabled ||
    rule.target.kind !== "device" || !rule.target.router_access ||
    member.network !== rule.network || rule.target.network !== rule.network) return [];
  const lan = rule.target.router_access === "virtual_and_lan";
  return rule.services.flatMap(item => {
    const service = routerService(item);
    if (!service || !input.policy_managed && !input.services.includes(service.id)) return [];
    const matching = grants.filter(grant => grant.service === service.id && grant.state !== "blocked" &&
      rule.subjects.devices.includes(grant.source));
    if (!matching.length) return [];
    const addresses = lan ? matching.flatMap(grant => grant.state === "no_lan" ? [] : grant.lan_addresses) : [];
    const ips = new Set([member.address, ...addresses].filter(ipv4));
    return Array.from(ips, ip => {
      if (service.id === "ping") return { label: "Ping " + ip, value: ip };
      if (service.id === "http" || service.id === "https") {
        const value = `${service.id}://${ip}`;
        return { label: value, value };
      }
      const value = `${ip}:${item.port}`;
      return { label: item.protocol.toUpperCase() + " " + value, value };
    });
  });
}

function strings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(item => typeof item === "string");
}

function validTarget(target: Rule["target"]) {
  if (!target || typeof target !== "object") return false;
  if ("id" in target) return ["subnet", "exit", "dns"].includes(target.kind) && typeof target.id === "string";
  switch (target.kind) {
    case "device": return typeof target.device_id === "string" && typeof target.network === "string" &&
      (target.name == null || typeof target.name === "string") && (target.names === undefined || strings(target.names)) &&
      (target.mapped == null || typeof target.mapped === "string");
    case "tag": return typeof target.tag === "string";
    case "self":
    case "mesh": return true;
    default: return false;
  }
}

type RuleError = Extract<keyof typeof en, `jsonError${string}`>;
export type RuleDiagnosis = { ok: true; rules: Rule[] } | {
  ok: false; kind: "syntax" | "structure" | "rule"; code: RuleError; detail: string;
  line?: number; column?: number; ruleIndex?: number; ruleId?: string;
};

export function routerRuleError(rule: Rule, devices?: RouterNode[], existing?: Rule): RuleError | undefined {
  const { target, subjects } = rule;
  if ("router_access" in rule) return "jsonErrorRouterTarget";
  if (!("router_access" in target)) return;
  if (target.kind !== "device" || (target.router_access !== "virtual" && target.router_access !== "virtual_and_lan") ||
    !target.device_id.trim() || !rule.network.trim() || target.network !== rule.network || target.mapped != null ||
    rule.host !== null || rule.bidirectional || devices && !routerTargetMember(devices, target, rule.network))
    return "jsonErrorRouterTarget";
  function validSource(id: string) {
    if (!devices) return true;
    const device = devices.find(item => item.id === id);
    if (!device) return false;
    if (routerMembership(device, rule.network)) return true;
    return device.status === "disabled" && !isWireGuard(device) && existing?.network === rule.network &&
      existing.subjects.devices.includes(id) && device.memberships.some(member => member.network === rule.network);
  }
  if (!subjects.devices.length || subjects.devices.some(id => !id.trim() || id === target.device_id || !validSource(id)) ||
    subjects.users.length || subjects.all_groups.length || subjects.any_groups.length || subjects.tags.length ||
    subjects.systems.length || subjects.minimum_version !== null || subjects.compliant)
    return "jsonErrorRouterSources";
  const serviceError = routerServiceError(rule.services);
  if (serviceError) return serviceError;
  if (rule.grade !== "critical" || rule.grace_seconds !== 0 ||
    rule.lease_seconds !== null && (rule.lease_seconds < 1 || rule.lease_seconds > lifetimes.critical))
    return "jsonErrorRouterLease";
  if (target.router_access === "virtual_and_lan" && rule.via !== null) return "jsonErrorRouterPath";
}

function ruleError(rule: Rule, devices?: RouterNode[], existing?: Rule): RuleError | undefined {
  const { subjects, target, services, schedule, via } = rule;
  if ("include_gateway" in rule || "include_gateway" in target &&
    (target.kind !== "subnet" || typeof target.include_gateway !== "boolean" || !target.id.trim()))
    return "jsonErrorIncludeGateway";
  if (target.kind === "subnet" && Object.keys(target).some(key => !["kind", "id", "include_gateway"].includes(key)))
    return "jsonErrorTarget";
  if (typeof rule.disabled !== "boolean") return "jsonErrorDisabled";
  if (typeof rule.bidirectional !== "boolean") return "jsonErrorDirection";
  if (rule.bidirectional && "id" in target) return "jsonErrorResourceDirection";
  if (typeof rule.grade !== "string" || !Object.hasOwn(lifetimes, rule.grade)) return "jsonErrorGrade";
  if (rule.host !== null && typeof rule.host !== "string") return "jsonErrorHost";
  if (!Number.isSafeInteger(rule.grace_seconds)) return "jsonErrorGrace";
  if (rule.lease_seconds !== null && !Number.isSafeInteger(rule.lease_seconds)) return "jsonErrorLease";
  if (![rule.starts, rule.expires].every(n => n === null || Number.isSafeInteger(n) && Math.abs(n) < 8640000000000000))
    return "jsonErrorDates";
  if (![subjects.devices, subjects.users, subjects.tags, subjects.systems, subjects.all_groups, subjects.any_groups].every(strings) ||
    typeof subjects.compliant !== "boolean" || (subjects.minimum_version !== null && typeof subjects.minimum_version !== "string"))
    return "jsonErrorSubjects";
  if (!services.every(item => ["tcp", "udp", "icmp", "icmpv6"].includes(item.protocol) &&
    Number.isInteger(item.port) && (item.last === null || Number.isInteger(item.last)))) return "jsonErrorService";
  if (schedule !== null && !(typeof schedule.zone === "string" && Array.isArray(schedule.days) && schedule.days.every(Number.isInteger) &&
    [schedule.start_minute, schedule.end_minute].every(n => Number.isInteger(n) && n >= 0 && n <= 1440))) return "jsonErrorSchedule";
  if (via !== null && !(strings(via.hops) && typeof via.required === "boolean" &&
    [via.max_hops, via.bytes_per_second, via.quota_bytes].every(Number.isSafeInteger))) return "jsonErrorVia";
  return routerRuleError(rule, devices, existing);
}

function position(text: string, offset: number) {
  const lines = text.slice(0, offset).split(/\r\n?|\n/);
  return { line: lines.length, column: lines[lines.length - 1].length + 1 };
}

// Only count direct entries of rules[] and their own id keys, skipping nested target IDs.
function locateRule(text: string, ruleIndex?: number, ruleId?: string) {
  let depth = 0;
  let index = 0;
  for (const token of text.matchAll(/"(?:\\.|[^"\\])*"|[^\s]/g)) {
    const value = token[0];
    if (depth === 2 && value === ",") index++;
    if (depth === 2 && index === ruleIndex && value !== "," && value !== "]") return position(text, token.index).line;
    if (depth === 3 && ruleId !== undefined && value.startsWith('"') && JSON.parse(value) === "id") {
      const match = /^\s*:\s*("(?:\\.|[^"\\])*")/.exec(text.slice(token.index + value.length));
      if (match && JSON.parse(match[1]) === ruleId) return position(text, token.index).line;
    }
    if (value === "{" || value === "[") depth++;
    if (value === "}" || value === "]") depth--;
  }
}

export function findRuleLine(text: string, ruleId: string): number | undefined {
  return locateRule(text, undefined, ruleId);
}

function syntaxPosition(text: string, message: string) {
  const location = /line (\d+) column (\d+)/i.exec(message);
  if (location) return { line: Number(location[1]), column: Number(location[2]) };
  const offset = /position (\d+)/i.exec(message);
  if (offset) return position(text, Number(offset[1]));
  if (/end of JSON input/i.test(message)) return position(text, text.length);
  // V8 sometimes returns only a short excerpt around the unexpected token.
  const excerpt = /^Unexpected token '(.)', (?:\.\.\.)?"(.*)"(?:\.\.\.)? is not valid JSON$/s.exec(message);
  if (!excerpt) return;
  const start = text.indexOf(excerpt[2]);
  // A clipped prefix preserves the ten code units immediately before the error.
  if (start > 0 && start === text.lastIndexOf(excerpt[2]) && excerpt[2][10] === excerpt[1])
    return position(text, start + 10);
  const token = excerpt[2].indexOf(excerpt[1]);
  if (start >= 0 && start === text.lastIndexOf(excerpt[2]) && token >= 0 && token === excerpt[2].lastIndexOf(excerpt[1]))
    return position(text, start + token);
}

type GatewayContext = { satellites: RouterNode[]; resources: (Route & { id: string })[]; canGrant: boolean };

export function diagnoseRules(text: string, devices?: RouterNode[], saved: Rule[] = [], gateways?: GatewayContext): RuleDiagnosis {
  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch (error) {
    const message = error instanceof SyntaxError ? error.message : en.jsonErrorSyntax;
    return { ok: false, kind: "syntax", code: "jsonErrorSyntax", ...syntaxPosition(text, message),
      detail: message.replace(/ at (?:position|line) \d+.*$|, (?:\.\.\.)?".*is not valid JSON$/is, "") };
  }
  if (!document || typeof document !== "object" || !("rules" in document) ||
    Object.keys(document).length !== 1 || !Array.isArray(document.rules)) {
    return { ok: false, kind: "structure", code: "jsonErrorStructure", detail: en.jsonErrorStructure };
  }
  const rules: Rule[] = [];
  const base = new Map(saved.map(rule => [rule.id, rule]));
  const ids = new Set<string>();
  for (const [ruleIndex, input] of document.rules.entries()) {
    const fail = (code: RuleError): RuleDiagnosis => ({
      ok: false, kind: "rule", code, detail: en[code], ruleIndex, line: locateRule(text, ruleIndex),
      ruleId: typeof input?.id === "string" ? input.id : undefined,
    });
    if (!input || typeof input !== "object" || Array.isArray(input)) return fail("jsonErrorRule");
    if (typeof input.id !== "string" || !input.id.trim()) return fail("jsonErrorId");
    if (ids.has(input.id)) return fail("jsonErrorDuplicate");
    if ("resource" in input) return fail("jsonErrorResource");
    if (typeof input.network !== "string") return fail("jsonErrorNetwork");
    if (!validTarget(input.target)) return fail("jsonErrorTarget");
    if (!input.subjects || typeof input.subjects !== "object" || Array.isArray(input.subjects)) return fail("jsonErrorSubjects");
    if (!Array.isArray(input.services) || !input.services.length) return fail("jsonErrorServices");
    const defaults: Rule["subjects"] = {
      users: [], devices: [], tags: [], systems: [], all_groups: [], any_groups: [], minimum_version: null, compliant: false,
    };
    if ("router_access" in input.target && Object.keys(input.subjects).some(key => !Object.hasOwn(defaults, key)))
      return fail("jsonErrorRouterSources");
    const rule: Rule = {
      disabled: false, bidirectional: false, host: null, grade: "ordinary", lease_seconds: null, grace_seconds: 0,
      starts: null, expires: null, schedule: null, ...input,
      target: input.target?.kind === "device" ? { name: null, mapped: null, ...input.target } : input.target,
      subjects: { ...defaults, ...input.subjects },
      services: input.services.map((item: Partial<Rule["services"][number]>) => ({ last: null, ...item })),
      via: input.via === undefined || input.via === null ? null : { required: false, ...input.via },
    };
    const existing = base.get(rule.id);
    const target = rule.target;
    const includesGateway = target.kind === "subnet" && target.include_gateway;
    const unchanged = ("router_access" in target || includesGateway) && existing && sameRule(existing, rule);
    const issue = ruleError(rule, unchanged ? undefined : devices, existing);
    if (issue) return fail(issue);
    if (includesGateway && gateways && !unchanged) {
      if (!gateways.canGrant) return fail("jsonErrorGatewayScope");
      const route = gateways.resources.find(item => item.id === target.id);
      if (!route || !subnetGateway({ devices: devices ?? [], satellites: gateways.satellites }, route, rule.network))
        return fail("jsonErrorGatewayTarget");
      if (rule.subjects.devices.includes(route.executors[0])) return fail("jsonErrorGatewaySource");
    }
    ids.add(rule.id);
    rules.push(rule);
  }
  return { ok: true, rules };
}

function canonical(rule: Rule) {
  return JSON.stringify(rule, (_, value: unknown) => {
    if (!value || typeof value !== "object" || Array.isArray(value)) return value;
    return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b)));
  });
}

export function sameRule(previous: Rule, current: Rule) {
  return canonical(previous) === canonical(current);
}

export function ruleChanges(base: Rule[], rules: Rule[]) {
  const previous = new Map(base.map(rule => [rule.id, rule]));
  const changes: Change[] = [];
  for (const rule of rules) {
    const before = previous.get(rule.id);
    if (!before || !sameRule(before, rule)) changes.push({ action: "put_rule", rule });
    previous.delete(rule.id);
  }
  for (const rule_id of previous.keys()) changes.push({ action: "remove_rule", rule_id });
  return changes;
}
