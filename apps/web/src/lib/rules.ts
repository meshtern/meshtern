import { lifetimes, type Change, type Rule } from "./api";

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

function validRule(rule: Rule) {
  const { subjects, target, services, schedule, via } = rule;
  if (typeof rule.id !== "string" || !rule.id.trim() || typeof rule.network !== "string") return false;
  if (!validTarget(target) || typeof rule.disabled !== "boolean" || typeof rule.bidirectional !== "boolean" ||
    (rule.bidirectional && "id" in target)) return false;
  if (typeof rule.grade !== "string" || !Object.hasOwn(lifetimes, rule.grade)) return false;
  if (rule.host !== null && typeof rule.host !== "string") return false;
  if (!Number.isSafeInteger(rule.grace_seconds) || (rule.lease_seconds !== null && !Number.isSafeInteger(rule.lease_seconds))) return false;
  if (![rule.starts, rule.expires].every(n => n === null || Number.isSafeInteger(n) && Math.abs(n) < 8640000000000000)) return false;
  return [subjects.devices, subjects.users, subjects.tags, subjects.systems, subjects.all_groups, subjects.any_groups].every(strings) &&
    typeof subjects.compliant === "boolean" && (subjects.minimum_version === null || typeof subjects.minimum_version === "string") &&
    services.length > 0 && services.every(item => ["tcp", "udp", "icmp", "icmpv6"].includes(item.protocol) &&
      Number.isInteger(item.port) && (item.last === null || Number.isInteger(item.last))) &&
    (schedule === null || typeof schedule.zone === "string" && Array.isArray(schedule.days) && schedule.days.every(Number.isInteger) &&
      [schedule.start_minute, schedule.end_minute].every(n => Number.isInteger(n) && n >= 0 && n <= 1440)) &&
    (via === null || strings(via.hops) && typeof via.required === "boolean" &&
      [via.max_hops, via.bytes_per_second, via.quota_bytes].every(Number.isSafeInteger));
}

export function parseRules(text: string): Rule[] | undefined {
  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch {
    return;
  }
  if (!document || typeof document !== "object" || !("rules" in document) ||
    Object.keys(document).length !== 1 || !Array.isArray(document.rules)) return;
  const rules: Rule[] = [];
  const ids = new Set<string>();
  for (const input of document.rules) {
    if (!input || typeof input !== "object" || "resource" in input || !Array.isArray(input.services) ||
      !input.subjects || typeof input.subjects !== "object" || Array.isArray(input.subjects)) return;
    const rule: Rule = {
      disabled: false, bidirectional: false, host: null, grade: "ordinary", lease_seconds: null, grace_seconds: 0,
      starts: null, expires: null, schedule: null, ...input,
      target: input.target?.kind === "device" ? { name: null, mapped: null, ...input.target } : input.target,
      subjects: {
        users: [], devices: [], tags: [], systems: [], all_groups: [], any_groups: [],
        minimum_version: null, compliant: false, ...input.subjects,
      },
      services: input.services.map((item: Partial<Rule["services"][number]>) => ({ last: null, ...item })),
      via: input.via === undefined || input.via === null ? null : { required: false, ...input.via },
    };
    if (!validRule(rule) || ids.has(rule.id)) return;
    ids.add(rule.id);
    rules.push(rule);
  }
  return rules;
}

function canonical(rule: Rule) {
  return JSON.stringify(rule, (_, value: unknown) => {
    if (!value || typeof value !== "object" || Array.isArray(value)) return value;
    return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b)));
  });
}

export function ruleChanges(base: Rule[], rules: Rule[]) {
  const previous = new Map(base.map(rule => [rule.id, rule]));
  const changes: Change[] = [];
  for (const rule of rules) {
    const before = previous.get(rule.id);
    if (!before || canonical(before) !== canonical(rule)) changes.push({ action: "put_rule", rule });
    previous.delete(rule.id);
  }
  for (const rule_id of previous.keys()) changes.push({ action: "remove_rule", rule_id });
  return changes;
}
