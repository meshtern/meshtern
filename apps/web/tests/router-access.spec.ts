import { test, expect } from "./center";
import { errorText, receiptReason, translator } from "@/i18n";
import { diagnoseRules, routerEndpoints, routerTargetMember, ruleChanges } from "@/lib/rules";
import { Failure, type DeviceTarget, type RouterGrant, type RouterInput, type Rule } from "@/lib/api";

const network = "home";
const member = { network, address: "100.78.4.1", id: "lan" };
const devices = [
  { id: "router", os: "linux", status: "active", memberships: [member] },
  { id: "laptop", os: "windows", status: "active", memberships: [{ ...member, id: "client", address: "100.78.4.2" }] },
  { id: "peer", os: "linux", wireguard: true, status: "active", memberships: [member] },
  { id: "other", os: "linux", status: "active", memberships: [{ ...member, network: "work" }] },
];
const target = { kind: "device", device_id: "router", network, name: null, names: ["home.mesh"], mapped: null } satisfies DeviceTarget;
const via = { hops: ["relay"], required: false, max_hops: 2, quota_bytes: 1024, bytes_per_second: 256 };
const rule = {
  id: "LuCI", network, disabled: false, bidirectional: false, host: null,
  target: { ...target, router_access: "virtual_and_lan" },
  subjects: { devices: ["laptop"], users: [], tags: [], systems: [], any_groups: [], all_groups: [], minimum_version: null, compliant: false },
  services: [{ protocol: "tcp", port: 80, last: null }, { protocol: "tcp", port: 443, last: null },
    { protocol: "icmp", port: 8, last: null }],
  grade: "critical", lease_seconds: 10, grace_seconds: 0, starts: null, expires: null, schedule: null, via: null,
} satisfies Rule;

function diagnose(...rules: unknown[]) {
  return diagnoseRules(JSON.stringify({ rules }), devices);
}

test("editing a device rule saves only the chosen router sources, services and LAN mode", async ({ center, page }) => {
  await center.seed();
  const inventory = await center.inventory();
  const phone = await center.enroll(center.principal, "PLC110");
  const gateway = inventory.devices.find(device => device.name === "北京 NAS")!;
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  const policy = page.locator("[data-slot=policy][data-state=expanded]");
  await policy.getByRole("button", { name: "编辑策略" }).click();
  const editor = page.getByRole("dialog");
  const manage = editor.getByRole("checkbox", { name: "托管 OpenWrt 本机服务" });
  const lan = editor.getByRole("checkbox", { name: "同时允许 LAN 地址" });
  if (gateway.os !== "linux") {
    await expect(manage).toHaveCount(0);
    return;
  }
  await manage.check();
  await expect(lan).not.toBeChecked();
  await lan.check();
  await editor.getByRole("checkbox", { name: /PLC110/ }).check();
  await editor.getByRole("checkbox", { name: /^HTTP ·/ }).check();
  await editor.getByRole("checkbox", { name: /^Ping ·/ }).check();
  const save = editor.getByRole("button", { name: "保存并生效" });
  await save.click();
  await expect(editor).toHaveCount(0);
  const saved = async () => (await center.inventory()).rules.find(item => item.id === "研发文件共享");
  expect(await saved()).toMatchObject({
    target: { device_id: gateway.id, router_access: "virtual_and_lan", mapped: null },
    subjects: { devices: [phone.device], any_groups: [] },
    services: [{ protocol: "tcp", port: 80 }, { protocol: "icmp", port: 8 }],
    grade: "critical", grace_seconds: 0, bidirectional: false,
  });
  await policy.getByRole("button", { name: "编辑策略" }).click();
  await expect(lan).toBeChecked();
  await lan.uncheck();
  await save.click();
  await expect(editor).toHaveCount(0);
  expect((await saved())?.target).toMatchObject({ router_access: "virtual" });
  await center.scoped("PUT", `/devices/${phone.device}/status`, { status: "disabled" });
  await page.reload();
  await policy.getByRole("button", { name: "编辑策略" }).click();
  const disabledSource = editor.getByRole("checkbox", { name: /PLC110.*来源不可用/ });
  await expect(disabledSource).toBeChecked();
  await disabledSource.click();
  await expect(disabledSource).toHaveCount(0);
  await editor.getByRole("checkbox", { name: /笔记本/ }).check();
  await save.click();
  await expect(editor).toHaveCount(0);
  expect((await saved())?.subjects.devices).toEqual([inventory.devices.find(device => device.name === "笔记本")!.id]);
});

test("an unavailable source does not prevent editing unrelated JSON rules", () => {
  const remaining = devices.filter(item => item.id !== "laptop");
  const other = { ...rule, id: "ordinary", target, subjects: {} };
  const result = diagnoseRules(JSON.stringify({ rules: [rule, other] }), remaining, [rule]);
  if (!result.ok) throw new Error(result.detail);
  expect(ruleChanges([rule], result.rules)).toHaveLength(1);
  expect(diagnoseRules(JSON.stringify({ rules: [rule] }), remaining).ok).toBe(false);
});

test("router modes round-trip without converting ordinary device rules", () => {
  const ordinary = { ...rule, id: "ordinary", target, grade: "ordinary", subjects: {}, bidirectional: true, lease_seconds: 90 };
  const virtual = { ...rule, id: "virtual", target: { ...target, router_access: "virtual" }, lease_seconds: null, via };
  const result = diagnose(rule, virtual, ordinary);
  if (!result.ok) throw new Error(result.detail);
  expect(result.rules[0]).toEqual(rule);
  expect(result.rules[1]).toEqual(virtual);
  expect(result.rules[2].target).toEqual(target);
  expect(ruleChanges([rule], result.rules.slice(0, 1))).toEqual([]);
});

test("copy targets use only the matching network, applied firewall, local permissions and rule services", () => {
  const input: RouterInput = { state: "applied", services: ["https", "ping"],
    lan_addresses: ["192.168.1.1", "fe80::1", "192.168.1.1", "10.1.1.256", "10.1.1.0/24"] };
  const home = { ...member, router_input: input };
  const router = { ...devices[0], memberships: [{ ...member, network: "work" }, home] };
  expect(routerTargetMember([router], target, network)).toBe(home);
  const grants: RouterGrant[] = input.services.map(service => ({
    source: "laptop", service, state: "applied", lan_addresses: input.lan_addresses,
  }));
  expect(routerEndpoints(home, rule, grants).map(endpoint => endpoint.value)).toEqual([
    "https://100.78.4.1", "https://192.168.1.1", "100.78.4.1", "192.168.1.1",
  ]);
  const virtual: Rule = { ...rule, target: { ...target, router_access: "virtual" }, services: [rule.services[0]] };
  expect(routerEndpoints(home, virtual, grants)).toEqual([]);
  expect(routerEndpoints({ ...member, router_input: { ...input, services: ["http"] } }, virtual, [{ ...grants[0], service: "http" }]))
    .toEqual([{ label: "http://100.78.4.1", value: "http://100.78.4.1" }]);
  expect(routerEndpoints(member, rule, grants)).toEqual([]);
  expect(routerEndpoints(home, rule, [])).toEqual([]);
  expect(routerEndpoints(home, rule, [{ ...grants[0], source: "other" }])).toEqual([]);
  expect(routerEndpoints({ ...member, router_input: { ...input, state: "no_lan" } }, rule,
    [{ ...grants[0], state: "no_lan" }, { ...grants[1], state: "blocked" }]))
    .toEqual([{ label: "https://100.78.4.1", value: "https://100.78.4.1" }]);
  for (const state of ["disabled", "ready", "failed"] as const)
    expect(routerEndpoints({ ...member, router_input: { ...input, state } }, rule, grants)).toEqual([]);
});

test("router JSON rejects invalid modes, devices, selectors, lease, relay path and service ranges", () => {
  for (const change of [
    { router_access: "virtual" }, { target: { kind: "mesh", router_access: "virtual" } },
    ...[null, false, "lan"].map(router_access => ({ target: { ...target, router_access } })),
    ...["peer", "other", "laptop", "missing"].map(device_id => ({ target: { ...rule.target, device_id } })),
    { target: { ...rule.target, network: "work" } }, { target: { ...rule.target, mapped: "10.0.0.1/32" } },
    { bidirectional: true }, { host: "192.168.1.1" }, { grade: "ordinary" }, { grace_seconds: 1 },
    { lease_seconds: 11 }, { lease_seconds: 0 }, { via },
    ...[[], ["router"], ["laptop", "peer"], ["other"], ["missing"]].map(devices => ({ subjects: { devices } })),
    ...["users", "tags", "systems", "any_groups", "all_groups"].map(key => ({ subjects: { ...rule.subjects, [key]: ["x"] } })),
    { subjects: { ...rule.subjects, min_version: "1.0.0" } }, { subjects: { ...rule.subjects, groups: ["x"] } },
    { subjects: { ...rule.subjects, minimum_version: "1.0.0" } }, { subjects: { ...rule.subjects, compliant: true } },
    { services: [] }, ...[{ protocol: "tcp", port: 22 }, { protocol: "udp", port: 80 }, { protocol: "icmpv6", port: 8 },
      { protocol: "icmp", port: 0 }, { protocol: "icmp", port: 8, last: 8 }, { protocol: "tcp", port: 80, last: 443 }]
      .map(service => ({ services: [...rule.services, service] })),
  ]) {
    expect(diagnose({ ...rule, ...change }), JSON.stringify(change)).toMatchObject({ ok: false, kind: "rule", ruleId: rule.id });
  }
});

test("router receipts and policy errors have localized explanations", () => {
  for (const t of [translator(true), translator(false)]) {
    const reasons = ["ROUTER_UNSUPPORTED", "ROUTER_DISABLED", "ROUTER_SERVICE_DENIED",
      "ROUTER_LAN_UNAVAILABLE", "ROUTER_FIREWALL_FAILED", "ROUTER_MANUAL_RULE"];
    const messages = reasons.map(reason => receiptReason(t, reason));
    expect(new Set(messages).size).toBe(reasons.length);
    expect(messages).not.toContain(t("deliveryUnspecified"));
    for (const code of ["INVALID_ROUTER_ACCESS", "UNSUPPORTED_EXECUTOR_PLATFORM"])
      expect(errorText(t, new Failure(400, code))).not.toBe(t("unknownError"));
  }
});
