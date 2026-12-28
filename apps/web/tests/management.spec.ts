import { test, expect, chooseOption } from "./center";
import type { Inventory } from "@/lib/api";

test("T34 a tenant can restrict support to one network and end a live session", async ({ center, page }) => {
  await center.seed();
  const hidden = await center.scoped<{ id: string }>("POST", "/networks", {
    name: "财务网络", pool: { cidr: "100.78.10.0/24" },
  });
  await center.scoped("PUT", "/groups/" + encodeURIComponent("研发组"), { networks: [center.network, hidden.id] });
  await center.scoped("POST", "/accounts", {
    role: "member", login: "兼任成员", password: center.password, groups: ["研发组", "设计组"],
  });
  await center.signIn(page);
  const { operator } = await center.send<{ operator: string }>("GET", "/tenants", undefined, center.operator);
  const path = "/tenants/" + center.tenant;
  const headers = { Authorization: "Bearer " + center.operator };
  expect((await center.api.get(center.base + path + "/inventory", { headers })).status()).toBe(401);
  await page.getByRole("navigation").getByText("设置").click();
  await page.getByRole("tab", { name: "证书与运维" }).click();
  await page.getByRole("button", { name: "授权代维" }).click();
  await page.getByLabel("平台操作人 ID").fill(operator);
  await page.getByLabel("研发网络").check();
  await page.getByLabel("研发组").check();
  await page.getByRole("button", { name: "确认授权" }).click();
  const grant = await page.locator(".notice code").innerText();
  const delegated = { "X-MeshTern-Delegation": grant };
  const data = await center.send<Inventory>("GET", path + "/inventory", undefined, center.operator, delegated);
  expect(data.networks.map(n => n.id)).toEqual([center.network]);
  expect(data.groups.map(g => g.name)).toEqual(["研发组"]);
  expect(data.accounts.find(a => a.login === "兼任成员")?.groups).toEqual(["研发组"]);
  expect(data.delegations).toBeUndefined();
  expect(JSON.stringify(data)).not.toContain(hidden.id);
  await page.getByRole("button", { name: "撤销代维" }).click();
  await expect(page.getByText("已撤销")).toBeVisible();
  const expired = { headers: { ...headers, ...delegated } };
  expect((await center.api.get(center.base + path + "/inventory", expired)).status()).toBe(404);
  expect((await center.api.post(center.base + path + "/policy/preview", {
    ...expired, data: { changes: [{ action: "remove_rule", rule_id: "研发文件共享" }] },
  })).status()).toBe(404);
  await page.getByRole("navigation").getByText("审计").click();
  for (const event of ["created", "used", "revoked"]) {
    await expect(page.getByText("delegation." + event, { exact: true }).first()).toBeVisible();
  }
});

test("access check shows each matching rule and its expiry", async ({ center, page }) => {
  await center.seed();
  const expires = Date.now() + 3600000;
  await center.change([{ action: "put_rule", rule: {
    id: "临时访问", network: center.network, resource: "site-1", subjects: { any_groups: ["研发组"] },
    services: [{ protocol: "tcp", port: 443 }], expires,
  } }]);
  await center.signIn(page);
  await page.getByRole("navigation").getByText("设备").click();
  await page.getByRole("row").filter({ hasText: "笔记本" }).getByText("详情").click();
  const modal = page.getByRole("dialog");
  await modal.getByText("核对访问权限").click();
  await chooseOption(modal, "目标资源", "GitLab");
  await modal.getByRole("button", { name: "查询" }).click();
  const time = await page.evaluate(ms => new Date(ms).toLocaleString(), expires);
  await expect(modal.getByRole("status")).toContainText("临时访问 · 到期时间 " + time);
  await expect(modal.getByRole("status")).toContainText("代码托管 · 无到期时间");
});

test("bandwidth edits preserve untouched directions and clear device overrides", async ({ center, page }) => {
  await center.seed();
  const laptop = async () => (await center.inventory()).devices.find(item => item.name === "笔记本")!;
  await center.scoped("PUT", `/devices/${(await laptop()).id}/posture`, { rx_bps: 1024, tx_bps: 125000 });
  await center.signIn(page);
  const nav = page.getByRole("navigation");
  const dialog = page.getByRole("dialog");
  const rx = dialog.getByLabel("下行限速 (Mbps)");
  const tx = dialog.getByLabel("上行限速 (Mbps)");
  await nav.getByText("成员组", { exact: true }).click();
  await page.getByRole("row").filter({ hasText: "研发组" }).getByText("编辑").click();
  await rx.fill("2.5");
  await dialog.getByRole("button", { name: "保存更改" }).click();
  await expect(dialog).toHaveCount(0);
  expect((await center.inventory()).groups.find(group => group.name === "研发组")?.policy.rx_bps).toBe(312500);

  await nav.getByText("设备", { exact: true }).click();
  await page.getByRole("row").filter({ hasText: "笔记本" }).getByText("详情").click();
  await expect(rx).toHaveValue("0.008192");
  await expect(tx).toHaveValue("1");
  await rx.clear();
  await dialog.getByRole("button", { name: "保存限速" }).click();
  await expect(page.getByRole("dialog", { name: "下发结果" })).toContainText("笔记本");
  expect(await laptop()).toMatchObject({ rx_bps: null, tx_bps: 125000 });
});

test("T49 device protocol changes expose UDP and TCP while metadata edits preserve hidden transports", async ({ center, page }) => {
  await center.seed();
  const laptop = async () => (await center.inventory()).devices.find(d => d.name === "笔记本")!;
  await center.scoped("PUT", `/devices/${(await laptop()).id}/posture`, { transports: ["udp", "tcp", "wss"] });
  await center.signIn(page);
  await page.getByRole("navigation").getByText("设备").click();
  const row = page.getByRole("row").filter({ hasText: "笔记本" });
  await expect(row).not.toContainText("WSS");
  await row.getByText("详情").click();
  const modal = page.getByRole("dialog");
  await expect(modal.getByRole("button", { name: "提升为卫星" })).toHaveCount(0);
  await modal.getByText("隧道协议、标签与合规状态").click();
  await expect(modal.getByRole("checkbox", { name: "WSS" })).toHaveCount(0);
  await modal.getByLabel("设备标签").fill("office");
  await modal.getByRole("button", { name: "更新设备" }).click();
  await expect.poll(laptop).toMatchObject({ transports: expect.arrayContaining(["wss"]), tags: ["office"] });
  await page.keyboard.press("Escape");
  await row.getByText("详情").click();
  await modal.getByText("隧道协议、标签与合规状态").click();
  await modal.getByRole("checkbox", { name: "UDP" }).uncheck();
  await modal.getByRole("button", { name: "更新设备" }).click();
  await expect.poll(laptop).toMatchObject({ transports: ["tcp"], tags: ["office"] });
});

test("first visit sets up the organization and enters the console immediately", async ({ center, page }) => {
  await page.goto(center.url);
  await expect(page.getByRole("heading", { name: "初始化 MeshTern" })).toBeVisible();
  await expect(page.locator("main .card")).toHaveCSS("max-width", "400px");
  await expect(page.locator("main input:not([placeholder])")).toHaveCount(0);
  await page.getByLabel("初始化口令").fill("wrong");
  await page.getByLabel("组织名称").fill("星云科技");
  await page.getByLabel("管理员账号").fill("林晨");
  await page.getByLabel("密码", { exact: true }).fill(center.password);
  const create = page.getByRole("button", { name: "创建并登录" });
  await create.click();
  await expect(page.getByRole("alert")).toContainText("初始化口令无效");
  await page.getByLabel("初始化口令").fill("  " + center.operator + "  ");
  await create.click();
  await expect(page.getByRole("heading", { name: "总览" })).toBeVisible();
  await page.getByRole("button", { name: "林晨" }).click();
  await page.getByRole("button", { name: "退出账号" }).click();
  await expect(page.getByRole("heading", { name: "星云科技" })).toBeVisible();
  await expect(page.getByText("星云科技")).toBeVisible();
  await expect(page.getByLabel("组织 ID")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "平台管理" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "单点登录" })).toHaveCount(0);
  await center.signIn(page);
});

test("leaving the console discards the consumed OIDC callback", async ({ center, page }) => {
  await center.seed();
  await page.goto(center.url);
  await page.evaluate(tenant => {
    sessionStorage.setItem("oidc.state", "attempt");
    sessionStorage.setItem("oidc.tenant", tenant);
  }, center.tenant);
  await page.goto(center.url + "/oidc/callback?state=attempt&code=one-time");
  await expect(page.getByRole("heading", { name: "完成登录" })).toBeVisible();
  await expect(page).toHaveURL(center.url + "/");
  await page.getByRole("button", { name: "返回登录" }).click();
  await page.getByLabel("账号", { exact: true }).fill("林晨");
  await page.getByLabel("密码", { exact: true }).fill(center.password);
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await page.getByRole("button", { name: "林晨", exact: true }).click();
  await page.getByRole("button", { name: "退出账号" }).click();
  await expect(page.getByRole("heading", { name: "星云科技" })).toBeVisible();
  await expect(page.getByLabel("组织 ID")).toHaveCount(0);
});

test("T46 only Linux devices can serve an independent DNS gateway", async ({ center, page }) => {
  await center.seed();
  const [resolver, beijing, shanghai] = (await center.inventory()).devices;
  for (const device of [resolver, beijing, shanghai]) {
    await center.scoped("PUT", `/devices/${device.id}/posture`, { compliant: true, tags: ["gateway"] });
  }
  const sites = [beijing, shanghai].map((device, i) => ({
    action: "put_resource", resource: {
      id: "lan-" + i, name: i ? "上海子网" : "北京子网", network: center.network, kind: "subnet",
      executors: [device.id], backend: "192.168.1.0/24",
    },
  }));
  if (resolver.os !== "linux") {
    await expect(center.change(sites)).rejects.toThrow("UNSUPPORTED_EXECUTOR_PLATFORM");
  }
  if (resolver.os === "linux") await center.change(sites);
  await center.signIn(page);
  await page.getByRole("navigation").getByText("资源", { exact: true }).click();
  await page.getByRole("button", { name: "新建资源" }).click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("资源名称").fill("北京 DNS");
  await chooseOption(modal, "类型", "DNS 上游");
  if (resolver.os !== "linux") {
    await modal.getByRole("combobox", { name: "添加网关" }).click();
    await expect(modal.getByRole("option")).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(modal.getByLabel("添加网关")).toContainText("Linux");
    return;
  }
  await chooseOption(modal, "添加网关", resolver.name);
  await modal.getByLabel("解析器地址").fill("192.168.1.53/32");
  await modal.getByLabel("分流域").fill("bj.corp.example");
  await modal.getByLabel("北京子网").check();
  await modal.getByLabel("上海子网").check();
  await modal.getByRole("button", { name: "预览影响" }).click();
  await expect(modal.getByRole("alert")).toContainText("实际地址重叠");
  await modal.getByLabel("上海子网").uncheck();
  await modal.getByRole("button", { name: "预览影响" }).click();
  await modal.getByRole("button", { name: "确认提交" }).click();
  await expect.poll(async () => (await center.inventory()).resources.find(r => r.name === "北京 DNS"))
    .toMatchObject({ executors: [resolver.id], dns_subnets: ["lan-0"] });
});

test("onboarding opens a guarded editor and publishes a device and Ping policy together", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  const start = page.getByRole("button", { name: "放行服务访问" });
  await start.click();
  const modal = page.getByRole("dialog");
  await modal.getByRole("heading").hover();
  await page.mouse.down();
  await page.mouse.move(5, 5);
  await page.mouse.up();
  await expect(modal).toBeVisible();
  await page.mouse.click(5, 5);
  await expect(modal).toHaveCount(0);
  await start.click();
  await chooseOption(modal, "目标资源", "笔记本");
  page.once("dialog", prompt => prompt.dismiss());
  await page.mouse.click(5, 5);
  await expect(modal).toBeVisible();
  const name = "允许测试网 Ping 笔记本";
  await modal.getByLabel("策略名称").fill(name);
  page.once("dialog", prompt => prompt.dismiss());
  await page.mouse.click(5, 5);
  await expect(modal.getByLabel("策略名称")).toHaveValue(name);
  await modal.getByLabel("不限成员组").check();
  await modal.getByRole("button", { name: "Ping (ICMP)" }).click();
  await modal.getByRole("button", { name: "保存并生效" }).click();
  await expect(modal).toContainText("下发结果");
  const data = await center.inventory();
  const rule = data.rules.find(item => item.id === name)!;
  expect(rule.services).toEqual(expect.arrayContaining([
    expect.objectContaining({ protocol: "icmp", port: 8 }),
    expect.objectContaining({ protocol: "icmpv6", port: 128 }),
  ]));
  expect(data.resources.find(item => item.id === rule.resource)).toMatchObject({
    kind: "device", network: center.network, executors: [data.devices.find(item => item.name === "笔记本")!.id],
  });
  await page.keyboard.press("Escape");
  await start.click();
  await modal.getByLabel("策略名称").fill("Laptop SSH");
  await chooseOption(modal, "目标资源", "笔记本");
  await modal.getByLabel("不限成员组").check();
  await modal.getByRole("button", { name: "SSH (22)" }).click();
  await modal.getByRole("button", { name: "保存并生效" }).click();
  await expect(modal).toContainText("下发结果");
  const updated = await center.inventory();
  expect(updated.resources).toHaveLength(data.resources.length);
  expect(updated.rules.find(item => item.id === "Laptop SSH")?.resource).toBe(rule.resource);
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "关闭接入引导" }).click();
  await page.reload();
  await expect(page.getByRole("heading", { name: "总览" })).toBeVisible();
  await expect(start).toHaveCount(0);
});

test("a stale policy preview requires fresh consent before submission", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问策略").click();
  await page.getByRole("button", { name: "编辑策略" }).click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("端口或类型").fill("8443");
  await modal.getByRole("button", { name: "保存并生效" }).click();
  await expect(modal).toContainText("TCP 445");
  await center.change([{ action: "remove_rule", rule_id: "设计素材" }]);
  await modal.getByRole("button", { name: "确认提交" }).click();
  await expect(modal.getByRole("alert")).toContainText("重新预览");
  expect((await center.inventory()).rules.find(r => r.id === "研发文件共享")?.services[0].port).toBe(445);
  await modal.getByRole("button", { name: "重新预览" }).click();
  await expect(modal.getByRole("button", { name: "确认提交" })).toBeEnabled();
  await modal.getByRole("button", { name: "确认提交" }).click();
  await expect(modal).toContainText("下发结果");
  await page.keyboard.press("Escape");
  await expect(page.locator(".expanded")).toContainText("TCP 8443");
  await expect(page.locator(".policy").filter({ hasText: "设计素材" })).toHaveCount(0);
});

test("an administrator approves one pending device and rejects another", async ({ center, page }) => {
  await center.seed();
  await center.enroll(center.principal, "出差电脑", true);
  await center.enroll(center.principal, "旧电脑", true);
  await center.signIn(page);
  await page.getByRole("navigation").getByText("设备").click();
  const pending = page.getByRole("article").filter({ hasText: "SHA-256" });
  await expect(pending).toHaveCount(2);
  await pending.filter({ hasText: "旧电脑" }).getByRole("button", { name: "拒绝" }).click();
  await expect(pending).toHaveCount(1);
  await pending.getByRole("button", { name: "通过" }).click();
  await expect(pending).toHaveCount(0);
  const data = await center.inventory();
  expect(data.devices.some(item => item.name === "出差电脑")).toBe(true);
  expect(data.devices.some(item => item.name === "旧电脑")).toBe(false);
});
