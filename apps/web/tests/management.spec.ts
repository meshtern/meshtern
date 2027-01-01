import { test, expect, chooseOption } from "./center";
import { deviceHostname, Failure, type Inventory } from "@/lib/api";
import { errorText, statusText, translator } from "@/i18n";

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
  const grant = await page.locator("[data-slot=notice] code").innerText();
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

test("live node diagnostics refresh separately from static policy checks and rule expiry", async ({ center, page }) => {
  await center.seed();
  const expires = Date.now() + 3600000;
  await center.change([{ action: "put_rule", rule: {
    id: "临时访问", network: center.network, target: (await center.inventory()).rules.find(rule => rule.id === "代码托管")!.target,
    subjects: { any_groups: ["研发组"] },
    services: [{ protocol: "tcp", port: 443 }], expires,
  } }]);
  await center.signIn(page);
  await page.getByRole("navigation").getByText("设备").click();
  await page.getByRole("row").filter({ hasText: "笔记本" }).getByText("详情").click();
  const modal = page.getByRole("dialog");
  await modal.getByRole("tab", { name: "诊断" }).click();
  const live = modal.getByRole("region", { name: "实时节点诊断" });
  const policy = modal.getByRole("region", { name: "访问策略检查（静态）" });
  await expect(live.getByRole("listitem")).toHaveCount(5);
  for (const label of ["控制中心连接", "策略同步", "隧道协议", "备用中转", "设备合规性"]) {
    await expect(live.getByRole("list")).toContainText(label);
  }
  await expect(live.locator("dl")).toContainText("距上次心跳");
  await expect(live.locator("dl")).toContainText("限速触发次数");
  await policy.getByRole("combobox", { name: "访问目标" }).click();
  await modal.getByRole("option", { name: /GitLab · 研发网络/ }).click();
  await policy.getByRole("button", { name: "查询" }).click();
  const time = await page.evaluate(ms => new Date(ms).toLocaleString(), expires);
  await expect(policy.getByRole("status")).toContainText("临时访问 · 到期时间 " + time);
  const response = page.waitForResponse(/\/devices\/[^/]+\/diagnostics$/);
  await live.getByRole("button", { name: "重新诊断" }).click();
  expect((await response).ok()).toBe(true);
  await expect(live.getByRole("listitem")).toHaveCount(5);
  await expect(policy.getByRole("status")).toContainText("代码托管 · 无到期时间");
});

test("renaming and restoring a device updates the open sheet and preserves DNS, IP and rules", async ({ center, page }) => {
  await center.seed();
  const before = await center.inventory();
  const git = before.devices.find(device => device.name === "GitLab")!;
  await center.signIn(page);
  await page.getByRole("row").filter({ hasText: "GitLab" }).click();
  const sheet = page.getByRole("dialog");
  const input = sheet.getByLabel("设备显示名");
  const save = sheet.getByRole("button", { name: "保存名称" });
  await expect(input).toHaveValue("GitLab");
  await expect(save).toBeDisabled();
  for (const name of ["  ", "A\u007fB", "名".repeat(121)]) {
    await input.fill(name);
    await expect(save).toBeDisabled();
    await expect(sheet.getByRole("alert")).toContainText("1–120");
  }
  await input.fill("🛰".repeat(120));
  await expect(save).toBeEnabled();
  await input.fill("  研发主机  ");
  const saved = page.waitForResponse(response => response.url().endsWith("/devices/" + git.id) && response.request().method() === "PUT");
  await input.press("Enter");
  const response = await saved;
  expect(response.status()).toBe(200);
  expect(response.request().postDataJSON()).toEqual({ name: "研发主机" });
  expect(await response.json()).toEqual({ id: git.id, name: "研发主机", hostname: "GitLab" });
  await expect(sheet).toHaveAccessibleName("研发主机");
  await expect(input).toHaveValue("研发主机");
  await expect(sheet).toContainText("原主机名 · GitLab");
  await expect(save).toBeDisabled();
  const after = await center.inventory();
  expect(after.devices.find(device => device.id === git.id)).toMatchObject({
    name: "研发主机", hostname: "GitLab", memberships: git.memberships, binding: git.binding, owner: git.owner,
  });
  expect(after.rules).toEqual(before.rules);
  await page.keyboard.press("Escape");
  const row = page.getByRole("row").filter({ hasText: "研发主机" });
  await expect(row).toContainText("gitlab.mesh");
  await expect(row).toContainText("app1.mesh");
  const nav = page.getByRole("navigation");
  await nav.getByText("DNS", { exact: true }).click();
  await page.getByRole("tab", { name: /内网域名/ }).click();
  const dns = page.getByRole("row").filter({ hasText: "GitLab" });
  await expect(dns.getByRole("button", { name: "复制 gitlab.mesh" })).toBeVisible();
  await nav.getByText("审计日志").click();
  await expect(page.getByRole("button", { name: "修改设备显示名" })).toBeVisible();
  await page.keyboard.press("Control+k");
  await sheet.getByRole("combobox").fill("研发主机");
  await sheet.getByRole("option", { name: /研发主机/ }).click();
  await sheet.getByRole("button", { name: "使用原主机名" }).click();
  await expect(input).toHaveValue("GitLab");
  await save.click();
  await expect(sheet).toHaveAccessibleName("GitLab");
  await expect(sheet.getByRole("button", { name: "使用原主机名" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(row).toHaveCount(0);
});

test("a scoped writer can rename only active devices wholly inside their network", async ({ center, page }) => {
  await center.seed();
  const inventory = await center.inventory();
  const hidden = await center.scoped<{ id: string }>("POST", "/networks", {
    name: "内部网络", pool: { cidr: "100.78.10.0/24" },
  });
  const shared = inventory.devices.find(device => device.name === "GitLab")!;
  const inactive = inventory.devices.find(device => device.name === "笔记本")!;
  await center.scoped("PUT", `/networks/${hidden.id}/members/${shared.id}`, { address: null });
  await center.scoped("PUT", `/devices/${inactive.id}/status`, { status: "disabled" });
  const role = await center.scoped<{ id: string }>("POST", "/roles", {
    name: "研发设备管理", permissions: ["devices:read", "devices:write"], resource_scopes: { networks: [center.network] },
  });
  await center.scoped("POST", "/accounts", { login: "设备管理员", password: center.password, role_id: role.id });
  await center.signIn(page, "设备管理员");
  for (const name of ["GitLab", "笔记本", "北京 NAS"]) {
    await page.getByRole("row").filter({ hasText: name }).click();
    const panel = page.getByRole("dialog", { name, exact: true });
    await expect(panel).toBeVisible();
    await expect(panel.getByLabel("设备显示名")).toHaveCount(name === "北京 NAS" ? 1 : 0);
    await page.keyboard.press("Escape");
  }
});

test("account sign-in records hide their digest and retain the account and disable action", async ({ center, page }) => {
  await center.seed();
  const member = (await center.inventory()).accounts.find(account => account.login === "测试员工")!;
  const key = { owner: member.id, networks: [center.network], uses: 1 };
  await center.send("POST", `/tenants/${center.tenant}/enrollment-keys`, { ...key, kind: "employee" }, await center.token(member.login));
  await center.scoped("POST", "/enrollment-keys", { ...key, kind: "one_time", expires: Date.now() + 180000 });
  const credentials = (await center.inventory()).credentials!;
  const automatic = credentials.find(item => item.kind === "employee")!;
  const manual = credentials.find(item => item.kind === "one_time")!;
  await center.signIn(page);
  await page.getByRole("navigation").getByText("入网密钥", { exact: true }).click();
  const records = page.getByRole("article");
  const record = records.filter({ hasText: "账号登录" });
  await expect(record).toContainText("测试员工");
  await expect(record).not.toContainText("员工自助");
  await expect(record).not.toContainText(automatic.id.slice(0, 10));
  await expect(records.filter({ hasText: "单次注册" })).toContainText(manual.id.slice(0, 10));
  await record.getByRole("button", { name: "停用" }).click();
  await expect(record).toContainText("已失效");
  await expect(record.getByRole("button", { name: "停用" })).toHaveCount(0);
  await expect(records.filter({ hasText: "单次注册" }).getByRole("button", { name: "停用" })).toBeEnabled();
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
  await nav.getByText("团队与权限", { exact: true }).click();
  await page.getByRole("tab", { name: "成员组" }).click();
  await page.getByRole("row").filter({ hasText: "研发组" }).getByText("编辑").click();
  await rx.fill("2.5");
  await dialog.getByRole("button", { name: "保存更改" }).click();
  await expect(dialog).toHaveCount(0);
  expect((await center.inventory()).groups.find(group => group.name === "研发组")?.policy.rx_bps).toBe(312500);

  await nav.getByText("设备", { exact: true }).click();
  await page.getByRole("row").filter({ hasText: "笔记本" }).getByText("详情").click();
  await dialog.getByRole("tab", { name: "配置与限速" }).click();
  await expect(rx).toHaveValue("0.008192");
  await expect(tx).toHaveValue("1");
  await rx.clear();
  await dialog.getByRole("button", { name: "保存限速" }).click();
  await expect(dialog.getByText("限速已保存")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "保存限速" })).toBeDisabled();
  await expect(rx).toHaveValue("");
  await dialog.getByRole("button", { name: "查看同步" }).click();
  await expect(page.getByRole("dialog", { name: "同步状态" })).toContainText("笔记本");
  await page.keyboard.press("Escape");
  await expect(dialog.getByLabel("上行限速 (Mbps)")).toHaveValue("1");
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
  await expect(modal.getByRole("button", { name: "提升为边缘节点" })).toHaveCount(0);
  await modal.getByRole("tab", { name: "配置与限速" }).click();
  await modal.getByText("隧道协议与合规状态").click();
  await expect(modal.getByRole("checkbox", { name: "WSS" })).toHaveCount(0);
  await modal.locator("summary").filter({ hasText: "身份标签" }).click();
  await modal.getByLabel("身份标签").fill("tag:office");
  await modal.getByRole("button", { name: "保存标签" }).click();
  await expect(modal.getByText("标签已保存")).toBeVisible();
  await expect.poll(laptop).toMatchObject({ transports: expect.arrayContaining(["wss"]), tags: ["tag:office"] });
  await expect(modal.locator("summary").filter({ hasText: "身份标签" })).toContainText("tag:office");
  await modal.getByRole("checkbox", { name: "UDP" }).uncheck();
  await modal.getByRole("button", { name: "更新设备" }).click();
  await expect(modal.getByText("设备已更新")).toBeVisible();
  await expect.poll(laptop).toMatchObject({ transports: ["tcp"], tags: ["tag:office"] });
  await modal.getByRole("checkbox", { name: "TCP" }).uncheck();
  await modal.getByRole("button", { name: "更新设备" }).click();
  const confirm = page.getByRole("dialog", { name: "清空隧道协议" });
  await expect(confirm).toBeVisible();
  expect((await laptop()).transports).toEqual(["tcp"]);
  await confirm.getByRole("button", { name: "确认" }).click();
  await expect(confirm).toHaveCount(0);
  await expect.poll(laptop).toMatchObject({ transports: [] });
});

test("first visit sets up the organization and enters the console immediately", async ({ center, page }) => {
  await page.goto(center.url);
  await expect(page.getByRole("heading", { name: "初始化 MeshTern" })).toBeVisible();
  await expect(page.locator("main [data-slot=card]")).toHaveCSS("max-width", "400px");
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
  await expect(page.getByRole("heading", { name: "设备", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "林晨" }).click();
  await page.getByRole("menuitem", { name: "退出账号" }).click();
  await expect(page.getByRole("heading", { name: "星云科技" })).toBeVisible();
  await expect(page.getByText("星云科技")).toBeVisible();
  await expect(page.getByLabel("组织 ID")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "平台管理" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "单点登录" })).toHaveCount(0);
  await center.signIn(page);
});

test("a rejected OIDC code returns to sign-in and allows a fresh SSO attempt", async ({ center, page }) => {
  await center.seed();
  await page.goto(center.url);
  await page.evaluate(tenant => {
    sessionStorage.setItem("oidc.state", "consumed");
    sessionStorage.setItem("oidc.tenant", tenant);
  }, center.tenant);
  await page.route("**/bootstrap/status", async route => {
    const status = await route.fetch();
    await route.fulfill({ json: { ...await status.json(), oidc: true } });
  });
  await page.goto(center.url + "/oidc/callback?state=consumed&code=one-time");
  await page.getByLabel("动态验证码（可选）").fill("123456");
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveText("动态验证码有误或已过期，请重新登录。");
  await expect(page.getByLabel("动态验证码（可选）")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "单点登录" })).toBeEnabled();
  await page.getByLabel("账号", { exact: true }).fill("林晨");
  await page.getByLabel("密码", { exact: true }).fill("wrong-password");
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await expect(page.locator("form").getByRole("alert")).toBeVisible();
  await expect(page.getByText("授权已取消或登录状态无效")).toHaveCount(0);
});

test("device hostnames stay independent of display names and support older inventories", () => {
  expect(deviceHostname({ name: "Display", hostname: "Host" })).toBe("Host");
  expect(deviceHostname({ name: "Legacy" })).toBe("Legacy");
});

test("device errors and account, device and network audit events have both translations", () => {
  for (const chinese of [true, false]) {
    const t = translator(chinese);
    const errors = ["INVALID_NAME", "NAME_TAKEN", "INVALID_HOSTS", "DEVICE_NOT_ACTIVE", "EMPTY_POSTURE", "WIREGUARD_NOT_SUPPORTED"];
    const messages = errors.map(code => errorText(t, new Failure(400, code)));
    expect(messages).not.toContain(t("unknownError"));
    const events = ["account.password_changed", "account.mfa_enabled", "account.mfa_disabled",
      "account.sessions_revoked", "device.rotate_requested", "device.renamed", "network.created", "network.renamed"] as const;
    expect(statusText(t, "employee")).toBe(chinese ? "账号登录" : "Account sign-in");
    for (const message of [...messages, ...events.map(event => t(`auditV2.event.${event}`))]) {
      expect(message).toMatch(chinese ? /[\u4e00-\u9fff]/ : /^[A-Z]/);
    }
  }
});

test("audit search debounces without replacing the table or shifting the time range", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("审计日志").click();
  const requests: URLSearchParams[] = [];
  page.on("request", request => {
    const url = new URL(request.url());
    if (url.pathname.endsWith("/audit") && url.searchParams.has("from_ms")) requests.push(url.searchParams);
  });
  await chooseOption(page, "时间范围", "近 24 小时");
  const table = page.getByRole("table", { name: "审计日志" });
  await expect(table.getByRole("button", { name: "创建网络" })).toBeVisible();
  const original = await table.elementHandle();
  const search = page.getByRole("searchbox", { name: "搜索操作人、事件或对象" });
  await search.pressSequentially("network.created");
  await expect.poll(() => requests.at(-1)?.get("q")).toBe("network.created");
  await expect(table).toHaveAttribute("aria-busy", "false");
  expect(requests).toHaveLength(2);
  expect(requests[1].get("from_ms")).toBe(requests[0].get("from_ms"));
  expect(await original.evaluate(node => node.isConnected)).toBe(true);
  await table.getByRole("button", { name: "创建网络" }).click();
  await expect(page.getByRole("dialog", { name: "创建网络" })).toContainText("network.created");
});

test("changing the audit language preserves loaded pages without repeating the cursor", async ({ center, page }) => {
  await center.seed();
  for (let i = 0; i < 50; i++) {
    await center.scoped("PUT", "/groups/team" + i, { networks: [center.network] });
  }
  await center.signIn(page);
  const cursors: string[] = [];
  page.on("request", request => {
    const url = new URL(request.url());
    if (url.pathname.endsWith("/audit")) cursors.push(url.searchParams.get("before_id") ?? "");
  });
  await page.getByRole("navigation").getByText("审计日志").click();
  await page.getByRole("button", { name: "加载更早记录" }).click();
  const rows = page.locator("tbody tr");
  await expect(rows.getByRole("button", { name: "创建网络" })).toBeVisible();
  const count = await rows.count();
  expect(count).toBeGreaterThan(50);
  await page.getByRole("button", { name: "English" }).click();
  await expect(rows.getByRole("button", { name: "Network created" })).toBeVisible();
  await expect(page.getByRole("table", { name: "Activity" })).toHaveAttribute("aria-busy", "false");
  await expect(rows).toHaveCount(count);
  expect(cursors).toEqual(["", expect.stringMatching(/^\d+$/)]);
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
  await expect(page.getByText("授权已取消或登录状态无效")).toHaveCount(0);
  await page.getByLabel("账号", { exact: true }).fill("林晨");
  await page.getByLabel("密码", { exact: true }).fill(center.password);
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await page.getByRole("button", { name: "林晨", exact: true }).click();
  await page.getByRole("menuitem", { name: "退出账号" }).click();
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
  await page.getByRole("navigation").getByText("DNS", { exact: true }).click();
  await page.getByRole("button", { name: "添加域名服务器" }).click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("名称").fill("北京 DNS");
  if (resolver.os !== "linux") {
    await modal.getByRole("combobox", { name: "转发节点" }).click();
    await expect(modal.getByRole("option")).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(modal.getByLabel("转发节点")).toContainText("Linux");
    return;
  }
  await modal.getByRole("combobox", { name: "转发节点" }).click();
  await modal.getByRole("option").filter({ hasText: resolver.name }).click();
  await modal.getByLabel("上游 DNS IP").fill("192.168.1.53");
  await modal.getByLabel("匹配域名").fill("bj.corp.example");
  await modal.getByText("高级设置").click();
  await modal.getByLabel("北京子网").check();
  await modal.getByLabel("上海子网").check();
  await modal.getByRole("button", { name: "保存并生效" }).click();
  await expect(modal.getByRole("alert")).toContainText("实际地址重叠");
  await modal.getByLabel("上海子网").uncheck();
  await modal.getByRole("button", { name: "保存并生效" }).click();
  await expect.poll(async () => (await center.inventory()).resources.find(r => r.name === "北京 DNS"))
    .toMatchObject({ executors: [resolver.id], backend: "192.168.1.53/32", dns_subnets: ["lan-0"] });
});

test("bulk DNS removal confirms the exact changes and audits both configurations", async ({ center, page }) => {
  await center.seed();
  const [resolver] = (await center.inventory()).devices;
  await center.scoped("PUT", `/devices/${resolver.id}/posture`, { subnet_router: true });
  await center.change([1, 2].map(i => ({
    action: "put_resource", resource: {
      id: "dns-" + i, name: "DNS " + i, network: center.network, kind: "dns",
      executors: [resolver.id], backend: `192.168.${i}.53/32`, names: [`zone${i}.example`],
    },
  })));
  const before = (await center.inventory()).resources;
  await center.signIn(page);
  await page.getByRole("navigation").getByText("DNS", { exact: true }).click();
  await page.getByRole("checkbox", { name: "全选本页可操作项" }).check();
  await page.getByRole("button", { name: "删除", exact: true }).click();
  const confirmation = page.getByRole("dialog", { name: "删除域名服务器" });
  for (const resource of before) await expect(confirmation).toContainText(resource.name);
  expect((await center.inventory()).resources).toEqual(before);
  const submit = page.waitForRequest(req => req.url().endsWith("/policy/changes"));
  await confirmation.getByRole("button", { name: "确认删除" }).click();
  expect((await submit).postDataJSON().changes).toEqual(before.map(r => ({ action: "remove_resource", resource_id: r.id })));
  await expect(page.getByText("网络服务已更新")).toBeVisible();
  await expect(confirmation).toHaveCount(0);
  expect((await center.inventory()).resources).toHaveLength(0);
  const [event] = await center.scoped<unknown[]>("GET", "/audit?action=policy.changed");
  expect(event).toMatchObject({ actor: center.principal, source_ip: "127.0.0.1", detail: {
    before: { resources: Object.fromEntries(before.map(r => [r.id, r])) },
    after: { resources: { "dns-1": null, "dns-2": null } },
  } });
});

test("onboarding opens a guarded editor and publishes Ping and SSH rules directly to a device", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  const start = page.getByRole("button", { name: "放行服务访问" });
  await start.click();
  const modal = page.getByRole("dialog");
  await modal.getByRole("heading", { name: "新建策略" }).hover();
  await page.mouse.down();
  await page.mouse.move(5, 5);
  await page.mouse.up();
  await expect(modal).toBeVisible();
  await page.mouse.click(5, 5);
  await expect(modal).toHaveCount(0);
  await start.click();
  await modal.getByRole("combobox", { name: "目标" }).click();
  await modal.getByRole("option", { name: /笔记本 · 研发网络/ }).click();
  page.once("dialog", prompt => prompt.dismiss());
  await page.mouse.click(5, 5);
  await expect(modal).toBeVisible();
  const name = "允许测试网 Ping 笔记本";
  await modal.getByLabel("策略名称").fill(name);
  page.once("dialog", prompt => prompt.dismiss());
  await page.mouse.click(5, 5);
  await expect(modal.getByLabel("策略名称")).toHaveValue(name);
  await modal.getByRole("button", { name: "Ping" }).click();
  await modal.getByRole("button", { name: "保存并生效" }).click();
  await expect(modal).toHaveCount(0);
  await expect(page.getByText("规则已生效")).toBeVisible();
  await page.getByRole("button", { name: "关闭通知" }).click();
  const data = await center.inventory();
  const rule = data.rules.find(item => item.id === name)!;
  expect(rule.services).toEqual(expect.arrayContaining([
    expect.objectContaining({ protocol: "icmp", port: 8 }),
    expect.objectContaining({ protocol: "icmpv6", port: 128 }),
  ]));
  expect(data.resources).toHaveLength(0);
  expect(rule.target).toMatchObject({
    kind: "device", network: center.network, device_id: data.devices.find(item => item.name === "笔记本")!.id,
  });
  await page.keyboard.press("Escape");
  await start.click();
  await modal.getByLabel("策略名称").fill("Laptop SSH");
  await modal.getByRole("combobox", { name: "目标" }).click();
  await modal.getByRole("option", { name: /笔记本 · 研发网络/ }).click();
  await modal.getByRole("button", { name: "SSH (22)" }).click();
  await modal.getByRole("button", { name: "保存并生效" }).click();
  await expect(modal).toHaveCount(0);
  await expect(page.getByText("规则已生效")).toBeVisible();
  await page.getByRole("button", { name: "关闭通知" }).click();
  const updated = await center.inventory();
  expect(updated.resources).toHaveLength(data.resources.length);
  expect(updated.rules.find(item => item.id === "Laptop SSH")?.target).toEqual(rule.target);
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "关闭接入引导" }).click();
  await page.reload();
  await expect(page.getByRole("heading", { name: "设备", exact: true })).toBeVisible();
  await expect(start).toHaveCount(0);
});

test("an edit cannot overwrite another change to the same policy after refresh", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  await page.locator("[data-slot=policy][data-state=expanded]").getByRole("button", { name: "编辑策略" }).click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("端口或类型").fill("8443");
  const rule = (await center.inventory()).rules.find(item => item.id === "研发文件共享")!;
  await center.change([{ action: "put_rule", rule: { ...rule, disabled: true } }]);
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(modal.getByRole("alert")).toContainText("策略已更新");
  await expect(modal.getByRole("button", { name: "保存并生效" })).toBeDisabled();
  await expect(modal.getByLabel("端口或类型")).toHaveValue("8443");
});

test("a newer inventory revision preserves the policy editor for retry", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("访问控制").click();
  await page.locator("[data-slot=policy][data-state=expanded]").getByRole("button", { name: "编辑策略" }).click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("端口或类型").fill("8443");
  await center.change([{ action: "remove_rule", rule_id: "设计素材" }]);
  await modal.getByRole("button", { name: "保存并生效" }).click();
  await expect(modal.getByRole("alert")).toContainText("核对后重试");
  expect((await center.inventory()).rules.find(r => r.id === "研发文件共享")?.services[0].port).toBe(445);
  await modal.getByRole("button", { name: "保存并生效" }).click();
  await expect(page.getByText("规则已生效")).toBeVisible();
  await expect(modal).toHaveCount(0);
  await expect(page.locator("[data-slot=policy][data-state=expanded]")).toContainText("TCP 8443");
  await expect(page.locator("[data-slot=policy]").filter({ hasText: "设计素材" })).toHaveCount(0);
});

test("an enrollment approver can reject requests and only delete profiles within their grants", async ({ center, page }) => {
  await center.seed();
  const role = await center.scoped<{ id: string }>("POST", "/roles", {
    name: "入网审批", permissions: ["members:read", "members:admin", "devices:read", "devices:deploy"],
  });
  await center.scoped("POST", "/accounts", { login: "审批员", password: center.password, role_id: role.id });
  for (const permission of ["devices:read", "devices:admin"]) {
    await center.scoped("POST", "/token-profiles", { name: permission, permissions: [permission], max_ttl_secs: 3600 });
  }
  await center.enroll(center.principal, "审批测试", true);
  await center.signIn(page, "审批员");
  await page.getByRole("tab", { name: /待审批/ }).click();
  const pending = page.getByRole("article").filter({ hasText: "审批测试" });
  await expect(pending.getByRole("button", { name: "通过" })).toBeEnabled();
  await pending.getByRole("button", { name: "拒绝" }).click();
  await expect(pending).toHaveCount(0);
  await page.getByRole("navigation").getByText("团队与权限", { exact: true }).click();
  await page.getByRole("tab", { name: "令牌模板" }).click();
  const profiles = page.getByRole("article");
  await expect(profiles.filter({ hasText: "devices:read" }).getByRole("button", { name: "删除" })).toBeEnabled();
  const restricted = profiles.filter({ hasText: "devices:admin" });
  await expect(restricted).toBeVisible();
  await expect(restricted.getByRole("button", { name: "删除" })).toHaveCount(0);
});

test("an administrator approves one pending device and rejects another", async ({ center, page }) => {
  await center.seed();
  await center.enroll(center.principal, "出差电脑", true);
  await center.enroll(center.principal, "旧电脑", true);
  await center.signIn(page);
  const dashboard = page.getByRole("navigation").getByText("总览");
  await dashboard.click();
  const card = page.locator("[data-slot=card]").filter({ hasText: "待审批入网" });
  await expect(card).toContainText("待审批入网 · 2");
  await card.getByRole("button", { name: "查看全部" }).click();
  const pending = page.getByRole("article").filter({ hasText: "SHA-256" });
  await expect(pending).toHaveCount(2);
  await pending.filter({ hasText: "旧电脑" }).getByRole("button", { name: "拒绝" }).click();
  await expect(pending).toHaveCount(1);
  await pending.getByRole("button", { name: "通过" }).click();
  await expect(pending).toHaveCount(0);
  await expect(page.getByRole("tabpanel")).toContainText("需要审批的入网密钥");
  await page.getByRole("button", { name: "前往团队与权限" }).click();
  await expect(page).toHaveURL(/#\/people$/);
  await dashboard.click();
  await expect(page.getByRole("heading", { name: "边缘节点状态" })).toBeVisible();
  await expect(card).toHaveCount(0);
  const data = await center.inventory();
  expect(data.devices.some(item => item.name === "出差电脑")).toBe(true);
  expect(data.devices.some(item => item.name === "旧电脑")).toBe(false);
});

test("network templates create explicit editable rules and default to deny", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByRole("button", { name: "虚拟网络", exact: true }).click();
  const dialog = page.getByRole("dialog");
  for (const [index, label] of ["默认拒绝", "本人设备互通", "同网互通"].entries()) {
    await page.getByRole("button", { name: "新建网络" }).click();
    await expect(dialog.getByRole("combobox", { name: "初始策略" })).toContainText("默认拒绝");
    await dialog.getByLabel("网络名称").fill(label);
    await dialog.getByLabel("IPv4 地址池").fill(`100.80.${index}.0/24`);
    if (index) await chooseOption(dialog, "初始策略", label);
    await dialog.getByRole("button", { name: "创建网络" }).click();
    await expect(dialog).toHaveCount(0);
    const inventory = await center.inventory();
    const network = inventory.networks.find(net => net.name === label)!;
    const rules = inventory.rules.filter(rule => rule.network === network.id);
    expect(rules).toHaveLength(index ? 1 : 0);
    if (!index) continue;
    expect(rules[0].target.kind).toBe(index === 1 ? "self" : "mesh");
    expect(rules[0].services).toEqual(expect.arrayContaining([
      { protocol: "tcp", port: 1, last: 65535 }, { protocol: "udp", port: 1, last: 65535 },
      { protocol: "icmp", port: 0, last: 255 }, { protocol: "icmpv6", port: 0, last: 255 },
    ]));
  }
  const empty = (await center.inventory()).networks.find(network => network.name === "默认拒绝")!;
  await page.getByRole("row").filter({ hasText: empty.name }).click();
  await expect(dialog).toHaveAccessibleName(empty.name);
  await center.scoped("POST", "/networks/batch", { action: "delete", ids: [empty.id] });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(dialog).toHaveCount(0);
  await page.getByRole("navigation").getByText("访问控制").click();
  await page.locator("[data-slot=policy][data-state=expanded]").getByRole("button", { name: "编辑策略" }).click();
  await expect(dialog.getByRole("combobox", { name: "目标" })).toContainText("同网互通");
  await expect(dialog.getByLabel("端口或类型")).toHaveCount(4);
});

test("edge node edits preserve capabilities and the deployment hostname", async ({ center, page }) => {
  await center.seed();
  const node = await center.enroll(center.principal, "独立中继");
  await center.scoped("PUT", `/devices/${node.device}/posture`, { tags: ["relay", "p2p"] });
  await center.signIn(page);
  await page.getByRole("navigation").getByText("边缘节点").click();
  for (const tag of ["tag:office", ""]) {
    await page.getByRole("row").filter({ hasText: "独立中继" }).getByRole("button", { name: "详情" }).click();
    const panel = page.getByRole("dialog", { name: "独立中继" });
    await panel.getByRole("tab", { name: "子网与出口" }).click();
    await panel.locator("summary").filter({ hasText: "身份标签" }).click();
    const tags = panel.getByLabel("身份标签");
    if (tag) {
      await tags.fill("tag:-ABC");
      await panel.getByRole("button", { name: "保存标签" }).click();
      await expect(panel.getByRole("alert")).toContainText("tag:nas");
    }
    await tags.fill(tag);
    await panel.getByRole("button", { name: "保存标签" }).click();
    await expect(panel.getByText("标签已保存")).toBeVisible();
    await panel.getByRole("button", { name: "关闭通知" }).click();
    await page.keyboard.press("Escape");
    const edge = (await center.inventory()).satellites.find(item => item.id === node.device)!;
    expect(edge.tags.sort()).toEqual((tag ? ["relay", "p2p", tag] : ["relay", "p2p"]).sort());
    expect(edge.capabilities).toMatchObject({ relay: true, p2p: true });
  }
  await page.getByRole("row").filter({ hasText: "独立中继" }).click();
  const sheet = page.getByRole("dialog");
  await sheet.getByRole("tab", { name: "部署与运维" }).click();
  await sheet.getByLabel("设备显示名").fill("研发中继");
  await sheet.getByRole("button", { name: "保存名称" }).click();
  await expect(sheet).toHaveAccessibleName("研发中继");
  await sheet.getByRole("button", { name: "生成部署命令" }).click();
  await expect(page.getByLabel("节点名称")).toHaveValue("独立中继");
});

test("DNS displays upstream addresses and copyable automatic names without a device rule", async ({ center, page }) => {
  await center.seed();
  await center.change((await center.inventory()).rules.map(rule => ({ action: "remove_rule", rule_id: rule.id })));
  const gateway = await center.enroll(center.principal, "PC-COMPILE");
  await center.scoped("PUT", `/devices/${gateway.device}/posture`, { subnet_router: true });
  await center.scoped("PUT", `/devices/${gateway.device}`, { name: "新版显示名" });
  await center.signIn(page);
  await page.getByRole("navigation").getByText("DNS", { exact: true }).click();
  await page.getByRole("button", { name: "添加域名服务器" }).click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("名称", { exact: true }).fill("家庭 DNS");
  await modal.getByLabel("匹配域名").fill("home.lan, corp.internal");
  await modal.getByLabel("上游 DNS IP").fill("192.168.5.1");
  await modal.getByRole("combobox", { name: "转发节点" }).click();
  await modal.getByRole("option", { name: /PC-COMPILE/ }).click();
  await modal.getByRole("button", { name: "保存并生效" }).click();
  await expect(modal).toHaveCount(0);
  expect((await center.inventory()).resources[0].backend).toBe("192.168.5.1/32");
  await expect(page.getByRole("columnheader").filter({ hasText: /./ })).toHaveText(["名称", "匹配域名", "上游 DNS", "网络与转发节点", "操作"]);
  const row = page.getByRole("row").filter({ hasText: "家庭 DNS" });
  for (const text of ["home.lan", "corp.internal", "192.168.5.1", "研发网络 · PC-COMPILE"]) await expect(row).toContainText(text);
  await expect(row).not.toContainText("/32");
  await row.getByRole("button", { name: "编辑" }).click();
  await expect(modal.getByLabel("上游 DNS IP")).toHaveValue("192.168.5.1");
  await page.keyboard.press("Escape");
  await page.getByRole("tab", { name: /内网域名/ }).click();
  await expect(page).toHaveURL(/#\/resources\?tab=mesh$/);
  await expect(page.locator("tbody tr")).toHaveCount(7);
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.getByRole("button", { name: "复制 pc-compile.mesh" }).click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe("pc-compile.mesh");
});

test("new subnet and same-network access use one atomic changes request", async ({ center, page }) => {
  await center.seed();
  const gateway = await center.enroll(center.principal, "ponwrt");
  await center.scoped("PUT", `/devices/${gateway.device}/posture`, { subnet_router: true });
  await center.signIn(page);
  await page.getByRole("navigation").getByText("子网与出口").click();
  await page.getByRole("button", { name: "添加路由" }).click();
  await page.getByRole("menuitem", { name: "子网路由" }).click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("路由名称").fill("家庭子网");
  await modal.getByLabel("目标网段").fill("192.168.5.0/24");
  await modal.getByRole("combobox", { name: "转发节点" }).click();
  await modal.getByRole("option", { name: /ponwrt/ }).click();
  await chooseOption(modal, "立即放行给", "同网全部设备");
  const include = modal.getByRole("checkbox", { name: "允许访问网关本机" });
  await expect(include).toHaveCount(0);
  await modal.getByText("高级路由设置", { exact: true }).click();
  const mapped = modal.getByLabel("映射网段（NAT 映射）");
  await mapped.fill("10.1.2.0/24");
  await expect(include).toHaveCount(0);
  await mapped.fill("192.168.5.0/24");
  const linux = (await center.inventory()).devices.find(device => device.id === gateway.device)?.os === "linux";
  if (linux) {
    await expect(include).toBeChecked();
    await expect(modal).toContainText("网关未上报本机服务状态");
    await include.uncheck();
    await chooseOption(modal, "立即放行给", "暂不自动建规则");
    await expect(include).toHaveCount(0);
    await chooseOption(modal, "立即放行给", "同网全部设备");
    await expect(include).not.toBeChecked();
    await include.check();
  }
  if (!linux) await expect(include).toHaveCount(0);
  const submit = page.waitForRequest("**/policy/changes");
  await modal.getByRole("button", { name: "保存并生效" }).click();
  await expect(modal).toHaveCount(0);
  const { changes } = (await submit).postDataJSON();
  expect(changes).toMatchObject([
    { action: "put_resource", resource: { name: "家庭子网", executors: [gateway.device] } },
    { action: "put_rule", rule: { network: center.network, target: { kind: "subnet", id: changes[0].resource.id },
      subjects: { devices: [], any_groups: [], all_groups: [] } } },
  ]);
  const target = { kind: "subnet", id: changes[0].resource.id, ...(linux && { include_gateway: true }) };
  expect(changes[1].rule.target).toStrictEqual(target);
  expect((await center.inventory()).rules.find(rule => rule.id === changes[1].rule.id)?.target).toStrictEqual(target);
});

test("network name saves independently of pools and refreshes the open panel", async ({ center, page }) => {
  await center.seed();
  await center.scoped("POST", "/networks", { name: "已使用的网络", pool: { cidr: "100.78.9.0/24" } });
  await center.signIn(page);
  await page.getByRole("navigation").getByRole("button", { name: "虚拟网络" }).click();
  await page.getByRole("row").filter({ hasText: "研发网络" }).getByRole("button", { name: "地址池" }).click();
  const dialog = page.getByRole("dialog");
  const save = dialog.getByRole("button", { name: "保存名称" });
  await expect(save).toBeDisabled();
  const name = "研发内网";
  await dialog.getByLabel("网络名称").fill("已使用的网络");
  await save.click();
  await expect(dialog.getByRole("alert")).toContainText("网络名称已被使用");
  await dialog.getByLabel("网络名称").fill(name);
  await save.click();
  await expect(dialog.getByRole("heading", { name })).toBeVisible();
  await expect(save).toBeDisabled();
  await expect(dialog).toContainText("100.78.4.0/24");
  await expect(dialog.getByText("更改已保存")).toBeVisible();
  expect((await center.inventory()).networks.find(item => item.id === center.network)?.name).toBe(name);
});
