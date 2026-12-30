import { join } from "node:path";
import { test, expect, chooseOption } from "./center";
import type { Profile, Progress, Telemetry } from "@/lib/api";

const shots = process.env.MESHTERN_VERIFICATION_DIR;

test("device summary, quick search, edge node capabilities and scoped deployment", async ({ center, page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await center.seed();
  const inventory = await center.inventory();
  const regions: Record<string, string> = {
    "北京 NAS": "北京", GitLab: "深圳", "上海 NAS": "上海", "堡垒机": "新加坡", "报销系统": "东京",
  };
  for (const [i, device] of inventory.devices.filter(item => item.name !== "笔记本").entries()) {
    if (device.os === "linux") {
      await center.scoped("POST", `/satellites/${device.id}/promote`, {
        region: regions[device.name], capabilities: { relay: true, p2p: i !== 1, gateway: i % 2 === 0, exit: i === 2 },
      });
      continue;
    }
    await center.scoped("PUT", `/devices/${device.id}/posture`, { compliant: true, tags: ["relay", "p2p"] });
  }
  const gateway = inventory.devices.find(device => device.name === "北京 NAS")!;
  if (gateway.os === "linux") {
    await center.scoped("PUT", `/satellites/${gateway.id}`, {
      capabilities: { relay: true, gateway: true, p2p: true, exit: false },
    });
    await center.change([{ action: "put_resource", resource: {
      id: "office", kind: "subnet", name: "办公子网", network: center.network,
      executors: [gateway.id], backend: "192.168.99.0/24",
    } }]);
  }
  if (gateway.os !== "linux") {
    const rule = inventory.rules.find(rule => rule.id === "代码托管")!;
    await center.change([{ action: "put_rule", rule: {
      ...rule, via: { hops: [gateway.id], max_hops: 1, bytes_per_second: 1048576, quota_bytes: 104857600, required: true },
    } }]);
  }
  await center.enroll(center.principal, "研发工作站", true);
  await center.enroll(center.principal, "测试终端", true);
  await center.enroll(center.principal, "设计工作站", true);
  await page.goto(center.url);
  await expect(page.getByRole("heading", { name: "星云科技" })).toBeVisible();
  await expect(page.getByText("登录 MeshTern 控制中心")).toBeVisible();
  const card = await page.locator("main [data-slot=card]").boundingBox();
  expect(card?.width).toBe(400);
  expect(card!.x + card!.width / 2).toBeCloseTo(720);
  expect(card!.y + card!.height / 2).toBeCloseTo(450);
  await expect(page.locator("main input")).toHaveCount(2);
  await expect(page.locator("img[alt=MeshTern]")).toHaveCount(1);
  await expect(page.locator("main [data-slot=card] img[alt=MeshTern]")).toBeVisible();
  if (shots) await page.screenshot({ animations: "disabled", path: join(shots, "login-light.png") });
  await center.signIn(page);
  await expect(page.locator("nav button")).toHaveText(["总览", "设备", "边缘节点", "入网密钥", "虚拟网络", "子网与出口", "DNS", "访问控制", "团队与权限", "审计日志", "设置"]);
  await expect(page.getByRole("tab")).toHaveText(["全部", "待审批 · 3"]);
  await expect(page.getByRole("row").filter({ hasText: "GitLab" })).toHaveCount(0);
  await page.getByRole("button", { name: "同步状态" }).click();
  await expect(page.getByRole("dialog", { name: "近期变更" })).toContainText(/#\d+/);
  await page.keyboard.press("Escape");
  if (shots) await page.screenshot({ animations: "disabled", path: join(shots, "devices-light.png") });
  await page.getByRole("navigation").getByText("总览").click();
  await expect(page.getByRole("heading", { name: "总览" })).toBeVisible();
  const metrics = page.locator("main [data-slot=card]").filter({ hasText: /在线设备|在线边缘节点|访问规则|P2P 直连率/ });
  await expect(metrics.locator("svg")).toHaveCount(4);
  await expect(metrics.locator("strong")).toHaveText(["0", "0", String((await center.inventory()).summary.rules_total), "0%"]);
  const chart = page.getByRole("img", { name: "连接趋势" });
  await expect(chart.locator("circle")).toHaveCount(2);
  await expect(page.getByRole("img", { name: "中转吞吐量" })).toBeInViewport();
  for (const range of ["7d", "30d", "24h"]) {
    const response = page.waitForResponse(res => res.url().endsWith("/telemetry?range=" + range));
    await page.getByRole("button", { name: range, exact: true }).click();
    expect((await (await response).json()).range).toBe(range);
    await expect(chart.locator("circle")).toHaveCount(2);
  }
  await chart.hover();
  await expect(chart.getByRole("tooltip")).toContainText("边缘节点中继");
  await expect(page.getByRole("main").getByRole("button", { name: /#\d+/ }).first()).toBeVisible();
  await page.mouse.move(0, 0);
  if (shots) await page.screenshot({ animations: "disabled", path: join(shots, "dashboard-light.png") });
  await page.getByRole("button", { name: "深色模式" }).click();
  await page.getByRole("button", { name: "English" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect(page.locator("nav button")).toHaveText(["Overview", "Devices", "Edge nodes", "Setup keys", "Networks", "Network routes", "DNS", "Access control", "Team", "Activity", "Settings"]);
  if (shots) await page.screenshot({ animations: "disabled", path: join(shots, "dashboard-dark.png") });
  for (const width of [390, 320]) {
    await page.setViewportSize({ width, height: 844 });
    await expect(page.getByRole("navigation").getByRole("button", { name: "Overview" })).toHaveAttribute("aria-current", "page");
    expect(await page.locator("[data-slot=inset]").evaluate(el => el.scrollWidth - el.clientWidth)).toBe(0);
  }
  await page.getByRole("button", { name: "中文" }).click();
  await page.getByRole("button", { name: "浅色模式" }).click();
  await page.setViewportSize({ width: 390, height: 844 });
  if (shots) await page.screenshot({ animations: "disabled", path: join(shots, "dashboard-mobile.png") });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.locator("[data-slot=card]").filter({ hasText: "待审批入网" }).getByRole("button", { name: "查看全部" }).click();
  await expect(page.getByRole("tab", { name: /待审批/ })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByText("研发工作站")).toBeVisible();
  await page.getByRole("article").filter({ hasText: "研发工作站" })
    .getByRole("button", { name: "通过", exact: true }).click();
  await expect(page.getByText("研发工作站")).toHaveCount(0);
  await page.keyboard.press("Meta+k");
  await page.getByRole("dialog").getByRole("combobox").fill("DNS");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "DNS", exact: true })).toBeVisible();
  await page.getByRole("navigation").getByRole("button", { name: "边缘节点", exact: true }).click();
  const row = page.getByRole("row").filter({ hasText: "GitLab" });
  await expect(row).toContainText("中转");
  await expect(page.getByRole("button", { name: /提升/ })).toHaveCount(0);
  await expect(row).not.toContainText("WSS");
  await page.getByRole("combobox", { name: "协议" }).click();
  await expect(page.getByRole("option")).toHaveText(["全部协议", "UDP", "TCP"]);
  await page.keyboard.press("Escape");
  await row.click();
  const dialog = page.getByRole("dialog");
  const chartInSheet = dialog.getByRole("img", { name: "延迟与负载" });
  await expect(chartInSheet).toContainText("暂无遥测数据");
  const ranges = dialog.getByRole("group", { name: "时间范围" });
  await expect(ranges.getByRole("button")).toHaveText(["24h", "7d", "30d"]);
  await expect(ranges.getByRole("button", { pressed: true })).toHaveText("24h");
  const satellite = inventory.devices.find(item => item.name === "GitLab")!;
  for (const range of ["7d", "30d", "24h"]) {
    const response = page.waitForResponse(res => res.url().endsWith(`/telemetry?range=${range}&satellite=${satellite.id}`));
    await ranges.getByRole("button", { name: range, exact: true }).click();
    const series: Telemetry = await (await response).json();
    expect(series.range).toBe(range);
    expect(Object.keys(series.satellites)).toEqual([satellite.id]);
    await expect(ranges.getByRole("button", { pressed: true })).toHaveText(range);
    await expect(chartInSheet).toContainText("暂无遥测数据");
  }
  await chartInSheet.hover();
  await expect(chartInSheet.getByRole("tooltip")).toContainText("负载");
  await page.mouse.click(8, 80);
  await expect(dialog).toHaveCount(0);
  await row.click();
  await dialog.getByLabel("上行限速 (Mbps)").fill("12.5");
  await dialog.getByRole("tab", { name: "能力与协议" }).click();
  await expect(dialog).toContainText("发现 UDP 端点，协助设备建立 P2P 直连");
  const relay = dialog.getByRole("switch", { name: "加密中继" });
  await expect(relay).toBeChecked();
  await expect(dialog.getByRole("checkbox", { name: "WSS" })).toHaveCount(0);
  await relay.click();
  await dialog.getByRole("checkbox", { name: "UDP" }).click();
  await dialog.getByRole("button", { name: "保存更改" }).click();
  await expect(row).not.toContainText("中转");
  await expect(row).not.toContainText("UDP");
  expect((await center.inventory()).satellites.find(node => node.id === satellite.id)?.tx_bps).toBe(1562500);
  await expect(dialog.getByText("设备已更新")).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByRole("row").filter({ hasText: gateway.name }).click();
  await dialog.getByRole("tab", { name: "部署与运维" }).click();
  await dialog.getByRole("button", { name: "降级为设备" }).click();
  await page.getByRole("button", { name: "确认降级" }).click();
  await expect(page.getByRole("alert")).toContainText(gateway.os === "linux"
    ? "请先为引用此边缘节点的网络服务更换执行节点" : "请先从生效的中转路径移除此边缘节点");
  await page.keyboard.press("Escape");
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "部署边缘节点" }).click();
  await expect(dialog.getByRole("checkbox", { name: "WSS" })).toHaveCount(0);
  await expect(dialog.getByRole("checkbox")).toHaveCount(2);
  await expect(dialog.getByText(/仅限此网络和节点的一次性边缘节点入网密钥，有效期为 1 小时/)).toBeVisible();
  await dialog.getByLabel("节点名称").fill("sat-hk-01");
  await dialog.getByLabel("地区").fill("香港");
  await expect(dialog.getByLabel("控制流地址")).toHaveValue(`https://${center.grpc}`);
  await dialog.getByLabel("监听地址").fill("0.0.0.0:32000");
  await dialog.getByLabel("公网广播端点").fill("203.0.113.10:42000");
  const plan = page.waitForRequest(request => request.url().endsWith("/satellites/deploy-plan"));
  await dialog.getByRole("button", { name: "生成部署命令" }).click();
  expect((await plan).postDataJSON().create_key).toBe(true);
  await expect(dialog.locator("code").first()).toContainText("services:");
  await expect(dialog.locator("code").first()).not.toContainText("REPLACE_WITH_ENROLLMENT_KEY");
  await expect(dialog.locator("code").last()).toContainText("meshtern enroll");
  for (const snippet of await dialog.locator("code").all()) {
    await expect(snippet).toContainText("--listen 0.0.0.0:32000 --advertise 203.0.113.10:42000");
    await expect(snippet).toContainText(`https://${center.grpc}`);
  }
  await expect(dialog.locator("code").first()).toContainText("32000:32000/tcp");
  await expect(dialog.locator("code").first()).toContainText("32000:32000/udp");
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  for (const snippet of await dialog.locator("[data-slot=copy]").all()) {
    await snippet.getByRole("button", { name: "复制", exact: true }).click();
    await expect(snippet.getByRole("button")).toHaveText("已复制");
    const clipboard = await page.evaluate(() => navigator.clipboard.readText());
    expect(clipboard.replaceAll("\r\n", "\n")).toBe(await snippet.locator("code").textContent());
  }
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "深色模式" }).click();
  await page.getByRole("button", { name: "English" }).click();
  await expect(page.getByRole("heading", { name: "Edge nodes", exact: true })).toBeVisible();
  await expect(page.getByRole("navigation").getByRole("button", { name: "Edge nodes", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByRole("button", { name: "中文" }).click();
  await page.mouse.move(0, 0);
  if (shots) await page.screenshot({ animations: "disabled", path: join(shots, "edges-dark.png") });
  await page.getByRole("navigation").getByText("团队与权限", { exact: true }).click();
  await page.getByRole("tab", { name: "角色", exact: true }).click();
  await expect(page.getByText("功能权限矩阵")).toBeVisible();
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.getByRole("heading", { name: "团队与权限", exact: true })).toBeVisible();
  await expect(page).toHaveURL(/#\/people$/);
  await expect(page.getByRole("button", { name: "登录", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "浅色模式" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
});

test("role matrix, scoped member reassignment, session invalidation and token profiles", async ({ center, page }) => {
  await center.seed();
  const previous = await center.token("测试员工");
  await center.signIn(page);
  await page.getByRole("navigation").getByText("团队与权限", { exact: true }).click();
  await page.getByRole("tab", { name: "角色", exact: true }).click();
  const read = page.getByRole("checkbox", { name: "边缘节点 · 查看" });
  await expect(read).toBeDisabled();
  await page.getByRole("button", { name: "新建自定义角色" }).click();
  await page.getByLabel("角色名称").fill("边缘节点观察员");
  await read.click();
  await page.getByRole("checkbox", { name: "网络 · 查看" }).click();
  await page.getByRole("checkbox", { name: "研发网络" }).check();
  await page.getByRole("button", { name: "保存并生效" }).click();
  await expect(page.locator("[data-slot=directory]")).toContainText("边缘节点观察员");
  await page.getByRole("tab", { name: "成员", exact: true }).click();
  const member = page.getByRole("row").filter({ hasText: "测试员工" });
  await member.getByRole("button", { name: "编辑" }).click();
  const dialog = page.getByRole("dialog");
  await chooseOption(dialog, "角色", "边缘节点观察员");
  await dialog.getByLabel("研发网络").check();
  await dialog.getByRole("group", { name: "所属组" }).getByLabel("设计组").check();
  await dialog.getByRole("button", { name: "保存更改" }).click();
  await expect(member).toContainText("边缘节点观察员");
  await expect(member).toContainText("设计组");
  await page.keyboard.press("Escape");
  const account = (await center.inventory()).accounts.find(item => item.login === "测试员工")!;
  expect(account.resource_scopes.networks).toEqual([center.network]);
  const me = await center.api.get(center.base + "/tenants/" + center.tenant + "/me", {
    headers: { Authorization: "Bearer " + previous },
  });
  expect(me.status()).toBe(401);
  await page.getByRole("tab", { name: "角色", exact: true }).click();
  await page.getByRole("tab", { name: "令牌模板" }).click();
  await page.getByRole("button", { name: "新建模板" }).click();
  await dialog.getByLabel("模板名称").fill("只读边缘节点");
  await dialog.getByRole("checkbox", { name: "边缘节点 · 查看" }).click();
  await dialog.getByRole("button", { name: "创建模板" }).click();
  const profile = page.getByRole("article").filter({ hasText: "只读边缘节点" });
  await expect(profile).toContainText("边缘节点 · 查看");
  const profiles = await center.scoped<{ token_profiles: Profile[] }>("GET", "/token-profiles");
  expect(profiles.token_profiles.find(item => item.name === "只读边缘节点")?.permissions).toEqual(["satellites:read"]);
  await profile.getByRole("button", { name: "删除" }).click();
  await expect(profile).toHaveCount(0);
  const relay = await center.enroll(center.principal, "只读中继");
  await center.scoped("PUT", `/devices/${relay.device}/posture`, { compliant: true, tags: ["relay"] });
  await page.getByRole("button", { name: "林晨", exact: true }).click();
  await page.getByRole("menuitem", { name: "退出账号" }).click();
  await expect(page.getByRole("heading", { name: "星云科技" })).toBeVisible();
  await center.signIn(page, "测试员工", "总览");
  await expect(page.getByRole("navigation").getByRole("button", { name: "设备", exact: true })).toHaveCount(0);
  await expect(page.getByRole("navigation").getByText("团队与权限")).toHaveCount(0);
  await page.keyboard.press("Control+k");
  await page.getByRole("dialog").getByRole("combobox").fill("总览");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "边缘节点状态" })).toBeVisible();
  await expect(page.getByText(/在线设备|待审批入网|访问规则/)).toHaveCount(0);
  await page.getByRole("button", { name: "查看全部" }).click();
  await expect(page.getByRole("navigation").getByRole("button", { name: "边缘节点", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("button", { name: "部署边缘节点" })).toHaveCount(0);
  await page.getByRole("row").filter({ hasText: "只读中继" }).click();
  await dialog.getByRole("tab", { name: "部署与运维" }).click();
  await expect(dialog).toContainText("研发网络");
  await expect(dialog.getByRole("button", { name: /移出网络|停用边缘节点|吊销身份|删除边缘节点|降级为设备/ })).toHaveCount(0);
});

test("group administrator scopes stay separate and admission issues an enrollment command", async ({ center, page }) => {
  await center.seed();
  await center.scoped("POST", "/accounts", {
    role: "group_admin", scope: [center.network, "研发组"], login: "组长", password: center.password,
  });
  await center.signIn(page);
  const nav = page.getByRole("navigation");
  await nav.getByText("团队与权限", { exact: true }).click();
  await page.getByRole("tab", { name: "成员", exact: true }).click();
  await page.getByRole("row").filter({ hasText: "组长" }).getByRole("button", { name: "编辑" }).click();
  const dialog = page.getByRole("dialog");
  const networks = dialog.getByRole("group", { name: "受管网络" });
  const groups = dialog.getByRole("group", { name: "受管成员组" });
  await expect(networks.getByLabel("研发网络")).toBeChecked();
  await expect(networks.getByRole("checkbox")).toHaveCount(1);
  await expect(groups.getByLabel("研发组")).toBeChecked();
  await expect(groups.getByRole("checkbox")).toHaveCount(3);
  await page.keyboard.press("Escape");
  await page.getByRole("navigation").getByRole("button", { name: "入网密钥", exact: true }).click();
  await page.getByRole("button", { name: "签发入网密钥" }).click();
  await dialog.getByLabel("研发网络").check();
  await dialog.getByRole("button", { name: "生成密钥" }).click();
  const command = dialog.locator("code").last();
  await expect(command).toContainText("meshtern enroll --ca");
  await expect(command).toContainText(await dialog.locator("code").first().innerText());
  await expect(command).toContainText(`--grpc 'https://${center.grpc}'`);
  await dialog.getByLabel("控制流地址").fill("https://control.example:18444");
  await expect(command).toContainText("--grpc 'https://control.example:18444'");
});

test("edge node sheet manages networks, status and identity", async ({ center, page }) => {
  await center.seed();
  await center.scoped("POST", "/networks", { name: "运维网络", pool: { cidr: "100.79.0.0/24" } });
  const node = await center.enroll(center.principal, "华南中继");
  await center.scoped("PUT", `/devices/${node.device}/posture`, { compliant: true, tags: ["relay"] });
  await center.signIn(page);
  await page.goto(center.url + "/#/devices/" + node.device);
  await expect(page.getByRole("dialog", { name: "华南中继" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(center.url + "/#/edges");
  await page.keyboard.press("Control+k");
  await page.getByRole("dialog").getByRole("combobox").fill("华南中继");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(center.url + "/#/edges/" + node.device);
  await page.reload();
  const row = page.getByRole("row").filter({ hasText: "华南中继" });
  const sheet = page.getByRole("dialog", { name: "华南中继" });
  async function openOperations() {
    await row.click();
    await sheet.getByRole("tab", { name: "部署与运维" }).click();
  }
  async function confirm(action: string) {
    await sheet.getByRole("button", { name: action }).click();
    await page.getByRole("dialog", { name: action }).getByRole("button", { name: "确认" }).click();
  }
  await sheet.locator('[name="note"]').fill("本地备注");
  await center.scoped("PUT", "/satellites/" + node.device, { region: "深圳" });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(sheet.locator('[name="region"]')).toHaveValue("深圳");
  await expect(sheet.locator('[name="note"]')).toHaveValue("本地备注");
  const update = page.waitForRequest(req => req.url().endsWith("/satellites/" + node.device) && req.method() === "PUT");
  await sheet.getByRole("button", { name: "保存更改" }).click();
  expect((await update).postDataJSON()).toEqual({ note: "本地备注" });
  await expect(sheet.getByText("设备已更新")).toBeVisible();
  await sheet.getByRole("tab", { name: "能力与协议" }).click();
  await sheet.getByRole("checkbox", { name: "UDP" }).uncheck();
  await sheet.getByRole("checkbox", { name: "TCP" }).uncheck();
  await sheet.getByRole("button", { name: "保存更改" }).click();
  const blockDialog = page.getByRole("dialog", { name: "清空隧道协议" });
  await expect(blockDialog).toBeVisible();
  await blockDialog.getByRole("button", { name: "取消" }).click();
  await expect(blockDialog).toHaveCount(0);
  expect((await center.inventory()).satellites.find(item => item.id === node.device)?.transports).toEqual(["udp", "tcp"]);
  await sheet.getByRole("button", { name: "保存更改" }).click();
  await expect(blockDialog).toBeVisible();
  await blockDialog.getByRole("button", { name: "确认" }).click();
  await expect(blockDialog).toHaveCount(0);
  await expect.poll(async () => (await center.inventory()).satellites.find(item => item.id === node.device)?.transports).toEqual([]);
  await sheet.getByRole("tab", { name: "部署与运维" }).click();
  await sheet.getByText("加入其他网络").click();
  await sheet.getByRole("button", { name: "加入", exact: true }).click();
  const membership = sheet.getByRole("article").filter({ hasText: "运维网络" });
  await expect(membership).toContainText("100.79.");
  await membership.getByRole("button", { name: "移出网络" }).click();
  await page.getByRole("dialog", { name: "移出网络" }).getByRole("button", { name: "确认" }).click();
  await expect(membership).toHaveCount(0);
  await expect(sheet.getByRole("article")).toHaveCount(1);
  for (const action of ["停用边缘节点", "启用边缘节点"]) {
    await confirm(action);
    await expect(row).toContainText(action === "停用边缘节点" ? "已停用" : "离线");
    await sheet.getByRole("button", { name: "查看同步" }).last().click();
    const receipt = page.getByRole("dialog", { name: "同步状态" });
    await expect(receipt).toContainText("报销系统");
    await receipt.getByRole("button", { name: "关闭", exact: true }).click();
    await expect(sheet).toBeVisible();
  }
  await confirm("吊销身份");
  await expect(page.getByText("设备身份已吊销")).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(row).toContainText("已吊销");
  await openOperations();
  await expect(sheet.getByRole("button", { name: "启用边缘节点" })).toHaveCount(0);
  await confirm("删除边缘节点");
  await expect(row).toHaveCount(0);
  expect((await center.inventory()).devices.some(device => device.id === node.device)).toBe(false);
});

test("suspended organizations show a recovery notice without setup or login", async ({ center, page }) => {
  await center.seed();
  await center.send("PUT", `/tenants/${center.tenant}/status`, { status: "suspended" }, center.operator);
  await page.goto(center.url);
  await expect(page.getByRole("alert")).toHaveText("组织已暂停，请联系管理员恢复");
  await expect(page.getByRole("heading", { name: "星云科技" })).toBeVisible();
  await expect(page.locator("form")).toHaveCount(0);
});

test("delivery receipts localize protocol failure reasons", async ({ center, page }) => {
  await center.seed();
  const inventory = await center.inventory();
  const reasons = ["FAILED", "RESYNC_REQUIRED", "TIMEOUT", "REJECTED"];
  await page.route("**/operations/*", async route => {
    const response = await route.fetch();
    const operation: Progress = await response.json();
    operation.targets = reasons.map((reason, index) => ({
      ...operation.targets[0], device_id: inventory.devices[index].id, state: "failed", reason,
    }));
    operation.required_executors = operation.targets.length;
    await route.fulfill({ response, json: operation });
  });
  await center.signIn(page);
  await page.getByRole("button", { name: "同步状态" }).click();
  await page.getByRole("dialog").getByRole("button", { name: /新增 5 条规则/ }).click();
  const receipt = page.getByRole("dialog", { name: "同步状态" });
  for (const reason of ["设备未能应用配置", "设备需要重新同步配置", "等待设备确认超时", "设备拒绝了配置"]) {
    await expect(receipt).toContainText(reason);
  }
});

test("recent changes show the rule, actor and sync status and open progress from the dashboard", async ({ center, page }) => {
  await center.seed();
  const { rules } = await center.inventory();
  const change = await center.change([{ action: "put_rule", rule: {
    id: "Allow SSH", network: center.network, target: rules.find(rule => rule.id === "代码托管")!.target,
    subjects: { any_groups: ["研发组"] }, services: [{ protocol: "tcp", port: 22 }],
  } }]);
  await center.signIn(page);
  await page.getByRole("navigation").getByText("总览").click();
  const row = page.getByRole("main").getByRole("button", { name: /新增 1 条规则 · Allow SSH/ });
  await expect(row).toContainText("林晨");
  await expect(row).toContainText("#" + change.policy_rev);
  await expect(row.locator("[data-slot=badge]")).toHaveText(change.required_executors
    ? `同步中 ${change.applied_executors}/${change.required_executors}` : "已生效");
  await row.click();
  await expect(page.getByRole("dialog", { name: "同步状态" })).toBeVisible();
});

test("address copy, hash navigation, dashboard shortcuts and global search open the right detail", async ({ center, page }) => {
  await center.seed();
  const laptop = (await center.inventory()).devices.find(item => item.name === "笔记本")!;
  const address = laptop.memberships[0].address;
  await center.signIn(page);
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.getByRole("button", { name: address, exact: true }).click();
  await expect(page.getByText("已复制")).toBeVisible();
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(address);
  const dialog = page.getByRole("dialog");
  await expect(dialog).toHaveCount(0);
  await page.getByRole("navigation").getByText("总览").click();
  await page.getByRole("button", { name: /在线边缘节点/ }).click();
  await expect(page).toHaveURL(/#\/edges$/);
  await page.reload();
  await expect(page.getByRole("navigation").getByRole("button", { name: "边缘节点", exact: true })).toHaveAttribute("aria-current", "page");
  await page.goBack();
  await expect(page.getByRole("heading", { name: "总览" })).toBeVisible();
  await page.goForward();
  await expect(page.getByRole("navigation").getByRole("button", { name: "边缘节点", exact: true })).toHaveAttribute("aria-current", "page");
  const search = async (term: string) => {
    await page.keyboard.press("Meta+k");
    await dialog.getByRole("combobox").fill(term);
    await page.keyboard.press("Enter");
  };
  for (const term of [address, laptop.name]) {
    await search(term);
    await expect(page).toHaveURL(center.url + "/#/devices/" + laptop.id);
    await page.reload();
    await expect(dialog).toContainText(laptop.id);
    await page.keyboard.press("Escape");
  }
  await search("研发网络");
  await expect(page).toHaveURL(/#\/networks$/);
  await expect(dialog).toContainText("删除网络前");
  await expect(dialog).toContainText("代码托管");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("row").filter({ hasText: "研发网络" }).getByRole("checkbox")).toBeDisabled();
  await search("代码托管");
  await expect(page).toHaveURL(/#\/policies$/);
  await expect(page.locator("[data-slot=policy][data-state=expanded]")).toContainText("代码托管");
  await page.reload();
  await expect(page.getByRole("heading", { name: "访问控制" })).toBeVisible();
});

test("device filters survive navigation, a deep link opens its device, and mobile rows fit", async ({ center, page }) => {
  await center.seed();
  const { rules } = await center.inventory();
  await center.change([
    { action: "put_rule", rule: { ...rules.find(rule => rule.id === "研发文件共享"), disabled: true } },
    { action: "put_rule", rule: { ...rules.find(rule => rule.id === "设计素材"), expires: Date.now() - 1000 } },
  ]);
  await center.signIn(page);
  await expect(page.locator("tbody")).toContainText("app1.mesh");
  await expect(page.locator("tbody")).not.toContainText(/app[02]\.mesh/);
  await page.getByRole("button", { name: "离线", exact: true }).click();
  await chooseOption(page, "每页条数", "25 条/页");
  await page.getByRole("tab", { name: /待审批/ }).click();
  await expect(page).toHaveURL(/#\/devices\?status=offline&size=25&tab=pending$/);
  await page.reload();
  await expect(page.getByRole("tab", { name: /待审批/ })).toHaveAttribute("aria-selected", "true");
  await page.getByRole("tab", { name: "全部", exact: true }).click();
  await page.getByRole("navigation").getByRole("button", { name: "入网密钥", exact: true }).click();
  await expect(page).toHaveURL(/#\/keys$/);
  await page.reload();
  await expect(page.getByRole("navigation").getByRole("button", { name: "入网密钥", exact: true })).toHaveAttribute("aria-current", "page");
  await page.goBack();
  await expect(page.getByRole("button", { name: "离线", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("combobox", { name: "每页条数" })).toHaveText("25 条/页");
  await page.getByRole("searchbox").fill("app1.mesh");
  await expect(page.locator("tbody tr")).toHaveCount(1);
  await expect(page.locator("tbody tr")).toContainText("GitLab");
  const device = (await center.inventory()).devices.find(device => device.name === "笔记本")!;
  await page.goto(center.url + "/#devices/" + device.id);
  await expect(page.getByRole("dialog")).toContainText(device.id);
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/#\/devices$/);
  for (const width of [320, 390, 768, 1440, 1920]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
    expect(await page.locator("[data-slot=inset]").evaluate(el => el.scrollWidth - el.clientWidth)).toBe(0);
  }
});
