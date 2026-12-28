import { join } from "node:path";
import { test, expect, chooseOption } from "./center";
import type { Progress, Telemetry } from "@/lib/api";

const shots = process.env.MESHTERN_VERIFICATION_DIR;

test("dashboard, quick search, satellite capabilities and scoped deployment", async ({ center, page }) => {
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
  await center.enroll(center.principal, "研发工作站", true);
  await center.enroll(center.principal, "测试终端", true);
  await center.enroll(center.principal, "设计工作站", true);
  await page.goto(center.url);
  await expect(page.getByRole("heading", { name: "星云科技" })).toBeVisible();
  await expect(page.getByText("登录 MeshTern 控制中心")).toBeVisible();
  const card = await page.locator("main .card").boundingBox();
  expect(card?.width).toBe(400);
  expect(card!.x + card!.width / 2).toBeCloseTo(720);
  expect(card!.y + card!.height / 2).toBeCloseTo(450);
  await expect(page.locator("main input")).toHaveCount(2);
  await expect(page.locator("img[alt=MeshTern]")).toHaveCount(1);
  await expect(page.locator("main .card img[alt=MeshTern]")).toBeVisible();
  if (shots) await page.screenshot({ animations: "disabled", path: join(shots, "login-light.png") });
  await center.signIn(page);
  await expect(page.locator(".metrics .card").filter({ hasText: "在线设备" })).toContainText("0 / 1");
  await expect(page.locator(".metrics .card").filter({ hasText: "在线卫星" })).toContainText("0 / 5");
  await expect(page.getByText("研发工作站")).toBeVisible();
  await expect(page.locator(".recent")).toContainText("策略版本");
  const chart = page.getByRole("img", { name: "连接趋势" });
  await expect(chart.locator("circle")).toHaveCount(2);
  await expect(page.locator(".metrics .card").filter({ hasText: "P2P 直连率" })).toContainText("0%");
  if (shots) await page.screenshot({ animations: "disabled", path: join(shots, "dashboard-light.png") });
  for (const range of ["7d", "30d", "24h"]) {
    const response = page.waitForResponse(res => res.url().endsWith("/telemetry?range=" + range));
    await page.getByRole("button", { name: range, exact: true }).click();
    expect((await (await response).json()).range).toBe(range);
    await expect(chart.locator("circle")).toHaveCount(2);
  }
  await chart.hover();
  await expect(chart.getByRole("tooltip")).toContainText("卫星中转");
  await page.getByRole("article").filter({ hasText: "研发工作站" })
    .getByRole("button", { name: "通过", exact: true }).click();
  await expect(page.getByText("研发工作站")).toHaveCount(0);
  await page.keyboard.press("Meta+k");
  await page.getByRole("combobox").fill("卫星");
  await page.keyboard.press("Enter");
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
  await expect(dialog).toContainText("标记此卫星参与 P2P 直连与 UDP 端点发现");
  const relay = dialog.getByRole("switch", { name: "中转 Relay" });
  await expect(relay).toBeChecked();
  await expect(dialog.getByRole("checkbox", { name: "WSS" })).toHaveCount(0);
  await relay.click();
  await dialog.getByRole("checkbox", { name: "UDP" }).click();
  await dialog.getByRole("button", { name: "保存更改" }).click();
  await expect(row).not.toContainText("中转");
  await expect(row).not.toContainText("UDP");
  expect((await center.inventory()).satellites.find(node => node.id === satellite.id)?.tx_bps).toBe(1562500);
  await row.click();
  await dialog.getByRole("tab", { name: "部署与运维" }).click();
  await dialog.getByRole("button", { name: "降级为设备" }).click();
  await page.getByRole("button", { name: "确认降级" }).click();
  await expect(page.getByRole("alert")).toContainText("请先为引用此卫星的资源更换执行节点");
  await page.keyboard.press("Escape");
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "部署卫星" }).click();
  await expect(dialog.getByRole("checkbox", { name: "WSS" })).toHaveCount(0);
  await expect(dialog.getByRole("checkbox")).toHaveCount(2);
  await expect(dialog.getByText(/仅限此网络和节点的一次性卫星入网凭据，有效期为 1 小时/)).toBeVisible();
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
  for (const snippet of await dialog.locator(".copy").all()) {
    await snippet.getByRole("button", { name: "复制", exact: true }).click();
    await expect(snippet.getByRole("button")).toHaveText("已复制");
    const clipboard = await page.evaluate(() => navigator.clipboard.readText());
    expect(clipboard.replaceAll("\r\n", "\n")).toBe(await snippet.locator("code").textContent());
  }
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "深色模式" }).click();
  await page.getByRole("button", { name: "English" }).click();
  await expect(page.getByRole("heading", { name: "Satellites" })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByRole("button", { name: "中文" }).click();
  await page.mouse.move(0, 0);
  if (shots) await page.screenshot({ animations: "disabled", path: join(shots, "satellites-dark.png") });
  await page.getByRole("navigation").getByText("角色与权限").click();
  await expect(page.getByText("功能权限矩阵")).toBeVisible();
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.getByRole("heading", { name: "总览" })).toBeVisible();
  await expect(page.getByRole("button", { name: "登录", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "浅色模式" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
});

test("role matrix, scoped member reassignment, session invalidation and token profiles", async ({ center, page }) => {
  await center.seed();
  const previous = await center.token("测试员工");
  await center.signIn(page);
  await page.getByRole("navigation").getByText("角色与权限").click();
  const read = page.getByRole("checkbox", { name: "卫星 · 查看" });
  await expect(read).toBeDisabled();
  await page.getByRole("button", { name: "新建自定义角色" }).click();
  await page.getByLabel("角色名称").fill("卫星观察员");
  await read.click();
  await page.getByRole("checkbox", { name: "网络 · 查看" }).click();
  await page.getByRole("checkbox", { name: "研发网络" }).check();
  await page.getByRole("button", { name: "保存并生效" }).click();
  await expect(page.locator(".directory")).toContainText("卫星观察员");
  await page.getByRole("tab", { name: "成员授权" }).click();
  const member = page.getByRole("row").filter({ hasText: "测试员工" });
  await member.getByRole("button", { name: "编辑" }).click();
  const dialog = page.getByRole("dialog");
  await chooseOption(dialog, "角色", "卫星观察员");
  await dialog.getByLabel("研发网络").check();
  await dialog.getByRole("group", { name: "所属组" }).getByLabel("设计组").check();
  await dialog.getByRole("button", { name: "保存更改" }).click();
  await expect(member).toContainText("卫星观察员");
  await expect(member).toContainText("设计组");
  await page.keyboard.press("Escape");
  const account = (await center.inventory()).accounts.find(item => item.login === "测试员工")!;
  expect(account.resource_scopes.networks).toEqual([center.network]);
  const me = await center.api.get(center.base + "/tenants/" + center.tenant + "/me", {
    headers: { Authorization: "Bearer " + previous },
  });
  expect(me.status()).toBe(401);
  await page.getByRole("tab", { name: "API Token 模板" }).click();
  await page.getByRole("button", { name: "新建模板" }).click();
  await dialog.getByLabel("模板名称").fill("只读卫星");
  await dialog.getByRole("checkbox", { name: "卫星 · 查看" }).click();
  await dialog.getByRole("button", { name: "创建模板" }).click();
  const profile = page.getByRole("article").filter({ hasText: "只读卫星" });
  await expect(profile).toContainText("satellites:read");
  await profile.getByRole("button", { name: "删除" }).click();
  await expect(profile).toHaveCount(0);
  const relay = await center.enroll(center.principal, "只读中继");
  await center.scoped("PUT", `/devices/${relay.device}/posture`, { compliant: true, tags: ["relay"] });
  await page.getByRole("button", { name: "林晨", exact: true }).click();
  await page.getByRole("button", { name: "退出账号" }).click();
  await expect(page.getByRole("heading", { name: "星云科技" })).toBeVisible();
  await center.signIn(page, "测试员工");
  await expect(page.getByRole("navigation").getByText("角色与权限")).toHaveCount(0);
  await page.getByRole("navigation").getByText("卫星").click();
  await expect(page.getByRole("button", { name: "部署卫星" })).toHaveCount(0);
  await page.getByRole("row").filter({ hasText: "只读中继" }).click();
  await dialog.getByRole("tab", { name: "部署与运维" }).click();
  await expect(dialog).toContainText("研发网络");
  await expect(dialog.getByRole("button", { name: /移出网络|停用卫星|吊销身份|删除卫星|降级为设备/ })).toHaveCount(0);
});

test("group administrator scopes stay separate and admission issues an enrollment command", async ({ center, page }) => {
  await center.seed();
  await center.scoped("POST", "/accounts", {
    role: "group_admin", scope: [center.network, "研发组"], login: "组长", password: center.password,
  });
  await center.signIn(page);
  const nav = page.getByRole("navigation");
  await nav.getByText("角色与权限").click();
  await page.getByRole("tab", { name: "成员授权" }).click();
  await page.getByRole("row").filter({ hasText: "组长" }).getByRole("button", { name: "编辑" }).click();
  const dialog = page.getByRole("dialog");
  const networks = dialog.getByRole("group", { name: "受管网络" });
  const groups = dialog.getByRole("group", { name: "受管成员组" });
  await expect(networks.getByLabel("研发网络")).toBeChecked();
  await expect(networks.getByRole("checkbox")).toHaveCount(1);
  await expect(groups.getByLabel("研发组")).toBeChecked();
  await expect(groups.getByRole("checkbox")).toHaveCount(3);
  await page.keyboard.press("Escape");
  await nav.getByText("入网规则").click();
  await page.getByRole("button", { name: "签发入网凭据" }).click();
  await dialog.getByLabel("研发网络").check();
  await dialog.getByRole("button", { name: "生成凭据" }).click();
  const command = dialog.locator("code").last();
  await expect(command).toContainText("meshtern enroll --ca");
  await expect(command).toContainText(await dialog.locator("code").first().innerText());
  await expect(command).toContainText(`--grpc 'https://${center.grpc}'`);
  await dialog.getByLabel("控制流地址").fill("https://control.example:18444");
  await expect(command).toContainText("--grpc 'https://control.example:18444'");
});

test("satellite sheet manages networks, status and identity", async ({ center, page }) => {
  await center.seed();
  await center.scoped("POST", "/networks", { name: "运维网络", pool: { cidr: "100.79.0.0/24" } });
  const node = await center.enroll(center.principal, "华南中继");
  await center.scoped("PUT", `/devices/${node.device}/posture`, { compliant: true, tags: ["relay"] });
  await center.signIn(page);
  await page.getByRole("navigation").getByText("卫星").click();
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
  await openOperations();
  await sheet.getByText("加入其他网络").click();
  await sheet.getByRole("button", { name: "加入", exact: true }).click();
  const membership = sheet.getByRole("article").filter({ hasText: "运维网络" });
  await expect(membership).toContainText("100.79.");
  await membership.getByRole("button", { name: "移出网络" }).click();
  await page.getByRole("dialog", { name: "移出网络" }).getByRole("button", { name: "确认" }).click();
  await expect(membership).toHaveCount(0);
  await expect(sheet.getByRole("article")).toHaveCount(1);
  await confirm("停用卫星");
  const receipt = page.getByRole("dialog", { name: "下发结果" });
  await expect(receipt).toContainText("报销系统");
  await receipt.getByRole("button", { name: "关闭" }).click();
  await expect(row).toContainText("已停用");
  await openOperations();
  await confirm("启用卫星");
  await expect(receipt).toContainText("报销系统");
  await receipt.getByRole("button", { name: "关闭" }).click();
  await expect(row).toContainText("离线");
  await openOperations();
  await confirm("吊销身份");
  await expect(receipt).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(row).toContainText("已吊销");
  await openOperations();
  await expect(sheet.getByRole("button", { name: "启用卫星" })).toHaveCount(0);
  await confirm("删除卫星");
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
  await page.locator(".recent button").first().click();
  const receipt = page.getByRole("dialog", { name: "下发结果" });
  for (const reason of ["设备未能应用配置", "设备需要重新同步配置", "等待设备确认超时", "设备拒绝了配置"]) {
    await expect(receipt).toContainText(reason);
  }
});
