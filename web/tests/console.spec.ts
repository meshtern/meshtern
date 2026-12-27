import { join } from "node:path";
import { test, expect } from "./center";

const shots = process.env.MESHTERN_VERIFICATION_DIR;

test("dashboard, quick search, satellite capabilities and scoped deployment", async ({ center, page }) => {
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
  await center.signIn(page);
  await expect(page.getByText("研发工作站")).toBeVisible();
  await expect(page.locator(".recent")).toContainText("策略版本");
  if (shots) await page.screenshot({ animations: "disabled", path: join(shots, "dashboard-light.png") });
  await page.getByRole("article").filter({ hasText: "研发工作站" })
    .getByRole("button", { name: "通过", exact: true }).click();
  await expect(page.getByText("研发工作站")).toHaveCount(0);
  await page.keyboard.press("Meta+k");
  await page.getByRole("combobox").fill("卫星");
  await page.keyboard.press("Enter");
  const row = page.getByRole("row").filter({ hasText: "GitLab" });
  await expect(row).toContainText("中转");
  await row.click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("tab", { name: "能力与协议" }).click();
  const relay = dialog.getByRole("switch", { name: "中转 Relay" });
  await expect(relay).toBeChecked();
  if (shots) await page.screenshot({ animations: "disabled", path: join(shots, "satellites-light.png") });
  await relay.click();
  await dialog.getByRole("checkbox", { name: "UDP" }).click();
  await dialog.getByRole("button", { name: "保存更改" }).click();
  await expect(row).not.toContainText("中转");
  await expect(row).not.toContainText("UDP");
  await page.getByRole("button", { name: "部署卫星" }).click();
  await dialog.getByLabel("节点名称").fill("sat-hk-01");
  await dialog.getByLabel("地区").fill("香港");
  await dialog.getByRole("button", { name: "生成部署命令" }).click();
  await expect(dialog.locator("code").first()).toContainText("services:");
  await expect(dialog.locator("code").first()).not.toContainText("REPLACE_WITH_ENROLLMENT_KEY");
  await expect(dialog.locator("code").last()).toContainText("meshtern enroll");
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  for (const snippet of await dialog.locator(".copy").all()) {
    await snippet.getByRole("button", { name: "复制", exact: true }).click();
    await expect(snippet.getByRole("button")).toHaveText("已复制");
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(await snippet.locator("code").textContent());
  }
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "深色模式" }).click();
  await page.getByRole("button", { name: "English" }).click();
  await expect(page.getByRole("heading", { name: "Satellites" })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByRole("button", { name: "中文" }).click();
  await page.getByRole("navigation").getByText("角色与权限").click();
  await expect(page.getByText("功能权限矩阵")).toBeVisible();
  if (shots) await page.screenshot({ animations: "disabled", path: join(shots, "rbac-dark.png") });
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByRole("button", { name: "登录", exact: true }).waitFor();
  await center.signIn(page);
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
  await dialog.getByRole("combobox", { name: "角色" }).selectOption({ label: "卫星观察员" });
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
  await center.signIn(page, "测试员工");
  await expect(page.getByRole("navigation").getByText("角色与权限")).toHaveCount(0);
  await page.getByRole("navigation").getByText("卫星").click();
  await expect(page.getByRole("button", { name: "部署卫星" })).toHaveCount(0);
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
});
