import type { Page } from "@playwright/test";
import { test, expect } from "./center";
import type { Inventory } from "../src/api";

async function platform(page: Page, url: string, token: string) {
  await page.goto(url);
  await page.getByRole("button", { name: "平台管理" }).click();
  await page.getByLabel("平台令牌").fill(token);
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await expect(page.getByRole("heading", { name: "组织" })).toBeVisible();
}

test("T34 a tenant can restrict support to one network and end a live session", async ({ center, page, context }) => {
  await center.seed();
  const hidden = await center.scoped<{ id: string }>("POST", "/networks", {
    name: "财务网络", pool: { cidr: "100.78.10.0/24" },
  });
  await center.scoped("PUT", "/groups/" + encodeURIComponent("研发组"), { networks: [center.network, hidden.id] });
  await center.scoped("POST", "/accounts", {
    role: "member", login: "兼任成员", password: center.password, groups: ["研发组", "设计组"],
  });
  await center.signIn(page);
  const support = await context.newPage();
  await platform(support, center.url, center.operator);
  const operator = await support.locator("main > .copy code").innerText();
  const path = "/tenants/" + center.tenant;
  const headers = { Authorization: "Bearer " + center.operator };
  expect((await center.api.get(center.base + path + "/inventory", { headers })).status()).toBe(401);
  await support.getByRole("button", { name: "管理", exact: true }).click();
  await expect(support.locator("body")).not.toContainText("研发网络");
  await page.getByRole("navigation").getByText("设置").click();
  await page.getByRole("button", { name: "授权代维" }).click();
  await page.getByLabel("平台操作人 ID").fill(operator);
  await page.getByLabel("研发网络").check();
  await page.getByLabel("研发组").check();
  await page.getByRole("button", { name: "确认授权" }).click();
  const grant = await page.locator(".notice code").innerText();
  await support.getByLabel("租户管理员提供的授权 ID").fill(grant);
  await support.getByRole("button", { name: "进入代维" }).click();
  await expect(support.getByText("限时代维", { exact: false }).first()).toBeVisible();
  const delegated = { "X-MeshTern-Delegation": grant };
  const data = await center.send<Inventory>("GET", path + "/inventory", undefined, center.operator, delegated);
  expect(data.networks.map(n => n.id)).toEqual([center.network]);
  expect(data.groups.map(g => g.name)).toEqual(["研发组"]);
  expect(data.accounts.find(a => a.login === "兼任成员")?.groups).toEqual(["研发组"]);
  expect(data.delegations).toBeUndefined();
  expect(JSON.stringify(data)).not.toContain(hidden.id);
  await support.getByRole("navigation").getByText("网络").click();
  await expect(support.locator("main")).toContainText("研发网络");
  await expect(support.locator("main")).not.toContainText("财务网络");
  await page.getByRole("button", { name: "撤销代维" }).click();
  await expect(page.getByText("已撤销")).toBeVisible();
  const expired = { headers: { ...headers, ...delegated } };
  expect((await center.api.get(center.base + path + "/inventory", expired)).status()).toBe(404);
  expect((await center.api.post(center.base + path + "/policy/preview", {
    ...expired, data: { changes: [{ action: "remove_rule", rule_id: "研发文件共享" }] },
  })).status()).toBe(404);
  await expect(support.getByRole("heading", { name: "登录组织" })).toBeVisible({ timeout: 6000 });
  await expect(support.locator("body")).not.toContainText("研发网络");
  await support.close();
  await page.getByRole("navigation").getByText("审计").click();
  for (const event of ["created", "used", "revoked"]) {
    await expect(page.getByText("delegation." + event, { exact: true }).first()).toBeVisible();
  }
});

test("ED-02 suspended tenants still occupy a Community slot", async ({ center, page }) => {
  await platform(page, center.url, center.operator);
  for (const name of ["北方", "南方", "西部"]) {
    await page.getByRole("button", { name: "新建组织" }).click();
    await page.getByLabel("组织名称").fill(name);
    await page.getByLabel("管理员账号").fill("admin");
    await page.getByLabel("初始密码").fill(center.password);
    await page.getByRole("button", { name: "创建", exact: true }).click();
    await expect(page.getByRole("article").filter({ hasText: name })).toHaveCount(1);
  }
  await page.getByRole("button", { name: "管理", exact: true }).first().click();
  await page.getByRole("checkbox").check();
  await page.getByRole("button", { name: "暂停组织" }).click();
  await expect(page.getByText("已暂停", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "新建组织" })).toBeDisabled();
  await expect(page.locator("main")).toContainText("3 / 3");
  const fourth = await center.api.post(center.base + "/tenants", {
    headers: { Authorization: "Bearer " + center.operator, "Idempotency-Key": crypto.randomUUID() },
    data: { name: "东部", login: "admin", password: center.password },
  });
  expect(fourth.status()).toBe(409);
  expect((await fourth.json()).code).toBe("TENANT_LIMIT");
});

test("a stale policy preview requires fresh consent before submission", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("button", { name: "新建策略" }).click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("策略名称").fill("研发归档");
  await modal.getByLabel("目标资源").selectOption("site-0");
  await modal.getByRole("group", { name: "任一成员组" }).getByLabel("研发组").check();
  await modal.getByLabel("端口或类型").fill("8443");
  await modal.getByRole("button", { name: "预览影响" }).click();
  await expect(modal).toContainText("TCP 8443");
  await center.change([{ action: "remove_rule", rule_id: "设计素材" }]);
  await modal.getByRole("button", { name: "确认提交" }).click();
  await expect(modal.getByRole("alert")).toContainText("重新预览");
  expect((await center.inventory()).rules.some(r => r.id === "研发归档")).toBe(false);
  await modal.getByRole("button", { name: "重新预览" }).click();
  await expect(modal.getByRole("button", { name: "确认提交" })).toBeEnabled();
  await modal.getByRole("button", { name: "确认提交" }).click();
  await expect(modal).toContainText("下发结果");
  await page.keyboard.press("Escape");
  await expect(page.locator(".expanded")).toContainText("研发归档");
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
