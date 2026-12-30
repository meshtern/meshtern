import type { Page } from "@playwright/test";
import { createHmac, randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { Webhook } from "@/lib/api";
import { chooseOption, expect, test } from "./center";

async function alerts(page: Page) {
  await page.getByRole("navigation").getByText("设置", { exact: true }).click();
  await page.getByRole("tab", { name: "告警与监控" }).click();
}

test.beforeEach(async ({ center }) => {
  await center.seed();
});

test.describe("webhook delivery", () => {
  test.use({ allowLoopbackWebhooks: true });

  test("rejects blocked addresses, preserves signing secrets on edit, tests and deletes", async ({ center, page }) => {
    const secret = randomUUID();
    const received: { body: string; signature: string | string[] | undefined }[] = [];
    const server = createServer(async (request, response) => {
      const chunks: Buffer[] = [];
      for await (const chunk of request) chunks.push(chunk);
      received.push({ body: Buffer.concat(chunks).toString(), signature: request.headers["x-meshtern-signature-256"] });
      response.writeHead(received.length === 1 ? 204 : 503).end();
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    try {
      const address = server.address();
      if (!address || typeof address === "string") throw new Error("Expected TCP listener");
      const hooks = async () => (await center.scoped<{ webhooks: Webhook[] }>("GET", "/webhooks")).webhooks;
      await center.signIn(page);
      await page.route("**/webhooks", route => route.fulfill({ status: 503 }), { times: 1 });
      await alerts(page);
      const card = page.getByRole("region", { name: "Webhook 告警" });
      await card.getByRole("button", { name: "重试" }).click();
      await card.getByRole("button", { name: "添加 Webhook" }).click();
      const modal = page.getByRole("dialog");
      const save = modal.getByRole("button", { name: "保存更改" });
      const name = modal.getByLabel("名称", { exact: true });
      const url = modal.getByLabel("Webhook 地址");
      const password = modal.getByLabel("签名密钥");
      await name.fill("Ops");
      await url.fill("http://169.254.169.254/latest/meta-data/");
      await chooseOption(modal, "格式", "通用");
      await modal.getByRole("checkbox", { name: "边缘节点离线" }).check();
      await password.fill(secret);
      await save.click();
      await expect(modal.getByRole("alert")).toContainText("允许访问的 HTTP");
      expect(await hooks()).toEqual([]);
      await url.fill(`http://127.0.0.1:${address.port}/alerts`);
      await save.click();
      const row = card.getByRole("article");
      await expect(row).toContainText("Ops");
      await expect(row).toContainText("边缘节点离线");
      await expect(row).toContainText("已启用");
      await row.getByRole("button", { name: "编辑 Webhook" }).click();
      await expect(password).toHaveValue("");
      await expect(password).toHaveAttribute("placeholder", /留空保留现有密钥/);
      await name.fill("Ops East");
      await modal.getByRole("checkbox", { name: "设备待审批" }).check();
      await save.click();
      await expect(row).toContainText("Ops East");
      const [hook] = await hooks();
      expect(hook).toMatchObject({ has_secret: true, format: "generic", events: ["satellite.offline", "device.pending"] });
      expect(JSON.stringify(hook)).not.toContain(secret);
      await row.getByRole("button", { name: "测试" }).click();
      await expect(page.getByRole("status").filter({ hasText: "测试投递成功 · HTTP 204" })).toBeVisible();
      await expect(row).toContainText("HTTP 204");
      expect(received).toHaveLength(1);
      const { body, signature } = received[0];
      expect(JSON.parse(body)).toMatchObject({ tenant: center.tenant, event: "webhook.test", object: hook.id });
      expect(signature).toBe("sha256=" + createHmac("sha256", secret).update(body).digest("hex"));

      await row.getByRole("button", { name: "编辑 Webhook" }).click();
      await modal.getByRole("checkbox", { name: "清除现有密钥" }).check();
      await modal.getByRole("switch").click();
      await save.click();
      await expect(row).toContainText("已停用");
      expect((await hooks())[0].has_secret).toBe(false);
      await row.getByRole("button", { name: "测试" }).click();
      await expect(row).toContainText("HTTP 503");
      await expect(row).toContainText("接收端返回错误");
      expect(received[1].signature).toBeUndefined();
      await row.getByRole("button", { name: "删除" }).click();
      await expect(modal).toContainText("Ops East");
      await modal.getByRole("button", { name: "删除" }).click();
      await expect(card).toContainText("尚未配置 Webhook");
      expect(await hooks()).toEqual([]);
    } finally {
      server.close();
    }
  });
});

test("settings readers see subscriptions and metrics status without URLs or admin controls", async ({ center, page }) => {
  const role = await center.scoped<{ id: string }>("POST", "/roles", {
    name: "运维只读", permissions: ["devices:read", "settings:read"],
  });
  await center.scoped("POST", "/accounts", { login: "观察员", password: center.password, role_id: role.id });
  await center.scoped("POST", "/webhooks", {
    name: "On call", url: "https://alerts.example/private", format: "feishu", events: ["cert.renew_failed"],
  });
  await center.scoped("POST", "/settings/metrics/token");
  await center.signIn(page, "观察员");
  const response = page.waitForResponse(res => res.url().endsWith("/webhooks"));
  await alerts(page);
  expect((await (await response).json()).webhooks[0].url).toBeNull();
  const hooks = page.getByRole("region", { name: "Webhook 告警" });
  await expect(hooks).toContainText("On call");
  await expect(hooks).toContainText("飞书");
  await expect(hooks).toContainText("证书续期失败");
  await expect(hooks.getByRole("button")).toHaveCount(0);
  const metrics = page.getByRole("region", { name: "Prometheus /metrics" });
  await expect(metrics).toContainText("已启用");
  await expect(metrics.getByRole("button")).toHaveCount(0);
  await expect(metrics.locator("code")).toHaveCount(0);
});

test("Prometheus credentials are shown once and rotation and revocation require confirmation", async ({ center, page }) => {
  const scrape = (token?: string) => center.api.get(center.url + "/metrics", {
    headers: token ? { Authorization: "Bearer " + token } : {},
  });
  await center.signIn(page);
  await alerts(page);
  const card = page.getByRole("region", { name: "Prometheus /metrics" });
  const modal = page.getByRole("dialog");
  await card.getByRole("button", { name: "生成令牌" }).click();
  await expect(card.getByText("prometheus.yml")).toBeVisible();
  const codes = card.locator("code");
  const token = await codes.first().innerText();
  await expect(codes.nth(1)).toContainText("metrics_path: /metrics");
  await expect(codes.nth(1)).toContainText(`authorization: { credentials: "${token}" }`);
  await expect(codes.nth(1)).toContainText(new URL(center.url).host);
  await page.getByRole("button", { name: "深色模式" }).click();
  await page.getByRole("button", { name: "English" }).click();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(card.getByRole("button", { name: "Rotate token" })).toBeVisible();
  await expect(codes.first()).toHaveText(token);
  await card.getByRole("button", { name: "Hide" }).click();
  await expect(codes).toHaveCount(0);
  await expect(card).not.toContainText(token);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
  await page.getByRole("button", { name: "中文" }).click();
  await page.setViewportSize({ width: 1280, height: 900 });
  const metrics = await scrape(token);
  expect(metrics.status()).toBe(200);
  expect(await metrics.text()).toContain("meshtern_build_info");
  expect(await metrics.text()).toContain("meshtern_devices_total");
  expect((await scrape()).status()).toBe(401);
  await page.reload();
  await page.getByRole("tab", { name: "告警与监控" }).click();
  await expect(card).toContainText("已启用");
  await expect(codes).toHaveCount(0);
  await card.getByRole("button", { name: "轮换令牌" }).click();
  await expect(modal).toContainText("当前令牌会立即失效");
  expect((await scrape(token)).status()).toBe(200);
  await modal.getByRole("button", { name: "轮换令牌" }).click();
  const rotated = await codes.first().innerText();
  expect((await scrape(token)).status()).toBe(401);
  await card.getByRole("button", { name: "撤销令牌" }).click();
  await expect(modal).toContainText("/metrics");
  expect((await scrape(rotated)).status()).toBe(200);
  await modal.getByRole("button", { name: "撤销令牌" }).click();
  await expect(card).toContainText("已停用");
  await expect(codes).toHaveCount(0);
  expect((await scrape(rotated)).status()).toBe(401);
});

test("inventory drives update notices in the dashboard, device and edge node views", async ({ center, page }) => {
  const { version } = await center.inventory();
  const db = new DatabaseSync(join(center.home, "meshtern.sqlite"));
  try {
    const update = db.prepare("UPDATE device SET client_version=? WHERE name IN ('笔记本','北京 NAS')");
    db.prepare(`INSERT INTO satellite_meta (tenant,device,region,updated_at)
      SELECT tenant,id,'北京',? FROM device WHERE name='北京 NAS'`).run(Date.now());
    update.run("0.0.1-beta.1");
    await center.signIn(page);
    await page.getByRole("button", { name: "English" }).click();
    const dashboard = page.getByRole("navigation").getByText("Overview");
    await dashboard.click();
    const notice = page.getByRole("status").filter({ hasText: "can update to MeshTern" });
    await expect(notice).toContainText(`2 devices can update to MeshTern ${version}`);
    await expect(notice.getByRole("button", { name: "Edge nodes" })).toBeVisible();
    await notice.getByRole("button", { name: "Devices" }).click();
    const badge = `Update available · ${version}`;
    for (const name of ["笔记本", "北京 NAS"]) {
      if (name === "北京 NAS") await page.getByRole("navigation").getByRole("button", { name: "Edge nodes", exact: true }).click();
      const row = page.getByRole("row").filter({ hasText: name });
      await expect(row).toContainText("0.0.1-beta.1");
      await expect(row).toContainText(badge);
      await row.getByText(name, { exact: true }).click();
      const overview = page.getByRole("dialog", { name }).locator("dl");
      await expect(overview).toContainText("0.0.1-beta.1");
      await expect(overview).toContainText(badge);
      await page.keyboard.press("Escape");
    }
    update.run(version);
    await dashboard.click();
    await page.reload();
    await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
    await expect(notice).toHaveCount(0);
    await page.getByRole("navigation").getByText("Devices", { exact: true }).click();
    const current = page.getByRole("row").filter({ hasText: "笔记本" });
    await expect(current).toContainText(version);
    await expect(page.getByText(/Update available/).and(page.locator(":not(button)"))).toHaveCount(0);
    await current.getByText("Details").click();
    await expect(page.getByRole("dialog").locator("dl")).toContainText(version);
    await expect(page.getByText(/Update available/).and(page.locator(":not(button)"))).toHaveCount(0);
  } finally {
    db.close();
  }
});
