import type { Page } from "@playwright/test";
import type { CertificateStatus, Inventory, Settings } from "@/lib/api";
import { expect, test } from "./center";

async function openCertificates(page: Page) {
  await page.getByRole("navigation").getByText("设置", { exact: true }).click();
  await page.getByRole("tab", { name: "证书与运维" }).click();
}

test.beforeEach(async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
});

test("certificate details recover on retry and reissue updates only the server", async ({ center, page }) => {
  const status = () => center.scoped<CertificateStatus>("GET", "/settings/certificates");
  const before = await status();
  await page.route("**/settings/certificates", route => route.fulfill({ status: 503 }), { times: 1 });
  await openCertificates(page);
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("button", { name: "下载备份" })).toBeEnabled();
  await page.getByRole("button", { name: "重试" }).click();
  const ca = page.getByRole("region", { name: "根 CA 证书" });
  const server = page.getByRole("region", { name: "控制中心服务器证书" });
  for (const [card, cert] of [[ca, before.ca], [server, before.server]] as const) {
    await expect(card.locator("code")).toHaveText(cert.fingerprint);
    await expect(card.locator("time")).toHaveAttribute("datetime", new Date(cert.not_after).toISOString());
    await expect(card.getByText(`剩余 ${cert.days_remaining} 天`)).toBeVisible();
  }
  for (const host of before.server.sans) await expect(server.getByText(host, { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "即将到期的设备证书" })).toHaveCount(0);
  await server.getByRole("button", { name: "编辑 SAN 并重新签发" }).click();
  const dialog = page.getByRole("dialog", { name: "编辑 SAN 并重新签发" });
  const hosts = dialog.getByRole("textbox", { name: /SAN/ });
  await expect(hosts).toHaveValue(before.server.sans.join("\n"));
  await hosts.fill([...before.server.sans, "control.example.com"].join(", "));
  await dialog.getByRole("button", { name: "重新签发证书" }).click();
  await expect(server.getByText("control.example.com", { exact: true })).toBeVisible();
  const after = await status();
  expect(after.server.fingerprint).not.toBe(before.server.fingerprint);
  await expect(server.locator("code")).toHaveText(after.server.fingerprint);
  await expect(ca.locator("code")).toHaveText(before.ca.fingerprint);
});

test("automatic certificate rotation survives a reload", async ({ center, page }) => {
  await openCertificates(page);
  const toggle = page.getByRole("switch", { name: "自动轮换证书" });
  const enabled = !await toggle.isChecked();
  await toggle.click();
  await expect(toggle).toBeChecked({ checked: enabled });
  expect((await center.scoped<Settings>("GET", "/settings")).auto_rotate_certs).toBe(enabled);
  await page.reload();
  await page.getByRole("tab", { name: "证书与运维" }).click();
  await expect(toggle).toBeChecked({ checked: enabled });
});

test("dashboard warns only for expiring certificates and links to one-click rotation", async ({ center, page }) => {
  await page.getByRole("navigation").getByText("总览").click();
  const notice = page.getByRole("status").filter({ hasText: "张证书将在 30 天内到期" });
  await expect(notice).toHaveCount(0);
  await page.route("**/inventory", async route => {
    const response = await route.fetch();
    const inventory: Inventory = await response.json();
    inventory.summary.expiring_certs = 1;
    await route.fulfill({ response, json: inventory });
  });
  await page.route("**/settings/certificates", async route => {
    const response = await route.fetch();
    const status: CertificateStatus = await response.json();
    const device = (await center.inventory()).devices.find(item => item.name === "笔记本")!;
    status.expiring_devices = [{
      id: device.id, name: device.name, satellite: device.satellite, not_after: Date.now() + 86_400_000,
      days_remaining: 1, rotate_requested: !!device.rotate_requested,
    }];
    await route.fulfill({ response, json: status });
  });
  await page.reload();
  await expect(notice).toContainText("1 张证书");
  await notice.getByRole("button", { name: "设置" }).click();
  await page.getByRole("tab", { name: "证书与运维" }).click();
  const row = page.getByRole("article").filter({ hasText: "笔记本" });
  await expect(row).toContainText("剩余 1 天");
  await row.getByRole("button", { name: "立即轮换" }).click();
  await expect(row).toContainText("已排队等待轮换");
  await expect(row.getByRole("button")).toHaveCount(0);
});

test("device rotation stays queued in the open drawer until the next heartbeat", async ({ center, page }) => {
  await page.getByRole("row").filter({ hasText: "笔记本" }).getByText("详情").click();
  const drawer = page.getByRole("dialog", { name: "笔记本" });
  await expect(drawer.getByText("证书到期时间")).toBeVisible();
  await drawer.getByRole("button", { name: "轮换证书" }).click();
  const confirm = page.getByRole("dialog", { name: "轮换证书" });
  await expect(confirm).toContainText("mTLS 和 Noise");
  await confirm.getByRole("button", { name: "确认", exact: true }).click();
  await expect(drawer.getByRole("button", { name: "已排队等待轮换" })).toBeDisabled();
  await expect(drawer.locator("dl")).toContainText("已排队等待轮换");
  expect((await center.inventory()).devices.find(device => device.name === "笔记本")?.rotate_requested).toBe(true);
});

test("Linux installation passes the enrollment key to the installer and pins the CA", async ({ center, page }) => {
  const { version, ca_fingerprint } = await center.inventory();
  expect(version).toMatch(/^\d+\.\d+\.\d+/);
  expect(ca_fingerprint).toMatch(/^[a-f0-9]{64}$/i);
  await page.getByRole("navigation").getByText("成员", { exact: true }).click();
  await page.getByRole("tab", { name: "入网密钥" }).click();
  await page.getByRole("button", { name: "签发入网密钥" }).click();
  const dialog = page.getByRole("dialog", { name: "签发入网密钥" });
  await dialog.getByLabel("研发网络").check();
  await dialog.getByRole("button", { name: "生成密钥" }).click();
  const code = dialog.locator("code");
  const install = code.filter({ hasText: "deploy/install-agent.sh" });
  await expect(install).toContainText(`curl -fsSL https://raw.githubusercontent.com/meshtern/meshtern/v${version}/deploy/install-agent.sh |`);
  await expect(install).toContainText(`| sudo env MESHTERN_ENROLLMENT_KEY='${await code.first().innerText()}' bash -s --`);
  await expect(install).toContainText(`--version 'v${version}' --ca ./ca.pem --ca-sha256 '${ca_fingerprint}'`);
  await expect(install).toContainText(`--server '${center.url}' --grpc 'https://${center.grpc}' --name "$(hostname)"`);
  await expect(code.filter({ hasText: "meshtern enroll --ca ./ca.pem" })).toBeVisible();
});
