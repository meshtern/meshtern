import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { WireGuardPeer, WireGuardProvision } from "@/lib/api";
import { encodeQr, qrSvgPath } from "@/lib/qr";
import { chooseOption, expect, test } from "./center";

const serverKey = Buffer.alloc(32, 45).toString("base64");
const endpoint = "wg.example.com:51820";

test("offline byte-mode QR has three complete finder patterns and handles version 20", () => {
  const config = [
    "[Interface]", "PrivateKey = " + Buffer.alloc(32, 7).toString("base64"),
    "Address = 100.78.4.10/32", "MTU = 1280", "", "[Peer]", "PublicKey = " + serverKey,
    "Endpoint = " + endpoint, "AllowedIPs = 100.78.4.1/32, 192.168.120.0/24, 192.168.122.0/24, 192.168.124.0/24",
    "PersistentKeepalive = 25", "",
  ].join("\n");
  for (const level of ["L", "M"] as const) {
    const { size, modules } = encodeQr(config, level);
    expect(modules).toHaveLength(size * size);
    for (const [x, y] of [[0, 0], [size - 7, 0], [0, size - 7]]) {
      const finder = Array.from({ length: 7 }, (_, row) => {
        const start = (y + row) * size + x;
        return modules.slice(start, start + 7).map(Number).join("");
      });
      expect(finder).toEqual(["1111111", "1000001", "1011101", "1011101", "1011101", "1000001", "1111111"]);
    }
  }
  expect(encodeQr("网".repeat(266) + "AB").size).toBe(97);
  expect(() => encodeQr("x".repeat(859))).toThrow(RangeError);
});

function setGatewayKey(center: { home: string; tenant: string }, gateway: string) {
  const db = new DatabaseSync(join(center.home, "meshtern.sqlite"));
  try {
    db.prepare("UPDATE satellite_meta SET wireguard_public_key=? WHERE tenant=? AND device=?")
      .run(serverKey, center.tenant, gateway);
  } finally {
    db.close();
  }
}

test("group administrators can open a WireGuard device without requesting gateway details", async ({ center, page }) => {
  await center.seed();
  const inventory = await center.inventory();
  const gateway = inventory.devices.find(device => device.name === "北京 NAS")!.id;
  const owner = inventory.accounts.find(account => account.login === "测试员工")!.id;
  await center.scoped("POST", `/satellites/${gateway}/promote`, { capabilities: { gateway: true } });
  await center.scoped("PUT", `/satellites/${gateway}`, { wireguard_endpoint: endpoint });
  setGatewayKey(center, gateway);
  await center.scoped("POST", "/wireguard/peers", { name: "TeamPhone", gateway, owner, network: center.network });
  await center.scoped("POST", "/accounts", {
    role: "group_admin", scope: [center.network, "研发组"], login: "组长", password: center.password,
  });
  await center.signIn(page, "组长");
  const requests: string[] = [];
  page.on("request", request => {
    if (request.url().endsWith("/wireguard")) requests.push(request.url());
  });
  await page.getByText("TeamPhone", { exact: true }).click();
  const detail = page.getByRole("dialog", { name: "TeamPhone" });
  await expect(detail).toBeVisible();
  await expect(detail.getByRole("region", { name: "WireGuard 客户端" })).toHaveCount(0);
  expect(requests).toEqual([]);
});

test("edge endpoint, offline WireGuard provisioning, rotation and revocation", async ({ center, page }) => {
  await center.seed();
  await center.scoped("POST", "/networks", { name: "其他网络", pool: { cidr: "100.79.0.0/24" } });
  const external: string[] = [];
  page.on("request", request => {
    const url = new URL(request.url());
    if (url.origin !== center.url) external.push(url.origin);
  });
  const gateway = (await center.inventory()).devices.find(device => device.name === "北京 NAS")!;
  const route = "/satellites/" + gateway.id;
  await center.scoped("POST", route + "/promote", { capabilities: { gateway: true } });
  setGatewayKey(center, gateway.id);

  await center.signIn(page);
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.getByRole("button", { name: "添加设备" }).click();
  await page.getByRole("menuitem", { name: "WireGuard 客户端" }).click();
  await expect(page.getByText(/暂无可用的 WireGuard 网关/)).toBeVisible();
  await expect(page.getByRole("button", { name: "创建客户端" })).toBeDisabled();
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "深色模式" }).click();
  await page.getByRole("button", { name: "English" }).click();
  await page.getByRole("navigation").getByText("Edge nodes").click();
  await page.getByText(gateway.name, { exact: true }).click();
  const edge = page.getByRole("dialog", { name: gateway.name });
  await edge.getByRole("tab", { name: "Capabilities & protocols" }).click();
  await expect(edge.getByText(serverKey)).toBeVisible();
  await edge.getByLabel("WireGuard endpoint").fill(endpoint);
  const saved = page.waitForResponse(response => response.url().endsWith(route) && response.request().method() === "PUT");
  await edge.getByRole("button", { name: "Save changes" }).click();
  expect((await saved).request().postDataJSON().wireguard_endpoint).toBe(endpoint);
  await edge.getByRole("tab", { name: "Overview" }).click();
  await expect(edge.getByText(endpoint, { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");

  await page.getByRole("navigation").getByText("Devices").click();
  await page.getByRole("button", { name: "Add device" }).click();
  await page.getByRole("menuitem", { name: "WireGuard client" }).click();
  const form = page.getByRole("dialog", { name: "WireGuard client" });
  const name = "OfficePhone";
  await form.getByLabel("Device name").fill(name);
  await chooseOption(form, "Device owner", "林晨");
  await chooseOption(form, "Network", "研发网络");
  await expect(form.getByRole("combobox", { name: "Gateway" })).toContainText(gateway.name);
  const created = page.waitForResponse(response => response.url().endsWith("/wireguard/peers"));
  await form.getByRole("button", { name: "Create client" }).click();
  const first: WireGuardProvision = await (await created).json();
  const dialog = page.getByRole("dialog", { name: "WireGuard configuration" });
  async function checkConfig(result: WireGuardProvision) {
    await expect(dialog.getByText(/private key is shown only once/)).toBeVisible();
    await dialog.getByText("Preview .conf").click();
    expect(await dialog.locator("pre").textContent()).toBe(result.config);
    expect(result.config).toMatch(/^\[Interface\]\nPrivateKey = [A-Za-z0-9+/]{43}=\nAddress = /);
    expect(result.config).toContain(result.address + "/32");
    expect(result.config).toContain("[Peer]\nPublicKey = " + serverKey + "\nEndpoint = " + endpoint);
    expect(result.config).toContain("AllowedIPs = " + result.allowed_ips.join(", ") + "\nPersistentKeepalive = 25");
    const qr = dialog.getByRole("img", { name: "WireGuard configuration QR code" });
    await expect(qr).toBeVisible();
    const { size, d } = qrSvgPath(result.config);
    expect(size).toBeGreaterThanOrEqual(29);
    expect(size).toBeLessThanOrEqual(105);
    expect(d.length).toBeGreaterThan(100);
    await expect(qr).toHaveAttribute("viewBox", "0 0 " + size + " " + size);
    await expect(qr.locator("path")).toHaveAttribute("d", d);
    await expect(qr.locator("path")).toHaveCSS("fill", "rgb(0, 0, 0)");
    await expect(qr).toHaveCSS("background-color", "rgb(255, 255, 255)");
    await dialog.getByRole("button", { name: "Copy .conf" }).click();
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(result.config);
    const download = page.waitForEvent("download");
    await dialog.getByRole("button", { name: "Download .conf" }).click();
    const file = await download;
    expect(file.suggestedFilename()).toBe(name + ".conf");
    expect(readFileSync(await file.path(), "utf8")).toBe(result.config);
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
  }
  await checkConfig(first);
  const path = "/devices/" + first.device_id + "/wireguard";
  const metadata = page.waitForResponse(response => response.url().endsWith(path) && response.request().method() === "GET");
  const row = page.getByRole("row").filter({ hasText: name });
  await expect(row).toContainText("WireGuard");
  await expect(row.getByText("Active", { exact: true })).toBeVisible();
  await expect(row.getByRole("img", { name: "Offline" })).toHaveCount(0);
  await page.getByRole("button", { name: "Offline", exact: true }).click();
  await expect(row).toHaveCount(0);
  await page.getByRole("button", { name: "All", exact: true }).click();
  await row.getByRole("checkbox").check();
  await expect(page.getByRole("button", { name: /Join network|Remove from network/ })).toHaveCount(0);
  await row.getByRole("checkbox").uncheck();
  await page.getByRole("navigation").getByText("Networks", { exact: true }).click();
  await page.getByRole("row").filter({ hasText: "研发网络" }).getByRole("button", { name: "Address pools" }).click();
  await page.getByText("Approve address transfer").click();
  await page.getByRole("combobox", { name: "Replacement device" }).click();
  await expect(page.getByRole("option", { name: /GitLab/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /OfficePhone/ })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await page.keyboard.press("Escape");
  await page.getByRole("navigation").getByText("Access control").click();
  await page.getByRole("button", { name: "New policy" }).click();
  await page.getByRole("dialog").getByRole("combobox", { name: "Destination" }).click();
  await expect(page.getByRole("option", { name: /GitLab/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /OfficePhone/ })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await page.keyboard.press("Escape");
  await page.getByRole("tab", { name: "Connectivity test" }).click();
  await page.getByRole("combobox", { name: "Source device" }).click();
  await page.getByRole("option", { name: /笔记本/ }).click();
  await page.getByRole("combobox", { name: "Destination" }).click();
  await expect(page.getByRole("option", { name: /GitLab/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /OfficePhone/ })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await page.getByRole("navigation").getByText("Devices").click();
  await row.getByText(name, { exact: true }).click();
  const peer: WireGuardPeer = await (await metadata).json();
  expect(peer.public_key).toBe(first.public_key);
  expect(JSON.stringify(peer)).not.toMatch(/private_?key|config/i);
  const detail = page.getByRole("dialog", { name, exact: true });
  await expect(detail.getByText(peer.public_key)).toBeVisible();
  await expect(detail.getByText(endpoint)).toBeVisible();
  await expect(detail.getByText("Offline", { exact: true })).toHaveCount(0);
  await expect(detail.getByText("Active", { exact: true })).toHaveCount(2);
  await expect(detail.getByText(/Remove from network|Join another network/)).toHaveCount(0);
  for (const action of ["Disable device", "Enable device"]) {
    await detail.getByRole("button", { name: action }).click();
    await page.getByRole("dialog", { name: action }).getByRole("button", { name: "Confirm" }).click();
    const state = action === "Disable device" ? "Disabled" : "Active";
    await expect(detail.getByText(state, { exact: true })).toHaveCount(2);
  }
  await expect(detail.getByRole("button", { name: "Rotate certificate" })).toHaveCount(0);
  await detail.getByRole("tab", { name: "Config & limits" }).click();
  await detail.getByText("Device compliance", { exact: true }).click();
  await expect(detail.getByText("Compliant device", { exact: true })).toBeVisible();
  await expect(detail.locator('[name="transports"]')).toHaveCount(0);
  await detail.getByRole("tab", { name: "Diagnostics" }).click();
  await expect(detail.getByRole("heading", { name: "Access policy check (static evaluation)" })).toBeVisible();
  await expect(detail.getByText("Live node diagnostics")).toHaveCount(0);
  await detail.getByRole("tab", { name: "Overview" }).click();
  await detail.getByRole("button", { name: "Rotate WireGuard key" }).click();
  const rotation = page.waitForResponse(response => response.url().endsWith(path + "/rotate"));
  const confirm = page.getByRole("dialog", { name: "Rotate WireGuard key" }).getByRole("button", { name: "Confirm" });
  await expect(confirm).toHaveClass(/bg-destructive/);
  await confirm.click();
  const rotated: WireGuardProvision = await (await rotation).json();
  expect(rotated.public_key).not.toBe(first.public_key);
  expect(rotated.config).not.toBe(first.config);
  await checkConfig(rotated);
  await expect(detail.getByText(rotated.public_key)).toBeVisible();
  await detail.getByRole("button", { name: "Rotate WireGuard key" }).click();
  const custom = page.getByRole("dialog", { name: "Rotate WireGuard key" });
  await custom.getByLabel("WireGuard public key").fill(serverKey);
  await custom.getByRole("button", { name: "Confirm" }).click();
  await expect(custom.getByRole("alert")).toContainText("already in use");
  await custom.getByLabel("WireGuard public key").fill(Buffer.alloc(32, 42).toString("base64"));
  await page.setViewportSize({ width: 360, height: 740 });
  await custom.getByRole("button", { name: "Confirm" }).click();
  await expect(dialog.getByText(/This template uses your public key/)).toBeVisible();
  await dialog.getByText("Preview .conf").click();
  await expect(dialog.locator("pre")).toContainText("PrivateKey = <YOUR_PRIVATE_KEY>");
  expect(await dialog.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
  await page.keyboard.press("Escape");
  await detail.getByRole("button", { name: "Revoke WireGuard access" }).click();
  const revoke = page.getByRole("dialog", { name: "Revoke WireGuard access" });
  const deletion = page.waitForResponse(response => response.url().endsWith(path) && response.request().method() === "DELETE");
  await revoke.getByRole("button", { name: "Confirm" }).click();
  expect((await deletion).status()).toBe(204);
  await expect(detail.getByText(/^Revoked ·/)).toBeVisible();
  await expect(detail.getByRole("button", { name: "Revoke WireGuard access" })).toHaveCount(0);
  await expect(detail.getByRole("button", { name: "Rotate WireGuard key" })).toHaveCount(0);
  await expect(detail.getByRole("button", { name: "Revoke identity" })).toHaveCount(0);
  expect((await center.scoped<WireGuardPeer>("GET", path)).revoked_at).toBeGreaterThan(0);
  await page.keyboard.press("Escape");
  await expect(detail).toHaveCount(0);
  await expect(row).toContainText("Revoked");
  await row.getByText(name, { exact: true }).click();
  await expect(detail).toBeVisible();
  await expect(detail.getByRole("region", { name: "WireGuard client" })).toBeVisible();
  await expect(detail.getByText(/^Revoked ·/)).toBeVisible();
  expect(external).toEqual([]);
});
