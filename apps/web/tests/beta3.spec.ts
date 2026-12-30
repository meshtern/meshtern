import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Settings, Telemetry } from "@/lib/api";
import { chooseOption, expect, test } from "./center";

function authenticatorCode(secret: string) {
  const bits = Array.from(secret.replace(/=+$/, ""), digit =>
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(digit).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g)!.map(byte => parseInt(byte, 2)));
  const step = Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const digest = createHmac("sha1", key).update(step).digest();
  const digits = (digest.readUInt32BE(digest[19] & 15) & 0x7fffffff) % 1000000;
  return String(digits).padStart(6, "0");
}

test("account settings show access, end other sessions, change password and verify a new authenticator", async ({ center, page }) => {
  await center.seed();
  await center.signIn(page);
  await page.getByRole("button", { name: "林晨", exact: true }).click();
  await page.getByRole("menuitem", { name: "个人设置" }).click();
  const sheet = page.getByRole("dialog", { name: "个人设置" });
  const content = sheet.getByRole("tabpanel");
  await expect(content).toContainText("林晨");
  await expect(content).toContainText("数据作用范围");
  await expect(content).toContainText("OIDC");
  await sheet.getByRole("tab", { name: "活跃会话" }).click();
  await expect(content.getByText("当前会话")).toBeVisible();
  await content.getByRole("button", { name: "退出其他会话" }).click();
  await expect(content.getByRole("article")).toHaveCount(1);
  await expect(content.getByRole("article")).toContainText("当前会话");
  await sheet.getByRole("tab", { name: "密码" }).click();
  const password = center.password + "-new";
  await content.getByLabel("当前密码").fill(center.password);
  await content.getByLabel("新密码", { exact: true }).fill("测试密码");
  await content.getByLabel("确认新密码").fill("测试密码");
  await content.getByRole("button", { name: "修改密码" }).click();
  await expect(content.getByRole("alert")).toContainText("512");
  await content.getByLabel("新密码", { exact: true }).fill(password);
  await content.getByLabel("确认新密码").fill(center.password);
  await content.getByRole("button", { name: "修改密码" }).click();
  await expect(content.getByRole("alert")).toHaveText("两次输入的新密码不一致");
  await content.getByLabel("确认新密码").fill(password);
  await content.getByRole("button", { name: "修改密码" }).click();
  await expect(sheet.getByText("密码已修改")).toBeVisible();
  await expect(content.getByLabel("当前密码")).toHaveValue("");
  await sheet.getByRole("tab", { name: "2FA" }).click();
  await content.getByRole("button", { name: "启用两步验证" }).click();
  const values = content.locator("[data-slot=copy] code");
  await expect(values).toHaveCount(2);
  const [secret, uri] = await values.allTextContents();
  expect(secret).toMatch(/^[A-Z2-7]{32,}=*$/);
  expect(uri).toMatch(/^otpauth:\/\/totp\//);
  expect(new URL(uri).searchParams.get("secret")).toBe(secret);
  await content.getByLabel("当前密码").fill(password);
  await content.getByLabel("动态验证码").fill(authenticatorCode(secret));
  await content.getByRole("button", { name: "验证并启用" }).click();
  await expect(content.getByRole("button", { name: "停用两步验证" })).toBeVisible();
  await expect(content.locator("[data-slot=copy]")).toHaveCount(0);
});

test("device onboarding copies an offline connection link and downloads only the public CA", async ({ center, page }) => {
  await center.seed();
  const server = "https://vpn.example.org:8443";
  await center.scoped("PUT", "/settings", { public_url: server, public_grpc: "https://control.example.org" });
  await center.signIn(page);
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.getByRole("navigation").getByText("设备", { exact: true }).click();
  await page.getByRole("button", { name: "添加设备" }).click();
  await page.getByRole("menuitem", { name: "客户端扫码接入" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("img", { name: /扫码/ })).toBeVisible();
  for (const [name, expected] of [["复制服务器地址", server],
    ["复制连接链接", `meshtern://connect?server=${encodeURIComponent(server)}`]]) {
    await dialog.getByRole("button", { name }).click();
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(expected);
  }
  const download = page.waitForEvent("download");
  await dialog.getByRole("button", { name: /下载/ }).click();
  const file = await download;
  expect(file.suggestedFilename()).toBe("ca.pem");
  expect(readFileSync(await file.path(), "utf8")).toBe(readFileSync(join(center.home, "ca.pem"), "utf8"));
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
});

test("password sign-in hands off to a separate six-digit TOTP challenge and supports going back", async ({ center, page }) => {
  await center.seed();
  const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  await center.scoped("POST", "/accounts", {
    login: "双因素管理员", role: "admin", password: center.password,
    totp: secret,
  });
  await page.goto(center.url);
  const login = page.getByLabel("账号", { exact: true });
  const password = page.getByLabel("密码", { exact: true });
  const totp = page.getByLabel("动态验证码", { exact: true });
  await login.fill("双因素管理员");
  await expect(totp).toHaveCount(0);
  await expect(page.getByLabel("图形验证码", { exact: true })).toHaveCount(0);
  async function start() {
    await password.fill(center.password);
    await page.getByRole("button", { name: "登录", exact: true }).click();
    await expect(page.getByRole("heading", { name: "两步验证" })).toBeVisible();
    await expect(page.locator("main input")).toHaveCount(1);
    await expect(totp).toBeFocused();
  }
  await start();
  await page.getByRole("button", { name: "返回登录" }).click();
  await expect(login).toHaveValue("双因素管理员");
  await expect(password).toHaveValue("");
  await start();
  // RFC 6238 test secret, provisioned only on this disposable center.
  await totp.fill(authenticatorCode(secret));
  const verified = page.waitForResponse(res => res.url().endsWith("/login/mfa"));
  await page.getByRole("button", { name: "验证并登录" }).click();
  expect((await verified).ok()).toBe(true);
  await expect(page.getByRole("heading", { name: "设备", exact: true })).toBeVisible();
  await page.getByRole("navigation").getByText("设置").click();
  await page.getByRole("tab", { name: "安全与登录" }).click();
  await page.getByRole("switch", { name: "强制管理员两步验证" }).check();
  await page.getByRole("button", { name: "保存更改" }).click();
  await expect(page.getByText("设置已保存")).toBeVisible();
  await expect(page.getByRole("switch", { name: "强制管理员两步验证" })).toBeChecked();
  await page.getByRole("button", { name: "双因素管理员", exact: true }).click();
  await page.getByRole("menuitem", { name: "个人设置" }).click();
  const sheet = page.getByRole("dialog", { name: "个人设置" });
  await sheet.getByRole("tab", { name: "2FA" }).click();
  await expect(sheet).toContainText("组织或成员组策略要求启用两步验证");
  await expect(sheet.getByRole("button", { name: "停用两步验证" })).toHaveCount(0);
});

test("offline captcha follows policy and server challenges, and refreshes the SVG without inline markup", async ({ center, page }) => {
  await center.seed();
  await center.scoped("PUT", "/settings", { captcha_mode: "on_failure", captcha_threshold: 1 });
  const response = await page.goto(center.url);
  expect(response!.headers()["content-security-policy"]).toContain("default-src 'self'");
  expect(response!.headers()["content-security-policy"]).toContain("img-src 'self' data:");
  const image = page.getByRole("img", { name: "图形验证码" });
  const login = page.getByRole("button", { name: "登录", exact: true });
  await page.getByLabel("账号", { exact: true }).fill("林晨");
  await page.getByLabel("密码", { exact: true }).fill("incorrect");
  await expect(image).toHaveCount(0);
  await login.click();
  await expect(page.getByRole("alert")).toBeVisible();
  await page.getByLabel("密码", { exact: true }).fill(center.password);
  await login.click();
  await expect(image).toHaveAttribute("src", /^data:image\/svg\+xml;base64,/);
  expect(await image.evaluate(node => (node as HTMLImageElement).naturalWidth)).toBeGreaterThan(0);
  const before = await image.getAttribute("src");
  await page.getByRole("button", { name: "刷新图形验证码" }).click();
  await expect(image).not.toHaveAttribute("src", before!);
  await page.getByLabel("图形验证码", { exact: true }).fill("invalid");
  await login.click();
  await expect(page.getByRole("alert")).toContainText("图形验证码有误或已过期");
  await page.reload();
  await expect(image).toBeVisible();
  await center.scoped("PUT", "/settings", { captcha_mode: "off" });
  await page.reload();
  await expect(login).toBeVisible();
  await expect(image).toHaveCount(0);
  await center.scoped("PUT", "/settings", { captcha_mode: "always" });
  await page.reload();
  await expect(image).toBeVisible();
  await expect(page.locator("main input")).toHaveCount(3);
});

test("appearance follows the OS, persists and syncs between settings, the account drawer and the header", async ({ center, page }) => {
  await center.seed();
  await page.emulateMedia({ colorScheme: "dark" });
  await center.signIn(page);
  const root = page.locator("html");
  const general = page.getByRole("main").getByRole("region", { name: "外观" });
  await expect(root).toHaveAttribute("data-theme", "light");
  await expect(root).toHaveAttribute("data-accent", "teal");
  await page.getByRole("navigation").getByText("设置").click();
  await general.getByRole("button", { name: "跟随系统" }).click();
  await expect(root).toHaveAttribute("data-theme", "dark");
  await general.getByRole("button", { name: "琥珀" }).click();
  await expect(root).toHaveAttribute("data-accent", "amber");
  await page.reload();
  await expect(root).toHaveAttribute("data-accent", "amber");
  await expect(root).toHaveAttribute("data-theme", "dark");
  await page.emulateMedia({ colorScheme: "light" });
  await expect(root).toHaveAttribute("data-theme", "light");
  await page.getByRole("button", { name: "林晨", exact: true }).click();
  await page.getByRole("menuitem", { name: "个人设置" }).click();
  const sheet = page.getByRole("dialog", { name: "个人设置" });
  await expect(sheet.getByRole("button", { name: "琥珀", pressed: true })).toBeVisible();
  await expect(sheet.getByRole("button", { name: "跟随系统", pressed: true })).toBeVisible();
  await sheet.getByRole("button", { name: "海蓝" }).click();
  await sheet.getByRole("button", { name: "深色" }).click();
  await page.keyboard.press("Escape");
  await expect(root).toHaveAttribute("data-theme", "dark");
  await expect(root).toHaveAttribute("data-accent", "blue");
  await expect(general.getByRole("button", { name: "海蓝", pressed: true })).toBeVisible();
  await expect(general.getByRole("button", { name: "深色", pressed: true })).toBeVisible();
  await page.getByRole("button", { name: "浅色模式" }).click();
  await expect(general.getByRole("button", { name: "浅色", pressed: true })).toBeVisible();
  await page.emulateMedia({ colorScheme: "dark" });
  await page.reload();
  await expect(root).toHaveAttribute("data-theme", "light");
  await expect(root).toHaveAttribute("data-accent", "blue");
});

for (const auditAdmin of [false, true]) {
  test(`settings writers can edit only authorized security fields (audit admin ${auditAdmin})`, async ({ center, page }) => {
    await center.seed();
    await center.scoped("PUT", "/provider", {
      issuer: "https://id.example.com", authorization_endpoint: "https://id.example.com/authorize",
      token_endpoint: "https://id.example.com/token", jwks_uri: "https://id.example.com/jwks",
      redirect_uri: center.url + "/oidc/callback", client_id: "console", group_mapping: {},
    });
    const role = await center.scoped<{ id: string }>("POST", "/roles", {
      name: "组织设置", permissions: ["devices:read", "settings:read", "settings:write",
        ...(auditAdmin ? ["audit:read", "audit:admin"] : [])],
    });
    await center.scoped("POST", "/accounts", { login: "设置员", password: center.password, role_id: role.id });
    await center.signIn(page, "设置员");
    await page.getByRole("navigation").getByText("设置").click();
    await expect(page.getByLabel("组织名称")).toBeEnabled();
    await page.getByRole("tab", { name: "身份认证" }).click();
    await expect(page.getByRole("switch", { name: "启用单点登录" })).toBeDisabled();
    await page.getByRole("tab", { name: "证书与运维" }).click();
    await expect(page.getByRole("switch", { name: "自动轮换证书" })).toBeDisabled();
    await page.getByRole("tab", { name: "安全与登录" }).click();
    await expect(page.getByRole("combobox", { name: "图形验证码策略" })).toBeDisabled();
    await expect(page.getByRole("switch", { name: "强制管理员两步验证" })).toBeDisabled();
    for (const name of ["captcha_threshold", "login_rate_per_min", "session_ttl_hours", "min_password_len", "trusted_proxies"]) {
      await expect(page.locator(`[name="${name}"]`)).toBeDisabled();
    }
    const retention = page.locator('[name="audit_retention_days"]');
    if (!auditAdmin) {
      await expect(retention).toBeDisabled();
      await expect(page.getByRole("button", { name: "只读" })).toBeDisabled();
      return;
    }
    await retention.fill("51");
    const saved = page.waitForResponse(res => res.url().endsWith("/settings") && res.request().method() === "PUT");
    await page.getByRole("button", { name: "保存更改" }).click();
    const response = await saved;
    expect(response.request().postDataJSON()).toEqual({ audit_retention_days: 51 });
    expect(await response.json()).toMatchObject({ audit_retention_days: 51 });
  });
}

test("organization settings persist, OIDC maps groups, and CA and live backup files download", async ({ center, page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await center.seed();
  await center.signIn(page);
  await page.getByRole("navigation").getByText("设置").click();
  const save = async () => {
    const saved = page.waitForResponse(res => res.url().endsWith("/settings") && res.request().method() === "PUT");
    await page.getByRole("button", { name: "保存更改" }).click();
    expect((await saved).ok()).toBe(true);
    await expect(page.getByText("设置已保存")).toBeVisible();
    await page.getByText("设置已保存").locator("..").getByRole("button", { name: "关闭通知" }).click();
  };
  const settings = () => center.scoped<Settings>("GET", "/settings");
  await expect(page.getByRole("tab")).toHaveText(["常规", "安全与登录", "网络默认", "身份认证（OIDC / SSO）", "证书与运维", "告警与监控"]);
  await page.getByLabel("组织名称").fill("星云科技研发中心");
  await page.getByLabel("对外管理地址").fill("https://console.example.com");
  await page.getByLabel("对外控制流地址").fill("https://stream.example.com:3002");
  await chooseOption(page, "默认语言", "English");
  await expect(page.getByLabel("默认时区")).toHaveValue("UTC");
  await page.getByLabel("默认时区").fill("Asia/Shanghai");
  await save();
  expect(await settings()).toMatchObject({
    organization: "星云科技研发中心", default_language: "en-US", default_timezone: "Asia/Shanghai",
    public_url: "https://console.example.com", public_grpc: "https://stream.example.com:3002",
  });
  await page.getByRole("tab", { name: "安全与登录" }).click();
  await page.getByLabel("失败阈值").fill("4");
  await page.getByLabel("密码最小长度").fill("14");
  await page.getByLabel("会话时长").fill("48");
  await page.getByLabel("组织每分钟登录尝试上限").fill("5");
  const proxies = page.getByLabel("可信反向代理");
  await proxies.fill("192.0.2.10, 198.51.100.0/24");
  await save();
  await expect(proxies).toHaveValue((await settings()).trusted_proxies.split(",").join("\n"));
  expect(await settings()).toMatchObject({
    captcha_threshold: 4, min_password_len: 14, session_ttl_hours: 48, login_rate_per_min: 5,
    trusted_proxies: expect.stringContaining("198.51.100.0/24"),
  });
  await chooseOption(page, "图形验证码策略", "始终开启");
  await expect(page.getByLabel("失败阈值")).toHaveCount(0);
  await save();
  expect((await settings()).captcha_mode).toBe("always");
  for (let attempt = 1; attempt <= 5; attempt++) {
    const response = await center.api.post(center.base + "/login", { data: { login: "member", password: "test" } });
    expect(response.status()).toBe(401);
    expect(await response.json()).toMatchObject({ code: "CAPTCHA_REQUIRED", captcha_required: true });
  }
  const limited = await center.api.post(center.base + "/login", { data: { login: "other", password: "test" } });
  expect(limited.status()).toBe(429);
  expect(await limited.json()).toMatchObject({ code: "RATE_LIMITED" });
  await page.getByRole("tab", { name: "网络默认" }).click();
  await expect(page.getByRole("checkbox")).toHaveCount(2);
  await expect(page.getByText("WSS", { exact: true })).toHaveCount(0);
  await page.getByRole("checkbox", { name: "TCP" }).uncheck();
  await chooseOption(page, "默认审批策略", "禁止入网");
  await page.getByLabel("最大租约时长").fill("1800");
  await page.getByLabel("入网密钥最长有效期").fill("300");
  await save();
  expect(await settings()).toMatchObject({
    default_approval: "deny", default_transports: ["udp"], max_lease_secs: 1800, max_enrollment_key_ttl_secs: 300,
  });
  await expect(center.scoped("POST", "/enrollment-keys", {
    owner: center.principal, networks: [center.network], kind: "one_time", uses: 1, expires: Date.now() + 600_000,
  })).rejects.toThrow(/400 .*INVALID_TTL/);
  await expect(center.scoped("POST", "/satellites/deploy-plan", {
    name: "edge", network: center.network, create_key: true, capabilities: { gateway: true }, ttl_secs: 600,
  })).rejects.toThrow(/400 .*INVALID_TTL/);
  await page.getByRole("tab", { name: "身份认证" }).click();
  const oidc = page.getByRole("switch", { name: "启用单点登录" });
  await expect(oidc).toBeDisabled();
  await page.getByRole("button", { name: "配置单点登录" }).click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("签发方地址").fill("https://id.example.com");
  await modal.getByLabel("授权端点").fill("https://id.example.com/authorize");
  await modal.getByLabel("令牌端点").fill("https://id.example.com/token");
  await modal.getByLabel("公钥集地址").fill("https://id.example.com/jwks");
  await modal.getByLabel("客户端 ID").fill("console");
  await modal.getByText("外部组映射").click();
  await modal.getByLabel("研发组").fill("developers");
  const configured = page.waitForRequest(req => req.url().endsWith("/provider"));
  await modal.getByRole("button", { name: "保存 OIDC 配置" }).click();
  expect((await configured).postDataJSON().group_mapping).toEqual({ developers: "研发组" });
  await expect(oidc).toBeChecked();
  await oidc.click();
  await expect(oidc).not.toBeChecked();
  expect(await settings()).toMatchObject({ oidc_configured: true, oidc_enabled: false });
  await page.getByRole("tab", { name: "证书与运维" }).click();
  await expect(page.getByText("系统版本", { exact: false })).toContainText((await settings()).version);
  for (const [button, name] of [["下载证书", "meshtern-ca.pem"], ["下载备份", "meshtern-backup.db"]]) {
    const pending = page.waitForEvent("download");
    await page.getByRole("button", { name: button }).click();
    const file = await pending;
    expect(file.suggestedFilename()).toBe(name);
    const content = readFileSync(await file.path());
    if (name.endsWith(".pem")) expect(content.equals(readFileSync(join(center.home, "ca.pem")))).toBe(true);
    if (name.endsWith(".db")) expect(content.subarray(0, 16).toString()).toBe("SQLite format 3\0");
  }
  await page.getByRole("tab", { name: "安全与登录" }).click();
  await expect(page.getByRole("combobox", { name: "图形验证码策略" })).toContainText("始终开启");
  await expect(page.getByLabel("会话时长")).toHaveValue("48");
  await chooseOption(page, "图形验证码策略", "失败后开启");
  await save();
  await page.getByRole("tab", { name: "常规" }).click();
  await page.getByRole("tab", { name: "安全与登录" }).click();
  await expect(page.getByLabel("失败阈值")).toHaveValue("4");
  await page.mouse.move(0, 0);
  const shots = process.env.MESHTERN_VERIFICATION_DIR;
  if (shots) await page.screenshot({ animations: "disabled", path: join(shots, "settings-light.png") });
  const nav = page.getByRole("navigation");
  await nav.getByText("访问控制").click();
  await page.getByRole("button", { name: "新建策略" }).click();
  await modal.getByText("租约、时间和中继").click();
  await modal.getByRole("checkbox", { name: "限定每周时段" }).check();
  await expect(modal.getByLabel("时区")).toHaveValue("Asia/Shanghai");
  await page.keyboard.press("Escape");
  await nav.getByText("边缘节点", { exact: true }).click();
  await page.getByRole("button", { name: "部署边缘节点" }).click();
  await expect(modal.getByText(/一次性边缘节点入网密钥，有效期为 300 秒/)).toBeVisible();
});

test("member tabs separate group settings and enrollment keys from pending devices", async ({ center, page }) => {
  await center.seed();
  await center.enroll(center.principal, "审批终端", true);
  await center.signIn(page);
  const nav = page.getByRole("navigation");
  await nav.getByText("团队与权限", { exact: true }).click();
  await expect(page.getByRole("tab")).toHaveText(["成员", "成员组", "角色", "令牌模板"]);
  await page.getByRole("tab", { name: "成员组" }).click();
  await page.getByRole("button", { name: "新建成员组" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("成员组名称").fill("质控组");
  await chooseOption(dialog, "入网方式", "人工审批");
  await dialog.getByRole("checkbox", { name: "研发网络" }).check();
  await dialog.getByRole("button", { name: "保存更改" }).click();
  const row = page.getByRole("row").filter({ hasText: "质控组" });
  await expect(row).toContainText("人工审批");
  await expect(row).toContainText("研发网络");
  await page.getByRole("navigation").getByRole("button", { name: "入网密钥", exact: true }).click();
  await expect(page.getByRole("button", { name: "新建成员组" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "签发入网密钥" })).toBeVisible();
  await expect(page.getByText("审批终端")).toHaveCount(0);
  await nav.getByText("设备").click();
  await page.getByRole("tab", { name: /待审批/ }).click();
  await expect(page.getByText("审批终端")).toBeVisible();
  await expect(page.getByText("质控组")).toHaveCount(0);
});

test("a Windows or Linux subnet router can publish a subnet and appear in DNS", async ({ center, page }) => {
  await center.seed();
  const inventory = await center.inventory();
  const laptop = inventory.devices.find(d => d.name === "笔记本")!;
  const gateway = inventory.devices.find(d => d.name === "北京 NAS")!;
  await center.scoped("PUT", `/devices/${gateway.id}/posture`, { tags: ["gateway"] });
  await center.signIn(page);
  const nav = page.getByRole("navigation");
  await nav.getByText("设备", { exact: true }).click();
  const row = page.getByRole("row").filter({ hasText: "笔记本" });
  await row.getByText("详情").click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("tab", { name: "配置与限速" }).click();
  const toggle = dialog.getByRole("switch", { name: "子网代理" });
  await expect(toggle).not.toBeChecked();
  await toggle.click();
  await expect(toggle).toBeChecked();
  expect((await center.inventory()).devices.find(d => d.id === laptop.id))
    .toMatchObject({ subnet_router: true, satellite: false });
  await page.keyboard.press("Escape");
  await expect(row).toContainText("子网代理");
  await nav.getByText("DNS", { exact: true }).click();
  await page.getByRole("button", { name: "添加 DNS 上游" }).click();
  await dialog.getByRole("combobox", { name: "添加网关" }).click();
  const options = dialog.getByRole("option");
  await expect(options).toHaveCount(gateway.os === "linux" ? 2 : 1);
  await expect(options.filter({ hasText: laptop.name })).toContainText("设备");
  if (gateway.os === "linux") await expect(options.filter({ hasText: gateway.name })).toContainText("边缘节点");
  await options.filter({ hasText: laptop.name }).click();
  await expect(dialog.getByRole("listitem")).toContainText("笔记本");
  await page.keyboard.press("Escape");
  await nav.getByText("设备").click();
  await row.getByText("详情").click();
  await dialog.getByRole("tab", { name: "配置与限速" }).click();
  await dialog.getByRole("button", { name: "子网路由" }).click();
  const editor = page.getByRole("dialog", { name: "新建网络服务" });
  await editor.getByLabel("服务名称").fill("办公子网");
  await expect(editor.getByRole("listitem")).toContainText("笔记本");
  if (gateway.os === "linux") {
    await editor.getByRole("combobox", { name: "添加网关" }).click();
    await expect(editor.getByRole("option").filter({ hasText: gateway.name })).toContainText("边缘节点");
    await page.keyboard.press("Escape");
  }
  await dialog.getByLabel("实际网段").fill("192.168.34.0/24");
  await dialog.getByRole("button", { name: "预览影响" }).click();
  await dialog.getByRole("button", { name: "确认提交" }).click();
  await expect.poll(async () => (await center.inventory()).resources.find(r => r.name === "办公子网"))
    .toMatchObject({ executors: [laptop.id], kind: "subnet" });
  await expect(dialog.getByText("网络服务已更新")).toBeVisible();
  await expect(dialog).toContainText("办公子网");
  await toggle.click();
  await expect(page.getByRole("alert")).toContainText("正在代理子网");
  await expect(dialog).toHaveCount(1);
  await expect(toggle).toBeChecked();
  await page.keyboard.press("Escape");
  await nav.getByRole("button", { name: "子网与出口" }).click();
  await expect(page).toHaveURL(/#\/routes$/);
  await page.getByRole("button", { name: "添加路由" }).click();
  await page.getByRole("menuitem", { name: "互联网出口" }).click();
  await expect(dialog.getByRole("checkbox", { name: /强制/ })).toBeVisible();
  await page.keyboard.press("Escape");
  const route = page.getByRole("row").filter({ hasText: "办公子网" });
  await expect(route).toContainText("192.168.34.0/24");
  await expect(route).toContainText("笔记本");
  await route.getByRole("button", { name: "删除 办公子网" }).click();
  await expect(page.getByRole("dialog", { name: "预览删除影响" })).toBeVisible();
  await page.keyboard.press("Escape");
  await route.getByRole("button", { name: "编辑" }).click();
  await expect(dialog.getByLabel("实际网段")).toHaveValue("192.168.34.0/24");
});

test("devices, networks, MagicDNS records and members paginate, combine filters and reset page on search", async ({ center, page }) => {
  await center.seed();
  const changes = [];
  for (let i = 0; i < 10; i++) {
    await center.scoped("POST", "/networks", {
      name: "分区网络" + i, pool: { cidr: `100.79.${i}.0/24`, group: i === 0 ? "设计组" : "" },
    });
    await center.scoped("POST", "/accounts", {
      role: "member", login: "分区员工" + i, password: center.password, groups: [i === 0 ? "设计组" : "运维组"],
    });
    if (i >= 6) continue;
    const device = await center.enroll(center.principal, "分区终端" + i);
    changes.push({ action: "put_rule", rule: {
      id: "分区策略" + i, network: center.network, subjects: {},
      target: { kind: "device", device_id: device.device, network: center.network, names: [`zone-${i}.mesh`] },
      services: [{ protocol: "tcp", port: 443 }],
    } });
  }
  await center.change(changes);
  await center.signIn(page);
  const nav = page.getByRole("navigation");
  const next = page.getByRole("button", { name: "下一页" }).first();
  const previous = page.getByRole("button", { name: "上一页" }).first();
  const rows = page.locator("table:visible").first().locator("tbody tr");
  async function paginate(total: number) {
    await expect(rows).toHaveCount(10);
    await expect(previous).toBeDisabled();
    await next.click();
    await expect(rows).toHaveCount(total - 10);
    await expect(next).toBeDisabled();
    await expect(previous).toBeEnabled();
  }
  await nav.getByText("设备", { exact: true }).click();
  await paginate(12);
  await page.getByRole("button", { name: "离线", exact: true }).click();
  await expect(previous).toBeDisabled();
  await chooseOption(page, "网络", "研发网络");
  await page.getByRole("button", { name: "筛选" }).click();
  await page.getByRole("combobox", { name: "协议" }).click();
  await expect(page.getByRole("option")).toHaveText(["全部协议", "UDP", "TCP"]);
  await page.getByRole("option", { name: "UDP" }).click();
  await page.getByRole("searchbox").fill("分区终端");
  await expect(rows).toHaveCount(6);
  await nav.getByRole("button", { name: "网络", exact: true }).click();
  await paginate(11);
  await chooseOption(page, "设备", "暂无设备");
  await chooseOption(page, "成员组", "设计组");
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText("100.79.0.0/24");
  await nav.getByText("DNS", { exact: true }).click();
  await page.getByText("MagicDNS · .mesh").click();
  await paginate(11);
  await page.getByRole("searchbox", { name: "查找设备、域名或策略" }).fill("分区策略");
  await expect(previous).toBeDisabled();
  await page.locator("details").filter({ hasText: "MagicDNS" }).getByRole("combobox", { name: "网络" }).click();
  await page.getByRole("option", { name: "研发网络", exact: true }).click();
  await expect(rows).toHaveCount(6);
  await expect(rows.first()).toContainText(".mesh");
  await expect(rows.first()).not.toContainText(`.${center.network}.mesh`);
  await nav.getByText("团队与权限", { exact: true }).click();
  await page.getByRole("tab", { name: "成员", exact: true }).click();
  await paginate(12);
  await chooseOption(page, "角色", "成员");
  await chooseOption(page, "成员组", "设计组");
  await chooseOption(page, "状态", "正常");
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText("分区员工0");
});

test("historical SVG series preserve missing edge node samples and support keyboard inspection", async ({ center, page }) => {
  await center.seed();
  const [device] = (await center.inventory()).devices;
  await center.scoped("PUT", `/devices/${device.id}/posture`, { tags: ["relay"] });
  // A new test center has only a live point. Exercise a 24-hour history with one missing interval.
  await page.route("**/telemetry?range=24h*", async route => {
    const response = await route.fetch();
    const history: Telemetry = await response.json();
    const end = history.fleet[0].ts_ms;
    const times = [24, 18, 12, 6, 0].map(hours => end - hours * 3600000);
    history.fleet = times.map((ts_ms, i) => ({
      ts_ms, p2p_peers: i, relay_peers: 5 - i, p2p_ratio: i / 5,
      relay_rx_bps: [0, 72000, 45000, 108000, 64000][i], relay_tx_bps: [8000, 18000, 0, 47000, 32000][i],
    }));
    history.satellites[device.id] = times.map((ts_ms, i) => ({
      ts_ms, online: i !== 2, latency_ms: i === 2 ? null : 12 + i, load_pct: i === 2 ? null : 10 * i,
    }));
    await route.fulfill({ response, json: history });
  });
  await center.signIn(page);
  await page.getByRole("navigation").getByText("总览").click();
  const chart = page.getByRole("img", { name: "连接趋势" });
  const series = chart.locator("g[stroke-width='1.5'] > path");
  await expect(series).toHaveCount(2);
  await expect(series.first()).toHaveAttribute("d", /^M.*L.*L.*L.*L/);
  const throughput = page.getByRole("img", { name: "中转吞吐量" });
  await expect(throughput.locator("path[stroke-dasharray='5 3']")).toHaveAttribute("d", /^M.*L.*L.*L.*L/);
  if (process.env.MESHTERN_VERIFICATION_DIR) {
    await page.mouse.move(0, 0);
    await page.screenshot({ animations: "disabled", path: join(process.env.MESHTERN_VERIFICATION_DIR, "dashboard-history.png") });
  }
  await chart.focus();
  await expect(chart.getByRole("tooltip")).toContainText("P2P 直连4");
  await chart.press("ArrowLeft");
  await expect(chart.getByRole("tooltip")).toContainText("P2P 直连3");
  await page.getByRole("navigation").getByRole("button", { name: "边缘节点", exact: true }).click();
  await page.getByRole("row").filter({ hasText: device.name }).click();
  const satellite = page.getByRole("img", { name: "延迟与负载" });
  await expect(satellite.locator("g[stroke-width='1.5'] > path").first()).toHaveAttribute("d", /^M.*L.*M.*L/);
  await satellite.focus();
  await expect(satellite.getByRole("tooltip")).toContainText("16 ms");
  await expect(satellite.getByRole("tooltip")).toContainText("40%");
  await satellite.press("ArrowLeft");
  await satellite.press("ArrowLeft");
  await expect(satellite.getByRole("tooltip")).toContainText("延迟—负载—");
});
