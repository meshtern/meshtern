import { expect, open, test } from "nsh/test";
import type { Active, Command, Service, Status } from "./src/service";

const items = [
  ["北京 NAS", "nas.bj.mesh", 445, 12],
  ["代码仓库", "git.dev.mesh", 443, 18],
  ["测试主机", "lab.dev.mesh", 22, 43],
  ["报销系统", "pay.corp.mesh", 443, 26],
] as const;

const resources: Service[] = items.map(([name, dns, port, latency], i) => ({
  id: String(i), name, names: [dns], kind: "device",
  address: "100.78.4." + (30 + i) + "/32",
  services: [{ protocol: "tcp", port, last: null }],
  path: i === 2 ? "relay" : "direct", transport: i === 2 ? "wss" : "udp", latency_ms: latency,
  reachable: true, active: true, mandatory: false,
}));

const active: Active = {
  state: "active", tenant: "a", organization: "星云科技", login: "林晨", owner: "lin", device: "desktop",
  connected: true, control_online: true, auto_connect: true, network_name: "研发网络",
  exit_control: "choose", selected_exit: null, exit_status: "local", managed_unavailable: false, sign_out_locked: false,
  dns_available: true, error: null, services: resources,
  networks: [{ id: "network", address: "100.78.4.12", online: true, revision: 2, sequence: 1, confirmation_age_ms: 1000 }],
};

const endpoint = "POST http://127.0.0.1:49116/local/v1";
const screen = { platform: "windows", width: 600, height: 660 } as const;

test("employee login, connection, filtering and account isolation", async () => {
  let state: Status = { state: "signed_out" };
  const app = await open("./tests/Client.tsx", {
    ...screen,
    storage: { theme: "light" },
    network: { [endpoint](request) {
      const command: Command = JSON.parse(request.body!);
      switch (command.action) {
        case "sign_in":
          state = { state: "choose", organization: "星云科技", login: command.login,
            networks: [{ id: "network", name: "研发网络" }] };
          break;
        case "join":
        case "connect": state = active; break;
        case "disconnect": state = { ...active, connected: false }; break;
        case "diagnose": return { body: { status: "resource_unavailable", connected: true, control_online: true,
          delivered: 5, denied: 2, retired: 1, queue_drops: 0, session_count: 2, links: 1, credential: "secret" } };
        case "sign_out": state = { state: "signed_out" }; break;
      }
      return { body: state };
    } },
  });
  await app.waitFor("登录组织");
  await app.keyboard.press("Tab");
  expect(app.texts().includes("组织 ID")).toBe(false);
  await app.type("id:账号", "lin");
  await app.type("id:密码", "example");
  await app.press("label:登录");
  await app.waitFor("选择网络");
  await app.press("加入");
  await app.waitFor("已连接");
  await app.press("断开连接");
  await app.waitFor("未连接");
  await app.press("连接");
  await app.waitFor("已连接");
  await app.type("id:search", "nas");
  expect(app.texts()).not.toContain("代码仓库");
  await app.press("北京 NAS");
  await app.press("运行诊断");
  await app.waitFor("路径可用，目标服务未响应");
  await app.press("复制脱敏报告");
  expect(app.clipboard()).toContain("resource_unavailable");
  expect(app.clipboard()).not.toContain("secret");
  await app.press("label:返回");
  await app.press("设置");
  await app.press("退出账号");
  await app.waitFor("登录组织");
  expect(app.texts()).not.toContain("北京 NAS");
  expect(app.texts()).not.toContain("林晨");
});

test("locked exits cannot be changed and hidden controls are absent", async () => {
  for (const exit_control of ["hidden", "locked"] as const) {
    const app = await open("./tests/Client.tsx", {
      ...screen,
      colorScheme: "dark",
      fontScale: 1.15,
      reducedMotion: true,
      network: { [endpoint]: { body: { ...active, exit_control } } },
    });
    await app.waitFor("已连接");
    expect(app.count("label:切换出口")).toBe(0);
    expect(app.texts().includes("互联网出口")).toBe(exit_control === "locked");
    expect(app.requests().every(request => JSON.parse(request.body!).action === "status")).toBe(true);
    app.dispose();
  }
});

test("zoom keeps actions separate and the resource list scrollable", async () => {
  for (const uiScale of [1, 1.25, 1.5, 2]) {
    const app = await open("./tests/Client.tsx", {
      ...screen, uiScale, storage: { language: "en" },
      network: { [endpoint]: { body: active } },
    });
    await app.waitFor("Connected");
    const state = app.layout("Connected")!;
    const address = app.layout("100.78.4.12")!;
    const first = app.layout("北京 NAS")!;
    expect(state.x + state.width).toBeLessThan(app.layout("Disconnect")!.x);
    expect(address.x + address.width).toBeLessThanOrEqual(app.layout("label:Copy address")!.x);
    expect(first.y + first.height).toBeLessThanOrEqual(app.layout("label:Settings")!.y);
    if (uiScale >= 1.5) await app.scroll("id:resources", 540);
    await app.press("报销系统");
    await app.waitFor("Run diagnostics");
    app.dispose();
  }
});

test("a revoked device offers reauthentication at high zoom", async () => {
  for (const colorScheme of ["light", "dark"] as const) {
    let state: Status = { ...active, control_online: false, error: "device_revoked", networks: [], services: [] };
    const app = await open("./tests/Client.tsx", {
      ...screen, colorScheme, uiScale: 2, storage: { language: "en" },
      network: { [endpoint](request) {
        if (JSON.parse(request.body!).action === "sign_out") state = { state: "signed_out" };
        return { body: state };
      } },
    });
    await app.waitFor("Revoked");
    const label = app.layout("Revoked")!;
    expect(label.x + label.width).toBeLessThan(app.layout("Sign in again")!.x);
    expect(app.texts().includes("Internet exit")).toBe(false);
    await app.press("Sign in again");
    await app.waitFor("Sign in to your organization");
    app.dispose();
  }
});

test("a managed device keeps protection after revocation", async () => {
  const revoked: Status = { ...active, sign_out_locked: true, error: "device_revoked", services: [], networks: [] };
  const app = await open("./tests/Client.tsx", {
    ...screen, uiScale: 2, storage: { language: "en" }, network: { [endpoint]: { body: revoked } },
  });
  await app.waitFor("Revoked");
  expect(app.texts().includes("Sign in again")).toBe(false);
  expect(app.texts().some(text => text.includes("Contact your administrator"))).toBe(true);
  app.dispose();
});

test("cancelling single sign-on returns to the password form", async () => {
  const app = await open("./tests/Client.tsx", {
    ...screen, storage: { language: "en" },
    network: { [endpoint](request) {
      const command: Command = JSON.parse(request.body!);
      if (command.action === "start_sso") return { body: { state: "sso", url: "https://sso.example.org/" } };
      return { body: { state: "signed_out" } };
    } },
  });
  await app.waitFor("Sign in to your organization");
  expect(app.texts().includes("Organization ID")).toBe(false);
  await app.press("Use single sign-on");
  await app.waitFor("Complete sign-in");
  await app.press("Cancel");
  await app.waitFor("Sign in to your organization");
  expect(app.requests().some(r => JSON.parse(r.body!).action === "sign_out")).toBe(true);
  app.dispose();
});

test("a stopped agent can reconnect without signing out", async () => {
  const app = await open("./tests/Client.tsx", {
    ...screen, storage: { language: "en" },
    network: { [endpoint](request) {
      if (JSON.parse(request.body!).action === "connect") return { body: active };
      return { status: 503 };
    } },
  });
  await app.waitFor("Reconnect");
  expect(app.texts().includes("Sign out")).toBe(false);
  await app.press("Reconnect");
  await app.waitFor("Connected");
  expect(app.requests().some(r => JSON.parse(r.body!).action === "sign_out")).toBe(false);
  app.dispose();
});

test("closing the window preserves live service state", async () => {
  const app = await open("./tests/Client.tsx", {
    ...screen, network: { [endpoint]: { body: active } },
  });
  await app.waitFor("已连接");
  await app.window("main").pressClose();
  expect(app.window("main").state()?.visible).toBe(false);
  expect(app.windowIds()).toContain("main");
  expect(app.requests().every(request => JSON.parse(request.body!).action === "status")).toBe(true);
});

test("appearance and language change without losing the active account", async () => {
  const app = await open("./tests/Client.tsx", {
    ...screen, network: { [endpoint]: { body: active } },
  });
  await app.waitFor("已连接");
  await app.press("设置");
  await app.press("English");
  await app.press("Dark");
  await app.press("label:Back");
  await app.waitFor("Connected");
  expect(app.texts()).toContain("北京 NAS");
  expect(app.texts()).toContain("Relay");
});
