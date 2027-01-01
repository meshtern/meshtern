import { expect, open, test } from "nsh/test";
import { createModel } from "../src/lib/model";
import type { Active, Command, Diagnostic, Service, SignedOut, Status } from "../src/lib/service";

const items = [
  ["北京 NAS", "nas.bj.mesh", 445, 12],
  ["代码仓库", "git.dev.mesh", 443, 18],
  ["测试主机", "lab.dev.mesh", 22, 43],
  ["报销系统", "pay.corp.mesh", 443, 26],
] as const;

const devices: Service[] = items.map(([name, dns, port, latency], i) => ({
  id: String(i), name, names: [dns], kind: "device",
  address: "100.78.4." + (30 + i) + "/32",
  services: [{ protocol: "tcp", port, last: null }],
  path: i === 2 ? "relay" : "direct", transport: i === 2 ? "wss" : "udp", latency_ms: latency,
  same_owner: i === 0, relay_name: i === 2 ? "北京" : null,
  direct_kind: i === 0 ? "lan" : i === 1 ? "public" : null,
  reachable: true, active: true, mandatory: false,
}));

const active: Active = {
  state: "active", tenant: "a", organization: "星云科技", login: "林晨", owner: "lin", device: "desktop",
  connected: true, control_online: true, auto_connect: true, network_name: "研发网络",
  network_id: "network", available_networks: [{ id: "network", name: "研发网络" }],
  exit_control: "choose", selected_exit: null, exit_status: "local", managed_unavailable: false, sign_out_locked: false,
  dns_available: true, error: null, denied: 0, services: devices,
  networks: [{ id: "network", address: "100.78.4.12", online: true, revision: 2, sequence: 1, confirmation_age_ms: 1000 }],
};

const signedOut = { configured: true, state: "signed_out", server: "https://vpn.example", grpc: "https://control.example" } as const;
const endpoint = "POST http://127.0.0.1:49116/local/v1";
const screen = { platform: "windows", width: 600, height: 660 } as const;
const canonical = "54da2ad0-ccab-43f0-93aa-bacd0c0b1234.89ab1234-fac0-4acc-8043-111122223333.mesh";

const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="180" height="56" viewBox="0 0 180 56">
<rect width="180" height="56" rx="6" fill="#f4f7fb"/>
<path d="M0 15 Q90 56 180 15 M0 42 Q90 0 180 42" fill="none" stroke="#95afcd" stroke-width="2"/>
<text x="90" y="38" transform="rotate(3 90 28)" text-anchor="middle" font-family="monospace" font-size="26" font-weight="bold" fill="#142641">39 + 7 = ?</text>
</svg>`;

test("first run requests only a server before password or captcha", async () => {
  const app = await open("./Client.tsx", {
    ...screen, storage: { language: "en" },
    network: { [endpoint](request) {
      const command: Command = JSON.parse(request.body!);
      if (command.action === "configure_server") return { body: signedOut };
      expect(command.action).toBe("status");
      return { body: { state: "signed_out", server: null, grpc: null, configured: false } };
    } },
  });
  await app.waitFor("Save and connect");
  expect(app.texts()).not.toContain("Password");
  await app.type("id:HTTPS URL or MeshTern link", signedOut.server);
  await app.press("Save and connect");
  await app.waitFor("Password");
  expect(app.texts()).not.toContain("6-digit authenticator code");
  app.dispose();
});

test("first run submits service-suggested endpoints before asking for credentials", async () => {
  const app = await open("./Client.tsx", {
    ...screen, storage: { language: "en" },
    network: { [endpoint](request) {
      const command: Command = JSON.parse(request.body!);
      if (command.action === "configure_server") {
        expect(command).toEqual({ action: "configure_server", server: signedOut.server, grpc: signedOut.grpc });
        return { body: signedOut };
      }
      expect(command.action).toBe("status");
      return { body: { ...signedOut, configured: false } };
    } },
  });
  await app.waitFor("Save and connect");
  expect(app.texts()).not.toContain("Password");
  await app.press("Save and connect");
  await app.waitFor("Password");
  app.dispose();
});

test("editing the suggested server drops the hidden gRPC override", async () => {
  for (const server of [
    "https://new.example",
    "meshtern://connect?server=https://new.example&grpc=https://new-control.example",
  ]) {
    const app = await open("./Client.tsx", {
      ...screen, storage: { language: "en" },
      network: { [endpoint](request) {
        const command: Command = JSON.parse(request.body!);
        if (command.action === "configure_server") {
          expect(command).toEqual({ action: "configure_server", server });
          return { body: signedOut };
        }
        expect(command.action).toBe("status");
        return { body: { ...signedOut, configured: false } };
      } },
    });
    await app.waitFor("Save and connect");
    await app.clear("id:HTTPS URL or MeshTern link");
    await app.type("id:HTTPS URL or MeshTern link", server);
    await app.press("Save and connect");
    await app.waitFor("Password");
    app.dispose();
  }
});

test("server settings discover a new origin without carrying credentials across servers", async () => {
  const server = signedOut.server + ":8443";
  let state: SignedOut = signedOut;
  const app = await open("./Client.tsx", {
    ...screen, storage: { language: "en" },
    network: { [endpoint](request) {
      const command: Command = JSON.parse(request.body!);
      if (command.action === "configure_server") {
        expect(command).toEqual({ action: "configure_server", server });
        state = { ...signedOut, server, organization: "Acme", captcha_required: true };
      }
      if (command.action === "fetch_captcha" && state.server === server) {
        return { body: { state: "captcha", id: "new", svg, invalid: false } };
      }
      return { body: state };
    } },
  });
  await app.waitFor("Server settings");
  await app.type("id:Account", "lin");
  await app.type("id:Password", "example");
  await app.press("Server settings");
  expect(app.texts()).not.toContain("Control gRPC URL (optional)");
  await app.press("Advanced options");
  await app.waitFor("Control gRPC URL (optional)");
  await app.press("Hide advanced options");
  await app.type("id:HTTPS URL or MeshTern link", ":8443");
  await app.press("Save and connect");
  await app.waitFor("Captcha answer");
  expect(app.texts()).toContain(server);
  expect(app.texts()).not.toContain("lin");
  app.dispose();
});

test("always-on captcha refresh and two-step MFA lead to network selection", async () => {
  for (const colorScheme of ["light", "dark"] as const) {
    let images = 0;
    const app = await open("./Client.tsx", {
      ...screen, colorScheme, storage: { language: "en" },
      network: { [endpoint](request) {
        const command: Command = JSON.parse(request.body!);
        if (command.action === "fetch_captcha") {
          images++;
          return { body: { state: "captcha", id: String(images), svg, invalid: false } };
        }
        if (command.action === "sign_in") {
          expect(command.login).toBe("lin");
          expect(command.password).toBe("example");
          expect(command.captcha_id).toBe("2");
          expect(command.captcha_answer).toBe("46");
          return { body: { state: "mfa" } };
        }
        if (command.action === "login_mfa") {
          expect(command).toEqual({ action: "login_mfa", code: "012345" });
          return { body: { state: "choose", organization: "Acme", login: "lin", networks: [] } };
        }
        return { body: signedOut };
      } },
    });
    await app.waitFor("Captcha answer");
    expect(app.layout("label:Math captcha")!.width).toBe(180);
    await app.type("id:Account", "lin");
    await app.type("id:Password", "example");
    await app.type("id:Captcha answer", "1");
    await app.press("Refresh");
    await app.waitUntil(() => images === 2);
    await app.type("id:Captcha answer", "46");
    await app.press("label:Sign in");
    await app.waitFor("6-digit authenticator code");
    expect(app.texts()).not.toContain("Password");
    await app.type("id:6-digit authenticator code", "012345");
    await app.press("label:Sign in");
    await app.waitFor("Choose a network");
    app.dispose();
  }
});

test("a captcha requested after sign-in retains the account without exposing the authenticator field", async () => {
  const app = await open("./Client.tsx", {
    ...screen, storage: { language: "en" },
    network: { [endpoint](request) {
      const command: Command = JSON.parse(request.body!);
      if (command.action !== "sign_in") return { body: signedOut };
      if (!command.captcha_id) return { body: { state: "captcha", id: "first", svg, invalid: false } };
      if (command.captcha_id === "first") return { body: { state: "captcha", id: "new", svg, invalid: true } };
      expect(command.login).toBe("lin");
      expect(command.password).toBe("example");
      expect(command.captcha_answer).toBe("46");
      expect("code" in command).toBe(false);
      return { body: active };
    } },
  });
  await app.waitFor("Sign in to your organization");
  expect(app.texts()).not.toContain("Captcha answer");
  await app.type("id:Account", "lin");
  await app.type("id:Password", "example");
  await app.press("label:Sign in");
  await app.waitFor("Captcha answer");
  await app.type("id:Captcha answer", "1");
  await app.press("label:Sign in");
  await app.waitFor("The captcha was incorrect or expired. Try the new image.");
  await app.type("id:Captcha answer", "46");
  expect(app.texts()).not.toContain("Authenticator code (if enabled)");
  await app.press("label:Sign in");
  await app.waitFor("Connected");
});

test("employee login, connection, filtering and account isolation", async () => {
  let state: Status = signedOut;
  const app = await open("./Client.tsx", {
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
        case "sign_out": state = signedOut; break;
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
  await app.press("label:复制 IP 或网段");
  expect(app.clipboard()).toBe("100.78.4.30");
  await app.press("label:复制内网域名");
  expect(app.clipboard()).toBe("nas.bj.mesh");
  expect(app.value("id:search")).toBe("nas");
  await app.press("北京 NAS");
  await app.press("运行诊断");
  await app.waitFor("路径可用，目标服务未响应");
  await app.press("复制诊断信息");
  expect(app.clipboard()).toContain("resource_unavailable");
  expect(app.clipboard()).not.toContain("secret");
  await app.press("label:返回");
  await app.press("设置");
  await app.press("退出账号");
  await app.waitFor("登录组织");
  expect(app.texts()).not.toContain("北京 NAS");
  expect(app.texts()).not.toContain("林晨");
});

test("the network picker explains a single network and a missing list without sending a command", async () => {
  for (const language of ["zh", "en"]) {
    const english = language === "en";
    const picker = english ? "label:Switch network" : "label:切换网络";
    const single = english ? "No other networks available." : "暂无其他可切换的网络。";
    const unavailable = english ? "Network list unavailable. Try again later." : "暂时无法获取网络列表，请稍后再试。";
    let state = active;
    const app = await open("./Client.tsx", {
      ...screen, clock: {}, storage: { language }, uiScale: english ? 2 : 1, colorScheme: english ? "dark" : "light",
      network: { [endpoint]: () => ({ body: state }) },
    });
    await app.waitFor(picker);
    expect(app.accessibility(picker)?.value).toBe(active.network_name);
    expect(app.texts()).not.toContain(single);
    await app.keyboard.press("tab");
    await app.keyboard.press("enter");
    await app.waitFor(single);
    await app.keyboard.press("escape");
    expect(app.texts()).not.toContain(single);
    state = { ...active, network_name: "", available_networks: [] };
    await app.clock!.fastForward(2500);
    expect(app.accessibility(picker)?.value).toBe(english ? "Switch network" : "切换网络");
    await app.press(picker);
    await app.waitFor(unavailable);
    expect(app.texts()).not.toContain(single);
    expect(app.requests().every(request => JSON.parse(request.body!).action === "status")).toBe(true);
    app.dispose();
  }
});

test("an open picker cannot carry a choice across an account change", async () => {
  let state = { ...active, available_networks: [...active.available_networks, { id: "office", name: "Office" }] };
  const app = await open("./Client.tsx", {
    ...screen, clock: {}, storage: { language: "en" },
    network: { [endpoint]: () => ({ body: state }) },
  });
  await app.waitFor("Connected");
  await app.type("id:search", "nas");
  await app.press("label:Switch network");
  await app.waitFor("Office");
  state = { ...state, owner: "other", login: "Other account" };
  await app.clock!.fastForward(2500);
  await app.waitFor(state.login);
  expect(app.accessibility("label:Switch network")?.expanded).toBe(false);
  expect(app.texts()).not.toContain("Office");
  expect(app.value("id:search")).toBe("");
  expect(app.requests().every(request => JSON.parse(request.body!).action === "status")).toBe(true);
  app.dispose();
});

test("a delayed network selection must still be authorized by the latest active account", async () => {
  const office = { id: "office", name: "Office" };
  const available = { ...active, available_networks: [...active.available_networks, office] };
  const commands: Command[] = [];
  const model = createModel(async command => {
    commands.push(command);
    return active;
  });
  const select = (network: string) => model.send({ action: "switch_network", network });
  model.status.set(available);
  for (const id of ["", active.network_id, "unknown"]) await select(id);
  for (const status of [active, { ...available, sign_out_locked: true }, { ...available, control_online: false },
      { ...available, error: "device_revoked" }, signedOut]) {
    model.status.set(status);
    await select(office.id);
  }
  expect(commands).toEqual([]);
  model.status.set(available);
  await select(office.id);
  expect(commands).toEqual([{ action: "switch_network", network: office.id }]);
  model.dispose();
});

test("switching networks keeps the account and clears the previous device search", async () => {
  const available_networks = [...active.available_networks, { id: "office", name: "办公网络" }];
  let state = { ...active, available_networks };
  const app = await open("./Client.tsx", {
    ...screen, network: { [endpoint](request) {
      const command: Command = JSON.parse(request.body!);
      if (command.action === "switch_network") {
        expect(command.network).toBe("office");
        state = { ...state, network_id: command.network, network_name: "办公网络",
          networks: [{ ...active.networks[0], id: "office", address: "10.2.0.1" }] };
      }
      return { body: state };
    } },
  });
  await app.waitFor("研发网络");
  for (const text of ["我的设备", "其他设备", "测试主机"]) expect(app.texts()).toContain(text);
  await app.type("id:search", "nas");
  await app.press("label:切换网络");
  expect(app.count(active.network_name)).toBe(1);
  await app.press("办公网络");
  await app.waitFor("10.2.0.1");
  expect(app.texts("label:切换网络")).toContain("办公网络");
  expect(app.requests().map(request => JSON.parse(request.body!)).filter(command => command.action !== "status"))
    .toEqual([{ action: "switch_network", network: "office" }]);
  expect(app.value("id:search")).toBe("");
  expect(app.texts()).toContain("代码仓库");
  expect(app.texts()).toContain(active.login);
  await app.press("北京 NAS");
  await app.waitFor("局域网直连 · UDP");
  expect(app.texts()).toContain("TCP 445");
  expect(app.texts()).toContain("12 ms");
  app.dispose();
});

test("home follows the current connection and keeps historic counters and technical details out of view", async () => {
  let state: Active = { ...active, connected: false, control_online: false, networks: [],
    services: [], denied: 21, error: "control_unavailable" };
  const app = await open("./Client.tsx", {
    ...screen, clock: {}, storage: { language: "en" },
    network: { [endpoint]: () => ({ body: state }) },
  });
  await app.waitFor("Disconnected");
  expect(app.texts().join("")).not.toContain("Cannot reach");
  expect(app.texts()).not.toContain("Sync pending");
  expect(app.count("id:search")).toBe(0);
  state = { ...state, connected: true, error: null };
  await app.clock!.fastForward(2500);
  await app.waitFor("Connecting…");
  expect(app.texts().join("")).not.toContain("Cannot reach");
  state = { ...active, services: [] };
  await app.clock!.fastForward(2500);
  await app.waitFor("No devices or subnet routes authorized. Ask your administrator for access.");
  expect(app.count("id:search")).toBe(0);
  state = { ...active, denied: 21 };
  await app.clock!.fastForward(2500);
  await app.waitFor("北京 NAS");
  expect(app.texts()).toContain("Connected");
  expect(app.count("id:search")).toBe(1);
  expect(app.texts()).toContain(active.network_name);
  expect(app.texts()).toContain(active.networks[0].address);
  expect(app.texts()).not.toContain("Internet exit");
  for (const text of ["Via edge", "WSS", "UDP", "TCP", "445", " ms", "denied", "latency"]) {
    expect(app.texts().join(" ")).not.toContain(text);
  }
  state = { ...state, networks: [{ ...active.networks[0], online: false }, { ...active.networks[0], id: "other" }] };
  await app.clock!.fastForward(2500);
  await app.waitFor("Reconnecting…");
  expect(app.texts()).not.toContain("Connected");
  state = { ...state, control_online: false, error: "control_unavailable" };
  await app.clock!.fastForward(2500);
  await app.waitFor("Cannot reach the control server. Check your network and server address.");
  expect(app.texts()).toContain("Reconnecting…");
  state = { ...state, error: "device_disabled" };
  await app.clock!.fastForward(2500);
  await app.waitFor("This device is disabled. Contact your administrator.");
  expect(app.texts()).toContain("Connection error");
  state = { ...state, error: "unexpected_engine_code" };
  await app.clock!.fastForward(2500);
  await app.waitFor("Reconnect or run diagnostics to check the connection.");
  expect(app.texts().join("")).not.toContain(state.error);
  state = active;
  await app.clock!.fastForward(2500);
  await app.waitFor("Connected");
  expect(app.texts()).not.toContain("Connection error");
  app.dispose();
});

test("a display name change updates the open device without changing its DNS, IP or grants", async () => {
  const device = devices[2];
  let state = { ...active, services: [device] };
  const app = await open("./Client.tsx", {
    ...screen, clock: {}, storage: { language: "en", theme: "dark" },
    network: { [endpoint]: () => ({ body: state }) },
  });
  await app.waitFor(device.name);
  await app.press("label:" + device.name);
  await app.waitFor("Via edge node 北京 · WSS");
  expect(app.texts()).toContain("43 ms");
  const name = "研发工作站";
  state = { ...state, services: [{ ...device, name, latency_ms: 0 }] };
  await app.clock!.fastForward(2500);
  await app.waitFor(name);
  for (const text of ["0 ms", device.address, device.names[0], "TCP 22"]) expect(app.texts()).toContain(text);
  expect(app.texts()).not.toContain(device.name);
  await app.press("label:Back");
  await app.type("id:search", name);
  expect(app.count("label:" + name)).toBe(1);
  await app.press("label:Copy internal domain");
  expect(app.clipboard()).toBe(device.names[0]);
  app.dispose();
});

test("only authorized devices and subnet routes appear in their own groups", async () => {
  const services: Service[] = [
    { ...devices[1], kind: "subnet", name: "Lab", names: [], address: "10.0.0.0/8" },
    { ...devices[2], same_owner: undefined, relay_name: undefined },
    { ...devices[3], kind: "dns", name: "Resolver" },
    { ...devices[3], kind: "exit", name: "Gateway" },
    devices[0],
  ];
  const app = await open("./Client.tsx", {
    ...screen, storage: { language: "en" },
    network: { [endpoint]: { body: { ...active, services } } },
  });
  await app.waitFor("My devices");
  const labels = ["My devices", "北京 NAS", "Other devices", "测试主机", "Subnet routes", "Lab"];
  expect(app.texts().filter(text => labels.includes(text))).toEqual(labels);
  expect(app.texts()).not.toContain("Relay · WSS");
  expect(app.texts()).not.toContain("Resolver");
  expect(app.texts().filter(text => text === "Gateway")).toEqual(["Gateway"]);
  await app.type("id:search", "10.0.0.0");
  expect(app.texts()).not.toContain("My devices");
  expect(app.texts()).not.toContain("Other devices");
  await app.press("label:Copy IP or subnet");
  expect(app.clipboard()).toBe("10.0.0.0/8");
  app.dispose();
});

test("DNS actions hide canonical names and fit long searchable aliases at high zoom", async () => {
  const alias = "production-line-controller-building-north-110.production.example.mesh";
  const services = [
    { ...devices[0], names: [canonical, "plc110.mesh", "plc110.mesh", alias] },
    { ...devices[1], names: [canonical.toUpperCase()] },
  ];
  for (const uiScale of [1, 2]) {
    const app = await open("./Client.tsx", {
      ...screen, uiScale, storage: { language: "en" },
      network: { [endpoint]: { body: { ...active, services } } },
    });
    await app.waitFor("plc110.mesh");
    expect(app.texts().join("").toLowerCase()).not.toContain(canonical);
    await app.type("id:search", "PLC110.mesh");
    expect(app.texts()).not.toContain(devices[1].name);
    await app.press("label:Copy internal domain");
    expect(app.clipboard()).toBe("plc110.mesh");
    await app.clear("id:search");
    await app.type("id:search", "north-110");
    await app.press(devices[0].name);
    await app.waitFor("DNS");
    expect(JSON.stringify(app.accessibility()).toLowerCase()).not.toContain(canonical);
    const bounds = app.layout("label:Run diagnostics")!;
    for (const name of ["plc110.mesh", alias]) {
      const button = "label:Copy " + name;
      expect(app.count(button)).toBe(1);
      const text = app.layout(name)!;
      const action = app.layout(button)!;
      expect(text.x + text.width).toBeLessThanOrEqual(action.x);
      expect(action.x + action.width).toBeLessThanOrEqual(bounds.x + bounds.width);
      await app.press(button);
      expect(app.clipboard()).toBe(name);
    }
    await app.press("label:Back");
    await app.clear("id:search");
    await app.type("id:search", "100.78.4.31");
    expect(app.texts()).toContain("100.78.4.31");
    expect(app.count("label:Copy internal domain")).toBe(0);
    await app.press(devices[1].name);
    await app.waitFor("Run diagnostics");
    expect(app.texts()).not.toContain("DNS");
    expect(JSON.stringify(app.accessibility()).toLowerCase()).not.toContain(canonical);
    app.dispose();
  }
});

test("layered diagnostics show measured paths, explain failures and accept older replies", async () => {
  const legacy: Diagnostic = {
    status: "path_ready", control_online: true, connected: true, error: null,
    delivered: 3, denied: 2, retired: 1, queue_drops: 0, session_count: 2, links: 1,
  };
  const result: Diagnostic = {
    ...legacy, status: "resource_unavailable", dns_available: true,
    checks: [
      { id: "control", status: "ok", code: "online", latency_ms: 0 },
      { id: "tunnel", status: "ok", code: "connected", latency_ms: 27 },
      { id: "dns", status: "ok", code: "resolved" },
      { id: "target", status: "fail", code: "port_unreachable" },
    ],
    netcheck: {
      addresses: ["100.78.4.12"], observed_endpoint: "203.0.113.4:18901", local_transports: ["udp", "wss"],
      relays: [{ id: "edge", name: "Tokyo", reachable: true, transport: "wss", latency_ms: 24 }],
    },
    dns_probe: { listen: "127.0.0.1:53", query: "plc110.mesh", resolved: ["100.78.4.30"], latency_ms: 1, ok: true },
    target_probe: {
      name: devices[0].name, address: devices[0].address, path: "relay", relay_name: "Tokyo",
      direct_kind: null, transport: "wss", tunnel_rtt_ms: 27, local_transports: ["wss"], peer_transports: ["wss"],
      tcp_probe: { port: 445, reachable: false, latency_ms: 1200 }, reason: "port_unreachable",
    },
  };
  let reply = result;
  const app = await open("./Client.tsx", {
    ...screen, storage: { language: "en" },
    network: { [endpoint](request) {
      const command: Command = JSON.parse(request.body!);
      return { body: command.action === "diagnose" ? reply : active };
    } },
  });
  await app.waitFor(devices[0].name);
  await app.press(devices[0].name);
  await app.press("Run diagnostics");
  await app.waitFor("Control server");
  for (const line of [
    "Passed · 0 ms", "Local tunnel and NAT", "Passed · 27 ms", "Public endpoint · 203.0.113.4:18901",
    "Local protocols · UDP, WSS", "Via edge node Tokyo · WSS · Reachable · 24 ms",
    "Local DNS", "plc110.mesh → 100.78.4.30 · 1 ms", "Destination", "Failed",
    "Via edge node Tokyo · WSS · 27 ms", "TCP 445 · Unavailable · 1200 ms",
    "Check that the service is listening and its firewall allows this port.",
  ]) expect(app.texts()).toContain(line);
  expect(app.texts()).not.toContain("Policy denied 2 packets.");
  expect(app.texts()).not.toContain("Active links");
  await app.press("label:Show detailed counters");
  expect(app.storage()["details/a/lin/desktop"]).toBe("show");
  for (const line of ["Active links", "Sessions", "Delivered packets", "Total packets denied", "Queue drops"]) {
    expect(app.texts()).toContain(line);
  }
  await app.press("Copy diagnostics");
  const report = JSON.parse(app.clipboard()!);
  expect(report.checks[1]).toEqual({ id: "tunnel", status: "ok", code: "connected" });
  expect(report.delivered).toBe(3);
  expect(report.netcheck).toBeUndefined();
  expect(report.dns_probe).toBeUndefined();
  expect(report.target_probe).toBeUndefined();
  for (const privateDetail of ["203.0.113.4", "plc110.mesh", "Tokyo", devices[0].address]) {
    expect(app.clipboard()).not.toContain(privateDetail);
  }
  reply = {
    ...result, status: "no_common_transport",
    dns_probe: { ...result.dns_probe!, query: canonical },
    target_probe: { ...result.target_probe!, path: "unavailable", transport: null, tunnel_rtt_ms: null,
      peer_transports: ["tcp"], reason: "no_common_transport", tcp_probe: null },
  };
  await app.press("Run diagnostics");
  await app.waitFor("No tunnel protocol is allowed by both nodes.");
  expect(app.texts()).toContain("Local protocols · WSS");
  expect(app.texts()).toContain("Peer protocols · TCP");
  expect(app.texts()).toContain("Ask your administrator to enable a common tunnel protocol on both devices.");
  expect(app.texts().join("")).not.toContain(canonical);
  await app.press("Copy diagnostics");
  expect(app.clipboard()).not.toContain(canonical);
  reply = {
    ...legacy, status: "not_authorized", connected: false, dns_available: true,
    checks: [
      { id: "tunnel", status: "fail", code: "disconnected" },
      { id: "dns", status: "warn", code: "no_query" },
      { id: "target", status: "fail", code: "disconnected" },
    ],
    dns_probe: { listen: "127.0.0.1:53", query: null, resolved: [], latency_ms: null, ok: false },
  };
  await app.press("Run diagnostics");
  await app.waitFor("This device is disconnected. Connect to the network and retry.");
  expect(app.texts()).toContain("Warning");
  expect(app.texts()).toContain("No DNS query was run. Check that a private domain is available.");
  expect(app.texts()).not.toContain("Check the local DNS settings and reconnect to retry the query.");
  expect(app.texts()).not.toContain("Access denied");
  reply = legacy;
  await app.press("Run diagnostics");
  await app.waitFor("Path ready, application untested");
  for (const line of ["Online", "Device", "On"]) expect(app.texts()).toContain(line);
  expect(app.texts()).not.toContain("Local DNS");
  expect(app.texts()).not.toContain("Peer protocols · TCP");
  app.dispose();
});

test("one target retains every grant when searching by port, range or alias", async () => {
  const device = devices[0];
  const services: Service[] = [
    { ...device, services: [{ protocol: "tcp", port: 22, last: null }] },
    { ...device, names: ["files.mesh"], services: [
      { protocol: "tcp", port: 443, last: null }, { protocol: "udp", port: 53, last: null },
    ] },
    { ...device, services: [{ protocol: "tcp", port: 8080, last: 8085 }] },
  ];
  const app = await open("./Client.tsx", {
    ...screen, storage: { language: "en", theme: "light" },
    network: { [endpoint]: { body: { ...active, services } } },
  });
  await app.waitFor(device.name);
  expect(app.count("label:" + device.name)).toBe(1);
  for (const query of ["22", "TCP 443", "udp 53", "files.mesh", "8082"]) {
    await app.clear("id:search");
    await app.type("id:search", query);
    expect(app.texts()).not.toContain("TCP 22, 443 · UDP 53 +1");
    expect(app.count("label:" + device.name)).toBe(1);
  }
  await app.press(device.name);
  await app.waitFor("Allowed services");
  for (const label of ["TCP 22", "TCP 443", "UDP 53", "TCP 8080–8085"]) expect(app.texts()).toContain(label);
  app.dispose();
});

test("ICMP type zero and the complete range have separate details and one resource diagnostic", async () => {
  const device = devices[2];
  const services = [null, 255].map(last => ({ ...device, services: [{ protocol: "icmp", port: 0, last }] }));
  const app = await open("./Client.tsx", {
    ...screen, storage: { language: "en", theme: "dark" },
    network: { [endpoint](request) {
      const command: Command = JSON.parse(request.body!);
      if (command.action === "diagnose") {
        expect(command.resource).toBe(device.id);
        return { body: { status: "path_ready", connected: true, control_online: true, denied: 0 } };
      }
      return { body: { ...active, services } };
    } },
  });
  await app.waitFor(device.name);
  expect(app.texts().join("")).not.toContain("ICMP");
  expect(app.count("label:" + device.name)).toBe(1);
  await app.press(device.name);
  await app.waitFor("Allowed services");
  expect(app.texts()).toContain("ICMP 0");
  expect(app.texts()).toContain("ICMP 0–255");
  await app.press("Run diagnostics");
  await app.waitFor("Path ready, application untested");
  app.dispose();
});

test("equal display names and addresses stay separate across resources and groups", async () => {
  const device = devices[0];
  const services: Service[] = [
    device, { ...device, id: "second" }, { ...device, same_owner: false }, { ...device, kind: "subnet" },
  ];
  const app = await open("./Client.tsx", {
    ...screen, storage: { language: "en" },
    network: { [endpoint]: { body: { ...active, services } } },
  });
  await app.waitFor("My devices");
  expect(app.count("label:" + device.name)).toBe(4);
  expect(app.texts()).toContain("Other devices");
  expect(app.texts()).toContain("Subnet routes");
  app.dispose();
});

test("settings show the update hint only for an available server version", async () => {
  for (const [update_available, server_version] of [[true, "1.1.0"], [false, "1.1.0"], [true, null]] as const) {
    const app = await open("./Client.tsx", {
      ...screen, storage: { language: "en" },
      network: { [endpoint]: { body: {
        ...active, client_version: update_available ? "1.0.0" : "1.1.0", server_version, update_available,
      } } },
    });
    await app.waitFor("Connected");
    expect(app.texts().join("")).not.toContain("is available.");
    await app.press("Settings");
    await app.waitFor("Open at Windows sign-in");
    expect(app.texts().filter(text => text.includes("is available.")))
      .toEqual(update_available && server_version ? ["MeshTern 1.1.0 is available."] : []);
    app.dispose();
  }
});

test("management or lost connectivity closes the network picker and keeps the current name", async () => {
  for (const locked of [true, false]) {
    let state = { ...active, available_networks: [...active.available_networks, { id: "office", name: "Office" }] };
    const app = await open("./Client.tsx", {
      ...screen, clock: {}, storage: { language: "en" },
      network: { [endpoint]: () => ({ body: state }) },
    });
    await app.waitFor("Connected");
    await app.press("label:Switch network");
    await app.waitFor("Office");
    state = { ...state, sign_out_locked: locked, control_online: locked };
    await app.clock!.fastForward(2500);
    await app.waitFor(locked ? "Managed" : "Offline");
    expect(app.enabled("label:Switch network")).toBe(false);
    expect(app.accessibility("label:Switch network")?.expanded).toBe(false);
    expect(app.texts()).toContain(active.network_name);
    expect(app.texts()).not.toContain("Office");
    if (locked) {
      await app.press("Settings");
      await app.waitFor("Sign-out is unavailable while network protection is active.");
      expect(app.count("label:Sign out")).toBe(0);
      await app.press("label:Back");
    }
    state = { ...state, sign_out_locked: false, control_online: true };
    await app.clock!.fastForward(2500);
    await app.waitUntil(() => app.enabled("label:Switch network"));
    expect(app.accessibility("label:Switch network")?.expanded).toBe(false);
    expect(app.requests().every(request => JSON.parse(request.body!).action === "status")).toBe(true);
    app.dispose();
  }
});

test("the network picker drops stale choices and stays disabled during a switch", async () => {
  const office = { id: "office", name: "Office operations network with a very long name" };
  let state = { ...active, available_networks: [...active.available_networks, office] };
  const app = await open("./Client.tsx", {
    ...screen, width: 360, height: 330, clock: {}, storage: { language: "en" },
    network: { [endpoint](request) {
      const command: Command = JSON.parse(request.body!);
      if (command.action !== "switch_network") return { body: state };
      state = { ...state, network_id: command.network, network_name: office.name };
      return { body: state, delay: 1000 };
    } },
  });
  await app.waitFor("Connected");
  await app.press("label:Switch network");
  await app.waitFor(office.name);
  const item = app.layout(office.name)!;
  expect(item.x + item.width).toBeLessThanOrEqual(360);
  state = { ...active, available_networks: [...active.available_networks, { id: " ", name: "Invalid" }] };
  await app.clock!.fastForward(2500);
  await app.waitFor("No other networks available.");
  expect(app.texts()).not.toContain(office.name);
  expect(app.texts()).not.toContain("Invalid");
  await app.keyboard.press("escape");
  state = { ...active, available_networks: [office] };
  await app.clock!.fastForward(2500);
  await app.press("label:Switch network");
  await app.keyboard.press("down");
  await app.keyboard.press("enter");
  expect(app.enabled("label:Switch network")).toBe(false);
  await app.clock!.fastForward(1000);
  await app.waitFor(office.name);
  expect(app.enabled("label:Switch network")).toBe(true);
  expect(app.requests().map(request => JSON.parse(request.body!)).filter(command => command.action !== "status"))
    .toEqual([{ action: "switch_network", network: "office" }]);
  app.dispose();
});

test("locked exits cannot be changed and hidden controls are absent", async () => {
  for (const exit_control of ["hidden", "locked"] as const) {
    const app = await open("./Client.tsx", {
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

test("an available exit can be selected and reset to the local network", async () => {
  const gateway: Service = { ...devices[3], id: "exit", kind: "exit", name: "Gateway", active: false };
  let state: Active = { ...active, services: [...devices, gateway] };
  const app = await open("./Client.tsx", {
    ...screen, storage: { language: "en" },
    network: { [endpoint](request) {
      const command: Command = JSON.parse(request.body!);
      if (command.action === "exit") {
        state = { ...state, selected_exit: command.resource, exit_status: command.resource ? "selected" : "local",
          services: [...devices, { ...gateway, active: command.resource === gateway.id }] };
      }
      return { body: state };
    } },
  });
  await app.waitFor("Local network");
  await app.press("label:Change exit");
  await app.press("Gateway");
  await app.waitFor("Gateway");
  expect(state.selected_exit).toBe(gateway.id);
  await app.press("label:Change exit");
  await app.press("Local network");
  await app.waitFor("Local network");
  expect(state.selected_exit).toBe(null);
  app.dispose();
});

test("zoom keeps actions separate and the target list scrollable", async () => {
  const gateway: Service = { ...devices[3], id: "exit", kind: "exit", name: "Gateway" };
  for (const uiScale of [1, 1.25, 1.5, 2]) {
    const app = await open("./Client.tsx", {
      ...screen, uiScale, storage: { language: "en" },
      network: { [endpoint]: { body: { ...active, services: [...devices, gateway] } } },
    });
    await app.waitFor("Connected");
    expect(app.texts()).toContain("Gateway");
    const state = app.layout("Connected")!;
    const address = app.layout("100.78.4.12")!;
    const first = app.layout("北京 NAS")!;
    expect(state.x + state.width).toBeLessThan(app.layout("Disconnect")!.x);
    expect(address.x + address.width).toBeLessThanOrEqual(app.layout("label:Copy address")!.x);
    expect(first.y + first.height).toBeLessThanOrEqual(app.layout("label:Settings")!.y);
    if (uiScale >= 1.5) await app.scroll("id:targets", 540);
    await app.press("报销系统");
    await app.waitFor("Run diagnostics");
    app.dispose();
  }
});

test("a revoked device offers reauthentication at high zoom", async () => {
  for (const colorScheme of ["light", "dark"] as const) {
    let state: Status = { ...active, control_online: false, error: "device_revoked", networks: [], services: [] };
    const app = await open("./Client.tsx", {
      ...screen, colorScheme, uiScale: 2, storage: { language: "en" },
      network: { [endpoint](request) {
        if (JSON.parse(request.body!).action === "sign_out") state = signedOut;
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
  const app = await open("./Client.tsx", {
    ...screen, uiScale: 2, storage: { language: "en" }, network: { [endpoint]: { body: revoked } },
  });
  await app.waitFor("Revoked");
  expect(app.texts().includes("Sign in again")).toBe(false);
  expect(app.texts().some(text => text.includes("Contact your administrator"))).toBe(true);
  app.dispose();
});

test("cancelling single sign-on returns to the password form", async () => {
  const app = await open("./Client.tsx", {
    ...screen, storage: { language: "en" },
    network: { [endpoint](request) {
      const command: Command = JSON.parse(request.body!);
      if (command.action === "start_sso") return { body: { state: "sso", url: "https://sso.example.org/" } };
      return { body: signedOut };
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
  const app = await open("./Client.tsx", {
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
  const app = await open("./Client.tsx", {
    ...screen, network: { [endpoint]: { body: active } },
  });
  await app.waitFor("已连接");
  await app.window("main").pressClose();
  expect(app.window("main").state()?.visible).toBe(false);
  expect(app.windowIds()).toContain("main");
  expect(app.requests().every(request => JSON.parse(request.body!).action === "status")).toBe(true);
});

test("appearance and language change without losing the active account", async () => {
  const app = await open("./Client.tsx", {
    ...screen, network: { [endpoint]: { body: active } },
  });
  await app.waitFor("已连接");
  await app.press("设置");
  await app.press("English");
  await app.press("Dark");
  expect(app.storage().language).toBe("en");
  expect(app.storage().theme).toBe("dark");
  await app.press("label:Back");
  await app.waitFor("Connected");
  expect(app.texts()).toContain("北京 NAS");
  await app.press("测试主机");
  await app.waitFor("Via edge node 北京 · WSS");
  expect(app.texts()).toContain("43 ms");
});
