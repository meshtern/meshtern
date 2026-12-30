import { test as base, expect, type APIRequestContext, type Locator, type Page } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import type { Actor, Inventory, Preview, Progress, Session } from "@/lib/api";

export const repositoryRoot = resolve(import.meta.dirname, "../../..");
const executable = process.env.MESHTERN_BIN ?? join(repositoryRoot, "target", process.platform === "win32"
  ? "x86_64-pc-windows-gnu/debug/meshtern.exe" : "debug/meshtern");

class Center {
  readonly password = randomUUID();
  readonly operator: string;
  readonly url: string;
  readonly base: string;
  tenant = "";
  principal = "";
  session = "";
  network = "";
  private devices = 0;
  constructor(readonly api: APIRequestContext, readonly home: string, https: string, readonly grpc: string) {
    this.url = "https://" + https;
    this.base = this.url + "/api/v1";
    this.operator = readFileSync(join(home, "operator.token"), "utf8").trim();
  }

  async send<T>(method: string, path: string, data?: unknown, token = this.session, extra = {}): Promise<T> {
    const response = await this.api.fetch(this.base + path, {
      method, data, headers: { Authorization: "Bearer " + token, "idempotency-key": randomUUID(), ...extra },
    });
    if (!response.ok()) throw new Error(`${method} ${path} ${response.status()} ${await response.text()}`);
    return response.status() === 204 ? undefined as T : response.json();
  }

  scoped<T>(method: string, path: string, data?: unknown, extra = {}) {
    return this.send<T>(method, "/tenants/" + this.tenant + path, data, this.session, extra);
  }

  async seed(teamTargets = false) {
    const { actor, token } = await this.send<Required<Session>>("POST", "/bootstrap/init", {
      setup_token: this.operator, organization: "星云科技", login: "林晨", password: this.password,
    });
    this.tenant = actor.tenant;
    this.principal = actor.id;
    this.session = token;
    this.network = (await this.scoped<{ id: string }>("POST", "/networks", {
      name: "研发网络", pool: { cidr: "100.78.4.0/24" },
    })).id;
    for (const name of ["研发组", "设计组", "运维组"]) {
      await this.scoped("PUT", "/groups/" + encodeURIComponent(name), { networks: [this.network] });
    }
    const member = await this.scoped<Actor>("POST", "/accounts", {
      role: "member", login: "测试员工", password: this.password, groups: ["研发组"],
    });
    await this.enroll(member.id, "笔记本");
    const names = ["北京 NAS", "GitLab", "上海 NAS", "堡垒机", "报销系统"];
    const policies = ["研发文件共享", "代码托管", "设计素材", "服务器维护", "财务报销"];
    const sources = [["研发组"], ["研发组"], ["设计组"], ["运维组"], []];
    const ports = [445, 443, 445, 22, 443];
    const changes = [];
    for (const [i, name] of Array.from(names.entries()).reverse()) {
      const owner = teamTargets && sources[i].includes("研发组") ? member.id : actor.id;
      const device = await this.enroll(owner, name);
      changes.push({ action: "put_rule", rule: {
        id: policies[i], network: this.network, subjects: { any_groups: sources[i] },
        target: { kind: "device", network: this.network, device_id: device.device, names: [`app${i}.mesh`] },
        services: [{ protocol: "tcp", port: ports[i] }],
      } });
    }
    await this.change(changes);
  }

  async change(changes: unknown[]) {
    const preview = await this.scoped<Preview>("POST", "/policy/preview", { changes });
    return this.scoped<Progress>("POST", "/policy/changes", { changes }, { "If-Match": String(preview.base_policy_rev) });
  }

  async token(login: string) {
    return (await this.send<{ token: string }>("POST", "/login", {
      login, password: this.password,
    })).token;
  }

  async enroll(owner: string, name: string, manual = false) {
    const credential = await this.scoped<{ key: string }>("POST", "/enrollment-keys", {
      networks: [this.network], owner, expires: Date.now() + 180000, kind: "setup", uses: 1, manual,
    });
    const directory = join(this.home, "device-" + ++this.devices);
    const response = execFileSync(executable, [
      "--home", directory, "enroll", "--name", name,
      "--endpoint", "127.0.0.1:" + (31000 + this.devices),
    ], {
      encoding: "utf8", windowsHide: true,
      env: {
        ...process.env, MESHTERN_CA: join(this.home, "ca.pem"), MESHTERN_ENROLLMENT_KEY: credential.key,
        MESHTERN_URL: this.url, MESHTERN_GRPC: "https://" + this.grpc,
      },
    });
    return JSON.parse(response) as { device: string; status: string };
  }

  inventory() {
    return this.scoped<Inventory>("GET", "/inventory");
  }

  async signIn(page: Page, user = "林晨", heading = "设备") {
    await page.goto(this.url);
    await expect(page.getByText("星云科技", { exact: true })).toBeVisible();
    await page.getByLabel("账号", { exact: true }).fill(user);
    await page.getByLabel("密码", { exact: true }).fill(this.password);
    await page.getByRole("button", { name: "登录", exact: true }).click();
    await expect(page.getByRole("heading", { name: heading, exact: true })).toBeVisible();
  }
}

export async function chooseOption(container: Page | Locator, label: string, option: string) {
  await container.getByRole("combobox", { name: label, exact: true }).click();
  await container.getByRole("option", { name: option, exact: true }).click();
}

export const test = base.extend<{ center: Center; allowLoopbackWebhooks: boolean }>({
  allowLoopbackWebhooks: [false, { option: true }],
  center: async ({ request, allowLoopbackWebhooks }, use) => {
    const directory = mkdtempSync(join(tmpdir(), "meshtern-web-"));
    const args = ["--home", directory];
    execFileSync(executable, [...args, "init"], { windowsHide: true });
    const assets = process.env.MESHTERN_EMBEDDED ? [] : ["--web", resolve(import.meta.dirname, "../dist")];
    const proc = spawn(executable, [...args, "serve", "--https", "127.0.0.1:0", "--grpc", "127.0.0.1:0", ...assets],
      { windowsHide: true, stdio: ["ignore", "ignore", "pipe"],
        env: allowLoopbackWebhooks ? { ...process.env, MESHTERN_ALLOW_LOOPBACK_WEBHOOKS: "1" } : process.env });
    try {
      const lines = createInterface({ input: proc.stderr });
      const [line] = await once(lines, "line");
      const addresses = String(line).match(/MeshTern HTTPS (\S+) \/ gRPC (\S+)/);
      if (!addresses) throw new Error(String(line));
      const center = new Center(request, directory, addresses[1], addresses[2]);
      await expect.poll(async () => (await request.get(center.base + "/health")).ok()).toBeTruthy();
      await use(center);
    } finally {
      if (proc.exitCode === null) {
        const stopped = once(proc, "exit");
        proc.kill();
        await stopped;
      }
      rmSync(directory, { recursive: true });
    }
  },
  page: async ({ page }, use) => {
    const errors: string[] = [];
    await page.addInitScript(() => {
      document.addEventListener("securitypolicyviolation", event => {
        console.error("CSP violation", event.violatedDirective, event.blockedURI);
      });
    });
    page.on("pageerror", error => errors.push(error.message));
    page.on("console", msg => {
      if (msg.type() === "error" && !msg.text().includes("Failed to load resource")) errors.push(msg.text());
    });
    await use(page);
    expect(errors).toEqual([]);
  },
});

export { expect };
