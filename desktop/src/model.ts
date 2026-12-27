import { batch, Clipboard, computed, openUrl, signal } from "nsh";
import { Rejection, type Command, type Diagnostic, type Reply, type Status } from "./service";
import { t } from "./language";

function describe(code: number) {
  switch (code) {
    case 401: return t("请检查组织、账号和验证码后重新登录。", "Check your organization and credentials, then sign in again.");
    case 403: return t("当前策略不允许此操作。", "Your policy prevents this action.");
    case 409: return t("登录状态已改变，请重试。", "Your session changed. Try again.");
    case 422: return t("未能加入网络，请检查准入规则和设备状态。", "Cannot join. Check device status and admission rules.");
    case 502: return t("无法连接控制中心。", "Control server unavailable.");
    case 503: return t("网络服务已停止，重新连接可恢复当前账号。", "The network service stopped. Reconnect to resume this account.");
    default: return t("无法完成此操作。", "The action failed.");
  }
}

export function createModel(request: (command: Command) => Promise<Reply>) {
  const status = signal<Status>();
  const active = computed(() => {
    const value = status();
    return value?.state === "active" ? value : undefined;
  });
  const choosing = computed(() => {
    const value = status();
    return value?.state === "choose" ? value : undefined;
  });
  const fault = signal(0);
  const offline = signal(false);
  const busy = signal(false);
  const pending = signal("");
  const sso = signal(false);
  const diagnostic = signal<Diagnostic>();
  const message = signal("");
  const page = signal<"home" | "settings" | "resource" | "diagnostic">("home");
  const selected = signal("");
  const search = signal("");
  const feedback = computed(() => fault() ? describe(fault()) : message());
  let serial = 0;
  let polling = false;
  let toast: ReturnType<typeof setTimeout>;

  function reset() {
    diagnostic.set(undefined);
    pending.set("");
    page.set("home");
    selected.set("");
    search.set("");
    sso.set(false);
    message.set("");
  }

  function update(value: Status) {
    if (value.state !== status()?.state || (value.state === "active" && value.device !== active()?.device)) {
      reset();
    }
    status.set(value);
    offline.set(false);
  }

  async function copy(text: string) {
    const result = await Clipboard.writeText(text).catch(() => "failed");
    fault.set(0);
    message.set(result === "failed" ? t("无法复制", "Copy failed") : t("已复制", "Copied"));
    clearTimeout(toast);
    toast = setTimeout(() => message.set(""), 1800);
  }

  async function send(command: Command) {
    const refresh = command.action === "status";
    if (busy() || (refresh && polling)) return;
    const ticket = ++serial;
    if (refresh) polling = true;
    if (!refresh) {
      busy.set(true);
      fault.set(0);
      message.set("");
      if (command.action === "diagnose") diagnostic.set(undefined);
      if (command.action === "finish_sso" || command.action === "sign_out") sso.set(false);
    }
    try {
      const reply = await request(command);
      if (ticket !== serial) return;
      if (!("state" in reply)) {
        diagnostic.set(reply);
        return;
      }
      if (reply.state === "sso") {
        const result = await openUrl(reply.url).catch(() => ({ opened: false }));
        sso.set(result.opened);
        if (!result.opened) fault.set(502);
        return;
      }
      if (reply.state === "pending") {
        if (command.action === "join") pending.set(command.network);
        return;
      }
      batch(() => {
        if (offline() || fault() === 503 || status()?.state !== reply.state) fault.set(0);
        update(reply);
      });
    } catch (e) {
      if (ticket !== serial) return;
      if (e instanceof Rejection && (!refresh || e.status === 503)) {
        fault.set(e.status);
        if (e.status === 503) {
          reset();
          status.set(undefined);
        }
        return;
      }
      batch(() => {
        reset();
        status.set(undefined);
        offline.set(true);
      });
    } finally {
      if (refresh) polling = false;
      if (!refresh) busy.set(false);
    }
  }

  return { status, active, choosing, busy, feedback, offline, sso, pending,
    diagnostic, fault, page, selected, search, send, copy,
    dispose() { serial++; clearTimeout(toast); },
  };
}

export type Model = ReturnType<typeof createModel>;
