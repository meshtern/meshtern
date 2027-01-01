import { describe } from "../i18n";
import { batch, Clipboard, computed, openUrl, signal } from "nsh";
import { Rejection, type Captcha, type Command, type Diagnostic, type Reply, type Status } from "./service";
import { t } from "./language";

export function createModel(request: (command: Command) => Promise<Reply>) {
  const status = signal<Status>();
  const signedOut = computed(() => {
    const value = status();
    return value?.state === "signed_out" ? value : undefined;
  });
  const active = computed(() => {
    const value = status();
    return value?.state === "active" ? value : undefined;
  });
  const networkSwitch = computed(() => {
    const account = active();
    if (account?.sign_out_locked) return { blocked: t("managed"), targets: [] };
    if (!account?.control_online || account.error === "device_revoked" || account.error === "device_disabled") {
      return { blocked: t("offline"), targets: [] };
    }
    return { targets: account.available_networks.filter(network => network.id !== account.network_id) };
  });
  const choosing = computed(() => {
    const value = status();
    return value?.state === "choose" ? value : undefined;
  });
  const fault = signal(0);
  const offline = signal(false);
  const action = signal<Command["action"]>();
  const busy = computed(() => !!action());
  const pending = signal("");
  const sso = signal(false);
  const mfa = signal(false);
  const captcha = signal<Captcha>();
  const diagnostic = signal<Diagnostic>();
  const message = signal("");
  const page = signal<"home" | "settings" | "resource" | "diagnostic">("home");
  const networkPickerOpen = signal(false);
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
    networkPickerOpen.set(false);
    selected.set("");
    search.set("");
    sso.set(false);
    mfa.set(false);
    captcha.set(undefined);
    message.set("");
  }

  function update(value: Status) {
    const account = active();
    const identityChanged = account && value.state === "active" &&
      (value.tenant !== account.tenant || value.owner !== account.owner ||
       value.device !== account.device || value.network_id !== account.network_id);
    if (value.state !== status()?.state || identityChanged) reset();
    status.set(value);
    if (networkSwitch().blocked) networkPickerOpen.set(false);
    offline.set(false);
  }

  async function copy(text: string) {
    const result = await Clipboard.writeText(text).catch(() => "failed");
    fault.set(0);
    message.set(result === "failed" ? t("copyFailed") : t("copied"));
    clearTimeout(toast);
    toast = setTimeout(() => message.set(""), 1800);
  }

  async function checkCaptcha(ticket: number) {
    try {
      const reply = await request({ action: "fetch_captcha", if_required: true });
      if (ticket !== serial) return;
      captcha.set("state" in reply && reply.state === "captcha" ? reply : undefined);
    } catch (error) {
      if (ticket === serial) fault.set(error instanceof Rejection ? error.status : 502);
    }
  }

  async function send(command: Command) {
    const refresh = command.action === "status";
    if (busy() || (refresh && polling)) return;
    if (command.action === "switch_network" && !networkSwitch().targets.some(target => target.id === command.network)) return;
    const ticket = ++serial;
    if (refresh) polling = true;
    if (!refresh) {
      networkPickerOpen.set(false);
      action.set(command.action);
      fault.set(0);
      message.set("");
      if (command.action === "diagnose") diagnostic.set(undefined);
      if (command.action === "finish_sso" || command.action === "sign_out") sso.set(false);
      if (command.action === "sign_out") mfa.set(false);
    }
    try {
      const reply = await request(command);
      if (ticket !== serial) return;
      if (!("state" in reply)) {
        diagnostic.set(reply);
        return;
      }
      if (reply.state === "captcha") {
        captcha.set(reply);
        if (reply.invalid) fault.set(400);
        return;
      }
      if (reply.state === "mfa") {
        captcha.set(undefined);
        mfa.set(true);
        return;
      }
      if (reply.state === "sso_required") {
        message.set(t("ssoRequired"));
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
      if (command.action === "configure_server" && reply.state === "signed_out") {
        batch(() => {
          reset();
          update(reply);
          message.set(reply.organization ?? "");
        });
        if (reply.captcha_required) await checkCaptcha(ticket);
        return true;
      }
      const entering = reply.state === "signed_out" &&
        (status()?.state !== "signed_out" || command.action === "sign_out");
      batch(() => {
        if (offline() || fault() === 503 || status()?.state !== reply.state) fault.set(0);
        update(reply);
      });
      if (entering && reply.configured) await checkCaptcha(ticket);
    } catch (e) {
      if (ticket !== serial) return;
      if (command.action === "configure_server" && e instanceof Rejection && e.status === 502) {
        message.set(t("checkServerSettings"));
        return;
      }
      if (e instanceof Rejection && (!refresh || e.status === 503)) {
        fault.set(e.status);
        if (command.action === "sign_in" || command.action === "login_mfa") {
          mfa.set(false);
          await checkCaptcha(ticket);
          return;
        }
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
      if (!refresh) action.set(undefined);
    }
  }

  function configureServer(server: string, grpc: string, ca: string) {
    return send({ action: "configure_server", server: server.trim(), grpc: grpc.trim() || undefined,
      ca: ca.trim() || undefined });
  }

  return { status, signedOut, configureServer, active, networkSwitch, choosing, action, busy, feedback, offline,
    sso, mfa, captcha, pending, diagnostic, fault, page, networkPickerOpen, selected, search, send, copy,
    dispose() { serial++; clearTimeout(toast); },
  };
}

export type Model = ReturnType<typeof createModel>;
