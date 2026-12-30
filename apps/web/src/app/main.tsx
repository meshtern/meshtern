import * as layout from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Bell, ChevronDown, CircleHelp, Globe2, Laptop, LayoutDashboard, Server, LogOut,
  Network, PanelLeft, RefreshCw, ScrollText, Search, Settings, ShieldCheck,
  UserCog, UsersRound,
} from "lucide-react";
import { client, deviceLabel, Failure, type Inventory, type Progress, type Request } from "@/lib/api";
import { Action, Alert, applyTheme, Brand, errorText, Language, Modal, ThemeButton, useText, Workspace, type Destination, type Page } from "@/components/shared/ui";
import { translator } from "@/i18n";
import { cn } from "@/components/ui/cn";
import { DropdownMenu } from "@/components/ui/dropdown";
import { Sheet } from "@/components/ui/sheet";
import { ToastProvider, useNotify } from "@/components/ui/toast";
import { Command } from "@/components/ui/command";
import { SignIn } from "@/components/shared/auth";
import { AccountSettings } from "@/components/shared/account-settings";
import { ReviewDialog, Operation, submitReview, type Review } from "@/components/shared/changes";
import { Policies } from "@/pages/policies";
import { RuleEditor } from "@/components/shared/rule-editor";
import { Dns } from "@/pages/resources";
import { Dashboard, RecentDeliveries } from "@/pages/dashboard";
import { Devices, Networks } from "@/pages/devices";
import { IssueKey } from "@/pages/people";
import { AuditLog, OrganizationSettings } from "@/pages/settings";
import { DeploySatellite } from "@/pages/satellites";
import { Rbac } from "@/pages/rbac";
import "./style.css";

const pages = {
  dashboard: [LayoutDashboard, Dashboard],
  devices: [Laptop, Devices],
  networks: [Network, Networks],
  dns: [Server, Dns],
  policies: [ShieldCheck, Policies],
  members: [UsersRound, Rbac],
  audit: [ScrollText, AuditLog],
  settings: [Settings, OrganizationSettings],
} as const;

const groups = [
  ["overview", ["dashboard"]],
  ["network", ["devices", "networks", "dns"]],
  ["security", ["policies", "members"]],
  ["system", ["audit", "settings"]],
] as const;

function destination(): Destination {
  const [page, query] = location.hash.slice(2).split("?");
  const tab = new URLSearchParams(query).get("tab");
  if (page === "devices" && (tab === "edges" || tab === "pending")) return tab;
  return Object.hasOwn(pages, page) ? page as Page : "devices";
}

function route(page: Destination) {
  return page === "edges" || page === "pending" ? "#/devices?tab=" + page : "#/" + page;
}

function Console({ data, request, refresh, language, signOut }: {
  data: Inventory; request: Request; refresh: () => Promise<void>; language: () => void; signOut: () => Promise<void>;
}) {
  const [selected, setPage] = useState(destination);
  const position = useRef<number>(history.state?.position ?? 0);
  const [target, setTarget] = useState({ id: "", sequence: 0 });
  const [draftDirty, setDraftDirty] = useState(false);
  const notify = useNotify();
  const [collapsed, collapse] = useState(() => window.innerWidth < 960);
  useEffect(() => {
    const compact = matchMedia("(max-width: 960px)");
    const adapt = () => collapse(compact.matches);
    compact.addEventListener("change", adapt);
    return () => compact.removeEventListener("change", adapt);
  }, []);
  const [panel, open] = useState("");
  const [review, setReview] = useState<Review>();
  const [progress, setProgress] = useState<Progress>();
  const t = useText();
  const actor = data.actor;
  const delegated = actor.role === "support" || actor.role === "group_admin";
  const scopes = actor.resource_scopes;
  const restricted = delegated || Object.values(scopes).some(ids => ids.length);
  function can(permission: string, global = false) {
    if (global && restricted) return false;
    if (actor.role === "support") return ["devices:read", "networks:read", "resources:read", "policies:read"].includes(permission);
    return actor.permissions.includes(permission);
  }
  const canEnroll = data.accounts.some(account => account.active && account.can_enroll);
  const canDeploy = can("satellites:deploy") && !scopes.satellites.length &&
    (!scopes.groups.length || !!actor.groups.length && actor.groups.every(group => scopes.groups.includes(group)));
  const visible = {
    dashboard: can("devices:read") || can("satellites:read") || can("policies:read"),
    devices: can("devices:read") || can("satellites:read") || canDeploy,
    networks: can("networks:read"), dns: can("resources:read") || can("policies:read"),
    policies: can("policies:read"),
    members: !!data.roles || can("settings:read") || data.groups.length > 0 || canEnroll || !!data.credentials,
    audit: can("audit:read", true), settings: can("settings:read", true),
  };
  const available = (Object.keys(pages) as Page[]).filter(key => visible[key]);
  const requested = selected === "edges" || selected === "pending" ? "devices" : selected;
  const page = visible[requested] ? requested : available[0] ?? "devices";
  const Content = pages[page][1];
  const close = () => open("");
  const current = page !== requested || selected === "edges" && !can("satellites:read") ||
    selected === "pending" && !can("devices:read") ? page : selected;
  const canLeave = useCallback(() => !draftDirty || window.confirm(t("discardPolicyDraft")), [draftDirty, t]);
  const show = useCallback((next: Destination, id = "") => {
    if (next !== "policies" && !canLeave()) {
      if (location.hash === route(current)) return;
      // Undo a cancelled Back/Forward without overwriting the destination entry.
      const delta = position.current - history.state?.position;
      if (delta) return history.go(delta);
      history.replaceState({ position: position.current }, "", route(current));
      return;
    }
    if (location.hash !== route(next)) {
      history.pushState({ position: position.current + 1 }, "", route(next));
    }
    position.current = history.state?.position ?? position.current + 1;
    open("");
    setReview(undefined);
    setProgress(undefined);
    setPage(next);
    setTarget(previous => ({ id, sequence: previous.sequence + 1 }));
    document.querySelector("[data-slot=inset]")?.scrollTo(0, 0);
    if (innerWidth <= 760) collapse(true);
  }, [canLeave, current]);
  useEffect(() => {
    history.replaceState({ position: position.current }, "", route(current));
    const navigate = () => {
      if (location.hash !== route(current)) show(destination());
    };
    window.addEventListener("hashchange", navigate);
    return () => window.removeEventListener("hashchange", navigate);
  }, [current, show]);
  async function logout() {
    if (!canLeave()) return;
    await signOut();
    history.replaceState(null, "", location.pathname + location.search);
  }
  useEffect(() => {
    document.title = t(page) + " · MeshTern";
  }, [page, t]);
  useEffect(() => {
    function search(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        if (!document.querySelector("dialog[open]")) open("search");
      }
    }
    window.addEventListener("keydown", search);
    return () => window.removeEventListener("keydown", search);
  }, []);
  function showSync(operation: Progress) {
    open(panel => panel === "history" ? "" : panel);
    setProgress(operation);
  }
  async function track(operation: Progress, message = t("changesSaved")) {
    setReview(undefined);
    await refresh();
    notify(message, operation.required_executors > 0 ? {
      action: { label: t("viewSync"), run: () => showSync(operation) },
    } : undefined);
  }
  async function submit(review: Review) {
    try {
      const operation = await submitReview(request, review);
      review.applied?.();
      await track(operation, review.changes.every(item => item.action.endsWith("rule")) ? t("policySaved") : t("servicesSaved"));
    } catch (error) {
      if (!(error instanceof Failure) || error.message !== "STALE_PREVIEW") throw error;
      setReview({ ...review, stale: true });
    }
  }
  return <Workspace.Provider value={{
    data, request, refresh, show, track, notify, showSync, submit, setDraftDirty, can, delegated, canDeploy, canEnroll,
    deploy: () => open("deploy"), enroll: () => open("enroll"), newPolicy: () => open("policy"),
    preview: async (changes, title, mode, applied) => {
      const result = await request<Review["result"]>("/policy/preview", { body: { changes } });
      const outdated = result.base_policy_rev !== data.policy_rev;
      if (outdated) await refresh();
      const deploy = changes.every(change =>
        can(change.action.endsWith("rule") ? "policies:deploy" : "resources:deploy"));
      const review = { result, changes, title, applied, inspect: mode === "inspect" || !(delegated || deploy), key: crypto.randomUUID() };
      const destructive = changes.some(change => change.action.startsWith("remove_") ||
        change.action === "put_rule" && change.rule.disabled);
      if (mode === "apply" && deploy && !outdated && !destructive && !result.lost.length && !result.conflicts.length) {
        return submit(review);
      }
      setReview(review);
    },
  }}>
    <a className="fixed -top-[8em] left-[1em] z-4 bg-card p-3 focus:top-[1em]" href="#main" onClick={event => {
      event.preventDefault();
      document.getElementById("main")?.focus();
    }}>{t("skipToContent")}</a>
    <div className={cn(
      "grid h-dvh grid-cols-[48px_minmax(0,1fr)] py-2.5 pr-2.5 min-[1480px]:[body:has([data-slot=sheet])_&]:pr-[430px]",
      "max-[761px]:pt-[max(4px,env(safe-area-inset-top))] max-[761px]:pr-1 max-[761px]:pb-[max(4px,env(safe-area-inset-bottom))]",
      collapsed ? "min-[761px]:grid-cols-[64px_minmax(0,1fr)]" : "min-[761px]:grid-cols-[224px_minmax(0,1fr)]",
    )}>
      <aside className={cn(
        "flex flex-col overflow-y-auto overscroll-contain px-1 min-[761px]:px-3",
        !collapsed && "max-[761px]:fixed max-[761px]:inset-y-0 max-[761px]:left-0 max-[761px]:z-3 max-[761px]:w-56 max-[761px]:border-r max-[761px]:bg-shell",
      )}>
        <Brand collapsed={collapsed} />
        <nav aria-label={t("management")}>
          {groups.map(([title, keys]) => keys.some(key => visible[key]) && <section key={title} className="my-4.5">
            {!collapsed && title !== "overview" && <small className="px-[11px] pb-1.5 text-[12px] font-medium">{t(title)}</small>}
            {keys.map(key => {
              if (!visible[key]) return null;
              const Icon = pages[key][0];
              return <Button key={key} variant="ghost"
                className={cn("relative mb-0.5 h-10 w-full justify-start gap-3 rounded-lg border border-transparent hover:bg-muted aria-[current=page]:border-border aria-[current=page]:bg-sidebar-active aria-[current=page]:text-foreground aria-[current=page]:shadow-xs",
                  "aria-[current=page]:before:absolute aria-[current=page]:before:left-0 aria-[current=page]:before:h-4 aria-[current=page]:before:w-0.5 aria-[current=page]:before:rounded-full aria-[current=page]:before:bg-ok",
                  collapsed && "justify-center px-0 has-[>svg]:px-0")}
                title={t(key)} aria-label={t(key)} aria-current={key === page ? "page" : undefined}
                onClick={() => show(key)}><Icon />{!collapsed && <span>{t(key)}</span>}</Button>;
            })}
          </section>)}
        </nav>
        {!collapsed && <small className="mt-auto px-[11px] pb-1.5 text-[12px] font-medium">{t("communityEdition")}</small>}
      </aside>
      <section data-slot="inset" className="col-start-2 min-w-0 overflow-auto overscroll-contain scroll-pt-16 rounded-xl border bg-background">
        <header className={cn(
          "sticky top-0 z-2 flex h-13 items-center gap-0.5 border-b bg-background px-1.5 min-[761px]:gap-1.5 min-[761px]:px-4",
          !collapsed && "max-[761px]:pointer-events-none max-[761px]:z-4 max-[761px]:bg-transparent max-[761px]:[&>:not(:first-child)]:invisible",
        )}>
          <Button variant="ghost" size="icon" aria-label={t("toggleSidebar")} aria-expanded={!collapsed}
            className={cn(!collapsed && "max-[761px]:pointer-events-auto max-[761px]:fixed max-[761px]:top-2 max-[761px]:left-[180px]")}
            onClick={() => collapse(!collapsed)}><PanelLeft /></Button>
          <div className="ml-1 hidden min-w-0 items-center gap-2.5 border-l pl-3.5 text-secondary-foreground min-[761px]:flex">
            <span className="truncate">{data.organization}</span> / <strong className="whitespace-nowrap text-foreground">{t(page)}</strong>
          </div>
          <Button variant="outline" size="sm" onClick={() => open("search")} aria-label={t("quickSearch")}
            className="ml-auto bg-muted text-secondary-foreground min-[1161px]:mr-2 min-[1161px]:w-64 min-[1161px]:justify-start
              max-[761px]:size-9 max-[761px]:border-none max-[761px]:bg-transparent max-[761px]:shadow-none">
            <Search /><span className="max-[1161px]:hidden">{t("quickSearch")}</span>
            <kbd aria-hidden="true" className="ml-auto rounded border bg-card px-1 text-xs text-muted-foreground max-[761px]:hidden">⌘&nbsp;K</kbd>
          </Button>
          <ThemeButton />
          <Button variant="ghost" className="has-[>svg]:px-2" onClick={language} aria-label={t("language")}>
            <Globe2 /><span className="max-[761px]:hidden">{t("languageShort")}</span>
          </Button>
          <Button variant="ghost" size="icon" aria-label={t("syncStatus")} onClick={() => open("history")}><Bell /></Button>
          <DropdownMenu className="group has-[>svg]:px-1.5" label={actor.login}
            trigger={<>
              <span className="grid size-7 place-items-center rounded-full bg-foreground text-card">{actor.login.slice(0, 1).toUpperCase()}</span>
              <ChevronDown className="max-[761px]:hidden motion-safe:transition-transform motion-safe:duration-150 group-aria-expanded:rotate-180" />
            </>}>
            <small className="max-w-60 border-b px-3 py-2">{actor.login}</small>
            {actor.role !== "support" && <Button role="menuitem" tabIndex={-1} variant="ghost" onClick={() => open("account")}>
              <UserCog />{t("accountSettings")}
            </Button>}
            <Action role="menuitem" tabIndex={-1} variant="ghost" run={refresh}><RefreshCw />{t("refreshData")}</Action>
            <Button role="menuitem" tabIndex={-1} variant="ghost" onClick={() => open("help")}><CircleHelp />{t("help")}</Button>
            <Action role="menuitem" tabIndex={-1} variant="ghost" run={logout}><LogOut />{t("signOut")}</Action>
          </DropdownMenu>
        </header>
        <main id="main" tabIndex={-1}
          className="m-auto max-w-[1680px] p-3 focus-visible:-outline-offset-3 min-[761px]:p-[clamp(18px,2vw,36px)] max-[761px]:[&_h1]:text-[21px]">
          {actor.role === "support" && <div data-slot="notice" className={layout.notice}>
            {t("delegatedSupport")} · {data.organization}
            <Action variant="link" size="sm" run={logout}>{t("endSession")}</Action>
          </div>}
          <div key={page} className="motion-safe:animate-[enter-step_.15s_ease-out]">
            {page === "devices" ? <Devices key={target.id ? target.sequence : 0} initialTab={current} initialId={target.id} />
              : page === "networks" ? <Networks key={target.sequence} initialId={target.id} />
              : page === "policies" ? <Policies target={target} /> : <Content />}
          </div>
        </main>
      </section>
    </div>
    {panel === "search" && <Command close={close} groups={[
      { heading: t("pages"), items: available.map(key => ({
        id: key, label: t(key), icon: pages[key][0], run: () => show(key),
      })) },
      { heading: t("devicesAndEdges"), items: [
        ...data.devices.filter(device => can("devices:read") && !device.satellite),
        ...(can("satellites:read") ? data.satellites : []),
      ].map(node => ({
        id: node.id, label: deviceLabel(node), keywords: [node.os, ...node.tags],
        icon: "capabilities" in node ? Server : Laptop, run: () => show("devices", node.id),
      })) },
      { heading: t("networks"), items: visible.networks ? data.networks.map(network => ({
        id: network.id, label: network.name, keywords: network.pools.map(pool => pool.cidr),
        icon: Network, run: () => show("networks", network.id),
      })) : [] },
      { heading: t("accessRules"), items: visible.policies ? data.rules.map(rule => ({
        id: rule.id, label: rule.id, icon: ShieldCheck, run: () => show("policies", rule.id),
      })) : [] },
    ]} />}
    {panel === "help" && <Modal title={t("help")} close={close}>
      <h3>{t("gettingStarted")}</h3>
      <p>{t("gettingStartedHint")}</p>
      <h3>{t("grantPolicy")}</h3>
      <p>{t("grantHint")}</p>
      <p>{t("graphHint")}</p>
    </Modal>}
    {panel === "account" && actor.role !== "support" && <AccountSettings close={close} />}
    {panel === "history" && <Sheet title={t("recentChanges")} close={close}>
      <RecentDeliveries />
    </Sheet>}
    {panel === "deploy" && <DeploySatellite close={close} />}
    {panel === "enroll" && <IssueKey close={close} />}
    {panel === "policy" && <RuleEditor close={close} readOnly={false} />}
    {review && <ReviewDialog key={review.key} review={review} close={() => setReview(undefined)} />}
    {progress && <Operation key={progress.operation_id} initial={progress} close={() => setProgress(undefined)} />}
  </Workspace.Provider>;
}

applyTheme(localStorage.theme ?? "light");

function App() {
  const [zh, setChinese] = useState(() => (localStorage.getItem("language") ?? navigator.languages[0]).startsWith("zh"));
  const t = useMemo(() => translator(zh), [zh]);
  const [checking, setChecking] = useState(location.pathname !== "/oidc/callback");
  const [view, setView] = useState<Inventory>();
  const [message, setMessage] = useState("");
  const tenant = view?.actor.tenant;
  const request = useMemo(() => client(tenant ? { actor: { tenant } } : undefined), [tenant]);
  const inFlight = useRef<AbortController | null>(null);
  useEffect(() => { document.documentElement.lang = zh ? "zh-CN" : "en-US"; }, [zh]);
  function language() {
    localStorage.setItem("language", zh ? "en" : "zh");
    setChinese(!zh);
  }
  const enter = useCallback(async (tenant: string, signal?: AbortSignal) => {
    const next = await client({ actor: { tenant } })<Inventory>("/inventory", { signal });
    if (signal?.aborted) return;
    inFlight.current?.abort();
    if (!localStorage.getItem("language")) setChinese(next.settings.default_language === "zh-CN");
    setView(next);
    setMessage("");
  }, []);
  useEffect(() => {
    if (!checking) return;
    const controller = new AbortController();
    const { signal } = controller;
    client()<{ tenant: string; organization: string; expires: number }>("/session", { signal })
      .then(session => enter(session.tenant, signal))
      .catch(failure => {
        if (signal.aborted || failure instanceof Failure && failure.status === 401) return;
        setMessage(errorText(t, failure));
      })
      .finally(() => { if (!signal.aborted) setChecking(false); });
    return () => controller.abort();
  }, [checking, enter, t]);
  const refresh = useCallback(async () => {
    if (!tenant) return;
    inFlight.current?.abort();
    const controller = new AbortController();
    inFlight.current = controller;
    const { signal } = controller;
    try {
      const next = await request<Inventory>("/inventory", { signal });
      if (!signal.aborted) {
        setView(next);
        setMessage("");
      }
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof Failure && [401, 403, 404].includes(failure.status)) {
        setView(undefined);
      }
      setMessage(errorText(t, failure));
    }
  }, [tenant, request, t]);
  useEffect(() => {
    if (!tenant) return;
    const timer = setInterval(refresh, 15000);
    window.addEventListener("focus", refresh);
    return () => {
      clearInterval(timer);
      window.removeEventListener("focus", refresh);
      inFlight.current?.abort();
    };
  }, [tenant, refresh]);
  async function signOut() {
    inFlight.current?.abort();
    try {
      await client()("/logout", { method: "POST" });
    } catch (failure) {
      if (!(failure instanceof Failure && failure.status === 401)) throw failure;
    }
    document.title = "MeshTern";
    setView(undefined);
    setMessage("");
  }
  return <Language.Provider value={t}>
    <ToastProvider key={tenant}>
      {checking && <main className="grid min-h-dvh place-items-center" role="status">{t("connecting")}</main>}
      {!checking && !view && <SignIn enter={enter} language={language} message={message} />}
      {view && <Alert message={message} />}
      {view && <Console data={view} request={request}
        language={language} refresh={refresh} signOut={signOut} />}
    </ToastProvider>
  </Language.Provider>;
}

createRoot(document.getElementById("root")!).render(<App />);
