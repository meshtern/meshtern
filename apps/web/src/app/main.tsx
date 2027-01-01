import * as layout from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Bell, ChevronDown, CircleHelp, Globe2, KeyRound, Laptop, LayoutDashboard, LogOut,
  Network, PanelLeft, RefreshCw, Route, ScrollText, Search, Server, Settings, ShieldCheck,
  UserCog, UsersRound,
} from "lucide-react";
import { client, deviceLabel, Failure, type Change, type Preview, type Inventory, type Progress, type Request } from "@/lib/api";
import { Action, Alert, Brand, errorText, Language, Modal, useText, Workspace, type Destination, type Page } from "@/components/shared/ui";
import { translator } from "@/i18n";
import { cn } from "@/components/ui/cn";
import { DropdownMenu } from "@/components/ui/dropdown";
import { Sheet } from "@/components/ui/sheet";
import { ToastProvider, useNotify } from "@/components/ui/toast";
import { Command } from "@/components/ui/command";
import { AppearanceProvider, applyAppearance, ThemeButton } from "@/components/shared/appearance";
import { SignIn } from "@/components/shared/auth";
import { AccountSettings } from "@/components/shared/account-settings";
import { DeleteChanges, Operation } from "@/components/shared/changes";
import { Policies } from "@/pages/policies";
import { RuleEditor } from "@/components/shared/rule-editor";
import { Dns, NetworkRoutes } from "@/pages/resources";
import { Dashboard, RecentDeliveries } from "@/pages/dashboard";
import { Devices, Networks } from "@/pages/devices";
import { Admission, IssueKey } from "@/pages/people";
import { AuditLog, OrganizationSettings } from "@/pages/settings";
import { DeploySatellite, EdgeNodes } from "@/pages/satellites";
import { Rbac } from "@/pages/rbac";
import "./style.css";

const pages = {
  dashboard: [LayoutDashboard, Dashboard, "dashboard"],
  devices: [Laptop, Devices, "devices"],
  edges: [Server, EdgeNodes, "satellites"],
  keys: [KeyRound, Admission, "enrollmentKeys"],
  networks: [Network, Networks, "networks"],
  routes: [Route, NetworkRoutes, "routes"],
  resources: [Globe2, Dns, "dns"],
  policies: [ShieldCheck, Policies, "policies"],
  people: [UsersRound, Rbac, "team"],
  audit: [ScrollText, AuditLog, "audit"],
  settings: [Settings, OrganizationSettings, "settings"],
} as const;

const groups = [
  ["overview", ["dashboard"]],
  ["nodes", ["devices", "edges", "keys"]],
  ["networking", ["networks", "routes", "resources"]],
  ["security", ["policies", "people"]],
  ["system", ["audit", "settings"]],
] as const;

function readRoute() {
  const [path, search] = location.hash.replace(/^#\/?/, "").split("?");
  const [name, id] = path.split("/");
  const query = new URLSearchParams(search);
  const tab = query.get("tab");
  if (!id && (name === "devices" && (tab === "edges" || tab === "keys") ||
      name === "networks" && tab === "routes")) {
    return { page: tab, query: new URLSearchParams(), id: "" } as const;
  }
  const key = name === "dns" ? "resources" : name === "members" ? "people" : name;
  const page = Object.hasOwn(pages, key) ? key as Page : "devices";
  if (page === "devices") {
    if (id || tab !== "pending") query.delete("tab");
    if (!["online", "offline"].includes(query.get("status") ?? "")) query.delete("status");
    if (!["25", "50"].includes(query.get("size") ?? "")) query.delete("size");
  }
  return { page, query, id: page === "devices" || page === "edges" ? id ?? "" : "" };
}

function route(page: Page, query: URLSearchParams, id = "") {
  return "#/" + page + (id ? "/" + id : "") + (query.size ? "?" + query : "");
}

function Console({ data, request, refresh, language, signOut }: {
  data: Inventory; request: Request; refresh: () => Promise<void>; language: () => void; signOut: () => Promise<void>;
}) {
  const [selected, setPage] = useState(readRoute);
  const position = useRef<number>(history.state?.position ?? 0);
  const [target, setTarget] = useState({ id: selected.id, sequence: 0 });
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
  const [deletion, setDeletion] = useState<{ changes: Change[]; applied?: () => void; revision: number }>();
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
    devices: can("devices:read"),
    edges: can("satellites:read"),
    keys: canEnroll || can("devices:read") && !!data.credentials,
    networks: can("networks:read"),
    routes: can("resources:read"),
    resources: can("resources:read") || can("policies:read"),
    policies: can("policies:read"),
    people: !!data.roles || can("settings:read") || data.groups.length > 0 || can("members:read"),
    audit: can("audit:read", true), settings: can("settings:read", true),
  };
  const available = (Object.keys(pages) as Page[]).filter(key => visible[key]);
  const requested = selected.page === "devices" && selected.id && visible.edges &&
    data.satellites.some(node => node.id === selected.id) ? "edges" : selected.page;
  const page = visible[requested] ? requested : available[0] ?? "devices";
  const NodePage = page === "edges" ? EdgeNodes : Devices;
  const Content = pages[page][1];
  const close = () => open("");
  const current = route(page, selected.query, page === requested ? selected.id : "");
  const canLeave = useCallback(() => !draftDirty || window.confirm(t("discardPolicyDraft")), [draftDirty, t]);
  function push(hash: string) {
    if (hash === location.hash) return;
    history.pushState({ position: ++position.current }, "", hash);
  }
  function setQuery(key: "tab" | "status" | "size", value: string) {
    const query = new URLSearchParams(selected.query);
    if (!value) query.delete(key);
    if (value) query.set(key, value);
    push(route(page, query));
    setPage({ page, query, id: "" });
    if (target.id) setTarget({ ...target, id: "" });
  }
  const navigate = useCallback((next: ReturnType<typeof readRoute>, id = next.id) => {
    open("");
    setDeletion(undefined);
    setProgress(undefined);
    setPage(next);
    setTarget(previous => ({ id, sequence: previous.sequence + 1 }));
    document.querySelector("[data-slot=inset]")?.scrollTo(0, 0);
    if (innerWidth <= 760) collapse(true);
  }, []);
  function show(next: Destination, id = "") {
    if (next !== "policies" && !canLeave()) return;
    const targetId = next === "devices" || next === "edges" ? id : "";
    push(next === "pending" ? "#/devices?tab=pending" : route(next, new URLSearchParams(), targetId));
    navigate(readRoute(), id);
  }
  useLayoutEffect(() => {
    if (location.hash !== current || history.state?.position !== position.current) {
      history.replaceState({ position: position.current }, "", current);
    }
    function restore() {
      if (location.hash === current) return;
      const next = readRoute();
      if (next.page !== "policies" && !canLeave()) {
        const delta = position.current - history.state?.position;
        if (delta) return history.go(delta);
        history.replaceState({ position: position.current }, "", current);
        return;
      }
      position.current = history.state?.position ?? position.current + 1;
      navigate(next);
    }
    window.addEventListener("hashchange", restore);
    return () => window.removeEventListener("hashchange", restore);
  }, [current, navigate, canLeave]);
  async function logout() {
    if (!canLeave()) return;
    await signOut();
    history.replaceState(null, "", location.pathname + location.search);
  }
  useEffect(() => {
    document.title = t(pages[page][2]) + " · MeshTern";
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
    setDeletion(undefined);
    await refresh();
    notify(message, operation.required_executors > 0 ? {
      action: { label: t("viewSync"), run: () => showSync(operation) },
    } : undefined);
  }
  const canPublishPolicies = delegated || can("policies:write") && can("policies:deploy");
  async function submit(changes: Change[], applied?: () => void, revision = data.policy_rev) {
    try {
      const { base_policy_rev, conflicts } = await request<Preview>("/policy/preview", { body: { changes } });
      if (conflicts.length) {
        const nodes = new Map([...data.devices, ...data.satellites].map(node => [node.id, node.name]));
        throw new Failure(409, "CONFLICTING_EXITS", conflicts.map(id => nodes.get(id) ?? id).join(", "));
      }
      if (base_policy_rev !== revision) throw new Failure(409, "STALE_PREVIEW");
      const operation = await request<Progress>("/policy/changes", {
        key: crypto.randomUUID(), revision: base_policy_rev, body: { base_policy_rev, changes },
      });
      applied?.();
      const gateway = changes.some(item => item.action === "put_rule" &&
        item.rule.target.kind === "subnet" && item.rule.target.include_gateway);
      await track(operation, t(gateway ? "gatewaySaved" : changes.every(item => item.action.endsWith("rule")) ? "policySaved" : "servicesSaved"));
    } catch (error) {
      if (error instanceof Failure && error.message === "STALE_PREVIEW") await refresh();
      throw error;
    }
  }
  return <Workspace.Provider value={{
    data, request, refresh, show, query: selected.query, setQuery, track, notify, showSync, canPublishPolicies, setDraftDirty, can, delegated, canDeploy, canEnroll,
    deploy: () => open("deploy"), enroll: () => open("enroll"), newPolicy: () => open("policy"),
    applyChanges: async (changes, applied) => {
      if (changes.some(change => change.action.startsWith("remove_"))) {
        setDeletion({ changes, applied, revision: data.policy_rev });
        return;
      }
      await submit(changes, applied);
    },
  }}>
    <a className="fixed -top-[8em] left-[1em] z-4 bg-card p-3 focus:top-[1em]" href="#main" onClick={event => {
      event.preventDefault();
      document.getElementById("main")?.focus();
    }}>{t("skipToContent")}</a>
    <div className={cn(
      "grid h-dvh grid-cols-[48px_minmax(0,1fr)] min-[1480px]:[body:has([data-slot=sheet])_&]:pr-[420px]",
      "pt-[env(safe-area-inset-top)] pb-[env(safe-area-inset-bottom)]",
      collapsed ? "min-[761px]:grid-cols-[64px_minmax(0,1fr)]" : "min-[761px]:grid-cols-[224px_minmax(0,1fr)]",
    )}>
      <aside className={cn(
        "flex flex-col overflow-y-auto overscroll-contain border-r bg-shell px-1 min-[761px]:px-3",
        !collapsed && "max-[761px]:fixed max-[761px]:inset-y-0 max-[761px]:left-0 max-[761px]:z-3 max-[761px]:w-56",
      )}>
        <Brand collapsed={collapsed} />
        <nav aria-label={t("management")}>
          {groups.map(([title, keys]) => keys.some(key => visible[key]) && <section key={title} className="my-4.5">
            {!collapsed && title !== "overview" && <small className="px-[11px] pb-1.5 text-[12px] font-medium">{t(title)}</small>}
            {keys.map(key => {
              if (!visible[key]) return null;
              const Icon = pages[key][0];
              return <Button key={key} variant="ghost"
                className={cn("relative mb-0.5 h-10 w-full justify-start gap-3 rounded-lg border border-transparent hover:bg-muted aria-[current=page]:border-primary/15 aria-[current=page]:bg-sidebar-active aria-[current=page]:text-brand aria-[current=page]:shadow-xs",
                  "aria-[current=page]:before:absolute aria-[current=page]:before:left-0 aria-[current=page]:before:h-5 aria-[current=page]:before:w-0.75 aria-[current=page]:before:rounded-full aria-[current=page]:before:bg-primary",
                  collapsed && "justify-center px-0 has-[>svg]:px-0")}
                title={t(pages[key][2])} aria-label={t(pages[key][2])} aria-current={key === page ? "page" : undefined}
                onClick={() => show(key)}><Icon />{!collapsed && <span>{t(pages[key][2])}</span>}</Button>;
            })}
          </section>)}
        </nav>
        {!collapsed && <small className="mt-auto px-[11px] pb-1.5 text-[12px] font-medium">{t("communityEdition")}</small>}
      </aside>
      <section data-slot="inset" className="col-start-2 min-w-0 overflow-auto overscroll-contain scroll-pt-16 bg-background">
        <header className={cn(
          "sticky top-0 z-2 flex h-14 items-center gap-0.5 border-b bg-background/95 px-1.5 min-[761px]:gap-1.5 min-[761px]:px-4",
          !collapsed && "max-[761px]:pointer-events-none max-[761px]:z-4 max-[761px]:bg-transparent max-[761px]:[&>:not(:first-child)]:invisible",
        )}>
          <Button variant="ghost" size="icon" aria-label={t("toggleSidebar")} aria-expanded={!collapsed}
            className={cn(!collapsed && "max-[761px]:pointer-events-auto max-[761px]:fixed max-[761px]:top-2 max-[761px]:left-[180px]")}
            onClick={() => collapse(!collapsed)}><PanelLeft /></Button>
          <div className="ml-1 hidden min-w-0 items-center gap-2.5 border-l pl-3.5 text-secondary-foreground min-[761px]:flex">
            <span className="truncate">{data.organization}</span> / <strong className="whitespace-nowrap text-foreground">{t(pages[page][2])}</strong>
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
              <span className="grid size-7 place-items-center rounded-full bg-brand-soft font-semibold text-brand ring-1 ring-primary/20">{actor.login.slice(0, 1).toUpperCase()}</span>
              <ChevronDown className="max-[761px]:hidden motion-safe:transition-transform motion-safe:duration-150 group-aria-expanded:rotate-180" />
            </>}>
            <small className="max-w-60 border-b px-3 py-2">{actor.login}</small>
            <Button role="menuitem" tabIndex={-1} variant="ghost" onClick={() => open("account")}>
              <UserCog />{t("accountSettings")}
            </Button>
            <Action role="menuitem" tabIndex={-1} variant="ghost" run={refresh}><RefreshCw />{t("refreshData")}</Action>
            <Button role="menuitem" tabIndex={-1} variant="ghost" onClick={() => open("help")}><CircleHelp />{t("help")}</Button>
            <Action role="menuitem" tabIndex={-1} variant="ghost" run={logout}><LogOut />{t("signOut")}</Action>
          </DropdownMenu>
        </header>
        <main id="main" tabIndex={-1}
          className="max-w-[1680px] p-3 focus-visible:-outline-offset-3 min-[761px]:p-[clamp(18px,2vw,36px)] max-[761px]:[&_h1]:text-[21px]">
          {actor.role === "support" && <div data-slot="notice" className={layout.notice}>
            {t("delegatedSupport")} · {data.organization}
            <Action variant="link" size="sm" run={logout}>{t("endSession")}</Action>
          </div>}
          <div key={page} className="motion-safe:animate-[enter-step_.15s_ease-out]">
            {page === "devices" || page === "edges" ? <NodePage key={target.id ? target.sequence : 0} initialId={target.id}
                clearTarget={() => {
                  setTarget({ ...target, id: "" });
                  setPage({ ...selected, page, id: "" });
                }} />
              : page === "networks" ? <Networks key={target.sequence} initialId={target.id} />
              : page === "policies" ? <Policies target={target} /> : <Content />}
          </div>
        </main>
      </section>
    </div>
    {panel === "search" && <Command close={close} groups={[
      { heading: t("pages"), items: available.map(key => ({
        id: key, label: t(pages[key][2]), icon: pages[key][0], run: () => show(key),
      })) },
      { heading: t("devicesAndEdges"), items: [
        ...data.devices.filter(device => can("devices:read") && !device.satellite),
        ...(can("satellites:read") ? data.satellites : []),
      ].map(node => ({
        id: node.id, label: deviceLabel(node), keywords: [node.os, node.hostname ?? "", ...node.tags],
        icon: "capabilities" in node ? Server : Laptop, run: () => show("capabilities" in node ? "edges" : "devices", node.id),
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
    {panel === "account" && <AccountSettings close={close} />}
    {panel === "history" && <Sheet title={t("recentChanges")} close={close}>
      <RecentDeliveries />
    </Sheet>}
    {panel === "deploy" && <DeploySatellite close={close} />}
    {panel === "enroll" && <IssueKey close={close} />}
    {panel === "policy" && canPublishPolicies && <RuleEditor close={close} readOnly={false} />}
    {deletion && <DeleteChanges changes={deletion.changes} close={() => setDeletion(undefined)}
      confirm={() => submit(deletion.changes, deletion.applied, deletion.revision)} />}
    {progress && <Operation key={progress.operation_id} initial={progress} close={() => setProgress(undefined)} />}
  </Workspace.Provider>;
}

const appearance = applyAppearance();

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

createRoot(document.getElementById("root")!).render(
  <AppearanceProvider initial={appearance}><App /></AppearanceProvider>,
);
