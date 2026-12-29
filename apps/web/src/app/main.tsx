import { Button } from "@/components/ui/button";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Bell, ChevronDown, CircleHelp, Globe2, Laptop, LayoutDashboard, Server, LogOut,
  Network, PanelLeft, RefreshCw, ScrollText, Search, Settings, ShieldCheck,
  UsersRound,
} from "lucide-react";
import { client, Failure, type Inventory, type Progress, type Request } from "@/lib/api";
import { Action, Alert, applyTheme, Brand, errorText, Language, Modal, ThemeButton, useText, Workspace, type Destination, type Page } from "@/components/shared/ui";
import { translator } from "@/i18n";
import { cn } from "@/components/ui/cn";
import { Command } from "@/components/ui/command";
import { SignIn } from "@/components/shared/auth";
import { ReviewDialog, Operation, type Review } from "@/components/shared/changes";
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

function Console({ data, request, refresh, language, signOut }: {
  data: Inventory; request: Request; refresh: () => Promise<void>; language: () => void; signOut: () => Promise<void>;
}) {
  const [selected, setPage] = useState<Destination>("devices");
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
  function show(next: Destination) {
    close();
    setPage(next);
    document.querySelector(".inset")?.scrollTo(0, 0);
    if (innerWidth < 760) collapse(true);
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
  function track(operation: Progress) {
    close();
    setReview(undefined);
    setProgress(operation);
    void refresh();
  }
  return <Workspace.Provider value={{
    data, request, refresh, show, track, can, delegated, canDeploy, canEnroll,
    deploy: () => open("deploy"), enroll: () => open("enroll"), newPolicy: () => open("policy"),
    preview: async (changes, title, mode, applied) => {
      const result = await request<Review["result"]>("/policy/preview", { body: { changes } });
      const outdated = result.base_policy_rev !== data.policy_rev;
      if (outdated) await refresh();
      const publish = delegated || changes.every(change =>
        can(change.action.endsWith("rule") ? "policies:deploy" : "resources:deploy"));
      const review = { result, changes, title, applied, inspect: mode === "inspect" || !publish, key: crypto.randomUUID() };
      setReview(review);
    },
  }}>
    <a className="skip" href="#main">{t("skipToContent")}</a>
    <div className={collapsed ? "shell collapsed" : "shell"}>
      <aside>
        <Brand />
        <nav aria-label={t("management")}>
          {groups.map(([title, keys]) => keys.some(key => visible[key]) && <section key={title}>
            {title !== "overview" && <small>{t(title)}</small>}
            {keys.map(key => {
              if (!visible[key]) return null;
              const Icon = pages[key][0];
              return <Button key={key} variant="ghost"
                className={cn("mb-0.5 h-10 w-full justify-start gap-3 border border-transparent hover:bg-muted aria-[current=page]:border-border aria-[current=page]:bg-sidebar-active aria-[current=page]:text-foreground aria-[current=page]:shadow-xs",
                  collapsed && "justify-center px-0 has-[>svg]:px-0")}
                title={t(key)} aria-label={t(key)} aria-current={key === page ? "page" : undefined}
                onClick={() => show(key)}><Icon /><span>{t(key)}</span></Button>;
            })}
          </section>)}
        </nav>
        <small className="edition">{t("communityEdition")}</small>
      </aside>
      <section className="inset">
        <header className="mast">
          <Button variant="ghost" size="icon" aria-label={t("toggleSidebar")} aria-expanded={!collapsed}
            onClick={() => collapse(!collapsed)}><PanelLeft /></Button>
          <div className="crumb"><span className="truncate">{data.organization}</span> / <strong>{t(page)}</strong></div>
          <Button variant="outline" size="sm" className="palette ml-auto bg-muted text-secondary-foreground min-[1161px]:mr-2 min-[1161px]:w-64 min-[1161px]:justify-start max-[760px]:size-9 max-[760px]:border-none max-[760px]:bg-transparent max-[760px]:shadow-none" onClick={() => open("search")} aria-label={t("quickSearch")}>
            <Search /><span>{t("quickSearch")}</span><kbd aria-hidden="true" className="ml-auto rounded border bg-card px-1 text-xs text-muted-foreground">⌘&nbsp;K</kbd>
          </Button>
          <ThemeButton />
          <Button variant="ghost" className="language has-[>svg]:px-2" onClick={language} aria-label={t("language")}>
            <Globe2 /><span>{t("languageShort")}</span>
          </Button>
          <Button variant="ghost" size="icon" aria-label={t("recentDeliveries")} onClick={() => open("history")}><Bell /></Button>
          <Button variant="ghost" className="account has-[>svg]:px-1.5" onClick={() => open("account")} aria-label={actor.login}>
            <span className="avatar">{actor.login.slice(0, 1).toUpperCase()}</span><ChevronDown />
          </Button>
        </header>
        <main id="main" tabIndex={-1}>
          {actor.role === "support" && <div className="notice">
            {t("delegatedSupport")} · {data.organization}
            <Action variant="link" size="sm" run={signOut}>{t("endSession")}</Action>
          </div>}
          {page === "devices" ? <Devices key={selected} initialTab={selected} /> : <Content />}
        </main>
      </section>
    </div>
    {panel === "search" && <Command close={close} items={available
      .map(key => ({ label: t(key), icon: pages[key][0], run: () => show(key) }))} />}
    {panel === "account" && <Modal title={actor.login} close={close}>
      <div className="records">
        <Action variant="ghost" run={async () => { await refresh(); close(); }}>
          <RefreshCw />{t("refreshData")}
        </Action>
        <Button variant="ghost" onClick={() => open("help")}><CircleHelp />{t("help")}</Button>
        <Action variant="ghost" run={signOut}><LogOut />{t("signOut")}</Action>
      </div>
    </Modal>}
    {panel === "help" && <Modal title={t("help")} close={close}>
      <h3>{t("gettingStarted")}</h3>
      <p>{t("gettingStartedHint")}</p>
      <h3>{t("grantPolicy")}</h3>
      <p>{t("grantHint")}</p>
      <p>{t("graphHint")}</p>
    </Modal>}
    {panel === "history" && <Modal title={t("recentDeliveries")} close={close}>
      <RecentDeliveries />
    </Modal>}
    {panel === "deploy" && <DeploySatellite close={close} />}
    {panel === "enroll" && <IssueKey close={close} />}
    {panel === "policy" && <RuleEditor close={close} readOnly={false} />}
    {review && <ReviewDialog key={review.key} review={review} close={() => setReview(undefined)} />}
    {progress && <Operation initial={progress} close={() => setProgress(undefined)} />}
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
    {checking && <main className="grid min-h-dvh place-items-center" role="status">{t("connecting")}</main>}
    {!checking && !view && <SignIn enter={enter} language={language} message={message} />}
    {view && <Alert message={message} />}
    {view && <Console data={view} request={request}
      language={language} refresh={refresh} signOut={signOut} />}
  </Language.Provider>;
}

createRoot(document.getElementById("root")!).render(<App />);
