import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Bell, ChevronDown, CircleHelp, Globe2, KeyRound, Laptop, Layers3, LayoutDashboard, LogOut, Moon,
  Network, PanelLeft, RefreshCw, Satellite, ScrollText, Search, Settings, ShieldCheck,
  Sun, UsersRound,
} from "lucide-react";
import { client, Failure, type Delivery, type Inventory, type Progress, type Request, type Session } from "@/lib/api";
import { Action, Alert, Brand, dateTime, Empty, errorText, Language, Modal, useText, Workspace, type Page } from "@/components/shared/ui";
import { translator } from "@/i18n";
import { Command } from "@/components/ui/command";
import { SignIn } from "@/components/shared/auth";
import { ReviewDialog, Operation, type Review } from "@/components/shared/changes";
import { Policies } from "@/pages/policies";
import { RuleEditor } from "@/components/shared/rule-editor";
import { Resources } from "@/pages/resources";
import { Devices, Networks } from "@/pages/devices";
import { Admission, IssueKey } from "@/pages/people";
import { AuditLog, OrganizationSettings } from "@/pages/settings";
import { Dashboard } from "@/pages/dashboard";
import { Satellites, DeploySatellite } from "@/pages/satellites";
import { Rbac } from "@/pages/rbac";
import "./style.css";

const pages = {
  dashboard: [LayoutDashboard, Dashboard],
  satellites: [Satellite, Satellites],
  devices: [Laptop, Devices],
  networks: [Network, Networks],
  resources: [Layers3, Resources],
  policies: [ShieldCheck, Policies],
  rbac: [UsersRound, Rbac],
  admission: [KeyRound, Admission],
  audit: [ScrollText, AuditLog],
  settings: [Settings, OrganizationSettings],
} as const;

const groups = [
  ["overview", ["dashboard"]],
  ["network", ["satellites", "devices", "networks", "resources"]],
  ["security", ["policies", "rbac", "admission"]],
  ["system", ["audit", "settings"]],
] as const;

function Console({ data, request, refresh, language, signOut }: {
  data: Inventory; request: Request; refresh: () => Promise<void>; language: () => void; signOut: () => void;
}) {
  const [page, setPage] = useState<Page>("dashboard");
  const [collapsed, collapse] = useState(() => window.innerWidth < 960);
  useEffect(() => {
    const compact = matchMedia("(max-width: 960px)");
    const adapt = () => collapse(compact.matches);
    compact.addEventListener("change", adapt);
    return () => compact.removeEventListener("change", adapt);
  }, []);
  const [dark, setDark] = useState(() => localStorage.theme === "dark");
  const [panel, open] = useState("");
  const [review, setReview] = useState<Review>();
  const [progress, setProgress] = useState<Progress>();
  const [history, setHistory] = useState<Delivery[]>([]);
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
    dashboard: true, satellites: can("satellites:read"), devices: can("devices:read"),
    networks: can("networks:read"), resources: can("resources:read"), policies: can("policies:read"),
    rbac: !!data.roles || can("settings:read"),
    admission: can("members:read") || canEnroll || !!data.credentials,
    audit: can("audit:read", true), settings: can("settings:read"),
  };
  const Content = pages[page][1];
  const close = () => open("");
  function show(next: Page) {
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
    preview: async (changes, title, inspect = false) => {
      const result = await request<Review["result"]>("/policy/preview", { body: { changes } });
      if (result.base_policy_rev !== data.policy_rev) await refresh();
      const publish = delegated || changes.every(change =>
        can(change.action.endsWith("rule") ? "policies:deploy" : "resources:deploy"));
      setReview({ result, changes, title, inspect: inspect || !publish, key: crypto.randomUUID() });
    },
  }}>
    <a className="skip" href="#main">{t("skipToContent")}</a>
    <div className={collapsed ? "shell collapsed" : "shell"}>
      <aside>
        <Brand />
        <nav aria-label={t("management")}>
          {groups.map(([title, keys]) => keys.some(key => visible[key]) && <section key={title}>
            <small>{t(title)}</small>
            {keys.map(key => {
              if (!visible[key]) return null;
              const Icon = pages[key][0];
              return <button key={key} title={t(key)} aria-label={t(key)} aria-current={key === page ? "page" : undefined}
                onClick={() => show(key)}><Icon /><span>{t(key)}</span></button>;
            })}
          </section>)}
        </nav>
        <small className="edition">{t("communityEdition")}</small>
      </aside>
      <section className="inset">
        <header className="mast">
          <button className="icon" aria-label={t("toggleSidebar")} aria-expanded={!collapsed}
            onClick={() => collapse(!collapsed)}><PanelLeft /></button>
          <div className="crumb"><span className="truncate">{data.organization}</span> / <strong>{t(page)}</strong></div>
          <button className="palette push" onClick={() => open("search")} aria-label={t("quickSearch")}>
            <Search /><span>{t("quickSearch")}</span><kbd>⌘K</kbd>
          </button>
          <button className="icon" aria-label={dark ? t("lightMode") : t("darkMode")}
            onClick={() => {
              localStorage.theme = dark ? "light" : "dark";
              document.documentElement.dataset.theme = localStorage.theme;
              setDark(!dark);
            }}>{dark ? <Sun /> : <Moon />}</button>
          <button className="quiet language" onClick={language} aria-label={t("language")}>
            <Globe2 /><span>{t("languageShort")}</span>
          </button>
          <Action className="icon" aria-label={t("recentDeliveries")} run={async () => {
            setHistory(await request<Delivery[]>("/operations"));
            open("history");
          }}><Bell /></Action>
          <button className="quiet account" onClick={() => open("account")} aria-label={actor.login}>
            <span className="avatar">{actor.login.slice(0, 1).toUpperCase()}</span><ChevronDown />
          </button>
        </header>
        <main id="main" tabIndex={-1}>
          {actor.role === "support" && <div className="notice">
            {t("delegatedSupport")} · {data.organization}
            <button className="link" onClick={signOut}>{t("endSession")}</button>
          </div>}
          <Content />
        </main>
      </section>
    </div>
    {panel === "search" && <Command close={close} items={(Object.keys(pages) as Page[]).filter(key => visible[key])
      .map(key => ({ label: t(key), icon: pages[key][0], run: () => show(key) }))} />}
    {panel === "account" && <Modal title={actor.login} close={close}>
      <div className="records">
        <Action className="quiet" run={async () => { await refresh(); close(); }}>
          <RefreshCw />{t("refreshData")}
        </Action>
        <button className="quiet" onClick={() => open("help")}><CircleHelp />{t("help")}</button>
        <button className="quiet" onClick={signOut}><LogOut />{t("signOut")}</button>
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
      <div className="records">
        {history.map(item => <Action run={async () => track(await request<Progress>(`/operations/${item.id}`))}
          key={item.id} className="quiet">
          {t("revision")}{item.rev}<small>{dateTime(item.accepted)}</small></Action>)}
        {!history.length && <Empty title={t("noDeliveries")} />}
      </div>
    </Modal>}
    {panel === "deploy" && <DeploySatellite close={close} />}
    {panel === "enroll" && <IssueKey close={close} />}
    {panel === "policy" && <RuleEditor close={close} readOnly={false} />}
    {review && <ReviewDialog key={review.key} review={review} close={() => setReview(undefined)} />}
    {progress && <Operation initial={progress} close={() => setProgress(undefined)} />}
  </Workspace.Provider>;
}

document.documentElement.dataset.theme = localStorage.theme ?? "light";

function App() {
  const [zh, setChinese] = useState(() => (localStorage.getItem("language") ?? navigator.language).startsWith("zh"));
  const t = useMemo(() => translator(zh), [zh]);
  const [auth, setAuth] = useState<Session>();
  const [view, setView] = useState<Inventory>();
  const [message, setMessage] = useState("");
  const request = useMemo(() => client(auth), [auth]);
  const inFlight = useRef<AbortController | null>(null);
  useEffect(() => { document.documentElement.lang = zh ? "zh-CN" : "en-US"; }, [zh]);
  function language() {
    localStorage.setItem("language", zh ? "en" : "zh");
    setChinese(!zh);
  }
  async function enter(session: Session) {
    const next = await client(session)<Inventory>("/inventory");
    inFlight.current?.abort();
    setAuth(session);
    setView(next);
    setMessage("");
  }
  const refresh = useCallback(async () => {
    if (!auth) return;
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
        setAuth(undefined);
        setView(undefined);
      }
      setMessage(errorText(t, failure));
    }
  }, [auth, request, t]);
  useEffect(() => {
    if (!auth) return;
    const timer = setInterval(refresh, 15000);
    window.addEventListener("focus", refresh);
    return () => {
      clearInterval(timer);
      window.removeEventListener("focus", refresh);
      inFlight.current?.abort();
    };
  }, [auth, refresh]);
  function signOut() {
    inFlight.current?.abort();
    if (auth) {
      void client({ token: auth.token })("/logout", { method: "POST" })
        .catch(failure => setMessage(errorText(t, failure)));
    }
    document.title = "MeshTern";
    setView(undefined);
    setAuth(undefined);
    setMessage("");
  }
  return <Language.Provider value={t}>
    {!view && <SignIn enter={enter} language={language} message={message} />}
    {view && <Alert message={message} />}
    {view && <Console data={view} request={request}
      language={language} refresh={refresh} signOut={signOut} />}
  </Language.Provider>;
}

createRoot(document.getElementById("root")!).render(<App />);
