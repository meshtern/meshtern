import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Bell, BookOpen, ChevronDown, CircleHelp, Globe2, KeyRound, Laptop, Layers3, LogOut,
  Network, RefreshCw, ScrollText, Settings, ShieldCheck, UsersRound,
} from "lucide-react";
import { client, Failure, type Inventory, type Platform, type Progress, type Request, type Session } from "./api";
import {
  Action, Alert, Brand, dateTime, Empty, errorText, Language, Modal,
  useText, Workspace, type Page, type Text,
} from "./ui";
import { SignIn, CopyValue, PlatformAdmin } from "./auth";
import { ReviewDialog, Operation, type Review } from "./changes";
import { Policies } from "./policies";
import { Resources } from "./resources";
import { Devices, Networks } from "./devices";
import { Admission, People } from "./people";
import { AuditLog, OrganizationSettings } from "./settings";
import "./style.css";

const pages = {
  devices: [Laptop, Devices, "设备", "Devices"],
  people: [UsersRound, People, "成员", "Members"],
  networks: [Network, Networks, "网络", "Networks"],
  resources: [Layers3, Resources, "资源", "Resources"],
  policies: [ShieldCheck, Policies, "访问策略", "Access policies"],
  admission: [KeyRound, Admission, "入网规则", "Admission"],
  audit: [ScrollText, AuditLog, "审计", "Audit"],
  settings: [Settings, OrganizationSettings, "设置", "Settings"],
} as const;

function Console({ data, request, refresh, language, signOut }: {
  data: Inventory; request: Request; refresh: () => Promise<void>; language: () => void; signOut: () => void;
}) {
  const [page, show] = useState<Page>("policies");
  const [panel, open] = useState("");
  const [review, setReview] = useState<Review>();
  const [progress, setProgress] = useState<Progress>();
  const [history, setHistory] = useState<{ id: string; rev: number; accepted: number }[]>([]);
  const t = useText();
  const actor = data.actor;
  const authorized = actor.role === "admin" || actor.role === "auditor";
  const Content = pages[page][1];
  useEffect(() => {
    document.title = t(pages[page][2], pages[page][3]) + " · MeshTern";
  }, [page, t]);
  function track(operation: Progress) {
    open("");
    setReview(undefined);
    setProgress(operation);
    void refresh();
  }
  const close = () => open("");
  return <Workspace.Provider value={{
    data, request, refresh, show, track,
    preview: async (changes, title, inspect = false) => {
      const result = await request<Review["result"]>("/policy/preview", { body: { changes } });
      if (result.base_policy_rev !== data.policy_rev) await refresh();
      setReview({ result, changes, title, inspect, key: crypto.randomUUID() });
    },
  }}>
    <a className="skip" href="#main">{t("跳到主要内容", "Skip to content")}</a>
    <header className="mast">
      <div className="bounds">
        <Brand />
        <button className="quiet org" onClick={() => open("org")}>
          <span className="truncate">{data.organization}</span><ChevronDown />
        </button>
        <div className="spacer" />
        <button className="quiet help" onClick={() => open("help")} aria-label={t("在线帮助", "Help")}>
          <CircleHelp /><span>{t("在线帮助", "Help")}</span>
        </button>
        <Action className="quiet bell" aria-label={t("最近下发", "Recent deliveries")} run={async () => {
          setHistory(await request<typeof history>("/operations"));
          open("history");
        }}><Bell /></Action>
        <button className="quiet account" onClick={() => open("account")} aria-label={actor.login}>
          <span className="avatar" aria-hidden="true">{actor.login.slice(0, 1).toUpperCase()}</span>
          <span className="truncate">{actor.login}</span><ChevronDown />
        </button>
      </div>
    </header>
    <nav aria-label={t("管理", "Management")}>
      <div className="bounds">
        {(Object.keys(pages) as Page[]).map(key => {
          if (!authorized && key === "audit") return null;
          const [Icon, , zh, en] = pages[key];
          return <button key={key} aria-current={key === page ? "page" : undefined}
            onClick={event => {
              show(key);
              event.currentTarget.scrollIntoView({ block: "nearest", inline: "nearest" });
            }}><Icon />{t(zh, en)}</button>;
        })}
      </div>
    </nav>
    <main className="bounds" id="main" tabIndex={-1}>
      {actor.role === "support" && <div className="notice">
        {t("限时代维", "Delegated support")} · {data.organization}
        <button className="link" onClick={signOut}>{t("退出代维", "End session")}</button>
      </div>}
      <Content />
    </main>
    {panel === "account" && <Modal title={actor.login} close={close}>
      <div className="records">
        <button onClick={language} className="quiet"><Globe2 />{t("English", "中文")}</button>
        <Action className="quiet" run={async () => { await refresh(); close(); }}>
          <RefreshCw />{t("刷新数据", "Refresh data")}
        </Action>
        <button className="quiet" onClick={signOut}><LogOut />{t("退出账号", "Sign out")}</button>
      </div>
    </Modal>}
    {panel === "org" && <Modal title={data.organization} close={close}>
      <p>{t("组织 ID", "Organization ID")}</p>
      <CopyValue text={actor.tenant} />
      <button onClick={signOut}>{t("切换组织", "Switch organization")}</button>
    </Modal>}
    {panel === "history" && <Modal title={t("最近下发", "Recent deliveries")} close={close}>
      <div className="records">
        {history.map(item => <Action run={async () => track(await request<Progress>(`/operations/${item.id}`))}
          key={item.id} className="quiet">
          {t("策略版本 ", "Revision ")}{item.rev}<small>{dateTime(item.accepted)}</small></Action>)}
        {!history.length && <Empty title={t("暂无下发记录", "No deliveries")} />}
      </div>
    </Modal>}
    {panel === "help" && <Modal title={t("在线帮助", "Help")} close={close}>
      <h3><BookOpen />{t("接入组织", "Onboarding")}</h3>
      <p>{t("先建立网络并配置组的入网规则，再将成员加入组。匹配自动准入条件的员工登录后即可加入网络。",
        "Create a network, configure admission for a group, then add members. Employees who meet the automatic admission rules can join after sign-in.")}</p>
      <h3>{t("授权访问", "Grant access")}</h3>
      <p>{t("在资源中选择目标设备，创建访问策略并指定来源和服务。提交后在铃铛菜单中按设备核对下发结果。",
        "Choose a destination device under Resources. Add a policy with a source and service. Use the bell menu to check delivery to each device.")}</p>
      <p>{t("关系图显示规则的授权方向。实际访问还受设备状态、有效期和其他条件限制。",
        "The graph shows policy direction. Device status, dates and other conditions determine effective access.")}</p>
    </Modal>}
    {review && <ReviewDialog key={review.key} review={review} close={() => setReview(undefined)} />}
    {progress && <Operation initial={progress} close={() => setProgress(undefined)} />}
  </Workspace.Provider>;
}

type View = { platform: Platform } | { inventory: Inventory };

function App() {
  const [zh, setChinese] = useState(() => (localStorage.getItem("language") ?? navigator.language).startsWith("zh"));
  const t = useCallback<Text>((chinese, english) => zh ? chinese : english, [zh]);
  const [auth, setAuth] = useState<Session>();
  const [view, setView] = useState<View>();
  const [message, setMessage] = useState("");
  const request = useMemo(() => client(auth), [auth]);
  const inFlight = useRef<AbortController | null>(null);
  useEffect(() => { document.documentElement.lang = zh ? "zh-CN" : "en"; }, [zh]);
  function language() {
    localStorage.setItem("language", zh ? "en" : "zh");
    setChinese(!zh);
  }
  async function enter(session: Session) {
    const call = client(session);
    const next = session.tenant
      ? { inventory: await call<Inventory>("/inventory") }
      : { platform: await call<Platform>("/tenants") };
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
      const next = auth.tenant
        ? { inventory: await request<Inventory>("/inventory", { signal }) }
        : { platform: await request<Platform>("/tenants", { signal }) };
      if (!signal.aborted) {
        setView(next);
        setMessage("");
      }
    } catch (failure) {
      if (signal.aborted) return;
      if (auth.delegation || (failure instanceof Failure && [401, 403, 404].includes(failure.status))) {
        setAuth(undefined);
        setView(undefined);
      }
      setMessage(errorText(t, failure));
    }
  }, [auth, request, t]);
  useEffect(() => {
    if (!auth) return;
    const timer = setInterval(refresh, auth.delegation ? 2500 : 15000);
    window.addEventListener("focus", refresh);
    return () => {
      clearInterval(timer);
      window.removeEventListener("focus", refresh);
      inFlight.current?.abort();
    };
  }, [auth, refresh]);
  function signOut() {
    inFlight.current?.abort();
    if (auth?.tenant && !auth.delegation) {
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
    {view && "platform" in view && <PlatformAdmin data={view.platform} request={request}
      refresh={refresh} language={language} signOut={signOut}
      delegate={(tenant, delegation) => enter({ token: auth!.token, tenant, delegation })} />}
    {view && "inventory" in view && <Console data={view.inventory} request={request}
      language={language} refresh={refresh} signOut={signOut} />}
  </Language.Provider>;
}

createRoot(document.getElementById("root")!).render(<App />);
