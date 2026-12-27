import { useEffect, useState } from "react";
import { ArrowLeft, Building2, Copy, Globe2, KeyRound, LogOut, Plus } from "lucide-react";
import { client, type Platform, type Session, type Actor, type Request } from "./api";
import { Action, ActionForm, Alert, Brand, Modal, useText, value } from "./ui";

export function SignIn({ enter, language, message }: {
  enter: (auth: Session) => Promise<void>; language: () => void; message: string;
}) {
  const t = useText();
  const [{ callback, code, state, tenant, expectedState }] = useState(() => {
    const query = new URLSearchParams(location.search);
    return {
      callback: location.pathname === "/oidc/callback",
      state: query.get("state"),
      code: query.get("code"),
      tenant: sessionStorage.getItem("oidc.tenant"),
      expectedState: sessionStorage.getItem("oidc.state"),
    };
  });
  useEffect(() => {
    if (!callback) return;
    history.replaceState({}, "", "/");
    sessionStorage.removeItem("oidc.tenant");
    sessionStorage.removeItem("oidc.state");
  }, [callback]);
  const [mode, setMode] = useState<"platform" | "login" | "code" | "oidc" | "sso">(() => {
    if (!callback || message || !code || !state) return "login";
    if (!expectedState) return "code";
    return state === expectedState && tenant ? "oidc" : "login";
  });
  const [organization, setOrganization] = useState(tenant ?? "");
  const login = mode === "login";
  const platform = mode === "platform";
  const title = { login: t("登录组织", "Sign in"), platform: t("平台管理", "Platform access"),
    code: t("返回客户端", "Return to the app"), oidc: t("完成登录", "Finish sign-in"),
    sso: t("组织单点登录", "Single sign-on") }[mode];
  async function submit(form: FormData) {
    if (platform) return enter({ token: value(form, "operator") });
    if (mode === "sso") {
      const { url } = await client()<{ url: string }>("/oidc/start", { body: { tenant: organization } });
      sessionStorage.setItem("oidc.tenant", organization);
      sessionStorage.setItem("oidc.state", new URL(url).searchParams.get("state")!);
      location.assign(url);
      return;
    }
    const mfa = value(form, "mfa") || null;
    const response = login
      ? await client()<Session>("/login", { body: {
          login: value(form, "login"), tenant: organization, password: form.get("password"), code: mfa,
        } })
      : await client()<Session>("/oidc/complete", { body: { tenant, state, code, mfa } });
    await enter({ token: response.token, tenant: organization });
  }
  return <main className="auth">
    <div className="auth-top"><Brand />
      <button onClick={language} className="quiet"><Globe2 />{t("English", "中文")}</button>
    </div>
    <section className="signin">
      <div className="sign-art">
        <img src="/team.png" alt="" />
      </div>
      <div className="sign-form">
        <h1>{title}</h1>
        <Alert message={message || (callback && login ? t("授权已取消或登录状态无效", "Canceled or invalid sign-in") : "")} />
        {mode === "code" && <>
          <p>{t("将一次性授权码粘贴到登录窗口", "Paste this one-time code into your app")}</p>
          <CopyValue text={code!} />
        </>}
        {mode !== "code" && <ActionForm key={mode} run={submit}
          label={mode === "sso" ? t("前往身份提供方", "Continue to provider") : t("登录", "Sign in")}>
          {(login || mode === "sso") && <label>{t("组织 ID", "Organization ID")}
            <input required autoComplete="organization" value={organization}
              onChange={event => setOrganization(event.target.value.trim())} />
          </label>}
          {login && <>
            <label>{t("账号", "Account")}<input required name="login" autoComplete="username" /></label>
            <label>{t("密码", "Password")}<input required name="password" type="password" autoComplete="current-password" /></label>
          </>}
          {(login || mode === "oidc") && <label>{t("动态验证码（如已启用）", "Verification code (if enabled)")}
            <input name="mfa" autoComplete="one-time-code" inputMode="numeric" pattern="[0-9]{6}" />
          </label>}
          {platform && <label>{t("平台令牌", "Operator token")}
            <input type="password" name="operator" autoComplete="off" required /></label>}
        </ActionForm>}
        <div className="auth-options">
          {login ? <>
            <button className="link" onClick={() => setMode("sso")}><KeyRound />{t("单点登录", "Use SSO")}</button>
            <button className="link" onClick={() => setMode("platform")}><Building2 />{t("平台管理", "Platform")}</button>
          </> : <button className="link" onClick={() => setMode("login")}><ArrowLeft />{t("返回登录", "Back to sign-in")}</button>}
        </div>
      </div>
    </section>
  </main>;
}

export function CopyValue({ text }: { text: string }) {
  const t = useText();
  const [copied, setCopied] = useState(false);
  return <div className="copy"><code>{text}</code>
    <Action run={async () => { await navigator.clipboard.writeText(text); setCopied(true); }}>
      <Copy />{copied ? t("已复制", "Copied") : t("复制", "Copy")}
    </Action>
  </div>;
}

export function PlatformAdmin({ data, request, delegate, refresh, signOut, language }: {
  data: Platform; request: Request; delegate: (organization: string, delegation: string) => Promise<void>;
  refresh: () => Promise<void>; signOut: () => void; language: () => void;
}) {
  const t = useText();
  const [panel, setPanel] = useState("");
  const [created, setCreated] = useState("");
  const [nonce, setNonce] = useState("");
  const [confirmation, setConfirmation] = useState<string>();
  const close = () => {
    setPanel("");
    setConfirmation(undefined);
  };
  const current = data.tenants.find(item => item.id === panel);
  const full = data.tenants.length >= data.limit;
  async function create(form: FormData) {
    const actor = await request<Actor>("/tenants", {
      key: nonce, body: { name: value(form, "name"), login: value(form, "login"), password: form.get("password") },
    });
    setCreated(actor.tenant);
    close();
    await refresh();
  }
  return <>
    <header className="mast"><div className="bounds">
      <Brand /><strong className="org">{t("平台管理", "Platform")}</strong>
      <div className="spacer" /><button onClick={language} className="quiet"><Globe2 />{t("English", "中文")}</button>
      <button onClick={signOut} className="quiet"><LogOut />{t("退出", "Sign out")}</button>
    </div></header>
    <main className="bounds">
      <div className="page-title">
        <h1>{t("组织", "Organizations")}</h1>
        <span className="muted">{t("社区版", "Community")} · {data.tenants.length} / {data.limit}</span>
        <button disabled={full} className="primary push" onClick={() => {
          setNonce(crypto.randomUUID()); setPanel("new");
        }}><Plus />{t("新建组织", "New organization")}</button>
      </div>
      {full && <p>{t("社区版已达到 3 个组织的上限。暂停组织仍占用名额。", "All three Community slots are in use. Suspended organizations still count.")}</p>}
      {created && <div className="notice">{t("组织已创建，登录时使用此 ID", "Use this organization ID to sign in")}<CopyValue text={created} /></div>}
      <div className="records">
        {data.tenants.map(item => <article key={item.id}>
          <Building2 /><div className="grow"><strong>{item.name}</strong><small>{item.id}</small></div>
          <span>{item.status === "active" ? t("正常", "Active") : t("已暂停", "Suspended")}</span>
          <button onClick={() => setPanel(item.id)}>{t("管理", "Manage")}</button>
        </article>)}
      </div>
      <h2>{t("平台操作人 ID", "Operator ID")}</h2>
      <CopyValue text={data.operator} />
      {panel === "new" && <Modal title={t("新建组织", "New organization")} close={close}>
        <ActionForm label={t("创建", "Create")} run={create} cancel={close}>
          <label>{t("组织名称", "Organization")}<input name="name" required /></label>
          <label>{t("管理员账号", "Administrator")}<input name="login" required /></label>
          <label>{t("初始密码", "Initial password")}<input name="password" autoComplete="new-password"
            type="password" minLength={12} required /></label>
        </ActionForm>
      </Modal>}
      {current && confirmation !== undefined && <Modal title={t("删除组织", "Delete organization")} close={close}>
        <ActionForm label={t("确认删除", "Delete permanently")} danger cancel={close}
          disabled={confirmation !== current.name} run={async () => {
            await request(`/tenants/${current.id}`, { method: "DELETE", body: { name: confirmation } });
            if (created === current.id) setCreated("");
            close();
            await refresh();
          }}>
          <p>{t("此操作不可撤销。将删除账号、设备和网络配置，保留审计记录并释放名额。",
            "This permanently deletes accounts, devices and network settings. Audit records remain and the slot becomes available.")}</p>
          <label>{t(`输入组织名称「${current.name}」确认`, `Type “${current.name}” to confirm`)}
            <input required autoComplete="off" value={confirmation} onChange={event => setConfirmation(event.target.value)} />
          </label>
        </ActionForm>
      </Modal>}
      {current && confirmation === undefined && <Modal title={current.name} close={close}>
        <CopyValue text={current.id} />
        {current.status === "active" && <ActionForm label={t("进入代维", "Enter support session")}
          run={form => delegate(current.id, value(form, "grant"))}>
          <label>{t("租户管理员提供的授权 ID", "Delegation ID from the organization administrator")}
            <input name="grant" required autoComplete="off" />
          </label>
        </ActionForm>}
        <hr />
        <ActionForm label={current.status === "active" ? t("暂停组织", "Suspend") : t("恢复组织", "Resume")}
          danger={current.status === "active"} run={async () => {
            await request(`/tenants/${current.id}/status`, {
              method: "PUT", body: { status: current.status === "active" ? "suspended" : "active" },
            });
            close();
            await refresh();
          }}>
          {current.status === "active" && <label className="check">
            <input type="checkbox" required />{t("暂停将中断当前登录和设备会话", "Suspending ends user and device sessions")}
          </label>}
        </ActionForm>
        <hr />
        <button className="danger" onClick={() => setConfirmation("")}>{t("删除组织", "Delete organization")}</button>
      </Modal>}
    </main>
  </>;
}
