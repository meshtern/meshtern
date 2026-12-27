import { useEffect, useState } from "react";
import { ArrowLeft, Copy, Globe2, KeyRound } from "lucide-react";
import { client, type BootstrapStatus, type Session } from "./api";
import { Action, ActionForm, Alert, Brand, errorText, useText, value } from "./ui";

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
  const [mode, setMode] = useState<"login" | "code" | "oidc">(() => {
    if (!callback || message || !code || !state) return "login";
    if (!expectedState) return "code";
    return state === expectedState && tenant ? "oidc" : "login";
  });
  const [status, setStatus] = useState<BootstrapStatus>();
  const [failure, setFailure] = useState<unknown>();
  useEffect(() => {
    const controller = new AbortController();
    client()<BootstrapStatus>("/bootstrap/status", { signal: controller.signal })
      .then(setStatus)
      .catch(error => { if (!controller.signal.aborted) setFailure(error); });
    return () => controller.abort();
  }, []);
  if (!status) {
    return <main className="auth"><Brand />
      {failure ? <div>
        <Alert message={errorText(t, failure)} />
        <button onClick={() => location.reload()}>{t("重试", "Retry")}</button>
      </div> : <p role="status">{t("正在连接控制中心…", "Connecting…")}</p>}
    </main>;
  }
  const setup = !status.initialized;
  const login = mode === "login";
  const title = {
    login: setup ? t("初始化 MeshTern", "Set up MeshTern") : t("登录组织", "Sign in"),
    code: t("返回客户端", "Return to the app"),
    oidc: t("完成登录", "Finish sign-in"),
  }[mode];

  async function startSso() {
    const redirect = await client()<{ url: string; tenant: string }>("/oidc/start", { body: {} });
    sessionStorage.setItem("oidc.tenant", redirect.tenant);
    sessionStorage.setItem("oidc.state", new URL(redirect.url).searchParams.get("state")!);
    location.assign(redirect.url);
  }

  async function submit(form: FormData) {
    const mfa = value(form, "mfa") || null;
    if (mode === "oidc") {
      return enter(await client()<Session>("/oidc/complete", { body: { tenant, state, code, mfa } }));
    }
    const credentials = { login: value(form, "login"), password: form.get("password") };
    if (setup) {
      return enter(await client()<Session>("/bootstrap/init", { body: {
        ...credentials, setup_token: value(form, "setup_token"), organization: value(form, "organization"),
      } }));
    }
    await enter(await client()<Session>("/login", { body: { ...credentials, code: mfa } }));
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
        {login && status.organization && <p>{status.organization}</p>}
        <Alert message={message || (callback && login ? t("授权已取消或登录状态无效", "Canceled or invalid sign-in") : "")} />
        {mode === "code" && <>
          <p>{t("将一次性授权码粘贴到登录窗口", "Paste this one-time code into your app")}</p>
          <CopyValue text={code!} />
        </>}
        {mode !== "code" && <ActionForm key={mode} run={submit}
          label={setup ? t("创建并登录", "Create and sign in") : t("登录", "Sign in")}>
          {setup && <>
            <label>{t("初始化口令", "Setup token")}
              <input required type="password" name="setup_token" autoComplete="off" placeholder="operator.token" />
            </label>
            <label>{t("组织名称", "Organization name")}
              <input required name="organization" autoComplete="organization" />
            </label>
          </>}
          {login && <>
            <label>{setup ? t("管理员账号", "Administrator account") : t("账号", "Account")}
              <input required name="login" autoComplete="username" />
            </label>
            <label>{t("密码", "Password")}
              <input required name="password" type="password" autoComplete={setup ? "new-password" : "current-password"}
                placeholder={setup ? t("12 至 512 字节", "12 to 512 bytes") : undefined} />
            </label>
          </>}
          {!setup && <label>{t("动态验证码（如已启用）", "Verification code (if enabled)")}
            <input name="mfa" autoComplete="one-time-code" inputMode="numeric" pattern="[0-9]{6}" />
          </label>}
        </ActionForm>}
        {login && status.oidc && <div className="auth-options">
          <Action className="link" run={startSso}><KeyRound />{t("单点登录", "Use SSO")}</Action>
        </div>}
        {!login && <div className="auth-options">
          <button className="link" onClick={() => setMode("login")}><ArrowLeft />{t("返回登录", "Back to sign-in")}</button>
        </div>}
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
