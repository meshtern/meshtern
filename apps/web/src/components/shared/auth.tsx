import { useEffect, useState } from "react";
import { ArrowLeft, Copy, Globe2, KeyRound } from "lucide-react";
import { client, Failure, type BootstrapStatus, type Session } from "@/lib/api";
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
        <button onClick={() => location.reload()}>{t("retry")}</button>
      </div> : <p role="status">{t("connecting")}</p>}
    </main>;
  }
  const setup = !status.initialized;
  const login = mode === "login";
  const title = {
    login: setup ? t("setUpMeshtern") : t("signIn"),
    code: t("returnToTheApp"),
    oidc: t("finishSignIn"),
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
      <button onClick={language} className="quiet"><Globe2 />{t("language")}</button>
    </div>
    <section className="signin card">
      {status.suspended || (status.initialized && !status.tenant) ? <div className="sign-form">
        <h1>{status.organization ?? "MeshTern"}</h1>
        <Alert message={status.suspended ? t("organizationSuspended") : t("errorNoActiveTenant")} />
        <button onClick={() => location.reload()}>{t("retry")}</button>
      </div> : <div className="sign-form">
        <h1>{title}</h1>
        {login && status.organization && <p>{status.organization}</p>}
        <Alert message={message || (callback && login ? t("canceledOrInvalidSignIn") : "")} />
        {mode === "code" && <>
          <p>{t("pasteThisOneTimeCodeIntoYour")}</p>
          <CopyValue text={code!} />
        </>}
        {mode !== "code" && <ActionForm key={mode} run={submit}
          label={setup ? t("createAndSignIn") : t("submitLogin")}>
          {setup && <>
            <label>{t("setupToken")}
              <input required type="password" name="setup_token" autoComplete="off" placeholder="operator.token" />
            </label>
            <label>{t("organizationName")}
              <input required name="organization" autoComplete="organization" />
            </label>
          </>}
          {login && <>
            <label>{setup ? t("administratorAccount") : t("account")}
              <input required name="login" autoComplete="username" />
            </label>
            <label>{t("password")}
              <input required name="password" type="password" autoComplete={setup ? "new-password" : "current-password"}
                placeholder={setup ? t("value12To512Bytes") : undefined} />
            </label>
          </>}
          {!setup && <label>{t("verificationCodeIfEnabled")}
            <input name="mfa" autoComplete="one-time-code" inputMode="numeric" pattern="[0-9]{6}" />
          </label>}
        </ActionForm>}
        {login && status.oidc && <div className="auth-options">
          <Action className="link" run={startSso}><KeyRound />{t("useSso")}</Action>
        </div>}
        {!login && <div className="auth-options">
          <button className="link" onClick={() => setMode("login")}><ArrowLeft />{t("backToSignIn")}</button>
        </div>}
      </div>}
    </section>
  </main>;
}

export function CopyValue({ text }: { text: string }) {
  const t = useText();
  const [copied, setCopied] = useState(false);
  return <div className="copy"><code>{text}</code>
    <Action run={async () => {
      try {
        await navigator.clipboard.writeText(text);
        setCopied(true);
      } catch {
        throw new Failure(0, "COPY_FAILED");
      }
    }}>
      <Copy />{copied ? t("copied") : t("copy")}
    </Action>
  </div>;
}
