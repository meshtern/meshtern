import { useNotify } from "@/components/ui/toast";
import { useEffect, useState } from "react";
import { ArrowLeft, Copy, Globe2, KeyRound, RefreshCw } from "lucide-react";
import { client, Failure, type BootstrapStatus, type Captcha, type LoginResult, type Session } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Action, ActionForm, Alert, errorText, useText, value } from "./ui";
import { ThemeButton } from "./appearance";

export function SignIn({ enter, language, message }: {
  enter: (tenant: string) => Promise<void>; language: () => void; message: string;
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
  const [callbackNotice, setCallbackNotice] = useState(callback && mode === "login");
  const [status, setStatus] = useState<BootstrapStatus>();
  const [failure, setFailure] = useState<unknown>();
  useEffect(() => {
    const controller = new AbortController();
    client()<BootstrapStatus>("/bootstrap/status", { signal: controller.signal })
      .then(setStatus)
      .catch(error => { if (!controller.signal.aborted) setFailure(error); });
    return () => controller.abort();
  }, []);
  const [mfa, setMfa] = useState<string>();
  const [account, setAccount] = useState("");
  const [captcha, setCaptcha] = useState<Captcha>();
  const [captchaError, setCaptchaError] = useState<unknown>();
  const [refresh, setRefresh] = useState(0);
  const login = mode === "login" && !mfa;
  const showCaptcha = login && status?.initialized && !status.suspended &&
    (status.captcha_mode === "always" || status.captcha_required || refresh > 0);
  useEffect(() => {
    setCaptcha(undefined);
    setCaptchaError(undefined);
    if (!showCaptcha) return;
    const controller = new AbortController();
    client()<Captcha>("/captcha", { signal: controller.signal }).then(setCaptcha)
      .catch(error => { if (!controller.signal.aborted) setCaptchaError(error); });
    return () => controller.abort();
  }, [showCaptcha, refresh]);

  const setup = !status?.initialized;
  const unavailable = status?.suspended || (status?.initialized && !status.tenant);
  const title = {
    login: setup ? t("setUpMeshtern") : status.organization,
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
    setCallbackNotice(false);
    setFailure(undefined);
    if (mode === "oidc" || mfa) {
      const otp = value(form, "mfa");
      try {
        const session = mode === "oidc"
          ? await client()<Session>("/oidc/complete", { body: { tenant, state, code, mfa: otp || null } })
          : await client()<Session>("/login/mfa", { body: { mfa_token: mfa, code: otp } });
        return enter(session.actor.tenant);
      } catch (error) {
        // Both challenges are consumed even when verification fails.
        setMode("login");
        setMfa(undefined);
        setFailure(error instanceof Failure && (error.status === 401 || error.message === "MFA_REQUIRED")
          ? new Failure(401, "MFA_RESTART") : error);
        return;
      }
    }
    const credentials = { login: value(form, "login"), password: form.get("password") };
    if (setup) {
      const session = await client()<Session>("/bootstrap/init", { body: {
        ...credentials, setup_token: value(form, "setup_token"), organization: value(form, "organization"),
      } });
      return enter(session.actor.tenant);
    }
    try {
      const result = await client()<LoginResult>("/login", { body: {
        ...credentials, captcha_id: captcha?.id, captcha_answer: captcha && value(form, "captcha"),
      } });
      if ("mfa_required" in result) {
        setAccount(credentials.login);
        setMfa(result.mfa_token);
        return;
      }
      return enter(result.actor.tenant);
    } catch (error) {
      if (captcha || error instanceof Failure && ["CAPTCHA_REQUIRED", "INVALID_CAPTCHA"].includes(error.message)) {
        setRefresh(n => n + 1);
      }
      throw error;
    }
  }

  const back = () => {
    setCallbackNotice(false);
    setMfa(undefined);
    setMode("login");
    setFailure(undefined);
  };

  return <main className="flex min-h-dvh items-center justify-center bg-shell px-4
    pt-[max(4rem,env(safe-area-inset-top))] pb-[max(4rem,env(safe-area-inset-bottom))]
    bg-[radial-gradient(ellipse_at_center,var(--surface-card)_12%,transparent_75%),radial-gradient(var(--border-hover)_.75px,transparent_1px)]
    bg-size-[100%_100%,21px_21px]">
    <div className="absolute top-4 right-4 flex items-center gap-1">
      <ThemeButton />
      <Button variant="ghost" size="icon" aria-label={t("language")} onClick={language}><Globe2 /></Button>
    </div>
    <Card className="w-full max-w-[400px] rounded-xl p-7 shadow-sm max-sm:p-6">
      <img alt="MeshTern" fetchPriority="high" src="/tern.svg" width={48} height={48} className="mx-auto mb-4" />
      {!status && !failure && <p className="text-center text-muted-foreground" role="status">{t("connecting")}</p>}
      {status && <header className="mb-6 space-y-2 text-center">
        <h1 className="text-[22px] font-semibold tracking-tight">{mfa ? t("twoStepVerification") : title ?? "MeshTern"}</h1>
        {!unavailable && mode === "login" && <p className="text-sm text-secondary-foreground">
          {mfa ? t("totpHint", { account }) : setup ? t("setupHint") : t("signIn")}
        </p>}
      </header>}
      {failure != null && <Alert message={errorText(t, failure)} />}
      {unavailable && <Alert message={status.suspended ? t("organizationSuspended") : t("errorNoActiveTenant")} />}
      {(unavailable || (!status && !!failure)) && <Button className="w-full" onClick={() => location.reload()}>{t("retry")}</Button>}
      {status && !unavailable && <div key={mfa ? "mfa" : mode}
        className="motion-safe:animate-[enter-step_.18s_ease-out] [&_input]:h-10 [&_button[type=submit]]:h-10 [&_button[type=submit]]:w-full">
        <Alert message={message || (callbackNotice && login && !failure ? t("canceledOrInvalidSignIn") : "")} />
        {mode === "code" && <>
          <p className="mb-3">{t("pasteThisOneTimeCodeIntoYour")}</p>
          <CopyValue text={code!} />
        </>}
        {mode !== "code" && <ActionForm run={submit} disabled={showCaptcha && !captcha}
          label={setup ? t("createAndSignIn") : mfa ? t("verifyAndSignIn") : t("submitLogin")}>
          {setup && <>
            <Label>{t("setupToken")}
              <Input required type="password" name="setup_token" autoComplete="off" placeholder="operator.token" />
            </Label>
            <Label>{t("organizationName")}
              <Input required name="organization" autoComplete="organization" placeholder={t("organizationPlaceholder")} />
            </Label>
          </>}
          {login && <>
            <Label>{setup ? t("administratorAccount") : t("account")}
              <Input required name="login" autoComplete="username" defaultValue={account} placeholder={t("accountPlaceholder")} />
            </Label>
            <Label>{t("password")}
              <Input required name="password" type="password" autoComplete={setup ? "new-password" : "current-password"}
                placeholder={setup ? t("value12To512Bytes") : t("passwordPlaceholder")} />
            </Label>
          </>}
          {showCaptcha && <div className="space-y-2">
            <Label htmlFor="captcha">{t("imageCaptcha")}</Label>
            <div className="flex items-center gap-3">
              <Input id="captcha" key={captcha?.id} required name="captcha" autoComplete="off" inputMode="numeric"
                placeholder={t("captchaPlaceholder")} disabled={!captcha} />
              <Button variant="outline" className="h-10 w-32 overflow-hidden p-0" aria-label={t("refreshCaptcha")}
                title={t("refreshCaptcha")} onClick={() => setRefresh(n => n + 1)}>
                {captcha ? <img alt={t("imageCaptcha")} width={180} height={56} src={"data:image/svg+xml;base64," + btoa(captcha.svg)} />
                  : <RefreshCw className={captchaError ? "" : "animate-spin"} />}
              </Button>
            </div>
            {captchaError != null && <Alert message={errorText(t, captchaError)} />}
          </div>}
          {(mfa || mode === "oidc") && <Label>{mfa ? t("totpCode") : t("oidcCode")}
            <Input name="mfa" autoFocus={matchMedia("(pointer: fine)").matches} required={!!mfa} autoComplete="one-time-code" inputMode="numeric"
              pattern="[0-9]{6}" maxLength={6} placeholder={t("totpPlaceholder")} className="tabular-nums" />
          </Label>}
        </ActionForm>}
        {login && status.oidc && <Action className="mt-3 w-full" run={startSso}><KeyRound />{t("useSso")}</Action>}
        {!login && <Button variant="ghost" className="mt-3 w-full" onClick={back}><ArrowLeft />{t("backToSignIn")}</Button>}
      </div>}
    </Card>
  </main>;
}

export function useCopy() {
  const t = useText();
  const notify = useNotify();
  return async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      throw new Failure(0, "COPY_FAILED");
    }
    notify(t("copied"));
  };
}

export function CopyValue({ text, label }: { text: string; label?: string }) {
  const t = useText();
  const copy = useCopy();
  const [copied, setCopied] = useState(false);
  return <div data-slot="copy" className="flex min-w-0 items-start gap-2.5 rounded-md border bg-muted p-3">
    <code className="max-h-[33vh] min-w-0 flex-1 overflow-auto overscroll-contain whitespace-pre-wrap" translate="no">{text}</code>
    <Action size="sm" aria-live="polite" run={async () => {
      await copy(text);
      setCopied(true);
    }}>
      <Copy />{copied ? t("copied") : label ?? t("copy")}
    </Action>
  </div>;
}
