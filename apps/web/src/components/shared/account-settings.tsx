import { useEffect, useState } from "react";
import type { AccountProfile, TotpSetup } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet } from "@/components/ui/sheet";
import { Tabs } from "@/components/ui/tabs";
import { AppearanceControls } from "./appearance";
import { CopyValue } from "./auth";
import * as layout from "./layout";
import { Action, ActionForm, Alert, dateTime, errorText, useBoard, useText, value } from "./ui";

function ProfileAccess({ profile }: { profile: AccountProfile }) {
  const t = useText();
  const { data } = useBoard();
  const scopes = profile.resource_scopes;
  const names = (ids: string[], options: { id: string; name: string }[]) =>
    ids.map(id => options.find(item => item.id === id)?.name ?? id).join(", ");
  const limits = [
    [t("networks"), names(scopes.networks, data.networks)],
    [t("groups"), scopes.groups.join(", ")],
    [t("satellites"), names(scopes.satellites, data.satellites)],
  ].filter(([, list]) => list);
  return <dl className={layout.properties}>
    <dt>{t("account")}</dt><dd translate="no">{profile.login}</dd>
    <dt>{t("role")}</dt><dd>{profile.role_name}</dd>
    <dt>{t("groups")}</dt><dd>{profile.groups.join(", ") || "—"}</dd>
    <dt>{t("resourceScopes")}</dt><dd>{limits.length
      ? limits.map(([label, list]) => <div key={label}>{label} · {list}</div>)
      : t("noScopeLimits")}</dd>
    <dt>MFA</dt><dd><Badge>{t(profile.mfa ? "enabled" : "disabled")}</Badge></dd>
    <dt>OIDC</dt><dd><Badge>{t(profile.oidc ? "enabled" : "disabled")}</Badge></dd>
  </dl>;
}

function CurrentPassword() {
  const t = useText();
  return <Label>{t("currentPassword")}
    <Input required type="password" name="current_password" autoComplete="current-password" />
  </Label>;
}

interface AccountActionProps {
  profile: AccountProfile;
  saved: (message: string) => void;
}

function PasswordForm({ profile, saved }: AccountActionProps) {
  const { request } = useBoard();
  const t = useText();
  const [error, setError] = useState("");
  return <ActionForm label={t("changePassword")} run={async form => {
    const password = String(form.get("new_password"));
    if (Array.from(password).length < profile.min_password_len || new TextEncoder().encode(password).length > 512) {
      return setError(t("errorPasswordLength"));
    }
    if (password !== form.get("confirm")) return setError(t("passwordMismatch"));
    await request("/me/password", {
      method: "PUT", body: { current_password: form.get("current_password"), new_password: password },
    });
    saved(t("passwordChanged"));
  }}>
    <CurrentPassword />
    <Label>{t("newPassword")}
      <Input required type="password" name="new_password" autoComplete="new-password" onChange={() => setError("")} />
    </Label>
    <small>{t("newPasswordHint", { count: profile.min_password_len })}</small>
    <Label>{t("confirmNewPassword")}
      <Input required type="password" name="confirm" autoComplete="new-password" onChange={() => setError("")} />
    </Label>
    <Alert message={error} />
  </ActionForm>;
}

function TwoFactor({ profile, saved }: AccountActionProps) {
  const { request } = useBoard();
  const t = useText();
  const [change, setChange] = useState<TotpSetup | "disable">();
  const disabling = change === "disable";
  const setup = disabling ? undefined : change;
  const locked = profile.mfa && profile.require_mfa;
  return <div className={layout.fields}>
    <div className={layout.row}>
      <h3>{t("twoStepVerification")}</h3>
      <Badge>{t(profile.mfa ? "enabled" : "disabled")}</Badge>
    </div>
    {profile.require_mfa && <p>{t("twoFactorRequired")}</p>}
    {!locked && !change && (profile.mfa
      ? <Button variant="outline" className="justify-self-start text-danger-text" onClick={() => setChange("disable")}>
        {t("disableTwoFactor")}
      </Button>
      : <Action className="justify-self-start" run={async () => {
        setChange(await request<TotpSetup>("/me/totp/setup", { method: "POST" }));
      }}>{t("enableTwoFactor")}</Action>)}
    {setup && <>
      <p>{t("totpSetupHint")}</p>
      <CopyValue text={setup.secret} label={t("copyTotpSecret")} />
      <CopyValue text={setup.otpauth_uri} label={t("copyTotpUri")} />
    </>}
    {disabling && <p className="text-danger-text">{t("disableTwoFactorHint")}</p>}
    {change && <ActionForm danger={disabling} label={t(disabling ? "confirmDisable" : "verifyAndEnable")}
      cancel={() => setChange(undefined)} run={async form => {
        await request("/me/totp", {
          method: disabling ? "DELETE" : "PUT",
          body: {
            current_password: profile.has_password ? form.get("current_password") : undefined,
            secret: setup?.secret, code: value(form, "code"),
          },
        });
        saved(t(disabling ? "twoFactorDisabled" : "twoFactorEnabled"));
      }}>
      {profile.has_password && <CurrentPassword />}
      <Label>{t("totpCode")}
        <Input required name="code" autoComplete="one-time-code" inputMode="numeric" pattern="[0-9]{6}"
          maxLength={6} placeholder={t("totpPlaceholder")} className="tabular-nums" />
      </Label>
    </ActionForm>}
  </div>;
}

function Sessions({ profile, saved }: AccountActionProps) {
  const { request } = useBoard();
  const t = useText();
  return <>
    <div className={layout.records}>
      {profile.sessions.map(session => <article className={layout.record} key={session.id}>
        <div className={layout.grow}>
          <strong>{session.method === "local" ? t("password") : session.method.toUpperCase()}</strong>
          <span> · MFA {t(session.mfa ? "enabled" : "disabled")}</span>
          <small className="tabular-nums">{t("expires")} {dateTime(session.expires)}</small>
        </div>
        {session.current && <Badge>{t("currentSession")}</Badge>}
      </article>)}
    </div>
    {profile.sessions.length > 1 && <Action className="mt-4" run={async () => {
      const { revoked } = await request<{ revoked: number }>("/me/sessions", { method: "DELETE" });
      saved(t("otherSessionsEnded", { count: revoked }));
    }}>{t("signOutOthers")}</Action>}
  </>;
}

export function AccountSettings({ close }: { close: () => void }) {
  const { data } = useBoard();
  const t = useText();
  return <Sheet title={t("accountSettings")} close={close}>
    {data.actor.role === "support" ? <AppearanceControls /> : <AccountDetails />}
  </Sheet>;
}

function AccountDetails() {
  const { request, notify } = useBoard();
  const t = useText();
  const [profile, setProfile] = useState<AccountProfile>();
  const [tab, setTab] = useState("profile");
  const [error, setError] = useState("");
  const [version, setVersion] = useState(0);
  function reload() {
    setProfile(undefined);
    setError("");
    setVersion(previous => previous + 1);
  }
  function saved(message: string) {
    notify(message);
    reload();
  }
  useEffect(() => {
    const controller = new AbortController();
    request<AccountProfile>("/me/profile", { signal: controller.signal }).then(setProfile).catch(failure => {
      if (!controller.signal.aborted) setError(errorText(t, failure));
    });
    return () => controller.abort();
  }, [request, version, t]);
  return error ? <>
      <Alert message={error} />
      <Button variant="outline" onClick={reload}>{t("retry")}</Button>
    </> : profile ? <Tabs label={t("accountSettings")} initialTab={tab} onChange={setTab} items={[
      { id: "profile", label: t("profileAccess"), content: <><ProfileAccess profile={profile} /><AppearanceControls /></> },
      ...(profile.has_password ? [{ id: "password", label: t("password"),
        content: <PasswordForm profile={profile} saved={saved} /> }] : []),
      { id: "totp", label: "2FA", content: <TwoFactor profile={profile} saved={saved} /> },
      { id: "sessions", label: t("activeSessions"), content: <Sessions profile={profile} saved={saved} /> },
    ]} /> : <p aria-busy="true">{t("connecting")}</p>;
}
