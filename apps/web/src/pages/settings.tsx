import { useEffect, useState } from "react";
import { Clock3, Plus, RefreshCw } from "lucide-react";
import type { Audit } from "@/lib/api";
import { CopyValue } from "@/components/shared/auth";
import {
  Action, ActionForm, Alert, Checks, dateTime, Empty, errorText, localDate, Modal, Query,
  time, useBoard, useText, value,
} from "@/components/shared/ui";

export function AuditLog() {
  const { data, request } = useBoard();
  const t = useText();
  const [log, setLog] = useState<Audit[]>([]);
  const [more, setMore] = useState(false);
  const [query, search] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    request<Audit[]>("/audit", { signal: controller.signal }).then(page => {
      setLog(page);
      setMore(page.length === 200);
    }).catch(failure => {
      if (!controller.signal.aborted) setError(errorText(t, failure));
    });
    return () => controller.abort();
  }, [request, t]);
  const accounts = new Map(data.accounts.map(user => [user.id, user.login]));
  const matches = log.filter(entry =>
    [entry.actor, accounts.get(entry.actor), entry.action, entry.object].join(" ").toLowerCase().includes(query.trim().toLowerCase()));
  return <>
    <div className="page-title">
      <h1>{t("audit")}</h1>
      <Action className="push" run={async () => {
        const page = await request<Audit[]>("/audit");
        setLog(page);
        setMore(page.length === 200);
        setError("");
      }}>
        <RefreshCw />{t("refresh")}</Action>
    </div>
    <Query label={t("auditSearch")}
      value={query} change={search} />
    <Alert message={error} />
    <div className="records">
      {matches.map(entry => <article key={entry.id}>
        <time className="grow">{dateTime(entry.at_ms)}</time>
        <span className="grow">{accounts.get(entry.actor) ?? entry.actor}</span>
        <strong className="grow">{entry.action}</strong>
        <code className="grow">{entry.object}</code>
      </article>)}
      {!matches.length && !error && <Empty title={t("noMatchingAuditEvents")} />}
    </div>
    {more && <Action run={async () => {
      const page = await request<Audit[]>(`/audit?before=${log[log.length - 1].id}`);
      setLog([...log, ...page]);
      setMore(page.length === 200);
    }}>{t("loadOlderEvents")}</Action>}
  </>;
}

function Provider({ close }: { close: () => void }) {
  const { data, request } = useBoard();
  const t = useText();
  const endpoints = ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "redirect_uri"] as const;
  return <Modal title={t("configureSingleSignOn")} close={close} wide>
    <ActionForm label={t("saveOidcSettings")} cancel={close} run={async form => {
      const urls = Object.fromEntries(endpoints.map(name => [name, value(form, name)]));
      const mapping = data.groups.map((group, index) => [value(form, "claim" + index), group.name])
        .filter(([claim]) => claim);
      await request("/provider", { method: "PUT", body: {
        ...urls, client_id: value(form, "client"), client_secret: value(form, "secret") || null,
        ca: value(form, "ca") || null, group_mapping: Object.fromEntries(mapping),
      } });
      close();
    }}>
      {endpoints.map(name => <label key={name}>{t(name)}
        <input type="url" name={name} required placeholder="https://"
          defaultValue={name === "redirect_uri" ? location.origin + "/oidc/callback" : ""} />
      </label>)}
      <div className="split">
        <label>{t("clientId")}<input name="client" required /></label>
        <label>{t("clientSecret")}<input name="secret" type="password" autoComplete="off" /></label>
      </div>
      <label>{t("customCaOptional")}<textarea name="ca" placeholder="PEM" /></label>
      {data.groups.length > 0 && <details>
        <summary>{t("externalGroupMappings")}</summary>
        {data.groups.map((group, index) => <label key={group.name}>{group.name}
          <input name={"claim" + index} placeholder={t("groupNameAtProvider")} />
        </label>)}
      </details>}
      <small>{t("oidcReplacementNotice")}</small>
    </ActionForm>
  </Modal>;
}

export function OrganizationSettings() {
  const { data, request, refresh, can } = useBoard();
  const t = useText();
  const [panel, open] = useState("");
  const [created, setCreated] = useState("");
  const close = () => open("");
  const admin = can("settings:admin", true);
  return <>
    <div className="page-title">
      <h1>{t("settings")}</h1>
      {admin && <button className="push" onClick={() => open("oidc")}>{t("configureSso")}</button>}
    </div>
    <h2>{data.organization}</h2>
    <CopyValue text={data.actor.tenant} />
    <p className="muted">{t("communityEdition")} · {t("revision")}{data.policy_rev}</p>
    {data.delegations && <>
      <div className="section-title">
        <h2>{t("supportGrants")}</h2>
        {admin && <button className="primary push" onClick={() => open("delegate")}>
          <Plus />{t("grantAccess")}</button>}
      </div>
      {created && <div className="notice">{t("delegationId")}<CopyValue text={created} /></div>}
      <div className="records">
        {data.delegations.map(item => {
          const active = !item.revoked && item.expires > Date.now();
          return <article key={item.id}>
            <Clock3 />
            <div className="grow"><strong>{item.scopes.map(id =>
              data.networks.find(net => net.id === id)?.name ?? id).join(", ")}</strong>
              <small>{item.id}</small>
            </div>
            <div className="grow">{t("operator")}{item.operator.slice(0, 12)}…
              <small>{dateTime(item.expires)}</small>
            </div>
            {active && admin && <Action run={async () => {
              await request(`/delegations/${item.id}`, { method: "DELETE" });
              if (created === item.id) setCreated("");
              await refresh();
            }}>{t("revokeAccess")}</Action>}
            {!active && <span>{item.revoked ? t("revoked") : t("expired")}</span>}
          </article>;
        })}
        {!data.delegations.length && <Empty title={t("noSupportGrants")} />}
      </div>
    </>}
    {panel === "oidc" && <Provider close={close} />}
    {panel === "delegate" && <Modal title={t("grantSupportAccess")} close={close}>
      <ActionForm run={async form => {
        const grant = await request<{ id: string }>("/delegations", { body: {
          operator: value(form, "operator"), scopes: form.getAll("scope"), expires: time(form, "expires"),
        } });
        setCreated(grant.id);
        close();
        await refresh();
      }} label={t("confirmGrant")} cancel={close}>
        <label>{t("platformOperatorId")}<input required name="operator" /></label>
        <Checks title={t("networkScope")} name="scope" options={data.networks} />
        <Checks title={t("groupScope")} name="scope"
          options={data.groups.map(item => ({ id: item.name, name: item.name }))} />
        <label>{t("expiration")}<input type="datetime-local" name="expires" required
          defaultValue={localDate(Date.now() + 3600000)} /></label>
      </ActionForm>
    </Modal>}
  </>;
}
