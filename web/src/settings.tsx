import { useEffect, useState } from "react";
import { Clock3, Plus, RefreshCw } from "lucide-react";
import type { Audit } from "./api";
import { CopyValue } from "./auth";
import {
  Action, ActionForm, Alert, Checks, dateTime, Empty, errorText, localDate, Modal, Query,
  time, useBoard, useText, value,
} from "./ui";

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
      <h1>{t("审计", "Audit")}</h1>
      <Action className="push" run={async () => {
        const page = await request<Audit[]>("/audit");
        setLog(page);
        setMore(page.length === 200);
        setError("");
      }}>
        <RefreshCw />{t("刷新", "Refresh")}</Action>
    </div>
    <Query label={t("在已加载记录中查找操作人、动作或对象", "Search loaded events by actor, action or object")}
      value={query} change={search} />
    <Alert message={error} />
    <div className="records">
      {matches.map(entry => <article key={entry.id}>
        <time className="grow">{dateTime(entry.at_ms)}</time>
        <span className="grow">{accounts.get(entry.actor) ?? entry.actor}</span>
        <strong className="grow">{entry.action}</strong>
        <code className="grow">{entry.object}</code>
      </article>)}
      {!matches.length && !error && <Empty title={t("暂无匹配记录", "No matching audit events")} />}
    </div>
    {more && <Action run={async () => {
      const page = await request<Audit[]>(`/audit?before=${log[log.length - 1].id}`);
      setLog([...log, ...page]);
      setMore(page.length === 200);
    }}>{t("加载更早记录", "Load older events")}</Action>}
  </>;
}

function Provider({ close }: { close: () => void }) {
  const { data, request } = useBoard();
  const t = useText();
  const endpoints = ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "redirect_uri"];
  return <Modal title={t("配置单点登录", "Configure single sign-on")} close={close} wide>
    <ActionForm label={t("保存 OIDC 配置", "Save OIDC settings")} cancel={close} run={async form => {
      const urls = Object.fromEntries(endpoints.map(name => [name, value(form, name)]));
      const mapping = data.groups.map((group, index) => [value(form, "claim" + index), group.name])
        .filter(([claim]) => claim);
      await request("/provider", { method: "PUT", body: {
        ...urls, client_id: value(form, "client"), client_secret: value(form, "secret") || null,
        ca: value(form, "ca") || null, group_mapping: Object.fromEntries(mapping),
      } });
      close();
    }}>
      {endpoints.map(name => <label key={name}>{name}
        <input type="url" name={name} required placeholder="https://"
          defaultValue={name === "redirect_uri" ? location.origin + "/oidc/callback" : ""} />
      </label>)}
      <div className="split">
        <label>Client ID<input name="client" required /></label>
        <label>Client secret<input name="secret" type="password" autoComplete="off" /></label>
      </div>
      <label>{t("自建 CA（可选）", "Custom CA (optional)")}<textarea name="ca" placeholder="PEM" /></label>
      {data.groups.length > 0 && <details>
        <summary>{t("外部组映射", "External group mappings")}</summary>
        {data.groups.map((group, index) => <label key={group.name}>{group.name}
          <input name={"claim" + index} placeholder={t("身份提供方的组名", "Group name at provider")} />
        </label>)}
      </details>}
      <small>{t("保存会替换当前配置并终止尚未完成的单点登录。", "Saving replaces the current configuration and expires pending sign-ins.")}</small>
    </ActionForm>
  </Modal>;
}

export function OrganizationSettings() {
  const { data, request, refresh } = useBoard();
  const t = useText();
  const [panel, open] = useState("");
  const [created, setCreated] = useState("");
  const close = () => open("");
  const admin = data.actor.role === "admin";
  return <>
    <div className="page-title">
      <h1>{t("设置", "Settings")}</h1>
      {admin && <button className="push" onClick={() => open("oidc")}>{t("配置单点登录", "Configure SSO")}</button>}
    </div>
    <h2>{data.organization}</h2>
    <CopyValue text={data.actor.tenant} />
    <p className="muted">{t("社区版", "Community Edition")} · {t("策略版本 ", "Revision ")}{data.policy_rev}</p>
    {data.delegations && <>
      <div className="section-title">
        <h2>{t("平台代维", "Delegated support")}</h2>
        {admin && <button className="primary push" onClick={() => open("delegate")}>
          <Plus />{t("授权代维", "Grant access")}</button>}
      </div>
      {created && <div className="notice">{t("代维授权 ID", "Delegation ID")}<CopyValue text={created} /></div>}
      <div className="records">
        {data.delegations.map(item => {
          const active = !item.revoked && item.expires > Date.now();
          return <article key={item.id}>
            <Clock3 />
            <div className="grow"><strong>{item.scopes.map(id =>
              data.networks.find(net => net.id === id)?.name ?? id).join(", ")}</strong>
              <small>{item.id}</small>
            </div>
            <div className="grow">{t("操作人 ", "Operator ")}{item.operator.slice(0, 12)}…
              <small>{dateTime(item.expires)}</small>
            </div>
            {active && admin && <Action run={async () => {
              await request(`/delegations/${item.id}`, { method: "DELETE" });
              if (created === item.id) setCreated("");
              await refresh();
            }}>{t("撤销代维", "Revoke access")}</Action>}
            {!active && <span>{item.revoked ? t("已撤销", "Revoked") : t("已过期", "Expired")}</span>}
          </article>;
        })}
        {!data.delegations.length && <Empty title={t("暂无代维授权", "No support grants")} />}
      </div>
    </>}
    {panel === "oidc" && <Provider close={close} />}
    {panel === "delegate" && <Modal title={t("授权代维", "Grant support access")} close={close}>
      <ActionForm run={async form => {
        const grant = await request<{ id: string }>("/delegations", { body: {
          operator: value(form, "operator"), scopes: form.getAll("scope"), expires: time(form, "expires"),
        } });
        setCreated(grant.id);
        close();
        await refresh();
      }} label={t("确认授权", "Grant access")} cancel={close}>
        <label>{t("平台操作人 ID", "Platform operator ID")}<input required name="operator" /></label>
        <Checks title={t("网络范围", "Networks")} name="scope" options={data.networks} />
        <Checks title={t("成员组范围", "Groups")} name="scope"
          options={data.groups.map(item => ({ id: item.name, name: item.name }))} />
        <label>{t("到期时间", "Expiration")}<input type="datetime-local" name="expires" required
          defaultValue={localDate(Date.now() + 3600000)} /></label>
      </ActionForm>
    </Modal>}
  </>;
}
