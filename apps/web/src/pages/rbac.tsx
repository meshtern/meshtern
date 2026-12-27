import { useEffect, useState } from "react";
import { Copy, KeyRound, Plus, Shield, Trash2, UserRound } from "lucide-react";
import type { Account, Grant, Profile, Progress, Role, Scopes } from "@/lib/api";
import { Action, ActionForm, Alert, Checks, dateTime, Empty, errorText, localDate, Modal, Query, time, useBoard, useText, value, type Text } from "@/components/shared/ui";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Table } from "@/components/ui/table";
import { Tabs } from "@/components/ui/tabs";

function roleName(t: Text, role: Role) {
  const names: Record<string, string> = {
    member: t("member"), admin: t("administrator"),
    group_admin: t("groupAdministrator"), auditor: t("auditor"),
    satellite_ops: t("satelliteOperator"),
  };
  return role.builtin ? names[role.id] : role.name;
}

function readScopes(form: FormData): Scopes {
  return {
    networks: form.getAll("scope-networks").map(String),
    groups: form.getAll("scope-groups").map(String),
    satellites: form.getAll("scope-satellites").map(String),
  };
}

function ScopeFields({ initial, locked }: { initial?: Scopes; locked?: boolean }) {
  const { data } = useBoard();
  const t = useText();
  const sources = {
    networks: data.networks, groups: data.groups.map(g => ({ id: g.name, name: g.name })), satellites: data.satellites,
  };
  return <fieldset disabled={locked} className="scopes">
    <legend>{t("resourceScopes")}</legend>
    {(["networks", "groups", "satellites"] as const).map(key => {
      const choices = new Map(sources[key].map(item => [item.id, item.name]));
      for (const id of initial?.[key] ?? []) if (!choices.has(id)) choices.set(id, id);
      return <div className="row" key={key}>
        <span>{t(key)}</span>
        {Array.from(choices).map(([id, name]) => <label key={id}>
          <input type="checkbox" name={"scope-" + key} value={id} defaultChecked={initial?.[key].includes(id)} />
          {name}
        </label>)}
        {!choices.size && <small>—</small>}
      </div>;
    })}
    <small>{t("scopeHint")}</small>
  </fieldset>;
}

function Matrix({ initial, locked }: { initial?: Grant; locked?: boolean }) {
  const { data, can } = useBoard();
  const t = useText();
  const domains = ["satellites", "devices", "networks", "resources", "policies", "members", "audit", "settings"] as const;
  const actions = ["read", "write", "deploy", "admin"] as const;
  return <>
    <Table className="matrix">
      <thead><tr><th>{t("permissionMatrix")}</th>
        {actions.map(action => <th key={action}>{t(action)}</th>)}</tr></thead>
      <tbody>{domains.map(domain => <tr key={domain}>
        <th scope="row">{t(domain)}</th>
        {actions.map(action => {
          const key = domain + ":" + action;
          return <td key={key}>{data.permission_catalog[domain].includes(action) ?
            <Checkbox aria-label={t(domain) + " · " + t(action)} name="permissions" value={key}
              disabled={locked || !can(key)} defaultChecked={initial?.permissions.includes(key)} /> : "—"}</td>;
        })}
      </tr>)}</tbody>
    </Table>
    <ScopeFields initial={initial?.resource_scopes} locked={locked} />
  </>;
}

function grantFields(form: FormData) {
  return {
    name: value(form, "name"), description: value(form, "description"),
    permissions: form.getAll("permissions"), resource_scopes: readScopes(form),
  };
}

function Roles({ roles }: { roles: Role[] }) {
  const { can, request, refresh } = useBoard();
  const t = useText();
  const [id, select] = useState("");
  const [deleting, remove] = useState(false);
  const [revision, reset] = useState(0);
  const create = id === "new";
  const role = create ? undefined : roles.find(item => item.id === id) ?? roles[0];
  const admin = can("members:admin", true);
  const grantable = admin && (!role || role.permissions.every(permission => can(permission)));
  const locked = role?.builtin || !grantable;
  const title = role ? roleName(t, role) : t("newCustomRole");
  async function save(form: FormData) {
    const result = await request<Role>(role ? "/roles/" + role.id : "/roles", {
      method: role ? "PUT" : "POST", body: grantFields(form),
    });
    await refresh();
    select(result.id);
  }
  const fields = <>
    {!locked && <div className="split">
      <label>{t("roleName")}<input name="name" required defaultValue={role?.name} /></label>
      <label>{t("description")}<input name="description" defaultValue={role?.description} /></label>
    </div>}
    <Matrix initial={role} locked={locked} />
  </>;
  return <div className="role-layout">
    <Card className="directory">
      {([true, false] as const).map(builtin => <section key={String(builtin)}>
        <h3>{builtin ? t("builtInRoles") : t("customRoles")}</h3>
        {roles.filter(item => item.builtin === builtin).map(item =>
          <Button key={item.id} className="quiet" aria-pressed={item.id === role?.id} onClick={() => select(item.id)}>
            <Shield />{roleName(t, item)}<span className="push">{item.member_count}</span>
          </Button>)}
      </section>)}
      {admin && <Button className={locked ? "primary" : undefined} onClick={() => select("new")}><Plus />{t("newCustomRole")}</Button>}
    </Card>
    <Card className="role-detail" key={id + "-" + role?.updated_at + "-" + revision}>
      <div className="row">
        <h2>{title}</h2>
        {role?.builtin && <Badge>{t("readOnly")}</Badge>}
        {grantable && role && <Action className="push" run={async () => {
          const copy = await request<Role>(`/roles/${role.id}/clone`, { body: {} });
          await refresh();
          select(copy.id);
        }}><Copy />{t("clone")}</Action>}
        {!locked && role && <Button className="delete" onClick={() => remove(true)}><Trash2 />{t("delete")}</Button>}
      </div>
      {locked ? <div className="fields">{fields}</div> :
        <ActionForm label={t("saveAndApply")} run={save}>
          {fields}
          <div className="row">
            <small>{t("roleSessionNotice")}</small>
            <Button className="link push" onClick={() => reset(revision + 1)}>{t("resetRole")}</Button>
          </div>
        </ActionForm>}
      {deleting && role && <Modal title={title} close={() => remove(false)}>
        <ActionForm label={t("deleteRole")} danger run={async () => {
          await request("/roles/" + role.id, { method: "DELETE" });
          remove(false);
          select("");
          await refresh();
        }}><p>{t("deleteRoleHint")}</p></ActionForm>
      </Modal>}
    </Card>
  </div>;
}

function AccountEditor({ account, roles, close }: { account?: Account; roles: Role[]; close: () => void }) {
  const t = useText();
  const { data, request, refresh, track } = useBoard();
  const [role, setRole] = useState(account?.role_id ?? "member");
  const [sso, setSso] = useState(false);
  const groups = data.groups.map(group => ({ id: group.name, name: group.name }));
  const groupIds = new Set(groups.map(group => group.id));
  async function save(form: FormData) {
    const assignment = {
      groups: form.getAll("groups"), role_id: role, scope: form.getAll("scope"), resource_scopes: readScopes(form),
    };
    if (account) {
      const result = await request<Progress>(`/accounts/${account.id}`, { method: "PUT",
        body: { ...assignment, active: form.has("active"), expires: time(form, "expires") } });
      close();
      if (result.required_executors && account.id !== data.actor.id) return track(result);
      return refresh();
    }
    await request("/accounts", { body: {
      ...assignment, login: value(form, "login"), password: form.get("password"),
      issuer: value(form, "issuer") || null, subject: value(form, "subject") || null, totp: value(form, "totp") || null,
    } });
    await refresh();
    close();
  }
  return <Modal title={account?.login ?? t("addMember")} close={close} wide>
    <ActionForm run={save} cancel={close} label={account ? t("saveChanges") : t("createAccount")}>
      {!account && <>
        <label>{t("account")}<input name="login" required autoComplete="off" /></label>
        <label className="check"><input type="checkbox" checked={sso} onChange={event => setSso(event.target.checked)} />
          {t("useSingleSignOn")}</label>
        {sso ? <>
          <label>{t("issuer")}<input name="issuer" type="url" required /></label>
          <label>{t("oidcSubject")}<input name="subject" required /></label>
        </> : <label>{t("initialPassword")}
          <input name="password" type="password" minLength={12} required autoComplete="new-password" /></label>}
        <label>{t("totpSecretOptional")}
          <input name="totp" placeholder="Base32" type="password" autoComplete="off" /></label>
      </>}
      <label>{t("role")}
        <select value={role} onChange={e => setRole(e.target.value)}>
          {roles.map(item => <option key={item.id} value={item.id}>{roleName(t, item)}</option>)}
        </select>
      </label>
      <Checks name="groups" title={t("membership")} options={groups} selected={account?.groups} />
      {role === "group_admin" && <>
        <Checks name="scope" title={t("managedNetworks")} options={data.networks}
          selected={account?.scope.filter(id => !groupIds.has(id))} />
        <Checks name="scope" title={t("managedGroups")} options={groups}
          selected={account?.scope.filter(id => groupIds.has(id))} />
      </>}
      {role !== "admin" && <ScopeFields initial={account?.resource_scopes} />}
      {account && <>
        <label>{t("accountExpiration")}
          <input type="datetime-local" name="expires" defaultValue={localDate(account.expires)} /></label>
        <label className="check"><input name="active" type="checkbox" defaultChecked={!!account.active} />
          {t("activeAccount")}</label>
        <small>{t("memberSessionNotice")}</small>
      </>}
    </ActionForm>
  </Modal>;
}

function Members({ roles }: { roles: Role[] }) {
  const { data, can } = useBoard();
  const t = useText();
  const admin = can("members:admin", true);
  const assignable = roles.filter(role => (role.id !== "admin" || data.actor.role === "admin") &&
    role.permissions.every(permission => can(permission)));
  const [query, search] = useState("");
  const [editor, edit] = useState<Account | "new">();
  const names = new Map(roles.map(role => [role.id, roleName(t, role)]));
  const accounts = data.accounts.filter(user => [user.login, ...user.groups, names.get(user.role_id)]
    .join(" ").toLowerCase().includes(query.trim().toLowerCase()));
  return <>
    <div className="toolbar">
      <Query value={query} change={search} label={t("findAccountsGroupsOrRoles")} />
      {admin && <Button className="primary push" onClick={() => edit("new")}><Plus />{t("addMember")}</Button>}
    </div>
    <Table>
      <thead><tr>{[t("account"), t("role"), t("groups"), t("submitLogin"), t("expiration"), t("status"), t("actions")]
        .map(label => <th key={label}>{label}</th>)}</tr></thead>
      <tbody>{accounts.map(user => <tr key={user.id}>
        <td><strong className="inline-flex items-center gap-2"><UserRound />{user.login}</strong></td>
        <td>{names.get(user.role_id)}</td><td>{user.groups.join(" · ") || "—"}</td>
        <td>{user.oidc ? "OIDC" : t("local")}{user.mfa ? " · MFA" : ""}</td>
        <td>{dateTime(user.expires)}</td>
        <td>{user.active && (!user.expires || user.expires > Date.now()) ? t("accountActive") : t("accountInactive")}</td>
        <td>{admin && (user.id !== data.actor.id || data.actor.role === "admin") && assignable.some(role => role.id === user.role_id) &&
          <Button onClick={() => edit(user)}>{t("write")}</Button>}</td>
      </tr>)}</tbody>
    </Table>
    {!accounts.length && <Empty title={t("noMatchingMembers")} />}
    {editor && <AccountEditor roles={assignable} account={editor === "new" ? undefined : editor} close={() => edit(undefined)} />}
  </>;
}

function Profiles() {
  const { can, request } = useBoard();
  const t = useText();
  const admin = can("members:admin", true) || can("settings:admin", true);
  const [profiles, update] = useState<Profile[]>([]);
  const [error, setError] = useState("");
  const [creating, create] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    request<{ token_profiles: Profile[] }>("/token-profiles", { signal: controller.signal })
      .then(result => update(result.token_profiles))
      .catch(failure => { if (!controller.signal.aborted) setError(errorText(t, failure)); });
    return () => controller.abort();
  }, [request, t]);
  return <>
    {admin && <Button className="primary" onClick={() => create(true)}><Plus />{t("newProfile")}</Button>}
    <Alert message={error} />
    <div className="records">
      {profiles.map(profile => <article key={profile.id}>
        <KeyRound /><div className="grow"><strong>{profile.name}</strong><small>{profile.description}</small></div>
        <code className="grow">{profile.permissions.join(", ") || "—"}</code>
        <span>{profile.max_ttl_secs} s</span>
        {admin && <Action className="delete" run={async () => {
          await request("/token-profiles/" + profile.id, { method: "DELETE" });
          update(profiles.filter(item => item.id !== profile.id));
        }}><Trash2 />{t("delete")}</Action>}
      </article>)}
      {!profiles.length && !error && <Empty title={t("noApiTokenProfiles")} />}
    </div>
    {creating && <Modal title={t("newProfile")} close={() => create(false)} wide>
      <ActionForm label={t("createProfile")} run={async form => {
        const profile = await request<Profile>("/token-profiles", { body: {
          ...grantFields(form), max_ttl_secs: Number(form.get("ttl")),
        } });
        update([...profiles, profile]);
        create(false);
      }}>
        <div className="split">
          <label>{t("profileName")}<input name="name" required /></label>
          <label>{t("maximumLifetimeSeconds")}<input name="ttl" type="number" min={1} defaultValue={3600} required /></label>
        </div>
        <Matrix />
      </ActionForm>
    </Modal>}
  </>;
}

export function Rbac() {
  const { data, can } = useBoard();
  const t = useText();
  const items = [];
  if (data.roles) items.push({ id: "roles", label: t("rbac"), content: <Roles roles={data.roles} /> });
  if (data.roles && can("members:read")) items.push({ id: "members", label: t("memberAssignments"), content: <Members roles={data.roles} /> });
  if (can("members:read") || can("settings:read")) items.push({ id: "profiles", label: t("apiTokenProfiles"), content: <Profiles /> });
  return <>
    <div className="page-title"><h1>{t("rbac")}</h1></div>
    <Tabs items={items} label={t("rbac")} />
  </>;
}
