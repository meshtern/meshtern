import * as layout from "@/components/shared/layout";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { useEffect, useState } from "react";
import { Copy, KeyRound, Plus, Shield, Trash2, UserRound } from "lucide-react";
import type { Account, Grant, Profile, Progress, Role, Scopes } from "@/lib/api";
import { Action, ActionForm, Alert, Checks, dateTime, Empty, errorText, localDate, Modal, time, useBoard, useText, value, type Text } from "@/components/shared/ui";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { BatchActions, ListTable } from "@/components/shared/list-table";
import { Table } from "@/components/ui/table";
import { Groups } from "./groups";
import { Admission } from "./people";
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
  return <fieldset disabled={locked}>
    <legend className="mt-1.5 mb-2.5 text-[15px]">{t("resourceScopes")}</legend>
    {(["networks", "groups", "satellites"] as const).map(key => {
      const choices = new Map(sources[key].map(item => [item.id, item.name]));
      for (const id of initial?.[key] ?? []) if (!choices.has(id)) choices.set(id, id);
      return <div className="mb-2 flex flex-wrap items-center gap-1.5" key={key}>
        <span className="w-25 text-secondary-foreground">{t(key)}</span>
        {Array.from(choices).map(([id, name]) => <Label key={id}
          className="cursor-pointer flex-row items-center rounded-[5px] bg-muted px-[9px] py-[5px] has-[[data-state=checked]]:bg-brand-soft has-[[data-state=checked]]:text-brand">
          <Checkbox name={"scope-" + key} value={id} defaultChecked={initial?.[key].includes(id)} />
          {name}
        </Label>)}
        {!choices.size && <small>—</small>}
      </div>;
    })}
    <small>{t("scopeHint")}</small>
  </fieldset>;
}

const domains = ["satellites", "devices", "networks", "resources", "policies", "members", "audit", "settings"] as const;
const actions = ["read", "write", "deploy", "admin"] as const;

function Matrix({ initial, locked }: { initial?: Grant; locked?: boolean }) {
  const { data, can } = useBoard();
  const t = useText();
  return <>
    <Table className="[&_tr>:not(:first-child)]:text-center">
      <thead><tr><th scope="col">{t("permissionMatrix")}</th>
        {actions.map(action => <th key={action} scope="col">{t(action)}</th>)}</tr></thead>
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
    {!locked && <div className={layout.split}>
      <Label>{t("roleName")}<Input name="name" required defaultValue={role?.name} /></Label>
      <Label>{t("description")}<Input name="description" spellCheck defaultValue={role?.description} /></Label>
    </div>}
    <Matrix initial={role} locked={locked} />
  </>;
  const directoryButton = "h-auto min-h-10 max-w-full py-2 min-[961px]:w-full aria-pressed:bg-brand-soft aria-pressed:text-brand";
  return <div className="grid grid-cols-1 gap-4.5 min-[961px]:grid-cols-[210px_minmax(0,1fr)] min-[1161px]:grid-cols-[minmax(240px,24%)_minmax(0,1fr)]">
    <Card data-slot="directory" className="self-start p-3 max-sm:p-3">
      {([true, false] as const).map(builtin => <section key={String(builtin)}
        className="mb-2.5 flex flex-wrap gap-1.5 min-[961px]:mb-4.5 min-[961px]:block">
        <h2 className="mx-2 my-0 text-[13px] text-secondary-foreground max-[961px]:w-full min-[961px]:mt-1 min-[961px]:mb-2.5">
          {builtin ? t("builtInRoles") : t("customRoles")}
        </h2>
        {roles.filter(item => item.builtin === builtin).map(item =>
          <Button key={item.id} variant="ghost" className={directoryButton + " justify-start text-left whitespace-normal"}
            aria-pressed={item.id === role?.id} onClick={() => select(item.id)}>
            <Shield /><span className="min-w-0 wrap-anywhere">{roleName(t, item)}</span>
            <span className="ml-auto text-xs text-secondary-foreground">{item.member_count}</span>
          </Button>)}
      </section>)}
      {admin && <Button className={directoryButton} variant={locked ? "default" : "outline"} onClick={() => select("new")}><Plus />{t("newCustomRole")}</Button>}
    </Card>
    <Card key={id + "-" + role?.updated_at + "-" + revision}
      className="[&_[data-slot=table-container]]:rounded-none [&_[data-slot=table-container]]:border-0 [&_[data-slot=table-container]]:shadow-none">
      <div className={layout.row + " mb-4"}>
        <h2 className="m-0">{title}</h2>
        {role?.builtin && <Badge>{t("readOnly")}</Badge>}
        {grantable && role && <Action className="ml-auto" run={async () => {
          const copy = await request<Role>(`/roles/${role.id}/clone`, { body: {} });
          await refresh();
          select(copy.id);
        }}><Copy />{t("clone")}</Action>}
        {!locked && role && <Button variant="outline" className="text-danger" onClick={() => remove(true)}><Trash2 />{t("delete")}</Button>}
      </div>
      {locked ? <div className={layout.fields}>{fields}</div> :
        <ActionForm label={t("saveAndApply")} run={save}>
          {fields}
          <div className={layout.row}>
            <small>{t("roleSessionNotice")}</small>
            <Button variant="link" size="sm" className="ml-auto" onClick={() => reset(revision + 1)}>{t("resetRole")}</Button>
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
        <Label>{t("account")}<Input name="login" required autoComplete="username" /></Label>
        <Label className="min-h-7.5"><Checkbox checked={sso} onCheckedChange={on => setSso(on === true)} />
          {t("useSingleSignOn")}</Label>
        {sso ? <>
          <Label>{t("issuer")}<Input name="issuer" type="url" required /></Label>
          <Label>{t("oidcSubject")}<Input name="subject" required /></Label>
        </> : <Label>{t("initialPassword")}
          <Input name="password" type="password" required autoComplete="new-password" /></Label>}
        <Label>{t("totpSecretOptional")}
          <Input name="totp" placeholder="Base32" type="password" autoComplete="off" /></Label>
      </>}
      <Label>{t("role")}
        <Select name="role" value={role} onValueChange={setRole}
          options={roles.map(item => ({ id: item.id, name: roleName(t, item) }))} />
      </Label>
      <Checks name="groups" title={t("membership")} options={groups} selected={account?.groups} />
      {role === "group_admin" && <>
        <Checks name="scope" title={t("managedNetworks")} options={data.networks}
          selected={account?.scope.filter(id => !groupIds.has(id))} />
        <Checks name="scope" title={t("managedGroups")} options={groups}
          selected={account?.scope.filter(id => groupIds.has(id))} />
      </>}
      {role !== "admin" && <ScopeFields initial={account?.resource_scopes} />}
      {account && <>
        <Label>{t("accountExpiration")}
          <Input type="datetime-local" name="expires" defaultValue={localDate(account.expires)} /></Label>
        <Label className="min-h-7.5"><Checkbox name="active" defaultChecked={!!account.active} />
          {t("activeAccount")}</Label>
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
  const [editor, edit] = useState<Account | "new">();
  const names = new Map(roles.map(role => [role.id, roleName(t, role)]));
  const active = (user: Account) => !!user.active && (!user.expires || user.expires > Date.now());
  return <>
    <ListTable items={data.accounts} empty={t("noMatchingMembers")} searchLabel={t("findAccountsGroupsOrRoles")}
      batch={admin && can("members:write") && {
        label: user => user.login,
        selectable: user => user.id !== data.actor.id && assignable.some(role => role.id === user.role_id),
        toolbar: (rows, clear) => <BatchActions entity="accounts" clear={clear}
          rows={rows.map(user => ({ id: user.id, name: user.login }))} actions={["enable", "disable", "set_groups"]} />,
      }}
      search={user => [user.login, ...user.groups, names.get(user.role_id)].join(" ")}
      headers={[t("account"), t("role"), t("groups"), t("submitLogin"), t("expiration"), t("status"), t("actions")]}
      action={admin && <Button className="ml-auto" onClick={() => edit("new")}><Plus />{t("addMember")}</Button>}
      filters={[
        { label: t("role"), all: t("allRoles"), options: roles.map(role => ({ id: role.id, name: roleName(t, role) })),
          matches: (user, role) => user.role_id === role },
        { label: t("groups"), all: t("allGroups"), options: data.groups.map(g => ({ id: g.name, name: g.name })),
          matches: (user, group) => user.groups.includes(group) },
        { label: t("status"), all: t("allStatuses"), options: [
          { id: "active", name: t("accountActive") }, { id: "inactive", name: t("accountInactive") },
        ], matches: (user, status) => active(user) === (status === "active") },
      ]}>
      {(user, checkbox, checked) => <tr key={user.id} className={checked ? "bg-brand-soft" : ""}>
        {checkbox}
        <td translate="no"><strong className="inline-flex items-center gap-2"><UserRound className="text-muted-foreground" />{user.login}</strong></td>
        <td>{names.get(user.role_id)}</td><td>{user.groups.join(" · ") || "—"}</td>
        <td>{user.oidc ? "OIDC" : t("local")}{user.mfa ? " · MFA" : ""}</td>
        <td>{dateTime(user.expires)}</td>
        <td>{active(user) ? t("accountActive") : t("accountInactive")}</td>
        <td>{admin && (user.id !== data.actor.id || data.actor.role === "admin") && assignable.some(role => role.id === user.role_id) &&
          <Button variant="outline" size="sm" onClick={() => edit(user)}>{t("write")}</Button>}</td>
      </tr>}
    </ListTable>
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
    {admin && <Button onClick={() => create(true)}><Plus />{t("newProfile")}</Button>}
    <Alert message={error} />
    <div className={layout.records}>
      {profiles.map(profile => <article className={layout.record} key={profile.id}>
        <KeyRound /><div className={layout.grow}><strong>{profile.name}</strong><small>{profile.description}</small></div>
        <span className={layout.grow}>{domains.flatMap(domain => actions
          .filter(action => profile.permissions.includes(domain + ":" + action))
          .map(action => t(domain) + " · " + t(action))).join(", ") || "—"}</span>
        <span>{profile.max_ttl_secs}&nbsp;s</span>
        {admin && <Action variant="outline" className="text-danger" run={async () => {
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
        <div className={layout.split}>
          <Label>{t("profileName")}<Input name="name" required /></Label>
          <Label>{t("maximumLifetimeSeconds")}<Input className="max-w-36" name="ttl" type="number" min={1} defaultValue={3600} required /></Label>
        </div>
        <Matrix />
      </ActionForm>
    </Modal>}
  </>;
}

export function Rbac() {
  const { data, can, canEnroll } = useBoard();
  const t = useText();
  const items = [];
  if (data.roles && can("members:read")) items.push({ id: "members", label: t("members"), content: <Members roles={data.roles} /> });
  if (can("members:read") || data.groups.length) items.push({ id: "groups", label: t("groups"), content: <Groups /> });
  if (data.roles || can("settings:read")) items.push({
    id: "roles", label: t("rbac"), content: <>
      {data.roles && <Roles roles={data.roles} />}
      {(can("members:read") || can("settings:read")) && <details className={layout.details + " mt-4"}>
        <summary className={layout.summary}>{t("apiTokenProfiles")}</summary>
        <Profiles />
      </details>}
    </>,
  });
  if (canEnroll || data.credentials) items.push({ id: "keys", label: t("enrollmentKeys"), content: <Admission /> });
  return <>
    <div className={layout.pageTitle}><h1>{t("members")}</h1></div>
    <Tabs items={items} label={t("members")} />
  </>;
}
