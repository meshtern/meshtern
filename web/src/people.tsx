import { useState } from "react";
import { KeyRound, Plus, UserRound, UsersRound } from "lucide-react";
import type { Account, Group, Progress } from "./api";
import { CopyValue } from "./auth";
import {
  Action, ActionForm, Checks, dateTime, Empty, list, localDate, Modal, number,
  Query, time, useBoard, useText, value, type Text,
} from "./ui";

function roles(t: Text) {
  return {
    member: t("成员", "Member"), admin: t("组织管理员", "Administrator"),
    group_admin: t("组管理员", "Group administrator"), auditor: t("审计员", "Auditor"),
    support: t("代维人员", "Support"),
  };
}

function AccountEditor({ account, close }: { account?: Account; close: () => void }) {
  const t = useText();
  const { data, request, refresh, track } = useBoard();
  const [role, setRole] = useState<Account["role"]>("member");
  const [sso, useSso] = useState(false);
  const groups = data.groups.map(group => ({ id: group.name, name: group.name }));
  async function save(form: FormData) {
    const membership = form.getAll("groups");
    if (account) {
      const result = await request<Progress>(`/accounts/${account.id}`, { method: "PUT",
        body: { groups: membership, active: form.has("active"), expires: time(form, "expires") } });
      if (result.required_executors) {
        close();
        track(result);
        return;
      }
    }
    if (!account) {
      await request("/accounts", { body: {
        login: value(form, "login"), password: form.get("password"),
        issuer: value(form, "issuer") || null, subject: value(form, "subject") || null,
        role, groups: membership, totp: value(form, "totp") || null, scope: form.getAll("scope"),
      } });
    }
    await refresh();
    close();
  }
  return <Modal title={account?.login ?? t("添加成员", "Add member")} close={close}>
    <ActionForm run={save} cancel={close} label={account ? t("保存更改", "Save changes") : t("创建账号", "Create account")}>
      {!account && <>
        <label>{t("账号", "Account")}<input name="login" required autoComplete="off" /></label>
        <label>{t("角色", "Role")}
          <select value={role} onChange={event => setRole(event.target.value as Account["role"])}>
            {Object.entries(roles(t)).filter(([key]) => key !== "support").map(([key, label]) =>
              <option key={key} value={key}>{label}</option>)}
          </select>
        </label>
        <label className="check"><input type="checkbox" checked={sso} onChange={event => useSso(event.target.checked)} />
          {t("使用单点登录", "Use single sign-on")}</label>
        {sso ? <>
          <label>OIDC issuer<input name="issuer" type="url" required /></label>
          <label>OIDC subject<input name="subject" required /></label>
        </> : <label>{t("初始密码", "Initial password")}
          <input name="password" type="password" minLength={12} required autoComplete="new-password" /></label>}
        <label>{t("动态验证码密钥（可选）", "TOTP secret (optional)")}
          <input name="totp" placeholder="Base32" type="password" autoComplete="off" /></label>
      </>}
      <Checks name="groups" title={t("所属组", "Membership")} options={groups} selected={account?.groups} />
      {role === "group_admin" && <>
        <Checks name="scope" title={t("受管网络", "Managed networks")} options={data.networks} />
        <Checks name="scope" title={t("受管成员组", "Managed groups")} options={groups} />
      </>}
      {account && <>
        <label>{t("账号有效期至", "Account expiration")}
          <input type="datetime-local" name="expires" defaultValue={localDate(account.expires)} /></label>
        <label className="check"><input name="active" type="checkbox" defaultChecked={!!account.active} />
          {t("启用账号", "Active account")}</label>
        <small>{t("保存后该成员需要重新登录，未使用的入网凭据将失效。", "Saving ends the member’s sessions and invalidates outstanding enrollment credentials.")}</small>
      </>}
    </ActionForm>
  </Modal>;
}

export function People() {
  const { data, show } = useBoard();
  const t = useText();
  const admin = data.actor.role === "admin";
  const [query, search] = useState("");
  const [editor, edit] = useState<Account | "new">();
  const accounts = data.accounts.filter(user => [user.login, ...user.groups, roles(t)[user.role]]
    .join(" ").toLowerCase().includes(query.trim().toLowerCase()));
  return <>
    <div className="page-title">
      <h1>{t("成员", "Members")}</h1>
      <button className="push" onClick={() => show("admission")}><UsersRound />{t("成员组", "Groups")}</button>
      {admin && <button className="primary" onClick={() => edit("new")}>
        <Plus />{t("添加成员", "Add member")}</button>}
    </div>
    <Query value={query} change={search} label={t("查找账号、成员组或角色", "Find accounts, groups or roles")} />
    <div className="records">
      {accounts.map(user => <article key={user.id}>
        <UserRound />
        <div className="grow"><strong>{user.login}</strong><small>{roles(t)[user.role]}</small></div>
        <span className="grow">{user.groups.join(" · ") || "—"}</span>
        <span className="grow">{user.oidc ? "OIDC" : t("内置账号", "Local")}{user.mfa ? " · MFA" : ""}</span>
        {user.active && (!user.expires || user.expires > Date.now()) ? t("正常", "Active") : t("已停用", "Inactive")}
        {admin && user.id !== data.actor.id && <button onClick={() => edit(user)}>{t("编辑", "Edit")}</button>}
      </article>)}
      {!accounts.length && <Empty title={t("未找到成员", "No matching members")} />}
    </div>
    {editor && <AccountEditor account={editor === "new" ? undefined : editor} close={() => edit(undefined)} />}
  </>;
}

function GroupEditor({ group, close }: { group?: Group; close: () => void }) {
  const { data, request, refresh, track } = useBoard();
  const t = useText();
  const p = group?.policy;
  const admin = data.actor.role === "admin";
  const [force, setForce] = useState(p?.force_exit ?? "");
  async function save(form: FormData) {
    const name = value(form, "name");
    const result = await request<Progress>(`/groups/${encodeURIComponent(name)}`, { method: "PUT", body: {
      approval: value(form, "approval"), networks: form.getAll("networks"),
      max_devices: number(form, "max"), group_limit: number(form, "limit"),
      require_sso: form.has("sso"), require_mfa: form.has("mfa"), systems: list(form, "systems"),
      exit: value(form, "exit"), force_exit: force || null, allow_fallback: form.has("fallback"),
    } });
    if (result.required_executors) {
      close();
      track(result);
      return;
    }
    await refresh();
    close();
  }
  return <Modal title={group?.name ?? t("新建入网规则", "New admission rule")} close={close} wide>
    <ActionForm run={save} label={admin ? t("保存规则", "Save rule") : t("只读", "Read only")} cancel={close} disabled={!admin}>
      <fieldset disabled={!admin} className="fields">
        <div className="split">
          <label>{t("成员组名称", "Group name")}<input required name="name" readOnly={!!group} defaultValue={group?.name}
            onChange={event => event.currentTarget.setCustomValidity(
              !group && data.groups.some(item => item.name === event.currentTarget.value.trim())
                ? t("此成员组已存在", "Group already exists") : "")} /></label>
          <label>{t("入网方式", "Admission")}
            <select name="approval" defaultValue={p?.approval ?? "auto"}>
              <option value="auto">{t("符合条件自动批准", "Automatically approve eligible devices")}</option>
              <option value="manual">{t("人工审批", "Manual approval")}</option>
              <option value="deny">{t("禁止入网", "Deny enrollment")}</option>
            </select>
          </label>
        </div>
        <Checks title={t("允许加入的网络", "Permitted networks")} name="networks" options={data.networks} selected={p?.networks} />
        <div className="split">
          <label>{t("每人设备上限", "Devices per member")}
            <input type="number" min={0} name="max" placeholder={t("不限", "Unlimited")} defaultValue={p?.max_devices ?? ""} /></label>
          <label>{t("全组设备上限", "Devices per group")}
            <input type="number" min={0} name="limit" placeholder={t("不限", "Unlimited")} defaultValue={p?.group_limit ?? ""} /></label>
        </div>
        <label>{t("允许的操作系统", "Allowed operating systems")}
          <input name="systems" placeholder="windows, linux" defaultValue={p?.systems.join(", ")} /></label>
        <div className="row">
          <label className="check"><input type="checkbox" name="sso" defaultChecked={p?.require_sso} />
            {t("强制单点登录", "Require SSO")}</label>
          <label className="check"><input type="checkbox" name="mfa" defaultChecked={p?.require_mfa} />
            {t("强制动态验证码", "Require MFA")}</label>
        </div>
        <div className="split">
          <label>{t("客户端出口设置", "Exit control")}
            <select name="exit" defaultValue={p?.exit ?? "choose"}>
              <option value="choose">{t("允许选择", "Allow changes")}</option>
              <option value="locked">{t("锁定", "Locked")}</option>
              <option value="hidden">{t("隐藏", "Hidden")}</option>
            </select>
          </label>
          <label>{t("强制出口", "Required exit")}
            <select value={force} onChange={event => setForce(event.target.value)}>
              <option value="">{t("不指定", "None")}</option>
              {data.resources.filter(item => item.kind === "exit").map(item =>
                <option key={item.id} value={item.id}>{item.name}</option>)}
            </select>
          </label>
        </div>
        {!force && <label className="check">
          <input type="checkbox" name="fallback" defaultChecked={p?.allow_fallback} />
          {t("自选出口不可用时允许自动恢复本地直连", "Allow local fallback if a user-selected exit fails")}
        </label>}
      </fieldset>
    </ActionForm>
  </Modal>;
}

function IssueKey({ close }: { close: () => void }) {
  const { request, refresh, data } = useBoard();
  const t = useText();
  const [kind, setKind] = useState("one_time");
  const [key, setKey] = useState("");
  const [expiration] = useState(() => localDate(Date.now() + 3600000));
  const owners = data.accounts.filter(user => user.active && user.can_enroll);
  async function create(form: FormData) {
    const response = await request<{ key: string }>("/enrollment-keys", { body: {
      owner: value(form, "owner"), networks: form.getAll("networks"), kind, expires: time(form, "expires"),
      uses: number(form, "uses") ?? 1, manual: form.has("manual"),
    } });
    setKey(response.key);
    await refresh();
  }
  return <Modal title={t("签发入网凭据", "Issue enrollment key")} close={close}>
    {key ? <>
      <p>{t("本次关闭后无法再次查看密钥。", "Copy this key before closing. It will only appear once.")}</p>
      <CopyValue text={key} />
    </> : <ActionForm run={create} cancel={close} label={t("生成凭据", "Generate key")}>
      <label>{t("设备所有者", "Device owner")}<select name="owner" required>
        {owners.map(user => <option key={user.id} value={user.id}>{user.login}</option>)}
      </select></label>
      <Checks title={t("允许网络", "Allowed networks")} name="networks" options={data.networks} />
      <label>{t("用途", "Purpose")}<select value={kind} onChange={event => setKind(event.target.value)}>
        <option value="one_time">{t("单次注册", "One-time enrollment")}</option>
        <option value="invitation">{t("邀请", "Invitation")}</option>
        <option value="setup">{t("批量部署", "Bulk deployment")}</option>
      </select></label>
      {kind === "setup" && <label>{t("使用次数", "Uses")}<input name="uses" type="number" required min={1} defaultValue={1} /></label>}
      <label>{t("到期时间", "Expiration")}<input name="expires" type="datetime-local" defaultValue={expiration} required /></label>
      <label className="check"><input type="checkbox" name="manual" />{t("额外要求人工审批", "Also require manual approval")}</label>
    </ActionForm>}
  </Modal>;
}

export function Admission() {
  const { data, request, refresh } = useBoard();
  const t = useText();
  const admin = data.actor.role === "admin";
  const [editor, edit] = useState<Group | "new" | "key">();
  const status = { auto: t("自动批准", "Automatic"), manual: t("人工审批", "Manual"), deny: t("禁止入网", "Denied") };
  const networkNames = (ids: string[]) => ids.map(id => data.networks.find(net => net.id === id)?.name ?? id).join(", ");
  return <>
    <div className="page-title">
      <h1>{t("入网规则", "Admission")}</h1>
      {data.actor.role !== "auditor" && <button className="push" onClick={() => edit("key")}>
        <KeyRound />{t("签发入网凭据", "Issue enrollment key")}</button>}
      {admin && <button className="primary" onClick={() => edit("new")}>
        <Plus />{t("新建入网规则", "New admission rule")}</button>}
    </div>
    <div className="records">
      {data.groups.map(group => <article key={group.name}>
        <UsersRound /><strong className="grow">{group.name}</strong>
        <span className="grow">{networkNames(group.policy.networks) || "—"}</span>
        <div className="grow">{status[group.policy.approval]}
          <small>{[group.policy.require_sso && "SSO", group.policy.require_mfa && "MFA"].filter(Boolean).join(" · ")}</small>
        </div>
        <button onClick={() => edit(group)}>{admin ? t("编辑", "Edit") : t("详情", "Details")}</button>
      </article>)}
      {!data.groups.length && <Empty title={t("暂无入网规则", "No admission rules")} />}
    </div>
    {data.credentials && <>
      <h2>{t("入网凭据", "Enrollment keys")}</h2>
      <div className="records">
        {data.credentials.map(item => {
          const usable = !item.disabled && item.remaining > 0 && item.expires > Date.now();
          return <article key={item.id}>
            <KeyRound /><div className="grow">{data.accounts.find(user => user.id === item.owner)?.login}
              <small>{item.kind} · {item.id.slice(0, 10)}</small></div>
            <span className="grow">{networkNames(item.networks)}</span>
            <div className="grow">{usable ? t("剩余次数 ", "Remaining uses ") + item.remaining : t("已失效", "Inactive")}
              <small>{dateTime(item.expires)}</small></div>
            {usable && admin && <Action run={async () => {
              await request(`/enrollment-keys/${item.id}`, { method: "DELETE" });
              await refresh();
            }}>{t("停用", "Disable")}</Action>}
          </article>;
        })}
        {!data.credentials.length && <Empty title={t("暂无入网凭据", "No enrollment keys")} />}
      </div>
    </>}
    {editor === "key" && <IssueKey close={() => edit(undefined)} />}
    {editor && editor !== "key" && <GroupEditor group={editor === "new" ? undefined : editor} close={() => edit(undefined)} />}
  </>;
}
