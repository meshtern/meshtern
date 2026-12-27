import { statusText } from "@/i18n";
import { useState } from "react";
import { KeyRound, Plus, UsersRound } from "lucide-react";
import { enrollmentUrls, type Group, type Progress } from "@/lib/api";
import { CopyValue } from "@/components/shared/auth";
import {
  Action, ActionForm, Checks, dateTime, Empty, list, localDate, Modal, number,
  time, useBoard, useText, value,
} from "@/components/shared/ui";

function GroupEditor({ group, close }: { group?: Group; close: () => void }) {
  const { data, request, refresh, track, can } = useBoard();
  const t = useText();
  const p = group?.policy;
  const admin = can("members:write", true);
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
  return <Modal title={group?.name ?? t("newAdmissionRule")} close={close} wide>
    <ActionForm run={save} label={admin ? t("saveRule") : t("readOnly")} cancel={close} disabled={!admin}>
      <fieldset disabled={!admin} className="fields">
        <div className="split">
          <label>{t("groupName")}<input required name="name" readOnly={!!group} defaultValue={group?.name}
            onChange={event => event.currentTarget.setCustomValidity(
              !group && data.groups.some(item => item.name === event.currentTarget.value.trim())
                ? t("groupAlreadyExists") : "")} /></label>
          <label>{t("admissionMode")}
            <select name="approval" defaultValue={p?.approval ?? "auto"}>
              <option value="auto">{t("automaticallyApproveEligibleDevices")}</option>
              <option value="manual">{t("manualApproval")}</option>
              <option value="deny">{t("denyEnrollment")}</option>
            </select>
          </label>
        </div>
        <Checks title={t("permittedNetworks")} name="networks" options={data.networks} selected={p?.networks} />
        <div className="split">
          <label>{t("devicesPerMember")}
            <input type="number" min={0} name="max" placeholder={t("unlimited")} defaultValue={p?.max_devices ?? ""} /></label>
          <label>{t("devicesPerGroup")}
            <input type="number" min={0} name="limit" placeholder={t("unlimited")} defaultValue={p?.group_limit ?? ""} /></label>
        </div>
        <label>{t("allowedOperatingSystems")}
          <input name="systems" placeholder="windows, linux" defaultValue={p?.systems.join(", ")} /></label>
        <div className="row">
          <label className="check"><input type="checkbox" name="sso" defaultChecked={p?.require_sso} />
            {t("requireSso")}</label>
          <label className="check"><input type="checkbox" name="mfa" defaultChecked={p?.require_mfa} />
            {t("requireMfa")}</label>
        </div>
        <div className="split">
          <label>{t("exitControl")}
            <select name="exit" defaultValue={p?.exit ?? "choose"}>
              <option value="choose">{t("allowChanges")}</option>
              <option value="locked">{t("locked")}</option>
              <option value="hidden">{t("hidden")}</option>
            </select>
          </label>
          <label>{t("requiredExit")}
            <select value={force} onChange={event => setForce(event.target.value)}>
              <option value="">{t("none")}</option>
              {data.resources.filter(item => item.kind === "exit").map(item =>
                <option key={item.id} value={item.id}>{item.name}</option>)}
            </select>
          </label>
        </div>
        {!force && <label className="check">
          <input type="checkbox" name="fallback" defaultChecked={p?.allow_fallback} />
          {t("allowLocalFallback")}
        </label>}
      </fieldset>
    </ActionForm>
  </Modal>;
}

export function IssueKey({ close }: { close: () => void }) {
  const { request, refresh, data } = useBoard();
  const t = useText();
  const [kind, setKind] = useState("one_time");
  const [key, setKey] = useState("");
  const urls = enrollmentUrls(data.endpoints);
  const [grpc, setGrpc] = useState(urls.grpc);
  const quote = (text: string) => `'${text.replaceAll("'", "'\"'\"'")}'`;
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
  return <Modal title={t("issueEnrollmentKey")} close={close}>
    {key ? <>
      <p>{t("keyShownOnce")}</p>
      <CopyValue text={key} />
      <h3>Linux CLI</h3>
      <label>{t("controlUrl")}<input type="url" required value={grpc} onChange={event => setGrpc(event.target.value)} /></label>
      <CopyValue text={`MESHTERN_ENROLLMENT_KEY=${quote(key)} meshtern enroll --ca ./ca.pem --server ${quote(urls.server)} --grpc ${quote(grpc.trim())} --name "$(hostname)"`} />
    </> : <ActionForm run={create} cancel={close} label={t("generateKey")}>
      <label>{t("deviceOwner")}<select name="owner" required>
        {owners.map(user => <option key={user.id} value={user.id}>{user.login}</option>)}
      </select></label>
      <Checks title={t("allowedNetworks")} name="networks" options={data.networks} />
      <label>{t("purpose")}<select value={kind} onChange={event => setKind(event.target.value)}>
        <option value="one_time">{t("oneTimeEnrollment")}</option>
        <option value="invitation">{t("invitation")}</option>
        <option value="setup">{t("bulkDeployment")}</option>
      </select></label>
      {kind === "setup" && <label>{t("uses")}<input name="uses" type="number" required min={1} defaultValue={1} /></label>}
      <label>{t("expiration")}<input name="expires" type="datetime-local" defaultValue={expiration} required /></label>
      <label className="check"><input type="checkbox" name="manual" />{t("alsoRequireManualApproval")}</label>
    </ActionForm>}
  </Modal>;
}

export function Admission() {
  const { data, request, refresh, can, canEnroll } = useBoard();
  const t = useText();
  const admin = can("members:write", true);
  const [editor, edit] = useState<Group | "new" | "key">();
  const networkNames = (ids: string[]) => ids.map(id => data.networks.find(net => net.id === id)?.name ?? id).join(", ");
  return <>
    <div className="page-title">
      <h1>{t("admission")}</h1>
      {canEnroll && <button className="push" onClick={() => edit("key")}>
        <KeyRound />{t("issueEnrollmentKey")}</button>}
      {admin && <button className="primary" onClick={() => edit("new")}>
        <Plus />{t("newAdmissionRule")}</button>}
    </div>
    <div className="records">
      {data.groups.map(group => <article key={group.name}>
        <UsersRound /><strong className="grow">{group.name}</strong>
        <span className="grow">{networkNames(group.policy.networks) || "—"}</span>
        <div className="grow">{statusText(t, group.policy.approval)}
          <small>{[group.policy.require_sso && "SSO", group.policy.require_mfa && "MFA"].filter(Boolean).join(" · ")}</small>
        </div>
        <button onClick={() => edit(group)}>{admin ? t("write") : t("details")}</button>
      </article>)}
      {!data.groups.length && <Empty title={t("noAdmissionRules")} />}
    </div>
    {data.credentials && <>
      <h2>{t("enrollmentKeys")}</h2>
      <div className="records">
        {data.credentials.map(item => {
          const usable = !item.disabled && item.remaining > 0 && item.expires > Date.now();
          return <article key={item.id}>
            <KeyRound /><div className="grow">{data.accounts.find(user => user.id === item.owner)?.login}
              <small>{statusText(t, item.kind)} · {item.id.slice(0, 10)}</small></div>
            <span className="grow">{networkNames(item.networks)}</span>
            <div className="grow">{usable ? t("remainingUses") + item.remaining : t("inactive")}
              <small>{dateTime(item.expires)}</small></div>
            {usable && can("devices:admin", true) && <Action run={async () => {
              await request(`/enrollment-keys/${item.id}`, { method: "DELETE" });
              await refresh();
            }}>{t("disable")}</Action>}
          </article>;
        })}
        {!data.credentials.length && <Empty title={t("noEnrollmentKeys")} />}
      </div>
    </>}
    {editor === "key" && <IssueKey close={() => edit(undefined)} />}
    {editor && editor !== "key" && <GroupEditor group={editor === "new" ? undefined : editor} close={() => edit(undefined)} />}
  </>;
}
