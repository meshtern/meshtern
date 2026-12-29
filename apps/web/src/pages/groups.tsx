import * as layout from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useState } from "react";
import { Plus, UsersRound } from "lucide-react";
import type { Group, Progress } from "@/lib/api";
import { statusText, type Text } from "@/i18n";
import { Badge } from "@/components/ui/badge";
import { Select } from "@/components/ui/select";
import { Table } from "@/components/ui/table";
import { ActionForm, Checks, Empty, list, Modal, number, useBandwidth, useBoard, useText, value } from "@/components/shared/ui";

export function approvalOptions(t: Text) {
  return [
    { id: "auto", name: t("automaticallyApproveEligibleDevices") },
    { id: "manual", name: t("manualApproval") },
    { id: "deny", name: t("denyEnrollment") },
  ];
}

function GroupEditor({ group, close }: { group?: Group; close: () => void }) {
  const { data, request, refresh, track, can } = useBoard();
  const t = useText();
  const p = group?.policy;
  const admin = can("members:write", true);
  const bandwidth = useBandwidth(p ?? {}, !admin, true);
  const [force, setForce] = useState(p?.force_exit ?? "");
  async function save(form: FormData) {
    const name = value(form, "name");
    const result = await request<Progress>(`/groups/${encodeURIComponent(name)}`, { method: "PUT", body: {
      approval: value(form, "approval"), networks: form.getAll("networks"),
      max_devices: number(form, "max"), group_limit: number(form, "limit"),
      ...bandwidth.limits,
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
  return <Modal title={group?.name ?? t("newGroup")} close={close} wide>
    <ActionForm run={save} label={admin ? t("saveChanges") : t("readOnly")} cancel={close} disabled={!admin}>
      <fieldset disabled={!admin} className={layout.fields}>
        <div className={layout.split}>
          <Label>{t("groupName")}<Input required name="name" readOnly={!!group} defaultValue={group?.name}
            onChange={event => event.currentTarget.setCustomValidity(
              !group && data.groups.some(item => item.name === event.currentTarget.value.trim())
                ? t("groupAlreadyExists") : "")} /></Label>
          <Label>{t("admissionMode")}
            <Select name="approval" defaultValue={p?.approval ?? data.settings.default_approval}
              options={approvalOptions(t)} />
          </Label>
        </div>
        <Checks title={t("permittedNetworks")} name="networks" options={data.networks} selected={p?.networks} />
        <div className={layout.split}>
          <Label>{t("devicesPerMember")}
            <Input type="number" min={0} name="max" placeholder={t("unlimited")} defaultValue={p?.max_devices ?? ""} /></Label>
          <Label>{t("devicesPerGroup")}
            <Input type="number" min={0} name="limit" placeholder={t("unlimited")} defaultValue={p?.group_limit ?? ""} /></Label>
        </div>
        {bandwidth.fields}
        <Label>{t("allowedOperatingSystems")}
          <Input name="systems" placeholder="windows, linux" defaultValue={p?.systems.join(", ")} /></Label>
        <div className={layout.row}>
          <Label className="min-h-7.5"><Checkbox name="sso" defaultChecked={p?.require_sso} />
            {t("requireSso")}</Label>
          <Label className="min-h-7.5"><Checkbox name="mfa" defaultChecked={p?.require_mfa} />
            {t("requireMfa")}</Label>
        </div>
        <div className={layout.split}>
          <Label>{t("exitControl")}
            <Select name="exit" defaultValue={p?.exit ?? "choose"} options={[
              { id: "choose", name: t("allowChanges") }, { id: "locked", name: t("locked") },
              { id: "hidden", name: t("hidden") },
            ]} />
          </Label>
          <Label>{t("requiredExit")}
            <Select name="force_exit" value={force} onValueChange={setForce} clearLabel={t("none")}
              options={data.resources.filter(item => item.kind === "exit")} />
          </Label>
        </div>
        {!force && <Label className="min-h-7.5">
          <Checkbox name="fallback" defaultChecked={p?.allow_fallback} />
          {t("allowLocalFallback")}
        </Label>}
      </fieldset>
    </ActionForm>
  </Modal>;
}

export function Groups() {
  const { data, can } = useBoard();
  const t = useText();
  const [editor, edit] = useState<Group | "new">();
  const admin = can("members:write", true);
  const networks = new Map(data.networks.map(net => [net.id, net.name]));
  return <>
    <div className={layout.pageTitle}>
      {admin && <Button className="ml-auto" onClick={() => edit("new")}><Plus />{t("newGroup")}</Button>}
    </div>
    <Table>
      <thead><tr>{[t("groupName"), t("memberCount"), t("permittedNetworks"), t("admissionMode"), t("actions")]
        .map(label => <th scope="col" key={label}>{label}</th>)}</tr></thead>
      <tbody>{data.groups.map(group => <tr key={group.name}>
        <td><strong className="inline-flex items-center gap-2"><UsersRound />{group.name}</strong></td>
        <td>{data.accounts.filter(user => user.groups.includes(group.name)).length}</td>
        <td>{group.policy.networks.map(id => networks.get(id) ?? id).join(", ") || "—"}</td>
        <td><div className="flex items-center gap-2">{statusText(t, group.policy.approval)}
          {group.policy.require_sso && <Badge>SSO</Badge>}
          {group.policy.require_mfa && <Badge>2FA</Badge>}
        </div></td>
        <td><Button variant="outline" size="sm" onClick={() => edit(group)}>{admin ? t("write") : t("details")}</Button></td>
      </tr>)}</tbody>
    </Table>
    {!data.groups.length && <Empty title={t("noGroups")} />}
    {editor && <GroupEditor group={editor === "new" ? undefined : editor} close={() => edit(undefined)} />}
  </>;
}
