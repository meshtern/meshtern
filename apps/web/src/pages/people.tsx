import * as layout from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { statusText } from "@/i18n";
import { useState } from "react";
import { KeyRound } from "lucide-react";
import { enrollmentUrls } from "@/lib/api";
import { CopyValue } from "@/components/shared/auth";
import {
  Action, ActionForm, Checks, dateTime, Empty, localDate, Modal, number,
  time, useBoard, useText, value,
} from "@/components/shared/ui";

export function IssueKey({ close }: { close: () => void }) {
  const { request, refresh, data } = useBoard();
  const t = useText();
  const [kind, setKind] = useState("one_time");
  const [key, setKey] = useState("");
  const urls = enrollmentUrls(data.endpoints);
  const [grpc, setGrpc] = useState(urls.grpc);
  const quote = (text: string) => `'${text.replaceAll("'", "'\"'\"'")}'`;
  const [issuedAt] = useState(Date.now);
  const args = `--server ${quote(urls.server)} --grpc ${quote(grpc.trim())} --name "$(hostname)"`;
  const tag = `v${data.version}`;
  const limit = data.settings.max_enrollment_key_ttl_secs;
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
      <Label>{t("controlUrl")}<Input type="url" name="grpc" required value={grpc} onChange={event => setGrpc(event.target.value)} /></Label>
      <h3>{t("linuxInstall")}</h3>
      <CopyValue text={`curl -fsSL https://raw.githubusercontent.com/meshtern/meshtern/${tag}/deploy/install-agent.sh | sudo env MESHTERN_ENROLLMENT_KEY=${quote(key)} bash -s -- --version ${quote(tag)} --ca ./ca.pem --ca-sha256 ${quote(data.ca_fingerprint)} ${args}`} />
      <h3>Linux CLI</h3>
      <CopyValue text={`MESHTERN_ENROLLMENT_KEY=${quote(key)} meshtern enroll --ca ./ca.pem ${args}`} />
    </> : <ActionForm run={create} cancel={close} label={t("generateKey")}>
      <Label>{t("deviceOwner")}<Select name="owner" required
        options={owners.map(user => ({ id: user.id, name: user.login }))} /></Label>
      <Checks title={t("allowedNetworks")} name="networks" options={data.networks} />
      <Label>{t("purpose")}<Select name="kind" value={kind} onValueChange={setKind} options={[
        { id: "one_time", name: t("oneTimeEnrollment") }, { id: "invitation", name: t("invitation") },
        { id: "setup", name: t("bulkDeployment") },
      ]} /></Label>
      {kind === "setup" && <Label>{t("uses")}<Input name="uses" type="number" required min={1} defaultValue={1} /></Label>}
      <Label>{t("expiration")}<Input name="expires" type="datetime-local" required
        defaultValue={localDate(issuedAt + Math.min(limit, 3600) * 1000)} max={localDate(issuedAt + limit * 1000)} /></Label>
      <Label className="min-h-7.5"><Checkbox name="manual" />{t("alsoRequireManualApproval")}</Label>
    </ActionForm>}
  </Modal>;
}

export function Admission() {
  const { data, request, refresh, can, canEnroll, enroll } = useBoard();
  const t = useText();
  const networkNames = (ids: string[]) => ids.map(id => data.networks.find(net => net.id === id)?.name ?? id).join(", ");
  return <>
    <div className={layout.pageTitle}>
      <h1>{t("enrollmentKeys")}</h1>
      {canEnroll && <Button className="ml-auto" onClick={enroll}><KeyRound />{t("issueEnrollmentKey")}</Button>}
    </div>
    {!data.credentials && <Empty title={t("keyInventoryScope")} />}
    {data.credentials && <>
      <div className={layout.records + " rounded-lg border bg-card shadow-xs"}>
        {data.credentials.map(item => {
          const usable = !item.disabled && item.remaining > 0 && item.expires > Date.now();
          return <article className={layout.record} key={item.id}>
            <span className={layout.iconTile}><KeyRound /></span>
            <div className={layout.grow}>{data.accounts.find(user => user.id === item.owner)?.login}
              <small>{statusText(t, item.kind)}{item.kind !== "employee" && " · " + item.id.slice(0, 10)}</small></div>
            <span className={layout.grow}>{networkNames(item.networks)}</span>
            <div className={layout.grow}>{usable ? t("remainingUses") + item.remaining : t("inactive")}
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
  </>;
}
