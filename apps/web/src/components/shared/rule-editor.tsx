import { useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { version } from "../../../package.json";
import { Failure, lifetimes, type Rule, type Service } from "@/lib/api";
import {
  ActionForm, Checks, Empty, list, localDate, Modal, number, OrderedDevices, time, useBoard, useText, value,
} from "./ui";

function formatMinute(offset: number) {
  return new Date(offset * 60000).toISOString().slice(11, 16);
}

function minutes(form: FormData, name: string) {
  const [hour, minute] = value(form, name).split(":").map(Number);
  return hour * 60 + minute;
}

export function RuleEditor({ existing, close, readOnly }: {
  existing?: Rule; close: () => void; readOnly: boolean;
}) {
  const { data, preview, show, delegated, can } = useBoard();
  const t = useText();
  const admin = !delegated && !data.actor.resource_scopes.groups.length;
  const match = existing?.subjects;
  const [resource, setResource] = useState(existing?.resource ?? "");
  const destination = data.resources.find(item => item.id === resource);
  const [network, selectNetwork] = useState(existing?.network ?? data.networks[0]?.id);
  const [services, setServices] = useState(() =>
    (existing?.services ?? [{ protocol: "tcp", port: 443, last: null }]).map(item => ({ ...item, key: crypto.randomUUID() })));
  const [grade, setGrade] = useState(existing?.grade ?? "ordinary");
  const [scheduled, schedule] = useState(!!existing?.schedule);
  const [relay, setRelay] = useState(!!existing?.via);
  const [hops, setHops] = useState(existing?.via?.hops ?? []);
  const [all, setAll] = useState(!!match && !match.any_groups.length && !match.all_groups.length);
  const members = data.devices.filter(item => item.memberships.some(member => member.network === network));
  const groups = data.groups.filter(group => admin || readOnly || !data.actor.groups.includes(group.name))
    .map(group => ({ id: group.name, name: group.name }));
  const title = existing ? (readOnly ? t("policyDetails") : t("editPolicy"))
    : t("newPolicy");

  if (!data.resources.length || !data.networks.length) return <Modal title={title} close={close}>
    <Empty title={t("policyPrerequisites")}>
      {(data.networks.length ? can("resources:read") : can("networks:read")) && <button onClick={() => show(data.networks.length ? "resources" : "networks")}>
        {data.networks.length ? t("addAResource") : t("createANetwork")}
      </button>}
    </Empty>
  </Modal>;
  async function save(form: FormData) {
    const selectedGroups = form.getAll("groups").map(String);
    const requiredGroups = form.getAll("required").map(String);
    if (!all && !selectedGroups.length && !requiredGroups.length) throw new Failure(400, "SELECT_GROUP");
    const rule: Rule = {
      id: value(form, "id"),
      network,
      resource,
      host: value(form, "host") || null,
      disabled: !form.has("enabled"),
      subjects: {
        all_groups: requiredGroups,
        any_groups: selectedGroups,
        users: form.getAll("users").map(String),
        devices: form.getAll("devices").map(String),
        tags: list(form, "tags"),
        systems: list(form, "systems"),
        minimum_version: value(form, "minimum") || null,
        compliant: form.has("compliant"),
      },
      services: services.map(item => ({
        protocol: value(form, "protocol" + item.key) as Service["protocol"],
        port: Number(form.get("port" + item.key)), last: number(form, "last" + item.key),
      })),
      grade,
      lease_seconds: number(form, "lease"),
      grace_seconds: Number(form.get("grace")),
      starts: time(form, "start"),
      expires: time(form, "end"),
      schedule: scheduled ? {
        zone: value(form, "zone"),
        days: form.getAll("days").map(Number),
        start_minute: minutes(form, "from"),
        end_minute: minutes(form, "until") || 1440,
      } : null,
      via: relay ? {
        hops, max_hops: Number(form.get("hops")),
        bytes_per_second: Number(form.get("rate")), quota_bytes: Number(form.get("quota")),
        required: form.has("required_path"),
      } : null,
    };
    await preview([{ action: "put_rule", rule }], t("previewPolicyChanges"));
    close();
  }
  return <Modal title={title} close={close} wide>
    <ActionForm run={save} cancel={close} disabled={readOnly}
      label={readOnly ? t("readOnly") : t("previewImpact")}>
      <fieldset className="fields" disabled={readOnly}>
        <div className="split">
          <label>{t("policyName")}
            <input name="id" required readOnly={!!existing} defaultValue={existing?.id} maxLength={120}
              onChange={event => event.currentTarget.setCustomValidity(
                !existing && data.rules.some(r => r.id === event.currentTarget.value.trim())
                  ? t("policyAlreadyExists") : "")} />
          </label>
          <label>{t("sourceNetwork")}
            <select required value={network} onChange={event => {
              selectNetwork(event.target.value); setHops([]);
            }}>
              {data.networks.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
            </select>
          </label>
        </div>
        <label>{t("destination")}
          <select required name="resource" value={resource} onChange={event => setResource(event.target.value)}>
            <option value="" disabled>{t("chooseAResource")}</option>
            {data.resources.map(item => <option key={item.id} value={item.id}>
              {item.name} · {data.networks.find(n => n.id === item.network)?.name}
            </option>)}
          </select>
        </label>
        {destination?.kind === "subnet" && <label>{t("limitToOneLanHost")}
          <input key={resource} name="host" defaultValue={existing?.resource === resource ? existing.host ?? "" : ""}
            placeholder={t("entireSubnet", { name: destination.backend! })} />
        </label>}
        <fieldset className="source-group">
          {(admin || readOnly) && <label className="check">
            <input type="checkbox" checked={all} onChange={event => setAll(event.target.checked)} />
            {t("allGroups")}
          </label>}
          {!all && <>
            <Checks title={t("anyOfTheseGroups")} name="groups" options={groups} selected={match?.any_groups} />
            <Checks title={t("allOfTheseGroups")} name="required" options={groups} selected={match?.all_groups} />
          </>}
        </fieldset>
        <details open={!!(match?.tags.length || match?.users.length || match?.devices.length || match?.systems.length || match?.compliant || match?.minimum_version)}>
          <summary>{t("userAndDeviceConditions")}</summary>
          {(admin || readOnly) && <>
            <Checks title={t("specificMembers")} name="users" selected={match?.users}
              options={data.accounts.map(user => ({ id: user.id, name: user.login }))} />
            <Checks title={t("specificDevices")} name="devices" options={members} selected={match?.devices} />
          </>}
          <div className="split">
            <label>{t("requiredTags")}
              <input name="tags" defaultValue={match?.tags.join(", ")} placeholder="managed, office" /></label>
            <label>{t("operatingSystems")}
              <input name="systems" defaultValue={match?.systems.join(", ")} placeholder="windows, linux" /></label>
            <label>{t("minimumVersion")}
              <input name="minimum" defaultValue={match?.minimum_version ?? ""} placeholder={version} /></label>
            <label className="check"><input type="checkbox" name="compliant" defaultChecked={match?.compliant} />
              {t("compliantDevicesOnly")}</label>
          </div>
        </details>
        <div className="rows">
          {services.map(item => <div key={item.key} className="service-line">
            <label>{t("protocol")}
              <select name={"protocol" + item.key} defaultValue={item.protocol}>
                {["tcp", "udp", "icmp", "icmpv6"].map(protocol =>
                  <option key={protocol} value={protocol}>{protocol.toUpperCase()}</option>)}
              </select>
            </label>
            <label>{t("portOrType")}
              <input required type="number" min={0} max={65535} name={"port" + item.key} defaultValue={item.port} /></label>
            <label>{t("rangeEnd")}
              <input type="number" min={0} max={65535} name={"last" + item.key} defaultValue={item.last ?? ""} /></label>
            <button type="button" className="icon" aria-label={t("removeService")}
              disabled={services.length === 1} onClick={() => setServices(services.filter(entry => entry !== item))}>
              <Trash2 />
            </button>
          </div>)}
          <button type="button" className="link" onClick={() =>
            setServices([...services, { key: crypto.randomUUID(), protocol: "tcp", port: 80, last: null }])}>
            <Plus />{t("addService")}
          </button>
        </div>
        <details open={!!existing?.schedule || !!existing?.via}>
          <summary>{t("leaseScheduleAndRelays")}</summary>
          <div className="split">
            <label>{t("sensitivity")}
              <select value={grade} onChange={event => setGrade(event.target.value as Rule["grade"])}>
                <option value="ordinary">{t("ordinary")}</option>
                <option value="sensitive">{t("sensitive")}</option>
                <option value="critical">{t("critical")}</option>
              </select>
            </label>
            <label>{t("leaseSeconds")}
              <input name="lease" type="number" min={1} max={lifetimes[grade]} key={grade}
                defaultValue={existing?.grade === grade ? existing.lease_seconds ?? "" : ""}
                placeholder={String(lifetimes[grade])} /></label>
            <label>{t("validFrom")}
              <input name="start" type="datetime-local" defaultValue={localDate(existing?.starts)} /></label>
            <label>{t("validUntil")}
              <input name="end" type="datetime-local" defaultValue={localDate(existing?.expires)} /></label>
            <label>{t("graceSeconds")}
              <input name="grace" type="number" min={0} max={2} required defaultValue={existing?.grace_seconds ?? 0} /></label>
          </div>
          <label className="check"><input type="checkbox" checked={scheduled} onChange={event => schedule(event.target.checked)} />
            {t("limitWeeklyHours")}</label>
          {scheduled && <>
            <Checks title={t("days")} name="days"
              options={t("monTueWedThuFriSatSun").split(" ")
                .map((name, index) => ({ id: String(index + 1), name }))}
              selected={(existing?.schedule?.days ?? [1, 2, 3, 4, 5]).map(String)} />
            <label>{t("timeZone")}<input name="zone" required
              defaultValue={existing?.schedule?.zone ?? Intl.DateTimeFormat().resolvedOptions().timeZone} /></label>
            <div className="split">
              <label>{t("start")}<input type="time" name="from" required
                defaultValue={formatMinute(existing?.schedule?.start_minute ?? 540)} /></label>
              <label>{t("end")}<input type="time" name="until" required
                defaultValue={formatMinute(existing?.schedule?.end_minute ?? 1080)} /></label>
            </div>
          </>}
          {(admin || readOnly) && <label className="check">
            <input type="checkbox" checked={relay} onChange={event => setRelay(event.target.checked)} />
            {t("configureRelayPath")}
          </label>}
          {relay && <>
            <OrderedDevices selected={hops} select={setHops} title={t("addARelaySatellite")}
              placeholder={t("chooseARelaySatellite")}
              members={data.satellites.filter(node => node.capabilities.relay && node.status === "active" &&
                node.memberships.some(member => member.network === network))} />
            <div className="split">
              <label>{t("maximumHops")}
                <input type="number" name="hops" min={Math.max(1, hops.length)} max={255} required defaultValue={existing?.via?.max_hops ?? 2} /></label>
              <label>{t("bytesPerSecond")}
                <input type="number" name="rate" min={1} required defaultValue={existing?.via?.bytes_per_second ?? 1048576} /></label>
              <label>{t("quotaInBytes")}
                <input type="number" name="quota" min={1} required defaultValue={existing?.via?.quota_bytes ?? 1073741824} /></label>
              <label className="check"><input type="checkbox" name="required_path" defaultChecked={existing?.via?.required} />
                {t("requireRelay")}</label>
            </div>
          </>}
        </details>
        <label className="check"><input type="checkbox" name="enabled" defaultChecked={!existing?.disabled} />
          {t("enablePolicy")}</label>
      </fieldset>
    </ActionForm>
  </Modal>;
}
