import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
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
  const leaseLimit = Math.min(lifetimes[grade], data.settings.max_lease_secs);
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
      {(data.networks.length ? can("resources:read") : can("networks:read")) && <Button onClick={() => show(data.networks.length ? "resources" : "networks")}>
        {data.networks.length ? t("addAResource") : t("createANetwork")}
      </Button>}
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
          <Label>{t("policyName")}
            <Input name="id" required readOnly={!!existing} defaultValue={existing?.id} maxLength={120}
              onChange={event => event.currentTarget.setCustomValidity(
                !existing && data.rules.some(r => r.id === event.currentTarget.value.trim())
                  ? t("policyAlreadyExists") : "")} />
          </Label>
          <Label>{t("sourceNetwork")}
            <Select required name="network" value={network} options={data.networks} onValueChange={id => {
              selectNetwork(id);
              setHops([]);
            }} />
          </Label>
        </div>
        <Label>{t("destination")}
          <Select required name="resource" value={resource} onValueChange={setResource}
            placeholder={t("chooseAResource")} options={data.resources.map(item => ({
              id: item.id, name: item.name + " · " + data.networks.find(n => n.id === item.network)?.name,
            }))} />
        </Label>
        {destination?.kind === "subnet" && <Label>{t("limitToOneLanHost")}
          <Input key={resource} name="host" defaultValue={existing?.resource === resource ? existing.host ?? "" : ""}
            placeholder={t("entireSubnet", { name: destination.backend! })} />
        </Label>}
        <fieldset className="source-group">
          {(admin || readOnly) && <Label className="check">
            <Checkbox checked={all} onCheckedChange={on => setAll(on === true)} />
            {t("allGroups")}
          </Label>}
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
            <Label>{t("requiredTags")}
              <Input name="tags" defaultValue={match?.tags.join(", ")} placeholder="managed, office" /></Label>
            <Label>{t("operatingSystems")}
              <Input name="systems" defaultValue={match?.systems.join(", ")} placeholder="windows, linux" /></Label>
            <Label>{t("minimumVersion")}
              <Input name="minimum" defaultValue={match?.minimum_version ?? ""} placeholder={version} /></Label>
            <Label className="check"><Checkbox name="compliant" defaultChecked={match?.compliant} />
              {t("compliantDevicesOnly")}</Label>
          </div>
        </details>
        <div className="rows">
          {services.map(item => <div key={item.key} className="service-line">
            <Label>{t("protocol")}
              <Select name={"protocol" + item.key} defaultValue={item.protocol}
                options={["tcp", "udp", "icmp", "icmpv6"].map(id => ({ id, name: id.toUpperCase() }))} />
            </Label>
            <Label>{t("portOrType")}
              <Input required type="number" min={0} max={65535} name={"port" + item.key} defaultValue={item.port} /></Label>
            <Label>{t("rangeEnd")}
              <Input type="number" min={0} max={65535} name={"last" + item.key} defaultValue={item.last ?? ""} /></Label>
            <Button variant="ghost" size="icon" aria-label={t("removeService")}
              disabled={services.length === 1} onClick={() => setServices(services.filter(entry => entry !== item))}>
              <Trash2 />
            </Button>
          </div>)}
          <Button variant="link" size="sm" className="justify-self-start" onClick={() =>
            setServices([...services, { key: crypto.randomUUID(), protocol: "tcp", port: 80, last: null }])}>
            <Plus />{t("addService")}
          </Button>
        </div>
        <details open={!!existing?.schedule || !!existing?.via}>
          <summary>{t("leaseScheduleAndRelays")}</summary>
          <div className="split">
            <Label>{t("sensitivity")}
              <Select name="grade" value={grade} onValueChange={value => setGrade(value as Rule["grade"])}
                options={Object.keys(lifetimes).map(id => ({ id, name: t(id as Rule["grade"]) }))} />
            </Label>
            <Label>{t("leaseSeconds")}
              <Input name="lease" type="number" min={1} max={leaseLimit} key={grade}
                defaultValue={existing?.grade === grade ? existing.lease_seconds ?? "" : ""}
                placeholder={String(leaseLimit)} /></Label>
            <Label>{t("validFrom")}
              <Input name="start" type="datetime-local" defaultValue={localDate(existing?.starts)} /></Label>
            <Label>{t("validUntil")}
              <Input name="end" type="datetime-local" defaultValue={localDate(existing?.expires)} /></Label>
            <Label>{t("graceSeconds")}
              <Input name="grace" type="number" min={0} max={2} required defaultValue={existing?.grace_seconds ?? 0} /></Label>
          </div>
          <Label className="check"><Checkbox checked={scheduled} onCheckedChange={on => schedule(on === true)} />
            {t("limitWeeklyHours")}</Label>
          {scheduled && <>
            <Checks title={t("days")} name="days"
              options={t("monTueWedThuFriSatSun").split(" ")
                .map((name, index) => ({ id: String(index + 1), name }))}
              selected={(existing?.schedule?.days ?? [1, 2, 3, 4, 5]).map(String)} />
            <Label>{t("timeZone")}<Input name="zone" required
              defaultValue={existing?.schedule?.zone ?? Intl.DateTimeFormat().resolvedOptions().timeZone} /></Label>
            <div className="split">
              <Label>{t("start")}<Input type="time" name="from" required
                defaultValue={formatMinute(existing?.schedule?.start_minute ?? 540)} /></Label>
              <Label>{t("end")}<Input type="time" name="until" required
                defaultValue={formatMinute(existing?.schedule?.end_minute ?? 1080)} /></Label>
            </div>
          </>}
          {(admin || readOnly) && <Label className="check">
            <Checkbox checked={relay} onCheckedChange={on => setRelay(on === true)} />
            {t("configureRelayPath")}
          </Label>}
          {relay && <>
            <OrderedDevices selected={hops} select={setHops} title={t("addARelaySatellite")}
              placeholder={t("chooseARelaySatellite")}
              members={data.satellites.filter(node => node.capabilities.relay && node.status === "active" &&
                node.memberships.some(member => member.network === network))} />
            <div className="split">
              <Label>{t("maximumHops")}
                <Input type="number" name="hops" min={Math.max(1, hops.length)} max={255} required defaultValue={existing?.via?.max_hops ?? 2} /></Label>
              <Label>{t("bytesPerSecond")}
                <Input type="number" name="rate" min={1} required defaultValue={existing?.via?.bytes_per_second ?? 1048576} /></Label>
              <Label>{t("quotaInBytes")}
                <Input type="number" name="quota" min={1} required defaultValue={existing?.via?.quota_bytes ?? 1073741824} /></Label>
              <Label className="check"><Checkbox name="required_path" defaultChecked={existing?.via?.required} />
                {t("requireRelay")}</Label>
            </div>
          </>}
        </details>
        <Label className="check"><Checkbox name="enabled" defaultChecked={!existing?.disabled} />
          {t("enablePolicy")}</Label>
      </fieldset>
    </ActionForm>
  </Modal>;
}
