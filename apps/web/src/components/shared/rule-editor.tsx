import * as layout from "./layout";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { version } from "../../../package.json";
import { deviceLabel, deviceTargets, Failure, lifetimes, type Rule, type Service, type Target } from "@/lib/api";
import {
  ActionForm, bytesPerMbps, Checks, Empty, list, localDate, Modal, number, OrderedDevices, time, useBoard, useText, value,
} from "./ui";

const bytesPerGiB = 2 ** 30;

function nextRuleName(rules: Rule[], prefix: string) {
  const names = new Set(rules.map(rule => rule.id));
  if (!names.has(prefix)) return prefix;
  for (let index = 2; ; index++) {
    const name = prefix + " " + index;
    if (!names.has(name)) return name;
  }
}

export function formatMinute(offset: number) {
  return new Date(offset * 60000).toISOString().slice(11, 16);
}

function minutes(form: FormData, name: string) {
  const [hour, minute] = value(form, name).split(":").map(Number);
  return hour * 60 + minute;
}

function serviceRows(services: Service[]) {
  return services.map(item => ({ ...item, key: crypto.randomUUID() }));
}

export function RuleEditor({ existing, close, readOnly, rules, saveDraft }: {
  rules?: Rule[]; saveDraft?: (rule: Rule) => void;
  existing?: Rule; close: () => void; readOnly: boolean;
}) {
  const { data, preview, show, delegated, can } = useBoard();
  const t = useText();
  const admin = !delegated && !data.actor.resource_scopes.groups.length;
  const [name, setName] = useState(existing?.id);
  const publish = can("policies:deploy");
  const match = existing?.subjects;
  const initial = existing?.target;
  const [target, setTarget] = useState<Target | undefined>(initial);
  const global = can("policies:write", true);
  const [network, selectNetwork] = useState(existing?.network ?? data.networks[0]?.id);
  const [services, setServices] = useState(() => serviceRows(
    existing?.services ?? [{ protocol: "tcp", port: 443, last: null }]));
  const presets: [string, Service[]][] = [
    ["Ping (ICMP)", [{ protocol: "icmp", port: 8, last: null }, { protocol: "icmpv6", port: 128, last: null }]],
    ["SSH (22)", [{ protocol: "tcp", port: 22, last: null }]],
    ["RDP (3389)", [{ protocol: "tcp", port: 3389, last: null }]],
    ["HTTP/S (80, 443)", [{ protocol: "tcp", port: 80, last: null }, { protocol: "tcp", port: 443, last: null }]],
    ["SMB (445)", [{ protocol: "tcp", port: 445, last: null }]],
    [t("allTcpUdp"), [{ protocol: "tcp", port: 1, last: 65535 }, { protocol: "udp", port: 1, last: 65535 }]],
  ];
  const [grade, setGrade] = useState(existing?.grade ?? "ordinary");
  const leaseLimit = Math.min(lifetimes[grade], data.settings.max_lease_secs);
  const [scheduled, schedule] = useState(!!existing?.schedule);
  const [relay, setRelay] = useState(!!existing?.via);
  const [hops, setHops] = useState(existing?.via?.hops ?? []);
  const [all, setAll] = useState(match ? !match.any_groups.length && !match.all_groups.length : admin);
  const members = data.devices.filter(item => item.memberships.some(member => member.network === network));
  const destinations = [
    ...deviceTargets(data),
    ...data.resources.map(item => ({
      id: item.kind + ":" + item.id,
      name: item.name + " · " + (data.networks.find(n => n.id === item.network)?.name ?? item.network),
      badge: t(item.kind === "subnet" ? "subnetRoute" : item.kind === "dns" ? "dns" : "internetExit"),
      target: { kind: item.kind, id: item.id },
    })),
  ];
  const targets: { id: string; name: string; target: Target; badge?: string }[] = [
    { id: "self", name: t("self"), target: { kind: "self" as const } },
    { id: "mesh", name: t("mesh"), target: { kind: "mesh" as const } },
    { id: "tag", name: t("tagTarget"), target: { kind: "tag" as const, tag: "" } },
    ...destinations,
  ].filter(item => global || readOnly || !["self", "mesh", "tag"].includes(item.id));
  const selected = target?.kind === "device" ? `device:${target.network}:${target.device_id}`
    : target && "id" in target ? target.kind + ":" + target.id : target?.kind;
  const destination = targets.find(item => item.id === selected)?.name.split(" · ")[0] ?? t("newPolicy");
  const service = services[0];
  const suggested = Array.from(destination).slice(0, 22).join("") + " · " + service.protocol.toUpperCase() + " " + service.port;
  const subnet = target?.kind === "subnet" && data.resources.find(item => item.id === target.id);
  if (target && selected && !targets.some(item => item.id === selected)) {
    targets.push({ id: selected, name: selected, target });
  }
  const groups = data.groups.filter(group => admin || readOnly || !data.actor.groups.includes(group.name))
    .map(group => ({ id: group.name, name: group.name }));
  const title = existing ? (readOnly ? t("policyDetails") : t("editPolicy"))
    : t("newPolicy");

  if (!data.networks.length) return <Modal title={title} close={close}>
    <Empty title={t("policyPrerequisites")}>
      {can("networks:read") && can("networks:write", true) && <Button onClick={() => show("networks")}>
        {t("createANetwork")}
      </Button>}
    </Empty>
  </Modal>;
  async function save(form: FormData) {
    const selectedGroups = form.getAll("groups").map(String);
    const requiredGroups = form.getAll("required").map(String);
    if (!all && !selectedGroups.length && !requiredGroups.length) throw new Failure(400, "SELECT_GROUP");
    if (!target) return;
    if (!existing && (rules ?? data.rules).some(rule => rule.id === value(form, "id"))) {
      throw new Failure(400, "DUPLICATE_RULE");
    }
    const rule: Rule = {
      id: value(form, "id"),
      network,
      target: target.kind === "tag" ? { kind: "tag", tag: value(form, "targetTag") }
        : target.kind === "device" ? {
          ...target, names: list(form, "aliases").map(name => name.toLowerCase()), mapped: value(form, "mapped") || null,
        } : target,
      bidirectional: form.has("bidirectional"),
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
      starts: time(form, "start", existing?.starts),
      expires: time(form, "end", existing?.expires),
      schedule: scheduled ? {
        zone: value(form, "zone"),
        days: form.getAll("days").map(Number),
        start_minute: minutes(form, "from"),
        end_minute: minutes(form, "until") || 1440,
      } : null,
      via: relay ? {
        hops, max_hops: Number(form.get("hops")),
        bytes_per_second: Math.round(Number(form.get("rate")) * bytesPerMbps),
        quota_bytes: Math.round(Number(form.get("quota")) * bytesPerGiB),
        required: form.has("required_path"),
      } : null,
    };
    if (saveDraft) saveDraft(rule);
    if (!saveDraft) await preview([{ action: "put_rule", rule }], t("previewPolicyChanges"),
      publish && !form.has("preview") ? "apply" : undefined);
    close();
  }
  return <Modal title={title} close={close} wide>
    <ActionForm run={save} cancel={close} disabled={readOnly || !target}
      previewLabel={!readOnly && !saveDraft && publish ? t("previewImpact") : undefined}
      label={readOnly ? t("readOnly") : saveDraft ? t("saveDraft") : publish ? t("saveAndApply") : t("previewImpact")}>
      <fieldset className={layout.fields} disabled={readOnly}>
        <div className={layout.split}>
          <Label>{t("policyName")}
            <Input name="id" required readOnly={!!existing} value={name ?? nextRuleName(rules ?? data.rules, suggested)} maxLength={120}
              placeholder={t("policyNameExample")} onChange={event => {
                setName(event.currentTarget.value);
                const name = event.currentTarget.value.trim();
                const duplicate = (rules ?? data.rules).some(rule => rule.id === name);
                const invalid = !name || new TextEncoder().encode(name).length > 120;
                event.currentTarget.setCustomValidity(invalid ? t("policyNameLimit") : duplicate ? t("policyAlreadyExists") : "");
              }} />
          </Label>
          <Label>{t("sourceNetwork")}
            <Select required name="network" value={network} options={data.networks} onValueChange={id => {
              selectNetwork(id);
              setHops([]);
            }} />
          </Label>
        </div>
        <Label>{t("destination")}
          <Select required name="target" value={selected ?? ""} onValueChange={id => {
            const next = targets.find(item => item.id === id)!.target;
            setTarget(next);
            if (next.kind === "dns") setServices(serviceRows([
              { protocol: "udp", port: 53, last: null }, { protocol: "tcp", port: 53, last: null },
            ]));
          }} placeholder={t("chooseAResource")} options={targets} />
        </Label>
        {target?.kind === "tag" && <Label>{t("identityTags")}
          <Input required name="targetTag" placeholder="tag:nas" defaultValue={target.tag} />
        </Label>}
        {target?.kind === "device" && <details className={layout.details} key={selected} open={!!(target.names?.length || target.mapped)}>
          <summary className={layout.summary}>MagicDNS · {t("mappedPrefix")}</summary>
          <Label>{t("aliases")}<Input name="aliases" defaultValue={target.names?.join(", ")} placeholder="nas.mesh" /></Label>
          <Label>{t("mappedPrefix")}<Input name="mapped" defaultValue={target.mapped ?? ""} placeholder={t("deviceAddressByDefault")} /></Label>
        </details>}
        {target && !("id" in target) && (global || readOnly) && <Label className="min-h-7.5">
          <Checkbox name="bidirectional" defaultChecked={existing?.bidirectional} />
          {t("bidirectional")}
        </Label>}
        {subnet && <Label>{t("limitToOneLanHost")}
          <Input key={selected} name="host" defaultValue={initial?.kind === "subnet" && initial.id === subnet.id ? existing?.host ?? "" : ""}
            placeholder={t("entireSubnet", { name: subnet.backend! })} />
        </Label>}
        <fieldset className={layout.fields + " empty:hidden"}>
          {(admin || readOnly) && <Label className="min-h-7.5">
            <Checkbox checked={all} onCheckedChange={on => setAll(on === true)} />
            {t("allGroups")}
          </Label>}
          {!all && <Checks title={t("anyOfTheseGroups")} name="groups" options={groups} selected={match?.any_groups} />}
        </fieldset>
        <details className={layout.details} open={!!(match?.all_groups.length || match?.tags.length || match?.users.length || match?.devices.length || match?.systems.length || match?.compliant || match?.minimum_version)}>
          <summary className={layout.summary}>{t("userAndDeviceConditions")}</summary>
          {!all && <Checks title={t("allOfTheseGroups")} name="required" options={groups} selected={match?.all_groups} />}
          {(admin || readOnly) && <>
            <Checks title={t("specificMembers")} name="users" selected={match?.users}
              options={data.accounts.map(user => ({ id: user.id, name: user.login }))} />
            <Checks title={t("specificDevices")} name="devices"
              options={members.map(device => ({ id: device.id, name: deviceLabel(device, network) }))} selected={match?.devices} />
          </>}
          <div className={layout.split}>
            <Label>{t("requiredTags")}
              <Input name="tags" defaultValue={match?.tags.join(", ")} placeholder="managed, office" /></Label>
            <Label>{t("operatingSystems")}
              <Input name="systems" defaultValue={match?.systems.join(", ")} placeholder="windows, linux" /></Label>
            <Label>{t("minimumVersion")}
              <Input name="minimum" defaultValue={match?.minimum_version ?? ""} placeholder={version} /></Label>
            <Label className="min-h-7.5"><Checkbox name="compliant" defaultChecked={match?.compliant} />
              {t("compliantDevicesOnly")}</Label>
          </div>
        </details>
        <div className="grid grid-cols-[100%] gap-2">
          {!readOnly && target?.kind !== "dns" && <div className="flex flex-wrap gap-2 tabular-nums">
            {presets.map(([label, items]) => <Button key={label} data-edit variant="outline" size="sm"
              onClick={() => setServices(serviceRows(items))}>{label}</Button>)}
          </div>}
          {services.map(item => <div key={item.key} className="grid grid-cols-2 items-end gap-2.5 min-[761px]:grid-cols-[repeat(3,minmax(0,1fr))_auto]">
            <Label>{t("protocol")}
              <Select name={"protocol" + item.key} defaultValue={item.protocol}
                onValueChange={protocol => setServices(services.map(entry => entry === item
                  ? { ...entry, protocol: protocol as Service["protocol"] } : entry))}
                options={["tcp", "udp", "icmp", "icmpv6"].map(id => ({ id, name: id.toUpperCase() }))} />
            </Label>
            <Label>{t("portOrType")}
              <Input required type="number" min={0} max={65535} name={"port" + item.key} defaultValue={item.port}
                onChange={event => setServices(services.map(entry => entry === item
                  ? { ...entry, port: Number(event.target.value) } : entry))} /></Label>
            <Label>{t("rangeEnd")}
              <Input type="number" min={0} max={65535} name={"last" + item.key} defaultValue={item.last ?? ""} /></Label>
            <Button data-edit variant="ghost" size="icon" aria-label={t("removeService")}
              disabled={services.length === 1} onClick={() => setServices(services.filter(entry => entry !== item))}>
              <Trash2 />
            </Button>
          </div>)}
          <Button data-edit variant="link" size="sm" className="justify-self-start" onClick={() =>
            setServices([...services, { key: crypto.randomUUID(), protocol: "tcp", port: 80, last: null }])}>
            <Plus />{t("addService")}
          </Button>
        </div>
        <details className={layout.details} open={!!existing?.schedule || !!existing?.via}>
          <summary className={layout.summary}>{t("leaseScheduleAndRelays")}</summary>
          <div className={layout.split}>
            <Label>{t("sensitivity")}
              <Select name="grade" value={grade} onValueChange={value => setGrade(value as Rule["grade"])}
                options={Object.keys(lifetimes).map(id => ({ id, name: t(id as Rule["grade"]) }))} />
            </Label>
            <Label>{t("leaseSeconds")}
              <Input name="lease" type="number" min={1} max={leaseLimit} key={grade}
                defaultValue={existing?.grade === grade ? existing.lease_seconds ?? "" : ""}
                placeholder={String(leaseLimit)} /></Label>
            <Label>{t("validFrom")}
              <Input name="start" type="datetime-local" step="0.001" defaultValue={localDate(existing?.starts, "millisecond")} /></Label>
            <Label>{t("validUntil")}
              <Input name="end" type="datetime-local" step="0.001" defaultValue={localDate(existing?.expires, "millisecond")} /></Label>
            <Label>{t("graceSeconds")}
              <Input name="grace" type="number" min={0} max={2} required defaultValue={existing?.grace_seconds ?? 0} /></Label>
          </div>
          <Label className="min-h-7.5"><Checkbox checked={scheduled} onCheckedChange={on => schedule(on === true)} />
            {t("limitWeeklyHours")}</Label>
          {scheduled && <>
            <Checks title={t("days")} name="days"
              options={t("monTueWedThuFriSatSun").split(" ")
                .map((name, index) => ({ id: String(index + 1), name }))}
              selected={(existing?.schedule?.days ?? [1, 2, 3, 4, 5]).map(String)} />
            <Label>{t("timeZone")}<Input name="zone" required
              defaultValue={existing?.schedule?.zone ?? data.settings.default_timezone} /></Label>
            <div className={layout.split}>
              <Label>{t("start")}<Input type="time" name="from" required
                defaultValue={formatMinute(existing?.schedule?.start_minute ?? 540)} /></Label>
              <Label>{t("end")}<Input type="time" name="until" required
                defaultValue={formatMinute(existing?.schedule?.end_minute ?? 1080)} /></Label>
            </div>
          </>}
          {(admin || readOnly) && <Label className="min-h-7.5">
            <Checkbox checked={relay} onCheckedChange={on => setRelay(on === true)} />
            {t("configureRelayPath")}
          </Label>}
          {relay && <>
            <OrderedDevices selected={hops} select={setHops} title={t("addARelaySatellite")}
              placeholder={t("chooseARelaySatellite")}
              members={data.satellites.filter(node => node.capabilities.relay && node.status === "active" &&
                node.memberships.some(member => member.network === network))
                .map(node => ({ id: node.id, name: deviceLabel(node, network) }))} />
            <div className={layout.split}>
              <Label>{t("maximumHops")}
                <Input type="number" name="hops" min={Math.max(1, hops.length)} max={255} required defaultValue={existing?.via?.max_hops ?? 2} /></Label>
              <Label>{t("relayRate")}
                <Input type="number" name="rate" step="any" min={1 / bytesPerMbps} required
                  defaultValue={(existing?.via?.bytes_per_second ?? 1_048_576) / bytesPerMbps} /></Label>
              <Label>{t("relayQuota")}
                <Input type="number" name="quota" step="any" min={1 / bytesPerGiB} required
                  defaultValue={existing?.via ? existing.via.quota_bytes / bytesPerGiB : 1} /></Label>
              <Label className="min-h-7.5"><Checkbox name="required_path" defaultChecked={existing?.via?.required} />
                {t("requireRelay")}</Label>
            </div>
          </>}
        </details>
        <Label className="min-h-7.5"><Checkbox name="enabled" defaultChecked={!existing?.disabled} />
          {t("enablePolicy")}</Label>
      </fieldset>
    </ActionForm>
  </Modal>;
}
