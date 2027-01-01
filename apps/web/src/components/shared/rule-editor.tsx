import * as layout from "./layout";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { useId, useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import {
  allTraffic, parseRouterServices, routerMembership, routerRuleError, routerService, routerServiceError,
  routerServiceFields, routerServices, routerTargetMember, sameRule, subnetGateway,
} from "@/lib/rules";
import { version } from "../../../package.json";
import {
  deviceLabel, deviceTargets, Failure, lifetimes, serviceText, type DeviceTarget, type Rule, type Service, type Target,
} from "@/lib/api";
import { GatewayAccess, RouterStatus } from "./router-access";
import {
  ActionForm, Alert, bytesPerMbps, Checks, Empty, list, localDate, Modal, number, OrderedDevices, Segments, time, useBoard, useText, value,
} from "./ui";

const bytesPerGiB = 2 ** 30;

interface RouterDraft extends ReturnType<typeof routerServiceFields> {
  access: NonNullable<DeviceTarget["router_access"]>;
  devices: string[];
}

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
  const { data, applyChanges, show, delegated, can, canPublishPolicies } = useBoard();
  const t = useText();
  const admin = !delegated && !data.actor.resource_scopes.groups.length;
  const stale = !!existing && !saveDraft && !data.rules.some(rule => rule.id === existing.id && sameRule(existing, rule));
  const [name, setName] = useState(existing?.id);
  const match = existing?.subjects;
  const initial = existing?.target;
  const [target, setTarget] = useState<Target | undefined>(initial);
  const global = can("policies:write", true);
  const [network, selectNetwork] = useState(existing?.network ?? data.networks[0]?.id);
  const member = target?.kind === "device" ? routerTargetMember(data.devices, target, network) : undefined;
  const initialAccess = initial?.kind === "device" ? initial.router_access : undefined;
  const [router, setRouter] = useState<RouterDraft | undefined>(() => initialAccess && existing
    ? { access: initialAccess, devices: existing.subjects.devices, ...routerServiceFields(existing.services) } : undefined);
  const lan = router?.access === "virtual_and_lan";
  const [services, setServices] = useState(() => serviceRows(
    existing?.services ?? [{ protocol: "tcp", port: 443, last: null }]));
  const managed = router && parseRouterServices(router);
  const portsHint = useId();
  const serviceError = managed && routerServiceError(managed);
  const input = member?.router_input;
  const denied = input && !input.policy_managed && !["disabled", "failed"].includes(input.state) && !serviceError
    ? managed?.flatMap(item => {
      const service = routerService(item);
      return service && !input.services.includes(service.id) ? [service.label] : [];
    }) : undefined;
  const presets: [string, Service[]][] = [
    [t("allTraffic"), allTraffic],
    ["Ping", [{ protocol: "icmp", port: 8, last: null }, { protocol: "icmpv6", port: 128, last: null }]],
    ["SSH (22)", [{ protocol: "tcp", port: 22, last: null }]],
    ["HTTP/S", [{ protocol: "tcp", port: 80, last: null }, { protocol: "tcp", port: 443, last: null }]],
    ["RDP", [{ protocol: "tcp", port: 3389, last: null }]],
    ["SMB", [{ protocol: "tcp", port: 445, last: null }]],
  ];
  const [selectedGrade, setGrade] = useState(existing?.grade ?? "ordinary");
  const grade = router ? "critical" : selectedGrade;
  const leaseLimit = Math.min(lifetimes[grade], data.settings.max_lease_secs);
  const [scheduled, schedule] = useState(!!existing?.schedule);
  const [relay, setRelay] = useState(!!existing?.via);
  const [hops, setHops] = useState(existing?.via?.hops ?? []);
  const hasGroups = !!(match?.any_groups.length || match?.all_groups.length);
  const combined = hasGroups && !!match?.devices.length;
  const hasConditions = !!(match?.all_groups.length || match?.tags.length || match?.users.length ||
    match?.systems.length || match?.compliant || match?.minimum_version || combined);
  const [selectedSource, setSource] = useState(match?.devices.length ? "devices" : hasGroups || !admin && !existing ? "groups" : "all");
  const source = router ? "devices" : selectedSource;
  const [selectedDevices, setSelectedDevices] = useState(match?.devices ?? []);
  const devices = router?.devices ?? selectedDevices;
  function setDevices(devices: string[]) {
    if (router) return setRouter({ ...router, devices });
    setSelectedDevices(devices);
  }
  const nodes = new Map([...data.devices, ...data.satellites].map(node => [node.id, node.name]));
  function excludedNode(destination?: Target) {
    if (destination?.kind === "device") return destination.device_id;
    if (!destination || !("id" in destination)) return;
    const resource = data.resources.find(item => item.id === destination.id);
    return resource?.executors.length === 1 ? resource.executors[0] : undefined;
  }
  const excluded = excludedNode(target);
  const members = data.devices.filter(item => {
    if (item.id === excluded) return false;
    if (router) return routerMembership(item, network);
    return item.status === "active" && item.memberships.some(member => member.network === network) ||
      existing?.subjects.devices.includes(item.id);
  });
  function toggleRouter() {
    if (router && managed) {
      if (!existing || initialAccess) {
        setSource("devices");
        setSelectedDevices(router.devices);
        setServices(serviceRows(managed));
        setGrade("critical");
      }
      return setRouter(undefined);
    }
    const eligible = new Set(members.filter(item => routerMembership(item, network)).map(item => item.id));
    setRouter({
      access: "virtual",
      devices: source === "devices" && !hasConditions ? devices.filter(id => eligible.has(id)) : [],
      ...routerServiceFields(services, !!initialAccess),
    });
  }
  const destinations = [
    ...deviceTargets(data),
    ...data.resources.map(item => ({
      id: item.kind + ":" + item.id,
      name: item.name + " · " + (item.backend ?? item.mapped) + " (" +
        item.executors.map(id => nodes.get(id) ?? id).join(", ") + ")" +
        (item.network === network ? "" : " · " + (data.networks.find(net => net.id === item.network)?.name ?? item.network)),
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
  const service = (managed ?? services)[0];
  const suggested = Array.from(destination).slice(0, 22).join("") + (service ? " · " + service.protocol.toUpperCase() + " " + service.port : "");
  const subnet = target?.kind === "subnet" ? data.resources.find(item => item.id === target.id) : undefined;
  const gateway = subnet && subnetGateway(data, subnet, network);
  const savedGateway = initial?.kind === "subnet" && target?.kind === "subnet" && initial.id === target.id &&
    existing?.network === network ? initial.include_gateway : undefined;
  const includeGateway = (gateway || savedGateway) && admin && target?.kind === "subnet"
    ? target.include_gateway ?? savedGateway ?? (existing ? undefined : true) : savedGateway;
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
    if (source === "groups" && !selectedGroups.length && !requiredGroups.length) throw new Failure(400, "SELECT_GROUP");
    const sources = router?.devices ?? form.getAll("devices").map(String);
    if (source === "devices" && !sources.length) throw new Failure(400, "SELECT_DEVICE");
    if (!target) return;
    if (!existing && (rules ?? data.rules).some(rule => rule.id === value(form, "id"))) {
      throw new Failure(400, "DUPLICATE_RULE");
    }
    const rule: Rule = {
      id: value(form, "id"),
      network,
      target: target.kind === "tag" ? { kind: "tag", tag: value(form, "targetTag") }
        : target.kind === "device" ? {
          kind: target.kind, device_id: target.device_id, network: target.network, name: target.name,
          names: list(form, "aliases").map(name => name.toLowerCase()), mapped: value(form, "mapped") || null,
          ...(router && { router_access: router.access }),
        } : target.kind === "subnet" ? {
          kind: target.kind, id: target.id, ...(includeGateway !== undefined && { include_gateway: includeGateway }),
        } : target,
      bidirectional: form.has("bidirectional"),
      host: value(form, "host") || null,
      disabled: !form.has("enabled"),
      subjects: {
        all_groups: requiredGroups,
        any_groups: selectedGroups,
        users: form.getAll("users").map(String),
        devices: sources,
        tags: list(form, "tags"),
        systems: list(form, "systems"),
        minimum_version: value(form, "minimum") || null,
        compliant: form.has("compliant"),
      },
      services: managed ?? services.map(item => ({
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
    const issue = routerRuleError(rule, data.devices, existing);
    if (issue) throw new Failure(400, "INVALID_ROUTER_ACCESS", " " + t(issue));
    if (saveDraft) saveDraft(rule);
    if (!saveDraft) await applyChanges([{ action: "put_rule", rule }]);
    close();
  }
  const card = "grid min-w-0 grid-cols-[100%] gap-3 rounded-lg border bg-muted/25 p-4";
  return <Modal title={title} close={close} wide>
    <ActionForm run={save} cancel={close} disabled={readOnly || stale || !canPublishPolicies || !target || !service || !!serviceError}
      label={readOnly ? t("readOnly") : saveDraft ? t("saveDraft") : t("saveAndApply")}>
      {stale && <Alert message={t("ruleOutdated")} />}
      <fieldset className={layout.fields} disabled={readOnly || stale || !canPublishPolicies}>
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
          <Label>{t("policyNetwork")}
            <Select required name="network" disabled={!!router} value={network} options={data.networks} onValueChange={id => {
              selectNetwork(id);
              setHops([]);
              setDevices([]);
            }} />
          </Label>
        </div>
        <section className={card}>
          <h3>① {t("sourceStep")}</h3>
          {router && <small>{t("routerSources")}</small>}
          {!router && (admin || readOnly) && <div data-edit className="[&>div]:w-full [&_button]:flex-1">
            <Segments label={t("sourcesColumn")} value={source} change={setSource} options={[
              { id: "all", label: t("allSourceDevices") }, { id: "groups", label: t("byGroup") },
              { id: "devices", label: t("specificDevices") },
            ]} />
          </div>}
          {source === "groups" && <Checks title={t("anyOfTheseGroups")} name="groups" options={groups} selected={match?.any_groups} />}
          {source === "devices" && <>
            <div className="grid max-h-48 gap-2 overflow-y-auto overscroll-contain sm:grid-cols-2">
              {members.map(device => <Label key={device.id}
                className="rounded-md border bg-card px-3 py-2 tabular-nums hover:border-primary has-checked:border-primary has-checked:bg-brand-soft">
                <Checkbox name="devices" value={device.id} checked={devices.includes(device.id)}
                  onCheckedChange={on => setDevices(on ? [...devices, device.id] : devices.filter(id => id !== device.id))} />
                {deviceLabel(device, network)}
              </Label>)}
              {router && devices.filter(id => !members.some(device => device.id === id)).map(id => <Label key={id}
                className="rounded-md border px-3 py-2 text-muted-foreground">
                <Checkbox name="devices" value={id} checked onCheckedChange={() => setDevices(devices.filter(item => item !== id))} />
                {nodes.get(id) ?? id} · {t("routerSourceUnavailable")}
              </Label>)}
              {!members.length && !devices.length && <small>{t("noOptions")}</small>}
            </div>
            {excluded && <small className="text-muted-foreground">{t("excludedNode", { name: nodes.get(excluded) ?? excluded })}</small>}
          </>}
          <fieldset disabled={!!router} hidden={!!router}>
            <details className="min-w-0 open:grid open:gap-3" open={hasConditions}>
              <summary className={layout.summary}>{t("userAndDeviceConditions")}</summary>
              {source === "devices" && combined &&
                <Checks title={t("anyOfTheseGroups")} name="groups" options={groups} selected={match?.any_groups} />}
              {(source === "groups" || source === "devices" && combined) &&
                <Checks title={t("allOfTheseGroups")} name="required" options={groups} selected={match?.all_groups} />}
              {(admin || readOnly) && <Checks title={t("specificMembers")} name="users" selected={match?.users}
                options={data.accounts.map(user => ({ id: user.id, name: user.login }))} />}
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
          </fieldset>
        </section>
        <section className={card}>
          <h3>② {t("destination")}</h3>
          <Label>{t("targetColumn")}
            <Select required name="target" disabled={!!router} value={selected ?? ""} onValueChange={id => {
              const next = targets.find(item => item.id === id)!.target;
              setTarget(next);
              const exclude = excludedNode(next);
              setDevices(devices.filter(device => device !== exclude));
              if (next.kind === "dns") setServices(serviceRows([
                { protocol: "udp", port: 53, last: null }, { protocol: "tcp", port: 53, last: null },
              ]));
            }} placeholder={t("chooseAResource")} options={targets} />
          </Label>
          {target?.kind === "tag" && <Label>{t("identityTags")}
            <Input required name="targetTag" placeholder="tag:nas" defaultValue={target.tag} />
          </Label>}
          {(router || member && admin && !readOnly) && <div className="grid gap-1.5">
            <div className="flex flex-wrap gap-x-5 gap-y-1" data-edit>
              <Label className="min-h-7.5">
                <Checkbox checked={!!router} onCheckedChange={toggleRouter} />
                {t("routerManage")}
              </Label>
              {router && <Label className="min-h-7.5">
                <Checkbox checked={lan} disabled={relay}
                  onCheckedChange={on => setRouter({ ...router, access: on ? "virtual_and_lan" : "virtual" })} />
                {t("routerLan")}
              </Label>}
            </div>
            {router && <small>{t(relay ? "routerRelayHint" : "routerLanHint")}</small>}
            <RouterStatus member={member} />
          </div>}
          {target?.kind === "device" && <details className={layout.details} key={selected} open={!!(target.names?.length || !router && target.mapped)}>
            <summary className={layout.summary}>MagicDNS{!router && " · " + t("mappedPrefix")}</summary>
            <Label>{t("aliases")}<Input name="aliases" defaultValue={target.names?.join(", ")} placeholder="nas.mesh" /></Label>
            <Label hidden={!!router}>{t("mappedPrefix")}<Input name="mapped" disabled={!!router}
              defaultValue={target.mapped ?? ""} placeholder={t("deviceAddressByDefault")} /></Label>
          </details>}
          {target && !("id" in target) && (global || readOnly) && <Label hidden={!!router} className="min-h-7.5">
            <Checkbox name="bidirectional" disabled={!!router} defaultChecked={existing?.bidirectional} />
            {t("bidirectional")}
          </Label>}
          {subnet && <Label>{t("limitToOneLanHost")}
            <Input key={selected} name="host" defaultValue={initial?.kind === "subnet" && initial.id === subnet.id ? existing?.host ?? "" : ""}
              placeholder={t("entireSubnet", { name: subnet.backend! })} />
          </Label>}
          {target?.kind === "subnet" && (gateway && admin || includeGateway) &&
            <GatewayAccess member={gateway} checked={!!includeGateway} disabled={readOnly || !admin || !gateway}
              change={include_gateway => setTarget({ ...target, include_gateway })} />}
        </section>
        <section className={card}>
          <h3>③ {t("servicesStep")}</h3>
          {router && <div data-edit className="flex flex-wrap gap-x-5 gap-y-1 tabular-nums">
            {routerServices.map(({ id, label, service }) => <Label key={id} className="min-h-7.5">
              <Checkbox checked={router.presets.includes(service)} onCheckedChange={on => {
                const presets = on ? [...router.presets, service] : router.presets.filter(item => item !== service);
                setRouter({ ...router, presets });
              }} />
              {label} · {serviceText(service)}
            </Label>)}
            <div className={layout.split + " mt-2 w-full"}>
              {(["tcp", "udp"] as const).map(protocol => <Label key={protocol}>
                {t("routerPorts", { protocol: protocol.toUpperCase() })}
                <Input name={protocol} placeholder={protocol === "tcp" ? "22, 8443" : "53, 51820"} aria-describedby={portsHint}
                  value={router[protocol]} onChange={event => setRouter({ ...router, [protocol]: event.currentTarget.value })} />
              </Label>)}
            </div>
            {serviceError ? <small id={portsHint} role="alert" className="w-full text-danger-text">{t(serviceError)}</small>
              : <small id={portsHint} className="w-full">{t("routerPortsHint")}</small>}
            {!!denied?.length && <small className="w-full">{denied.join(", ")} · {t("routerServiceDenied")}</small>}
          </div>}
          {!router && !readOnly && target?.kind !== "dns" && <div className="flex flex-wrap gap-2 tabular-nums">
            {presets.map(([label, items]) => <Button key={label} data-edit variant="outline" size="sm"
              className="flex-1 aria-pressed:border-primary aria-pressed:bg-brand-soft aria-pressed:text-brand"
              aria-pressed={items.length === services.length && items.every((item, i) =>
                item.protocol === services[i].protocol && item.port === services[i].port && item.last === services[i].last)}
              onClick={() => setServices(serviceRows(items))}>{label}</Button>)}
          </div>}
          {!router && services.map(item => <div key={item.key} className="grid grid-cols-2 items-end gap-2.5 min-[761px]:grid-cols-[repeat(3,minmax(0,1fr))_auto]">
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
              <Input type="number" min={0} max={65535} name={"last" + item.key} defaultValue={item.last ?? ""}
                onChange={event => setServices(services.map(entry => entry === item
                  ? { ...entry, last: event.target.value ? Number(event.target.value) : null } : entry))} /></Label>
            <Button data-edit variant="ghost" size="icon" aria-label={t("removeService")}
              disabled={services.length === 1} onClick={() => setServices(services.filter(entry => entry !== item))}>
              <Trash2 />
            </Button>
          </div>)}
          {!router && <Button data-edit variant="link" size="sm" className="justify-self-start" onClick={() =>
            setServices([...services, { key: crypto.randomUUID(), protocol: "tcp", port: 80, last: null }])}>
            <Plus />{t("addService")}
          </Button>}
        </section>
        <div className="grid items-start gap-2 sm:grid-cols-[minmax(0,1fr)_auto]">
          <details className="min-w-0 open:col-span-full open:grid open:gap-4" open={!!existing?.schedule || !!existing?.via}>
            <summary className={layout.summary}>{t("leaseScheduleAndRelays")}</summary>
            <div className={layout.split}>
              <Label>{t("sensitivity")}
                <Select name="grade" disabled={!!router} value={grade} onValueChange={value => setGrade(value as Rule["grade"])}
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
                <Input name="grace" type="number" min={0} max={2} required key={String(!!router)} readOnly={!!router}
                  defaultValue={router ? 0 : existing?.grace_seconds ?? 0} /></Label>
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
              <Checkbox checked={relay} disabled={lan} onCheckedChange={on => setRelay(on === true)} />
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
            {t("enableAfterSave")}</Label>
        </div>
      </fieldset>
    </ActionForm>
  </Modal>;
}
