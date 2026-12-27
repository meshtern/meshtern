import { useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { version } from "../package.json";
import { Failure, lifetimes, type Rule, type Service } from "./api";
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
  const { data, preview, show } = useBoard();
  const t = useText();
  const admin = data.actor.role === "admin";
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
  const title = existing ? (readOnly ? t("策略详情", "Policy details") : t("编辑策略", "Edit policy"))
    : t("新建策略", "New policy");

  if (!data.resources.length || !data.networks.length) return <Modal title={title} close={close}>
    <Empty title={t("需要先配置网络和目标资源", "Create a network and a destination first")}>
      {admin && <button onClick={() => show(data.networks.length ? "resources" : "networks")}>
        {data.networks.length ? t("添加资源", "Add a resource") : t("创建网络", "Create a network")}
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
    await preview([{ action: "put_rule", rule }], t("预览策略变更", "Preview policy changes"));
    close();
  }
  return <Modal title={title} close={close} wide>
    <ActionForm run={save} cancel={close} disabled={readOnly}
      label={readOnly ? t("只读", "Read only") : t("预览影响", "Preview impact")}>
      <fieldset className="fields" disabled={readOnly}>
        <div className="split">
          <label>{t("策略名称", "Policy name")}
            <input name="id" required readOnly={!!existing} defaultValue={existing?.id} maxLength={120}
              onChange={event => event.currentTarget.setCustomValidity(
                !existing && data.rules.some(r => r.id === event.currentTarget.value.trim())
                  ? t("策略名称已存在", "Policy already exists") : "")} />
          </label>
          <label>{t("来源网络", "Source network")}
            <select required value={network} onChange={event => {
              selectNetwork(event.target.value); setHops([]);
            }}>
              {data.networks.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
            </select>
          </label>
        </div>
        <label>{t("目标资源", "Destination")}
          <select required name="resource" value={resource} onChange={event => setResource(event.target.value)}>
            <option value="" disabled>{t("选择目标资源", "Choose a resource")}</option>
            {data.resources.map(item => <option key={item.id} value={item.id}>
              {item.name} · {data.networks.find(n => n.id === item.network)?.name}
            </option>)}
          </select>
        </label>
        {destination?.kind === "subnet" && <label>{t("限制到单台主机", "Limit to one LAN host")}
          <input key={resource} name="host" defaultValue={existing?.resource === resource ? existing.host ?? "" : ""}
            placeholder={t(`留空允许整个 ${destination.backend}`, `Leave blank for all of ${destination.backend}`)} />
        </label>}
        <fieldset className="source-group">
          {(admin || readOnly) && <label className="check">
            <input type="checkbox" checked={all} onChange={event => setAll(event.target.checked)} />
            {t("不限成员组", "All groups")}
          </label>}
          {!all && <>
            <Checks title={t("任一成员组", "Any of these groups")} name="groups" options={groups} selected={match?.any_groups} />
            <Checks title={t("同时属于以下组", "All of these groups")} name="required" options={groups} selected={match?.all_groups} />
          </>}
        </fieldset>
        <details open={!!(match?.tags.length || match?.users.length || match?.devices.length || match?.systems.length || match?.compliant || match?.minimum_version)}>
          <summary>{t("成员与设备条件", "User and device conditions")}</summary>
          {(admin || readOnly) && <>
            <Checks title={t("指定成员", "Specific members")} name="users" selected={match?.users}
              options={data.accounts.map(user => ({ id: user.id, name: user.login }))} />
            <Checks title={t("指定设备", "Specific devices")} name="devices" options={members} selected={match?.devices} />
          </>}
          <div className="split">
            <label>{t("必需标签", "Required tags")}
              <input name="tags" defaultValue={match?.tags.join(", ")} placeholder="managed, office" /></label>
            <label>{t("操作系统", "Operating systems")}
              <input name="systems" defaultValue={match?.systems.join(", ")} placeholder="windows, linux" /></label>
            <label>{t("最低客户端版本", "Minimum version")}
              <input name="minimum" defaultValue={match?.minimum_version ?? ""} placeholder={version} /></label>
            <label className="check"><input type="checkbox" name="compliant" defaultChecked={match?.compliant} />
              {t("只允许合规设备", "Compliant devices only")}</label>
          </div>
        </details>
        <div className="rows">
          {services.map(item => <div key={item.key} className="service-line">
            <label>{t("协议", "Protocol")}
              <select name={"protocol" + item.key} defaultValue={item.protocol}>
                {["tcp", "udp", "icmp", "icmpv6"].map(protocol =>
                  <option key={protocol} value={protocol}>{protocol.toUpperCase()}</option>)}
              </select>
            </label>
            <label>{t("端口或类型", "Port or type")}
              <input required type="number" min={0} max={65535} name={"port" + item.key} defaultValue={item.port} /></label>
            <label>{t("范围终点", "Range end")}
              <input type="number" min={0} max={65535} name={"last" + item.key} defaultValue={item.last ?? ""} /></label>
            <button type="button" className="icon" aria-label={t("移除服务", "Remove service")}
              disabled={services.length === 1} onClick={() => setServices(services.filter(entry => entry !== item))}>
              <Trash2 />
            </button>
          </div>)}
          <button type="button" className="link" onClick={() =>
            setServices([...services, { key: crypto.randomUUID(), protocol: "tcp", port: 80, last: null }])}>
            <Plus />{t("添加服务", "Add service")}
          </button>
        </div>
        <details open={!!existing?.schedule || !!existing?.via}>
          <summary>{t("租约、时间和中继", "Lease, schedule and relays")}</summary>
          <div className="split">
            <label>{t("安全等级", "Sensitivity")}
              <select value={grade} onChange={event => setGrade(event.target.value as Rule["grade"])}>
                <option value="ordinary">{t("普通", "Ordinary")}</option>
                <option value="sensitive">{t("敏感", "Sensitive")}</option>
                <option value="critical">{t("关键", "Critical")}</option>
              </select>
            </label>
            <label>{t("租约（秒）", "Lease (seconds)")}
              <input name="lease" type="number" min={1} max={lifetimes[grade]} key={grade}
                defaultValue={existing?.grade === grade ? existing.lease_seconds ?? "" : ""}
                placeholder={String(lifetimes[grade])} /></label>
            <label>{t("有效期开始", "Valid from")}
              <input name="start" type="datetime-local" defaultValue={localDate(existing?.starts)} /></label>
            <label>{t("有效期结束", "Valid until")}
              <input name="end" type="datetime-local" defaultValue={localDate(existing?.expires)} /></label>
            <label>{t("宽限时间（秒）", "Grace (seconds)")}
              <input name="grace" type="number" min={0} max={2} required defaultValue={existing?.grace_seconds ?? 0} /></label>
          </div>
          <label className="check"><input type="checkbox" checked={scheduled} onChange={event => schedule(event.target.checked)} />
            {t("限定每周时段", "Limit weekly hours")}</label>
          {scheduled && <>
            <Checks title={t("星期", "Days")} name="days"
              options={t("一 二 三 四 五 六 日", "Mon Tue Wed Thu Fri Sat Sun").split(" ")
                .map((name, index) => ({ id: String(index + 1), name }))}
              selected={(existing?.schedule?.days ?? [1, 2, 3, 4, 5]).map(String)} />
            <label>{t("时区", "Time zone")}<input name="zone" required
              defaultValue={existing?.schedule?.zone ?? Intl.DateTimeFormat().resolvedOptions().timeZone} /></label>
            <div className="split">
              <label>{t("开始", "Start")}<input type="time" name="from" required
                defaultValue={formatMinute(existing?.schedule?.start_minute ?? 540)} /></label>
              <label>{t("结束", "End")}<input type="time" name="until" required
                defaultValue={formatMinute(existing?.schedule?.end_minute ?? 1080)} /></label>
            </div>
          </>}
          {(admin || readOnly) && <label className="check">
            <input type="checkbox" checked={relay} onChange={event => setRelay(event.target.checked)} />
            {t("指定中继路径", "Configure relay path")}
          </label>}
          {relay && <>
            <OrderedDevices selected={hops} select={setHops} title={t("添加中继", "Add a relay")}
              placeholder={t("选择带有 relay 标签的设备", "Choose a device tagged relay")}
              members={members.filter(item => item.tags.includes("relay"))} />
            <div className="split">
              <label>{t("最大跳数", "Maximum hops")}
                <input type="number" name="hops" min={Math.max(1, hops.length)} max={255} required defaultValue={existing?.via?.max_hops ?? 2} /></label>
              <label>{t("每秒字节数", "Bytes per second")}
                <input type="number" name="rate" min={1} required defaultValue={existing?.via?.bytes_per_second ?? 1048576} /></label>
              <label>{t("字节配额", "Quota in bytes")}
                <input type="number" name="quota" min={1} required defaultValue={existing?.via?.quota_bytes ?? 1073741824} /></label>
              <label className="check"><input type="checkbox" name="required_path" defaultChecked={existing?.via?.required} />
                {t("强制经过中继", "Require relay")}</label>
            </div>
          </>}
        </details>
        <label className="check"><input type="checkbox" name="enabled" defaultChecked={!existing?.disabled} />
          {t("启用策略", "Enable policy")}</label>
      </fieldset>
    </ActionForm>
  </Modal>;
}
