import {
  createContext, useContext, useEffect, useId, useRef, useState,
  type FormEvent, type ReactNode, type ButtonHTMLAttributes,
} from "react";
import { ArrowDown, ArrowUp, CircleAlert, LoaderCircle, Search, Trash2, X } from "lucide-react";
import { Failure, type Change, type Inventory, type Request, type Progress } from "./api";

export type Text = (zh: string, en: string) => string;

export const Language = createContext<Text>((_, en) => en);
export const useText = () => useContext(Language);

export type Page = "devices" | "people" | "networks" | "resources" | "policies" | "admission" | "audit" | "settings";

interface Board {
  data: Inventory;
  request: Request;
  refresh: () => Promise<void>;
  show: (page: Page) => void;
  preview: (changes: Change[], title: string, inspect?: boolean) => Promise<void>;
  track: (result: Progress) => void;
}

export const Workspace = createContext<Board>(null!);
export const useBoard = () => useContext(Workspace);

export function errorText(t: Text, error: unknown) {
  if (!(error instanceof Failure)) return t("无法连接控制中心，请检查网络", "Could not reach the control center");
  const messages: Record<string, string> = {
    SESSION_EXPIRED: t("登录信息无效或已过期", "Invalid or expired sign-in"),
    MFA_REQUIRED: t("请输入有效的动态验证码", "Enter a valid verification code"),
    INVALID_SETUP_TOKEN: t("初始化口令无效，请核对 operator.token", "Invalid setup token. Check operator.token."),
    INVALID_PLATFORM_TOKEN: t("平台令牌无效", "Invalid platform token"),
    ALREADY_INITIALIZED: t("此实例已初始化，请刷新页面登录", "Already set up. Refresh the page to sign in."),
    MULTIPLE_ACTIVE_TENANTS: t("存在多个活跃组织，请使用命令行指定组织", "Multiple active organizations. Specify the organization in the CLI."),
    NO_ACTIVE_TENANT: t("没有活跃组织，请联系管理员", "No active organization. Contact your administrator."),
    DENIED: t("你无权执行该操作", "You do not have permission to do this"),
    STALE_PREVIEW: t("策略版本已变更，请重新预览", "The policy changed. Refresh the preview"),
    RESOURCE_NOT_FOUND: t("找不到该对象或无权查看", "This item is missing or outside your scope"),
    RESOURCE_IN_USE: t("请先解除策略、强制出口或 DNS 上游对此资源的引用", "Remove policy, required exit, or DNS references to this resource first"),
    INVALID_FORCED_EXIT: t("请选择当前组织中已有的出口", "Choose an existing exit in this organization"),
    RATE_LIMITED: t("请求过于频繁，请稍后重试", "Too many requests. Try again shortly"),
    INVALID_NAME: t("请检查名称和首尾空格", "Review the name and surrounding spaces"),
    SELECT_GROUP: t("请选择策略适用的成员组", "Choose the groups this policy will apply to"),
    PASSWORD_LENGTH: t("密码长度应为 12 至 512 字节", "Passwords must be 12 to 512 bytes"),
    INVALID_SERVICE: t("请检查端口或类型范围", "Check the port or type range"),
    INVALID_RULE: t("请检查租约、有效期和服务", "Review the lease, dates and services"),
    MISSING_EXECUTOR_CAPABILITY: t("请先为目标设备设置相应标签", "Assign the required device tag first"),
    UNSUPPORTED_EXECUTOR_PLATFORM: t("请选择 Linux 设备作为网关或出口", "Choose a Linux device as the gateway or exit"),
    HOST_OUTSIDE_SUBNET: t("主机地址必须在目标的实际网段内", "Choose a host within the destination LAN"),
    INVALID_DNS_SERVICE: t("DNS 上游仅支持 TCP 或 UDP 53 端口", "Use TCP or UDP port 53 for a DNS upstream"),
    INVALID_DNS_SUBNET: t("请选择本网络内的子网资源", "Select subnet resources in this network"),
    AMBIGUOUS_DNS_SUBNET: t("同一 DNS 上游不能关联实际地址重叠的子网", "Select subnets with distinct LAN prefixes for this DNS upstream"),
    INVALID_RESOURCE: t("请检查地址、别名与执行设备", "Check the addresses, aliases and executors"),
    MAPPING_CONFLICT: t("映射范围与现有地址冲突", "The mapping overlaps an existing address range"),
    MAPPING_EXHAUSTED: t("没有可用的等长映射，请指定网段", "No matching range is available. Provide a mapped prefix"),
    INVALID_MAPPING: t("映射网段与实际网段的前缀长度应相同", "Use the same prefix length for both networks"),
    OVERLAPPING_POOL: t("地址池与现有网段重叠", "This pool overlaps an existing one"),
    CONSTRAINT_VIOLATION: t("该记录已存在或存在冲突", "An existing record conflicts with the change"),
    INVALID_INPUT: t("请检查输入格式", "Check the input format"),
    INVALID_TOTP_SECRET: t("请输入至少 160 位的 Base32 密钥", "Enter a Base32 secret of at least 160 bits"),
    INVALID_SCHEDULE: t("请在同一天内指定开始和结束时间", "Choose a time range within the same day"),
    INVALID_PATH: t("请检查中继顺序、跳数和配额", "Review relay order, hop count and quota"),
  };
  return messages[error.message] ?? error.message;
}

export function Alert({ message }: { message: string }) {
  if (!message) return null;
  return <div role="alert" className="error"><CircleAlert />{message}</div>;
}

export function Brand() {
  return <span className="brand"><img alt="" src="/tern.svg" width="44" height="44" />MeshTern</span>;
}

export function Modal({ title, close, children, wide = false }: {
  title: string; close: () => void; children: ReactNode; wide?: boolean;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const label = useId();
  const t = useText();
  useEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => element.close();
  }, []);
  return (
    <dialog ref={dialog} aria-labelledby={label} className={wide ? "wide" : ""}
      onCancel={event => { event.preventDefault(); close(); }}>
      <header className="modal-heading">
        <h2 id={label}>{title}</h2>
        <button className="icon" type="button" onClick={close} aria-label={t("关闭", "Close")}><X /></button>
      </header>
      <div className="modal-body">{children}</div>
    </dialog>
  );
}

export function ActionForm({ run, children, label, cancel, danger = false, disabled = false }: {
  run: (values: FormData) => Promise<void>; children?: ReactNode; label: string;
  cancel?: () => void; danger?: boolean; disabled?: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const t = useText();
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await run(new FormData(event.currentTarget));
    } catch (failure) {
      setError(errorText(t, failure));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit} aria-busy={busy}>
      <fieldset disabled={busy} className="fields">{children}</fieldset>
      <Alert message={error} />
      <div className="form-foot">
        {cancel && <button type="button" onClick={cancel}>{t("取消", "Cancel")}</button>}
        <button type="submit" className={danger ? "danger" : "primary"} disabled={busy || disabled}>
          {busy && <LoaderCircle className="spin" />}{label}
        </button>
      </div>
    </form>
  );
}

export function Action({ run, children, ...attributes }: ButtonHTMLAttributes<HTMLButtonElement> & {
  run: () => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const t = useText();
  return <>
    <button type="button" {...attributes} disabled={busy || attributes.disabled} onClick={async () => {
      setError("");
      setBusy(true);
      try {
        await run();
      } catch (failure) {
        setError(errorText(t, failure));
      } finally {
        setBusy(false);
      }
    }}>{busy && <LoaderCircle className="spin" />}{children}</button>
    {error && <Modal title={t("操作未完成", "Action failed")} close={() => setError("")}>
      <Alert message={error} />
    </Modal>}
  </>;
}

export function Query({ value, change, label }: {
  value: string; change: (text: string) => void; label: string;
}) {
  return <label className="search">
    <Search />
    <input aria-label={label} placeholder={label} type="search" value={value}
      onChange={event => change(event.target.value)} />
  </label>;
}

export function Checks({ name, title, options, selected, empty }: {
  name: string; title: string; options: { id: string; name: string }[];
  selected?: string[]; empty?: string;
}) {
  const t = useText();
  return <fieldset className="choices">
    <legend>{title}</legend>
    {options.map(item => <label key={item.id}>
      <input type="checkbox" name={name} value={item.id} defaultChecked={selected?.includes(item.id)} />
      {item.name}
    </label>)}
    {!options.length && <small>{empty ?? t("暂无选项", "No options")}</small>}
  </fieldset>;
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="empty"><p>{title}</p>{children}</div>;
}

export function dateTime(timestamp: number | null) {
  return timestamp ? new Date(timestamp).toLocaleString() : "—";
}

export function localDate(timestamp?: number | null) {
  if (!timestamp) return "";
  const date = new Date(timestamp);
  return new Date(timestamp - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

export function value(form: FormData, key: string) {
  return String(form.get(key) ?? "").trim();
}

export function list(form: FormData, key: string) {
  return value(form, key).split(/[\s,，]+/).filter(Boolean);
}

export function number(form: FormData, key: string) {
  return value(form, key) ? Number(form.get(key)) : null;
}

export function time(form: FormData, key: string) {
  return value(form, key) ? new Date(value(form, key)).valueOf() : null;
}

export function OrderedDevices({ selected, select, title, placeholder, members }: {
  selected: string[]; select: (next: string[]) => void;
  title: string; placeholder: string; members: Inventory["devices"];
}) {
  const t = useText();
  return <>
    <ol>
      {selected.map((hop, i) => <li key={hop}>
        <div className="row">
          <span className="grow">{members.find(item => item.id === hop)?.name ?? hop}</span>
          {[-1, 1].map(direction =>
            <button type="button" className="icon" key={direction} disabled={!selected[i + direction]}
              aria-label={direction > 0 ? t("下移", "Move down") : t("上移", "Move up")} onClick={() => {
                const order = [...selected];
                order.splice(i, 1);
                order.splice(i + direction, 0, hop);
                select(order);
              }}>
              {direction > 0 ? <ArrowDown /> : <ArrowUp />}
            </button>)}
          <button type="button" className="icon" aria-label={t("移除设备", "Remove device")}
            onClick={() => select(selected.filter(id => id !== hop))}><Trash2 /></button>
        </div>
      </li>)}
    </ol>
    <label>{title}
      <select value="" required={!selected.length} onChange={event => select([...selected, event.target.value])}>
        <option value="" disabled>{placeholder}</option>
        {members.filter(item => !selected.includes(item.id)).map(item =>
          <option key={item.id} value={item.id}>{item.name}</option>)}
      </select>
    </label>
  </>;
}
