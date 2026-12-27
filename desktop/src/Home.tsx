import { computed, List, Text, View, windowSize } from "nsh";
import { Button, Input, Select } from "nsh/base";
import { t } from "./language";
import type { Model } from "./model";
import { host, serviceKey, serviceLabels, type Active, type Service } from "./service";
import { Action, compact, interactive, Title } from "./ui/Controls";
import { Icon, type SymbolName } from "./ui/Icon";

export function pathName(service: Service) {
  if (service.path === "unavailable") return t("不可达", "Unavailable");
  if (service.path === "relay") return t("中继", "Relay");
  return t("直连", "Direct");
}

function symbol(item: Service): SymbolName {
  if (item.kind === "dns") return "globe";
  if (item.services.some(s => s.port === 22)) return "terminal";
  if (item.names.some(name => name.startsWith("git."))) return "branch";
  if (item.services.some(s => [80, 443].includes(s.port))) return "globe";
  return "server";
}

type Props = { model: Model; account: Active };

function Connection(props: Props) {
  const model = props.model;
  const ready = () => props.account.connected && props.account.control_online && !props.account.error;
  const state = () => {
    if (props.account.error === "device_revoked") return t("设备已吊销", compact() ? "Revoked" : "Device revoked");
    if (!props.account.connected) return t("未连接", "Disconnected");
    if (props.account.error) return t("连接异常", "Service error");
    if (!ready()) return t("等待同步", "Sync pending");
    if (props.account.managed_unavailable) return t("部分访问受限", "Limited access");
    if (!props.account.dns_available) return t("本地 DNS 不可用", "Local DNS unavailable");
    return t("已连接", "Connected");
  };
  const address = () => props.account.networks[0]?.address;
  return (
    <View>
      <View class={compact() ? "flex-row items-center py-1 gap-2 border-b border-border" : "flex-row items-center gap-4 py-5 border-b border-border"}>
        <If when={!compact()}><View class={`size-[68px] items-center justify-center rounded-full ${ready() ? "bg-connected" : "bg-muted"}`}>
          <Icon name={ready() ? "shield" : "idle"} size={42} color={ready() ? "primary" : "muted-foreground"} />
        </View></If>
        <View class="gap-1 flex-1">
          <View class="flex-row items-center gap-3">
            <Text class={compact() ? "text-lg text-foreground font-semibold" : "text-[26px] text-foreground font-semibold"}>{state()}</Text>
            <View class={`size-2.5 rounded-full ${ready() ? "bg-positive" : "bg-input"}`} />
          </View>
          <If when={windowSize().height >= 365}>
            <Text class="text-[15px] text-muted-foreground truncate">
              {props.account.organization}  /  {props.account.network_name}
            </Text>
          </If>
        </View>
        <If when={props.account.error !== "device_revoked"}>
          <Action busy={model.busy()}
            label={props.account.connected ? t("断开连接", "Disconnect") : t("连接", "Connect")}
            variant={props.account.connected ? undefined : "primary"}
            onPress={() => model.send({ action: props.account.connected ? "disconnect" : "connect" })} />
        </If>
        <If when={props.account.error === "device_revoked" && !props.account.sign_out_locked}>
          <Action busy={model.busy()} label={t("重新登录", "Sign in again")}
            onPress={() => model.send({ action: "sign_out" })} />
        </If>
      </View>
      <If when={props.account.error !== "device_revoked"}>
        <View class={compact() ? "border-b border-border" : "py-4 flex-row border-b border-border"}>
          <View class={compact() ? "flex-row items-center justify-between" : "flex-1"}>
            <Text class="text-sm text-muted-foreground">{t("虚拟地址", "Virtual address")}</Text>
            <View class="flex-row gap-1 items-center h-10">
              <Text class={compact() ? "text-[15px] font-semibold text-foreground" : "text-[19px] font-semibold text-foreground truncate"}>{address() ?? t("等待分配", "Not assigned")}</Text>
              <If when={address()}>{value =>
                <Action label={t("复制地址", "Copy address")} variant="icon" icon="copy" onPress={() => model.copy(value())} />
              }</If>
            </View>
          </View>
          <If when={props.account.exit_control !== "hidden"}>
            <Exit model={model} account={props.account} />
          </If>
        </View>
      </If>
    </View>
  );
}

function Exit(props: Props) {
  const exits = computed(() => props.account.services.filter(s => s.kind === "exit"));
  const options = computed(() => Array.from(new Map(exits().filter(item => !item.mandatory)
    .map(entry => [entry.id, { value: entry.id, title: entry.name }])).values()));
  const current = () => exits().find(entry => entry.active && !entry.mandatory);
  const selectable = () => options().length > 0 || !!props.account.selected_exit;
  const label = () => {
    if (props.account.exit_status === "fallback") return t("已回退到本地", "Local fallback");
    if (props.account.exit_status === "blocked") return t("出口已阻断", "Exit blocked");
    return current()?.name ?? t("本地网络", "Local network");
  };
  return (
    <View class={compact() ? "flex-row justify-between items-center" : "flex-1 border-l border-border pl-6"}>
      <Text class="text-sm text-muted-foreground">{t("互联网出口", "Internet exit")}</Text>
      <If when={props.account.exit_control === "locked"}>
        <View class="min-h-10 flex-1 flex-row justify-end gap-2 items-center">
          <Icon name="lock" size={16} color="muted-foreground" />
          <Text class="text-foreground font-medium text-base truncate shrink">
            {t("组织指定", "Managed")} · {current()?.name ?? t("已锁定", "Locked")}
          </Text>
        </View>
      </If>
      <If when={props.account.exit_control === "choose"}>
        <Select
          items={[{ value: "", title: t("本地网络", "Local network") }, ...options()]}
          class="h-10 max-w-[65%] self-start rounded-(--radius) hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring"
          popupClass="p-1 bg-background border border-border rounded-(--radius) shadow-md min-w-48"
          itemClass="px-3 h-9 text-foreground text-[15px] hover:bg-accent rounded-(--radius)"
          value={props.account.selected_exit ?? ""}
          disabled={props.model.busy() || !props.account.control_online || !selectable()}
          trigger={
            <View class="flex-row gap-2 items-center h-10">
              <Text class={compact() ? "text-foreground text-[15px] font-medium truncate" : "text-foreground text-[18px] font-medium truncate"}>{label()}</Text>
              <If when={selectable()}><Icon name="down" size={17} /></If>
            </View>
          }
          accessibilityLabel={t("切换出口", "Change exit")}
          onChange={event => props.model.send({ action: "exit", resource: event.value || null })}
        />
      </If>
    </View>
  );
}

function Overview(props: Props) {
  const model = props.model;
  const search = () => (
    <View class={"h-9 flex-row items-center gap-2 border border-input rounded-(--radius) px-2.5 " + (compact() ? "w-full" : "w-[212px]")}>
      <Icon name="search" color="muted-foreground" />
      <Input class="flex-1 h-8 text-[15px] text-foreground placeholder:text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring"
        accessibilityLabel={t("搜索资源", "Search resources")}
        testID="search"
        value={model.search()} placeholder={t("搜索资源", "Search resources")}
        onChange={event => model.search.set(event.value)}
      />
    </View>
  );
  return (
    <View>
      <Connection model={model} account={props.account} />
      <View class={compact() ? "py-1.5" : "pt-4 pb-3"}>
        <If when={compact()}>{search()}</If>
        <If when={!compact()}>
          <Title title={t("可用资源", "Resources")}>{search()}</Title>
        </If>
      </View>
    </View>
  );
}

export function Home(props: Props) {
  const model = props.model;
  const rows = computed(() => {
    const query = model.search().trim().toLowerCase();
    return props.account.services.filter(entry => entry.kind !== "exit" &&
      [entry.name, entry.address, serviceLabels(entry), ...entry.names].join(" ").toLowerCase().includes(query));
  });

  function open(item: Service) {
    model.diagnostic.set(undefined);
    model.selected.set(serviceKey(item));
    model.page.set("resource");
  }

  return (
    <View class="flex-1">
      <View class={compact() ? "flex-1 px-3" : "flex-1 px-6"}>
        <If when={props.account.error === "device_revoked"}>
          <Connection model={model} account={props.account} />
          <Text class="py-4 text-[15px] text-muted-foreground">
            {props.account.sign_out_locked
              ? t("网络保护仍在生效。请联系管理员重新注册此设备。",
                "Network protection is active. Contact your administrator to register this device again.")
              : t("这台设备的访问权限已撤销。重新登录并选择网络，即可提交入网申请。",
                "This device no longer has access. Sign in and select a network to request approval.")}
          </Text>
        </If>
        <If when={props.account.error !== "device_revoked"}>
          <If when={!compact()}><Overview model={model} account={props.account} /></If>
          <List class="flex-1" testID="resources" each={rows()} keyExtractor={serviceKey}
            header={() => <If when={compact()}><Overview model={model} account={props.account} /></If>}
            empty={() => (
              <View class="py-10 items-center gap-2">
                <Icon name="search" color="muted-foreground" size={24} />
                <Text class="text-sm text-muted-foreground">
                  {model.search().trim() ? t("没有匹配的资源", "No matching resources") : t("暂无已授权资源", "No resources assigned")}
                </Text>
              </View>
            )}>
            {(item, index) => (
              <Button
                class={interactive + " justify-start border-x border-b border-border hover:bg-muted active:bg-accent " +
                  (compact() ? "px-2 py-1.5 " : "px-3.5 py-2.5 ") +
                  (index() === 0 ? "border-t rounded-t-(--radius) " : "rounded-t-none ") +
                  (index() === rows().length - 1 ? "rounded-b-(--radius)" : "rounded-b-none")}
                onPress={() => open(item())}
                accessibilityLabel={item().name}
              >
                <View class={compact() ? "size-8 items-center justify-center bg-accent rounded-(--radius)" : "items-center justify-center size-11 bg-accent rounded-(--radius)"}>
                  <Icon name={symbol(item())} size={compact() ? 21 : 26} color="primary" />
                </View>
                <View class="flex-1 gap-0.5 pl-2">
                  <Text class="text-[17px] font-semibold text-foreground truncate">{item().name}</Text>
                  <Text class="text-sm text-muted-foreground truncate">{host(item())}</Text>
                </View>
                <View class={compact() ? "items-end" : "flex-row gap-2 items-center"}>
                  <Text class="text-muted-foreground text-sm">
                    {props.account.connected ? pathName(item()) : t("未连接", "Offline")}
                  </Text>
                  <Text class="min-w-[72px] text-right text-foreground text-sm">
                    {props.account.connected && item().reachable && item().latency_ms !== null ? item().latency_ms + " ms" : "—"}
                  </Text>
                </View>
                <Icon name="next" color="muted-foreground" />
              </Button>
            )}
          </List>
        </If>
      </View>
      <View class={"border-t border-border bg-muted flex-row items-center gap-2 " + (compact() ? "px-3 py-1" : "px-4 py-2")}>
        <Button class={interactive + " justify-start flex-1 px-2 h-10 hover:bg-accent"}
          accessibilityLabel={t("账号", "Account")} onPress={() => model.page.set("settings")}>
          <View class="size-7 items-center justify-center bg-connected rounded-full">
            <Icon name="user" color="primary" size={17} />
          </View>
          <Text class="text-[15px] text-foreground font-medium truncate">{props.account.login}</Text>
          <Icon name="down" size={15} />
        </Button>
        <Action label={t("网络诊断", "Diagnostics")} icon="activity" variant={compact() ? "icon" : "quiet"} onPress={() => {
          model.selected.set("");
          model.page.set("diagnostic");
          model.send({ action: "diagnose" });
        }} />
        <View class="h-4 border-l border-border" />
        <Action label={t("设置", "Settings")} icon="settings" variant={compact() ? "icon" : "quiet"} onPress={() => model.page.set("settings")} />
      </View>
    </View>
  );
}
