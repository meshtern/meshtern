import { computed, List, Text, View, windowSize } from "nsh";
import { Button, Input, Select } from "nsh/base";
import { t } from "../lib/language";
import type { Model } from "../lib/model";
import { address, host, matchesTarget, sections, serviceSummary, targets, type Active, type Service } from "../lib/service";
import { Action, compact, interactive } from "../ui/Controls";
import { Icon, type SymbolName } from "../ui/Icon";

type Path = Pick<Service, "path" | "relay_name" | "direct_kind" | "transport">;

function route(service: Path) {
  if (service.path === "relay") {
    return service.relay_name ? t("viaEdge", { name: service.relay_name }) : t("relay");
  }
  if (service.direct_kind === "lan") return t("lanDirect");
  if (service.direct_kind === "public") return t("publicDirect");
  return t("direct");
}

export function pathName(service: Path) {
  if (service.path === "unavailable") return t("unavailable");
  return service.transport ? route(service) + " · " + service.transport.toUpperCase() : route(service);
}

function symbol(item: Service): SymbolName {
  if (item.services.some(s => s.port === 22)) return "terminal";
  if (item.names.some(name => name.startsWith("git."))) return "branch";
  if (item.services.some(s => [80, 443].includes(s.port))) return "globe";
  return "server";
}

type Props = { model: Model; account: Active };

export function Reasons(props: { status: Pick<Active, "connected" | "control_online" | "error" | "denied">; hideCounters?: boolean }) {
  const reason = () => {
    if (props.status.error === "device_revoked") return t("deviceRevokedHint");
    if (props.status.error === "network_installation_failed") return t("networkFailed");
    if (props.status.error === "control_unavailable" || (props.status.connected && !props.status.control_online)) return t("controlUnreachable");
    return props.status.error;
  };
  return <View>
    <If when={reason()}><Text class="text-sm text-destructive py-1">{reason()}</Text></If>
    <If when={!props.hideCounters && props.status.denied > 0}>
      <Text class="text-sm text-muted-foreground py-1">{t("policyDenied", { count: props.status.denied })}</Text>
    </If>
  </View>;
}

function Connection(props: Props) {
  const model = props.model;
  const ready = () => props.account.connected && props.account.control_online && !props.account.error;
  const state = () => {
    if (props.account.error === "device_revoked") return compact() ? t("revoked") : t("deviceRevoked");
    if (!props.account.connected) return t("disconnected");
    if (props.account.error) return t("serviceError");
    if (!ready()) return t("syncPending");
    if (props.account.managed_unavailable) return t("limitedAccess");
    if (!props.account.dns_available) return t("localDnsUnavailable");
    return t("connected");
  };
  const address = () => props.account.networks.find(network => network.id === props.account.network_id)?.address;
  const canSwitch = () => props.account.available_networks.length > 1 && !props.account.sign_out_locked;
  return (
    <View>
      <View class={compact() ? "flex-row items-center gap-2 border-b border-border" : "flex-row items-center gap-4 py-5 border-b border-border"}>
        <If when={!compact()}><View class={`size-[68px] items-center justify-center rounded-full ${ready() ? "bg-connected" : "bg-muted"}`}>
          <Icon name={ready() ? "shield" : "idle"} size={42} color={ready() ? "primary" : "muted-foreground"} />
        </View></If>
        <View class="gap-1 flex-1">
          <View class="flex-row items-center gap-3">
            <Text class={compact() ? "text-lg text-foreground font-semibold" : "text-[26px] text-foreground font-semibold"}>{state()}</Text>
            <View class={`size-2.5 rounded-full ${ready() ? "bg-positive" : "bg-input"}`} />
          </View>
          <If when={canSwitch()}>
            <View class="flex-row items-center gap-1">
              <Text class="text-sm text-muted-foreground truncate shrink">{props.account.organization} /</Text>
              <Select
                items={props.account.available_networks.map(network => ({ value: network.id, title: network.name }))}
                value={props.account.network_id}
                accessibilityLabel={t("switchNetwork")}
                disabled={model.busy() || !props.account.control_online}
                class="h-9 max-w-[65%] rounded-(--radius) hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
                popupClass="p-1 bg-background border border-border rounded-(--radius) shadow-md min-w-48"
                itemClass="px-3 h-9 text-foreground text-[15px] hover:bg-accent rounded-(--radius)"
                trigger={<View class="flex-row items-center gap-1 px-1 h-9">
                  <Text class="text-[15px] text-foreground font-medium truncate shrink">{props.account.network_name}</Text>
                  <Icon name="down" size={16} />
                </View>}
                onChange={event => {
                  if (event.value && event.value !== props.account.network_id) {
                    model.send({ action: "switch_network", network: event.value });
                  }
                }}
              />
            </View>
          </If>
          <If when={!canSwitch() && windowSize().height >= 365}>
            <Text class="text-[15px] text-muted-foreground truncate">
              {props.account.organization}  /  {props.account.network_name}
            </Text>
          </If>
        </View>
        <If when={props.account.error !== "device_revoked"}>
          <Action busy={model.busy()}
            label={props.account.connected ? t("disconnect") : t("connect")}
            variant={props.account.connected ? undefined : "primary"}
            onPress={() => model.send({ action: props.account.connected ? "disconnect" : "connect" })} />
        </If>
        <If when={props.account.error === "device_revoked" && !props.account.sign_out_locked}>
          <Action busy={model.busy()} label={t("signInAgain")}
            onPress={() => model.send({ action: "sign_out" })} />
        </If>
      </View>
      <If when={props.account.error !== "device_revoked"}>
        <View class={compact() ? "border-b border-border" : "py-4 flex-row border-b border-border"}>
          <View class={compact() ? "flex-row items-center justify-between" : "flex-1"}>
            <Text class="text-sm text-muted-foreground">{t("virtualAddress")}</Text>
            <View class="flex-row gap-1 items-center h-10">
              <Text class={compact() ? "text-[15px] font-semibold text-foreground" : "text-[19px] font-semibold text-foreground truncate"}>{address() ?? t("notAssigned")}</Text>
              <If when={address()}>{value =>
                <Action label={t("copyAddress")} variant="icon" icon="copy" onPress={() => model.copy(value())} />
              }</If>
            </View>
          </View>
          <If when={props.account.exit_control !== "hidden"}>
            <Exit model={model} account={props.account} />
          </If>
        </View>
      </If>
      <If when={props.account.update_available === true ? props.account.server_version : null}>
        {version => <Text class="text-sm text-muted-foreground py-1">{t("updateAvailable", { version: version() })}</Text>}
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
    if (props.account.exit_status === "fallback") return t("localFallback");
    if (props.account.exit_status === "blocked") return t("exitBlocked");
    return current()?.name ?? t("localNetwork");
  };
  return (
    <View class={compact() ? "flex-row justify-between items-center" : "flex-1 border-l border-border pl-6"}>
      <Text class="text-sm text-muted-foreground">{t("internetExit")}</Text>
      <If when={props.account.exit_control === "locked"}>
        <View class="min-h-10 flex-1 flex-row justify-end gap-2 items-center">
          <Icon name="lock" size={16} color="muted-foreground" />
          <Text class="text-foreground font-medium text-base truncate shrink">
            {t("managed")} · {current()?.name ?? t("locked")}
          </Text>
        </View>
      </If>
      <If when={props.account.exit_control === "choose"}>
        <Select
          items={[{ value: "", title: t("localNetwork") }, ...options()]}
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
          accessibilityLabel={t("changeExit")}
          onChange={event => props.model.send({ action: "exit", resource: event.value || null })}
        />
      </If>
    </View>
  );
}

function Overview(props: Props) {
  const model = props.model;
  return (
    <View>
      <Connection model={model} account={props.account} />
      <Reasons status={props.account} />
      <View class={"flex-row items-center gap-2 " + (compact() ? "py-1" : "pt-4 pb-3")}>
        <View class="flex-1 h-9 flex-row items-center gap-2 border border-input rounded-(--radius) px-2.5">
          <Icon name="search" color="muted-foreground" />
          <Input class="flex-1 h-8 text-[15px] text-foreground placeholder:text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring"
            accessibilityLabel={t("searchTargets")}
            testID="search"
            autoCapitalize="none"
            autoCorrect={false}
            spellCheck={false}
            value={model.search()} placeholder={t("searchTargets")}
            onChange={event => model.search.set(event.value)}
          />
        </View>
        <Action label={t("refreshLatency")} variant={compact() ? "icon" : "quiet"} icon="activity"
          disabled={model.busy()} onPress={() => model.send({ action: "status" })} />
      </View>
    </View>
  );
}

export function Home(props: Props) {
  const model = props.model;
  const destinations = computed(() => targets(props.account.services));
  const rows = computed(() => {
    const query = model.search().trim().toLowerCase();
    return sections.flatMap(group => destinations()
      .filter(item => item.group === group && matchesTarget(item, query))
      .map((item, index, items) => ({ ...item, first: index === 0, last: index === items.length - 1 })));
  });

  function open(key: string) {
    model.diagnostic.set(undefined);
    model.selected.set(key);
    model.page.set("resource");
  }

  return (
    <View class="flex-1">
      <View class={compact() ? "flex-1 px-3" : "flex-1 px-6"}>
        <If when={props.account.error === "device_revoked"}>
          <Connection model={model} account={props.account} />
          <Text class="py-4 text-[15px] text-muted-foreground">
            {props.account.sign_out_locked
              ? t("protectedDeviceRevoked")
              : t("deviceRevokedHint")}
          </Text>
        </If>
        <If when={props.account.error !== "device_revoked"}>
          <If when={!compact()}><Overview model={model} account={props.account} /></If>
          <List class="flex-1" testID="targets" each={rows()} estimatedItemSize={80} keyExtractor={item => item.key}
            header={() => <If when={compact()}><Overview model={model} account={props.account} /></If>}
            empty={() => (
              <View class="py-10 items-center gap-2">
                <Icon name="search" color="muted-foreground" size={24} />
                <Text class="text-sm text-muted-foreground">
                  {model.search().trim() ? t("noMatches") : props.account.control_online ? t("noTargets") : t("syncPending")}
                </Text>
              </View>
            )}>
            {item => {
              const path = () => props.account.connected ? pathName(item()) : t("notConnected");
              const latency = () => props.account.connected && item().reachable && item().latency_ms !== null
                ? item().latency_ms + " ms" : "—";
              return (
                <View>
                  <If when={item().first}>
                    <Text class={"text-[15px] font-semibold text-foreground " + (compact() ? "py-0.5" : "pt-2 pb-1")}>{t(item().group)}</Text>
                  </If>
                  <View class={"border-x border-b border-border " +
                      (compact() ? "px-2 py-1 " : "px-3.5 py-2.5 ") +
                      (item().first ? "border-t rounded-t-(--radius) " : "rounded-t-none ") +
                      (item().last ? "rounded-b-(--radius)" : "rounded-b-none")}>
                    <View class="flex-row items-center">
                      <Button class={interactive + " flex-1 justify-start hover:bg-muted active:bg-accent"}
                        onPress={() => open(item().key)}
                        accessibilityLabel={item().name}
                      >
                        <If when={!compact()}>
                          <View class="items-center justify-center size-11 bg-accent rounded-(--radius)">
                            <Icon name={symbol(item())} size={26} color="primary" />
                          </View>
                        </If>
                        <View class={compact() ? "flex-1 gap-0.5" : "flex-1 gap-0.5 pl-2"}>
                          <Text class="text-[17px] font-semibold text-foreground truncate">{item().name}</Text>
                          <Text class="text-sm text-muted-foreground truncate">{host(item())}</Text>
                        </View>
                        <If when={!compact()}>
                          <View class="items-end max-w-[50%] gap-0.5">
                            <Text class="text-muted-foreground text-sm truncate">{path()}</Text>
                            <Text class="text-right text-foreground text-sm">{latency()}</Text>
                          </View>
                        </If>
                        <Icon name="next" color="muted-foreground" />
                      </Button>
                      <Action label={t("copyIp")} variant="icon" icon="copy" onPress={() => model.copy(address(item()))} />
                      <If when={item().names.length}>
                        <Action label={t("copyDomain")} variant="icon" icon="globe" onPress={() => model.copy(item().names[0])} />
                      </If>
                    </View>
                    <If when={item().services.length}>
                      <Text class={"text-sm text-muted-foreground font-mono truncate" + (compact() ? "" : " pl-[60px]")}>
                        {serviceSummary(item().services)}
                      </Text>
                    </If>
                    <If when={compact()}>
                      <View class="flex-row items-center gap-2">
                        <Text class="flex-1 text-muted-foreground text-sm truncate">{path()}</Text>
                        <Text class="text-foreground text-sm">{latency()}</Text>
                      </View>
                    </If>
                  </View>
                </View>
              );
            }}
          </List>
        </If>
      </View>
      <View class={"border-t border-border bg-muted flex-row items-center gap-2 " + (compact() ? "px-3 py-1" : "px-4 py-2")}>
        <Button class={interactive + " justify-start flex-1 px-2 h-10 hover:bg-accent"}
          accessibilityLabel={t("account")} onPress={() => model.page.set("settings")}>
          <View class="size-7 items-center justify-center bg-connected rounded-full">
            <Icon name="user" color="primary" size={17} />
          </View>
          <Text class="text-[15px] text-foreground font-medium truncate">{props.account.login}</Text>
          <Icon name="down" size={15} />
        </Button>
        <Action label={t("diagnostics")} icon="activity" variant={compact() ? "icon" : "quiet"} onPress={() => {
          model.selected.set("");
          model.page.set("diagnostic");
          model.send({ action: "diagnose" });
        }} />
        <View class="h-4 border-l border-border" />
        <Action label={t("settings")} icon="settings" variant={compact() ? "icon" : "quiet"} onPress={() => model.page.set("settings")} />
      </View>
    </View>
  );
}
