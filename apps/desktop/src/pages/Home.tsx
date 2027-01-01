import { computed, List, Text, View } from "nsh";
import { Button, Input, Select } from "nsh/base";
import { connectionHint } from "../i18n";
import { t } from "../lib/language";
import type { Model } from "../lib/model";
import { address, host, matchesTarget, sections, targets, type Active, type Service } from "../lib/service";
import { Action, compact, interactive } from "../ui/Controls";
import { Icon, type SymbolName } from "../ui/Icon";

function symbol(item: Service): SymbolName {
  if (item.services.some(s => s.port === 22)) return "terminal";
  if (item.names.some(name => name.startsWith("git."))) return "branch";
  if (item.services.some(s => [80, 443].includes(s.port))) return "globe";
  return "server";
}

type Props = { model: Model; account: Active };

function Connection(props: Props) {
  const model = props.model;
  const network = () => props.account.networks.find(entry => entry.id === props.account.network_id);
  const state = () => {
    if (props.account.error === "device_revoked") return compact() ? "revoked" : "deviceRevoked";
    if (model.action() === "connect") return "connecting";
    if (!props.account.connected) return "disconnected";
    if (props.account.error === "control_unavailable") return "reconnecting";
    if (props.account.error) return "serviceError";
    const current = network();
    if (!current) return "connecting";
    if (!props.account.control_online || !current.online) return "reconnecting";
    return "connected";
  };
  const ready = () => state() === "connected";
  const hint = () => {
    if (!props.account.connected || props.account.error === "device_revoked") return;
    if (props.account.error) return connectionHint(props.account.error, props.account.sign_out_locked);
    if (!ready()) return;
    if (props.account.managed_unavailable) return t("limitedAccess");
    if (!props.account.dns_available) return t("localDnsUnavailable");
  };
  const canSwitch = () => props.account.available_networks.length > 1 && !props.account.sign_out_locked;
  return (
    <View>
      <View class={compact() ? "flex-row items-center gap-2 border-b border-border" : "flex-row items-center gap-4 py-5 border-b border-border"}>
        <If when={!compact()}><View class={`size-[68px] items-center justify-center rounded-full ${ready() ? "bg-connected" : "bg-muted"}`}>
          <Icon name={ready() ? "shield" : "idle"} size={42} color={ready() ? "primary" : "muted-foreground"} />
        </View></If>
        <View class={compact() ? "flex-1" : "gap-1 flex-1"}>
          <Text role="header" class={compact() ? "text-lg text-foreground font-semibold" : "text-[26px] text-foreground font-semibold"}>{t(state())}</Text>
          <If when={canSwitch()}>
            <View class="flex-row items-center gap-1">
              <Select
                items={props.account.available_networks.map(network => ({ value: network.id, title: network.name }))}
                value={props.account.network_id}
                accessibilityLabel={t("switchNetwork")}
                disabled={model.busy() || !props.account.control_online}
                class="h-9 max-w-full rounded-(--radius) hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring"
                popupClass="p-1 bg-background border border-border rounded-(--radius) shadow-md min-w-48"
                itemClass="px-3 h-9 text-foreground text-[15px] hover:bg-accent rounded-(--radius)"
                trigger={<View class="flex-row items-center gap-1 px-1 h-9">
                  <Text class="text-[15px] text-foreground font-medium truncate shrink">{props.account.network_name}</Text>
                  <If when={props.account.control_online && !model.busy()}><Icon name="down" size={16} /></If>
                </View>}
                onChange={event => {
                  if (event.value && event.value !== props.account.network_id) {
                    model.send({ action: "switch_network", network: event.value });
                  }
                }}
              />
            </View>
          </If>
          <If when={!canSwitch()}>
            <Text class="text-[15px] text-muted-foreground truncate">{props.account.network_name}</Text>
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
              <Text class={compact() ? "text-[15px] font-mono text-foreground" : "text-[19px] font-mono text-foreground truncate"}>{network()?.address ?? t("notAssigned")}</Text>
              <If when={network()?.address}>{value =>
                <Action label={t("copyAddress")} variant="icon" icon="copy" onPress={() => model.copy(value())} />
              }</If>
            </View>
          </View>
          <Exit model={model} account={props.account} />
        </View>
      </If>
      <If when={hint()}>{message => <Text class="text-sm text-destructive py-1">{message()}</Text>}</If>
    </View>
  );
}

function Exit(props: Props) {
  const exits = computed(() => props.account.services.filter(s => s.kind === "exit"));
  const options = computed(() => Array.from(new Map(exits().filter(item => !item.mandatory)
    .map(entry => [entry.id, { value: entry.id, title: entry.name }])).values()));
  const current = () => exits().find(entry => entry.active && !entry.mandatory);
  const selectable = () => options().length > 0 || !!props.account.selected_exit;
  const visible = () => props.account.exit_control === "locked" ||
    (props.account.exit_control === "choose" && (selectable() || props.account.exit_status !== "local"));
  const label = () => {
    if (props.account.exit_status === "fallback") return t("localFallback");
    if (props.account.exit_status === "blocked") return t("exitBlocked");
    return current()?.name ?? t("localNetwork");
  };
  return (
    <If when={visible()}>
      <View class={compact() ? "flex-row justify-between items-center" : "flex-1 border-l border-border pl-6"}>
        <Text class="text-sm text-muted-foreground">{t("internetExit")}</Text>
        <If when={props.account.exit_control === "locked"}>
          <View class={(compact() ? "min-h-9" : "min-h-10") + " flex-1 flex-row justify-end gap-2 items-center"}>
            <Icon name="lock" size={16} color="muted-foreground" />
            <Text class="text-foreground font-medium text-base truncate shrink">
              {t("managed")} · {current()?.name ?? t("locked")}
            </Text>
          </View>
        </If>
        <If when={props.account.exit_control === "choose"}>
          <Select
            items={[{ value: "", title: t("localNetwork") }, ...options()]}
            class={(compact() ? "h-9" : "h-10") + " max-w-[65%] self-start rounded-(--radius) hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring"}
            popupClass="p-1 bg-background border border-border rounded-(--radius) shadow-md min-w-48"
            itemClass="px-3 h-9 text-foreground text-[15px] hover:bg-accent rounded-(--radius)"
            value={props.account.selected_exit ?? ""}
            disabled={props.model.busy() || !props.account.control_online || !selectable()}
            trigger={
              <View class="flex-row gap-2 items-center h-full">
                <Text class={compact() ? "text-foreground text-[15px] font-medium truncate" : "text-foreground text-[18px] font-medium truncate"}>{label()}</Text>
                <If when={selectable()}><Icon name="down" size={17} /></If>
              </View>
            }
            accessibilityLabel={t("changeExit")}
            onChange={event => props.model.send({ action: "exit", resource: event.value || null })}
          />
        </If>
      </View>
    </If>
  );
}

function Overview(props: Props & { hasTargets: boolean }) {
  const model = props.model;
  return (
    <View>
      <Connection model={model} account={props.account} />
      <If when={props.hasTargets}>
        <View class={compact() ? "py-1" : "pt-4 pb-3"}>
          <View class="h-9 flex-row items-center gap-2 border border-input rounded-(--radius) px-2.5">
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
        </View>
      </If>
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
            {connectionHint("device_revoked", props.account.sign_out_locked)}
          </Text>
        </If>
        <If when={props.account.error !== "device_revoked"}>
          <If when={!compact()}><Overview model={model} account={props.account} hasTargets={destinations().length > 0} /></If>
          <List class="flex-1" testID="targets" each={rows()} estimatedItemSize={64} keyExtractor={item => item.key}
            header={() => <If when={compact()}><Overview model={model} account={props.account} hasTargets={destinations().length > 0} /></If>}
            empty={() => (
              <If when={destinations().length > 0 || (props.account.connected && props.account.control_online && !props.account.error)}>
                <Text class="py-10 text-center text-sm text-muted-foreground">
                  {destinations().length ? t("noMatches") : t("noTargets")}
                </Text>
              </If>
            )}>
            {item => (
              <View>
                <If when={item().first}>
                  <Text role="header" class={"text-[15px] font-semibold text-foreground " + (compact() ? "py-0.5" : "pt-2 pb-1")}>{t(item().group)}</Text>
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
                      <Icon name="next" color="muted-foreground" />
                    </Button>
                    <Action label={t("copyIp")} variant="icon" icon="copy" onPress={() => model.copy(address(item()))} />
                    <If when={item().names.length}>
                      <Action label={t("copyDomain")} variant="icon" icon="globe" onPress={() => model.copy(item().names[0])} />
                    </If>
                  </View>
                </View>
              </View>
            )}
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
