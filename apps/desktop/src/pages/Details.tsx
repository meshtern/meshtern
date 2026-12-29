import { description } from "../i18n";
import { computed, Scroll, signal, Storage, Text, View } from "nsh";
import { Application } from "nsh/desktop";
import { changeLanguage, changeTheme, t, theme } from "../lib/language";
import { pathName, Reasons } from "./Home";
import { address, report, serviceLabel, targets, type Active } from "../lib/service";
import type { Model } from "../lib/model";
import { Action, compact, Pair, Title, Toggle } from "../ui/Controls";

type Props = { model: Model; account: Active };

export function Details(props: Props) {
  const model = props.model;
  const target = computed(() => model.selected()
    ? targets(props.account.services).find(item => item.key === model.selected()) : undefined);
  const mixedPaths = computed(() => {
    const item = target();
    return props.account.connected && item?.grants.some(grant => pathName(grant) !== pathName(item));
  });
  const preference = "details/" + [props.account.tenant, props.account.owner, props.account.device].join("/");
  const details = signal(false);
  Storage.getItem(preference).then(value => details.set(value === "show"));
  const removed = () => model.selected() && !target();

  return (
    <Scroll class="flex-1">
      <View class="gap-3 p-6">
        <Title title={target()?.name ?? t("diagnostics")} onBack={() => {
          model.diagnostic.set(undefined);
          model.page.set("home");
        }} />
        <If when={removed()}>
          <Text class="text-destructive text-sm">{t("targetRemoved")}</Text>
        </If>
        <If when={target()}>{item => (
          <View>
            <Pair label={t("targetName")} value={item().name} />
            <Pair label={t("address")} value={item().address} />
            <If when={item().names.length}>
              <Pair label="DNS" value={item().names.join(", ")} />
            </If>
            <If when={item().services.length}><View class="gap-1 border-b border-border py-2">
              <Text class="text-sm text-muted-foreground">{t("allowedServices")}</Text>
              <Each of={item().grants} key="index">
                {grant => (
                  <View class={compact() ? "gap-1" : "flex-row items-center gap-2"}>
                    <View class={compact() ? "" : "flex-1"}>
                      <Each of={grant().services} key="index">
                        {port => <Text class="text-sm font-mono text-foreground">{serviceLabel(port())}</Text>}
                      </Each>
                    </View>
                    <If when={mixedPaths()}>
                      <Text class="text-sm text-muted-foreground shrink">{pathName(grant())}</Text>
                    </If>
                  </View>
                )}
              </Each>
            </View></If>
            <If when={!mixedPaths()}>
              <Pair label={t("path")} value={props.account.connected ? pathName(item()) : t("notConnected")} />
            </If>
            <Action label={t("copyIp")} variant="quiet" icon="copy" onPress={() => model.copy(address(item()))} />
            <Each of={item().names} key={name => name}>
              {name => <Action label={name()} variant="quiet" icon="copy" onPress={() => model.copy(name())} />}
            </Each>
          </View>
        )}</If>
        <If when={!removed()}>
          <Action variant="primary" label={t("runDiagnostics")} icon="activity" busy={model.busy()}
            onPress={() => model.send({ action: "diagnose", resource: target()?.id })} />
          <If when={model.diagnostic()}>{result => (
            <View>
              <Reasons status={result()} />
              <If when={result().control_online && !props.account.services.some(item => item.kind === "device" || item.kind === "subnet")}>
                <Text class="text-sm text-muted-foreground">{t("noTargets")}</Text>
              </If>
              <Pair label={t("controlServer")}
                value={result().control_online ? t("online") : t("offline")} />
              <Pair label={t("device")}
                value={result().connected ? t("on") : t("off")} />
              <If when={result().status !== "no_target"}>
                <Pair label={t("destination")} value={description(result().status)} />
              </If>
              <Toggle label={t("showDetailedCounters")} value={details()}
                change={value => {
                  details.set(value);
                  Storage.setItem(preference, value ? "show" : "hide");
                }} />
              <If when={details()}>
                <Pair label={t("activeLinks")} value={result().links} />
                <Pair label={t("sessions")} value={result().session_count} />
                <Pair label={t("deliveredPackets")} value={result().delivered} />
                <Pair label={t("deniedPackets")} value={result().denied} />
                <Pair label={t("queueDrops")} value={result().queue_drops} />
              </If>
              <View class="pt-4">
                <Action label={t("copyDiagnostics")} icon="copy" onPress={() => model.copy(report(result()))} />
              </View>
            </View>
          )}</If>
        </If>
      </View>
    </Scroll>
  );
}

export function Settings(props: Props) {
  const model = props.model;
  const startup = signal<boolean>();
  const warning = signal(false);
  Application.launchAtLogin().then(startup.set, () => warning.set(true));
  async function toggleStartup(next: boolean) {
    try {
      await Application.setLaunchAtLogin(next);
      startup.set(await Application.launchAtLogin());
      warning.set(startup() !== next);
    } catch {
      warning.set(true);
    }
  }
  return (
    <Scroll class="flex-1">
      <View class="gap-3 p-6">
        <Title title={t("settings")} onBack={() => model.page.set("home")} />
        <View>
          <Pair label={t("account")} value={props.account.login} />
          <Pair label={t("organization")} value={props.account.organization} />
          <Pair label={t("deviceId")} value={props.account.device} />
          <Each of={props.account.networks} key={network => network.id}>
            {network => <Pair label={t("policyRevision")} value={network().revision} />}
          </Each>
          <Toggle label={t("openAtWindowsSignIn")} value={startup() === true}
            disabled={startup() === undefined} change={toggleStartup} />
          <If when={warning()}>
            <Text class="text-sm text-destructive">{t("checkStartupAppsInWindowsSettings")}</Text>
          </If>
          <Toggle label={t("connectWhenTheServiceStarts")}
            value={props.account.auto_connect} disabled={model.busy()}
            change={enabled => model.send({ action: "auto_connect", enabled })} />
        </View>
        <View class={compact() ? "gap-1" : "flex-row gap-2 items-center"}>
          <Text class={compact() ? "text-[15px] text-foreground" : "flex-1 text-[15px] text-foreground"}>{t("appearance")}</Text>
          <Each of={["system", "light", "dark"] as const}>{mode =>
            <Action variant={theme() === mode() ? "primary" : "quiet"} onPress={() => changeTheme(mode())}
              label={mode() === "system" ? t("system") : mode() === "dark" ? t("dark") : t("light")} />
          }</Each>
        </View>
        <View class="flex-row justify-between items-center">
          <Text class="text-[15px] text-foreground">{t("language")}</Text>
          <Action variant="quiet" icon="globe" label={t("languageShort")} onPress={changeLanguage} />
        </View>
        <If when={props.account.sign_out_locked}>
          <Text class="text-sm text-muted-foreground">
            {t("protectedSignOut")}
          </Text>
        </If>
        <If when={!props.account.sign_out_locked}>
          <Action label={t("signOut")} variant="danger" busy={model.busy()} onPress={() => model.send({ action: "sign_out" })} />
        </If>
      </View>
    </Scroll>
  );
}
