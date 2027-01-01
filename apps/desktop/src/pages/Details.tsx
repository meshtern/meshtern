import { connectionHint, description } from "../i18n";
import { computed, Scroll, signal, Text, View, type JSX } from "nsh";
import { Application } from "nsh/desktop";
import { changeLanguage, changeTheme, readPreference, savePreference, t, theme } from "../lib/language";
import {
  address, isInternalCanonicalName, report, serviceLabel, targets,
  type Active, type Diagnostic, type DiagnosticCheck, type Service,
} from "../lib/service";
import type { Model } from "../lib/model";
import { Action, compact, Pair, Title, Toggle } from "../ui/Controls";

type Props = { model: Model; account: Active };
type Path = Pick<Service, "path" | "relay_name" | "direct_kind" | "transport">;

function route(service: Path) {
  if (service.path === "relay") {
    return service.relay_name ? t("viaEdge", { name: service.relay_name }) : t("relay");
  }
  if (service.direct_kind === "lan") return t("lanDirect");
  if (service.direct_kind === "public") return t("publicDirect");
  return t("direct");
}

function pathName(service: Path) {
  if (service.path === "unavailable") return t("unavailable");
  return service.transport ? route(service) + " · " + service.transport.toUpperCase() : route(service);
}

function timed(text: string, latency?: number | null) {
  return latency == null ? text : text + " · " + latency + " ms";
}

function protocols(values: string[]) {
  return values.join(", ").toUpperCase() || "—";
}

function dnsResult(probe: NonNullable<Diagnostic["dns_probe"]>) {
  if (!probe.query) return probe.listen;
  const query = isInternalCanonicalName(probe.query) ? t("internalDomain") : probe.query;
  return timed(query + " → " + (probe.resolved.join(", ") || "—"), probe.latency_ms);
}

function targetDiagnosis(result: Diagnostic) {
  const reason = result.target_probe?.reason ?? result.checks?.find(check => check.id === "target")?.code;
  if (!result.connected || reason === "disconnected") return { summary: t("disconnected") };
  if (reason === "control_offline") return { summary: t("controlServerUnavailable") };
  if (reason === "peer_offline") return { summary: t("peerOfflineHint") };
  const status = reason === "no_common_transport" ? reason : result.status;
  const summary = description(status);
  switch (status) {
    case "no_common_transport": return { summary, hint: t("transportHint") };
    case "resource_unavailable": return { summary, hint: t("tcpHint") };
    case "not_authorized": return { summary, hint: t("authorizationHint") };
    case "path_unavailable": return { summary, hint: t("pathHint") };
    case "subnet_unavailable": return { summary, hint: t("forwardingHint") };
    case "endpoint_conflict": return { summary, hint: t("endpointHint") };
    default: return { summary };
  }
}

function Layer(props: {
  label: string;
  check?: DiagnosticCheck;
  fallback?: string;
  children?: JSX.Element;
}) {
  const status = () => {
    const check = props.check;
    if (!check) return props.fallback;
    const label = check.status === "ok" ? t("checkPassed") : check.status === "warn" ? t("checkWarning") : t("checkFailed");
    return timed(label, check.latency_ms);
  };
  return (
    <View class="gap-1 border-b border-border py-2">
      <View class="flex-row items-center gap-2">
        <Text class="flex-1 text-[15px] font-semibold text-foreground">{props.label}</Text>
        <If when={status()}>{value =>
          <Text class={props.check?.status === "fail" ? "text-sm text-destructive" : "text-sm text-foreground"}>{value()}</Text>
        }</If>
      </View>
      {props.children}
    </View>
  );
}

function DiagnosticLayers(props: { result: Diagnostic }) {
  const check = (id: DiagnosticCheck["id"]) => props.result.checks?.find(item => item.id === id);
  const dnsOk = () => props.result.dns_probe?.ok ?? props.result.dns_available;
  const noQuery = () => check("dns")?.code === "no_query" ||
    (props.result.dns_probe?.query === null && props.result.dns_available === true);
  const diagnosis = computed(() => targetDiagnosis(props.result));
  return (
    <View>
      <Layer label={t("controlServer")} check={check("control")}
        fallback={props.result.control_online ? t("online") : t("offline")} />
      <Layer label={props.result.netcheck || check("tunnel") ? t("tunnelNat") : t("device")} check={check("tunnel")}
        fallback={props.result.connected ? t("on") : t("off")}>
        <If when={!props.result.connected}><Text class="text-sm text-muted-foreground">{t("connectHint")}</Text></If>
        <If when={check("tunnel")?.code === "no_links"}><Text class="text-sm text-muted-foreground">{t("noLinksHint")}</Text></If>
        <If when={props.result.netcheck}>{net => (
          <View class="gap-1">
            <If when={net().addresses.length}>
              <Text class="text-sm font-mono text-foreground">{net().addresses.join(", ")}</Text>
            </If>
            <Text class="text-sm font-mono text-foreground">{t("localProtocols", { protocols: protocols(net().local_transports) })}</Text>
            <Text class="text-sm font-mono text-foreground">{t("observedEndpoint", { endpoint: net().observed_endpoint ?? "—" })}</Text>
            <Each of={net().relays} key={relay => relay.id}>
              {relay => <Text class="text-sm font-mono text-foreground">
                {timed([t("viaEdge", { name: relay().name }), relay().transport?.toUpperCase(),
                  relay().reachable ? t("reachable") : t("unavailable")].filter(Boolean).join(" · "), relay().latency_ms)}
              </Text>}
            </Each>
          </View>
        )}</If>
      </Layer>
      <If when={check("dns") || dnsOk() != null}>
        <Layer label={t("dnsProbe")} check={check("dns")}
          fallback={noQuery() ? t("checkWarning") : dnsOk() ? t("checkPassed") : t("unavailable")}>
          <If when={props.result.dns_probe}>{dns => (
            <Text class="text-sm font-mono text-foreground">{dnsResult(dns())}</Text>
          )}</If>
          <If when={noQuery()}><Text class="text-sm text-muted-foreground">{t("noQueryHint")}</Text></If>
          <If when={!noQuery() && (dnsOk() === false || check("dns")?.status === "fail")}>
            <Text class="text-sm text-muted-foreground">{t("dnsHint")}</Text>
          </If>
        </Layer>
      </If>
      <If when={props.result.status !== "no_target"}>
        <Layer label={t("destination")} check={check("target")}>
          <Text class="text-sm text-foreground">{diagnosis().summary}</Text>
          <If when={props.result.target_probe}>{probe => (
            <View class="gap-1">
              <If when={probe().path !== "unavailable"}>
                <Text class="text-sm text-foreground">{timed(pathName(probe()), probe().tunnel_rtt_ms)}</Text>
              </If>
              <If when={probe().path === "unavailable" && (probe().peer_transports.length || props.result.status === "no_common_transport")}>
                <Text class="text-sm font-mono text-foreground">{t("localProtocols", { protocols: protocols(probe().local_transports) })}</Text>
                <Text class="text-sm font-mono text-foreground">{t("peerProtocols", { protocols: protocols(probe().peer_transports) })}</Text>
              </If>
              <If when={probe().tcp_probe}>{tcp => (
                <Text class="text-sm font-mono text-foreground">
                  {timed("TCP " + tcp().port + " · " + (tcp().reachable ? t("reachable") : t("unavailable")), tcp().latency_ms)}
                </Text>
              )}</If>
            </View>
          )}</If>
          <If when={diagnosis().hint}>{hint => <Text class="text-sm text-muted-foreground">{hint()}</Text>}</If>
        </Layer>
      </If>
    </View>
  );
}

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
  readPreference(preference).then(value => details.set(value === "show"));
  const removed = () => model.selected() && !target();

  return (
    <Scroll class="flex-1">
      <View class="gap-3 p-6">
        <Title title={target()?.name ?? t("diagnostics")} onBack={() => {
          model.diagnostic.set(undefined);
          model.page.set("home");
        }}>
          <If when={target() && props.account.connected}>
            <Action label={t("refreshLatency")} variant={compact() ? "icon" : "quiet"} icon="activity"
              disabled={model.busy()} onPress={() => model.send({ action: "status" })} />
          </If>
        </Title>
        <If when={removed()}>
          <Text class="text-destructive text-sm">{t("targetRemoved")}</Text>
        </If>
        <If when={target()}>{item => (
          <View>
            <Pair label={t("targetName")} value={item().name} />
            <Pair label={t("address")} value={item().address} />
            <If when={item().names.length}><View class="border-b border-border py-2">
              <Text class="text-sm text-muted-foreground">DNS</Text>
              <Each of={item().names} key={name => name}>
                {name => (
                  <View class="flex-row items-center gap-2">
                    <Text class="flex-1 text-sm text-foreground">{name()}</Text>
                    <Action label={t("copyName", { name: name() })} variant="icon" icon="copy" onPress={() => model.copy(name())} />
                  </View>
                )}
              </Each>
            </View></If>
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
                      <Text class="text-sm text-muted-foreground shrink">{timed(pathName(grant()), grant().latency_ms)}</Text>
                    </If>
                  </View>
                )}
              </Each>
            </View></If>
            <If when={!mixedPaths()}>
              <Pair label={t("path")} value={props.account.connected ? pathName(item()) : t("notConnected")} />
              <If when={props.account.connected && item().reachable && item().latency_ms != null}>
                <Pair label={t("latency")} value={item().latency_ms + " ms"} />
              </If>
            </If>
            <Action label={t("copyIp")} variant="quiet" icon="copy" onPress={() => model.copy(address(item()))} />
          </View>
        )}</If>
        <If when={!removed()}>
          <Action variant="primary" label={t("runDiagnostics")} icon="activity" busy={model.busy()}
            onPress={() => model.send({ action: "diagnose", resource: target()?.id })} />
          <If when={model.diagnostic()}>{result => (
            <View>
              <If when={result().error}>{error => (
                <View>
                  <Text class="text-sm text-destructive py-1">{connectionHint(error(), props.account.sign_out_locked)}</Text>
                  <Pair label={t("lastError")} value={error()} />
                </View>
              )}</If>
              <If when={result().control_online && !props.account.services.some(item => item.kind === "device" || item.kind === "subnet")}>
                <Text class="text-sm text-muted-foreground">{t("noTargets")}</Text>
              </If>
              <DiagnosticLayers result={result()} />
              <Toggle label={t("showDetailedCounters")} value={details()}
                change={value => {
                  details.set(value);
                  savePreference(preference, value ? "show" : "hide");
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
        <If when={props.account.update_available === true ? props.account.server_version : null}>
          {version => <Text class="text-sm text-muted-foreground">{t("updateAvailable", { version: version() })}</Text>}
        </If>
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
