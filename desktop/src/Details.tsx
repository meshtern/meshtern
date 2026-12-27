import { computed, Scroll, signal, Storage, Text, View } from "nsh";
import { Application } from "nsh/desktop";
import { changeLanguage, changeTheme, t, theme } from "./language";
import { pathName } from "./Home";
import { host, report, serviceKey, serviceLabels, type Active, type Diagnostic } from "./service";
import type { Model } from "./model";
import { Action, compact, Pair, Title, Toggle } from "./ui/Controls";

type Props = { model: Model; account: Active };

function description(status: Diagnostic["status"]) {
  switch (status) {
    case "resource_unavailable": return t("路径可用，目标服务未响应", "Path ready, service unreachable");
    case "resource_reachable": return t("已连接到目标服务", "Target service reached");
    case "address_conflict": return t("与本地网段重叠，请联系管理员更改映射", "Local subnet overlap. Ask your admin to change the mapping.");
    case "not_authorized": return t("未获授权", "Access denied");
    case "path_ready": return t("路径可用，未探测应用端口", "Path ready, application untested");
    case "subnet_unavailable": return t("网关在线，转发网络不可用", "Gateway online, forwarding unavailable");
    case "path_unavailable": return t("已获授权，暂无可用路径", "Authorized, no available path");
    case "no_common_transport": return t("两端没有共同允许的隧道协议", "No tunnel protocol is allowed by both nodes.");
    case "endpoint_conflict": return t("多台设备使用同一网络端点", "Multiple devices share the same endpoint.");
    case "no_target": return t("未选择资源", "No resource selected");
  }
}

export function Details(props: Props) {
  const model = props.model;
  const target = computed(() => props.account.services.find(item => serviceKey(item) === model.selected()));
  const preference = "details/" + [props.account.tenant, props.account.owner, props.account.device].join("/");
  const details = signal(false);
  Storage.getItem(preference).then(value => details.set(value === "show"));
  const removed = () => model.selected() && !target();

  return (
    <Scroll class="flex-1">
      <View class="gap-3 p-6">
        <Title title={target()?.name ?? t("网络诊断", "Diagnostics")} onBack={() => {
          model.diagnostic.set(undefined);
          model.page.set("home");
        }} />
        <If when={removed()}>
          <Text class="text-destructive text-sm">{t("该资源已不在授权列表中。", "This resource is no longer assigned.")}</Text>
        </If>
        <If when={target()}>{item => (
          <View>
            <Pair label={t("资源名称", "Resource")} value={item().name} />
            <Pair label={t("访问地址", "Address")} value={item().address} />
            <If when={item().names.length}>
              <Pair label="DNS" value={item().names.join(", ")} />
            </If>
            <Pair label={t("授权服务", "Allowed services")} value={serviceLabels(item())} />
            <Pair label={t("路径", "Path")} value={pathName(item())} />
            <If when={item().transport}>{protocol =>
              <Pair label={t("本机隧道", "Local tunnel")} value={protocol().toUpperCase()} />
            }</If>
            <Action label={t("复制访问地址", "Copy destination")} variant="quiet" icon="copy" onPress={() => model.copy(host(item()))} />
          </View>
        )}</If>
        <If when={!removed()}>
          <Action variant="primary" label={t("运行诊断", "Run diagnostics")} icon="activity" busy={model.busy()}
            onPress={() => model.send({ action: "diagnose", resource: target()?.id })} />
          <If when={model.diagnostic()}>{result => (
            <View>
              <Pair label={t("控制中心", "Control server")}
                value={result().control_online ? t("在线", "Online") : t("离线", "Offline")} />
              <Pair label={t("本机连接", "Device")}
                value={result().connected ? t("已开启", "On") : t("已断开", "Off")} />
              <If when={result().status !== "no_target"}>
                <Pair label={t("资源诊断", "Destination")} value={description(result().status)} />
              </If>
              <Toggle label={t("显示详细统计", "Show detailed counters")} value={details()}
                change={value => {
                  details.set(value);
                  Storage.setItem(preference, value ? "show" : "hide");
                }} />
              <If when={details()}>
                <Pair label={t("活动链路", "Active links")} value={result().links} />
                <Pair label={t("当前会话", "Sessions")} value={result().session_count} />
                <Pair label={t("已送达数据包", "Delivered packets")} value={result().delivered} />
                <Pair label={t("已拒绝数据包", "Denied packets")} value={result().denied} />
                <Pair label={t("队列丢包", "Queue drops")} value={result().queue_drops} />
              </If>
              <View class="pt-4">
                <Action label={t("复制脱敏报告", "Copy redacted report")} icon="copy" onPress={() => model.copy(report(result()))} />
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
        <Title title={t("设置", "Settings")} onBack={() => model.page.set("home")} />
        <View>
          <Pair label={t("账号", "Account")} value={props.account.login} />
          <Pair label={t("组织", "Organization")} value={props.account.organization} />
          <Pair label={t("设备 ID", "Device ID")} value={props.account.device} />
          <Each of={props.account.networks} key={network => network.id}>
            {network => <Pair label={t("策略版本", "Policy revision")} value={network().revision} />}
          </Each>
          <Toggle label={t("登录 Windows 后启动", "Open at Windows sign-in")} value={startup() === true}
            disabled={startup() === undefined} change={toggleStartup} />
          <If when={warning()}>
            <Text class="text-sm text-destructive">{t("请在 Windows 启动应用设置中检查此项。", "Check Startup Apps in Windows Settings.")}</Text>
          </If>
          <Toggle label={t("服务启动时自动连接", "Connect when the service starts")}
            value={props.account.auto_connect} disabled={model.busy()}
            change={enabled => model.send({ action: "auto_connect", enabled })} />
        </View>
        <View class={compact() ? "gap-1" : "flex-row gap-2 items-center"}>
          <Text class={compact() ? "text-[15px] text-foreground" : "flex-1 text-[15px] text-foreground"}>{t("外观", "Appearance")}</Text>
          <Each of={["system", "light", "dark"] as const}>{mode =>
            <Action variant={theme() === mode() ? "primary" : "quiet"} onPress={() => changeTheme(mode())}
              label={mode() === "system" ? t("跟随系统", "System") : mode() === "dark" ? t("深色", "Dark") : t("浅色", "Light")} />
          }</Each>
        </View>
        <View class="flex-row justify-between items-center">
          <Text class="text-[15px] text-foreground">{t("语言", "Language")}</Text>
          <Action variant="quiet" icon="globe" label={t("English", "简体中文")} onPress={changeLanguage} />
        </View>
        <If when={props.account.sign_out_locked}>
          <Text class="text-sm text-muted-foreground">
            {t("网络保护生效期间无法退出账号。", "Sign-out is unavailable while network protection is active.")}
          </Text>
        </If>
        <If when={!props.account.sign_out_locked}>
          <Action label={t("退出账号", "Sign out")} variant="danger" busy={model.busy()} onPress={() => model.send({ action: "sign_out" })} />
        </If>
      </View>
    </Scroll>
  );
}
