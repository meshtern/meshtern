import { cleanup, effect, Image, Text, View } from "nsh";
import { Application, displays, Menu, Tray, Window } from "nsh/desktop";
import { createModel, type Model } from "./src/model";
import { restoreAppearance, t } from "./src/language";
import { ChooseNetwork, SignIn } from "./src/SignIn";
import { Home } from "./src/Home";
import { Details, Settings } from "./src/Details";
import { Action } from "./src/ui/Controls";
import tern from "./src/ui/tern.svg";

function Content(props: { model: Model }) {
  const model = props.model;
  return (
    <View class="flex-1 bg-background">
      <View desktop={{ windowDrag: true }} class="h-10 flex-row items-center gap-2 px-4 border-b border-border">
        <Image src={tern} class="size-6" />
        <Text class="text-[17px] text-foreground font-semibold">MeshTern</Text>
      </View>
      <If when={model.feedback()}>
        <View class="py-2 px-6 bg-muted">
          <Text class={model.fault() ? "text-sm text-destructive" : "text-sm text-primary"}>{model.feedback()}</Text>
        </View>
      </If>
      <If when={!model.status()}>
        <View class="flex-1 justify-center items-center gap-4 px-6">
          <Image src={tern} class="size-14" />
          <If when={model.fault() === 503}>
            <Action label={t("重新连接", "Reconnect")} disabled={model.busy()} onPress={() => model.send({ action: "connect" })} />
          </If>
          <If when={model.offline()}>
            <Text class="text-foreground text-lg font-medium">{t("无法连接 MeshTern 服务", "MeshTern service unavailable")}</Text>
            <Text class="text-muted-foreground text-sm text-center">
              {t("请确认 Windows 服务正在运行，且当前用户有访问权限。", "Check that the Windows service is running and your account has access.")}
            </Text>
            <Action label={t("重试", "Retry")} onPress={() => model.send({ action: "status" })} />
          </If>
          <If when={!model.offline() && !model.fault()}>
            <Text class="text-sm text-muted-foreground">{t("正在读取连接状态…", "Reading connection status…")}</Text>
          </If>
        </View>
      </If>
      <If when={model.status()?.state === "signed_out"}><SignIn model={model} /></If>
      <If when={model.choosing()}>{account => <ChooseNetwork model={model} account={account()} />}</If>
      <If when={model.active()}>{account => (
        <View class="flex-1">
          <If when={model.page() === "home"}><Home model={model} account={account()} /></If>
          <If when={model.page() === "settings"}><Settings model={model} account={account()} /></If>
          <If when={model.page() === "diagnostic" || model.page() === "resource"}>
            <Details model={model} account={account()} />
          </If>
        </View>
      )}</If>
    </View>
  );
}

export function Employee(props: { model: Model }) {
  const model = props.model;
  const refresh = () => model.send({ action: "status" });
  function show() {
    const win = Window.get("main");
    if (!win) return;
    win.show();
    win.restore();
    win.focus();
    refresh();
  }
  restoreAppearance();
  refresh();
  const timer = setInterval(refresh, 2500);
  cleanup(() => {
    clearInterval(timer);
    model.dispose();
  });
  Application.setQuitMode("explicit");
  cleanup(Application.on("secondInstance", show));
  cleanup(Application.on("reopen", show));
  effect(() => {
    const open = { label: t("打开 MeshTern", "Open MeshTern"), onSelect: show };
    const quit = { label: t("退出客户端", "Quit client"), onSelect: () => Application.quit() };
    Tray.set({
      icon: tern,
      tooltip: "MeshTern",
      menu: [open, { type: "separator" }, quit],
      onClick: show,
    });
    Menu.setApplicationMenu([
      { label: "MeshTern", submenu: [open, { role: "close" }, quit] },
      { label: t("编辑", "Edit"), submenu: [
        { role: "undo" }, { role: "redo" }, { role: "cut" }, { role: "copy" },
        { role: "paste" }, { role: "selectAll" },
      ] },
    ]);
  });
  const workArea = displays().find(display => display.primary)?.visibleBounds.size;
  return (
    <Window
      id="main"
      title="MeshTern"
      defaultSize={{
        width: Math.min(600, workArea?.width ?? 600),
        height: Math.min(660, workArea?.height ?? 660),
      }}
      minSize={{ width: 360, height: 330 }}
      defaultPosition="center"
      restoreBounds
      titleBar={{ style: "hidden", controls: "system", height: 40 }}
      closeOnPress={false}
      onClosePress={() => Window.get("main")?.hide()}
      onFocusChange={event => { if (event.focused) refresh(); }}
    >
      <Content model={model} />
    </Window>
  );
}
