import { cleanup, effect, Image, Text, View } from "nsh";
import { Application, displays, Menu, Tray, Window } from "nsh/desktop";
import { createModel, type Model } from "../lib/model";
import { english, restoreAppearance, t } from "../lib/language";
import { ChooseNetwork, SignIn } from "../pages/SignIn";
import { Home } from "../pages/Home";
import { Details, Settings } from "../pages/Details";
import { Action } from "../ui/Controls";
import tern from "../ui/tern.svg";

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
            <Action label={t("reconnect")} disabled={model.busy()} onPress={() => model.send({ action: "connect" })} />
          </If>
          <If when={model.offline()}>
            <Text class="text-foreground text-lg font-medium">{t("meshternServiceUnavailable")}</Text>
            <Text class="text-muted-foreground text-sm text-center">
              {t("windowsServiceHelp")}
            </Text>
            <Action label={t("retry")} onPress={() => model.send({ action: "status" })} />
          </If>
          <If when={!model.offline() && !model.fault()}>
            <Text class="text-sm text-muted-foreground">{t("readingConnectionStatus")}</Text>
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
  let menusInEnglish: boolean | undefined;
  function updateMenus() {
    const inEnglish = english();
    if (menusInEnglish === inEnglish) return;
    menusInEnglish = inEnglish;
    const open = { label: t("openMeshtern"), onSelect: show };
    const quit = { label: t("quitClient"), onSelect: () => Application.quit() };
    Tray.set({
      icon: tern,
      tooltip: "MeshTern",
      menu: [open, { type: "separator" }, quit],
      onClick: show,
    });
    Menu.setApplicationMenu([
      { label: "MeshTern", submenu: [open, { role: "close" }, quit] },
      { label: t("edit"), submenu: [
        { role: "undo" }, { role: "redo" }, { role: "cut" }, { role: "copy" },
        { role: "paste" }, { role: "selectAll" },
      ] },
    ]);
  }
  // Windows needs the application menu before the first window, while effects run after render.
  updateMenus();
  effect(updateMenus);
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
      smoothWheel
      titleBar={{ style: "hidden", controls: "system", height: 40 }}
      closeOnPress={false}
      onClosePress={() => Window.get("main")?.hide()}
      onFocusChange={event => { if (event.focused) refresh(); }}
    >
      <Content model={model} />
    </Window>
  );
}
