import { fontScale, Text, View, windowSize, type JSX, type Signal } from "nsh";
import { Button, Input, Select, Switch, type SelectItem } from "nsh/base";
import { Icon, type SymbolName } from "./Icon";
import { t } from "../lib/language";

export function compact() {
  return windowSize().width < 505 * fontScale() || windowSize().height < 515;
}

export const interactive = "flex-row items-center justify-center rounded-(--radius) gap-2 " +
  "focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50 " +
  "transition duration-120 active:scale-[0.97] motion-reduce:active:scale-100 motion-reduce:duration-0";

export function Action(props: {
  label: string;
  icon?: SymbolName;
  variant?: "primary" | "quiet" | "danger" | "icon";
  onPress: () => void;
  disabled?: boolean;
  busy?: boolean;
}) {
  const filled = () => props.variant === "primary";
  const surface = () => {
    if (filled()) return "bg-primary hover:bg-primary/90 active:bg-primary/80 px-4";
    if (props.variant === "icon") return "w-9 hover:bg-accent active:bg-border";
    if (props.variant === "quiet") return "px-2 hover:bg-accent active:bg-border";
    return "px-4 border border-primary hover:bg-accent active:bg-border";
  };
  return (
    <Button
      class={interactive + " min-h-10 " + surface()}
      accessibilityLabel={props.label}
      disabled={props.disabled || props.busy}
      busy={props.busy}
      onPress={props.onPress}
    >
      <If when={props.icon}>{(icon) =>
        <Icon name={icon()} color={filled() ? "primary-foreground" : "foreground"} />
      }</If>
      <If when={props.variant !== "icon"}>
        <Text class={"font-medium text-[15px] " + (filled() ? "text-primary-foreground" :
          props.variant === "danger" ? "text-destructive" : "text-foreground")}>
          {props.busy ? t("working") : props.label}
        </Text>
      </If>
    </Button>
  );
}

export function NetworkPicker(props: {
  open: Signal<boolean>;
  name: string;
  items: SelectItem[];
  blocked?: string;
  busy: boolean;
  empty: string;
  onChange: (network: string) => void;
}) {
  const disabled = () => !!props.blocked || props.busy;
  return (
    <View class="flex-row items-center gap-1">
      <Select
        open={props.open()}
        onOpenChange={event => props.open.set(event.open)}
        items={props.items}
        value={null}
        placeholder={props.name}
        accessibilityLabel={t("switchNetwork")}
        disabled={disabled()}
        class={(compact() ? "h-6" : "h-9") + " max-w-full shrink rounded-(--radius) hover:bg-muted active:bg-accent focus-visible:ring-2 focus-visible:ring-ring"}
        popupClass="p-1 bg-background border border-border rounded-(--radius) shadow-md min-w-48 max-w-64"
        itemClass="px-3 h-9 flex-row items-center hover:bg-accent focus:bg-accent rounded-(--radius)"
        renderItem={item => <Text class="flex-1 text-foreground text-[15px] truncate">{item.title}</Text>}
        empty={<Text class="px-3 py-2 max-w-64 text-sm text-muted-foreground">{props.empty}</Text>}
        trigger={<View class="flex-row items-center gap-1 px-1 h-full" hitSlop={compact() ? { top: 12 } : undefined}>
          <Text class={"text-[15px] font-medium truncate shrink " + (disabled() ? "text-muted-foreground" : "text-foreground")}>{props.name}</Text>
          <Icon name="down" size={16} color={disabled() ? "muted-foreground" : "foreground"} />
        </View>}
        onChange={event => { if (event.value) props.onChange(event.value); }}
      />
      <If when={props.blocked}>{reason => <Text class="text-sm text-muted-foreground">{reason()}</Text>}</If>
    </View>
  );
}

export function Field(props: {
  label: string;
  value: Signal<string>;
  masked?: boolean;
  multiline?: boolean;
  onSubmit?: () => void;
}) {
  return (
    <View class="gap-1.5">
      <Text class="text-sm text-foreground font-medium">{props.label}</Text>
      <Input
        multiline={props.multiline}
        class={(props.multiline ? "h-24 py-2" : "h-10") +
          " border border-input rounded-(--radius) bg-background px-3 text-[15px] text-foreground focus:border-ring focus:ring-1 focus:ring-ring"}
        accessibilityLabel={props.label}
        testID={props.label}
        autoCapitalize="none"
        autoCorrect={false}
        spellCheck={false}
        masked={props.masked}
        value={props.value()}
        onChange={e => props.value.set(e.value)}
        onSubmit={props.onSubmit}
      />
    </View>
  );
}

export function Pair(props: { label: string; value: string | number }) {
  return (
    <View class={compact() ? "gap-1 border-b border-border py-2" : "min-h-10 flex-row items-center justify-between gap-4 border-b border-border py-2"}>
      <Text class="text-sm text-muted-foreground">{props.label}</Text>
      <Text class={compact() ? "text-sm font-medium text-foreground" : "flex-1 text-right text-sm font-medium text-foreground"}>
        {props.value}
      </Text>
    </View>
  );
}

export function Toggle(props: { label: string; value: boolean; disabled?: boolean; change: (checked: boolean) => void }) {
  return (
    <View class="min-h-12 flex-row items-center justify-between gap-3 border-b border-border">
      <Text class="flex-1 text-foreground text-[15px]">{props.label}</Text>
      <Switch
        class="focus-visible:ring-2 focus-visible:ring-ring rounded-full disabled:opacity-50"
        checked={props.value}
        disabled={props.disabled}
        accessibilityLabel={props.label}
        trackClass={`w-10 h-6 p-[3px] flex-row items-center rounded-full ${props.value ? "bg-primary justify-end" : "bg-muted-foreground justify-start"}`}
        thumbClass="size-[18px] rounded-full bg-background"
        onChange={event => props.change(event.checked)}
      />
    </View>
  );
}

export function Title(props: { title: string; onBack?: () => void; children?: JSX.Element }) {
  return (
    <View class="flex-row gap-2 items-center min-h-10">
      <If when={props.onBack}>{(back) =>
        <Action icon="back" variant="icon" label={t("back")} onPress={() => back()()} />
      }</If>
      <Text class="flex-1 text-xl text-foreground font-semibold truncate">{props.title}</Text>
      {props.children}
    </View>
  );
}
