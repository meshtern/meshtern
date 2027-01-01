import { Copy } from "lucide-react";
import { useId } from "react";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import type { Device, RouterGrant, RouterInput, Rule } from "@/lib/api";
import { routerEndpoints, routerService, routerServiceLabel } from "@/lib/rules";
import { useCopy } from "./auth";
import { Action, useText } from "./ui";

type Membership = Device["memberships"][number];

function LocalServices({ input }: { input: RouterInput }) {
  const t = useText();
  return <small>{input.policy_managed ? t("routerPolicyManaged")
    : <>{t("routerAllowed")} · {input.services.map(routerServiceLabel).join(", ") || t("none")}</>}</small>;
}

export function GatewayStatus({ member }: { member?: Membership }) {
  const t = useText();
  const input = member?.router_input;
  if (!input) return <small>{t("gatewayUnknown")}</small>;
  if (input.state === "disabled") return <small>{t("gatewayDisabled")}</small>;
  return <div className="grid gap-1 tabular-nums wrap-anywhere">
    {input.state !== "applied" && <small>{t("routerFirewall")} · {t(`routerState.${input.state}`)}</small>}
    {input.state !== "failed" && <LocalServices input={input} />}
  </div>;
}

export function GatewayAccess({ member, checked, change, disabled }: {
  member?: Membership; checked: boolean; change: (checked: boolean) => void; disabled?: boolean;
}) {
  const t = useText();
  const hint = useId();
  return <div className="grid min-w-0 gap-1">
    <Label data-edit className="min-h-7.5">
      <Checkbox checked={checked} disabled={disabled} aria-describedby={hint}
        onCheckedChange={on => change(on === true)} />
      {t("includeGateway")}
    </Label>
    <div id={hint} className="grid gap-1">
      <small>{t("includeGatewayHint")}</small>
      {checked && <GatewayStatus member={member} />}
    </div>
  </div>;
}

export function RouterStatus({ member, activeRule, devices, grants = [] }: {
  member?: Membership;
  activeRule?: Rule;
  devices?: Device[];
  grants?: RouterGrant[];
}) {
  const t = useText();
  const copy = useCopy();
  const input = member?.router_input;
  const selected = activeRule?.services.map(routerService).filter(item => item !== undefined) ?? [];
  const managed = input && !["disabled", "failed"].includes(input.state);
  const showSources = activeRule && managed && input.state !== "ready";
  return <div className="grid min-w-0 gap-1 tabular-nums wrap-anywhere">
    {!showSources && <small>{t("routerFirewall")} · {input ? t(`routerState.${input.state}`) : t("routerUnknown")}</small>}
    {managed && <LocalServices input={input} />}
    {showSources && member && activeRule.subjects.devices.map(source => {
      const services = grants.filter(item => item.source === source);
      const endpoints = routerEndpoints(member, activeRule, services);
      const states = new Map(services.map(item => [item.service, item.state]));
      const groups = new Map<string, string[]>();
      for (const { id, label } of selected) {
        const state = states.get(id);
        const message = state ? t(`routerState.${state}`) : t("routerNoGrant");
        const labels = groups.get(message) ?? [];
        labels.push(label);
        groups.set(message, labels);
      }
      const status = Array.from(groups, ([state, labels]) => labels.join(", ") + " · " + state);
      return <div key={source} className="grid min-w-0 gap-1">
        <small>{devices?.find(device => device.id === source)?.name ?? source} · {status.join(" / ")}</small>
        {endpoints.length > 0 && <div className="flex flex-wrap items-center gap-1">
          {endpoints.map(({ label, value }) => <Action key={label} variant="ghost" size="sm" aria-label={t("copy") + " " + label}
            className="h-auto max-w-full whitespace-normal" run={() => copy(value)}>
            <code translate="no">{label}</code><Copy />
          </Action>)}
        </div>}
      </div>;
    })}
  </div>;
}
