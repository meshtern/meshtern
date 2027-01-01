import { Copy } from "lucide-react";
import type { Device, RouterGrant, Rule } from "@/lib/api";
import { routerEndpoints, routerService, routerServiceLabel } from "@/lib/rules";
import { useCopy } from "./auth";
import { Action, useText } from "./ui";

type Membership = Device["memberships"][number];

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
    {managed && <small>{input.policy_managed ? t("routerPolicyManaged")
      : <>{t("routerAllowed")} · {input.services.map(routerServiceLabel).join(", ") || t("none")}</>}</small>}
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
