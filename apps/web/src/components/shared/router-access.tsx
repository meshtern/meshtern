import { Copy } from "lucide-react";
import type { Device, RouterGrant, Rule } from "@/lib/api";
import { routerEndpoints, routerServices } from "@/lib/rules";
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
  const allowed = routerServices.filter(item => input?.services.includes(item.id)).map(item => item.label);
  const showSources = activeRule && input && !["disabled", "failed"].includes(input.state);
  return <div className="grid min-w-0 gap-1">
    {!showSources && <small>{t("routerFirewall")} · {input ? t(`routerState.${input.state}`) : t("routerUnknown")}</small>}
    {input && <small>{t("routerAllowed")} · {allowed.join(", ") || t("none")}</small>}
    {showSources && member && activeRule.subjects.devices.map(source => {
      const services = grants.filter(item => item.source === source);
      const endpoints = routerEndpoints(member, activeRule, services);
      const status = services.map(item => {
        const service = routerServices.find(option => option.id === item.service)!;
        return service.label + " · " + t(`routerState.${item.state}`);
      });
      return <div key={source} className="grid min-w-0 gap-1">
        <small>{devices?.find(device => device.id === source)?.name ?? source} · {status.join(" / ") || t("routerNoGrant")}</small>
        {endpoints.length > 0 && <div className="flex flex-wrap items-center gap-1">
          {endpoints.map(({ label, value }) => <Action key={value} variant="ghost" size="sm" aria-label={t("copy") + " " + label}
            className="h-auto max-w-full whitespace-normal" run={() => copy(value)}>
            <code translate="no">{label}</code><Copy />
          </Action>)}
        </div>}
      </div>;
    })}
  </div>;
}
