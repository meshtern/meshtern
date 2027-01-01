import { signal } from "nsh";
import type { Diagnostic } from "../lib/service";
import { zh, type MessageKey } from "./zh-CN";
import { en } from "./en-US";

export const english = signal(false);

export function t(key: MessageKey, params?: Record<string, string | number>) {
  const text = (english() ? en : zh)[key];
  return params ? text.replace(/{(\w+)}/g, (_, name) => String(params[name])) : text;
}

export function describe(code: number) {
  switch (code) {
    case 400: return t("captchaInvalid");
    case 401: return t("signInFailed");
    case 403: return t("yourPolicyPreventsThisAction");
    case 409: return t("yourSessionChangedTryAgain");
    case 422: return t("enrollmentFailed");
    case 428: return t("approvalRequired");
    case 429: return t("tooManyAttempts");
    case 502: return t("controlServerUnavailable");
    case 503: return t("serviceStopped");
    default: return t("theActionFailed");
  }
}

export function connectionHint(error: string, locked: boolean) {
  switch (error) {
    case "device_revoked": return t(locked ? "protectedDeviceRevoked" : "deviceRevokedHint");
    case "device_disabled": return t("deviceDisabledHint");
    case "network_installation_failed": return t("networkFailed");
    case "control_unavailable": return t("controlUnreachable");
    default: return t("connectionFailedHint");
  }
}

export function description(status: Diagnostic["status"]) {
  switch (status) {
    case "resource_unavailable": return t("pathReadyServiceUnreachable");
    case "resource_reachable": return t("targetServiceReached");
    case "address_conflict": return t("subnetOverlap");
    case "not_authorized": return t("accessDenied");
    case "path_ready": return t("pathReadyApplicationUntested");
    case "subnet_unavailable": return t("gatewayOnlineForwardingUnavailable");
    case "path_unavailable": return t("authorizedNoAvailablePath");
    case "no_common_transport": return t("noCommonTransport");
    case "endpoint_conflict": return t("multipleDevicesShareTheSameEndpoint");
    case "no_target": return t("noTargetSelected");
  }
}
