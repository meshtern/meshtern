import { createContext, useContext } from "react";
import { Failure } from "@/lib/api";
import { zh, type MessageKey } from "./zh-CN";
import { en } from "./en-US";

export function translator(chinese: boolean) {
  const messages = chinese ? zh : en;
  return (key: MessageKey, params?: Record<string, string | number>) => {
    const text = messages[key];
    return params ? text.replace(/{(\w+)}/g, (_, name) => String(params[name])) : text;
  };
}

export type Text = ReturnType<typeof translator>;
export const Language = createContext(translator(false));
export const useText = () => useContext(Language);

const errors: Record<string, MessageKey> = {
  COPY_FAILED: "errorCopy",
  SESSION_EXPIRED: "errorSessionExpired",
  SSO_REQUIRED: "errorSsoRequired",
  CAPTCHA_REQUIRED: "errorCaptchaRequired",
  INVALID_CAPTCHA: "errorInvalidCaptcha",
  INVALID_HOSTS: "errorInvalidHosts",
  INVALID_SETTINGS: "errorInvalidSettings",
  INVALID_WEBHOOK: "errorInvalidWebhook",
  INVALID_WEBHOOK_URL: "errorInvalidWebhookUrl",
  WEBHOOK_LIMIT: "errorWebhookLimit",
  INVALID_BANDWIDTH: "errorInvalidBandwidth",
  INVALID_TRUSTED_PROXIES: "errorInvalidProxies",
  ADMIN_MFA_NOT_CONFIGURED: "errorAdminMfaNotConfigured",
  ADMIN_MFA_REQUIRED: "errorAdminMfaRequired",
  BACKUP_REQUIRES_SINGLE_TENANT: "errorBackupTenant",
  REISSUE_REQUIRES_SINGLE_TENANT: "errorReissueTenant",
  SUBNET_ROUTER_IN_USE: "errorSubnetRouterInUse",
  LEASE_TOO_LONG: "errorLeaseTooLong",
  MFA_RESTART: "errorMfaRestart",
  MFA_ALREADY_ENABLED: "errorMfaAlreadyEnabled",
  MFA_REQUIRED: "errorMfaRequired",
  INVALID_SETUP_TOKEN: "errorInvalidSetupToken",
  INVALID_PLATFORM_TOKEN: "errorInvalidPlatformToken",
  ALREADY_INITIALIZED: "errorAlreadyInitialized",
  COMMUNITY_SINGLE_ORG: "errorCommunitySingleOrg",
  MULTIPLE_ACTIVE_TENANTS: "errorMultipleActiveTenants",
  NO_ACTIVE_TENANT: "errorNoActiveTenant",
  DENIED: "errorDenied",
  STALE_PREVIEW: "errorStalePreview",
  RESOURCE_NOT_FOUND: "errorResourceNotFound",
  RESOURCE_IN_USE: "errorResourceInUse",
  INVALID_FORCED_EXIT: "errorInvalidForcedExit",
  RATE_LIMITED: "errorRateLimited",
  INVALID_TAG: "errorInvalidTag",
  NAME_TAKEN: "errorNameTaken",
  SELECT_DEVICE: "errorSelectDevice",
  CONFLICTING_EXITS: "conflictingExits",
  INVALID_NAME: "errorInvalidName",
  SELECT_GROUP: "errorSelectGroup",
  PASSWORD_LENGTH: "errorPasswordLength",
  INVALID_SERVICE: "errorInvalidService",
  DUPLICATE_RULE: "policyAlreadyExists",
  INVALID_RULE: "errorInvalidRule",
  INVALID_ROUTER_ACCESS: "errorInvalidRouterAccess",
  MISSING_EXECUTOR_CAPABILITY: "errorMissingExecutorCapability",
  UNSUPPORTED_EXECUTOR_PLATFORM: "errorUnsupportedExecutorPlatform",
  HOST_OUTSIDE_SUBNET: "errorHostOutsideSubnet",
  INVALID_DNS_SERVICE: "errorInvalidDnsService",
  INVALID_DNS_SUBNET: "errorInvalidDnsSubnet",
  AMBIGUOUS_DNS_SUBNET: "errorAmbiguousDnsSubnet",
  INVALID_RESOURCE: "errorInvalidResource",
  MAPPING_CONFLICT: "errorMappingConflict",
  MAPPING_EXHAUSTED: "errorMappingExhausted",
  INVALID_MAPPING: "errorInvalidMapping",
  OVERLAPPING_POOL: "errorOverlappingPool",
  CONSTRAINT_VIOLATION: "errorConstraintViolation",
  INVALID_INPUT: "errorInvalidInput",
  INVALID_TOTP_SECRET: "errorInvalidTotpSecret",
  INVALID_SCHEDULE: "errorInvalidSchedule",
  INVALID_PATH: "errorInvalidPath",
  ACTIVE_LINUX_DEVICE_REQUIRED: "errorActiveLinuxDeviceRequired",
  ADDRESS_COOLING: "errorAddressCooling",
  ADMIN_UNRESTRICTED: "errorAdminUnrestricted",
  ALREADY_DECIDED: "errorAlreadyDecided",
  AMBIGUOUS_ADDRESS: "errorAmbiguousAddress",
  AMBIGUOUS_DESTINATION: "errorAmbiguousDestination",
  AMBIGUOUS_SOURCE: "errorAmbiguousSource",
  AUTHORITY_UNAVAILABLE: "errorAuthorityUnavailable",
  BUILTIN_ROLE: "errorBuiltinRole",
  CREDENTIAL_USED: "errorCredentialUsed",
  DEVICE_NOT_ACTIVE: "errorDeviceNotActive",
  DEVICE_LIMIT: "errorDeviceLimit",
  DEVICE_REVOKED: "errorDeviceRevoked",
  DISJOINT_RESOURCE_SCOPES: "errorDisjointResourceScopes",
  EMPTY_POSTURE: "errorEmptyPosture",
  EMPTY_BATCH: "errorEmptyBatch",
  GROUP_DEVICE_LIMIT: "errorGroupDeviceLimit",
  IDEMPOTENCY_CONFLICT: "errorIdempotencyConflict",
  IDEMPOTENCY_KEY_REQUIRED: "errorIdempotencyKeyRequired",
  INVALID_CREDENTIAL_SCOPE: "errorInvalidCredentialScope",
  INVALID_CSR: "errorInvalidCsr",
  INVALID_DELEGATION: "errorInvalidDelegation",
  INVALID_DEVICE_STATE: "errorInvalidDeviceState",
  INVALID_ENDPOINT: "errorInvalidEndpoint",
  INVALID_WIREGUARD_KEY: "errorWireguardKey",
  WIREGUARD_NOT_SUPPORTED: "errorWireguardNotSupported",
  WIREGUARD_GATEWAY_REQUIRED: "wireguardGatewayRequired",
  WIREGUARD_KEY_IN_USE: "errorWireguardKeyInUse",
  INVALID_EXECUTOR: "errorInvalidExecutor",
  INVALID_EXIT: "errorInvalidExit",
  INVALID_IDENTITY: "errorInvalidIdentity",
  INVALID_OIDC_URL: "errorInvalidOidcUrl",
  INVALID_PERMISSION: "errorInvalidPermission",
  INVALID_PREFIX: "errorInvalidPrefix",
  INVALID_PROVIDER_CA: "errorInvalidProviderCa",
  INVALID_ROLE: "errorInvalidRole",
  INVALID_SCOPE: "errorInvalidScope",
  INVALID_SERVER_URL: "errorInvalidServerUrl",
  INVALID_TENANT_STATUS: "errorInvalidTenantStatus",
  INVALID_TTL: "errorInvalidTtl",
  KEY_REUSE: "errorKeyReuse",
  LAST_ADMIN: "errorLastAdmin",
  LOCAL_ADDRESS_CONFLICT: "errorLocalAddressConflict",
  MEMBERSHIP_EXISTS: "errorMembershipExists",
  MISSING_BACKEND: "errorMissingBackend",
  POOL_CAN_ONLY_EXPAND: "errorPoolCanOnlyExpand",
  POOL_EXHAUSTED_OR_RESERVED: "errorPoolExhaustedOrReserved",
  PREVIEW_MISMATCH: "errorPreviewMismatch",
  PREVIEW_REQUIRED: "errorPreviewRequired",
  ROLE_IN_USE: "errorRoleInUse",
  SATELLITE_IN_USE: "errorSatelliteInUse",
  SATELLITE_NAME_MISMATCH: "errorSatelliteNameMismatch",
  SATELLITE_RELAY_IN_USE: "errorSatelliteRelayInUse",
  SATELLITE_RESOURCE_IN_USE: "errorSatelliteResourceInUse",
  STALE_COMPILE: "errorStaleCompile",
  STALE_STATE: "errorStaleState",
  TENANT_LIMIT: "errorTenantLimit",
  USE_REVOKE_OPERATION: "errorUseRevokeOperation",
};

export function errorText(t: Text, error: unknown) {
  if (!(error instanceof Failure)) return t("couldNotReachTheControlCenter");
  return t(errors[error.message] ?? "unknownError") + error.detail;
}

const statuses: Record<string, MessageKey> = {
  applied: "applied", pending: "pending", partial: "partiallyApplied",
  online: "online", offline: "offline", failed: "failed",
  disabled: "disabled", revoked: "deviceRevoked", active: "accountActive",
  deleted: "deleted", setup: "bulkDeployment", employee: "employee",
  one_time: "oneTimeEnrollment", invitation: "invitation",
  auto: "autoApproval", manual: "manual", deny: "approvalDenied",
};

export function statusText(t: Text, state: string) {
  return t(statuses[state] ?? "unknownState");
}

const receiptReasons: Record<string, MessageKey> = {
  FAILED: "deliveryFailed",
  RESYNC_REQUIRED: "deliveryResync",
  TIMEOUT: "deliveryTimeout",
  REJECTED: "deliveryRejected",
  ROUTER_UNSUPPORTED: "routerUnsupported",
  ROUTER_DISABLED: "routerDisabled",
  ROUTER_SERVICE_DENIED: "routerServiceDenied",
  ROUTER_LAN_UNAVAILABLE: "routerLanUnavailable",
  ROUTER_FIREWALL_FAILED: "routerState.failed",
  ROUTER_MANUAL_RULE: "routerState.manual",
};

export function receiptReason(t: Text, reason: string) {
  return t(receiptReasons[reason] ?? "deliveryUnspecified");
}
