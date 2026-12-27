# Error handling

[infra/error.rs](../../../crates/meshtern/src/infra/error.rs) defines `Fault(pub StatusCode, pub &'static str)` and `Result<T>` for the control center. Propagate a typed fault with `?` and choose the code where the failure first becomes meaningful. Keep local startup and CLI context in `anyhow::Result`.

## Wire contract

`Fault::into_response` sends the HTTP status and a JSON object with a stable `code` and a fresh UUID `request_id`. For example, `Err(DENIED)` returns HTTP 403 with `{"code":"DENIED","request_id":"<uuid>"}`. Clients use the code for localization. Never include SQL, stack traces, credentials, internal paths or raw error chains in the response.

| HTTP | Code and source |
| --- | --- |
| 400 | `invalid("INVALID_SETTINGS")` for invalid settings. A converted `serde_json::Error` becomes `INVALID_INPUT`. |
| 401 | `INVALID_SETUP_TOKEN` or `INVALID_PLATFORM_TOKEN` for the corresponding secret. `UNAUTHENTICATED` maps to `SESSION_EXPIRED`. A required but absent captcha ID yields `CAPTCHA_REQUIRED`, while a wrong, expired or reused challenge yields `INVALID_CAPTCHA`. |
| 403 | `DENIED` when the actor lacks a required permission or scope. |
| 404 | `MISSING` maps to `RESOURCE_NOT_FOUND`, including `rusqlite::Error::QueryReturnedNoRows`. |
| 409 | `conflict("COMMUNITY_SINGLE_ORG")` when the organization limit is reached. SQLite constraint failures become `CONSTRAINT_VIOLATION`. |
| 429 | `RATE_LIMITED` when a request budget or password worker permit is exhausted. |
| 503 | `UNAVAILABLE` maps to `AUTHORITY_UNAVAILABLE` for an invalid fence or unexpected storage failure. |

[control/mod.rs](../../../crates/meshtern/src/control/mod.rs) translates these faults for gRPC. The `status` adapter maps 429 to `resource_exhausted`, 503 to `unavailable` and other faults to `permission_denied`, carrying only the stable code.

## Authentication failures

- [api/sessions.rs](../../../crates/meshtern/src/api/sessions.rs) checks the trimmed setup token by digest with `subtle::ConstantTimeEq::ct_eq`. Preserve constant-time comparisons for secret digests and TOTP codes. [domain/auth.rs](../../../crates/meshtern/src/domain/auth.rs) performs Argon2 work even on an unknown login and returns the same authentication fault as a wrong password.
- Enforce the configured captcha policy by source IP and login. [infra/captcha.rs](../../../crates/meshtern/src/infra/captcha.rs) generates the SVG offline and consumes a challenge on verification. Answers expire after 180 seconds. Never echo the expected answer.
- A password accepted at `POST /api/v1/login` can return `mfa_required`, `mfa_token` and `organization`. This successful challenge response grants no session. Store only the token digest for five minutes. `POST /api/v1/login/mfa` commits consumption before checking the code so a failed attempt cannot reuse the challenge.

Check [serve.rs](../../../crates/meshtern/tests/serve.rs) for atomic setup, [management.rs](../../../crates/meshtern/tests/management.rs) for indistinguishable login failures and [beta3_backend.rs](../../../crates/meshtern/tests/beta3_backend.rs) for exact status/code pairs and challenge replay. Keep new public codes in sync with the [Web client](../../../apps/web/src/lib/api.ts) and its dictionaries.
