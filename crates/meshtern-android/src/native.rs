use super::Bridge;
use anyhow::{Context, Result};
use jni::{
    EnvUnowned,
    errors::ThrowRuntimeExAndDefault,
    objects::{JObject, JString},
    sys::jint,
};
use meshtern::engine::mobile::PhysicalNetwork;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    os::fd::{FromRawFd, OwnedFd},
    path::PathBuf,
    sync::LazyLock,
};
use tokio::{
    runtime::{Builder, Runtime},
    sync::Mutex,
};

static RUNTIME: LazyLock<std::io::Result<Runtime>> = LazyLock::new(|| {
    Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
});
static BRIDGE: Mutex<Option<Bridge>> = Mutex::const_new(None);

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Initialize {
        root: PathBuf,
    },
    BootstrapStatus {
        server: String,
        grpc: String,
        ca: String,
    },
    FetchCaptcha,
    Login {
        login: String,
        password: String,
        answer: Option<String>,
    },
    LoginMfa {
        code: String,
    },
    StartSso,
    FinishSso {
        code: String,
        mfa: Option<String>,
    },
    CancelSso,
    Enroll {
        network: String,
        name: String,
    },
    SwitchNetwork {
        network: String,
    },
    PrepareTunnel(PhysicalNetwork),
    #[serde(skip)]
    StartTunnel(OwnedFd),
    StopTunnel,
    ReconnectNetwork(PhysicalNetwork),
    StatusJson,
    SelectExit {
        resource: Option<String>,
    },
    DiagnoseJson,
    SignOut,
}

async fn dispatch(command: Command) -> Result<Value> {
    let mut slot = BRIDGE.lock().await;
    if let Command::Initialize { root } = &command
        && slot.is_none()
    {
        *slot = Some(Bridge::open(root)?);
    }
    let bridge = slot.as_mut().context("INVALID_STATE")?;
    match command {
        Command::Initialize { .. } | Command::StatusJson => bridge.status_json().await,
        Command::BootstrapStatus { server, grpc, ca } => {
            bridge.bootstrap_status(&server, &grpc, ca).await
        }
        Command::FetchCaptcha => bridge.fetch_captcha().await,
        Command::Login {
            login,
            password,
            answer,
        } => bridge.login(login, password, answer).await,
        Command::LoginMfa { code } => bridge.login_mfa(code).await,
        Command::StartSso => bridge.start_sso().await,
        Command::FinishSso { code, mfa } => bridge.finish_sso(code, mfa).await,
        Command::CancelSso => bridge.cancel_sso().await,
        Command::Enroll { network, name } => bridge.enroll(network, &name).await,
        Command::SwitchNetwork { network } => bridge.switch_network(&network).await,
        Command::PrepareTunnel(network) => bridge.prepare_tunnel(network).await,
        Command::StartTunnel(fd) => {
            // Only the dedicated JNI method constructs this variant.
            unsafe { bridge.start_tunnel(fd)? };
            Ok(json!({}))
        }
        Command::StopTunnel => bridge.stop_tunnel().await,
        Command::ReconnectNetwork(network) => bridge.reconnect_network(network),
        Command::SelectExit { resource } => bridge.select_exit(resource).await,
        Command::DiagnoseJson => bridge.diagnose_json().await,
        Command::SignOut => bridge.sign_out().await,
    }
}

fn invoke(command: Result<Command>) -> String {
    let result = command.and_then(|request| {
        let runtime = RUNTIME
            .as_ref()
            .map_err(|_| anyhow::anyhow!("ENGINE_STOPPED"))?;
        runtime.block_on(dispatch(request))
    });
    match result {
        Ok(value) => value.to_string(),
        Err(error) => {
            let detail = error.to_string();
            let code = match detail.as_str() {
                "INVALID_URL" | "INVALID_CA" | "CA_REQUIRED" | "ORG_UNAVAILABLE"
                | "INVALID_STATE" | "SIGN_IN_FAILED" | "CAPTCHA_REQUIRED" | "SSO_REQUIRED"
                | "RATE_LIMITED" | "MANAGED_EXIT" | "ENGINE_STOPPED" | "MFA_REQUIRED"
                | "NO_MEMBERSHIP" | "ACTION_DENIED" | "APPROVAL_REQUIRED" => &detail,
                _ => "REQUEST_FAILED",
            };
            json!({"error_code":code}).to_string()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_meshtern_android_NativeBridge_request<'local>(
    mut env: EnvUnowned<'local>,
    _this: JObject<'local>,
    input: JString<'local>,
) -> JString<'local> {
    env.with_env(|env| {
        let command = serde_json::from_str(&input.to_string()).map_err(Into::into);
        JString::from_str(env, invoke(command))
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// # Safety
/// Kotlin must detach exactly one owned raw IP TUN descriptor per call.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_meshtern_android_NativeBridge_startTunnel<'local>(
    mut env: EnvUnowned<'local>,
    _this: JObject<'local>,
    tun_fd: jint,
) -> JString<'local> {
    let command = match tun_fd {
        ..0 => Err(anyhow::anyhow!("INVALID_STATE")),
        fd => Ok(Command::StartTunnel(unsafe { OwnedFd::from_raw_fd(fd) })),
    };
    env.with_env(|env| JString::from_str(env, invoke(command)))
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_network_updates_with_dual_stack_subnets_and_dns() {
        let input = r#"{"action":"reconnect_network","subnets":["10.0.0.9/24","fd00::2/64"],"dns":["10.0.0.1","fd00::1"]}"#;
        let Command::ReconnectNetwork(network) = serde_json::from_str(input).unwrap() else {
            panic!()
        };
        assert_eq!(network.subnets[0].network().to_string(), "10.0.0.0");
        assert_eq!(network.dns[1].to_string(), "fd00::1");
        assert!(
            serde_json::from_str::<Command>(&input.replace("10.0.0.1", "dns.invalid")).is_err()
        );
    }

    #[test]
    fn json_cannot_claim_fds_or_echo_untrusted_errors() {
        let input = r#"{"action":"start_tunnel","fd":4}"#;
        assert!(serde_json::from_str::<Command>(input).is_err());
        let error = invoke(Err(anyhow::anyhow!("token=private")));
        assert_eq!(error, r#"{"error_code":"REQUEST_FAILED"}"#);
    }
}
