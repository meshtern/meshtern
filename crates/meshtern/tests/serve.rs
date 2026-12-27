use anyhow::{Result, ensure};
use reqwest::StatusCode;
use std::{path::Path, process::Stdio};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
};

fn meshtern(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_meshtern"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("MESHTERN_") {
            cmd.env_remove(name);
        }
    }
    cmd.arg("--home").arg(home);
    cmd
}

async fn initialize() -> Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    let init = meshtern(dir.path()).arg("init").output().await?;
    ensure!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    Ok(dir)
}

async fn serve(home: &Path, env: &[(&str, &str)], args: &[&str]) -> Result<(Child, String)> {
    let mut child = meshtern(home)
        .arg("serve")
        .args(args)
        .envs(env.iter().copied())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut line = String::new();
    BufReader::new(child.stderr.take().unwrap())
        .read_line(&mut line)
        .await?;
    ensure!(line.starts_with("MeshTern "), "serve failed: {line}");
    Ok((child, line.trim_end().to_owned()))
}

#[tokio::test]
async fn default_listeners_match_the_local_api_client() -> Result<()> {
    let dir = initialize().await?;
    let home = dir.path();
    for (env, expected) in [
        (&[][..], "HTTPS 127.0.0.1:3001"),
        (
            &[("MESHTERN_PLAIN_HTTP", "true")][..],
            "HTTP 127.0.0.1:3000",
        ),
    ] {
        let (mut child, line) = serve(home, env, &[]).await?;
        assert_eq!(line, format!("MeshTern {expected} / gRPC 127.0.0.1:28444"));
        let api = meshtern(home)
            .envs(env.iter().copied())
            .args(["api", "GET", "health"])
            .output()
            .await?;
        child.kill().await?;
        ensure!(
            api.status.success(),
            "{}",
            String::from_utf8_lossy(&api.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&api.stdout)?["ready"],
            true
        );
    }
    Ok(())
}

#[tokio::test]
async fn listener_overrides_follow_cli_address_port_and_mode_precedence() -> Result<()> {
    let dir = initialize().await?;
    let home = dir.path();
    let mut env = vec![
        ("MESHTERN_BIND", "::1"),
        ("MESHTERN_HTTP_PORT", "23000"),
        ("MESHTERN_HTTPS_PORT", "23001"),
        ("MESHTERN_CONTROL_PORT", "23002"),
        ("MESHTERN_PLAIN_HTTP", "false"),
    ];
    for (args, expected) in [
        (&[][..], "HTTPS [::1]:23001"),
        (&["--plain-http"][..], "HTTP [::1]:23000"),
    ] {
        let (mut child, line) = serve(home, &env, args).await?;
        assert_eq!(line, format!("MeshTern {expected} / gRPC [::1]:23002"));
        child.kill().await?;
    }
    env.push(("MESHTERN_PORT", "23003"));
    for args in [&[][..], &["--plain-http"][..]] {
        let (mut child, line) = serve(home, &env, args).await?;
        assert!(line.ends_with("[::1]:23003 / gRPC [::1]:23002"), "{line}");
        child.kill().await?;
    }
    env.extend([
        ("MESHTERN_HTTPS", "127.0.0.1:23004"),
        ("MESHTERN_GRPC_ADDR", "127.0.0.1:23005"),
    ]);
    let (mut child, line) = serve(home, &env, &[]).await?;
    assert_eq!(
        line,
        "MeshTern HTTPS 127.0.0.1:23004 / gRPC 127.0.0.1:23005"
    );
    child.kill().await?;
    let args = ["--https", "127.0.0.1:23006", "--grpc", "127.0.0.1:23007"];
    let (mut child, line) = serve(home, &env, &args).await?;
    assert_eq!(
        line,
        "MeshTern HTTPS 127.0.0.1:23006 / gRPC 127.0.0.1:23007"
    );
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn only_trusted_peers_can_split_source_buckets() -> Result<()> {
    let dir = initialize().await?;
    let client = reqwest::Client::builder().no_proxy().build()?;
    for (proxies, trusted) in [
        ("", false),
        ("192.0.2.0/24", false),
        ("127.0.0.1, ::1, 10.0.0.0/8, 2001:db8::/32", true),
    ] {
        let (mut child, line) = serve(
            dir.path(),
            &[("MESHTERN_TRUSTED_PROXIES", proxies)],
            &[
                "--plain-http",
                "--https",
                "127.0.0.1:0",
                "--grpc",
                "127.0.0.1:0",
            ],
        )
        .await?;
        let address = line.split_whitespace().nth(2).unwrap();
        let post = || client.post(format!("http://{address}/api/v1/login"));
        let mut limited = false;
        for i in 1..=80 {
            let mut request = post()
                .header("x-forwarded-for", format!("192.0.2.{i}"))
                .header("x-real-ip", format!("203.0.113.{i}"));
            if trusted {
                request = request.header(
                    "x-forwarded-for",
                    "invalid, 198.51.100.1, 10.1.2.3, 2001:db8::1",
                );
            }
            let status = request.send().await?.status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                limited = true;
                break;
            }
            assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        assert!(limited, "source budget not enforced for {proxies}");
        let next = post()
            .header("x-forwarded-for", "198.51.100.2")
            .header("x-real-ip", "203.0.113.200")
            .send()
            .await?;
        if !trusted {
            assert_eq!(next.status(), StatusCode::TOO_MANY_REQUESTS);
            child.kill().await?;
            continue;
        }
        assert_eq!(next.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let fallback = post()
            .header("x-forwarded-for", "invalid")
            .header("x-real-ip", "::ffff:198.51.100.1")
            .send()
            .await?;
        assert_eq!(fallback.status(), StatusCode::TOO_MANY_REQUESTS);
        for i in 1..=70 {
            let response = post()
                .header("x-forwarded-for", format!("10.0.0.{i}, ::1"))
                .send()
                .await?;
            assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        child.kill().await?;
    }
    Ok(())
}
