//! `exec:` credentials against a proxy that is actually serving.
//!
//! A short-lived token is only useful if the proxy renews it by itself, so
//! every claim here is a call through the data plane after the token behind
//! the command changed: once the TTL runs out, once the upstream answers 401,
//! and once an operator asks the control plane to refresh that one reference.

#![cfg(unix)]
#![allow(non_snake_case)]

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_iap::config::Config;
use agent_iap::state::AppState;
use agent_iap::tls::Listener;
use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;

/// Answers `/whoami` with the credential it was called with, and `/reject`
/// with a 401 — an upstream refusing the token it was sent.
async fn upstream() -> SocketAddr {
    let app = Router::new()
        .route(
            "/whoami",
            get(|headers: axum::http::HeaderMap| async move {
                headers
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("none")
                    .to_string()
            }),
        )
        .route("/reject", get(|| async { StatusCode::UNAUTHORIZED }));
    let listener = Box::leak(Box::new(
        Listener::bind("127.0.0.1:0".parse().unwrap(), app, None).unwrap(),
    ));
    listener.addr
}

/// A minting command: prints the token file, and fails when it is missing.
fn mint_script(dir: &Path) -> (PathBuf, PathBuf) {
    let script = dir.join("mint");
    let token = dir.join("token");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat {} 2>/dev/null || {{ echo 'token file missing' >&2; exit 1; }}\n",
            token.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    (script, token)
}

struct Running {
    proxy: SocketAddr,
    admin: SocketAddr,
    admin_token: String,
    _dir: tempfile::TempDir,
}

async fn start(dir: tempfile::TempDir, reference: &str) -> Running {
    let origin = upstream().await;
    let config: Config = toml::from_str(&format!(
        r#"
[audit]
path = "{audit}"
stderr = false

[[agents]]
id = "claude"
token_sha256 = "{token_sha256}"

[[upstreams]]
name = "cloud"
base_url = "http://{origin}"
auth = {{ type = "bearer", secret = "{reference}" }}

[[acl]]
name = "read-cloud"
target = "cloud"
methods = ["GET"]
paths = ["/**"]
action = "allow"
"#,
        audit = dir.path().join("audit.jsonl").display(),
        token_sha256 = agent_iap::identity::token_hash("iap_test"),
    ))
    .unwrap();

    let state = tokio::task::spawn_blocking(move || AppState::build(config, false))
        .await
        .unwrap()
        .unwrap();
    let proxy = Box::leak(Box::new(
        Listener::bind(
            "127.0.0.1:0".parse().unwrap(),
            agent_iap::proxy::router(Arc::clone(&state)),
            None,
        )
        .unwrap(),
    ));
    let admin = Box::leak(Box::new(
        Listener::bind(
            "127.0.0.1:0".parse().unwrap(),
            agent_iap::admin::router(Arc::clone(&state)),
            None,
        )
        .unwrap(),
    ));
    Running {
        proxy: proxy.addr,
        admin: admin.addr,
        admin_token: state.admin_token.clone(),
        _dir: dir,
    }
}

impl Running {
    async fn call(&self, path: &str) -> (u16, String) {
        let response = reqwest::Client::new()
            .get(format!("http://{}/cloud{path}", self.proxy))
            .bearer_auth("iap_test")
            .send()
            .await
            .unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    async fn refresh(&self, reference: &str) -> (u16, serde_json::Value) {
        let response = reqwest::Client::new()
            .post(format!("http://{}/credentials/refresh", self.admin))
            .bearer_auth(&self.admin_token)
            .json(&serde_json::json!({ "reference": reference }))
            .send()
            .await
            .unwrap();
        (response.status().as_u16(), response.json().await.unwrap())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_proxy__when_an_exec_token_outlives_its_ttl__should_send_the_renewed_one() {
    let dir = tempfile::tempdir().unwrap();
    let (script, token) = mint_script(dir.path());
    std::fs::write(&token, "ya29.first\n").unwrap();
    let running = start(dir, &format!("exec:{}?ttl=2", script.display())).await;

    assert_eq!(
        running.call("/whoami").await,
        (200, "Bearer ya29.first".to_string())
    );
    std::fs::write(&token, "ya29.second\n").unwrap();
    assert_eq!(
        running.call("/whoami").await,
        (200, "Bearer ya29.first".to_string())
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        running.call("/whoami").await,
        (200, "Bearer ya29.second".to_string())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_proxy__when_the_upstream_rejects_an_exec_token__should_mint_again_for_the_next_call()
{
    let dir = tempfile::tempdir().unwrap();
    let (script, token) = mint_script(dir.path());
    std::fs::write(&token, "ya29.revoked\n").unwrap();
    let running = start(dir, &format!("exec:{}", script.display())).await;

    assert_eq!(
        running.call("/whoami").await,
        (200, "Bearer ya29.revoked".to_string())
    );
    std::fs::write(&token, "ya29.fresh\n").unwrap();
    assert_eq!(running.call("/reject").await, (401, String::new()));
    assert_eq!(
        running.call("/whoami").await,
        (200, "Bearer ya29.fresh".to_string())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_refresh_endpoint__when_the_reference_is_in_the_policy__should_serve_the_new_value() {
    let dir = tempfile::tempdir().unwrap();
    let (script, token) = mint_script(dir.path());
    std::fs::write(&token, "ya29.first\n").unwrap();
    let reference = format!("exec:{}", script.display());
    let running = start(dir, &reference).await;

    assert_eq!(
        running.call("/whoami").await,
        (200, "Bearer ya29.first".to_string())
    );
    std::fs::write(&token, "ya29.second\n").unwrap();
    assert_eq!(
        running.refresh(&reference).await,
        (200, serde_json::json!({ "ok": true }))
    );
    assert_eq!(
        running.call("/whoami").await,
        (200, "Bearer ya29.second".to_string())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_refresh_endpoint__when_the_reference_is_not_in_the_policy__should_refuse_and_run_nothing(
) {
    let dir = tempfile::tempdir().unwrap();
    let (script, token) = mint_script(dir.path());
    std::fs::write(&token, "ya29.first\n").unwrap();
    let marker = dir.path().join("ran");
    let running = start(dir, &format!("exec:{}", script.display())).await;

    let smuggled = format!("exec:/usr/bin/touch {}", marker.display());
    let (status, _) = running.refresh(&smuggled).await;
    assert_eq!(status, 404);
    assert!(!marker.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn test_refresh_endpoint__when_the_command_fails__should_answer_with_the_reason_and_keep_the_old_value(
) {
    let dir = tempfile::tempdir().unwrap();
    let (script, token) = mint_script(dir.path());
    std::fs::write(&token, "ya29.first\n").unwrap();
    let reference = format!("exec:{}", script.display());
    let running = start(dir, &reference).await;

    std::fs::remove_file(&token).unwrap();
    let (status, body) = running.refresh(&reference).await;
    assert_eq!(status, 502);
    assert_eq!(
        body,
        serde_json::json!({
            "error": format!("`{reference}` exited with exit status: 1: token file missing")
        })
    );
    assert_eq!(
        running.call("/whoami").await,
        (200, "Bearer ya29.first".to_string())
    );
}
