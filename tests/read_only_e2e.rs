//! A `read_only` upstream behind a real proxy, with a rule in front of it
//! that allows everything: reads go through, writes stop at the proxy, and a
//! read that asks the upstream to treat it as a write stops there too.

#![allow(non_snake_case)]

use agent_iap::config::Config;
use agent_iap::state::AppState;
use axum::extract::Request;
use axum::routing::any;
use axum::Router;
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::Arc;

const AGENT_TOKEN: &str = "iap_agent_token";

type SeenMethods = Arc<Mutex<Vec<String>>>;

async fn spawn_upstream(seen_methods: SeenMethods) -> SocketAddr {
    let handler = move |request: Request| {
        let seen_methods = Arc::clone(&seen_methods);
        async move {
            seen_methods.lock().push(request.method().to_string());
            "ok"
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, Router::new().fallback(any(handler)))
            .await
            .unwrap();
    });
    address
}

async fn spawn_proxy(upstream: SocketAddr) -> (SocketAddr, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let config_text = format!(
        r#"
[server]
listen = "127.0.0.1:0"
admin_listen = "127.0.0.1:0"

[audit]
path = "{audit}"
stderr = false

[[agents]]
id = "claude"
token_sha256 = "{token_hash}"
targets = ["github"]

[[upstreams]]
name = "github"
base_url = "http://{upstream}"
read_only = true

[[acl]]
name = "wide-open"
target = "github"
methods = ["*"]
paths = ["**"]
action = "allow"
"#,
        audit = dir.path().join("audit.jsonl").display(),
        token_hash = agent_iap::identity::token_hash(AGENT_TOKEN),
    );
    let config: Config = toml::from_str(&config_text).unwrap();
    config.validate().unwrap();
    let state = AppState::build(config, false).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            agent_iap::proxy::router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (proxy, dir)
}

async fn send(request: reqwest::RequestBuilder) -> (u16, serde_json::Value) {
    let response = request
        .header("x-iap-token", AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let text = response.text().await.unwrap();
    let body = serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text));
    (status, body)
}

#[tokio::test]
async fn test_proxy__when_a_read_only_upstream_gets_a_post_an_allow_rule_covers__should_refuse_it_before_the_upstream(
) {
    let seen_methods = SeenMethods::default();
    let (proxy, _dir) = spawn_proxy(spawn_upstream(Arc::clone(&seen_methods)).await).await;

    let refused =
        send(reqwest::Client::new().post(format!("http://{proxy}/github/repos/x/issues"))).await;

    assert_eq!(
        refused,
        (
            403,
            serde_json::json!({
                "error": {
                    "type": "read_only",
                    "message": "`github` is read-only — POST /repos/x/issues on `github` is refused \
                                whatever the rules say; only GET, HEAD and OPTIONS reach it"
                },
                "proxy": "agent-iap"
            })
        )
    );
    assert_eq!(*seen_methods.lock(), Vec::<String>::new());
}

#[tokio::test]
async fn test_proxy__when_a_read_only_upstream_gets_a_get__should_forward_it() {
    let seen_methods = SeenMethods::default();
    let (proxy, _dir) = spawn_proxy(spawn_upstream(Arc::clone(&seen_methods)).await).await;

    let answered = send(reqwest::Client::new().get(format!("http://{proxy}/github/user"))).await;

    assert_eq!(answered, (200, serde_json::Value::String("ok".into())));
    assert_eq!(*seen_methods.lock(), vec!["GET".to_string()]);
}

#[tokio::test]
async fn test_proxy__when_a_get_to_a_read_only_upstream_carries_a_method_override__should_refuse_it_before_the_upstream(
) {
    let seen_methods = SeenMethods::default();
    let (proxy, _dir) = spawn_proxy(spawn_upstream(Arc::clone(&seen_methods)).await).await;

    let refused = send(
        reqwest::Client::new()
            .get(format!("http://{proxy}/github/repos/x"))
            .header("X-HTTP-Method-Override", "DELETE"),
    )
    .await;

    assert_eq!(
        refused,
        (
            403,
            serde_json::json!({
                "error": {
                    "type": "read_only",
                    "message": "`github` is read-only and the request carries \
                                `x-http-method-override`, which asks the upstream to treat it \
                                as another method — send it without that header"
                },
                "proxy": "agent-iap"
            })
        )
    );
    assert_eq!(*seen_methods.lock(), Vec::<String>::new());
}
