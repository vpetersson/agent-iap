//! End-to-end tests for credential pools, and for Claude Code as the agent.
//!
//! A real daemon in front of a mock upstream that behaves differently per API
//! key: most keys answer, one is rate limited, one is rejected. The properties
//! are the ones an operator pooling N keys relies on — every request goes out
//! on exactly one of them, in turn; a key the upstream refuses is moved past
//! without the agent seeing it; the log says which key carried each call; and
//! an agent configured the way Claude Code is (`ANTHROPIC_BASE_URL` plus its
//! IAP token in `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`) is recognised
//! without its token ever reaching the upstream.

use agent_iap::config::Config;
use agent_iap::state::AppState;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::any;
use axum::Router;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

const AGENT_TOKEN: &str = "iap_agent_token";
const LIMITED: &str = "sk-limited";
const REJECTED: &str = "sk-rejected";

/// Every credential the upstream was shown, in order.
type Seen = Arc<Mutex<Vec<String>>>;

async fn spawn_upstream() -> (SocketAddr, Seen) {
    let seen: Seen = Arc::default();
    let log = Arc::clone(&seen);
    let handler = move |request: Request| {
        let log = Arc::clone(&log);
        async move {
            let header = |name: &str| {
                request
                    .headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            };
            let key = header("x-api-key")
                .or_else(|| header("authorization"))
                .unwrap_or_default();
            log.lock().unwrap().push(key.clone());
            let body = json!({
                "x-api-key": header("x-api-key"),
                "authorization": header("authorization"),
                "anthropic-version": header("anthropic-version"),
                "path": request.uri().path(),
            });
            if key.ends_with(LIMITED) {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(http::header::RETRY_AFTER, "60")],
                    axum::Json(json!({"type": "error", "error": {"type": "rate_limit_error"}})),
                )
                    .into_response();
            }
            if key.ends_with(REJECTED) {
                return (
                    StatusCode::UNAUTHORIZED,
                    axum::Json(json!({"type": "error", "error": {"type": "authentication_error"}})),
                )
                    .into_response();
            }
            axum::Json(body).into_response()
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, Router::new().fallback(any(handler)))
            .await
            .unwrap();
    });
    (addr, seen)
}

struct Harness {
    proxy: SocketAddr,
    seen: Seen,
    audit_path: std::path::PathBuf,
    _state: Arc<AppState>,
    _dir: tempfile::TempDir,
}

impl Harness {
    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.proxy)
    }

    /// A Messages API call the way Anthropic's SDKs send `ANTHROPIC_API_KEY`.
    async fn message(&self, upstream: &str) -> reqwest::Response {
        reqwest::Client::new()
            .post(self.url(&format!("/{upstream}/v1/messages")))
            .header("x-api-key", AGENT_TOKEN)
            .header("anthropic-version", "2023-06-01")
            .json(&json!({"model": "m", "max_tokens": 1, "messages": []}))
            .send()
            .await
            .unwrap()
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }

    fn requests(&self) -> Vec<Value> {
        std::fs::read_to_string(&self.audit_path)
            .unwrap()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|record| record["event"] == "request")
            .collect()
    }
}

async fn spawn() -> Harness {
    let (upstream, seen) = spawn_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("audit.jsonl");

    let config_text = format!(
        r#"
[server]
listen = "127.0.0.1:0"

[audit]
path = "{audit}"
stderr = false

[[agents]]
id = "claude"
name = "Claude Code"
token_sha256 = "{token_hash}"

[[upstreams]]
name = "rotating"
base_url = "http://{upstream}"
auth = {{ type = "header", header = "x-api-key", secret = "literal:sk-a" }}
pool = ["literal:sk-b", "literal:sk-c"]

[[upstreams]]
name = "flaky"
base_url = "http://{upstream}"
auth = {{ type = "header", header = "x-api-key", secret = "literal:sk-a" }}
pool = ["literal:{limited}", "literal:sk-c"]

[[upstreams]]
name = "exhausted"
base_url = "http://{upstream}"
auth = {{ type = "header", header = "x-api-key", secret = "literal:{limited}" }}
pool = ["literal:{rejected}"]

[[upstreams]]
name = "single"
base_url = "http://{upstream}"
auth = {{ type = "header", header = "x-api-key", secret = "literal:{limited}" }}

[[upstreams]]
name = "bearer"
base_url = "http://{upstream}"
auth = {{ type = "bearer", secret = "literal:sk-oauth" }}

[[acl]]
target = "*"
methods = ["*"]
paths = ["/**"]
action = "deny"
"#,
        audit = audit_path.display(),
        token_hash = agent_iap::identity::token_hash(AGENT_TOKEN),
        limited = LIMITED,
        rejected = REJECTED,
    );
    // The deny above is a placeholder that `allow` rules go in front of;
    // writing `allow` over a target pattern is refused by enrolment, so each
    // upstream is granted by name, the way a real file would.
    let grants: String = ["rotating", "flaky", "exhausted", "single", "bearer"]
        .iter()
        .map(|target| {
            format!(
                "\n[[acl]]\ntarget = \"{target}\"\nmethods = [\"POST\"]\npaths = [\"/v1/messages\"]\naction = \"allow\"\n"
            )
        })
        .collect();
    let (head, deny) = config_text.split_at(config_text.find("[[acl]]").unwrap());
    let config_text = format!("{head}{grants}\n{deny}");

    let config: Config = toml::from_str(&config_text).unwrap();
    config.validate().unwrap();
    let state = AppState::build(config, false).unwrap();
    state.log_startup().unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            axum::serve(
                listener,
                agent_iap::proxy::router(state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
    }

    Harness {
        proxy,
        seen,
        audit_path,
        _state: state,
        _dir: dir,
    }
}

#[tokio::test]
async fn a_pool_is_taken_in_turn_and_the_log_says_which_key_carried_each_call() {
    let harness = spawn().await;
    for _ in 0..6 {
        let response = harness.message("rotating").await;
        assert_eq!(response.status(), 200);
    }
    assert_eq!(
        harness.seen(),
        ["sk-a", "sk-b", "sk-c", "sk-a", "sk-b", "sk-c"]
    );
    let credentials: Vec<Value> = harness
        .requests()
        .iter()
        .map(|record| record["credential"].clone())
        .collect();
    assert_eq!(credentials, [0, 1, 2, 0, 1, 2].map(Value::from));
    // An index, never the reference or the value.
    let log = std::fs::read_to_string(&harness.audit_path).unwrap();
    assert!(!log.contains("sk-b"), "{log}");
}

#[tokio::test]
async fn a_rate_limited_key_is_moved_past_without_the_agent_seeing_it() {
    let harness = spawn().await;
    let mut statuses = Vec::new();
    for _ in 0..5 {
        statuses.push(harness.message("flaky").await.status().as_u16());
    }
    assert_eq!(statuses, [200; 5], "the agent saw a failure");

    // Request two hit the limited key, was answered 429 and went out again on
    // the next; after that the limited key rests and is never shown again.
    assert_eq!(
        harness.seen(),
        ["sk-a", LIMITED, "sk-c", "sk-c", "sk-a", "sk-c"]
    );
    let requests = harness.requests();
    assert_eq!(requests[1]["credential"], 2);
    assert_eq!(requests[1]["set_aside"], json!([[1, 429]]));
    assert!(requests[0].get("set_aside").is_none());
}

#[tokio::test]
async fn when_every_key_is_refused_each_is_tried_once_and_the_agent_gets_the_last_answer() {
    let harness = spawn().await;
    let response = harness.message("exhausted").await;
    assert_eq!(response.status(), 401);
    assert_eq!(harness.seen(), [LIMITED, REJECTED]);

    // Both are resting; the next request still goes out — the one back
    // soonest first — rather than being refused by the proxy on the
    // upstream's behalf.
    let response = harness.message("exhausted").await;
    assert_eq!(response.status(), 401);
    assert_eq!(harness.seen(), [LIMITED, REJECTED, LIMITED, REJECTED]);
}

#[tokio::test]
async fn an_upstream_without_a_pool_makes_one_attempt_as_it_always_did() {
    let harness = spawn().await;
    let response = harness.message("single").await;
    assert_eq!(response.status(), 429);
    assert_eq!(harness.seen(), [LIMITED]);
    let requests = harness.requests();
    assert!(requests[0].get("credential").is_none(), "{:?}", requests[0]);
}

#[tokio::test]
async fn claude_codes_api_key_header_identifies_the_agent_and_stops_here() {
    let harness = spawn().await;

    // `ANTHROPIC_API_KEY=<iap token>`: the SDK sends it as `x-api-key`.
    let response = harness.message("bearer").await;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["authorization"], "Bearer sk-oauth");
    assert_eq!(
        body["x-api-key"],
        Value::Null,
        "the agent's IAP token went upstream"
    );
    assert_eq!(body["anthropic-version"], "2023-06-01");

    // `ANTHROPIC_AUTH_TOKEN=<iap token>`: sent as `Authorization: Bearer`.
    let response = reqwest::Client::new()
        .post(harness.url("/rotating/v1/messages"))
        .bearer_auth(AGENT_TOKEN)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["x-api-key"], "sk-a");
    assert_eq!(body["authorization"], Value::Null);
}

#[tokio::test]
async fn an_unknown_api_key_is_refused_as_an_unknown_agent() {
    let harness = spawn().await;
    let response = reqwest::Client::new()
        .post(harness.url("/rotating/v1/messages"))
        .header("x-api-key", "sk-ant-a-real-key-by-mistake")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
    assert!(harness.seen().is_empty());
}

#[test]
fn a_pool_on_a_scheme_that_cannot_carry_one_is_refused_where_it_is_written() {
    let base = |auth: &str, pool: &str| {
        format!(
            "[[upstreams]]\nname = \"u\"\nbase_url = \"https://example.com\"\nauth = {auth}\npool = {pool}\n"
        )
    };
    let refused = [
        (
            base(
                r#"{ type = "oauth2_client_credentials", token_url = "https://example.com/t", client_id = "c", client_secret = "env:S" }"#,
                r#"["env:T"]"#,
            ),
            "`pool` needs",
        ),
        (base(r#"{ type = "none" }"#, r#"["env:T"]"#), "`pool` needs"),
        (
            base(r#"{ type = "bearer", secret = "env:A" }"#, r#"["env:A"]"#),
            "appears twice",
        ),
        (
            base(
                r#"{ type = "bearer", secret = "env:A" }"#,
                r#"["env:B", " env:B"]"#,
            ),
            "appears twice",
        ),
        (
            base(
                r#"{ type = "bearer", secret = "env:A" }"#,
                r#"["not a ref"]"#,
            ),
            "pool",
        ),
    ];
    for (text, expected) in refused {
        let config: Config = toml::from_str(&text).unwrap();
        let error = format!("{:#}", config.validate().unwrap_err());
        assert!(error.contains(expected), "{text}\n→ {error}");
    }

    let config: Config = toml::from_str(&base(
        r#"{ type = "header", header = "x-api-key", secret = "env:A" }"#,
        r#"["env:B", "op://AI/Anthropic C/credential"]"#,
    ))
    .unwrap();
    config.validate().unwrap();
    assert_eq!(
        config.secret_refs(),
        ["env:A", "env:B", "op://AI/Anthropic C/credential"]
    );
    assert_eq!(
        config.upstreams[0].describe_auth(),
        "header x-api-key (pool of 3)"
    );
}
