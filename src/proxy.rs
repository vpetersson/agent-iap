//! The data-plane HTTP proxy.
//!
//! The agent points its SDK at `http://127.0.0.1:8080/<upstream>` and
//! authenticates with its *IAP* token — or, better, with a workload token it
//! exchanged that one for. The proxy checks who it is, checks that the
//! credential presented covers this request at all, checks the ACL, writes an
//! audit record, and only then swaps in the real credential.

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use http::{HeaderMap, HeaderName, StatusCode};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use crate::acl::AccessRequest;
use crate::audit::AuditRecord;
use crate::config::UpstreamConfig;
use crate::state::AppState;

/// Headers that belong to a single hop and must never be forwarded.
pub(crate) const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

/// Headers the agent uses to talk to the *proxy*; they stop here.
pub(crate) const IAP_HEADERS: &[&str] = &["authorization", "x-iap-token", "x-iap-upstream", "host"];

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/_iap/health", get(health))
        // Where an agent turns its standing grant into an hour of exactly what
        // it needs. Reserved prefix, so it cannot collide with an upstream name.
        .merge(crate::tokens::routes(
            crate::tokens::PROXY_PREFIX,
            Arc::clone(&state),
        ))
        // agent-iap's own MCP server. Same reserved prefix, and mounted before the
        // fallback so it is a route rather than an upstream called `_iap`.
        .merge(crate::gateway::routes(Arc::clone(&state)))
        // Zero state: the root, and the skill documents it points at. An agent
        // given nothing but this address and a token starts here — without it,
        // `GET /` is a 404 naming no upstream, which is no way in at all.
        .merge(crate::discovery::routes(Arc::clone(&state)))
        .fallback(handle)
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    axum::Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn handle(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    match proxy(state.clone(), peer, request).await {
        Ok(response) => response,
        Err(rejection) => rejection.into_response(state.as_ref()),
    }
}

/// A refusal, carrying everything needed to both answer the agent and audit it.
struct Rejection {
    status: StatusCode,
    code: &'static str,
    message: String,
    record: Option<AuditRecord>,
}

impl Rejection {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Rejection {
            status,
            code,
            message: message.into(),
            record: None,
        }
    }

    fn with_record(mut self, record: AuditRecord) -> Self {
        self.record = Some(record);
        self
    }

    fn into_response(self, state: &AppState) -> Response {
        if let Some(mut record) = self.record {
            record.status = Some(self.status.as_u16());
            if record.error.is_none() {
                record.error = Some(self.message.clone());
            }
            state.audit.write_best_effort(record);
        }
        let body = serde_json::json!({
            "error": { "type": self.code, "message": self.message },
            "proxy": "agent-iap",
        });
        let mut response = (self.status, axum::Json(body)).into_response();
        response
            .headers_mut()
            .insert("x-iap-decision", self.code.parse().unwrap());
        // A request with no token at all is challenged for Basic, because that
        // is what makes git ask its credential helper for one (`agent-iap
        // git-credential`). Without the challenge curl, under git, has no
        // scheme to answer with and the fetch ends at this 401.
        if self.code == "missing_credentials" {
            response.headers_mut().insert(
                http::header::WWW_AUTHENTICATE,
                http::HeaderValue::from_static("Basic realm=\"agent-iap\""),
            );
        }
        response
    }
}

async fn proxy(
    state: Arc<AppState>,
    peer: SocketAddr,
    request: Request,
) -> Result<Response, Box<Rejection>> {
    let started = Instant::now();
    let (mut parts, body) = request.into_parts();
    let method = parts.method.clone();
    let full_path = parts.uri.path().to_string();
    let query = parts.uri.query().map(str::to_string);

    // 1. Who is calling? The token is minted for the proxy, not for any upstream.
    let token = extract_token(&parts.headers).ok_or_else(|| {
        let mut record = AuditRecord::new("http", "denied");
        record.agent = "<anonymous>".into();
        record.method = method.to_string();
        record.path = full_path.clone();
        record.decision = Some("deny".into());
        record.rule = Some("<authentication>".into());
        record.client = Some(peer.to_string());
        Rejection::new(
            StatusCode::UNAUTHORIZED,
            "missing_credentials",
            "no agent token — send `Authorization: Bearer <iap-token>`, `X-IAP-Token` or \
             `x-api-key`, then `GET /` for what this proxy is and how to call it",
        )
        .with_record(record)
    })?;

    strip_presented_token(&mut parts.headers, &token);

    // Whichever credential arrived, it resolves to one agent. A workload token
    // also says what this run is for, which is checked below against the request.
    let caller = state.authenticate(&token).map_err(|failure| {
        let mut record = AuditRecord::new("http", "denied");
        record.agent = failure.agent().unwrap_or("<unknown>").to_string();
        record.method = method.to_string();
        record.path = full_path.clone();
        record.decision = Some("deny".into());
        record.rule = Some(failure.rule());
        record.client = Some(peer.to_string());
        record.detail = failure.detail();
        Rejection::new(failure.status(), failure.code(), failure.message()).with_record(record)
    })?;
    let agent = caller.agent();

    // 2. Which upstream? `X-IAP-Upstream`, else the first path segment.
    let (upstream_name, upstream_path) = route(&parts.headers, &full_path).ok_or_else(|| {
        // Refusals are audited even here: the agent is already identified, and a
        // sweep for valid upstream names should leave a trace like anything else.
        let mut record = AuditRecord::new("http", "denied");
        record.agent = agent.id.clone();
        record.agent_name = Some(agent.display_name().to_string());
        record.method = method.to_string();
        record.path = full_path.clone();
        record.decision = Some("deny".into());
        record.rule = Some("<no-route>".into());
        record.client = Some(peer.to_string());
        Rejection::new(
            StatusCode::NOT_FOUND,
            "no_route",
            format!(
                "no upstream in the request — use `/<upstream>/<path>` or set \
                 `X-IAP-Upstream`. {}",
                reachable_hint(&state, agent)
            ),
        )
        .with_record(record)
    })?;

    // One snapshot for the whole request. A call routed by one version of the
    // policy file and size-limited by the next would be obeying a policy that
    // was never written down.
    let config = state.config();

    let mut record = AuditRecord::new("http", "request");
    record.agent = agent.id.clone();
    record.agent_name = Some(agent.display_name().to_string());
    record.workload = caller.label();
    record.target = upstream_name.clone();
    record.method = method.to_string();
    record.path = upstream_path.clone();
    record.client = Some(peer.to_string());

    // A path that climbs out of the upstream's base path would reach an endpoint
    // the ACL never saw — with the real credential attached.
    if let Err(reason) = check_path(&upstream_path) {
        record.decision = Some("deny".into());
        record.rule = Some("<path-traversal>".into());
        return Err(Box::new(
            Rejection::new(StatusCode::BAD_REQUEST, "invalid_path", reason).with_record(record),
        ));
    }

    let upstream: &UpstreamConfig = config.upstream(&upstream_name).ok_or_else(|| {
        let mut record = record.clone();
        record.decision = Some("deny".into());
        record.rule = Some("<unknown-upstream>".into());
        Rejection::new(
            StatusCode::NOT_FOUND,
            "unknown_upstream",
            format!(
                "`{upstream_name}` is not an upstream this proxy fronts. {}",
                reachable_hint(&state, agent)
            ),
        )
        .with_record(record)
    })?;

    // A request the upstream's scheme cannot carry safely is refused before
    // anybody is asked about it — see `sigv4::refusal`.
    if let Some(reason) = crate::sigv4::refusal_for(&upstream.auth, &parts.headers) {
        let mut record = record.clone();
        record.decision = Some("deny".into());
        record.rule = Some("<unsignable>".into());
        return Err(Box::new(
            Rejection::new(StatusCode::BAD_REQUEST, "unsignable_request", reason)
                .with_record(record),
        ));
    }

    // 3. May this agent address this target, does the credential presented
    // cover the request, and what does the policy say — including stopping on a
    // human when a rule says `ask`. The MCP gateway asks the same question of
    // the same function, so the two surfaces cannot drift apart on the answer.
    let access = AccessRequest::http(&agent.id, &upstream.name, method.as_str(), &upstream_path);
    match crate::gate::clear(&state, &caller, &access).await {
        Ok(cleared) => {
            record.decision = Some(cleared.decision);
            record.rule = Some(cleared.rule);
        }
        Err(refusal) => {
            record.decision = Some("deny".into());
            record.rule = Some(refusal.rule);
            return Err(Box::new(
                Rejection::new(refusal.status, refusal.code, refusal.message).with_record(record),
            ));
        }
    }

    // 4. Allowed. Buffer the request body, then swap in the real credential.
    let body_bytes = axum::body::to_bytes(body, config.server.max_body_bytes)
        .await
        .map_err(|_| {
            let mut record = record.clone();
            record.error = Some("request body exceeded max_body_bytes".into());
            Rejection::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                format!(
                    "request body exceeds max_body_bytes ({})",
                    config.server.max_body_bytes
                ),
            )
            .with_record(record)
        })?;
    record.request_bytes = Some(body_bytes.len() as u64);

    if state.audit.log_bodies() && !body_bytes.is_empty() {
        record.detail = Some(serde_json::json!({
            "request_headers": state.audit.redact_headers(&parts.headers),
            "request_body": state.audit.clip_body(&body_bytes),
        }));
    }

    let url = build_url(&upstream.base_url, &upstream_path, query.as_deref()).map_err(|error| {
        let mut record = record.clone();
        record.error = Some(error.to_string());
        Rejection::new(StatusCode::BAD_REQUEST, "invalid_url", error.to_string())
            .with_record(record)
    })?;

    let mut outbound = reqwest::Request::new(method.clone(), url);
    *outbound.headers_mut() = forwarded_request_headers(&parts.headers, upstream);
    *outbound.body_mut() = Some(reqwest::Body::from(body_bytes));

    // The credential goes on inside `pool::send`, which for an upstream with a
    // `pool` also picks which one and moves past a key the upstream refused.
    let sent = crate::pool::send(&state, upstream, outbound)
        .await
        .map_err(|error| {
            let mut record = record.clone();
            let rejection = match error {
                crate::pool::SendError::Credential(error) => {
                    record.error = Some(error.to_string());
                    Rejection::new(
                        StatusCode::BAD_GATEWAY,
                        "credential_error",
                        format!("could not resolve the credential for `{}`", upstream.name),
                    )
                }
                crate::pool::SendError::Upstream(error) => {
                    record.error = Some(describe_upstream_error(&error));
                    record.duration_ms = Some(started.elapsed().as_millis() as u64);
                    Rejection::new(
                        StatusCode::BAD_GATEWAY,
                        "upstream_error",
                        format!("upstream `{}` did not answer", upstream.name),
                    )
                }
            };
            rejection.with_record(record)
        })?;
    let response = sent.response;
    record.credential = sent.credential;
    record.set_aside = sent.set_aside;

    // Recorded at response headers, so streamed (SSE) responses are logged when
    // they start rather than being buffered until they finish.
    record.status = Some(response.status().as_u16());
    record.duration_ms = Some(started.elapsed().as_millis() as u64);
    record.response_bytes = response.content_length();
    // We permitted this and cannot record that we did. The agent does not get the
    // response: the log is the product here, and an unrecorded call that the
    // agent can read from is the one outcome worth refusing outright. The call
    // upstream has already happened, so say so rather than pretending otherwise.
    state.audit.write(record).map_err(|error| {
        tracing::error!(?error, "withholding a response that could not be audited");
        Box::new(Rejection::new(
            StatusCode::BAD_GATEWAY,
            "audit_unavailable",
            "the request was permitted and performed, but could not be written to the \
             audit log, so its response was withheld",
        ))
    })?;

    Ok(build_response(response, &method))
}

/// What to say to an agent that guessed at a name, or sent none.
///
/// The upstreams are the ones *this* agent could actually reach, which is the
/// same set `GET /` would list for it — a refusal that names them turns a guess
/// into one working call instead of a sweep through the namespace.
fn reachable_hint(state: &AppState, agent: &crate::config::AgentConfig) -> String {
    let names: Vec<String> = crate::skills::reachable_upstreams(state, agent)
        .iter()
        .map(|reachable| format!("`{}`", reachable.upstream.name))
        .collect();
    match names.is_empty() {
        true => "This agent is granted no upstream that a rule or the default allows; `GET /` \
                 explains what that means."
            .to_string(),
        false => format!(
            "Reachable from here: {}. `GET /` describes each of them.",
            names.join(", ")
        ),
    }
}

/// The agent's token, from the first of `X-IAP-Token`, `Authorization`, and
/// `x-api-key`.
///
/// `x-api-key` is last and only read when neither of the others is there: it
/// is how Anthropic's SDKs and Claude Code send `ANTHROPIC_API_KEY`, so an
/// agent pointed at this proxy with its IAP token in that variable is
/// recognised rather than refused as anonymous. [`strip_presented_token`]
/// then keeps it from travelling on.
pub(crate) fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(value) = headers.get("x-iap-token").and_then(|v| v.to_str().ok()) {
        return Some(value.trim().to_string());
    }
    let Some(authorization) = headers.get("authorization") else {
        return headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
    };
    let authorization = authorization.to_str().ok()?;
    if let Some(token) = basic_password(authorization) {
        return Some(token);
    }
    let token = authorization
        .strip_prefix("Bearer ")
        .or_else(|| authorization.strip_prefix("bearer "))
        .unwrap_or(authorization);
    Some(token.trim().to_string())
}

/// Drop an `x-api-key` that carried the agent's own token.
///
/// `Authorization` and `X-IAP-Token` are never forwarded; `x-api-key` cannot
/// be dropped wholesale the same way, because a pass-through upstream may
/// take one the agent legitimately holds. What can be said is that the IAP
/// token buys nothing upstream and is not the upstream's to see.
pub(crate) fn strip_presented_token(headers: &mut HeaderMap, token: &str) {
    if headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == token)
    {
        headers.remove("x-api-key");
    }
}

/// The token in `Authorization: Basic base64(<anything>:<token>)`, which is
/// how a program that only knows user and password sends it — git's credential
/// helper above all. The user name is not read: the token alone says who is
/// calling. A password left empty reads the user name instead, for a client
/// that puts the token there.
///
/// It is the agent's own token arriving another way, never a credential for an
/// upstream: `Authorization` is in [`IAP_HEADERS`], so it stops here whatever
/// scheme it used, and the upstream's own is attached in its place.
fn basic_password(authorization: &str) -> Option<String> {
    use base64::Engine;
    let (scheme, encoded) = authorization.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())?;
    let (user, password) = decoded.split_once(':').unwrap_or((&decoded, ""));
    let token = if password.is_empty() { user } else { password };
    Some(token.trim().to_string())
}

/// Returns `(upstream, path-as-the-upstream-sees-it)`.
fn route(headers: &HeaderMap, path: &str) -> Option<(String, String)> {
    if let Some(name) = headers.get("x-iap-upstream").and_then(|v| v.to_str().ok()) {
        let name = name.trim();
        if !name.is_empty() {
            return Some((name.to_string(), path.to_string()));
        }
    }
    let rest = path.strip_prefix('/')?;
    let (name, tail) = match rest.split_once('/') {
        Some((name, tail)) => (name, format!("/{tail}")),
        None => (rest, "/".to_string()),
    };
    if name.is_empty() {
        return None;
    }
    Some((name.to_string(), tail))
}

/// Reject any path that could mean one thing to the ACL and another to the URL
/// parser that builds the outbound request.
///
/// `%2e%2e` is `..` to a URL parser and to nobody else, so a guard looking only
/// for a literal `..` is not a guard. Backslashes matter for the same reason:
/// the URL standard folds `\` into `/` for http(s).
pub(crate) fn check_path(path: &str) -> Result<(), &'static str> {
    let decoded = percent_encoding::percent_decode_str(path).decode_utf8_lossy();

    for segment in decoded.split(['/', '\\']) {
        if segment == ".." || segment == "." {
            return Err("the request path contains a `.` or `..` segment, encoded or otherwise");
        }
    }
    if decoded.contains('\0') {
        return Err("the request path contains a NUL byte");
    }
    Ok(())
}

/// Join the upstream's base URL with the proxied path, and refuse if the result
/// is not literally the path the ACL just approved.
///
/// `check_path` catches the encodings we know about; this catches the rest, by
/// comparing what policy authorised against what will actually be requested.
pub(crate) fn build_url(base: &str, path: &str, query: Option<&str>) -> anyhow::Result<url::Url> {
    let base = base.trim_end_matches('/');
    let base_path = url::Url::parse(base)?
        .path()
        .trim_end_matches('/')
        .to_string();
    // `/` on a base that has its own path means the base itself: a webhook URL
    // must not gain a trailing slash, which Slack answers with a 301 that turns
    // the POST into a body-less GET.
    let path = if path == "/" && !base_path.is_empty() {
        ""
    } else {
        path
    };
    let approved_path = format!("{base_path}{path}");

    let mut raw = base.to_string();
    raw.push_str(path);
    if let Some(query) = query {
        raw.push('?');
        raw.push_str(query);
    }

    let url = url::Url::parse(&raw)?;
    if url.path() != approved_path {
        anyhow::bail!("the request path does not survive URL normalisation unchanged");
    }
    Ok(url)
}

/// Describe an upstream failure without repeating anything from the request.
///
/// Never `error.to_string()`: reqwest's Display embeds the full outbound URL,
/// which by this point carries the injected credential for `query` auth.
pub(crate) fn describe_upstream_error(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        "the upstream did not respond in time".to_string()
    } else if error.is_connect() {
        "could not connect to the upstream".to_string()
    } else if error.is_body() || error.is_decode() {
        "the upstream response could not be read".to_string()
    } else if error.is_redirect() {
        "the upstream redirected too many times".to_string()
    } else {
        "the upstream request failed".to_string()
    }
}

fn forwarded_request_headers(incoming: &HeaderMap, upstream: &UpstreamConfig) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in incoming {
        let key = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&key.as_str())
            || IAP_HEADERS.contains(&key.as_str())
            || key == "content-length"
        {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    let announced = forwarded_user_agent(headers.get(http::header::USER_AGENT));
    headers.insert(http::header::USER_AGENT, announced);
    for (name, value) in &upstream.headers {
        if let (Ok(name), Ok(value)) = (name.parse::<HeaderName>(), value.parse()) {
            headers.insert(name, value);
        }
    }
    headers
}

/// Who the upstream is told is calling.
///
/// The agent's own product token with agent-iap's appended, never replaced: the
/// upstream sees both the SDK that made the call and the proxy that carried it,
/// and an operator looking at a request they do not recognise has a project to
/// go and read. An `X-API-Key` says which account; this says which program.
///
/// A value that already ends in this exact token is left alone, so the bridge
/// calling its own daemon is announced once rather than twice.
pub(crate) fn forwarded_user_agent(incoming: Option<&http::HeaderValue>) -> http::HeaderValue {
    let agent = incoming
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let Some(agent) = agent else {
        return http::HeaderValue::from_static(crate::USER_AGENT);
    };
    if agent.ends_with(crate::USER_AGENT) {
        return incoming.cloned().expect("`agent` came out of `incoming`");
    }
    // Every byte came out of a header that already parsed, so this only fails
    // if `agent` was not really a header value — in which case ours alone is
    // still true, and still better than dropping the header.
    http::HeaderValue::from_str(&format!("{agent} {}", crate::USER_AGENT))
        .unwrap_or_else(|_| http::HeaderValue::from_static(crate::USER_AGENT))
}

fn build_response(response: reqwest::Response, method: &http::Method) -> Response {
    let status = response.status();
    let mut builder = Response::builder().status(status);
    for (name, value) in response.headers() {
        let key = name.as_str().to_ascii_lowercase();
        // Re-chunked downstream, so the upstream framing headers no longer
        // apply — except on a HEAD, where there is no body to frame and
        // `content-length` is the answer: S3's HeadObject reports an object's
        // size in nothing else, and an SDK sizing a download reads it there.
        let framing = key == "content-length" && method != http::Method::HEAD;
        if HOP_BY_HOP.contains(&key.as_str()) || framing {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder = builder.header("x-iap-decision", "allow");

    // Streamed straight through: token-by-token responses stay token-by-token.
    builder
        .body(Body::from_stream(response.bytes_stream()))
        .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(name.parse::<HeaderName>().unwrap(), value.parse().unwrap());
        }
        map
    }

    #[test]
    fn token_comes_from_either_header() {
        assert_eq!(
            extract_token(&headers(&[("authorization", "Bearer iap_abc")])).as_deref(),
            Some("iap_abc")
        );
        assert_eq!(
            extract_token(&headers(&[("x-iap-token", "iap_abc")])).as_deref(),
            Some("iap_abc")
        );
        // Some SDKs send a bare token with no scheme.
        assert_eq!(
            extract_token(&headers(&[("authorization", "iap_abc")])).as_deref(),
            Some("iap_abc")
        );
        assert_eq!(extract_token(&HeaderMap::new()), None);
    }

    /// Git's credential helper answers with a user name and a password, and
    /// git sends them as Basic.
    #[test]
    fn the_token_can_arrive_as_the_password_of_basic() {
        use base64::Engine;
        let basic = |pair: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(pair)
            )
        };
        for (pair, expected) in [
            ("agent-iap:iap_abc", "iap_abc"),
            ("whoever:iap_abc", "iap_abc"),
            ("iap_abc:", "iap_abc"),
            ("iap_abc", "iap_abc"),
        ] {
            assert_eq!(
                extract_token(&headers(&[("authorization", &basic(pair))])).as_deref(),
                Some(expected),
                "{pair}"
            );
        }
        assert_eq!(
            extract_token(&headers(&[(
                "authorization",
                &basic("x:iap_abc").replace("Basic", "basic")
            )]))
            .as_deref(),
            Some("iap_abc")
        );
        // Not base64: read as it stands, and refused as a token nobody holds.
        assert_eq!(
            extract_token(&headers(&[("authorization", "Basic !!!")])).as_deref(),
            Some("Basic !!!")
        );
    }

    #[test]
    fn path_prefix_selects_the_upstream_and_is_stripped() {
        assert_eq!(
            route(&HeaderMap::new(), "/anthropic/v1/messages"),
            Some(("anthropic".into(), "/v1/messages".into()))
        );
        assert_eq!(
            route(&HeaderMap::new(), "/anthropic"),
            Some(("anthropic".into(), "/".into()))
        );
        assert_eq!(route(&HeaderMap::new(), "/"), None);
    }

    #[test]
    fn the_header_route_keeps_the_whole_path() {
        assert_eq!(
            route(&headers(&[("x-iap-upstream", "anthropic")]), "/v1/messages"),
            Some(("anthropic".into(), "/v1/messages".into()))
        );
    }

    #[test]
    fn urls_join_without_doubling_or_dropping_a_slash() {
        assert_eq!(
            build_url("https://api.example.com/", "/v1/x", None)
                .unwrap()
                .as_str(),
            "https://api.example.com/v1/x"
        );
        assert_eq!(
            build_url("https://api.example.com/base", "/v1/x", Some("a=1"))
                .unwrap()
                .as_str(),
            "https://api.example.com/base/v1/x?a=1"
        );
        assert_eq!(
            build_url("https://hooks.example.com/services/T/B/X", "/", None)
                .unwrap()
                .as_str(),
            "https://hooks.example.com/services/T/B/X"
        );
        assert_eq!(
            build_url("https://api.example.com", "/", None)
                .unwrap()
                .as_str(),
            "https://api.example.com/"
        );
    }

    #[test]
    fn the_agents_own_token_never_reaches_the_upstream() {
        let upstream = UpstreamConfig {
            name: "u".into(),
            base_url: "https://example.com".into(),
            auth: crate::config::AuthConfig::None,
            headers: Default::default(),
            verify_path: None,
            op_account: None,
            pool: vec![],
        };
        let forwarded = forwarded_request_headers(
            &headers(&[
                ("authorization", "Bearer iap_agent_token"),
                ("x-iap-token", "iap_agent_token"),
                ("x-iap-upstream", "u"),
                ("connection", "keep-alive"),
                ("content-type", "application/json"),
            ]),
            &upstream,
        );
        assert!(forwarded.get("authorization").is_none());
        assert!(forwarded.get("x-iap-token").is_none());
        assert!(forwarded.get("x-iap-upstream").is_none());
        assert!(
            forwarded.get("connection").is_none(),
            "hop-by-hop must not be forwarded"
        );
        assert_eq!(forwarded["content-type"], "application/json");
    }

    #[test]
    fn the_upstream_is_told_the_proxy_is_in_the_path() {
        let upstream = UpstreamConfig {
            name: "u".into(),
            base_url: "https://example.com".into(),
            auth: crate::config::AuthConfig::None,
            headers: Default::default(),
            verify_path: None,
            op_account: None,
            pool: vec![],
        };

        // The agent said who it was, so the upstream hears both.
        let forwarded = forwarded_request_headers(
            &headers(&[("user-agent", "anthropic-sdk/0.39.0")]),
            &upstream,
        );
        assert_eq!(
            forwarded["user-agent"],
            format!("anthropic-sdk/0.39.0 {}", crate::USER_AGENT).as_str()
        );

        // It said nothing, so the upstream hears us.
        let forwarded = forwarded_request_headers(&headers(&[]), &upstream);
        assert_eq!(forwarded["user-agent"], crate::USER_AGENT);
    }

    #[test]
    fn an_upstreams_own_user_agent_still_wins() {
        let upstream: UpstreamConfig = toml::from_str(
            r#"
name = "u"
base_url = "https://example.com"
headers = { "user-agent" = "pinned/1.0" }
"#,
        )
        .unwrap();
        let forwarded = forwarded_request_headers(
            &headers(&[("user-agent", "anthropic-sdk/0.39.0")]),
            &upstream,
        );
        assert_eq!(forwarded["user-agent"], "pinned/1.0");
    }

    #[test]
    fn a_hop_that_already_announced_us_is_not_announced_twice() {
        let ours: http::HeaderValue = crate::USER_AGENT.parse().unwrap();
        assert_eq!(forwarded_user_agent(Some(&ours)), crate::USER_AGENT);

        let bridged: http::HeaderValue = format!("codex-cli/1.2 {}", crate::USER_AGENT)
            .parse()
            .unwrap();
        assert_eq!(
            forwarded_user_agent(Some(&bridged)),
            format!("codex-cli/1.2 {}", crate::USER_AGENT).as_str()
        );
    }

    #[test]
    fn a_blank_user_agent_is_replaced_rather_than_prefixed() {
        let blank: http::HeaderValue = "   ".parse().unwrap();
        assert_eq!(forwarded_user_agent(Some(&blank)), crate::USER_AGENT);
        assert_eq!(forwarded_user_agent(None), crate::USER_AGENT);
    }

    #[test]
    fn the_announced_version_and_url_come_from_the_manifest() {
        assert_eq!(
            crate::USER_AGENT,
            format!(
                "agent-iap/{} (+https://github.com/vpetersson/agent-iap)",
                env!("CARGO_PKG_VERSION")
            )
        );
    }
}
