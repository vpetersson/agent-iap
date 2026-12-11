//! Configuration model.
//!
//! One TOML file describes every agent that may connect, every upstream it may
//! reach, the credential to inject on the way out, and the ACL that decides
//! allow / deny / ask. The file holds *references* to credentials, not
//! credentials, so it is safe to keep in a repository.

use anyhow::{bail, Context, Result};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::secrets::{OpAccounts, SecretRef};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub secrets: SecretsConfig,
    #[serde(default)]
    pub agents: Vec<AgentConfig>,
    #[serde(default)]
    pub upstreams: Vec<UpstreamConfig>,
    #[serde(default)]
    pub mcp_servers: Vec<McpServerConfig>,
    #[serde(default)]
    pub acl: Vec<AclRuleConfig>,
    #[serde(default)]
    pub acl_default: AclDefault,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Where agents connect. Loopback by default — this process holds credentials.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Control plane for the TUI and the MCP bridge. `false`/omitted disables it.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: Option<SocketAddr>,
    /// Shared secret for the control plane, as a secret reference (`env:`,
    /// `file:`, `op://`). Generated at startup and written to `admin-token`
    /// beside the audit log when absent.
    #[serde(default)]
    pub admin_token: Option<String>,
    /// How long an `ask` request waits for a human before failing closed.
    #[serde(default = "default_approval_timeout")]
    pub approval_timeout_secs: u64,
    /// Ring the terminal bell when a request stops on a human.
    ///
    /// On, because the alternative is a queue whose usefulness depends on
    /// somebody happening to be looking at it: an `ask` that nobody answers
    /// denies, and a console in a background window cannot be seen. What the
    /// terminal does with `BEL` — a sound, a flashing window, a tmux flag, a
    /// desktop notification — is the operator's setting, not this program's.
    /// `--no-bell` and `IAP_NO_BELL` are the other two ways to say no.
    #[serde(default = "yes")]
    pub approval_bell: bool,
    /// How long an upstream may go silent mid-response before the proxy gives up.
    ///
    /// This is an idle timeout, not a total one: a token-by-token LLM response
    /// can stream for as long as it likes provided it keeps arriving.
    #[serde(default = "default_upstream_timeout")]
    pub upstream_timeout_secs: u64,
    /// How long to wait for the upstream connection itself.
    #[serde(default = "default_connect_timeout")]
    pub upstream_connect_timeout_secs: u64,
    /// Largest request body the proxy will buffer.
    #[serde(default = "default_max_body")]
    pub max_body_bytes: usize,
    /// Binary used to resolve `op://` references.
    #[serde(default = "default_op_bin")]
    pub op_binary: String,
    /// Where `iap://` references are read from — the credentials agent-iap
    /// keeps itself.
    ///
    /// Absent, `secrets.toml` in the state directory, beside `admin-token` and
    /// for the same reason: it holds credentials rather than configuration, and
    /// the config directory is the one people put in a dotfile repository. Named
    /// separately from `IAP_STATE_DIR` because the audit log wants a disk that
    /// grows and this wants one that does not leave the machine — a deployment
    /// putting the store on a mounted secret volume should not have to move the
    /// log with it.
    #[serde(default)]
    pub secret_store: Option<PathBuf>,
    /// TLS for the agent-facing listener. Absent means plain HTTP, so an
    /// existing deployment keeps the behaviour it has.
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// TLS for the control plane, when it needs a certificate of its own.
    /// Absent, the control plane uses `[server.tls]` — it carries the admin
    /// token and does not stay in cleartext merely because nobody named it
    /// twice.
    #[serde(default)]
    pub admin_tls: Option<TlsConfig>,
    /// Short-lived, scope-bound workload tokens on top of agent identity.
    #[serde(default)]
    pub workload_identity: WorkloadIdentityConfig,
}

/// A certificate and its private key, both as *references* — a key is a
/// credential, and credentials are never literals in this file.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM certificate chain: the leaf first, then any intermediates.
    pub cert: String,
    /// PEM private key — PKCS#8, PKCS#1 or SEC1.
    pub key: String,
    /// The CA that signed `cert`, for the clients this project runs itself —
    /// today, the MCP bridge dialling the control plane.
    ///
    /// Absent, those clients verify against `cert` instead. That is exactly
    /// right for a self-signed certificate, which is its own CA, and an
    /// accident for anything else: it makes the trust anchor whatever the
    /// chain file happens to contain, so the same deployment works or does not
    /// depending on whether someone bundled the intermediate. Naming the CA
    /// says which certificate is the anchor instead of inferring it.
    #[serde(default)]
    pub ca: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            listen: default_listen(),
            admin_listen: default_admin_listen(),
            admin_token: None,
            approval_timeout_secs: default_approval_timeout(),
            approval_bell: true,
            upstream_timeout_secs: default_upstream_timeout(),
            upstream_connect_timeout_secs: default_connect_timeout(),
            max_body_bytes: default_max_body(),
            op_binary: default_op_bin(),
            secret_store: None,
            tls: None,
            admin_tls: None,
            workload_identity: WorkloadIdentityConfig::default(),
        }
    }
}

/// How much of the data plane workload tokens are responsible for.
///
/// The agent token answers "who is this". It is long-lived, it is the same
/// credential for every call an agent ever makes, and it says nothing about what
/// this particular piece of work needs — so a copy of it is a copy of the
/// agent's whole standing grant, for as long as nobody rotates it. A workload
/// token answers "what is this run allowed to do, until when".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadMode {
    /// No workload tokens. The agent token is the only credential the proxy takes.
    Off,
    /// Agents may mint workload tokens, and a bare agent token still works. The
    /// migration setting: existing callers keep working while new ones move over.
    #[default]
    Optional,
    /// The data plane takes workload tokens only. An agent token mints one and
    /// does nothing else — it becomes a bootstrap credential rather than a key.
    Required,
}

impl WorkloadMode {
    pub fn as_str(self) -> &'static str {
        match self {
            WorkloadMode::Off => "off",
            WorkloadMode::Optional => "optional",
            WorkloadMode::Required => "required",
        }
    }

    /// Whether tokens can be minted at all.
    pub fn enabled(self) -> bool {
        !matches!(self, WorkloadMode::Off)
    }
}

impl std::fmt::Display for WorkloadMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadIdentityConfig {
    #[serde(default)]
    pub mode: WorkloadMode,
    /// Default and maximum lifetime of a minted token. An agent may ask for
    /// less; nothing gets it more.
    #[serde(default = "default_workload_lifetime")]
    pub lifetime_secs: u64,
}

impl Default for WorkloadIdentityConfig {
    fn default() -> Self {
        WorkloadIdentityConfig {
            mode: WorkloadMode::default(),
            lifetime_secs: default_workload_lifetime(),
        }
    }
}

fn default_workload_lifetime() -> u64 {
    3600
}

impl ServerConfig {
    /// Where this deployment keeps the credentials agent-iap holds itself.
    ///
    /// A relative path is anchored to the state directory rather than to
    /// wherever the operator was standing, which is the same rule `[audit].path`
    /// follows and exists for the same reason.
    pub fn secret_store_path(&self) -> PathBuf {
        match &self.secret_store {
            Some(path) => crate::paths::in_state_dir(path),
            None => crate::store::Store::default_path(),
        }
    }

    /// Apply a `--listen` / `IAP_LISTEN` override to the proxy address.
    ///
    /// A full `HOST:PORT` replaces the address outright. A bare port moves the
    /// port and keeps whichever interface the file chose, so an override can
    /// never widen a loopback bind to every interface by accident — exposing
    /// this process has to be spelled out.
    pub fn override_listen(&mut self, spec: &str) -> Result<()> {
        self.listen = parse_bind(spec, self.listen)?;
        Ok(())
    }

    /// Apply an `--admin-listen` / `IAP_ADMIN_LISTEN` override. `off` turns the
    /// control plane off, which is how a deployment with no operator console
    /// and no MCP bridge closes that port.
    pub fn override_admin_listen(&mut self, spec: &str) -> Result<()> {
        let spec = spec.trim();
        if spec.eq_ignore_ascii_case("off")
            || spec.eq_ignore_ascii_case("none")
            || spec.eq_ignore_ascii_case("false")
        {
            self.admin_listen = None;
            return Ok(());
        }
        // With the control plane off in the file, a bare port has no interface
        // to inherit; fall back to the default rather than guessing the proxy's,
        // which would put the operator surface wherever the agents are.
        let base = self.admin_listen.unwrap_or_else(|| {
            default_admin_listen().expect("the default control plane address is always set")
        });
        self.admin_listen = Some(parse_bind(spec, base)?);
        Ok(())
    }

    /// The certificate the control plane serves, which is `[server.tls]`'s
    /// unless it was given one of its own. One place decides this, so the
    /// listener, `check` and the MCP bridge cannot disagree about it.
    pub fn admin_tls_material(&self) -> Option<&TlsConfig> {
        self.admin_tls.as_ref().or(self.tls.as_ref())
    }
}

fn parse_bind(spec: &str, base: SocketAddr) -> Result<SocketAddr> {
    let spec = spec.trim();
    if let Ok(addr) = spec.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(port) = spec.parse::<u16>() {
        let mut addr = base;
        addr.set_port(port);
        return Ok(addr);
    }
    bail!(
        "`{spec}` is not an address — expected `HOST:PORT` such as `0.0.0.0:8080`, \
         or a bare port to keep the interface already configured"
    )
}

fn default_listen() -> SocketAddr {
    "127.0.0.1:8080".parse().unwrap()
}
fn default_admin_listen() -> Option<SocketAddr> {
    Some("127.0.0.1:8081".parse().unwrap())
}
fn default_approval_timeout() -> u64 {
    120
}
fn default_upstream_timeout() -> u64 {
    300
}
fn default_connect_timeout() -> u64 {
    30
}
fn default_max_body() -> usize {
    10 * 1024 * 1024
}
fn default_op_bin() -> String {
    "op".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Append-only, hash-chained JSONL. This is the primary deliverable of the proxy.
    #[serde(default = "default_audit_path")]
    pub path: PathBuf,
    /// Also emit human-readable lines on stderr (disabled automatically under the TUI).
    #[serde(default = "yes")]
    pub stderr: bool,
    /// Record request/response bodies. Off by default: bodies carry prompts and data.
    #[serde(default)]
    pub log_bodies: bool,
    /// Record JSON-RPC `params` for MCP calls. Off by default for the same reason.
    #[serde(default)]
    pub log_mcp_params: bool,
    #[serde(default = "default_max_logged_body")]
    pub max_logged_body_bytes: usize,
    /// Headers whose values are replaced with `***` before anything is written.
    #[serde(default = "default_redact_headers")]
    pub redact_headers: Vec<String>,
}

impl Default for AuditConfig {
    fn default() -> Self {
        AuditConfig {
            path: default_audit_path(),
            stderr: true,
            log_bodies: false,
            log_mcp_params: false,
            max_logged_body_bytes: default_max_logged_body(),
            redact_headers: default_redact_headers(),
        }
    }
}

/// Under the state directory rather than beside whatever the operator's shell
/// was pointed at — see `crate::paths`.
fn default_audit_path() -> PathBuf {
    crate::paths::audit_file()
}
fn yes() -> bool {
    true
}
fn default_max_logged_body() -> usize {
    4096
}
fn default_redact_headers() -> Vec<String> {
    [
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "cookie",
        "set-cookie",
        "x-iap-token",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// How secret references are read, where the reference itself does not say.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecretsConfig {
    /// The 1Password account `op://` references are read from when neither the
    /// reference (`?account=`) nor the upstream or MCP server it belongs to
    /// (`op_account`) names one: a sign-in address (`my.1password.com`), an
    /// account ID or a user ID — whatever `op --account` takes. Absent, `op`
    /// is not told, and reads from the account it would have picked anyway.
    #[serde(default)]
    pub op_account: Option<String>,
}

/// A caller. Agents authenticate with a token that is *not* any upstream credential.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    /// Hex sha256 of the agent's bearer token — produced by `agent-iap gen-token`.
    #[serde(default)]
    pub token_sha256: Option<String>,
    /// Alternative: a secret reference holding the plaintext token (hashed on load).
    #[serde(default)]
    pub token_ref: Option<String>,
    /// Upstreams and MCP servers this agent may address at all. Empty = any (ACL still applies).
    #[serde(default)]
    pub targets: Vec<String>,
}

/// An upper bound on how long any `allow` on one sensitive target may last.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GrantCeiling {
    /// Seconds. `0` leaves only one-off approvals at the console.
    pub secs: u64,
    /// Agents whose grants on this target are not capped.
    #[serde(default)]
    pub uncapped_agents: Vec<String>,
}

impl GrantCeiling {
    /// The ceiling `agent` is held to, or `None` when it is uncapped.
    pub fn ceiling_for(&self, agent: &str) -> Option<TimeDelta> {
        if self
            .uncapped_agents
            .iter()
            .any(|uncapped| uncapped == agent)
        {
            return None;
        }
        Some(TimeDelta::seconds(
            i64::try_from(self.secs).unwrap_or(i64::MAX),
        ))
    }
}

impl AgentConfig {
    pub fn display_name(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.id)
    }
}

/// An HTTP API the proxy fronts, plus the credential injected on the way out.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    pub name: String,
    /// The longest any `allow` on this target may last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_ceiling: Option<GrantCeiling>,
    pub base_url: String,
    #[serde(default)]
    pub auth: AuthConfig,
    /// Extra static headers to add upstream (never credentials — use `auth`).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// The path `verify` calls to prove this credential, instead of the root.
    ///
    /// The root is the one path every base URL has and almost no API answers:
    /// Cloudflare's is `7000 No route for that URI`, which says the host is
    /// real and nothing at all about the token. A vendor that documents an
    /// endpoint for "is this credential good" — `/accounts/<id>/tokens/verify`,
    /// `/v3/appendix/user_data` — makes the difference between a probe that
    /// proves DNS and one that proves the credential.
    #[serde(default)]
    pub verify_path: Option<String>,
    /// The 1Password account this upstream's `op://` references are read from,
    /// unless a reference names its own with `?account=`. Overrides
    /// `[secrets] op_account`.
    #[serde(default)]
    pub op_account: Option<String>,
}

/// Credential injection. Covers the schemes real APIs and MCP servers actually use.
///
/// Compared, not just read: a reload has to tell a credential that was left
/// alone from one that was repointed at another account, because the token this
/// process minted for the old one is cached under a name that did not change.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthConfig {
    /// Pass through with nothing added.
    #[default]
    None,
    /// `Authorization: Bearer <secret>`
    Bearer { secret: String },
    /// Arbitrary header, e.g. `x-api-key` for Anthropic.
    Header {
        header: String,
        secret: String,
        #[serde(default)]
        prefix: Option<String>,
    },
    /// `Authorization: Basic base64(username:secret)`
    ///
    /// `username` is a plain value; `username_secret` is a *reference*, for the
    /// APIs that put the credential in the user field — Graylog authenticates
    /// an access token as `<token>:token`, and spelling that with a plain
    /// `username` would put the token in the policy file.
    Basic {
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        username_secret: Option<String>,
        secret: String,
    },
    /// Credential in the query string, e.g. `?key=<secret>`.
    Query { param: String, secret: String },
    /// OAuth2 client-credentials grant; the access token is fetched and cached here.
    Oauth2ClientCredentials {
        token_url: String,
        client_id: String,
        client_secret: String,
        #[serde(default)]
        scope: Option<String>,
        #[serde(default)]
        audience: Option<String>,
        /// Where the minted token goes. Absent is `Authorization: Bearer
        /// <token>`, which is what RFC 6750 and almost every vendor want;
        /// Shopify mints with the same grant and then reads the token only
        /// from `X-Shopify-Access-Token`.
        #[serde(default)]
        header: Option<String>,
        /// Written before the token in `header`. Ignored without `header`.
        #[serde(default)]
        prefix: Option<String>,
    },
    /// Service account → short-lived access token (RFC 7523), the flow Google uses.
    ///
    /// The proxy signs a JWT with the account's private key, exchanges it for an
    /// access token, and injects the token. The key never leaves this process and
    /// the agent never sees either one.
    ServiceAccountJwt {
        /// Secret reference to a Google-style service-account JSON key. Supplies
        /// the issuer, key id and token endpoint on its own.
        #[serde(default)]
        key_file: Option<String>,
        /// Or spell the pieces out, for any other RFC 7523 provider.
        #[serde(default)]
        issuer: Option<String>,
        /// Secret reference to a PKCS#8 PEM private key.
        #[serde(default)]
        private_key: Option<String>,
        #[serde(default)]
        key_id: Option<String>,
        #[serde(default)]
        token_url: Option<String>,
        /// The `aud` claim. Defaults to `token_url`, which is what Google wants.
        #[serde(default)]
        audience: Option<String>,
        /// Requested scopes, sent as one space-delimited `scope` claim.
        #[serde(default)]
        scopes: Vec<String>,
        /// Impersonate this user (Google domain-wide delegation).
        #[serde(default)]
        subject: Option<String>,
        /// Assertion lifetime. Clamped to one hour, which is Google's ceiling.
        #[serde(default)]
        lifetime_secs: Option<u64>,
    },
    /// AWS Signature Version 4: S3, Cloudflare R2, and every other store that
    /// speaks the S3 API. Nothing is attached — each request is *signed*, over
    /// its method, path, query, headers and body, after the ACL has said yes.
    AwsSigv4 {
        /// The access key id. It names the key rather than proving anything,
        /// the way an OAuth client id does, so it may go in the file in the
        /// clear — or be a reference, resolved like `secret`, for a key whose
        /// id and secret are kept side by side in 1Password and rotate
        /// together.
        access_key_id: String,
        /// Secret reference to the secret access key.
        secret: String,
        /// The region the signature is scoped to: `us-east-1`, or `auto` for R2.
        region: String,
        /// The service it is scoped to. Defaults to `s3`.
        #[serde(default)]
        service: Option<String>,
    },
}

impl AuthConfig {
    /// Every secret reference this scheme needs, for preloading and validation.
    pub fn secret_refs(&self) -> Vec<&str> {
        self.secret_fields()
            .into_iter()
            .map(|(_, reference)| reference)
            .collect()
    }

    /// The same references, each beside the field it fills.
    ///
    /// `secret_refs` answers "what has to resolve for this to start"; this
    /// answers "and which one is it" — which is the question an operator
    /// looking at a list of credentials is actually asking.
    pub fn secret_fields(&self) -> Vec<(&'static str, &str)> {
        match self {
            AuthConfig::None => vec![],
            AuthConfig::Bearer { secret }
            | AuthConfig::Header { secret, .. }
            | AuthConfig::Query { secret, .. } => vec![("auth.secret", secret.as_str())],
            AuthConfig::AwsSigv4 {
                access_key_id,
                secret,
                ..
            } => sigv4_key_id_ref(access_key_id)
                .map(|reference| ("auth.access_key_id", reference))
                .into_iter()
                .chain(std::iter::once(("auth.secret", secret.as_str())))
                .collect(),
            AuthConfig::Basic {
                username_secret,
                secret,
                ..
            } => username_secret
                .iter()
                .map(|reference| ("auth.username_secret", reference.as_str()))
                .chain(std::iter::once(("auth.secret", secret.as_str())))
                .collect(),
            AuthConfig::Oauth2ClientCredentials { client_secret, .. } => {
                vec![("auth.client_secret", client_secret.as_str())]
            }
            AuthConfig::ServiceAccountJwt {
                key_file,
                private_key,
                ..
            } => key_file
                .iter()
                .map(|reference| ("auth.key_file", reference.as_str()))
                .chain(
                    private_key
                        .iter()
                        .map(|reference| ("auth.private_key", reference.as_str())),
                )
                .collect(),
        }
    }

    /// The scheme's name as it is spelled in the config file.
    pub fn scheme(&self) -> &'static str {
        match self {
            AuthConfig::None => "none",
            AuthConfig::Bearer { .. } => "bearer",
            AuthConfig::Header { .. } => "header",
            AuthConfig::Basic { .. } => "basic",
            AuthConfig::Query { .. } => "query",
            AuthConfig::Oauth2ClientCredentials { .. } => "oauth2_client_credentials",
            AuthConfig::ServiceAccountJwt { .. } => "service_account_jwt",
            AuthConfig::AwsSigv4 { .. } => "aws_sigv4",
        }
    }

    /// The scheme plus the one detail that tells two of the same kind apart —
    /// which header, which query parameter, which user. `x-api-key` and
    /// `Authorization` are both `header`, and which one it is matters.
    pub fn describe(&self) -> String {
        match self {
            AuthConfig::Header { header, .. } => format!("header {header}"),
            AuthConfig::Basic {
                username,
                username_secret,
                ..
            } => match (username, username_secret) {
                // The user field is the credential here, so naming it would
                // print a secret reference in a column about the scheme.
                (_, Some(_)) => "basic <secret>".to_string(),
                (Some(username), None) => format!("basic {username}"),
                (None, None) => "basic".to_string(),
            },
            AuthConfig::Query { param, .. } => format!("query {param}"),
            AuthConfig::AwsSigv4 {
                region, service, ..
            } => format!(
                "aws_sigv4 {}/{region}",
                service.as_deref().unwrap_or(crate::sigv4::S3)
            ),
            other => other.scheme().to_string(),
        }
    }

    /// True for schemes where the proxy mints a short-lived token of its own
    /// rather than forwarding a long-lived secret.
    pub fn mints_tokens(&self) -> bool {
        matches!(
            self,
            AuthConfig::Oauth2ClientCredentials { .. } | AuthConfig::ServiceAccountJwt { .. }
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum McpTransportKind {
    /// Spawn the real MCP server as a child process; credentials go in its env.
    #[default]
    Stdio,
    /// Relay JSON-RPC to a remote MCP endpoint over HTTP.
    Http,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    pub name: String,
    /// The longest any `allow` on this target may last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_ceiling: Option<GrantCeiling>,
    #[serde(default)]
    pub transport: McpTransportKind,
    // stdio
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    /// Environment for the child process. Values are *secret references*.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    // http
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub auth: AuthConfig,
    /// The 1Password account this server's `op://` references — `auth` and
    /// `env` alike — are read from, unless a reference names its own.
    #[serde(default)]
    pub op_account: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    Deny,
    /// Hold the request and ask a human — the Little Snitch behaviour.
    Ask,
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Action::Allow => "allow",
            Action::Deny => "deny",
            Action::Ask => "ask",
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AclRuleConfig {
    /// Shown in the audit log and the TUI so a decision is traceable to a rule.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default = "star")]
    pub agent: String,
    /// `http`, `mcp`, or `*`.
    #[serde(default = "star")]
    pub kind: String,
    /// Upstream or MCP server name.
    #[serde(default = "star")]
    pub target: String,
    /// HTTP verbs, or JSON-RPC methods such as `tools/call`.
    #[serde(default = "star_vec")]
    pub methods: Vec<String>,
    /// URL paths, or for MCP the tool / resource name.
    #[serde(default = "doublestar_vec")]
    pub paths: Vec<String>,
    pub action: Action,
    /// When this rule stops applying. Absent means never.
    ///
    /// A grant with a deadline written into it is the one an operator can give
    /// out freely: "yes, for the next hour" is a different risk from "yes", and
    /// before this the file could only spell the second. Past the deadline the
    /// rule matches nothing and the request falls through to whatever is
    /// behind it — which, for a rule written in front of an `ask`, is the `ask`
    /// again. Expiry is checked against the clock on every request, so it
    /// survives a restart; nothing sweeps the file, so the rule stays visible
    /// as the record of a grant that was made and has run out.
    #[serde(default)]
    pub expires: Option<DateTime<Utc>>,
    /// When, each week, this rule applies: days, hours, and the zone those
    /// are read in. Absent means always.
    ///
    /// Outside its window the rule matches nothing — the same as past
    /// `expires` — so the request falls through to whatever is behind it.
    /// Parsed when the file loads, so a `25:00` or a misspelt zone is refused
    /// on the line it is written on rather than as a rule that never opens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<crate::schedule::Schedule>,
}

impl AclRuleConfig {
    pub fn expired_at(&self, now: DateTime<Utc>) -> bool {
        self.expires.is_some_and(|at| now >= at)
    }
}

fn star() -> String {
    "*".to_string()
}
fn star_vec() -> Vec<String> {
    vec!["*".to_string()]
}
fn doublestar_vec() -> Vec<String> {
    vec!["**".to_string()]
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AclDefault {
    pub action: Action,
}

impl Default for AclDefault {
    /// Deny. An IAP that fails open is not an IAP.
    fn default() -> Self {
        AclDefault {
            action: Action::Deny,
        }
    }
}

/// Settings given on the command line rather than in the file.
///
/// They outlive every edit to the policy file, which is the whole reason this
/// exists as a thing rather than as two lines in `main`: the file is re-read
/// under a running proxy now, and a reload that dropped `--listen` would move
/// the proxy off the address its agents are connected to — silently, on
/// somebody else's unrelated edit.
#[derive(Debug, Clone, Default)]
pub struct Overrides {
    pub listen: Option<String>,
    pub admin_listen: Option<String>,
    /// `--no-bell`. `Some(false)` only: the flag can turn the bell off, and
    /// the file is what turns it on, so an operator who set
    /// `approval_bell = true` after starting the proxy gets it without a
    /// restart while a run started with `--no-bell` stays quiet regardless.
    pub bell: Option<bool>,
}

impl Overrides {
    /// Whether the *listen addresses* were overridden. Named for what it is
    /// used for: re-validating a config whose sockets the file no longer
    /// describes. The bell moves nothing and binds nothing.
    pub fn any(&self) -> bool {
        self.listen.is_some() || self.admin_listen.is_some()
    }

    /// Put them back on top of a freshly loaded config.
    pub fn apply(&self, config: &mut Config) -> Result<()> {
        if let Some(spec) = &self.listen {
            config.server.override_listen(spec).context("--listen")?;
        }
        if let Some(spec) = &self.admin_listen {
            config
                .server
                .override_admin_listen(spec)
                .context("--admin-listen")?;
        }
        if let Some(bell) = self.bell {
            config.server.approval_bell = bell;
        }
        if self.any() {
            // The file was validated on load; the addresses it was validated
            // with are no longer the ones being bound.
            config
                .validate()
                .context("after applying the listen overrides")?;
        }
        Ok(())
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|error| {
            // Nothing here yet is the ordinary first-run state, and the answer
            // is one command rather than a hunt for the example file.
            if error.kind() == std::io::ErrorKind::NotFound {
                anyhow::anyhow!(
                    "no config at `{}` — run `agent-iap init` to write one",
                    path.display()
                )
            } else {
                anyhow::Error::new(error).context(format!("reading config `{}`", path.display()))
            }
        })?;
        let mut config: Config = toml::from_str(&text)
            .with_context(|| format!("parsing config `{}`", path.display()))?;
        // Before validation, so an error that names the audit log names the
        // file the proxy would actually have opened.
        config.audit.path = crate::paths::in_state_dir(&config.audit.path);
        config.validate()?;
        Ok(config)
    }

    /// Where the audit log lives, read from the policy file without validating
    /// the rest of it. Inspecting the log is how a proxy that will not start
    /// gets investigated, so a policy error elsewhere must not stand between an
    /// operator and the evidence.
    pub fn audit_path_of(config_path: &Path) -> Result<PathBuf> {
        #[derive(Deserialize, Default)]
        struct AuditSection {
            path: Option<PathBuf>,
        }
        #[derive(Deserialize, Default)]
        struct AuditOnly {
            #[serde(default)]
            audit: AuditSection,
        }

        let text = std::fs::read_to_string(config_path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                anyhow::anyhow!(
                    "no config at `{}` — run `agent-iap init` to write one, or name the audit log to read",
                    config_path.display()
                )
            } else {
                anyhow::Error::new(error)
                    .context(format!("reading config `{}`", config_path.display()))
            }
        })?;
        let parsed: AuditOnly = toml::from_str(&text)
            .with_context(|| format!("parsing config `{}`", config_path.display()))?;
        Ok(parsed
            .audit
            .path
            .map(|path| crate::paths::in_state_dir(&path))
            .unwrap_or_else(default_audit_path))
    }

    pub fn upstream(&self, name: &str) -> Option<&UpstreamConfig> {
        self.upstreams.iter().find(|u| u.name == name)
    }

    pub fn mcp_server(&self, name: &str) -> Option<&McpServerConfig> {
        self.mcp_servers.iter().find(|s| s.name == name)
    }

    pub fn agent(&self, id: &str) -> Option<&AgentConfig> {
        self.agents.iter().find(|a| a.id == id)
    }

    /// Every target that carries a `grant_ceiling`, by name.
    pub fn capped_targets(&self) -> impl Iterator<Item = (&str, &GrantCeiling)> {
        let upstreams = self.upstreams.iter().filter_map(|upstream| {
            Some((upstream.name.as_str(), upstream.grant_ceiling.as_ref()?))
        });
        let mcp_servers = self
            .mcp_servers
            .iter()
            .filter_map(|server| Some((server.name.as_str(), server.grant_ceiling.as_ref()?)));
        upstreams.chain(mcp_servers)
    }

    /// How long an `allow` for `agent` on `target` may last, if it is capped.
    pub fn grant_ceiling(&self, agent: &str, target: &str) -> Option<TimeDelta> {
        self.capped_targets()
            .find(|(name, _)| *name == target)?
            .1
            .ceiling_for(agent)
    }

    /// Refuse every `allow` rule that reaches a capped target for an agent
    /// held to its ceiling and would last longer than the ceiling from `now`.
    ///
    /// Measured from `now` rather than from when the rule was written, which
    /// the file does not record: a rule that fit when it was written only gets
    /// closer to its deadline, so it keeps fitting on every later load.
    pub fn check_grant_ceilings(&self, now: DateTime<Utc>) -> Result<()> {
        if self.acl_default.action == Action::Allow {
            if let Some((target, _)) = self.capped_targets().next() {
                bail!(
                    "acl_default allows forever, so it would outlast the grant_ceiling of target `{target}`; \
                     set acl_default to `ask` or `deny`"
                );
            }
        }
        let mut overruns = Vec::new();
        for (index, rule) in self.acl.iter().enumerate() {
            if rule.action != Action::Allow || rule.expired_at(now) {
                continue;
            }
            let label = match &rule.name {
                Some(name) => format!("acl[{index}] `{name}`"),
                None => format!("acl[{index}]"),
            };
            let agent_glob =
                crate::acl::plain_glob(&rule.agent).with_context(|| format!("{label}: agent"))?;
            let target_glob =
                crate::acl::plain_glob(&rule.target).with_context(|| format!("{label}: target"))?;
            for (target, ceiling) in self.capped_targets() {
                if !target_glob.is_match(target) {
                    continue;
                }
                for agent in &self.agents {
                    if !agent_glob.is_match(&agent.id) || ceiling.ceiling_for(&agent.id).is_none() {
                        continue;
                    }
                    let lasts = match rule.expires {
                        None => "with no expiry".to_string(),
                        Some(expires) => {
                            let remaining = (expires - now).num_seconds();
                            if u64::try_from(remaining).is_ok_and(|secs| secs <= ceiling.secs) {
                                continue;
                            }
                            format!("for another {remaining}s")
                        }
                    };
                    overruns.push(format!(
                        "  {label} allows `{}` on `{target}` {lasts}; the ceiling there is {}s",
                        agent.id, ceiling.secs
                    ));
                }
            }
        }
        if overruns.is_empty() {
            return Ok(());
        }
        bail!(
            "an allow rule outlasts a target's grant_ceiling:\n{}\n\
             give each rule an `expires` within the ceiling, narrow its `agent`, \
             or list the agent in the target's `uncapped_agents`",
            overruns.join("\n")
        )
    }

    /// Structural checks that would otherwise surface as a confusing runtime failure.
    pub fn validate(&self) -> Result<()> {
        if let Some(reference) = &self.server.admin_token {
            SecretRef::parse(reference).context("server.admin_token")?;
        }

        let lifetime = self.server.workload_identity.lifetime_secs;
        if !(MIN_WORKLOAD_LIFETIME_SECS..=MAX_WORKLOAD_LIFETIME_SECS).contains(&lifetime) {
            bail!(
                "server.workload_identity.lifetime_secs is {lifetime}; it must be between \
                 {MIN_WORKLOAD_LIFETIME_SECS} and {MAX_WORKLOAD_LIFETIME_SECS} seconds — \
                 shorter than a minute is clock skew, longer than an hour is not short-lived"
            );
        }

        // Whichever bound second would fail at startup, and which one that is
        // depends on ordering rather than on anything the operator wrote. Port
        // 0 is exempt: it asks the OS for any free port, so two of them are two
        // different sockets, not a collision.
        if self.server.listen.port() != 0 && self.server.admin_listen == Some(self.server.listen) {
            bail!(
                "the proxy and the control plane are both on {} — the control plane needs its own address",
                self.server.listen
            );
        }

        for (label, tls) in [
            ("server.tls", &self.server.tls),
            ("server.admin_tls", &self.server.admin_tls),
        ] {
            let Some(tls) = tls else { continue };
            SecretRef::parse(&tls.cert).with_context(|| format!("{label}.cert"))?;
            SecretRef::parse(&tls.key).with_context(|| format!("{label}.key"))?;
            if let Some(ca) = &tls.ca {
                SecretRef::parse(ca).with_context(|| format!("{label}.ca"))?;
            }
        }

        let mut seen = std::collections::HashSet::new();
        for agent in &self.agents {
            if !seen.insert(&agent.id) {
                bail!("duplicate agent id `{}`", agent.id);
            }
            match (&agent.token_sha256, &agent.token_ref) {
                (None, None) => bail!(
                    "agent `{}` has neither `token_sha256` nor `token_ref` — run `agent-iap gen-token`",
                    agent.id
                ),
                (Some(_), Some(_)) => bail!(
                    "agent `{}` sets both `token_sha256` and `token_ref`; pick one",
                    agent.id
                ),
                (Some(hash), None) => {
                    if hex::decode(hash).map(|b| b.len()) != Ok(32) {
                        bail!(
                            "agent `{}`: `token_sha256` must be 64 hex characters",
                            agent.id
                        );
                    }
                }
                (None, Some(reference)) => {
                    SecretRef::parse(reference)
                        .with_context(|| format!("agent `{}`: token_ref", agent.id))?;
                }
            }
        }

        let mut targets = std::collections::HashSet::new();
        for upstream in &self.upstreams {
            if !targets.insert(upstream.name.clone()) {
                bail!("duplicate upstream name `{}`", upstream.name);
            }
            url::Url::parse(&upstream.base_url)
                .with_context(|| format!("upstream `{}`: base_url", upstream.name))?;
            check_auth(&upstream.auth, &format!("upstream `{}`", upstream.name))?;
        }
        for server in &self.mcp_servers {
            if !targets.insert(server.name.clone()) {
                bail!(
                    "`{}` is used as both an upstream and an MCP server name; names share one namespace",
                    server.name
                );
            }
            match server.transport {
                McpTransportKind::Stdio => {
                    if server.command.is_none() {
                        bail!(
                            "mcp server `{}`: stdio transport needs `command`",
                            server.name
                        );
                    }
                    for (key, reference) in &server.env {
                        SecretRef::parse(reference).with_context(|| {
                            format!("mcp server `{}`: env `{}`", server.name, key)
                        })?;
                    }
                }
                McpTransportKind::Http => {
                    let url = server.url.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("mcp server `{}`: http transport needs `url`", server.name)
                    })?;
                    url::Url::parse(url)
                        .with_context(|| format!("mcp server `{}`: url", server.name))?;
                }
            }
            check_auth(&server.auth, &format!("mcp server `{}`", server.name))?;
        }

        for agent in &self.agents {
            for target in &agent.targets {
                if !targets.contains(target) {
                    bail!(
                        "agent `{}` lists target `{}`, which is not a configured upstream or MCP server",
                        agent.id,
                        target
                    );
                }
            }
        }

        for (target, ceiling) in self.capped_targets() {
            for agent in &ceiling.uncapped_agents {
                if self.agent(agent).is_none() {
                    bail!(
                        "target `{target}`: grant_ceiling.uncapped_agents names agent `{agent}`, which is not a configured agent"
                    );
                }
            }
        }

        self.check_op_accounts()?;

        for (index, rule) in self.acl.iter().enumerate() {
            let label = rule.name.clone().unwrap_or_else(|| format!("acl[{index}]"));
            if !matches!(rule.kind.as_str(), "http" | "mcp" | "*") {
                bail!(
                    "{label}: `kind` must be `http`, `mcp` or `*` (got `{}`)",
                    rule.kind
                );
            }
            if rule.methods.is_empty() || rule.paths.is_empty() {
                bail!("{label}: `methods` and `paths` must not be empty lists");
            }
        }

        self.check_grant_ceilings(Utc::now())?;

        Ok(())
    }

    /// Every secret reference in the file, with what holds it and the
    /// `op_account` that holder names — `None` for everything that cannot name
    /// one (the server's own credentials, agent tokens), which reads from
    /// `[secrets] op_account`.
    fn secret_sites(&self) -> Vec<(String, &str, Option<&str>)> {
        let mut sites = Vec::new();
        if let Some(reference) = &self.server.admin_token {
            sites.push(("server.admin_token".to_string(), reference.as_str(), None));
        }
        for (label, tls) in [
            ("server.tls", &self.server.tls),
            ("server.admin_tls", &self.server.admin_tls),
        ] {
            let Some(tls) = tls else { continue };
            sites.push((format!("{label}.cert"), tls.cert.as_str(), None));
            sites.push((format!("{label}.key"), tls.key.as_str(), None));
            if let Some(ca) = &tls.ca {
                sites.push((format!("{label}.ca"), ca.as_str(), None));
            }
        }
        for agent in &self.agents {
            if let Some(reference) = &agent.token_ref {
                sites.push((format!("agent `{}`", agent.id), reference.as_str(), None));
            }
        }
        for upstream in &self.upstreams {
            for reference in upstream.auth.secret_refs() {
                sites.push((
                    format!("upstream `{}`", upstream.name),
                    reference,
                    upstream.op_account.as_deref(),
                ));
            }
        }
        for server in &self.mcp_servers {
            for reference in server
                .auth
                .secret_refs()
                .into_iter()
                .chain(server.env.values().map(String::as_str))
            {
                sites.push((
                    format!("mcp server `{}`", server.name),
                    reference,
                    server.op_account.as_deref(),
                ));
            }
        }
        sites
    }

    /// Which 1Password account each `op://` reference in this file is read
    /// from. See `OpAccounts`.
    pub fn op_accounts(&self) -> OpAccounts {
        let mut accounts = OpAccounts::new(self.secrets.op_account.clone());
        for (_, reference, account) in self.secret_sites() {
            if let Some(account) = account {
                accounts.assign(reference, account);
            }
        }
        accounts
    }

    /// Every `op_account` names something, and no reference is read from one
    /// account for one service and another for the next.
    ///
    /// The second is refused rather than settled, because the resolver keeps
    /// one value per reference: the same `op://Private/GitHub/token` under two
    /// upstreams naming two accounts is two credentials spelled the same way,
    /// and whichever was read first would be served to both. `?account=` on
    /// the reference is the way to say which one each means.
    fn check_op_accounts(&self) -> Result<()> {
        let named = std::iter::once(("[secrets] op_account".to_string(), &self.secrets.op_account))
            .chain(self.upstreams.iter().map(|upstream| {
                (
                    format!("upstream `{}`: op_account", upstream.name),
                    &upstream.op_account,
                )
            }))
            .chain(self.mcp_servers.iter().map(|server| {
                (
                    format!("mcp server `{}`: op_account", server.name),
                    &server.op_account,
                )
            }));
        for (label, account) in named {
            if account
                .as_ref()
                .is_some_and(|account| account.trim().is_empty())
            {
                bail!(
                    "{label} is empty — name the 1Password account by its sign-in address \
                     (`my.1password.com`), account ID or user ID, or leave it out"
                );
            }
        }

        let default = self.secrets.op_account.as_deref().map(str::trim);
        let mut seen: HashMap<String, (String, Option<&str>)> = HashMap::new();
        for (owner, reference, account) in self.secret_sites() {
            match SecretRef::parse(reference) {
                Ok(SecretRef::OnePassword { account: None, .. }) => {}
                _ => continue,
            }
            let account = account.map(str::trim).or(default);
            let key = reference.trim().to_string();
            match seen.get(&key) {
                Some((first, was)) if *was != account => bail!(
                    "`{key}` is read from {} for {first} and from {} for {owner} — one \
                     reference is one credential; put `?account=` on the reference to say \
                     which account each one means",
                    describe_account(*was),
                    describe_account(account),
                ),
                Some(_) => {}
                None => {
                    seen.insert(key, (owner, account));
                }
            }
        }
        Ok(())
    }

    /// The references one upstream or MCP server needs, for an enrolment to
    /// prove before it leaves the entry in the file.
    pub fn service_secret_refs(&self, name: &str) -> Vec<String> {
        let holders = [format!("upstream `{name}`"), format!("mcp server `{name}`")];
        let mut refs: Vec<String> = self
            .secret_sites()
            .into_iter()
            .filter(|(holder, _, _)| holders.contains(holder))
            .map(|(_, reference, _)| reference.to_string())
            .collect();
        refs.sort();
        refs.dedup();
        refs
    }

    /// Every secret reference in the config, for `check` and startup preloading.
    pub fn secret_refs(&self) -> Vec<String> {
        let mut refs: Vec<String> = self
            .secret_sites()
            .into_iter()
            .map(|(_, reference, _)| reference.to_string())
            .collect();
        refs.sort();
        refs.dedup();
        refs
    }
}

/// Shortest assertion lifetime worth signing; below this, clock skew alone
/// makes the token endpoint reject it.
pub const MIN_ASSERTION_LIFETIME_SECS: u64 = 60;

/// Bounds on a workload token's lifetime. The ceiling is the point of the thing:
/// an identity that outlives the work it was minted for is an agent token again.
pub const MIN_WORKLOAD_LIFETIME_SECS: u64 = 60;
pub const MAX_WORKLOAD_LIFETIME_SECS: u64 = 3600;

fn describe_account(account: Option<&str>) -> String {
    match account {
        Some(account) => format!("1Password account `{account}`"),
        None => "the default 1Password account".to_string(),
    }
}

/// `access_key_id` as a reference, when it is one. A key id typed in the clear
/// never starts with a scheme, so the spelling is enough to tell the two
/// apart; `literal:` is not counted, and `check_auth` refuses it.
pub fn sigv4_key_id_ref(access_key_id: &str) -> Option<&str> {
    match SecretRef::parse(access_key_id) {
        Ok(SecretRef::Literal(_)) | Err(_) => None,
        Ok(_) => Some(access_key_id),
    }
}

fn check_auth(auth: &AuthConfig, label: &str) -> Result<()> {
    // The password half of `<token>:token` is a scheme constant, not a
    // credential — warning about it every startup trains the operator to
    // ignore the warning that does matter.
    let constant_basic_password = match auth {
        AuthConfig::Basic {
            username_secret: Some(_),
            secret,
            ..
        } => Some(secret.as_str()),
        _ => None,
    };
    for reference in auth.secret_refs() {
        if Some(reference) == constant_basic_password {
            SecretRef::parse(reference).with_context(|| format!("{label}: auth secret"))?;
            continue;
        }
        let parsed =
            SecretRef::parse(reference).with_context(|| format!("{label}: auth secret"))?;
        if parsed.is_inline() {
            tracing::warn!(
                "{label}: uses a `literal:` secret — fine for a demo, but move it to \
                 `op://`, `env:` or `file:` before this touches a real credential"
            );
        }
    }
    if let AuthConfig::Oauth2ClientCredentials {
        token_url,
        header,
        prefix,
        ..
    } = auth
    {
        url::Url::parse(token_url).with_context(|| format!("{label}: token_url"))?;
        // Checked here rather than on the first call, where a bad name is an
        // error on every request after a token was minted for nothing.
        if let Some(header) = header {
            header
                .parse::<http::HeaderName>()
                .map_err(|_| anyhow::anyhow!("{label}: `{header}` is not a valid header name"))?;
        }
        if prefix.is_some() && header.is_none() {
            bail!(
                "{label}: `prefix` only applies with `header` — without one the token goes \
                 out as `Authorization: Bearer <token>`"
            );
        }
    }

    if let AuthConfig::AwsSigv4 {
        access_key_id,
        region,
        service,
        ..
    } = auth
    {
        // Each of these goes into the signature verbatim, so a wrong one is a
        // `SignatureDoesNotMatch` on every call with nothing naming the field.
        // A reference is resolved first (`secret_fields` lists it), so what is
        // checked here is a key id typed in the clear.
        if access_key_id.trim().is_empty() {
            bail!("{label}: `access_key_id` is empty");
        }
        if let Ok(SecretRef::Literal(_)) = SecretRef::parse(access_key_id) {
            bail!(
                "{label}: `access_key_id` is not secret, so `literal:` buys nothing — write \
                 the key id itself, or a reference such as `op://vault/item/access key id`"
            );
        }
        if sigv4_key_id_ref(access_key_id).is_none() && access_key_id.contains("://") {
            bail!(
                "{label}: `access_key_id` is neither a key id nor a reference agent-iap \
                 knows — expected the id itself, or `op://`, `env:`, `file:` or `iap://`"
            );
        }
        if sigv4_key_id_ref(access_key_id).is_none() && access_key_id.trim() != access_key_id {
            bail!("{label}: `access_key_id` has leading or trailing whitespace");
        }
        for (field, value) in [("region", Some(region)), ("service", service.as_ref())] {
            let Some(value) = value else { continue };
            if value.is_empty()
                || !value
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            {
                bail!(
                    "{label}: `{field}` = {value:?} is not a signing {field} — lower case, \
                     digits and `-`, e.g. `us-east-1`, or `auto` for Cloudflare R2"
                );
            }
        }
    }

    if let AuthConfig::Basic {
        username,
        username_secret,
        ..
    } = auth
    {
        // Both would be two different user fields with no rule for which wins;
        // neither sends `:secret` and authenticates as nobody.
        match (username, username_secret) {
            (Some(_), Some(_)) => bail!(
                "{label}: set either `username` or `username_secret`, not both — \
                 `username_secret` is for APIs whose user field *is* the credential"
            ),
            (None, None) => bail!(
                "{label}: basic auth needs `username`, or `username_secret` for an API \
                 like Graylog that authenticates a token as `<token>:token`"
            ),
            _ => {}
        }
    }

    if let AuthConfig::ServiceAccountJwt {
        key_file,
        issuer,
        private_key,
        token_url,
        audience,
        ..
    } = auth
    {
        // Either a Google JSON key, or the pieces spelled out — never a mixture,
        // because then it is ambiguous which issuer or key actually applies.
        match (key_file, private_key) {
            (Some(_), Some(_)) => {
                bail!("{label}: set either `key_file` or `private_key`, not both")
            }
            (None, None) => bail!(
                "{label}: a service-account credential needs `key_file`                  (a Google JSON key) or `private_key` plus `issuer` and `token_url`"
            ),
            (Some(_), None) => {
                if issuer.is_some() {
                    bail!("{label}: `issuer` comes from the key file; remove it or use `private_key` instead");
                }
            }
            (None, Some(_)) => {
                if issuer.is_none() {
                    bail!("{label}: `private_key` also needs `issuer`");
                }
                if token_url.is_none() {
                    bail!("{label}: `private_key` also needs `token_url`");
                }
            }
        }
        if let AuthConfig::ServiceAccountJwt {
            lifetime_secs: Some(seconds),
            ..
        } = auth
        {
            // Clamping the ceiling was not enough: `0` produced `exp == iat` and
            // an assertion every provider rejects, discovered one 502 at a time.
            if *seconds < MIN_ASSERTION_LIFETIME_SECS {
                bail!(
                    "{label}: `lifetime_secs` must be at least {MIN_ASSERTION_LIFETIME_SECS}; \
                     it is clamped to one hour at the top"
                );
            }
        }

        for (field, value) in [("token_url", token_url), ("audience", audience)] {
            if let Some(value) = value {
                url::Url::parse(value).with_context(|| format!("{label}: {field}"))?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(non_snake_case)]
    use super::*;

    const MINIMAL: &str = r#"
[[agents]]
id = "claude"
token_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"

[[upstreams]]
name = "anthropic"
base_url = "https://api.anthropic.com"
auth = { type = "header", header = "x-api-key", secret = "env:ANTHROPIC_API_KEY" }

[[acl]]
agent = "claude"
target = "anthropic"
methods = ["POST"]
paths = ["/v1/messages"]
action = "allow"
"#;

    /// Where a minted token goes is checked when the file loads, not on the
    /// first call — by which point a token has been minted for nothing and
    /// every request fails the same way.
    #[test]
    fn a_minted_token_header_is_checked_where_it_is_typed() {
        let auth =
            |header: Option<&str>, prefix: Option<&str>| AuthConfig::Oauth2ClientCredentials {
                token_url: "https://acme.myshopify.com/admin/oauth/access_token".into(),
                client_id: "0a1b2c".into(),
                client_secret: "env:SHOPIFY_CLIENT_SECRET".into(),
                scope: None,
                audience: None,
                header: header.map(Into::into),
                prefix: prefix.map(Into::into),
            };
        check_auth(&auth(None, None), "upstream `x`").unwrap();
        check_auth(&auth(Some("x-shopify-access-token"), None), "upstream `x`").unwrap();
        let error = check_auth(&auth(Some("not a header"), None), "upstream `x`").unwrap_err();
        assert!(
            format!("{error:#}").contains("not a valid header name"),
            "{error:#}"
        );
        // A prefix with nowhere to go would be silently dropped.
        let error = check_auth(&auth(None, Some("Token ")), "upstream `x`").unwrap_err();
        assert!(
            format!("{error:#}").contains("only applies with `header`"),
            "{error:#}"
        );
    }

    fn server_on(listen: &str, admin: Option<&str>) -> ServerConfig {
        ServerConfig {
            listen: listen.parse().unwrap(),
            admin_listen: admin.map(|a| a.parse().unwrap()),
            ..Default::default()
        }
    }

    #[test]
    fn a_full_address_override_replaces_the_configured_one() {
        let mut server = server_on("127.0.0.1:8080", None);
        server.override_listen("0.0.0.0:9000").unwrap();
        assert_eq!(server.listen.to_string(), "0.0.0.0:9000");

        // IPv6, because a container often has nothing else.
        server.override_listen("[::]:9100").unwrap();
        assert_eq!(server.listen.to_string(), "[::]:9100");
    }

    #[test]
    fn a_bare_port_moves_the_port_and_never_the_interface() {
        // This is the security property of the shorthand: `--listen 9000` on a
        // loopback config must not become `0.0.0.0:9000` and put a process
        // holding live credentials on every interface.
        let mut server = server_on("127.0.0.1:8080", None);
        server.override_listen("9000").unwrap();
        assert_eq!(server.listen.to_string(), "127.0.0.1:9000");

        // And the converse: a deployment that already chose every interface
        // keeps it, so the shorthand is not quietly narrowing either.
        let mut server = server_on("0.0.0.0:8080", None);
        server.override_listen("9000").unwrap();
        assert_eq!(server.listen.to_string(), "0.0.0.0:9000");
    }

    #[test]
    fn the_control_plane_can_be_moved_or_switched_off() {
        let mut server = server_on("127.0.0.1:8080", Some("127.0.0.1:8081"));
        server.override_admin_listen("9001").unwrap();
        assert_eq!(
            server.admin_listen.map(|a| a.to_string()).as_deref(),
            Some("127.0.0.1:9001")
        );

        for spelling in ["off", "OFF", "none", "false"] {
            let mut server = server_on("127.0.0.1:8080", Some("127.0.0.1:8081"));
            server.override_admin_listen(spelling).unwrap();
            assert!(server.admin_listen.is_none(), "{spelling}");
        }
    }

    #[test]
    fn a_bare_port_for_a_disabled_control_plane_does_not_inherit_the_proxys_interface() {
        // The proxy may be on 0.0.0.0; the operator surface must not land there
        // just because the file had switched it off.
        let mut server = server_on("0.0.0.0:8080", None);
        server.override_admin_listen("9001").unwrap();
        assert_eq!(
            server.admin_listen.map(|a| a.to_string()).as_deref(),
            Some("127.0.0.1:9001")
        );
    }

    #[test]
    fn a_meaningless_address_is_rejected_rather_than_guessed() {
        let mut server = server_on("127.0.0.1:8080", None);
        for spec in ["", "localhost", "0.0.0.0:", "70000", "-1", "eighty"] {
            let error = server.override_listen(spec).unwrap_err().to_string();
            assert!(error.contains("is not an address"), "{spec}: {error}");
        }
        // Nothing was half-applied on the way to the error.
        assert_eq!(server.listen.to_string(), "127.0.0.1:8080");
    }

    #[test]
    fn the_proxy_and_the_control_plane_may_not_share_an_address() {
        let mut config: Config = toml::from_str(MINIMAL).unwrap();
        config.server.override_admin_listen("8080").unwrap();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("needs its own address"), "{error}");
    }

    #[test]
    fn port_zero_is_not_a_collision() {
        // `:0` asks the OS for any free port, so two of them are two different
        // sockets. The end-to-end suite binds both that way.
        let mut config: Config = toml::from_str(MINIMAL).unwrap();
        config.server.override_listen("127.0.0.1:0").unwrap();
        config.server.override_admin_listen("127.0.0.1:0").unwrap();
        config.validate().unwrap();
    }

    #[test]
    fn tls_is_absent_by_default_so_nothing_existing_changes() {
        let config: Config = toml::from_str(MINIMAL).unwrap();
        assert!(config.server.tls.is_none());
        assert!(config.server.admin_tls_material().is_none());
    }

    #[test]
    fn the_certificate_and_the_key_are_references_and_are_preloaded_like_any_other_secret() {
        let config: Config = toml::from_str(&format!(
            r#"{MINIMAL}
[server.tls]
cert = "file:/etc/agent-iap/fullchain.pem"
key = "op://Infra/agent-iap tls/private key"
"#
        ))
        .unwrap();
        config.validate().unwrap();

        // Startup resolves these alongside everything else, so a locked vault
        // fails the process instead of the first handshake.
        let refs = config.secret_refs();
        assert!(refs.contains(&"file:/etc/agent-iap/fullchain.pem".to_string()));
        assert!(refs.contains(&"op://Infra/agent-iap tls/private key".to_string()));
    }

    #[test]
    fn a_key_pasted_in_place_of_a_reference_is_rejected_without_being_echoed() {
        let config: Config = toml::from_str(&format!(
            r#"{MINIMAL}
[server.tls]
cert = "file:/etc/agent-iap/fullchain.pem"
key = "-----BEGIN PRIVATE KEY-----"
"#
        ))
        .unwrap();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("server.tls.key"), "{error}");
        assert!(!error.contains("BEGIN PRIVATE KEY"), "{error}");
    }

    #[test]
    fn the_control_plane_inherits_the_proxys_certificate_unless_given_its_own() {
        let inherited: Config = toml::from_str(&format!(
            r#"{MINIMAL}
[server.tls]
cert = "file:/c.pem"
key = "file:/k.pem"
"#
        ))
        .unwrap();
        assert_eq!(
            inherited.server.admin_tls_material(),
            inherited.server.tls.as_ref()
        );

        let separate: Config = toml::from_str(&format!(
            r#"{MINIMAL}
[server.tls]
cert = "file:/c.pem"
key = "file:/k.pem"

[server.admin_tls]
cert = "file:/admin.pem"
key = "file:/admin-key.pem"
"#
        ))
        .unwrap();
        separate.validate().unwrap();
        assert_eq!(
            separate
                .server
                .admin_tls_material()
                .map(|t| t.cert.as_str()),
            Some("file:/admin.pem")
        );
    }

    #[test]
    fn a_typo_in_the_tls_table_is_a_hard_error_rather_than_a_silent_downgrade() {
        let error = toml::from_str::<Config>(&format!(
            r#"{MINIMAL}
[server.tls]
cert = "file:/c.pem"
key = "file:/k.pem"
min_version = "1.0"
"#
        ))
        .unwrap_err()
        .to_string();
        assert!(error.contains("min_version"), "{error}");
    }

    #[test]
    fn a_ca_is_optional_and_is_preloaded_like_any_other_reference() {
        let without: Config = toml::from_str(&format!(
            r#"{MINIMAL}
[server.tls]
cert = "file:/c.pem"
key = "file:/k.pem"
"#
        ))
        .unwrap();
        without.validate().unwrap();
        assert_eq!(without.server.tls.as_ref().unwrap().ca, None);

        let with: Config = toml::from_str(&format!(
            r#"{MINIMAL}
[server.tls]
cert = "file:/c.pem"
key = "file:/k.pem"
ca = "file:/root_ca.crt"
"#
        ))
        .unwrap();
        with.validate().unwrap();
        // `check` resolves what it lists, so a CA missing from here would be a
        // reference nobody proves until the bridge needs it.
        assert!(with
            .secret_refs()
            .contains(&"file:/root_ca.crt".to_string()));
    }

    #[test]
    fn a_ca_that_is_not_a_reference_is_rejected_with_the_field_named() {
        let config: Config = toml::from_str(&format!(
            r#"{MINIMAL}
[server.tls]
cert = "file:/c.pem"
key = "file:/k.pem"
ca = "/root_ca.crt"
"#
        ))
        .unwrap();
        let error = format!("{:#}", config.validate().unwrap_err());
        assert!(error.contains("server.tls.ca"), "{error}");
    }

    #[test]
    fn minimal_config_round_trips_and_defaults_to_deny() {
        let config: Config = toml::from_str(MINIMAL).unwrap();
        config.validate().unwrap();
        assert_eq!(config.acl_default.action, Action::Deny);
        assert_eq!(config.server.listen.port(), 8080);
        assert!(
            !config.audit.log_bodies,
            "bodies must not be logged by default"
        );
        assert_eq!(config.secret_refs(), vec!["env:ANTHROPIC_API_KEY"]);
    }

    #[test]
    fn unknown_keys_are_rejected_so_a_typo_never_silently_widens_access() {
        let text = format!("{MINIMAL}\n[[acl]]\nagent = \"x\"\nactoin = \"allow\"\n");
        assert!(toml::from_str::<Config>(&text).is_err());
    }

    #[test]
    fn agent_without_a_token_is_rejected() {
        let text = "[[agents]]\nid = \"claude\"\n";
        let config: Config = toml::from_str(text).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("gen-token"), "{err}");
    }

    const CAPPED: &str = r#"
[[agents]]
id = "coding"
token_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"

[[agents]]
id = "ops"
token_sha256 = "1111111111111111111111111111111111111111111111111111111111111111"

[[upstreams]]
name = "gcp"
base_url = "https://compute.googleapis.com"
grant_ceiling = { secs = 300, uncapped_agents = ["ops"] }

[[upstreams]]
name = "github"
base_url = "https://api.github.com"

[[mcp_servers]]
name = "sentry"
transport = "http"
url = "https://mcp.sentry.dev/mcp"
grant_ceiling = { secs = 60 }
"#;

    fn capped_with(acl: &str) -> Config {
        toml::from_str(&format!("{CAPPED}\n{acl}")).unwrap()
    }

    fn ceiling_clock() -> DateTime<Utc> {
        "2026-12-08T12:00:00Z".parse().unwrap()
    }

    fn grant_ceiling_error(acl: &str) -> String {
        capped_with(acl)
            .check_grant_ceilings(ceiling_clock())
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn test_check_grant_ceilings__when_a_permanent_allow_reaches_a_capped_agent_on_a_capped_target__should_refuse_naming_the_rule(
    ) {
        assert_eq!(
            grant_ceiling_error(
                r#"
[[acl]]
name = "console-allow-coding-gcp"
agent = "coding"
target = "gcp"
methods = ["GET"]
action = "allow"
"#
            ),
            "an allow rule outlasts a target's grant_ceiling:\n  \
             acl[0] `console-allow-coding-gcp` allows `coding` on `gcp` with no expiry; the ceiling there is 300s\n\
             give each rule an `expires` within the ceiling, narrow its `agent`, or list the agent in the target's `uncapped_agents`"
        );
    }

    #[test]
    fn test_check_grant_ceilings__when_acl_default_allows_and_a_target_is_capped__should_refuse() {
        assert_eq!(
            grant_ceiling_error(
                r#"
[acl_default]
action = "allow"
"#
            ),
            "acl_default allows forever, so it would outlast the grant_ceiling of target `gcp`; \
             set acl_default to `ask` or `deny`"
        );
    }

    #[test]
    fn test_check_grant_ceilings__when_the_allow_expires_past_the_ceiling__should_refuse() {
        assert_eq!(
            grant_ceiling_error(
                r#"
[[acl]]
agent = "coding"
target = "gcp"
action = "allow"
expires = "2026-12-08T13:00:00Z"
"#
            ),
            "an allow rule outlasts a target's grant_ceiling:\n  \
             acl[0] allows `coding` on `gcp` for another 3600s; the ceiling there is 300s\n\
             give each rule an `expires` within the ceiling, narrow its `agent`, or list the agent in the target's `uncapped_agents`"
        );
    }

    #[test]
    fn test_check_grant_ceilings__when_the_allow_expires_within_the_ceiling__should_accept() {
        let config = capped_with(
            r#"
[[acl]]
agent = "coding"
target = "gcp"
action = "allow"
expires = "2026-12-08T12:05:00Z"
"#,
        );
        assert_eq!(config.check_grant_ceilings(ceiling_clock()).ok(), Some(()));
    }

    #[test]
    fn test_check_grant_ceilings__when_the_allow_has_already_expired__should_accept() {
        let config = capped_with(
            r#"
[[acl]]
agent = "coding"
target = "gcp"
action = "allow"
expires = "2026-11-01T00:00:00Z"
"#,
        );
        assert_eq!(config.check_grant_ceilings(ceiling_clock()).ok(), Some(()));
    }

    #[test]
    fn test_check_grant_ceilings__when_wildcard_rules_cover_capped_targets__should_refuse_each_capped_agent_and_target(
    ) {
        assert_eq!(
            grant_ceiling_error(
                r#"
[[acl]]
name = "everyone-reads-gcp"
agent = "*"
target = "gcp"
methods = ["GET"]
action = "allow"

[[acl]]
name = "coding-everywhere"
agent = "coding"
target = "*"
action = "allow"
"#
            ),
            "an allow rule outlasts a target's grant_ceiling:\n  \
             acl[0] `everyone-reads-gcp` allows `coding` on `gcp` with no expiry; the ceiling there is 300s\n  \
             acl[1] `coding-everywhere` allows `coding` on `gcp` with no expiry; the ceiling there is 300s\n  \
             acl[1] `coding-everywhere` allows `coding` on `sentry` with no expiry; the ceiling there is 60s\n\
             give each rule an `expires` within the ceiling, narrow its `agent`, or list the agent in the target's `uncapped_agents`"
        );
    }

    #[test]
    fn test_check_grant_ceilings__when_the_allow_is_on_an_uncapped_target_or_for_an_uncapped_agent__should_accept(
    ) {
        let config = capped_with(
            r#"
[[acl]]
agent = "coding"
target = "github"
action = "allow"

[[acl]]
agent = "ops"
target = "gcp"
action = "allow"
"#,
        );
        assert_eq!(config.check_grant_ceilings(ceiling_clock()).ok(), Some(()));
    }

    #[test]
    fn test_check_grant_ceilings__when_the_rule_asks_or_denies__should_accept() {
        let config = capped_with(
            r#"
[[acl]]
agent = "coding"
target = "gcp"
action = "deny"
methods = ["DELETE"]

[[acl]]
agent = "coding"
target = "gcp"
action = "ask"
"#,
        );
        assert_eq!(config.check_grant_ceilings(ceiling_clock()).ok(), Some(()));
    }

    #[test]
    fn test_validate__when_uncapped_agents_names_an_unknown_agent__should_refuse() {
        let mut config = capped_with("");
        config.upstreams[0].grant_ceiling = Some(GrantCeiling {
            secs: 300,
            uncapped_agents: vec!["opps".into()],
        });
        assert_eq!(
            config.validate().unwrap_err().to_string(),
            "target `gcp`: grant_ceiling.uncapped_agents names agent `opps`, which is not a configured agent"
        );
    }

    #[test]
    fn test_grant_ceiling__when_asked_about_capped_and_uncapped_pairs__should_answer_only_for_the_capped(
    ) {
        let config = capped_with("");
        assert_eq!(
            [
                config.grant_ceiling("coding", "gcp"),
                config.grant_ceiling("coding", "sentry"),
                config.grant_ceiling("ops", "sentry"),
                config.grant_ceiling("coding", "github"),
                config.grant_ceiling("ops", "gcp"),
                config.grant_ceiling("coding", "nowhere"),
            ],
            [
                Some(chrono::TimeDelta::seconds(300)),
                Some(chrono::TimeDelta::seconds(60)),
                Some(chrono::TimeDelta::seconds(60)),
                None,
                None,
                None,
            ]
        );
    }

    #[test]
    fn agent_target_must_exist() {
        let text = format!("{MINIMAL}\n");
        let mut config: Config = toml::from_str(&text).unwrap();
        config.agents[0].targets = vec!["typo".into()];
        assert!(config.validate().unwrap_err().to_string().contains("typo"));
    }

    /// The shipped example is documentation people copy, so it has to be real.
    ///
    /// The token placeholder is deliberately invalid — an unedited file must not
    /// start — so the test fills it in the way a reader would before checking
    /// the rest.
    #[test]
    fn the_example_config_parses_and_validates() {
        let text = include_str!("../iap.example.toml");
        assert!(
            text.contains("REPLACE_ME_WITH_THE_OUTPUT_OF_gen-token"),
            "the example must ship a placeholder that fails validation"
        );
        assert!(
            toml::from_str::<Config>(text).unwrap().validate().is_err(),
            "an unedited example must refuse to start"
        );

        let filled = text.replace(
            "REPLACE_ME_WITH_THE_OUTPUT_OF_gen-token",
            &crate::identity::token_hash("iap_example"),
        );
        let config: Config = toml::from_str(&filled).expect("iap.example.toml must parse");
        config.validate().expect("iap.example.toml must validate");

        assert!(
            config
                .upstreams
                .iter()
                .any(|u| matches!(u.auth, AuthConfig::ServiceAccountJwt { .. })),
            "the example should demonstrate a service account"
        );
        for reference in config.secret_refs() {
            SecretRef::parse(&reference).expect("every example secret reference must parse");
        }

        // Parsing is not the bar: every upstream the example grants an agent has
        // to be reachable under the example's own policy, or copying the file
        // produces a proxy that denies everything it advertises.
        let acl = crate::acl::Acl::compile(&config).unwrap();
        for agent in &config.agents {
            for target in &agent.targets {
                let reachable = config.upstreams.iter().any(|u| &u.name == target)
                    || config.mcp_servers.iter().any(|s| &s.name == target);
                assert!(reachable, "`{target}` is not a configured target");
                assert!(
                    acl.rules_mentioning(target) > 0,
                    "the example grants `{}` access to `{target}` but no ACL rule ever names it",
                    agent.id
                );
            }
        }
    }

    #[test]
    fn a_service_account_needs_exactly_one_source_of_key_material() {
        let base = r#"
[[upstreams]]
name = "gcs"
base_url = "https://storage.googleapis.com"
[upstreams.auth]
type = "service_account_jwt"
"#;
        let both = format!(
            "{base}key_file = \"env:SA\"\nprivate_key = \"env:PEM\"\nissuer = \"a@b\"\ntoken_url = \"https://x/token\"\n"
        );
        assert!(toml::from_str::<Config>(&both)
            .unwrap()
            .validate()
            .unwrap_err()
            .to_string()
            .contains("not both"));

        assert!(toml::from_str::<Config>(base)
            .unwrap()
            .validate()
            .unwrap_err()
            .to_string()
            .contains("needs `key_file`"));

        let no_issuer =
            format!("{base}private_key = \"env:PEM\"\ntoken_url = \"https://x/token\"\n");
        assert!(toml::from_str::<Config>(&no_issuer)
            .unwrap()
            .validate()
            .unwrap_err()
            .to_string()
            .contains("needs `issuer`"));

        let no_token_url = format!("{base}private_key = \"env:PEM\"\nissuer = \"a@b\"\n");
        assert!(toml::from_str::<Config>(&no_token_url)
            .unwrap()
            .validate()
            .unwrap_err()
            .to_string()
            .contains("needs `token_url`"));

        let key_file_only = format!("{base}key_file = \"env:SA\"\n");
        let config = toml::from_str::<Config>(&key_file_only).unwrap();
        config
            .validate()
            .expect("a bare key_file is the Google case");
        assert_eq!(config.secret_refs(), vec!["env:SA"]);
        assert!(config.upstreams[0].auth.mints_tokens());
    }

    /// Every one of these goes into the signature verbatim, so getting one
    /// wrong is a `SignatureDoesNotMatch` on every call naming no field.
    #[test]
    fn a_sigv4_credential_is_checked_where_it_is_typed() {
        let with = |fields: &str| {
            toml::from_str::<Config>(&format!(
                "[[upstreams]]\nname = \"r2\"\nbase_url = \"https://a.r2.cloudflarestorage.com\"\n\
                 [upstreams.auth]\ntype = \"aws_sigv4\"\nsecret = \"env:R2\"\n{fields}"
            ))
            .unwrap()
            .validate()
        };
        with("access_key_id = \"AKID\"\nregion = \"auto\"\n").expect("the R2 shape");

        // A reference is resolved like `secret`, and listed beside it.
        with("access_key_id = \"op://Vault/R2 token/access key id\"\nregion = \"auto\"\n")
            .expect("a key id kept in 1Password");
        let config = toml::from_str::<Config>(
            "[[upstreams]]\nname = \"r2\"\nbase_url = \"https://a.r2.cloudflarestorage.com\"\n\
             auth = { type = \"aws_sigv4\", access_key_id = \"op://Vault/R2/id\", secret = \"env:R2\", region = \"auto\" }\n",
        )
        .unwrap();
        assert_eq!(config.secret_refs(), vec!["env:R2", "op://Vault/R2/id"]);
        let error = with("access_key_id = \"literal:AKID\"\nregion = \"auto\"\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("`literal:`"), "{error}");
        let error = with("access_key_id = \"https://AKID\"\nregion = \"auto\"\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("neither a key id"), "{error}");

        let error = with("access_key_id = \"AKID\"\nregion = \"EU West 1\"\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("`region`"), "{error}");

        let error = with("access_key_id = \"AKID\"\nregion = \"auto\"\nservice = \"\"\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("`service`"), "{error}");

        let config = toml::from_str::<Config>(
            "[[upstreams]]\nname = \"s3\"\nbase_url = \"https://s3.amazonaws.com\"\n\
             auth = { type = \"aws_sigv4\", access_key_id = \"AKID\", secret = \"env:S3\", region = \"us-east-1\" }\n",
        )
        .unwrap();
        assert_eq!(config.secret_refs(), vec!["env:S3"]);
        assert_eq!(
            config.upstreams[0].auth.describe(),
            "aws_sigv4 s3/us-east-1"
        );
        assert!(!config.upstreams[0].auth.mints_tokens());
    }

    #[test]
    fn the_audit_path_is_read_from_the_policy_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("iap.toml");

        std::fs::write(
            &path,
            format!("{MINIMAL}\n[audit]\npath = \"logs/iap.jsonl\"\n"),
        )
        .unwrap();
        // Relative, so it is anchored to the state directory rather than to
        // wherever the reader happened to run `audit tail` from.
        assert_eq!(
            Config::audit_path_of(&path).unwrap(),
            crate::paths::in_state_dir(Path::new("logs/iap.jsonl"))
        );

        // No `[audit]` section is the same log the proxy would write.
        std::fs::write(&path, MINIMAL).unwrap();
        assert_eq!(Config::audit_path_of(&path).unwrap(), default_audit_path());
    }

    #[test]
    fn the_audit_path_survives_a_policy_the_proxy_would_reject() {
        // Reading the log is how a proxy that will not start gets investigated,
        // so an unrelated policy error must not hide where the evidence is.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("iap.toml");
        let broken = format!(
            "{MINIMAL}\n[audit]\npath = \"logs/iap.jsonl\"\n             [server.workload_identity]\nlifetime_secs = 1\n"
        );
        std::fs::write(&path, &broken).unwrap();

        assert!(Config::load(&path).is_err(), "the policy is invalid");
        assert_eq!(
            Config::audit_path_of(&path).unwrap(),
            crate::paths::in_state_dir(Path::new("logs/iap.jsonl"))
        );
    }

    #[test]
    fn a_missing_policy_file_says_so_rather_than_guessing_a_log() {
        let dir = tempfile::tempdir().unwrap();
        let error = Config::audit_path_of(&dir.path().join("absent.toml"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("no config at"), "{error}");
    }

    #[test]
    fn upstream_and_mcp_names_share_one_namespace() {
        let text =
            format!("{MINIMAL}\n[[mcp_servers]]\nname = \"anthropic\"\ncommand = \"true\"\n");
        let config: Config = toml::from_str(&text).unwrap();
        assert!(config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("one namespace"));
    }

    /// Two `op://` services, one of them reading from a second 1Password
    /// account, in the shape the report asked for.
    fn two_accounts(extra: &str) -> Config {
        toml::from_str(&format!(
            "{MINIMAL}\n\
             [[upstreams]]\nname = \"company\"\nbase_url = \"https://api.example.com\"\n\
             auth = {{ type = \"bearer\", secret = \"op://Work/API/token\" }}\n\
             [[upstreams]]\nname = \"github-public\"\nbase_url = \"https://api.github.com\"\n\
             op_account = \"my.1password.com\"\n\
             auth = {{ type = \"bearer\", secret = \"op://Private/GitHub classic/token\" }}\n\
             [[upstreams]]\nname = \"pinned\"\nbase_url = \"https://pinned.example.com\"\n\
             op_account = \"my.1password.com\"\n\
             auth = {{ type = \"bearer\", secret = \"op://Ops/Pinned/token?account=ops.1password.com\" }}\n\
             {extra}"
        ))
        .unwrap()
    }

    #[test]
    fn the_account_a_reference_is_read_from_is_the_most_precise_one_named() {
        let unset = two_accounts("");
        unset.validate().unwrap();
        let accounts = unset.op_accounts();
        // Nothing named anywhere is today's behaviour: no `--account` at all.
        assert_eq!(accounts.account_for("op://Work/API/token"), None);
        // The upstream's `op_account`.
        assert_eq!(
            accounts
                .account_for("op://Private/GitHub classic/token")
                .as_deref(),
            Some("my.1password.com")
        );
        // The reference's own `?account=`, over the upstream's.
        assert_eq!(
            accounts
                .account_for("op://Ops/Pinned/token?account=ops.1password.com")
                .as_deref(),
            Some("ops.1password.com")
        );
        // Never anything for a reference 1Password does not read.
        assert_eq!(accounts.account_for("env:ANTHROPIC_API_KEY"), None);

        let global = two_accounts("[secrets]\nop_account = \"example.1password.com\"\n");
        global.validate().unwrap();
        let accounts = global.op_accounts();
        assert_eq!(
            accounts.account_for("op://Work/API/token").as_deref(),
            Some("example.1password.com")
        );
        assert_eq!(
            accounts
                .account_for("op://Private/GitHub classic/token")
                .as_deref(),
            Some("my.1password.com"),
            "the upstream's account is more precise than the file's"
        );
    }

    #[test]
    fn one_reference_read_from_two_accounts_is_refused_where_it_is_written() {
        // The same spelling under a service that names another account is two
        // credentials the resolver would serve as one.
        let config = two_accounts(
            "[[upstreams]]\nname = \"github-again\"\nbase_url = \"https://uploads.github.com\"\n\
             auth = { type = \"bearer\", secret = \"op://Private/GitHub classic/token\" }\n",
        );
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("op://Private/GitHub classic/token"),
            "{error}"
        );
        assert!(error.contains("`my.1password.com`"), "{error}");
        assert!(error.contains("the default 1Password account"), "{error}");
        assert!(error.contains("?account="), "and how to say which: {error}");
    }

    #[test]
    fn an_empty_op_account_is_refused_rather_than_read_as_the_default() {
        let error = two_accounts("[secrets]\nop_account = \" \"\n")
            .validate()
            .unwrap_err()
            .to_string();
        assert!(error.contains("[secrets] op_account is empty"), "{error}");
    }

    #[test]
    fn an_unparseable_account_query_is_refused_at_load() {
        let config: Config = toml::from_str(&format!(
            "{MINIMAL}\n[[upstreams]]\nname = \"bad\"\nbase_url = \"https://api.example.com\"\n\
             auth = {{ type = \"bearer\", secret = \"op://Work/API/token?account=\" }}\n"
        ))
        .unwrap();
        let error = format!("{:#}", config.validate().unwrap_err());
        assert!(error.contains("no account after it"), "{error}");
    }
}
