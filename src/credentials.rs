//! Credential injection.
//!
//! This is where the real key enters the request — on the way *out* of the proxy,
//! after the ACL has already said yes, and never anywhere the agent can observe.

use anyhow::{bail, Context, Result};
use base64::Engine;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::audit::{AuditLog, AuditRecord};
use crate::config::AuthConfig;
use crate::secrets::{display_ref, Secret, SecretResolver};
use crate::service_account::{ServiceAccount, JWT_BEARER_GRANT};

/// Refresh a minted token this long before it actually expires.
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(60);

/// Assume this lifetime when a provider returns a token without `expires_in`.
///
/// Deliberately short. Guessing an hour and being wrong means an hour of 401s;
/// guessing five minutes and being wrong costs one extra token request.
const DEFAULT_TOKEN_LIFETIME: Duration = Duration::from_secs(300);

/// Ignore any `expires_in` beyond this. A provider claiming a year either means
/// something else by it or is broken, and `Instant + Duration` panics on overflow.
const MAX_TOKEN_LIFETIME: Duration = Duration::from_secs(24 * 3600);

pub struct CredentialInjector {
    resolver: Arc<SecretResolver>,
    http: reqwest::Client,
    token_cache: Mutex<HashMap<String, (Secret, Instant)>>,
    /// One in-flight token request per target, so a burst of requests on a cold
    /// cache mints one token rather than one each.
    token_gates: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Service-account keys, parsed once at startup.
    service_accounts: Mutex<HashMap<String, Arc<ServiceAccount>>>,
    /// Minting a token is a security event in its own right; when the injector
    /// has a log, every mint is recorded (never the token).
    audit: Option<Arc<AuditLog>>,
}

impl CredentialInjector {
    pub fn new(
        resolver: Arc<SecretResolver>,
        http: reqwest::Client,
        audit: Option<Arc<AuditLog>>,
    ) -> Self {
        CredentialInjector {
            resolver,
            http,
            token_cache: Mutex::new(HashMap::new()),
            token_gates: Mutex::new(HashMap::new()),
            service_accounts: Mutex::new(HashMap::new()),
            audit,
        }
    }

    /// Parse a target's service-account key now, so a malformed key or a locked
    /// vault stops startup instead of surfacing as a 502 on the first request.
    pub fn warm(&self, target: &str, auth: &AuthConfig) -> Result<()> {
        if matches!(auth, AuthConfig::ServiceAccountJwt { .. }) {
            self.service_account(target, auth)?;
        }
        Ok(())
    }

    /// Mutate an outbound request so it carries the upstream's real credential.
    pub async fn apply(
        &self,
        target: &str,
        auth: &AuthConfig,
        request: &mut reqwest::Request,
    ) -> Result<()> {
        self.renew_due_references(auth).await;
        match auth {
            AuthConfig::None => {}
            AuthConfig::Bearer { secret } => {
                let value = self.resolve(secret)?;
                set_header(
                    request,
                    "authorization",
                    &format!("Bearer {}", value.expose()),
                )?;
            }
            AuthConfig::Header {
                header,
                secret,
                prefix,
            } => {
                let value = self.resolve(secret)?;
                let rendered = match prefix {
                    Some(prefix) => format!("{prefix}{}", value.expose()),
                    None => value.expose().to_string(),
                };
                set_header(request, header, &rendered)?;
            }
            AuthConfig::Basic {
                username,
                username_secret,
                secret,
            } => {
                // `username_secret` resolves like any other reference, so the
                // user field can be the credential without the policy file
                // holding it. `validate()` has already rejected both-or-neither.
                let user = match (username, username_secret) {
                    (Some(username), _) => username.clone(),
                    (None, Some(reference)) => self.resolve(reference)?.expose().to_string(),
                    (None, None) => String::new(),
                };
                let value = self.resolve(secret)?;
                let encoded = base64::engine::general_purpose::STANDARD
                    .encode(format!("{user}:{}", value.expose()));
                set_header(request, "authorization", &format!("Basic {encoded}"))?;
            }
            AuthConfig::Query { param, secret } => {
                let value = self.resolve(secret)?;
                request
                    .url_mut()
                    .query_pairs_mut()
                    .append_pair(param, value.expose());
            }
            AuthConfig::AwsSigv4 {
                access_key_id,
                secret,
                region,
                service,
            } => {
                // Last, by construction: the signature covers the headers and
                // the body, so nothing may touch the request after this.
                // The key id is resolved like the secret when it is a
                // reference, so a key rotated in 1Password moves as a pair.
                let key_id = match crate::config::sigv4_key_id_ref(access_key_id) {
                    Some(reference) => self.resolve(reference)?.expose().trim().to_string(),
                    None => access_key_id.clone(),
                };
                let value = self.resolve(secret)?;
                crate::sigv4::sign(
                    request,
                    &key_id,
                    value.expose(),
                    region,
                    service.as_deref().unwrap_or(crate::sigv4::S3),
                    chrono::Utc::now(),
                )?;
            }
            AuthConfig::Oauth2ClientCredentials {
                header: Some(header),
                prefix,
                ..
            } => {
                let token = self.minted_token(target, auth).await?;
                let rendered = format!("{}{}", prefix.as_deref().unwrap_or(""), token.expose());
                set_header(request, header, &rendered)?;
            }
            AuthConfig::Oauth2ClientCredentials { .. } | AuthConfig::ServiceAccountJwt { .. } => {
                let token = self.minted_token(target, auth).await?;
                set_header(
                    request,
                    "authorization",
                    &format!("Bearer {}", token.expose()),
                )?;
            }
        }
        Ok(())
    }

    /// Resolve every `env`/`file`/`op://` reference an MCP child process needs.
    ///
    /// One pass over the lot rather than one call each, because this runs in
    /// the *bridge* — a process the agent starts fresh for every MCP session,
    /// holding a cache that is empty every time. A server naming three `op://`
    /// variables was three `op` processes, and on a desktop 1Password three
    /// authorization dialogues, every time the agent opened the server. One
    /// pass makes it one (SIRI-205).
    pub fn resolve_env(
        &self,
        env: &std::collections::BTreeMap<String, String>,
    ) -> Result<Vec<(String, Secret)>> {
        let references: Vec<String> = env.values().cloned().collect();
        // The answers land in the resolver's cache; what comes back is only
        // whether each one got there, and the first failure names its variable.
        for ((key, reference), answer) in env.iter().zip(self.resolver.resolve_all(&references)) {
            if let Err(error) = answer {
                bail!(
                    "resolving env `{key}` ({}): {error}",
                    display_ref(reference)
                );
            }
        }
        env.iter()
            .map(|(key, reference)| {
                let secret = self
                    .resolve(reference)
                    .with_context(|| format!("resolving env `{key}`"))?;
                Ok((key.clone(), secret))
            })
            .collect()
    }

    fn resolve(&self, reference: &str) -> Result<Secret> {
        self.resolver.resolve(reference)
    }

    /// A short-lived token the proxy mints itself, cached until it is nearly due
    /// to expire. Both minting schemes share this path.
    async fn minted_token(&self, target: &str, auth: &AuthConfig) -> Result<Secret> {
        if let Some(token) = self.cached_token(target) {
            return Ok(token);
        }

        // Serialise per target. Whoever gets here first mints; the rest wait and
        // then find the fresh token in the cache.
        let gate = self.gate(target);
        let _held = gate.lock().await;
        if let Some(token) = self.cached_token(target) {
            return Ok(token);
        }

        let (token, lifetime, detail) = match auth {
            AuthConfig::Oauth2ClientCredentials { .. } => {
                self.fetch_client_credentials(target, auth).await?
            }
            AuthConfig::ServiceAccountJwt { .. } => {
                self.fetch_service_account_token(target, auth).await?
            }
            _ => unreachable!("minted_token is only called for token-minting schemes"),
        };
        let token_url = detail
            .get("token_url")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();

        self.token_cache
            .lock()
            .insert(target.to_string(), (token.clone(), usable_until(lifetime)));

        if let Some(audit) = &self.audit {
            let mut record = AuditRecord::new("credential", "token_minted");
            record.agent = "<proxy>".into();
            record.target = target.to_string();
            record.method = "POST".into();
            record.path = token_url;
            record.detail = Some(detail);

            if let Err(error) = audit.write(record) {
                // Drop it again rather than let an unrecorded credential circulate.
                self.token_cache.lock().remove(target);
                return Err(error).with_context(|| {
                    format!("minted a token for `{target}` but could not record it")
                });
            }
        }

        Ok(token)
    }

    /// What an upstream's answer says about the credential it was sent.
    ///
    /// Both data planes ask this, so the proxy and the MCP gateway cannot come
    /// to different conclusions about the same status code.
    ///
    /// Only `401` is the upstream rejecting the *credential*. `403` is the
    /// upstream accepting it and refusing the *caller* — a service account with
    /// no binding to the GA4 property being asked about, an API not enabled on
    /// the project, a quota. Minting again from the same key with the same
    /// scopes returns the same grant, so discarding the cached token cannot
    /// change that answer; it only buys a round trip to the provider before
    /// every subsequent call. `verify` has always drawn this line — a `403`
    /// there reads "the credential is accepted but not entitled here" — and
    /// this is the same line, in the path that carries live traffic.
    pub fn note_upstream_status(&self, target: &str, status: http::StatusCode, auth: &AuthConfig) {
        if status != http::StatusCode::UNAUTHORIZED {
            return;
        }
        if auth.mints_tokens() {
            self.invalidate(target);
        }
        for (_, reference) in auth.secret_fields() {
            self.resolver.expire_rejected(reference);
        }
    }

    /// Run any due `exec:` command this scheme reads, off the async runtime,
    /// so the synchronous resolves in `apply` are answered from the cache
    /// rather than blocking a worker on `gcloud`.
    async fn renew_due_references(&self, auth: &AuthConfig) {
        for (_, reference) in auth.secret_fields() {
            if !self.resolver.is_due(reference) {
                continue;
            }
            let resolver = Arc::clone(&self.resolver);
            let reference = reference.to_string();
            // A due reference is cached, so `resolve` answers with the last
            // good value when the command fails; it has already logged why.
            tokio::task::spawn_blocking(move || resolver.resolve(&reference).map(|_| ()))
                .await
                .ok();
        }
    }

    /// Drop a target's cached token — used when an upstream rejects it, so the
    /// next request mints a fresh one instead of replaying the failure.
    pub fn invalidate(&self, target: &str) {
        if self.token_cache.lock().remove(target).is_some() {
            tracing::info!(target, "discarded a minted token the upstream rejected");
        }
    }

    /// Forget everything this process is holding for one target: the token it
    /// minted, and the service-account key it parsed.
    ///
    /// For the target whose credential *changed* while keeping its name — the
    /// half `retain_targets` cannot see. A token minted from the old client
    /// secret, or a key parsed from the old `key_file`, outlives the grant that
    /// justified it, and the name it is cached under says nothing about that.
    pub fn forget(&self, target: &str) {
        if self.token_cache.lock().remove(target).is_some() {
            tracing::info!(target, "dropped a minted token; its credential changed");
        }
        self.service_accounts.lock().remove(target);
    }

    /// Drop the minted tokens and parsed keys of every target not in `keep`.
    ///
    /// A reload's tidying-up, for the targets that left the policy file. What
    /// this process holds for them is a credential nothing in the file grants
    /// any more — and a name that comes back later must not come back holding
    /// what the last thing to wear it was given.
    pub fn retain_targets<'a>(&self, keep: impl Iterator<Item = &'a str>) {
        let keep: std::collections::HashSet<&str> = keep.collect();
        self.token_cache.lock().retain(|target, _| {
            let kept = keep.contains(target.as_str());
            if !kept {
                tracing::info!(target, "dropped a minted token; its target is gone");
            }
            kept
        });
        self.service_accounts
            .lock()
            .retain(|target, _| keep.contains(target.as_str()));
    }

    /// Plant a minted token, and read one back. For the tests about what a
    /// policy change is allowed to leave behind: minting one for real needs a
    /// token endpoint to talk to.
    #[cfg(test)]
    pub fn remember(&self, target: &str, token: &str) {
        self.token_cache.lock().insert(
            target.to_string(),
            (
                Secret::new(token.to_string()),
                Instant::now() + Duration::from_secs(3600),
            ),
        );
    }

    #[cfg(test)]
    pub fn holds(&self, target: &str) -> Option<String> {
        self.cached_token(target)
            .map(|token| token.expose().to_string())
    }

    fn cached_token(&self, target: &str) -> Option<Secret> {
        let cache = self.token_cache.lock();
        let (token, expires_at) = cache.get(target)?;
        (Instant::now() < *expires_at).then(|| token.clone())
    }

    fn gate(&self, target: &str) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(
            self.token_gates
                .lock()
                .entry(target.to_string())
                .or_default(),
        )
    }

    /// Load (and remember) a target's service-account key.
    fn service_account(&self, target: &str, auth: &AuthConfig) -> Result<Arc<ServiceAccount>> {
        if let Some(account) = self.service_accounts.lock().get(target) {
            return Ok(Arc::clone(account));
        }
        let account = Arc::new(
            ServiceAccount::load(auth, &self.resolver)
                .with_context(|| format!("loading the service-account key for `{target}`"))?,
        );
        self.service_accounts
            .lock()
            .insert(target.to_string(), Arc::clone(&account));
        Ok(account)
    }

    async fn fetch_client_credentials(
        &self,
        target: &str,
        auth: &AuthConfig,
    ) -> Result<(Secret, Duration, serde_json::Value)> {
        let AuthConfig::Oauth2ClientCredentials {
            token_url,
            client_id,
            client_secret,
            scope,
            audience,
            ..
        } = auth
        else {
            unreachable!("only called for the client-credentials scheme");
        };

        let secret = self.resolve(client_secret)?;
        let mut form = vec![
            ("grant_type", "client_credentials".to_string()),
            ("client_id", client_id.clone()),
            ("client_secret", secret.expose().to_string()),
        ];
        if let Some(scope) = scope {
            form.push(("scope", scope.clone()));
        }
        if let Some(audience) = audience {
            form.push(("audience", audience.clone()));
        }

        let (token, lifetime) = self.exchange(target, token_url, &form).await?;
        Ok((
            token,
            lifetime,
            serde_json::json!({
                "scheme": "oauth2_client_credentials",
                "token_url": token_url,
                "client_id": client_id,
                "expires_in_secs": lifetime.as_secs(),
            }),
        ))
    }

    /// Sign an assertion with the service-account key and trade it for a token.
    async fn fetch_service_account_token(
        &self,
        target: &str,
        auth: &AuthConfig,
    ) -> Result<(Secret, Duration, serde_json::Value)> {
        let account = self.service_account(target, auth)?;
        let assertion = account
            .assertion()
            .with_context(|| format!("signing a service-account assertion for `{target}`"))?;

        let form = vec![
            ("grant_type", JWT_BEARER_GRANT.to_string()),
            ("assertion", assertion),
        ];

        let (token, lifetime) = self.exchange(target, account.token_url(), &form).await?;
        Ok((
            token,
            lifetime,
            serde_json::json!({
                "scheme": "service_account_jwt",
                "token_url": account.token_url(),
                "issuer": account.issuer(),
                "subject": account.subject(),
                "scopes": account.scopes(),
                "assertion_lifetime_secs": account.lifetime().as_secs(),
                "expires_in_secs": lifetime.as_secs(),
            }),
        ))
    }

    /// POST a token request and read the access token out of the response.
    async fn exchange(
        &self,
        target: &str,
        token_url: &str,
        form: &[(&str, String)],
    ) -> Result<(Secret, Duration)> {
        let response = self
            .http
            .post(token_url)
            .form(form)
            .send()
            .await
            .with_context(|| format!("requesting a token for `{target}`"))?;

        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        if !status.is_success() {
            // A failed token request can echo the credential back in its body,
            // and providers put useful-but-sensitive detail in `error_description`.
            anyhow::bail!("token request for `{target}` failed with {status}");
        }

        #[derive(serde::Deserialize)]
        struct TokenResponse {
            access_token: String,
            #[serde(default)]
            expires_in: Option<u64>,
        }
        let parsed: TokenResponse = serde_json::from_str(&body)
            .with_context(|| format!("parsing the token response for `{target}`"))?;

        let lifetime = parsed
            .expires_in
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_TOKEN_LIFETIME)
            .min(MAX_TOKEN_LIFETIME);
        Ok((Secret::new(parsed.access_token), lifetime))
    }
}

/// When a freshly minted token stops being safe to reuse.
///
/// Normally that is a minute before it expires. For a token that lives a minute
/// or less, subtracting a whole minute would mean never caching it at all — one
/// signature and one round trip per proxied request — so short tokens keep half
/// their life instead.
fn usable_until(lifetime: Duration) -> Instant {
    let margin = TOKEN_REFRESH_MARGIN.min(lifetime / 2);
    Instant::now() + lifetime.saturating_sub(margin)
}

fn set_header(request: &mut reqwest::Request, name: &str, value: &str) -> Result<()> {
    let name: http::HeaderName = name
        .parse()
        .with_context(|| format!("`{name}` is not a valid header name"))?;
    let mut header: http::HeaderValue = value
        .parse()
        .with_context(|| format!("the credential for `{name}` is not a valid header value"))?;
    header.set_sensitive(true);
    request.headers_mut().insert(name, header);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn injector() -> CredentialInjector {
        let resolver = Arc::new(SecretResolver::new("op"));
        resolver.preset("literal:sk-real", Secret::new("sk-real".into()));
        CredentialInjector::new(resolver, crate::http_client(), None)
    }

    /// The bridge's own fan-out, which was the worst of them.
    ///
    /// `agent-iap mcp` is started fresh by the agent for every session, with a
    /// cache that is empty every time, and it resolved the child's environment
    /// one variable at a time — so a server naming three `op://` variables was
    /// three `op` processes and three authorization dialogues, per session, all
    /// day (SIRI-205).
    #[cfg(unix)]
    #[test]
    fn a_servers_environment_is_one_trip_to_the_vault_rather_than_one_each() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let op = dir.path().join("op");
        let calls = dir.path().join("op-calls");
        std::fs::write(
            &op,
            format!(
                "#!/bin/sh\n\
                 echo \"$1\" >> {}\n\
                 case \"$1\" in\n\
                 read) printf 'value-for-%s' \"$3\" ;;\n\
                 inject) sed -E 's/\\{{\\{{ ([^}}]*) \\}}\\}}/value-for-\\1/g' ;;\n\
                 *) exit 2 ;;\n\
                 esac\n",
                calls.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&op, std::fs::Permissions::from_mode(0o755)).unwrap();

        let injector = CredentialInjector::new(
            Arc::new(SecretResolver::new(op.to_str().unwrap())),
            crate::http_client(),
            None,
        );
        let env: std::collections::BTreeMap<String, String> = [
            ("SEMRUSH_TOKEN", "op://Private/semrush/password"),
            ("SENTRY_TOKEN", "op://Private/sentry/password"),
            ("DATAFORSEO_TOKEN", "op://Private/dataforseo/api-token"),
        ]
        .into_iter()
        .map(|(key, reference)| (key.to_string(), reference.to_string()))
        .collect();

        let resolved = injector.resolve_env(&env).unwrap();

        let invocations = std::fs::read_to_string(&calls).unwrap();
        assert_eq!(
            invocations.lines().collect::<Vec<_>>(),
            vec!["inject"],
            "three variables, three dialogues, every session"
        );
        // And each variable still carries its own value — a batch that
        // mis-split would hand one server's token to another's variable.
        assert_eq!(resolved.len(), 3);
        for (key, secret) in &resolved {
            assert_eq!(secret.expose(), format!("value-for-{}", env[key]));
        }
    }

    /// The variable that failed is the one the error names.
    #[test]
    fn a_broken_reference_in_the_environment_names_its_variable() {
        let env: std::collections::BTreeMap<String, String> = [(
            "SEMRUSH_TOKEN".to_string(),
            "env:AGENT_IAP_DEFINITELY_NOT_SET".to_string(),
        )]
        .into_iter()
        .collect();
        let error = format!("{:#}", injector().resolve_env(&env).unwrap_err());
        assert!(error.contains("SEMRUSH_TOKEN"), "{error}");
    }

    fn request() -> reqwest::Request {
        reqwest::Request::new(
            http::Method::POST,
            "https://api.example.com/v1/messages".parse().unwrap(),
        )
    }

    #[tokio::test]
    async fn bearer_sets_an_authorization_header() {
        let mut req = request();
        injector()
            .apply(
                "u",
                &AuthConfig::Bearer {
                    secret: "literal:sk-real".into(),
                },
                &mut req,
            )
            .await
            .unwrap();
        assert_eq!(req.headers()["authorization"], "Bearer sk-real");
        assert!(
            req.headers()["authorization"].is_sensitive(),
            "credentials must be marked sensitive so they stay out of debug output"
        );
    }

    #[tokio::test]
    async fn custom_header_with_prefix() {
        let mut req = request();
        injector()
            .apply(
                "u",
                &AuthConfig::Header {
                    header: "x-api-key".into(),
                    secret: "literal:sk-real".into(),
                    prefix: None,
                },
                &mut req,
            )
            .await
            .unwrap();
        assert_eq!(req.headers()["x-api-key"], "sk-real");

        let mut req = request();
        injector()
            .apply(
                "u",
                &AuthConfig::Header {
                    header: "x-token".into(),
                    secret: "literal:sk-real".into(),
                    prefix: Some("Token ".into()),
                },
                &mut req,
            )
            .await
            .unwrap();
        assert_eq!(req.headers()["x-token"], "Token sk-real");
    }

    #[tokio::test]
    async fn basic_encodes_username_and_secret() {
        let mut req = request();
        injector()
            .apply(
                "u",
                &AuthConfig::Basic {
                    username: Some("user".into()),
                    username_secret: None,
                    secret: "literal:sk-real".into(),
                },
                &mut req,
            )
            .await
            .unwrap();
        let expected = base64::engine::general_purpose::STANDARD.encode("user:sk-real");
        assert_eq!(req.headers()["authorization"], format!("Basic {expected}"));
    }

    #[tokio::test]
    async fn query_appends_without_dropping_existing_parameters() {
        let mut req = reqwest::Request::new(
            http::Method::GET,
            "https://api.example.com/v1/models?limit=5".parse().unwrap(),
        );
        injector()
            .apply(
                "u",
                &AuthConfig::Query {
                    param: "key".into(),
                    secret: "literal:sk-real".into(),
                },
                &mut req,
            )
            .await
            .unwrap();
        let query = req.url().query().unwrap();
        assert!(query.contains("limit=5"), "{query}");
        assert!(query.contains("key=sk-real"), "{query}");
    }

    /// A key id kept in 1Password beside its secret is resolved when the
    /// request is signed, and the id — not the reference — is what goes out.
    #[tokio::test]
    async fn sigv4_signs_with_a_key_id_read_from_its_reference() {
        let injector = injector();
        injector.resolver.preset(
            "op://Private/r2 token/access key id",
            Secret::new("AKIDFROMVAULT".into()),
        );
        let mut req = reqwest::Request::new(
            http::Method::GET,
            "https://0123abcd.r2.cloudflarestorage.com/reports"
                .parse()
                .unwrap(),
        );
        injector
            .apply(
                "r2",
                &AuthConfig::AwsSigv4 {
                    access_key_id: "op://Private/r2 token/access key id".into(),
                    secret: "literal:sk-real".into(),
                    region: "auto".into(),
                    service: None,
                },
                &mut req,
            )
            .await
            .unwrap();
        let authorization = req.headers()["authorization"].to_str().unwrap();
        assert!(
            authorization.contains("Credential=AKIDFROMVAULT/"),
            "{authorization}"
        );
    }

    #[tokio::test]
    async fn none_leaves_the_request_untouched() {
        let mut req = request();
        injector()
            .apply("u", &AuthConfig::None, &mut req)
            .await
            .unwrap();
        assert!(req.headers().is_empty());
    }

    #[test]
    fn a_short_lived_token_is_still_cached_for_part_of_its_life() {
        let now = Instant::now();
        // An hour-long token is refreshed a minute early.
        let long = usable_until(Duration::from_secs(3600));
        assert!(long > now + Duration::from_secs(3500));
        assert!(long < now + Duration::from_secs(3600));

        // A 30-second token keeps half of it rather than none of it.
        let short = usable_until(Duration::from_secs(30));
        assert!(
            short > now + Duration::from_secs(10),
            "a short token must still be cached"
        );
        assert!(short < now + Duration::from_secs(30));

        // And a zero-length one is simply never usable.
        assert!(usable_until(Duration::ZERO) <= Instant::now());
    }

    #[tokio::test]
    async fn invalidate_forgets_a_rejected_token() {
        let injector = injector();
        injector.token_cache.lock().insert(
            "gcs".into(),
            (
                Secret::new("stale".into()),
                Instant::now() + Duration::from_secs(3600),
            ),
        );
        assert!(injector.cached_token("gcs").is_some());
        injector.invalidate("gcs");
        assert!(
            injector.cached_token("gcs").is_none(),
            "a token the upstream rejected must not be served again"
        );
        // Invalidating something that was never cached is harmless.
        injector.invalidate("nothing-here");
    }

    /// Which statuses mean "this token is no good", spelled out once so both
    /// data planes inherit the same answer.
    #[tokio::test]
    async fn only_a_rejected_credential_costs_the_cached_token() {
        let minting: AuthConfig = serde_json::from_value(serde_json::json!({
            "type": "service_account_jwt",
            "key_file": "file:/dev/null",
        }))
        .unwrap();

        let hold = |injector: &CredentialInjector| {
            injector.token_cache.lock().insert(
                "gcs".into(),
                (
                    Secret::new("good".into()),
                    Instant::now() + Duration::from_secs(3600),
                ),
            );
        };

        // Refusals that are about the caller, not the credential. A GA4 `403`
        // for a property the account was never added to is the reported one.
        for status in [200, 400, 403, 404, 429, 500] {
            let injector = injector();
            hold(&injector);
            injector.note_upstream_status(
                "gcs",
                http::StatusCode::from_u16(status).unwrap(),
                &minting,
            );
            assert!(
                injector.cached_token("gcs").is_some(),
                "a {status} must leave a working token alone"
            );
        }

        // And the one that is about the credential.
        let rejected = injector();
        hold(&rejected);
        rejected.note_upstream_status("gcs", http::StatusCode::UNAUTHORIZED, &minting);
        assert!(
            rejected.cached_token("gcs").is_none(),
            "a 401 is the upstream rejecting the token itself"
        );

        // A scheme that mints nothing has nothing here to lose either way.
        let static_key = injector();
        hold(&static_key);
        static_key.note_upstream_status("gcs", http::StatusCode::UNAUTHORIZED, &AuthConfig::None);
        assert!(static_key.cached_token("gcs").is_some());
    }

    #[test]
    fn env_resolution_for_an_mcp_child_process() {
        std::env::set_var("LLM_IAP_TEST_MCP_TOKEN", "ghp_real");
        let mut env = std::collections::BTreeMap::new();
        env.insert(
            "GITHUB_TOKEN".to_string(),
            "env:LLM_IAP_TEST_MCP_TOKEN".to_string(),
        );
        let resolved = injector().resolve_env(&env).unwrap();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].0, "GITHUB_TOKEN");
        assert_eq!(resolved[0].1.expose(), "ghp_real");
    }
}
