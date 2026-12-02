//! Helper profiles: a service the proxy can front, already spelled out.
//!
//! `upstream add` and `mcp-server add` can express any service, which means
//! they ask you for everything — the base URL, the scheme, the header name, the
//! OAuth scopes, and a set of paths narrow enough to be worth calling a policy.
//! Getting a service wrong in that list does not fail loudly: a scope typo is a
//! 403 an hour later, and `--paths '/**'` is a grant nobody reviews.
//!
//! A profile is that answer, written down once. `agent-iap profile add graylog`
//! knows Graylog authenticates an access token as `<token>:token`, that its API
//! hangs off `/api`, and which of its routes are reads. What it does *not* know
//! is your credential, and it never asks for one: `--secret` takes the same
//! reference every other command takes.
//!
//! Profiles are a starting point, not a ceiling. Everything one writes is
//! ordinary TOML in the policy file, and `--dry-run` prints it before anything
//! is written, because a policy you did not read is not a policy you can rely
//! on.

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::path::Path;

use crate::enroll::{self, AuthSpec, McpTransportSpec};
use crate::secrets::{display_ref, SecretRef, SecretResolver};

/// What credential the profile needs, so `profile show` can say what to fetch
/// before the first call fails with a 401 that names nothing.
#[derive(Debug, Clone)]
pub struct Credential {
    /// One line: what the thing is called where you go to create it.
    pub about: String,
    /// Where to create it.
    pub url: String,
}

/// A value the caller has to supply because it is theirs, not the vendor's —
/// a self-hosted host name, a data region, an account login.
#[derive(Debug, Clone)]
pub struct Var {
    pub name: String,
    pub about: String,
    pub default: Option<String>,
    /// Refuses a value that would expand into rules matching nothing — a
    /// grant that parses, loads, and then asks about every call it was meant
    /// to cover. `None` takes anything.
    pub check: Option<VarCheck>,
}

/// Says what is wrong with a variable's value, or nothing.
pub type VarCheck = fn(&str) -> std::result::Result<(), String>;

/// The credential scheme, minus the reference the caller supplies as `--secret`.
#[derive(Debug, Clone)]
pub enum AuthTemplate {
    None,
    Bearer,
    Header {
        header: String,
        prefix: Option<String>,
    },
    /// Ordinary basic auth; the user half comes from a profile variable.
    Basic {
        username_var: String,
    },
    /// Basic auth where the *user* field is the credential and the password is
    /// a documented constant — Graylog's `<token>:token`.
    BasicSecretUser {
        password: String,
    },
    /// Basic auth where the *user* field is a documented constant and the
    /// credential is the password — GitHub's git endpoints take a token as
    /// `x-access-token:<token>`. The constant names no one, so it is written in
    /// the clear rather than asked for as a var nobody would ever change.
    BasicFixedUser {
        username: String,
    },
    /// The credential goes in the query string, because the vendor takes it
    /// nowhere else — Semrush's v3 `?key=`. Worth naming as its own template so
    /// nobody reaches for `Bearer` and gets a 401 that says nothing.
    Query {
        param: String,
    },
    /// The vendor mints the token: the proxy trades a client id and secret for
    /// a short-lived access token at `token_url` and injects that instead.
    ///
    /// For an API whose only credential is an OAuth app — Spotify's — where a
    /// `Bearer` profile would enrol a token that stops working within the hour
    /// and a profile that expired by design is worse than no profile. The
    /// client id is the caller's rather than the vendor's, so it arrives as a
    /// `Var` and goes in the file in the clear; only the secret is a reference.
    Oauth2ClientCredentials {
        /// `{var}` expansion applies: Shopify mints on the shop's own host.
        token_url: String,
        /// Name of the `Var` holding the client id.
        client_id_var: String,
        /// The header the minted token goes in, for a vendor that does not
        /// read it from `Authorization: Bearer` — Shopify's
        /// `X-Shopify-Access-Token`. `None` is the bearer header.
        header: Option<String>,
    },
    /// Google and anything else doing RFC 7523. Scopes come from the access
    /// level, because "read" and "write" are different scopes, not just
    /// different paths.
    ServiceAccountJwt {
        /// Name of the `Var` holding the user to impersonate through
        /// domain-wide delegation. Empty means the service account acts as
        /// itself — the narrower of the two, so it is the default.
        subject_var: Option<String>,
    },
    /// S3 and its imitators: the request is signed, not decorated. The key id
    /// is the caller's and not secret, so it is a `Var`, like an OAuth client
    /// id; `region` may name a var too (`{region}`), because AWS's is the
    /// caller's and R2's is the constant `auto`.
    AwsSigv4 {
        access_key_id_var: String,
        region: String,
    },
}

/// What the profile adds to the policy file.
#[derive(Debug, Clone)]
pub enum Service {
    Http {
        base_url: String,
        auth: AuthTemplate,
    },
    McpHttp {
        url: String,
        auth: AuthTemplate,
    },
    /// A child process. Used for vendors whose remote MCP server speaks OAuth
    /// rather than a bearer token: `mcp-remote` does the browser flow and
    /// caches the result, and the proxy still sees every JSON-RPC message.
    McpStdio {
        command: String,
        args: Vec<String>,
        /// Child environment. Values are secret references; `{secret}` is
        /// substituted with whatever `--secret` was given.
        env: Vec<(String, String)>,
    },
}

impl Service {
    pub fn kind(&self) -> &'static str {
        match self {
            Service::Http { .. } => "http",
            Service::McpHttp { .. } | Service::McpStdio { .. } => "mcp",
        }
    }

    fn endpoint(&self) -> String {
        match self {
            Service::Http { base_url, .. } => base_url.clone(),
            Service::McpHttp { url, .. } => url.clone(),
            Service::McpStdio { command, args, .. } => {
                format!("{command} {}", args.join(" "))
            }
        }
    }
}

/// One ACL rule the access level contributes.
#[derive(Debug, Clone)]
pub struct RuleTemplate {
    pub suffix: String,
    pub methods: Vec<String>,
    pub paths: Vec<String>,
    pub action: String,
}

/// A named bundle of scopes and rules: what "read" means for this service.
#[derive(Debug, Clone)]
pub struct Access {
    pub name: String,
    pub about: String,
    /// OAuth scopes this level needs. Empty for schemes that have none.
    pub scopes: Vec<String>,
    pub rules: Vec<RuleTemplate>,
}

#[derive(Debug, Clone)]
pub struct Profile {
    pub id: String,
    pub title: String,
    pub vendor: String,
    pub summary: String,
    pub default_name: String,
    pub credential: Credential,
    pub vars: Vec<Var>,
    pub service: Service,
    pub access: Vec<Access>,
    /// Anything true about this profile that would otherwise be found out the
    /// hard way — an auth flow the proxy cannot do, a call that costs money.
    pub note: Option<String>,
    /// The endpoint `--verify` should call to prove the credential, `{var}`
    /// expansion and all. `None` where the vendor documents nothing cheap,
    /// safe and available to every plan — a probe that 403s on half the
    /// accounts that hold a good token is worse than no probe at all.
    pub probe: Option<String>,
}

impl Profile {
    /// Declare the endpoint `verify` should call. For the profiles built by a
    /// shared constructor, which has no literal to put it in.
    fn probing(mut self, probe: &str) -> Self {
        self.probe = Some(probe.to_string());
        self
    }

    /// Replace the note a shared constructor wrote — `google`'s is about
    /// Search Console and GA4, which is the wrong advice for Drive.
    fn noting(mut self, note: &str) -> Self {
        self.note = Some(note.to_string());
        self
    }

    pub fn default_access(&self) -> &Access {
        &self.access[0]
    }

    pub fn find_access(&self, name: &str) -> Result<&Access> {
        self.access
            .iter()
            .find(|level| level.name == name)
            .with_context(|| {
                format!(
                    "profile `{}` has no access level `{name}` — it has {}",
                    self.id,
                    self.access
                        .iter()
                        .map(|level| level.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
    }

    pub fn endpoint(&self) -> String {
        self.service.endpoint()
    }
}

/// The probe belonging to whatever profile fronts this base URL, for an
/// upstream that has no `verify_path` of its own.
///
/// The fallback exists because `verify_path` is written at enrolment: every
/// upstream added before a profile had a probe — or added by hand, or by an
/// editor — carries none, and would go on being verified against its root
/// forever. Matching on the base URL is what is available, since the policy
/// file records no profile id; that is deliberate, and it is what makes a
/// profile a starting point rather than something you are stuck inside.
///
/// A probe still holding a `{var}` is skipped: it was never expanded, so the
/// path would be nonsense. Those upstreams need the real `verify_path` the
/// enrolment writes.
///
/// So is a self-hosted profile whose host is nothing but a variable. Its base
/// URL names no vendor — `{scheme}://{host}/api` is Anthias's, and also the
/// shape of every Graylog upstream there is — so matching on it would claim
/// other services' upstreams and probe them at a path they do not have.
pub fn probe_for(base_url: &str) -> Option<String> {
    let wanted = base_url.trim_end_matches('/');
    catalog().into_iter().find_map(|profile| {
        let Service::Http { base_url, .. } = &profile.service else {
            return None;
        };
        if host_is_a_var(base_url) {
            return None;
        }
        if !is_the_same_service(base_url.trim_end_matches('/'), wanted) {
            return None;
        }
        profile.probe.filter(|probe| !probe.contains('{'))
    })
}

/// Whether a base URL template leaves the whole host to the caller —
/// `{scheme}://{host}/api/v2`.
///
/// Such a template matches every host there is, so as a fallback it would
/// claim any upstream whose path happens to end the same way — an unrelated
/// API at `/api/v2` verified against sbomify's `/workspaces/`, and reported
/// broken for answering 404. Upstreams enrolled from one of these profiles
/// carry the `verify_path` the enrolment wrote and never need the fallback.
fn host_is_a_var(template: &str) -> bool {
    let Some((_, rest)) = template.split_once("://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or_default();
    host.starts_with('{') && host.ends_with('}') && host.matches('{').count() == 1
}

/// Whether an enrolled base URL is the one this profile writes.
///
/// A regional or self-hosted profile spells its base URL with the var still in
/// it — PostHog's is `https://{region}.posthog.com` — while the upstream holds
/// what the operator's answer expanded it to. Comparing the two as strings
/// therefore declines exactly the profiles whose upstreams most need the
/// fallback, so a var matches here the way it was filled in: one non-empty run
/// of a single URL component. It never spans a `/`, which is what stops a
/// template from claiming a path that belongs to some other service.
fn is_the_same_service(template: &str, concrete: &str) -> bool {
    let mut literals = Vec::new();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let Some(close) = rest[open..].find('}').map(|at| at + open) else {
            // An unterminated `{` is a bug in the catalogue, not a wildcard.
            return false;
        };
        literals.push(&rest[..open]);
        rest = &rest[close + 1..];
    }
    literals.push(rest);

    let (first, later) = literals.split_first().expect("a trailing literal");
    let Some(mut left) = concrete.strip_prefix(*first) else {
        return false;
    };
    let Some((last, between)) = later.split_last() else {
        // No vars at all: the base URLs are the same service or they are not.
        return left.is_empty();
    };
    for literal in between {
        let Some(at) = left.find(literal).filter(|at| *at > 0) else {
            return false;
        };
        if left[..at].contains('/') {
            return false;
        }
        left = &left[at + literal.len()..];
    }
    // Whatever is left over is the last var, held to the same two rules.
    match left.strip_suffix(last) {
        Some(value) => !value.is_empty() && !value.contains('/'),
        None => false,
    }
}

/// The MCP methods that carry the session rather than doing anything with it.
///
/// These name no tool and no resource, so they match a rule only when it places
/// no constraint on `paths`. Any tool-scoped rule therefore leaves `initialize`
/// falling through to the default — and the default is deny, so the handshake
/// fails and the agent sees a server that never came up. Every MCP profile
/// emits this rule first, before the rule that scopes the tools.
pub const MCP_SESSION_METHODS: &[&str] = &[
    "initialize",
    "notifications/*",
    "ping",
    "tools/list",
    "resources/list",
    "resources/templates/list",
    "prompts/list",
    "completion/complete",
    "logging/setLevel",
];

/// Options for materialising a profile into a policy file.
pub struct AddOptions {
    /// Name the service takes in the policy file. Defaults to the profile's.
    pub name: Option<String>,
    /// Credential reference. Required unless the profile needs none.
    pub secret: Option<String>,
    /// Access level; defaults to the profile's first, which is the narrowest.
    ///
    /// It decides the OAuth scopes the credential is minted with whether or not
    /// anything is granted, and it decides the rules `grant` writes.
    pub access: Option<String>,
    pub vars: Vec<String>,
    /// Restrict the rules to one agent. Defaults to every agent. Read only
    /// when `grant` is set — without it there are no rules to scope.
    pub agent: Option<String>,
    /// Write the access level's ACL rules along with the service.
    ///
    /// Off, because enrolling a service is not the same act as granting an
    /// agent standing access to it, and doing both on one command is how a
    /// proxy whose whole point is `ask` came to answer its first real request
    /// with `allow` and nobody asked (SIRI-197). Left off, the service is
    /// enrolled and nothing is permitted: the first call falls through to
    /// `acl_default`, stops on a human at the console, and the rule is written
    /// from the answer — for the agent that actually asked and the path it
    /// actually asked for. On, this writes the reviewed bundle up front, which
    /// is a standing `allow` and therefore something a human has to type.
    pub grant: bool,
    /// Print what would be written and write nothing.
    pub dry_run: bool,
}

/// A rule the profile is about to write, with the name and target it will
/// actually carry — resolved from `--as`, not from the profile id.
struct PlannedRule {
    name: String,
    kind: String,
    methods: Vec<String>,
    paths: Vec<String>,
    action: String,
}

/// What `profile add` did, so the caller can print it without re-deriving it.
pub struct Added {
    pub name: String,
    pub kind: &'static str,
    pub endpoint: String,
    pub access: String,
    /// The rules written, which is nothing at all unless `grant` was asked for.
    pub rules: Vec<String>,
    /// Whether `grant` was asked for — so a caller can tell "you asked for the
    /// rules and here they are" from "nothing is permitted yet", rather than
    /// inferring it from an empty list an access level could also produce.
    pub granted: bool,
    pub scopes: Vec<String>,
    pub note: Option<String>,
    /// The TOML a `dry_run` would have written. Returned rather than printed
    /// so the approval console can show the same preview the CLI does — a
    /// `println!` into a drawn terminal is a corrupted screen.
    pub plan: Option<String>,
}

pub fn get(id: &str) -> Result<Profile> {
    catalog()
        .into_iter()
        .find(|profile| profile.id == id)
        .with_context(|| {
            format!("no profile `{id}` — `agent-iap profile list` shows every one there is")
        })
}

/// Add a profile to the policy file: the service, then its rules.
pub fn add(path: &Path, profile: &Profile, options: &AddOptions) -> Result<Added> {
    let name = options
        .name
        .clone()
        .unwrap_or_else(|| profile.default_name.clone());
    let access = match &options.access {
        Some(level) => profile.find_access(level)?,
        None => profile.default_access(),
    };
    // Built only when a var is a reference, so enrolling a profile whose vars
    // are all typed in the clear never needs the policy file to load or `op`
    // to answer.
    let resolver = std::cell::OnceCell::new();
    let vars = resolve_vars_with(profile, &options.vars, &|reference| {
        let resolver = match resolver.get() {
            Some(resolver) => resolver,
            None => {
                let config = crate::config::Config::load(path)?;
                resolver.get_or_init(|| SecretResolver::for_config(&config))
            }
        };
        Ok(resolver.resolve(reference)?.expose().trim().to_string())
    })?;

    let needs_secret = !matches!(
        service_auth(&profile.service),
        Some(AuthTemplate::None) | None
    );
    let secret = match (&options.secret, needs_secret) {
        (Some(secret), _) => secret.clone(),
        (None, true) => bail!(
            "profile `{}` needs `--secret <REF>`: {} — create one at {}",
            profile.id,
            profile.credential.about,
            profile.credential.url
        ),
        (None, false) => String::new(),
    };

    let service = substitute_service(&profile.service, &vars, &secret)?;
    let auth = build_auth(&service, &secret, &vars, &access.scopes)?;
    // The probe names the same vars the service does — Cloudflare's is
    // `/accounts/{account_id}/tokens/verify` — so it is expanded here, with
    // the account already resolved, rather than left for `verify` to guess at.
    let probe = profile
        .probe
        .as_deref()
        .map(|probe| expand(probe, &vars, &secret))
        .transpose()?;

    // Rules are named after the service as it was actually added, not after the
    // profile: two PostHog accounts on one proxy would otherwise produce two
    // sets of rules with identical names in the audit log.
    let agent = options.agent.clone().unwrap_or_else(|| "*".to_string());
    // Empty unless `grant` was asked for. The access level still decided the
    // scopes above either way — what it no longer decides on its own is
    // whether an agent may call.
    let rules = match options.grant {
        true => planned_rules(&name, &service, access, &vars)?,
        false => Vec::new(),
    };

    let added = Added {
        name: name.clone(),
        kind: service.kind(),
        endpoint: service.endpoint(),
        access: access.name.clone(),
        rules: rules.iter().map(|rule| rule.name.clone()).collect(),
        granted: options.grant,
        scopes: access.scopes.clone(),
        note: profile.note.clone(),
        plan: None,
    };

    if options.dry_run {
        return Ok(Added {
            plan: Some(render_plan(
                &name,
                &service,
                &auth,
                &rules,
                &agent,
                probe.as_deref(),
            )),
            ..added
        });
    }

    match &service {
        Service::Http { base_url, .. } => {
            enroll::add_upstream_probing(path, &name, base_url, &auth, &[], probe.as_deref())?;
        }
        Service::McpHttp { url, .. } => {
            enroll::add_mcp_server(
                path,
                &name,
                &McpTransportSpec::Http { url: url.clone() },
                &auth,
            )?;
        }
        Service::McpStdio { command, args, env } => {
            enroll::add_mcp_server(
                path,
                &name,
                &McpTransportSpec::Stdio {
                    command: command.clone(),
                    args: args.clone(),
                    env: env.clone(),
                    cwd: None,
                },
                &auth,
            )?;
        }
    }

    for rule in &rules {
        enroll::add_rule(path, &planned_spec(rule, &agent, &name))?;
    }

    Ok(added)
}

fn render_plan(
    name: &str,
    service: &Service,
    auth: &AuthSpec,
    rules: &[PlannedRule],
    agent: &str,
    probe: Option<&str>,
) -> String {
    let mut plan = String::from("# would append to the policy file:\n");
    plan.push_str(&enroll::render_service(
        name,
        service_spec(service, probe),
        auth,
    ));
    plan.push('\n');
    if rules.is_empty() {
        // An empty `[[acl]]` section is the whole point of the default, and a
        // plan that just stops after the service looks like one that forgot to
        // print the rest.
        plan.push_str(
            "# no `[[acl]]` rules: nothing is permitted yet, and the first call\n\
             # falls through to `acl_default`. `--grant` writes the access\n\
             # level's rules here instead.\n",
        );
        return plan;
    }
    for rule in rules {
        plan.push_str(&enroll::render_rule(&planned_spec(rule, agent, name)));
        plan.push('\n');
    }
    plan
}

/// The access level's rules, named after the service as it was actually added.
///
/// Only ever called for a `--grant`: these are standing `allow` rules, and
/// nothing but a human asking writes one.
fn planned_rules(
    name: &str,
    service: &Service,
    access: &Access,
    vars: &BTreeMap<String, String>,
) -> Result<Vec<PlannedRule>> {
    let mut rules: Vec<PlannedRule> = Vec::new();
    if service.kind() == "mcp" {
        // First, so it is matched before any tool-scoped rule can shadow it.
        // `initialize` names no tool, so a file holding only the tool-scoped
        // rules below is one where the session never opens.
        rules.push(PlannedRule {
            name: format!("{name}-session"),
            kind: "mcp".to_string(),
            methods: MCP_SESSION_METHODS.iter().map(|m| m.to_string()).collect(),
            paths: vec!["**".to_string()],
            action: "allow".to_string(),
        });
    }
    for rule in &access.rules {
        rules.push(PlannedRule {
            name: format!("{name}-{}", rule.suffix),
            kind: service.kind().to_string(),
            methods: rule.methods.clone(),
            // A path may name a var — the object stores' `/{bucket}/**` — so a
            // level can be about the caller's bucket rather than every bucket
            // the key reaches. `{secret}` has no business in a rule.
            paths: rule
                .paths
                .iter()
                .map(|path| match path.contains("{secret}") {
                    true => bail!("rule path `{path}` names the secret"),
                    false => expand(path, vars, ""),
                })
                .collect::<Result<_>>()?,
            action: rule.action.clone(),
        });
    }
    Ok(rules)
}

/// A profile's rule, in the shape `enroll` writes. Profiles grant standing
/// access, so nothing here expires — a profile is the policy, not a loan.
fn planned_spec<'a>(
    rule: &'a PlannedRule,
    agent: &'a str,
    target: &'a str,
) -> enroll::RuleSpec<'a> {
    enroll::RuleSpec {
        name: Some(&rule.name),
        agent,
        kind: &rule.kind,
        target,
        methods: &rule.methods,
        paths: &rule.paths,
        action: &rule.action,
        expires: None,
        schedule: None,
        // A profile's rules are written for the service just enrolled, under
        // the name it was given — `target` is always that name, never a
        // pattern, so there is nothing here to ask for by name.
        any_target: false,
    }
}

fn service_spec<'a>(service: &'a Service, probe: Option<&'a str>) -> enroll::ServiceSpec<'a> {
    match service {
        Service::Http { base_url, .. } => enroll::ServiceSpec::Upstream {
            base_url,
            verify_path: probe,
        },
        Service::McpHttp { url, .. } => enroll::ServiceSpec::McpHttp { url },
        Service::McpStdio { command, args, env } => {
            enroll::ServiceSpec::McpStdio { command, args, env }
        }
    }
}

fn service_auth(service: &Service) -> Option<AuthTemplate> {
    match service {
        Service::Http { auth, .. } | Service::McpHttp { auth, .. } => Some(auth.clone()),
        // A stdio server takes its credential through the environment, which is
        // still a `--secret` reference — just not an `auth` block.
        Service::McpStdio { env, .. } => {
            if env.is_empty() {
                Some(AuthTemplate::None)
            } else {
                None
            }
        }
    }
}

/// `resolve_vars_with`, reading references from the environment — which is
/// all a test's references point at.
#[cfg(test)]
fn resolve_vars(profile: &Profile, given: &[String]) -> Result<BTreeMap<String, String>> {
    let resolver = SecretResolver::new("op");
    resolve_vars_with(profile, given, &|reference| {
        Ok(resolver.resolve(reference)?.expose().trim().to_string())
    })
}

/// The vars a profile was given, with its defaults filled in and checked.
///
/// A var typed as a credential reference — R2's `account_id`, kept in
/// 1Password beside the key it belongs to — is read with `read` here, once,
/// and the value is what lands in the policy file. Most vars end up in a base
/// URL, a probe path or a region, none of which is resolved at request time,
/// and none of which is a secret. Two are left as typed: the SigV4 key id,
/// which `aws_sigv4` resolves when it signs so a key rotated in 1Password
/// moves as a pair; and every var of an MCP stdio server, whose args and env
/// take a reference as one.
fn resolve_vars_with(
    profile: &Profile,
    given: &[String],
    read: &dyn Fn(&str) -> Result<String>,
) -> Result<BTreeMap<String, String>> {
    let mut supplied = BTreeMap::new();
    for entry in given {
        let (key, value) = entry
            .split_once('=')
            .with_context(|| format!("`--var {entry}` should be `name=value`"))?;
        if !profile.vars.iter().any(|var| var.name == key) {
            bail!(
                "profile `{}` has no variable `{key}` — it takes {}",
                profile.id,
                if profile.vars.is_empty() {
                    "none".to_string()
                } else {
                    profile
                        .vars
                        .iter()
                        .map(|var| var.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            );
        }
        supplied.insert(key.to_string(), value.to_string());
    }

    let mut resolved = BTreeMap::new();
    for var in &profile.vars {
        let value = supplied
            .get(&var.name)
            .cloned()
            .or_else(|| var.default.clone())
            .with_context(|| {
                format!(
                    "profile `{}` needs `--var {}=…` ({})",
                    profile.id, var.name, var.about
                )
            })?;
        let kept = match &profile.service {
            Service::McpStdio { .. } => true,
            Service::Http { auth, .. } | Service::McpHttp { auth, .. } => matches!(
                auth,
                AuthTemplate::AwsSigv4 { access_key_id_var, .. } if *access_key_id_var == var.name
            ),
        };
        let value = match SecretRef::parse(&value) {
            Ok(SecretRef::Literal(_)) | Err(_) => value,
            Ok(_) if kept => value,
            Ok(_) => read(&value).with_context(|| {
                format!(
                    "`--var {}` for profile `{}` is the reference `{}`, and reading it failed",
                    var.name,
                    profile.id,
                    display_ref(&value)
                )
            })?,
        };
        if let Some(check) = var.check {
            check(&value).map_err(|problem| {
                anyhow::anyhow!(
                    "`--var {}={value}` for profile `{}`: {problem}",
                    var.name,
                    profile.id
                )
            })?;
        }
        resolved.insert(var.name.clone(), value);
    }
    Ok(resolved)
}

/// `{var}` and `{secret}` substitution. An unresolved placeholder is an error
/// rather than a literal brace in a base URL nobody notices until the 404.
fn expand(template: &str, vars: &BTreeMap<String, String>, secret: &str) -> Result<String> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let close = rest[open..]
            .find('}')
            .with_context(|| format!("unterminated `{{` in `{template}`"))?
            + open;
        let key = &rest[open + 1..close];
        let value = if key == "secret" {
            secret.to_string()
        } else {
            vars.get(key)
                .cloned()
                .with_context(|| format!("`{{{key}}}` in `{template}` has no value"))?
        };
        out.push_str(&value);
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn substitute_service(
    service: &Service,
    vars: &BTreeMap<String, String>,
    secret: &str,
) -> Result<Service> {
    Ok(match service {
        Service::Http { base_url, auth } => Service::Http {
            base_url: expand(base_url, vars, secret)?,
            auth: auth.clone(),
        },
        Service::McpHttp { url, auth } => Service::McpHttp {
            url: expand(url, vars, secret)?,
            auth: auth.clone(),
        },
        Service::McpStdio { command, args, env } => Service::McpStdio {
            command: command.clone(),
            args: args
                .iter()
                .map(|arg| expand(arg, vars, secret))
                .collect::<Result<_>>()?,
            env: env
                .iter()
                .map(|(key, value)| Ok((key.clone(), expand(value, vars, secret)?)))
                .collect::<Result<_>>()?,
        },
    })
}

fn build_auth(
    service: &Service,
    secret: &str,
    vars: &BTreeMap<String, String>,
    scopes: &[String],
) -> Result<AuthSpec> {
    let template = match service {
        Service::Http { auth, .. } | Service::McpHttp { auth, .. } => auth.clone(),
        Service::McpStdio { .. } => return Ok(AuthSpec::None),
    };
    Ok(match template {
        AuthTemplate::None => AuthSpec::None,
        AuthTemplate::Bearer => AuthSpec::Bearer {
            secret: secret.to_string(),
        },
        AuthTemplate::Header { header, prefix } => AuthSpec::Header {
            header,
            secret: secret.to_string(),
            prefix,
        },
        AuthTemplate::Basic { username_var } => AuthSpec::Basic {
            username: Some(
                vars.get(&username_var)
                    .cloned()
                    .with_context(|| format!("basic auth needs `--var {username_var}=…`"))?,
            ),
            username_secret: None,
            secret: secret.to_string(),
        },
        AuthTemplate::BasicSecretUser { password } => AuthSpec::Basic {
            username: None,
            username_secret: Some(secret.to_string()),
            secret: format!("literal:{password}"),
        },
        AuthTemplate::BasicFixedUser { username } => AuthSpec::Basic {
            username: Some(username),
            username_secret: None,
            secret: secret.to_string(),
        },
        AuthTemplate::Query { param } => AuthSpec::Query {
            param,
            secret: secret.to_string(),
        },
        AuthTemplate::Oauth2ClientCredentials {
            token_url,
            client_id_var,
            header,
        } => AuthSpec::Oauth2ClientCredentials {
            token_url: expand(&token_url, vars, "")?,
            client_id: vars
                .get(&client_id_var)
                .cloned()
                .with_context(|| format!("this profile needs `--var {client_id_var}=…`"))?,
            client_secret: secret.to_string(),
            // Joined the way RFC 6749 spells a scope list, and `None` rather
            // than an empty string for a level that asks for none: a vendor
            // that reads `scope=` as "no scopes at all" and one that reads it
            // as a malformed request are both waiting for this.
            scope: Some(scopes.join(" ")).filter(|scope| !scope.is_empty()),
            audience: None,
            header,
            prefix: None,
        },
        AuthTemplate::ServiceAccountJwt { subject_var } => AuthSpec::ServiceAccountJwt {
            key_file: Some(secret.to_string()),
            issuer: None,
            private_key: None,
            key_id: None,
            token_url: None,
            audience: None,
            scopes: scopes.to_vec(),
            // Blank is "no delegation", not a `sub` of "" that Google answers
            // with `invalid_grant` on the first call.
            subject: subject_var
                .and_then(|name| vars.get(&name).cloned())
                .map(|subject| subject.trim().to_string())
                .filter(|subject| !subject.is_empty()),
            lifetime_secs: None,
        },
        AuthTemplate::AwsSigv4 {
            access_key_id_var,
            region,
        } => AuthSpec::AwsSigv4 {
            access_key_id: vars
                .get(&access_key_id_var)
                .cloned()
                .with_context(|| format!("this profile needs `--var {access_key_id_var}=…`"))?,
            secret: secret.to_string(),
            region: expand(&region, vars, "")?,
            service: None,
        },
    })
}

// ---------------------------------------------------------------------------
// The catalog
// ---------------------------------------------------------------------------

fn v(name: &str, about: &str, default: Option<&str>) -> Var {
    Var {
        name: name.into(),
        about: about.into(),
        default: default.map(Into::into),
        check: None,
    }
}

fn rule(suffix: &str, methods: &[&str], paths: &[&str], action: &str) -> RuleTemplate {
    RuleTemplate {
        suffix: suffix.into(),
        methods: methods.iter().map(|m| m.to_string()).collect(),
        paths: paths.iter().map(|p| p.to_string()).collect(),
        action: action.into(),
    }
}

fn access(name: &str, about: &str, scopes: &[&str], rules: Vec<RuleTemplate>) -> Access {
    Access {
        name: name.into(),
        about: about.into(),
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        rules,
    }
}

/// A store that speaks the S3 API. Every one of them takes the same paths, so
/// the access levels are shared; what differs is the endpoint, the signing
/// region, and what the vendor's own console calls the key.
///
/// `bucket` is a var with no default, so a grant is written for one bucket
/// unless somebody types `*` — an access key routinely reaches every bucket in
/// the account, and "every bucket" is not a default this proxy may pick.
#[allow(clippy::too_many_arguments)]
fn object_store(
    id: &str,
    title: &str,
    vendor: &str,
    summary: &str,
    credential: Credential,
    mut vars: Vec<Var>,
    base_url: &str,
    region: &str,
    extra_note: &str,
) -> Profile {
    vars.push(v(
        "access_key_id",
        "the access key id that pairs with the secret — it names the key rather than \
         proving anything, so it goes in the file in the clear",
        None,
    ));
    vars.push(v(
        "bucket",
        "the bucket the access level's rules cover. `*` covers every bucket the key can \
         reach, and has to be typed",
        None,
    ));
    // Bucket-level calls are on `/<bucket>` and object calls on
    // `/<bucket>/<key>`, and the two are kept apart on purpose: a PUT or POST
    // on the bucket itself is CreateBucket, PutBucketPolicy, DeleteObjects —
    // administration, not writing data.
    let bucket = ["/{bucket}", "/{bucket}/"];
    let objects = ["/{bucket}/**"];
    let both = ["/{bucket}", "/{bucket}/", "/{bucket}/**"];
    Profile {
        id: id.into(),
        title: title.into(),
        vendor: vendor.into(),
        summary: summary.into(),
        default_name: id.into(),
        credential,
        vars,
        service: Service::Http {
            base_url: base_url.into(),
            auth: AuthTemplate::AwsSigv4 {
                access_key_id_var: "access_key_id".into(),
                region: region.into(),
            },
        },
        access: vec![
            access(
                "read",
                "list the bucket, and GET or HEAD its objects",
                &[],
                vec![rule("reads", &["GET", "HEAD"], &both, "allow")],
            ),
            access(
                "write",
                "also PUT and POST objects (multipart included); deleting one asks",
                &[],
                vec![
                    rule("reads", &["GET", "HEAD"], &both, "allow"),
                    rule("writes", &["PUT", "POST"], &objects, "allow"),
                    rule("deletes", &["DELETE"], &objects, "ask"),
                ],
            ),
            access(
                "full",
                "every method on the bucket and its objects, bucket configuration included",
                &[],
                vec![
                    rule("objects", &["*"], &objects, "allow"),
                    rule("bucket", &["*"], &bucket, "allow"),
                ],
            ),
        ],
        note: Some(format!(
            "Signed with AWS SigV4 — send the agent token as `X-IAP-Token`, since \
             `Authorization` is where an S3 client puts its own signature, which the proxy \
             discards. Server-side copy (`x-amz-copy-source`) is refused: it reads an object \
             the ACL never saw. Rules match the path, and S3 selects a sub-resource with the \
             query string, so `write` on `/<bucket>/**` also covers `?tagging` and `?acl` on \
             those keys; an object ACL can only make one public where the bucket allows ACLs. \
             {extra_note}"
        )),
        // `verify` reads S3's own error code instead: `InvalidAccessKeyId` and
        // `SignatureDoesNotMatch` are a bad credential, `AccessDenied` is a good
        // one without ListBuckets — which is most keys scoped to one bucket.
        probe: None,
    }
}

/// Git over HTTPS on `github.com`: the companion `github` cannot be, because an
/// upstream is one base URL and git's smart-HTTP endpoints are not on the API
/// host, nor authenticated the way it is.
///
/// A fetch is two requests, `GET <repo>.git/info/refs?service=git-upload-pack`
/// and `POST <repo>.git/git-upload-pack`; a push is the same pair for
/// `git-receive-pack`. Rules match the path and never the query string, so the
/// one thing a rule cannot tell apart is which service an `info/refs` asks
/// about. That leaves the receive-pack *advertisement* — the ref list, which a
/// fetch is shown anyway — readable at `read`, and puts the line where the
/// write actually happens: the `POST` to `git-receive-pack`, which `read`
/// denies by name.
///
/// `repo` defaults to `*/*`, every repository the token reaches, because a
/// fine-grained token is already limited to the repositories it was made for
/// and one the operator chose; `owner/name` or `owner/*` narrows the rules the
/// way `bucket` does for the object stores.
fn github_git() -> Profile {
    // `.git` is how a clone URL is usually spelled and the bare name is how it
    // is usually typed; GitHub answers both, so the rules cover both.
    let refs = ["/{repo}.git/info/refs", "/{repo}/info/refs"];
    let upload = ["/{repo}.git/git-upload-pack", "/{repo}/git-upload-pack"];
    let receive = ["/{repo}.git/git-receive-pack", "/{repo}/git-receive-pack"];
    let fetch = || {
        vec![
            rule("refs", &["GET"], &refs, "allow"),
            rule("fetch", &["POST"], &upload, "allow"),
        ]
    };
    // Denied rather than left to the default, which `init` writes as `ask`: a
    // push at `read` is a decision the operator already made, and the refusal
    // should name the rule that made it.
    let mut read = fetch();
    read.push(rule("push", &["POST"], &receive, "deny"));
    let mut write = fetch();
    write.push(rule("push", &["POST"], &receive, "allow"));

    Profile {
        id: "github-git".into(),
        title: "GitHub git over HTTPS".into(),
        vendor: "GitHub".into(),
        summary: "`git clone`, `fetch` and `push` against github.com, beside the REST API.".into(),
        default_name: "github-git".into(),
        credential: Credential {
            about: "a fine-grained personal access token with Contents read (and write, to \
                    push) on the repositories — the `github` profile's token works if it has \
                    that permission"
                .into(),
            url: "https://github.com/settings/personal-access-tokens".into(),
        },
        vars: vec![Var {
            check: Some(github_repo),
            ..v(
                "repo",
                "the repositories the access level's rules cover: `owner/name`, `owner/*`, or \
                 the default `*/*` for every repository the token can reach",
                Some("*/*"),
            )
        }],
        service: Service::Http {
            base_url: "https://github.com".into(),
            auth: AuthTemplate::BasicFixedUser {
                username: "x-access-token".into(),
            },
        },
        access: vec![
            access("read", "clone and fetch; a push is denied", &[], read),
            access("write", "clone, fetch and push", &[], write),
        ],
        note: Some(
            "`agent-iap git-config` prints the settings that rewrite `https://github.com/` to \
             the proxy and make `agent-iap git-credential` git's helper for it, so `git clone \
             https://github.com/o/r.git` works unchanged and git fetches the agent's token \
             itself. The proxy takes the agent's `Authorization`, Basic included, and sends \
             github.com the profile's own in its place. Rules match the path and not the query string, so `read` cannot \
             refuse `info/refs?service=git-receive-pack`; that answers with the ref list a \
             fetch sees anyway, and the push itself — the `POST` to `git-receive-pack` — is \
             denied by name. A request body is buffered up to `server.max_body_bytes` (10 MiB \
             by default), so a large push needs that raised. Repository names compare \
             case-sensitively here and not on GitHub: `--var repo=` should be spelled the way \
             the clone URL will be. Only `https://github.com/` is rewritten — an `ssh://` or \
             `git@github.com:` remote does not come through the proxy — and Git LFS objects \
             are served from other hosts and are not covered. `verify` reads a public \
             repository's refs, which proves GitHub accepts the token and not that it reaches \
             yours; `--path /<owner>/<repo>.git/info/refs?service=git-upload-pack` asks that."
                .into(),
        ),
        // A bad token is a 401 even on a public repository, and a good one —
        // any token GitHub accepts — reads every public repository, so the
        // canonical demo repository answers for the credential and nothing
        // else. Not `/`: github.com serves its home page to a garbage token.
        probe: Some("/octocat/Hello-World.git/info/refs?service=git-upload-pack".into()),
    }
}

/// `owner/name`, either half of which may be `*`. Anything else — `api`,
/// `acme/api.git`, `acme/**` — expands into rules no clone URL matches, or
/// into ones wider than the two segments a repository is, so it is refused
/// where it is typed rather than discovered as a prompt on every fetch.
fn github_repo(value: &str) -> std::result::Result<(), String> {
    let part = |part: &str| {
        part == "*"
            || (!part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
    };
    match value.split_once('/') {
        Some((_, name)) if name.ends_with(".git") => {
            Err("name the repository without `.git` — the rules add it".into())
        }
        Some((owner, name)) if part(owner) && part(name) => Ok(()),
        _ => Err("expected `owner/name`, `owner/*` or `*/*`".into()),
    }
}

/// A Google API fronted by one service account. Read and write differ by scope
/// as well as by path, which is why the scopes live on the access level.
fn google(id: &str, title: &str, summary: &str, base_url: &str, levels: Vec<Access>) -> Profile {
    Profile {
        id: id.into(),
        title: title.into(),
        vendor: "Google".into(),
        summary: summary.into(),
        default_name: id.into(),
        credential: Credential {
            about: "the service-account JSON key, exactly as Google issues it".into(),
            url: "https://console.cloud.google.com/iam-admin/serviceaccounts".into(),
        },
        vars: vec![google_subject()],
        service: Service::Http {
            base_url: base_url.into(),
            auth: AuthTemplate::ServiceAccountJwt {
                subject_var: Some("subject".into()),
            },
        },
        access: levels,
        note: Some(
            "Grant the service account access to the property itself — a key with no \
             binding authenticates fine and then 403s. For Search Console add the \
             service-account email as a user on the site; for GA4 add it to the property. \
             `--var subject=<email>` turns on domain-wide delegation if you need to act \
             as a person instead."
                .into(),
        ),
        probe: None,
    }
}

/// The user a Google service account impersonates, if any. A variable rather
/// than `--subject`, because a profile reads no credential flag but `--secret`
/// — and the address only names who to act as; the key is still the credential.
fn google_subject() -> Var {
    v(
        "subject",
        "a Workspace user to act as through domain-wide delegation — leave empty for \
         the service account to act as itself. Delegation has to be granted for this \
         client id and these scopes in the Admin console first, or every token request \
         is refused with `unauthorized_client`.",
        Some(""),
    )
}

const CLOUD_PLATFORM: &str = "https://www.googleapis.com/auth/cloud-platform";
const CLOUD_PLATFORM_READ_ONLY: &str = "https://www.googleapis.com/auth/cloud-platform.read-only";

/// A Google Cloud infrastructure API: the APIs `gcloud` drives, as opposed to
/// the Workspace and analytics ones `google` is for.
struct GoogleCloud<'a> {
    id: &'a str,
    title: &'a str,
    summary: &'a str,
    base_url: &'a str,
    /// `gcloud config set api_endpoint_overrides/<property>`, which is not
    /// always the API's own name — Cloud SQL's is `sql`.
    property: &'a str,
    /// What gcloud expects after the upstream in that override, because some
    /// of its clients carry the API path in the endpoint: `compute/v1/`.
    override_path: &'a str,
    /// The predefined role that makes `read` work, granted on the project.
    role: &'a str,
    levels: Vec<Access>,
    /// What is particular to this API, ahead of what all of them share.
    note: &'a str,
}

/// A Cloud API is reached through IAM on the project, which is why it is not
/// built by `google`: none of that note is true here, and its `subject`
/// variable is the wrong lever. A Workspace API is reached by sharing something
/// with the service account, or by acting as a person who already has it; a
/// Cloud API is reached by a role binding, and delegating to a Workspace user
/// would only swap the service account's bindings for that person's. So there
/// is no `subject` here to set by mistake — a `--var subject=` is refused as
/// unknown rather than quietly turning the token into somebody's.
fn google_cloud(spec: GoogleCloud<'_>) -> Profile {
    let GoogleCloud {
        id,
        title,
        summary,
        base_url,
        property,
        override_path,
        role,
        levels,
        note,
    } = spec;
    // Where only Google's catch-all scopes exist, the token is good for every
    // Cloud API the role reaches, and saying so is the point of the note.
    let read_scopes = &levels[0].scopes;
    let scope = if read_scopes.iter().any(|scope| scope == CLOUD_PLATFORM) {
        " Google offers this API no scope narrower than `cloud-platform`, which \
         also writes, and to every Cloud API the role reaches — so the role and \
         this ACL are the only narrowing there is, and there is no `write` level."
    } else if read_scopes
        .iter()
        .any(|scope| scope == CLOUD_PLATFORM_READ_ONLY)
    {
        " Its narrowest scope is `cloud-platform.read-only`, shared by every Cloud \
         API, so the role and this ACL are what keep the token to this one; its only \
         write scope is `cloud-platform`, so there is no `write` level."
    } else {
        ""
    };
    let write = if levels.iter().any(|level| level.name == "write") {
        " `write` needs a role that writes."
    } else {
        ""
    };
    Profile {
        id: id.into(),
        title: title.into(),
        vendor: "Google".into(),
        summary: summary.into(),
        default_name: id.into(),
        credential: Credential {
            about: "the service-account JSON key, exactly as Google issues it".into(),
            url: "https://console.cloud.google.com/iam-admin/serviceaccounts".into(),
        },
        vars: vec![],
        service: Service::Http {
            base_url: base_url.into(),
            auth: AuthTemplate::ServiceAccountJwt { subject_var: None },
        },
        access: levels,
        note: Some(format!(
            "Grant the service account `{role}` on the project for `read` — a key with no \
             binding authenticates and then 403s, and it is the role, not the level, that \
             decides how far a call reaches. `roles/viewer` works too, but reads every \
             service in the project.{write}{scope} Nothing is delegated: a Cloud API \
             authorizes the service account itself, so this profile has no `subject`. \
             gcloud works through the proxy with no login of its own: `gcloud config set \
             auth/access_token_file ~/.config/agent-iap/token` (the agent's token file — \
             gcloud strips the newline) and `gcloud config set \
             api_endpoint_overrides/{property} http://<proxy>/{id}/{override_path}`, with \
             the upstream's own name if it was added `--as` another. gcloud then sends the \
             agent's token as the bearer and the proxy swaps in the service account's. \
             {note}"
        )),
        probe: None,
    }
}

/// The Cloud infrastructure APIs, read-only by default.
///
/// Scopes are the narrowest each API's discovery document lists for its GETs,
/// and the POSTs `read` allows are the ones that document accepts under that
/// read-only scope and that change nothing — `testIamPermissions`,
/// `getIamPolicy` and the queries. Where the read-only scope is wider than
/// that (Resource Manager takes `cloud-platform.read-only` for creating a
/// lien), the ACL is what holds the line, which is why these are named paths
/// and not `POST /**`.
fn google_cloud_profiles() -> Vec<Profile> {
    const COMPUTE_QUERIES: &[&str] = &[
        "/compute/*/**/testIamPermissions",
        "/compute/*/**/getHealth",
        "/compute/*/**/listInstances",
        "/compute/*/**/listManagedInstances",
        "/compute/*/**/listPerInstanceConfigs",
        "/compute/*/**/listNetworkEndpoints",
        "/compute/*/**/listNodes",
        "/compute/*/**/operations/*/wait",
        "/compute/*/**/routers/*/preview",
    ];
    const RESOURCE_MANAGER_QUERIES: &[&str] = &[
        "/v1/**/*:getIamPolicy",
        "/v3/**/*:getIamPolicy",
        "/v1/**/*:testIamPermissions",
        "/v3/**/*:testIamPermissions",
        "/v1/projects/*:getAncestry",
        "/v1/**/*:getOrgPolicy",
        "/v1/**/*:getEffectiveOrgPolicy",
        "/v1/**/*:listOrgPolicies",
        "/v1/**/*:listAvailableOrgPolicyConstraints",
        "/v1/organizations:search",
    ];
    const IAM_QUERIES: &[&str] = &[
        "/v1/**/*:getIamPolicy",
        "/v1/**/*:testIamPermissions",
        "/v1/roles:queryGrantableRoles",
        "/v1/permissions:queryTestablePermissions",
        "/v1/iamPolicies:queryAuditableServices",
        "/v1/iamPolicies:lintPolicy",
    ];
    // Each of these hands the caller something that acts as a service account
    // away from this proxy, and goes on working after the agent's token is
    // revoked: a signed JWT or blob, or a key.
    const IAM_MINTS: &[&str] = &[
        "/v1/projects/*/serviceAccounts/*:signJwt",
        "/v1/projects/*/serviceAccounts/*:signBlob",
        "/v1/projects/*/serviceAccounts/*/keys",
        "/v1/projects/*/serviceAccounts/*/keys:upload",
    ];
    const MONITORING_QUERIES: &[&str] = &[
        "/v3/projects/*/timeSeries:query",
        "/v1/projects/*/location/*/prometheus/api/v1/query",
        "/v1/projects/*/location/*/prometheus/api/v1/query_range",
        "/v1/projects/*/location/*/prometheus/api/v1/query_exemplars",
        "/v1/projects/*/location/*/prometheus/api/v1/series",
        "/v1/projects/*/location/*/prometheus/api/v1/labels",
    ];
    const PUBSUB_CONSUME: &[&str] = &[
        "/v1/projects/*/subscriptions/*:pull",
        "/v1/projects/*/subscriptions/*:acknowledge",
        "/v1/projects/*/subscriptions/*:modifyAckDeadline",
    ];
    const SECRET_PAYLOADS: &[&str] = &["/v1/**/versions/*:access"];
    const REDIS_AUTH: &[&str] = &["/v1/projects/*/locations/*/instances/*/authString"];
    // What `redis.read-only` is accepted for, and nothing it is not.
    const REDIS_READS: &[&str] = &[
        "/v1/projects/*/locations/*/instances",
        "/v1/projects/*/locations/*/instances/*",
        "/v1/projects/*/locations/*/backupCollections",
        "/v1/projects/*/locations/*/backupCollections/**",
    ];
    const COMPUTE_READ: &str = "https://www.googleapis.com/auth/compute.readonly";
    const COMPUTE: &str = "https://www.googleapis.com/auth/compute";
    const CONTAINER_READ: &str = "https://www.googleapis.com/auth/container.read-only";
    const CONTAINER: &str = "https://www.googleapis.com/auth/container";
    const SQL: &str = "https://www.googleapis.com/auth/sqlservice.admin";
    const REDIS_READ: &str = "https://www.googleapis.com/auth/redis.read-only";
    const REDIS: &str = "https://www.googleapis.com/auth/redis.read-write";
    const MONITORING_READ: &str = "https://www.googleapis.com/auth/monitoring.read";
    const MONITORING: &str = "https://www.googleapis.com/auth/monitoring";
    const DNS_READ: &str = "https://www.googleapis.com/auth/ndev.clouddns.readonly";
    const DNS: &str = "https://www.googleapis.com/auth/ndev.clouddns.readwrite";
    const PUBSUB: &str = "https://www.googleapis.com/auth/pubsub";

    vec![
        google_cloud(GoogleCloud {
            id: "google-cloud-logging",
            title: "Google Cloud Logging",
            summary: "Read log entries out of Cloud Logging.",
            base_url: "https://logging.googleapis.com",
            property: "logging",
            override_path: "",
            role: "roles/logging.viewer",
            levels: vec![access(
                "read",
                "list entries — `entries:list` is a POST",
                &["https://www.googleapis.com/auth/logging.read"],
                vec![
                    rule("reads", &["GET"], &["/v2/**"], "allow"),
                    rule("list-entries", &["POST"], &["/v2/entries:list"], "allow"),
                ],
            )],
            note: "`entries:list` reads with a POST, and `read` allows it. \
                   `roles/logging.viewer` does not read Data Access audit logs; that is \
                   `roles/logging.privateLogViewer`.",
        }),
        google_cloud(GoogleCloud {
            id: "google-cloud-storage",
            title: "Google Cloud Storage",
            summary: "Read objects and bucket metadata.",
            base_url: "https://storage.googleapis.com",
            property: "storage",
            override_path: "storage/v1/",
            role: "roles/storage.objectViewer",
            levels: vec![
                access(
                    "read",
                    "get objects and list buckets",
                    &["https://www.googleapis.com/auth/devstorage.read_only"],
                    vec![rule("reads", &["GET"], &["/**"], "allow")],
                ),
                access(
                    "write",
                    "also upload and delete",
                    &["https://www.googleapis.com/auth/devstorage.read_write"],
                    vec![rule("all", &["*"], &["/**"], "allow")],
                ),
            ],
            note: "Storage roles can be granted on one bucket instead of the project, \
                   which is the narrower of the two; listing buckets also takes \
                   `roles/storage.bucketViewer`. These rules name no bucket, so the \
                   binding is what keeps it to one.",
        }),
        google_cloud(GoogleCloud {
            id: "google-cloud-compute",
            title: "Google Compute Engine",
            summary: "Instances, disks, networks, firewalls, routers and NAT, load balancers.",
            base_url: "https://compute.googleapis.com",
            property: "compute",
            override_path: "compute/v1/",
            role: "roles/compute.viewer",
            levels: vec![
                access(
                    "read",
                    "every GET, plus the POSTs that only report — health, group members, \
                     `testIamPermissions`, waiting on an operation; batch denied",
                    &[COMPUTE_READ],
                    vec![
                        rule("batch", &["*"], &["/batch/**"], "deny"),
                        rule("reads", &["GET"], &["/compute/*/**"], "allow"),
                        rule("queries", &["POST"], COMPUTE_QUERIES, "allow"),
                    ],
                ),
                access(
                    "write",
                    "everything under `compute/`",
                    &[COMPUTE],
                    vec![rule("all", &["*"], &["/compute/*/**"], "allow")],
                ),
            ],
            note: "The override carries the API path — `…/google-cloud-compute/compute/v1/` — \
                   because gcloud's compute client does. Also set `gcloud config set \
                   compute/disable_batch_request true`: gcloud otherwise sends some \
                   requests as one batch to `/batch/compute/v1` at the root of the proxy \
                   rather than under the upstream, where nothing is enrolled, and a batch's \
                   sub-requests are invisible to the ACL anyway, so `read` denies \
                   `/batch/**` by name. `compute.readonly` cannot read the two Shared VPC \
                   lookups, `projects/<p>/getXpnHost` and `getXpnResources`; Google wants \
                   `compute` for those.",
        }),
        google_cloud(GoogleCloud {
            id: "google-cloud-container",
            title: "Google Kubernetes Engine",
            summary: "Clusters, node pools and their operations — the GKE control plane API.",
            base_url: "https://container.googleapis.com",
            property: "container",
            override_path: "",
            role: "roles/container.viewer",
            levels: vec![
                access(
                    "read",
                    "every GET",
                    &[CONTAINER_READ],
                    vec![rule("reads", &["GET"], &["/v1/**", "/v1beta1/**"], "allow")],
                ),
                access(
                    "write",
                    "also create, resize, upgrade and delete",
                    &[CONTAINER],
                    vec![rule("all", &["*"], &["/v1/**", "/v1beta1/**"], "allow")],
                ),
            ],
            note: "This is the API that describes clusters, not the clusters' own \
                   Kubernetes API: `kubectl` talks to each cluster's endpoint with a Google \
                   token, which this profile does not front and the agent does not hold, \
                   so `gcloud container clusters get-credentials` produces a kubeconfig \
                   that cannot authenticate.",
        }),
        google_cloud(GoogleCloud {
            id: "google-cloud-sql",
            title: "Google Cloud SQL Admin API",
            summary: "Instances, replicas, databases, users, backups and operations.",
            base_url: "https://sqladmin.googleapis.com",
            property: "sql",
            override_path: "",
            role: "roles/cloudsql.viewer",
            levels: vec![
                access(
                    "read",
                    "every GET",
                    &[SQL],
                    vec![rule(
                        "reads",
                        &["GET"],
                        &["/sql/v1beta4/**", "/v1/**"],
                        "allow",
                    )],
                ),
                access(
                    "write",
                    "everything — SQL execution and client certificates included",
                    &[SQL],
                    vec![rule("all", &["*"], &["/sql/v1beta4/**", "/v1/**"], "allow")],
                ),
            ],
            note: "gcloud's property is `sql`, not `sqladmin`. gcloud speaks \
                   `sql/v1beta4/…` and the newer clients `/v1/…`; both are covered. Google \
                   has no read-only Cloud SQL scope, so `read` and `write` both ask for \
                   `sqlservice.admin`, which can do anything to any instance the role \
                   reaches — the role and this ACL are what make `read` read-only. `write` \
                   includes `instances/<i>/executeSql`, which runs SQL as a database user, \
                   and `:generateEphemeralCert`, which hands the caller a client \
                   certificate for the instance.",
        }),
        google_cloud(GoogleCloud {
            id: "google-cloud-redis",
            title: "Google Memorystore for Redis",
            summary: "Redis instances and backups.",
            base_url: "https://redis.googleapis.com",
            property: "redis",
            override_path: "",
            role: "roles/redis.viewer",
            levels: vec![
                access(
                    "read",
                    "instances and backups, without the AUTH string",
                    &[REDIS_READ],
                    vec![
                        rule("auth-string", &["*"], REDIS_AUTH, "deny"),
                        rule("reads", &["GET"], REDIS_READS, "allow"),
                    ],
                ),
                access(
                    "write",
                    "everything — clusters, operations and the AUTH string included",
                    &[REDIS],
                    vec![rule("all", &["*"], &["/v1/**"], "allow")],
                ),
            ],
            note: "`redis.read-only` reaches instances and backups and nothing else: \
                   clusters (Memorystore for Redis Cluster), operations and the location \
                   list answer 403 to it however the ACL reads, so `read` does not list \
                   them, and `gcloud redis operations` and `regions list` fail at that \
                   level. Reading those takes `write`'s `redis.read-write` scope, with the \
                   role kept at `roles/redis.viewer` so that IAM keeps it read-only. \
                   `…/instances/<i>/authString` is a GET that returns the instance's AUTH \
                   password, and the read-only scope is enough to call it, so `read` \
                   denies it by name.",
        }),
        google_cloud(GoogleCloud {
            id: "google-cloud-monitoring",
            title: "Google Cloud Monitoring",
            summary: "Metrics, time series, PromQL, alert policies, uptime checks, dashboards.",
            base_url: "https://monitoring.googleapis.com",
            property: "monitoring",
            override_path: "",
            role: "roles/monitoring.viewer",
            levels: vec![
                access(
                    "read",
                    "every GET, plus MQL and PromQL queries — which are POSTs",
                    &[MONITORING_READ],
                    vec![
                        rule("reads", &["GET"], &["/v3/**", "/v1/**"], "allow"),
                        rule("queries", &["POST"], MONITORING_QUERIES, "allow"),
                    ],
                ),
                access(
                    "write",
                    "also alert policies, uptime checks, channels, dashboards and metric data",
                    &[MONITORING],
                    vec![rule("all", &["*"], &["/v3/**", "/v1/**"], "allow")],
                ),
            ],
            note: "`timeSeries:query` and the PromQL endpoints under \
                   `/v1/projects/<p>/location/global/prometheus/api/v1/` read with a POST, \
                   like Cloud Logging's `entries:list`, and `read` allows them. \
                   `monitoring.write` would only write metric data; `write` asks for \
                   `monitoring`, which configures everything.",
        }),
        google_cloud(GoogleCloud {
            id: "google-cloud-resource-manager",
            title: "Google Cloud Resource Manager",
            summary: "Projects, folders, organizations, their IAM policies, tags and liens.",
            base_url: "https://cloudresourcemanager.googleapis.com",
            property: "cloudresourcemanager",
            override_path: "",
            role: "roles/browser",
            levels: vec![access(
                "read",
                "every GET, plus the IAM and org-policy reads — which are POSTs",
                &[CLOUD_PLATFORM_READ_ONLY],
                vec![
                    rule("reads", &["GET"], &["/v1/**", "/v3/**"], "allow"),
                    rule("queries", &["POST"], RESOURCE_MANAGER_QUERIES, "allow"),
                ],
            )],
            note: "`roles/browser` reads the hierarchy; reading a project's IAM policy \
                   (`:getIamPolicy`) also needs `roles/iam.securityReviewer`. Google \
                   accepts `cloud-platform.read-only` for creating and deleting a lien, \
                   so even the scope is not read-only here; `read` allows neither. \
                   `verify` searches projects, which answers 200 with an empty list for a \
                   good key with no binding.",
        })
        .probing("/v3/projects:search"),
        google_cloud(GoogleCloud {
            id: "google-cloud-iam",
            title: "Google Cloud IAM",
            summary: "Service accounts, their keys' metadata, roles, deny policies.",
            base_url: "https://iam.googleapis.com",
            property: "iam",
            override_path: "",
            role: "roles/iam.securityReviewer",
            levels: vec![access(
                "read",
                "every GET, plus the policy and permission queries — which are POSTs; \
                 signing and key creation denied",
                &[CLOUD_PLATFORM],
                vec![
                    rule("mints", &["POST"], IAM_MINTS, "deny"),
                    rule("reads", &["GET"], &["/v1/**", "/v2/**"], "allow"),
                    rule("queries", &["POST"], IAM_QUERIES, "allow"),
                ],
            )],
            note: "`:signJwt`, `:signBlob` and creating or uploading a service-account key \
                   each produce something that acts as a service account outside this \
                   proxy and outlives the agent's token, so `read` denies them by name \
                   rather than leaving them to an `ask` somebody might wave through; \
                   `roles/iam.securityReviewer` holds none of those permissions either. \
                   Short-lived tokens come from `iamcredentials.googleapis.com`, another \
                   host no profile fronts. `verify` lists Google's predefined roles, which \
                   any valid credential may.",
        })
        .probing("/v1/roles?pageSize=1"),
        google_cloud(GoogleCloud {
            id: "google-cloud-dns",
            title: "Google Cloud DNS",
            summary: "Managed zones, record sets, policies and response policies.",
            base_url: "https://dns.googleapis.com",
            property: "dns",
            override_path: "dns/v1/",
            role: "roles/dns.reader",
            levels: vec![
                access(
                    "read",
                    "every GET, plus a zone's `getIamPolicy` and `testIamPermissions`",
                    &[DNS_READ],
                    vec![
                        rule("reads", &["GET"], &["/dns/*/**"], "allow"),
                        rule(
                            "queries",
                            &["POST"],
                            &[
                                "/dns/*/projects/*/managedZones/*:getIamPolicy",
                                "/dns/*/projects/*/managedZones/*:testIamPermissions",
                            ],
                            "allow",
                        ),
                    ],
                ),
                access(
                    "write",
                    "also zones, record changes and policies",
                    &[DNS],
                    vec![rule("all", &["*"], &["/dns/*/**"], "allow")],
                ),
            ],
            note: "The override carries the API path, as gcloud's own default does — \
                   `…/google-cloud-dns/dns/v1/`.",
        }),
        google_cloud(GoogleCloud {
            id: "google-cloud-pubsub",
            title: "Google Cloud Pub/Sub",
            summary: "Topics, subscriptions, snapshots and schemas — configuration, not messages.",
            base_url: "https://pubsub.googleapis.com",
            property: "pubsub",
            override_path: "",
            role: "roles/pubsub.viewer",
            levels: vec![
                access(
                    "read",
                    "every GET and `testIamPermissions`; pulling and acking denied",
                    &[PUBSUB],
                    vec![
                        rule("consume", &["POST"], PUBSUB_CONSUME, "deny"),
                        rule("reads", &["GET"], &["/v1/**"], "allow"),
                        rule(
                            "queries",
                            &["POST"],
                            &["/v1/**/*:testIamPermissions"],
                            "allow",
                        ),
                    ],
                ),
                access(
                    "write",
                    "everything — publishing and pulling included",
                    &[PUBSUB],
                    vec![rule("all", &["*"], &["/v1/**"], "allow")],
                ),
            ],
            note: "Pub/Sub has one scope, `pubsub`, for reading and writing alike, so \
                   the role and this ACL are what keep `read` read-only. Pulling is not \
                   reading: a pull leases messages away from the subscription's real \
                   consumer until their ack deadline passes, and an acknowledge removes \
                   them for good, so `read` denies `:pull`, `:acknowledge` and \
                   `:modifyAckDeadline` by name.",
        }),
        google_cloud(GoogleCloud {
            id: "google-cloud-secret-manager",
            title: "Google Secret Manager",
            summary: "Secrets and versions — metadata only at `read`, never a payload.",
            base_url: "https://secretmanager.googleapis.com",
            property: "secretmanager",
            override_path: "",
            role: "roles/secretmanager.viewer",
            levels: vec![access(
                "read",
                "secret and version metadata and `testIamPermissions`; `:access` denied",
                &[CLOUD_PLATFORM],
                vec![
                    rule("payloads", &["*"], SECRET_PAYLOADS, "deny"),
                    rule("reads", &["GET"], &["/v1/**"], "allow"),
                    rule(
                        "queries",
                        &["POST"],
                        &["/v1/**/*:testIamPermissions"],
                        "allow",
                    ),
                ],
            )],
            note: "`…/versions/<v>:access` returns the secret itself and is a GET like \
                   every other read here, so `read` denies it by name, before the rule \
                   that allows GETs; `roles/secretmanager.viewer` lacks \
                   `secretmanager.versions.access` too, so it takes both to change. gcloud's \
                   property is `secretmanager`, for `gcloud secrets`. Regional secrets are \
                   on `secretmanager.<location>.rep.googleapis.com`, another host this \
                   profile does not front.",
        }),
        google_cloud(GoogleCloud {
            id: "google-cloud-artifact-registry",
            title: "Google Artifact Registry",
            summary: "Repositories, packages, versions, tags and file metadata.",
            base_url: "https://artifactregistry.googleapis.com",
            property: "artifactregistry",
            override_path: "",
            role: "roles/artifactregistry.reader",
            levels: vec![access(
                "read",
                "every GET and `testIamPermissions`",
                &[CLOUD_PLATFORM_READ_ONLY],
                vec![
                    rule("reads", &["GET"], &["/v1/**"], "allow"),
                    rule(
                        "queries",
                        &["POST"],
                        &["/v1/**/*:testIamPermissions"],
                        "allow",
                    ),
                ],
            )],
            note: "This is the registry's management API. Pulling an image or a package \
                   goes to `<location>-docker.pkg.dev` (or `-npm`, `-python`, …) with a \
                   token exchange of its own, which no profile fronts. A file's bytes are \
                   reachable here, though: `…/files/<f>:download` is a GET, and \
                   `roles/artifactregistry.reader` may download.",
        }),
    ]
}

fn cloudflare_mcp(slug: &str, host: &str, title: &str, summary: &str) -> Profile {
    Profile {
        id: format!("cloudflare-mcp-{slug}"),
        title: title.into(),
        vendor: "Cloudflare".into(),
        summary: summary.into(),
        default_name: format!("cf-{slug}"),
        credential: Credential {
            about: "nothing up front — `mcp-remote` opens a browser for Cloudflare's OAuth \
                    flow on first use and caches the grant"
                .into(),
            url: "https://developers.cloudflare.com/agents/model-context-protocol/".into(),
        },
        vars: vec![],
        service: Service::McpStdio {
            command: "npx".into(),
            args: vec![
                "-y".into(),
                "mcp-remote".into(),
                format!("https://{host}/mcp"),
            ],
            env: vec![],
        },
        access: vec![
            access(
                "read",
                "read-only tools",
                &[],
                vec![
                    // Cloudflare's MCP tools are underscore-named — `zones_list`,
                    // `workers_get_worker`, `query_worker_observability`.
                    rule(
                        "reads",
                        &["tools/call"],
                        &[
                            "get_*",
                            "*_get",
                            "*_get_*",
                            "list_*",
                            "*_list",
                            "search_*",
                            "*_search",
                            "query_*",
                            "*_query",
                            "*_read",
                            "*_analytics",
                        ],
                        "allow",
                    ),
                    rule("other-tools", &["tools/call"], &["**"], "ask"),
                ],
            ),
            access(
                "write",
                "every tool the server exposes",
                &[],
                vec![rule("tools", &["tools/call"], &["**"], "allow")],
            ),
            access(
                "ask",
                "prompt for every tool call",
                &[],
                vec![rule("tools", &["tools/call"], &["**"], "ask")],
            ),
        ],
        note: Some(
            "Cloudflare's hosted MCP servers authenticate with an interactive OAuth flow, \
             not an API token, so this profile runs them through `mcp-remote` rather than \
             fronting the endpoint directly. That means the OAuth grant lives in the \
             child's cache, outside the proxy — the proxy still sees and rules on every \
             JSON-RPC message, but it is not what holds the credential. For a credential \
             the proxy does hold, use the `cloudflare` REST profile."
                .into(),
        ),
        probe: None,
    }
}

/// A plain bearer-token REST API: the shape most vendors ship.
/// The shape most vendors ship: one base URL, one bearer token, three levels.
struct BearerApi<'a> {
    id: &'a str,
    title: &'a str,
    vendor: &'a str,
    summary: &'a str,
    base_url: &'a str,
    credential: Credential,
    read_paths: &'a [&'a str],
    write_paths: &'a [&'a str],
}

fn bearer_api(spec: BearerApi<'_>) -> Profile {
    let BearerApi {
        id,
        title,
        vendor,
        summary,
        base_url,
        credential,
        read_paths,
        write_paths,
    } = spec;
    Profile {
        id: id.into(),
        title: title.into(),
        vendor: vendor.into(),
        summary: summary.into(),
        default_name: id.into(),
        credential,
        vars: vec![],
        service: Service::Http {
            base_url: base_url.into(),
            auth: AuthTemplate::Bearer,
        },
        access: vec![
            access(
                "read",
                "GET only",
                &[],
                vec![rule("reads", &["GET"], read_paths, "allow")],
            ),
            access(
                "write",
                "every method",
                &[],
                vec![rule("all", &["*"], write_paths, "allow")],
            ),
            access(
                "ask-writes",
                "reads allowed, anything else prompts, DELETE denied",
                &[],
                vec![
                    rule("reads", &["GET"], read_paths, "allow"),
                    rule("deletes", &["DELETE"], write_paths, "deny"),
                    rule("writes", &["*"], write_paths, "ask"),
                ],
            ),
        ],
        note: None,
        probe: None,
    }
}

/// What `read`, `records`, `ask-writes` and `write` mean for the Stripe API.
///
/// The thing an operator is deciding about Stripe is not "may it write" but
/// "may it move money": an agent keeping the catalogue and the customer list
/// tidy needs none of the endpoints that charge, refund, pay out or transfer,
/// and those are the ones a mistake cannot be taken back from.
fn stripe_access() -> Vec<Access> {
    // Each of these answers with something that acts as the account, or as a
    // connected account, outside this proxy — a key, a token, a signed-in
    // Dashboard link, a stored secret. Handing one to the agent is handing it
    // a credential, so no level allows them, `write` included. Apps secrets
    // are a GET (`/v1/apps/secrets/find`), which is why this comes before
    // the rule that allows reads.
    const CREDENTIALS: &[&str] = &[
        "/v1/ephemeral_keys",
        "/v1/ephemeral_keys/*",
        "/v1/terminal/connection_tokens",
        "/v1/account_links",
        "/v1/account_sessions",
        "/v1/accounts/*/login_links",
        "/v1/apps/secrets",
        "/v1/apps/secrets/**",
    ];
    // A standing push of every event to a URL nobody here reviews, which does
    // not stop when the agent's token is revoked.
    const PUSH: &[&str] = &[
        "/v1/webhook_endpoints",
        "/v1/webhook_endpoints/*",
        "/v2/core/event_destinations",
        "/v2/core/event_destinations/**",
    ];
    // Records that describe what is sold and to whom. Creating or editing one
    // charges nobody; subscriptions and invoices are left out because both do.
    const RECORDS: &[&str] = &[
        "/v1/customers",
        "/v1/customers/*",
        "/v1/products",
        "/v1/products/*",
        "/v1/prices",
        "/v1/prices/*",
        "/v1/coupons",
        "/v1/coupons/*",
        "/v1/promotion_codes",
        "/v1/promotion_codes/*",
    ];
    // POSTs that only compute: an upcoming invoice, rendered and not created.
    const PREVIEWS: &[&str] = &["/v1/invoices/create_preview"];
    const ALL: &[&str] = &["/v1/**", "/v2/**"];
    let credentials = || rule("credentials", &["*"], CREDENTIALS, "deny");
    let reads = || rule("reads", &["GET"], ALL, "allow");
    let previews = || rule("previews", &["POST"], PREVIEWS, "allow");
    vec![
        access(
            "read",
            "every GET, and invoice previews",
            &[],
            vec![credentials(), reads(), previews()],
        ),
        access(
            "records",
            "also create and edit customers, products, prices, coupons and promotion codes; \
             money movement and webhooks prompt, DELETE is refused",
            &[],
            vec![
                credentials(),
                reads(),
                previews(),
                rule("push", &["*"], PUSH, "ask"),
                rule("records", &["POST"], RECORDS, "allow"),
                rule("deletes", &["DELETE"], ALL, "deny"),
                rule("writes", &["*"], ALL, "ask"),
            ],
        ),
        access(
            "ask-writes",
            "reads allowed, anything else prompts, DELETE denied",
            &[],
            vec![
                credentials(),
                reads(),
                previews(),
                rule("deletes", &["DELETE"], ALL, "deny"),
                rule("writes", &["*"], ALL, "ask"),
            ],
        ),
        access(
            "write",
            "every endpoint but the ones that mint a credential",
            &[],
            vec![credentials(), rule("all", &["*"], ALL, "allow")],
        ),
    ]
}

/// What `read` and `write` mean for Stripe's MCP server.
fn stripe_mcp_access() -> Vec<Access> {
    const READS: &[&str] = &[
        "stripe_api_search",
        "stripe_api_details",
        "stripe_api_read",
        "get_stripe_account_info",
        "get_balance_summary",
        "search_stripe_documentation",
        "stripe_implementation_planner",
    ];
    // Treasury tools that send money out of the account, and Atlas, which
    // incorporates a company. None of them is a read, and `stripe_api_write`
    // at least passes through the key's own approval rules.
    const MONEY: &[&str] = &[
        "send_money",
        "transfer_money",
        "convert_currency",
        "setup_recipient",
        "atlas_company_formation",
    ];
    vec![
        access(
            "read",
            "the tools that look things up; money movers refused, everything else prompts",
            &[],
            vec![
                rule("reads", &["tools/call"], READS, "allow"),
                rule("money", &["tools/call"], MONEY, "deny"),
                rule("other-tools", &["tools/call"], &["**"], "ask"),
            ],
        ),
        access(
            "write",
            "every tool; the ones that move money or form a company still prompt",
            &[],
            vec![
                rule("money", &["tools/call"], MONEY, "ask"),
                rule("tools", &["tools/call"], &["**"], "allow"),
            ],
        ),
    ]
}

/// What both Shopify profiles say about the API itself, whichever way the
/// token arrives.
const SHOPIFY_NOTE: &str = "The app's access scopes, chosen when it was set up, are the real \
     limit: the ACL sees a path, and most of what an agent does on Shopify is GraphQL, which \
     is one `POST /graphql.json` whether it reads a product or deletes one. So `read` allows \
     REST GETs and prompts for every GraphQL call; `graphql` allows GraphQL outright, bounded \
     only by those scopes, and still prompts for REST writes. REST has been legacy since \
     October 2024 and new features are GraphQL-only. Storefront access tokens are a \
     credential handed back to the caller, so every level denies the REST endpoints that \
     list or mint them — GraphQL's `storefrontAccessTokenCreate` goes through `graphql` \
     unseen, and only leaving the `unauthenticated_*` scopes off the app stops it. The \
     version is part of the address: Shopify releases one a quarter and supports each for \
     at least twelve months, then answers a retired one with the oldest it still supports \
     rather than an error — the `X-Shopify-API-Version` response header says which you got, \
     and moving on is `--var version=…` on a new enrolment or an edit to `base_url`. Bulk \
     operation results and staged uploads live on Google Cloud Storage, not on the store, and \
     the Storefront and Customer Account APIs take other credentials; none of them is this \
     upstream. One upstream is one store: enrol another `--as shopify-<store>`.";

fn shopify_vars() -> Vec<Var> {
    vec![
        Var {
            check: Some(shopify_store),
            ..v(
                "store",
                "the store's permanent `myshopify.com` subdomain — `acme` for \
                 `acme.myshopify.com`, under Settings → Domains. Not a custom domain: the \
                 Admin API answers only on `myshopify.com`.",
                None,
            )
        },
        Var {
            check: Some(shopify_version),
            ..v(
                "version",
                "the Admin API version, `YYYY-MM` for a quarterly release (`01`, `04`, `07` \
                 or `10`). Each is supported for at least twelve months.",
                Some("2026-10"),
            )
        },
    ]
}

/// A `myshopify.com` subdomain, and nothing that would turn the base URL into
/// a different host — a scheme, a dot, a path.
fn shopify_store(value: &str) -> std::result::Result<(), String> {
    if value.ends_with(".myshopify.com") {
        return Err(format!(
            "just the subdomain — `{}`, without `.myshopify.com`",
            value.trim_end_matches(".myshopify.com")
        ));
    }
    let valid = !value.is_empty()
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if valid {
        Ok(())
    } else {
        Err("expected a `myshopify.com` subdomain: lowercase letters, digits and `-`".into())
    }
}

/// `YYYY-MM` on a quarterly month, or `unstable`. Anything else is a 404 on
/// every call from a store that is otherwise answering.
fn shopify_version(value: &str) -> std::result::Result<(), String> {
    if value == "unstable" {
        return Ok(());
    }
    match value.split_once('-') {
        Some((year, month))
            if year.len() == 4
                && year.chars().all(|c| c.is_ascii_digit())
                && matches!(month, "01" | "04" | "07" | "10") =>
        {
            Ok(())
        }
        _ => Err(
            "expected a release like `2026-10` — Shopify ships in January, April, July and \
             October — or `unstable`"
                .into(),
        ),
    }
}

/// What `read`, `graphql` and `write` mean for the Shopify Admin API.
fn shopify_access() -> Vec<Access> {
    // A storefront access token is a credential for the public Storefront
    // API, returned to whoever asked — by a GET as well as by the POST that
    // makes one. Denied before anything allows reads.
    const TOKENS: &[&str] = &[
        "/storefront_access_tokens.json",
        "/storefront_access_tokens/*.json",
    ];
    const GRAPHQL: &[&str] = &["/graphql.json"];
    let tokens = || rule("storefront-tokens", &["*"], TOKENS, "deny");
    let reads = || rule("reads", &["GET"], &["/**"], "allow");
    vec![
        access(
            "read",
            "REST GETs; every GraphQL call prompts, since a query and a mutation share a path",
            &[],
            vec![
                tokens(),
                reads(),
                rule("graphql", &["POST"], GRAPHQL, "ask"),
            ],
        ),
        access(
            "graphql",
            "also every GraphQL call, bounded by the app's scopes; REST writes prompt, REST \
             DELETE is refused",
            &[],
            vec![
                tokens(),
                reads(),
                rule("graphql", &["POST"], GRAPHQL, "allow"),
                rule("deletes", &["DELETE"], &["/**"], "deny"),
                rule("writes", &["*"], &["/**"], "ask"),
            ],
        ),
        access(
            "write",
            "every endpoint the app's scopes reach, but storefront tokens",
            &[],
            vec![tokens(), rule("all", &["*"], &["/**"], "allow")],
        ),
    ]
}

/// What `read`, `triage` and `write` mean for the Sentry REST API.
///
/// Shared by the hosted and self-hosted profiles because it is one API: the
/// deployment decides the host, not the paths, and a level that meant something
/// different depending on where Sentry runs would be a level nobody could
/// reason about.
fn sentry_rest_access() -> Vec<Access> {
    // Sentry's issue endpoints come in three spellings and always have: the
    // organization-wide one, the project-scoped one that predates it and is all
    // a 9.x install has, and the bare `/issues/<id>/` an issue's own URL
    // resolves to. A rule naming only the first works on sentry.io and covers
    // nothing on an older self-hosted instance.
    const ISSUES: &[&str] = &[
        "/organizations/*/issues/**",
        "/projects/*/*/issues/**",
        "/issues/**",
    ];
    vec![
        access(
            "read",
            "GET across the whole v0 API — `org:read`, `project:read` and `event:read`",
            &[],
            vec![rule("reads", &["GET"], &["/**"], "allow")],
        ),
        access(
            "triage",
            "reads, plus resolving, ignoring and assigning issues; DELETE denied, \
             anything else prompts",
            &[],
            vec![
                rule("reads", &["GET"], &["/**"], "allow"),
                // Resolve, ignore, assign and mute are one PUT with different
                // bodies, and they are the whole of what an agent watching
                // errors needs to write. `event:write` on the token; the ACL is
                // what keeps the same token from editing a project.
                rule("triage", &["PUT"], ISSUES, "allow"),
                rule("deletes", &["DELETE"], &["/**"], "deny"),
                rule("writes", &["*"], &["/**"], "ask"),
            ],
        ),
        access(
            "write",
            "every method across the whole API",
            &[],
            vec![rule("all", &["*"], &["/**"], "allow")],
        ),
    ]
}

/// What `read`, `post` and `write` mean for a Discourse forum.
fn discourse_access() -> Vec<Access> {
    // The admin panel is all GETs too, and it is where a forum keeps what it
    // does not show its members: email addresses, IP logs, staff action logs,
    // and backups you can download. A key belonging to an admin reaches all of
    // it, so a read level that allowed `GET /**` would hand an agent every
    // member's email address. Matched first, so the blanket rules below never
    // see it. `/logs` is Logster, the error log, which is admin-only as well.
    const ADMIN: &[&str] = &["/admin", "/admin/**", "/logs", "/logs/**"];
    // Every route answers with and without `.json`; the API documents the
    // suffix and a client may well leave it off.
    const POSTS: &[&str] = &["/posts", "/posts.json"];
    const UPLOADS: &[&str] = &["/uploads", "/uploads.json"];
    const POST_ACTIONS: &[&str] = &["/post_actions", "/post_actions.json"];
    vec![
        access(
            "read",
            "GET across the forum, minus the admin panel, which prompts",
            &[],
            vec![
                rule("admin", &["*"], ADMIN, "ask"),
                rule("reads", &["GET"], &["/**"], "allow"),
            ],
        ),
        access(
            "post",
            "reads, plus creating topics and replies, editing posts, liking and \
             uploading; DELETE denied, the admin panel and anything else prompts",
            &[],
            vec![
                rule("admin", &["*"], ADMIN, "ask"),
                rule("reads", &["GET"], &["/**"], "allow"),
                // A new topic, a reply and a private message are all this one
                // POST — the body's `archetype` and `target_recipients` tell
                // them apart, and no path rule can.
                rule("posts", &["POST"], POSTS, "allow"),
                rule("edits", &["PUT"], &["/posts/*"], "allow"),
                rule("likes", &["POST"], POST_ACTIONS, "allow"),
                rule("uploads", &["POST"], UPLOADS, "allow"),
                rule("deletes", &["DELETE"], &["/**"], "deny"),
                rule("writes", &["*"], &["/**"], "ask"),
            ],
        ),
        access(
            "write",
            "every method across the whole API, the admin panel included",
            &[],
            vec![rule("all", &["*"], &["/**"], "allow")],
        ),
    ]
}

/// One token reaches the Hub, Inference Providers and the MCP server, so the
/// three Hugging Face profiles ask for the same thing.
fn huggingface_token() -> Credential {
    Credential {
        about: "a user access token (`hf_…`) — fine-grained, scoped to the repos and \
                permissions this upstream needs"
            .into(),
        url: "https://huggingface.co/settings/tokens".into(),
    }
}

const HUGGINGFACE_HUB_NOTE: &str = "The token's own role is the real limit: a `read` token \
     cannot commit however the ACL reads, and a fine-grained token reaches only the repos, \
     namespaces and permissions it was given — enrol one of those rather than a classic \
     `write` token. Downloads are `GET /<repo>/resolve/<revision>/<file>` on this host, with \
     `datasets/` or `spaces/` in front for those repo types; the answer is a redirect to a \
     signed URL on Hugging Face's CDN or Xet storage, which the client fetches directly, so \
     the bytes never pass through the proxy and the audit log records the request for them. \
     For the same reason uploads are only half here: the commit is a POST to \
     `/api/<type>s/<repo>/commit/<revision>`, but large files go to LFS or Xet storage on \
     another host, using a short-lived token the Hub hands back — `read` refuses the GET \
     that mints the Xet one, and `ask-writes` asks about it. `write` still asks before a \
     Job or a Space hardware change, both of which bill the account while they run, and \
     before deleting or renaming a repo, changing its settings (which is where it turns \
     public or ungated) or setting a Space secret. Inference is a different host, \
     `router.huggingface.co`, and its own profile, `huggingface-inference`; Inference \
     Endpoints are a third, and no profile fronts them.";

const HUGGINGFACE_INFERENCE_NOTE: &str = "Every call is billed: the router forwards it to \
     whichever provider serves the model and charges the Hugging Face account, after the \
     monthly credits run out, so `inference` is a spend the same way an OpenAI key is. The \
     model names its provider — `org/model:provider`, or `:fastest` / `:cheapest` — and the \
     ACL sees only the path, so it cannot hold an agent to one provider or one model. \
     `inference` is `/v1/chat/completions`, the only task the router serves on its \
     OpenAI-compatible surface; embeddings, image, video and speech generation go to \
     per-provider routes the Hugging Face clients build, and those need `--access all`. \
     An `X-HF-Bill-To` header bills an organization instead of the token's owner, and \
     the ACL does not read headers. A fine-grained token needs the \"Make calls to Inference Providers\" \
     permission, without which a good token is a 403. No `verify` probe: the model list \
     answers without a token, so it proves nothing about one — check the token against \
     the `huggingface` profile's `/api/whoami-v2`, which is the same credential.";

/// What `read`, `ask-writes` and `write` mean for the Hugging Face Hub.
///
/// Almost everything an agent wants from the Hub is a GET — search, repo
/// metadata, the file tree, and the files themselves under `/resolve/` — so
/// `read` is every GET and HEAD. The exceptions run the other way: one GET
/// hands back a credential that writes, and a handful of POSTs and PUTs either
/// bill for compute or make something private public.
fn huggingface_access() -> Vec<Access> {
    // A short-lived token for Xet storage that can upload to the repo. It is
    // a GET, and it is handed to the caller rather than injected, so it would
    // otherwise come through `read` — this is why the rule precedes the reads.
    // The upload it pays for goes to Xet's own host, which the proxy never
    // sees.
    // Buckets mint theirs without a revision, so both spellings.
    const WRITE_TOKENS: &[&str] = &["/api/**/xet-write-token", "/api/**/xet-write-token/**"];
    // POSTs that only look: `huggingface_hub` asks for many files' metadata in
    // one `paths-info` call rather than a GET each.
    const READ_POSTS: &[&str] = &["/api/*/**/paths-info/**"];
    // Paid hardware: a Job runs a container on the account's bill, and a
    // Space's hardware and sleep time decide what it costs while it runs.
    const COMPUTE: &[&str] = &[
        "/api/jobs/**",
        "/api/scheduled-jobs/**",
        "/api/spaces/**/hardware",
        "/api/spaces/**/sleeptime",
    ];
    // Things a mistake cannot be taken back from, or that put something on
    // view: deleting or renaming a repo, squashing its history, the settings
    // that flip it public or ungate it, and a Space's secrets, which its code
    // reads and can publish.
    const EXPOSE: &[&str] = &[
        "/api/repos/delete",
        "/api/repos/move",
        "/api/*/**/super-squash/**",
        "/api/*/**/settings",
        "/api/spaces/**/secrets",
    ];
    // Reading a Job's logs or a Space's runtime is free; only changing one
    // is what these lists are about.
    const CHANGES: &[&str] = &["POST", "PUT", "PATCH", "DELETE"];
    let write_tokens = |action| rule("write-tokens", &["*"], WRITE_TOKENS, action);
    let reads = || rule("reads", &["GET", "HEAD"], &["/**"], "allow");
    let read_posts = || rule("read-posts", &["POST"], READ_POSTS, "allow");
    vec![
        access(
            "read",
            "every GET and HEAD — search, metadata and downloads; nothing that writes",
            &[],
            vec![write_tokens("deny"), reads(), read_posts()],
        ),
        access(
            "ask-writes",
            "reads allowed, anything else prompts, DELETE denied",
            &[],
            vec![
                write_tokens("ask"),
                reads(),
                read_posts(),
                rule("deletes", &["DELETE"], &["/**"], "deny"),
                rule("writes", &["*"], &["/**"], "ask"),
            ],
        ),
        access(
            "write",
            "every endpoint; paid compute, deleting, renaming or exposing a repo still prompt",
            &[],
            vec![
                rule("compute", CHANGES, COMPUTE, "ask"),
                rule("expose", CHANGES, EXPOSE, "ask"),
                rule("all", &["*"], &["/**"], "allow"),
            ],
        ),
    ]
}

/// What `read` and `write` mean for Hugging Face's MCP server.
fn huggingface_mcp_access() -> Vec<Access> {
    // The anonymous set by name, and the shape of the lookups an account can
    // switch on — `hf_doc_search`, `hf_papers_search`, `hf_job_get`.
    const READS: &[&str] = &[
        "hf_fs",
        "hf_whoami",
        "hub_repo_details",
        "hub_repo_search",
        "*_search",
        "*_details",
        "*_info",
        "*_get",
        "*_list",
        "*_read",
        "*_fetch",
    ];
    // They run a container on the account's compute credits.
    const COMPUTE: &[&str] = &["*job*", "*sandbox*"];
    vec![
        access(
            "read",
            "the tools that look things up; everything else prompts",
            &[],
            vec![
                rule("reads", &["tools/call"], READS, "allow"),
                rule("other-tools", &["tools/call"], &["**"], "ask"),
            ],
        ),
        access(
            "write",
            "every tool; Jobs and sandboxes still prompt",
            &[],
            vec![
                rule("reads", &["tools/call"], READS, "allow"),
                rule("compute", &["tools/call"], COMPUTE, "ask"),
                rule("tools", &["tools/call"], &["**"], "allow"),
            ],
        ),
    ]
}

const BALENA_NOTE: &str = "A balena API key is its owner, whole: it reaches every fleet, \
     device and organization the user can, and the ACL cannot narrow it by fleet — the \
     resources are addressed by id (`/v7/device(123)`) or by an OData `$filter` in the query \
     string, and rules see the path alone. Where \"which fleets\" has to be a real limit, \
     enrol a key belonging to a user who is a member of only those. For the same reason \
     `read` reads environment and service variables, which is where fleets tend to keep \
     their secrets: `/v7/device_environment_variable` is a GET, and so is `$expand` on \
     `/v7/device`, which no path rule can tell apart from listing devices. Three GETs hand \
     back a credential rather than data, and are refused at `read` and `operate` and asked \
     about above them: `/user/v1/refresh-token` mints a new session token, `/auth/v1/token` \
     a registry token, and `/download-config` a device `config.json`, which carries a \
     provisioning key for the fleet; so are the `/api-key/…` POSTs that create keys. \
     Device actions are POSTs to `/supervisor/…`, relayed to the device over the VPN, and \
     the device is named in the body — an `appId` there instead of a `uuid` is every \
     device in the fleet at once, and the ACL cannot see which. `operate` allows identify, \
     restart, reboot and update, and asks before a shutdown, which nothing can undo \
     remotely, and a purge, which deletes the app's data. `write` \
     still asks before both, before deleting a fleet, device, release or organization, and \
     before anything that grants access — memberships, invites, teams and SSH public keys, \
     the last of which opens a shell on every device the user reaches. Not through this \
     upstream: host OS updates (`actions.…`), `balena push` (the builder), image pulls \
     (the registry), `balena ssh` and public device URLs are other hosts, and the \
     dashboard is a browser. Turning a public device URL on is a PATCH to the device, so \
     `write` allows it. Enrol an API key rather than the token `balena login` leaves \
     behind: a session token expires after seven days, and the first sign is a 401.";

/// What `read`, `operate`, `ask-writes` and `write` mean for the balena API,
/// on balenaCloud or on an openBalena install — the routes are the same
/// codebase.
fn balena_access() -> Vec<Access> {
    // Everything that hands back a credential. A key minted here would reach
    // the API without the proxy, and the three GETs would otherwise come
    // through `read`, which is why the rule precedes the reads.
    const CREDENTIALS: &[&str] = &[
        "/api-key/**",
        "/application/*/generate-api-key",
        "/user/v1/refresh-token",
        "/auth/v1/token",
        "/download-config",
        "/login_",
    ];
    // Device actions the supervisor answers that change nothing: the
    // supervisor proxy is a POST whatever the device is asked.
    const DEVICE_READS: &[&str] = &[
        "/supervisor/ping",
        "/supervisor/v1/device",
        "/supervisor/v1/healthy",
    ];
    // What an operator does to a misbehaving device, and can do again: blink
    // the LED, restart the app or one service, reboot, check for an update.
    const DEVICE_OPS: &[&str] = &[
        "/supervisor/v1/blink",
        "/supervisor/v1/restart",
        "/supervisor/v1/reboot",
        "/supervisor/v1/update",
        "/supervisor/v2/applications/*/restart-service",
        "/supervisor/v2/applications/*/start-service",
    ];
    // A shut-down device stays down until someone is standing next to it, and
    // a purge deletes the app's `/data`.
    const DEVICE_LOSS: &[&str] = &["/supervisor/v1/shutdown", "/supervisor/v1/purge"];
    // Removing the things a fleet is made of, whether by id or by `$filter`.
    const REMOVALS: &[&str] = &[
        "/v*/application",
        "/v*/application(*)",
        "/v*/device",
        "/v*/device(*)",
        "/v*/release",
        "/v*/release(*)",
        "/v*/organization",
        "/v*/organization(*)",
    ];
    // Who else gets in: members, invites, teams, and SSH keys, which open a
    // shell on every device their user reaches.
    const ACCESS: &[&str] = &[
        "/v*/*membership*",
        "/v*/invitee*",
        "/v*/*has_direct_access*",
        "/v*/team*",
        "/v*/*public_key*",
        "/v*/api_key*",
    ];
    const CHANGES: &[&str] = &["POST", "PUT", "PATCH", "DELETE"];
    let credentials = |action| rule("credentials", &["*"], CREDENTIALS, action);
    let reads = || rule("reads", &["GET", "HEAD"], &["/**"], "allow");
    let device_reads = || rule("device-reads", &["POST"], DEVICE_READS, "allow");
    vec![
        access(
            "read",
            "every GET — fleets, devices, releases, variables and logs; nothing that \
             writes or mints a key",
            &[],
            vec![credentials("deny"), reads(), device_reads()],
        ),
        access(
            "operate",
            "reads, plus identify, restart, reboot and update a device; anything else \
             prompts, DELETE denied",
            &[],
            vec![
                credentials("deny"),
                reads(),
                device_reads(),
                rule("device-ops", &["POST"], DEVICE_OPS, "allow"),
                rule("deletes", &["DELETE"], &["/**"], "deny"),
                rule("writes", &["*"], &["/**"], "ask"),
            ],
        ),
        access(
            "ask-writes",
            "reads allowed, anything else prompts, DELETE denied",
            &[],
            vec![
                credentials("ask"),
                reads(),
                device_reads(),
                rule("deletes", &["DELETE"], &["/**"], "deny"),
                rule("writes", &["*"], &["/**"], "ask"),
            ],
        ),
        access(
            "write",
            "every endpoint; minting keys, shutdown, purge, removals and access grants \
             still prompt",
            &[],
            vec![
                credentials("ask"),
                rule("device-loss", &["POST"], DEVICE_LOSS, "ask"),
                rule("removals", &["DELETE"], REMOVALS, "ask"),
                rule("access", CHANGES, ACCESS, "ask"),
                rule("all", &["*"], &["/**"], "allow"),
            ],
        ),
    ]
}

/// The same three levels for the MCP server, so `--access triage` means the
/// same thing whichever of the four Sentry profiles it is given to.
fn sentry_mcp_access() -> Vec<Access> {
    // The catalog moves — tools arrive with products — so `read` allows the
    // read-shaped verbs and sends the rest to `ask` rather than denying them.
    // `analyze_issue_with_seer` matches none of these on purpose: it is the one
    // read here that spends, so it prompts with the writes.
    const READS: &[&str] = &["whoami", "find_*", "get_*", "search_*", "*_details"];
    vec![
        access(
            "read",
            "the tools that look things up; everything else prompts",
            &[],
            vec![
                rule("reads", &["tools/call"], READS, "allow"),
                rule("other-tools", &["tools/call"], &["**"], "ask"),
            ],
        ),
        access(
            "triage",
            "also `update_issue` — resolve, ignore and assign — and nothing else",
            &[],
            vec![
                rule("reads", &["tools/call"], READS, "allow"),
                rule("triage", &["tools/call"], &["update_issue"], "allow"),
                rule("other-tools", &["tools/call"], &["**"], "ask"),
            ],
        ),
        access(
            "write",
            "every tool the server exposes",
            &[],
            vec![rule("tools", &["tools/call"], &["**"], "allow")],
        ),
    ]
}

/// What `read`, `triage` and `write` mean for the Asana REST API.
///
/// Split out because two of the three levels are mostly one long list of paths,
/// and because the thing an operator is deciding here is not "may it write" but
/// "may it write *to tasks*": an agent working a queue needs to comment,
/// complete and assign, and needs none of the project, team, membership,
/// webhook or export endpoints that `write` also hands over.
fn google_drive_access() -> Vec<Access> {
    // Google's batch endpoint, a sibling of `/drive/v3` on the same host. One
    // POST carrying a multipart body of sub-requests, each with its own method
    // and path — the same hole as Asana's `/batch`, denied by name so the
    // refusal names a rule rather than `<default>`.
    const BATCH: &[&str] = &["/batch/**"];
    // Push channels. `drive.readonly` is enough to open one, so the scope does
    // not keep them out of `read`; the ACL has to.
    const WATCH: &[&str] = &["/drive/v3/files/*/watch", "/drive/v3/changes/watch"];
    const SHARING: &[&str] = &[
        "/drive/v3/files/*/permissions",
        "/drive/v3/files/*/permissions/*",
    ];
    const CREATES: &[&str] = &[
        "/drive/v3/files",
        "/drive/v3/files/*/copy",
        "/drive/v3/files/*/comments",
        "/drive/v3/files/*/comments/*/replies",
        "/upload/drive/v3/files",
    ];
    const EDITS: &[&str] = &[
        "/drive/v3/files/*",
        "/drive/v3/files/*/comments/*",
        "/drive/v3/files/*/comments/*/replies/*",
        "/upload/drive/v3/files/*",
    ];
    // A resumable upload's chunks are PUTs to the session it opened, on the
    // create path or the update path.
    const UPLOADS: &[&str] = &["/upload/drive/v3/files", "/upload/drive/v3/files/*"];
    vec![
        access(
            "read",
            "list, search, get, download and export; push channels and batch denied",
            &["https://www.googleapis.com/auth/drive.readonly"],
            vec![
                rule("batch", &["*"], BATCH, "deny"),
                rule("watch", &["*"], WATCH, "deny"),
                // Every read in Drive v3 is a GET, search (`files?q=`) and
                // export included.
                rule("reads", &["GET"], &["/drive/v3/**"], "allow"),
            ],
        ),
        access(
            "edit",
            "reads, plus create, upload, copy, rename, move and comment; DELETE and \
             sharing denied, anything else prompts",
            &["https://www.googleapis.com/auth/drive"],
            vec![
                rule("batch", &["*"], BATCH, "deny"),
                rule("watch", &["*"], WATCH, "deny"),
                rule("reads", &["GET"], &["/drive/v3/**"], "allow"),
                // After `reads`, so listing who a file is shared with is still
                // a read; what is denied is changing it.
                rule("sharing", &["*"], SHARING, "deny"),
                rule("deletes", &["DELETE"], &["/**"], "deny"),
                rule("creates", &["POST"], CREATES, "allow"),
                rule("edits", &["PATCH"], EDITS, "allow"),
                rule("uploads", &["PUT"], UPLOADS, "allow"),
                // Shared drives and revisions prompt — `published: true` on a
                // revision puts a Doc on the web. `emptyTrash` is a DELETE and
                // already refused above.
                rule("writes", &["*"], &["/**"], "ask"),
            ],
        ),
        access(
            "write",
            "everything under Drive v3, sharing and DELETE included",
            &["https://www.googleapis.com/auth/drive"],
            vec![rule(
                "all",
                &["*"],
                &["/drive/v3/**", "/upload/drive/v3/**"],
                "allow",
            )],
        ),
    ]
}

fn asana_rest_access() -> Vec<Access> {
    // `POST /batch` takes up to ten sub-requests, each with its own `method`
    // and `relative_path`, and runs them under the same credential. To this
    // ACL it is one POST to one path: a rule that allows it allows everything
    // the token can reach, and the audit log records a single row reading
    // `POST /batch` with the real operations inside a body nothing here reads.
    // So the narrower levels deny it by name rather than letting it fall
    // through to `acl_default` — the refusal then names the rule that made it.
    const BATCH: &[&str] = &["/batch"];
    // Working a task queue: create, comment, complete, assign, re-file. Every
    // one of these addresses a task or a section, which is what keeps `triage`
    // off `/projects`, `/teams`, `/workspaces`, `/memberships`, `/webhooks`
    // and the export endpoints — those fall through to the `ask` rule below.
    const TASK_WRITES: &[&str] = &[
        "/tasks",
        "/tasks/*/stories",
        "/tasks/*/subtasks",
        "/tasks/*/addProject",
        "/tasks/*/removeProject",
        "/tasks/*/addTag",
        "/tasks/*/removeTag",
        "/tasks/*/addFollowers",
        "/tasks/*/removeFollowers",
        "/tasks/*/addDependencies",
        "/tasks/*/removeDependencies",
        "/tasks/*/addDependents",
        "/tasks/*/removeDependents",
        "/tasks/*/setParent",
        "/sections/*/addTask",
    ];
    vec![
        access(
            "read",
            "GET across the whole 1.0 API; the batch endpoint is denied by name",
            &[],
            vec![
                rule("batch", &["*"], BATCH, "deny"),
                // Every search, typeahead and report in this API is a GET —
                // `/workspaces/*/tasks/search` included — so unlike PostHog or
                // Graylog there is no read here that needs a POST allowed.
                rule("reads", &["GET"], &["/**"], "allow"),
            ],
        ),
        access(
            "triage",
            "reads, plus commenting on and editing tasks; DELETE denied, anything \
             else prompts",
            &[],
            vec![
                rule("batch", &["*"], BATCH, "deny"),
                rule("reads", &["GET"], &["/**"], "allow"),
                rule("task-writes", &["POST"], TASK_WRITES, "allow"),
                // Completing, assigning, re-dating and renaming a task are one
                // PUT with different bodies. `/stories/*` is the comment it
                // just left: Asana refuses an edit to anybody else's with a
                // 403 of its own, so the ACL does not have to.
                rule("task-edits", &["PUT"], &["/tasks/*", "/stories/*"], "allow"),
                rule("deletes", &["DELETE"], &["/**"], "deny"),
                rule("writes", &["*"], &["/**"], "ask"),
            ],
        ),
        access(
            "write",
            "every method across the whole API, batch and webhooks included",
            &[],
            vec![rule("all", &["*"], &["/**"], "allow")],
        ),
    ]
}

/// The V2 MCP server's tools, by what they do to the Work Graph.
///
/// Named one by one rather than matched by verb prefix: the catalog is
/// documented, small enough to write down, and inconsistent enough that a verb
/// rule would mis-sort it — `search_objects` and `search_tasks` read, while
/// `create_tasks`, `update_tasks` and `delete_task` are the three tools that
/// change anything and all three sort under verbs no `get_*` glob catches.
/// Asana says the list moves, so everything unrecognised prompts rather than
/// being denied: a tool added next month arrives as an `ask` row in the audit
/// log, not as a silent failure.
fn asana_mcp_access() -> Vec<Access> {
    const READS: &[&str] = &[
        "search_objects",
        "search_tasks",
        // Drafts a search and renders it; it reads and commits nothing.
        "search_tasks_preview",
        "get_task",
        "get_tasks",
        "get_my_tasks",
        "get_project",
        "get_projects",
        "get_portfolio",
        "get_portfolios",
        "get_items_for_portfolio",
        "get_status_overview",
        "get_attachments",
        "get_user",
        "get_me",
        "get_users",
        "get_teams",
        "get_agent",
        "get_workspace_agents",
    ];
    vec![
        access(
            "read",
            "the tools that look things up; everything else prompts",
            &[],
            vec![
                rule("reads", &["tools/call"], READS, "allow"),
                rule("other-tools", &["tools/call"], &["**"], "ask"),
            ],
        ),
        access(
            "triage",
            "also creating, updating and commenting on tasks — not deleting them, \
             and nothing at project level",
            &[],
            vec![
                rule("reads", &["tools/call"], READS, "allow"),
                rule(
                    "task-writes",
                    &["tools/call"],
                    &[
                        "create_tasks",
                        "update_tasks",
                        "add_comment",
                        // Drafts a task for review before anything is created.
                        // Harmless on its own, and useless without the create
                        // tool beside it, so it sits at this level.
                        "create_task_preview",
                    ],
                    "allow",
                ),
                rule("other-tools", &["tools/call"], &["**"], "ask"),
            ],
        ),
        access(
            "write",
            "every tool the server exposes, `delete_task` included",
            &[],
            vec![rule("tools", &["tools/call"], &["**"], "allow")],
        ),
    ]
}

/// Where the paths of sbomify's two API versions differ.
///
/// v2 is v1's views remounted under the product's own nouns — `/artifacts`
/// where v1 says `/sboms`, the `/artifact/` and `/sbom/` segments folded away —
/// so the levels are one decision and only the spellings change. Everything not
/// named here is the same path in both.
struct SbomifyPaths {
    /// POSTs that answer a question and store nothing.
    read_posts: &'static [&'static str],
    /// Uploading an artifact and the evidence attached to one.
    uploads: &'static [&'static str],
    /// Putting an artifact into a release, and cutting the release.
    releases: &'static [&'static str],
    /// Refused at every level, with the reason at the call site.
    denied: &'static [&'static str],
}

const SBOMIFY_V2: SbomifyPaths = SbomifyPaths {
    read_posts: &[
        "/licensing/license-expressions/validate",
        "/vulnerability-scanning/components/*/vex-preview",
        "/artifacts/cyclonedx/*/*/metadata",
    ],
    uploads: &[
        "/artifacts/cyclonedx/*",
        "/artifacts/spdx/*",
        "/artifacts/vex/*",
        "/artifacts/*/provenance",
        "/artifacts/*/signature",
        "/documents/",
    ],
    releases: &[
        "/artifacts/*/releases",
        "/releases",
        "/releases/*/artifacts",
    ],
    denied: &["/auth/oidc/github/exchange", "/user/**"],
};

const SBOMIFY_V1: SbomifyPaths = SbomifyPaths {
    read_posts: &[
        "/licensing/license-expressions/validate",
        "/vulnerability-scanning/components/*/vex-preview",
        "/sboms/artifact/cyclonedx/*/*/metadata",
    ],
    uploads: &[
        "/sboms/artifact/cyclonedx/*",
        "/sboms/artifact/spdx/*",
        "/sboms/artifact/vex/*",
        "/sboms/sbom/*/provenance",
        "/sboms/sbom/*/signature",
        "/documents/",
    ],
    releases: &["/sboms/*/releases", "/releases", "/releases/*/artifacts"],
    // v1 alone mounts `/internal`: unauthenticated, and kept off the internet
    // by sbomify's own edge rather than by anything a token decides. v2 does
    // not replay it, which is why only this list names it.
    denied: &["/auth/oidc/github/exchange", "/user/**", "/internal/**"],
};

/// What `read`, `triage`, `publish` and `write` mean for the sbomify API.
///
/// The middle two follow sbomify's own roles rather than HTTP verbs: `triage`
/// is the operator — every read plus recording a decision about a
/// vulnerability — and `publish` is the CI bot, which uploads artifacts and
/// files them into releases. Neither touches products, components, workspace
/// settings, members or billing; those prompt, and DELETE is refused.
fn sbomify_access(paths: &SbomifyPaths) -> Vec<Access> {
    const TRIAGE: &[&str] = &[
        "/vulnerability-scanning/components/*/triage",
        "/vulnerability-scanning/triage/bulk",
    ];
    // Both spellings: sbomify answers the slashless one with a 301, and a rule
    // that held back only the documented path would be one redirect wide.
    const BILLING: &[&str] = &["/billing/change-plan", "/billing/change-plan/"];
    // A GitHub binding is a standing, non-expiring publish grant to a
    // repository outside this proxy — sbomify keeps creating one for admins.
    const BINDINGS: &[&str] = &[
        "/auth/oidc/github/bindings",
        "/auth/oidc/github/bindings/**",
    ];

    // The OIDC exchange trades a GitHub Actions token for a fresh sbomify
    // token and hands it to the caller: through this proxy, a credential
    // returned to the agent. `/user/**` is the token owner's account — a GDPR
    // export and account deletion. sbomify answers both as session-only today,
    // so a PAT gets a 401; the rule is for the day that changes.
    let denied = || rule("denied", &["*"], paths.denied, "deny");
    let reads = || {
        vec![
            denied(),
            rule("reads", &["GET"], &["/**"], "allow"),
            rule("read-posts", &["POST"], paths.read_posts, "allow"),
        ]
    };
    let rest = || {
        vec![
            rule("deletes", &["DELETE"], &["/**"], "deny"),
            rule("writes", &["*"], &["/**"], "ask"),
        ]
    };

    vec![
        access(
            "read",
            "GET across the whole API, plus the POSTs that only validate or preview",
            &[],
            reads(),
        ),
        access(
            "triage",
            "reads, plus recording triage decisions on vulnerabilities; DELETE denied, \
             anything else prompts",
            &[],
            [
                reads(),
                vec![rule("triage", &["POST"], TRIAGE, "allow")],
                rest(),
            ]
            .concat(),
        ),
        access(
            "publish",
            "reads, plus uploading artifacts and filing them into releases; DELETE \
             denied, anything else prompts",
            &[],
            [
                reads(),
                vec![
                    rule("uploads", &["POST"], paths.uploads, "allow"),
                    rule("releases", &["POST"], paths.releases, "allow"),
                ],
                rest(),
            ]
            .concat(),
        ),
        access(
            "write",
            "every method, except changing plan or binding a repository, which prompt",
            &[],
            vec![
                denied(),
                rule("billing", &["*"], BILLING, "ask"),
                rule("oidc-bindings", &["POST"], BINDINGS, "ask"),
                rule("all", &["*"], &["/**"], "allow"),
            ],
        ),
    ]
}

/// What the hosted and self-hosted sbomify MCP profiles both have to say.
const SBOMIFY_MCP_NOTE: &str =
    "sbomify's MCP server offers OAuth to a client that signs in, but an OAuth session \
     there reads and never writes, and the grant lives in the agent's own client; it \
     also takes a personal access token as a bearer token, and that is what this \
     profile enrols, so the credential stays in the proxy. The token's scopes decide \
     which tools `tools/list` returns and its owner's role still applies underneath, \
     so narrow it in sbomify too: a token with no write scope is never shown \
     `upload_artifact`, and is refused if it calls it anyway. No tool deletes, and the \
     outward acts — Trust Center visibility, publishing an advisory, approving a VEX \
     submission, ENISA reports, members, the VDP, security.txt and the Declaration of \
     Conformity — are not tools at all, so no level here can reach them. Rate limits \
     are per token and shared with the REST API, so give the proxy a token of its own \
     rather than CI's, and expect a 429 with `Retry-After` when it runs out. sbomify's \
     own audit log will name that one token for every agent behind the proxy; which \
     agent made a call is in this proxy's log. An artifact travels base64 in the \
     `upload_artifact` call itself, up to the server's `MCP_MAX_UPLOAD_BYTES` (100 MB \
     by default).";

/// What `read`, `triage`, `publish` and `write` mean for sbomify's MCP server:
/// the REST levels, on the tools that make those calls.
///
/// sbomify registers no tool that deletes, administers or publishes outward —
/// Trust Center visibility, advisories, VEX approval, ENISA reports and members
/// are refused at registration, whatever the token holds — so `write` has
/// nothing left to hold back. What the narrow levels decide is the same thing
/// the REST ones do: which of sbomify's roles the agent is standing in for.
fn sbomify_mcp_access() -> Vec<Access> {
    // Every read tool in 26.12.0 is spelled with one of these verbs, and no
    // tool that writes is. A new read outside them prompts rather than being
    // denied, the way every MCP profile here treats a catalog that moves.
    const READS: &[&str] = &["get_*", "list_*", "search_*", "validate_*", "preview_*"];
    // Both go to sbomify's own approval queue: the agent proposes a VEX
    // statement and a person in sbomify decides it, which is why approving one
    // is not a tool at all.
    const TRIAGE: &[&str] = &["submit_vex_for_approval", "withdraw_vex_submission"];
    // The CI bot's writes, as `sbomify --access publish` has them: an artifact,
    // a VEX document, a document file, a release and filing an artifact into
    // one. `link_release` pulls another product's release into this one's
    // aggregate SBOM, so it stays with the other writes.
    const PUBLISH: &[&str] = &[
        "upload_artifact",
        "upload_vex",
        "create_document",
        "create_release",
        "tag_artifact_to_release",
    ];
    let reads = || rule("reads", &["tools/call"], READS, "allow");
    let rest = || rule("other-tools", &["tools/call"], &["**"], "ask");
    vec![
        access(
            "read",
            "the tools that look things up; everything else prompts",
            &[],
            vec![reads(), rest()],
        ),
        access(
            "triage",
            "reads, plus proposing a VEX statement for a person in sbomify to \
             approve; everything else prompts",
            &[],
            vec![
                reads(),
                rule("triage", &["tools/call"], TRIAGE, "allow"),
                rest(),
            ],
        ),
        access(
            "publish",
            "reads, plus uploading artifacts and filing them into releases; \
             everything else prompts",
            &[],
            vec![
                reads(),
                rule("publish", &["tools/call"], PUBLISH, "allow"),
                rest(),
            ],
        ),
        access(
            "write",
            "every tool the server exposes — none of them deletes or publishes outward",
            &[],
            vec![rule("tools", &["tools/call"], &["**"], "allow")],
        ),
    ]
}

/// The Screenly v4 resources that make up what plays: content, its grouping,
/// the playlists it is scheduled in, and the labels that point playlists at
/// screens. Both spellings, because v4.1 is a superset served beside v4 rather
/// than a replacement for it — the CLI still calls `/v4/…` for most of these —
/// and a rule naming one version would be one version wide.
const SCREENLY_CONTENT: &[&str] = &[
    "/v4/assets",
    "/v4/asset-groups",
    "/v4/playlists",
    "/v4/playlist-items",
    "/v4/labels",
    "/v4/labels/screens",
    "/v4/labels/playlists",
    "/v4.1/assets",
    "/v4.1/asset-groups",
    "/v4.1/playlists",
    "/v4.1/playlist-items",
    "/v4.1/labels",
    "/v4.1/labels/screens",
    "/v4.1/labels/playlists",
];

/// What `read`, `content` and `write` mean for the Screenly REST API.
///
/// The decision an operator is making is not "may it write" but "may it change
/// what is on the screens, or the fleet itself". `content` is the first:
/// assets, playlists and labels. Pairing a screen (`POST /screens`) claims a
/// device for the account and bills for it, deleting one releases it, and
/// sharing a playlist hands it to another team — those prompt, and a DELETE
/// outside content is refused.
fn screenly_rest_access() -> Vec<Access> {
    let reads = || rule("reads", &["GET"], &["/**"], "allow");
    vec![
        access("read", "GET across the whole API", &[], vec![reads()]),
        access(
            "content",
            "reads, plus creating and editing assets, playlists and labels; their \
             DELETEs prompt, any other DELETE is denied, anything else prompts",
            &[],
            vec![
                reads(),
                rule("content", &["POST", "PATCH"], SCREENLY_CONTENT, "allow"),
                rule("content-deletes", &["DELETE"], SCREENLY_CONTENT, "ask"),
                rule("deletes", &["DELETE"], &["/**"], "deny"),
                rule("writes", &["*"], &["/**"], "ask"),
            ],
        ),
        access(
            "write",
            "every method",
            &[],
            vec![rule("all", &["*"], &["/**"], "allow")],
        ),
    ]
}

/// What `read`, `content` and `write` mean for the Screenly CLI's MCP server:
/// the same split as the REST levels, on the tools that make those calls.
fn screenly_mcp_access() -> Vec<Access> {
    // `edge_app_list_settings` and `edge_app_list_instances` are reads too.
    const READS: &[&str] = &["*_list", "*_list_*", "*_get"];
    // Every create and update on content, and linking a label to a screen or a
    // playlist, which is how a playlist reaches a screen at all. Not the
    // shared-playlist tools, and not `edge_app_publish_from_html`, which
    // creates and deploys an app in one call.
    const CONTENT: &[&str] = &[
        "asset_create",
        "asset_update",
        "asset_group_create",
        "asset_group_update",
        "playlist_create",
        "playlist_update",
        "playlist_item_create",
        "playlist_item_update",
        "label_create",
        "label_update",
        "label_link_*",
        "label_unlink_*",
    ];
    vec![
        access(
            "read",
            "the list and get tools; everything else prompts",
            &[],
            vec![
                rule("reads", &["tools/call"], READS, "allow"),
                rule("other-tools", &["tools/call"], &["**"], "ask"),
            ],
        ),
        access(
            "content",
            "also creating and editing assets, playlists and labels; deletes, sharing \
             and publishing an Edge App prompt",
            &[],
            vec![
                rule("reads", &["tools/call"], READS, "allow"),
                rule("content", &["tools/call"], CONTENT, "allow"),
                rule("other-tools", &["tools/call"], &["**"], "ask"),
            ],
        ),
        access(
            "write",
            "every tool the server exposes",
            &[],
            vec![rule("tools", &["tools/call"], &["**"], "allow")],
        ),
    ]
}

/// `http` or `https`, and nothing that would expand into a base URL the
/// proxy cannot dial — refused where it is typed rather than at the first call.
fn http_scheme(value: &str) -> std::result::Result<(), String> {
    match value {
        "http" | "https" => Ok(()),
        _ => Err("expected `https`, or `http` for a device without TLS".into()),
    }
}

/// What `read`, `content` and `write` mean for an Anthias player's API.
///
/// Rules name v2 only. The v1 surfaces (`/v1`, `/v1.1`, `/v1.2`) are kept by
/// Anthias for old integrations and fall through to `acl_default`, so nothing
/// here grants them by accident — except at `write`, which is every method on
/// every path, and therefore names v1's shutdown and recover alongside v2's.
fn anthias_access() -> Vec<Access> {
    // `GET /v2/assets/control/<command>` switches what is on the screen — a
    // GET with a side effect. It also overlaps `/v2/assets/*/content` at
    // `control/content`, so it has to be decided before the reads are.
    const PLAYBACK: &[&str] = &["/v2/assets/control/*"];
    const READS: &[&str] = &[
        "/v2/assets",
        "/v2/assets/*",
        "/v2/assets/*/content",
        "/v2/device_settings",
        "/v2/info",
        "/v2/integrations",
        "/v2/network/ip-addresses",
    ];
    // Settings can change the username and password this proxy holds, or turn
    // authentication off; shutdown leaves a device only a power cycle brings
    // back; recover replaces everything on it with the contents of an upload.
    const DEVICE: &[&str] = &[
        "/v2/device_settings",
        "/v2/shutdown",
        "/v2/recover",
        "/v1/shutdown",
        "/v1/recover",
    ];
    let reads = || rule("reads", &["GET"], READS, "allow");
    vec![
        access(
            "read",
            "assets, settings and system information; switching what is on screen prompts",
            &[],
            vec![rule("playback", &["GET"], PLAYBACK, "ask"), reads()],
        ),
        access(
            "content",
            "reads, playback, and adding, editing and reordering assets; deleting one \
             prompts, and so does anything touching the device",
            &[],
            vec![
                rule("playback", &["GET"], PLAYBACK, "allow"),
                reads(),
                rule(
                    "assets",
                    &["POST"],
                    &["/v2/assets", "/v2/assets/order", "/v2/file_asset"],
                    "allow",
                ),
                rule("asset-edits", &["PUT", "PATCH"], &["/v2/assets/*"], "allow"),
                rule("asset-deletes", &["DELETE"], &["/v2/assets/*"], "ask"),
                rule("other", &["*"], &["/**"], "ask"),
            ],
        ),
        access(
            "write",
            "every method, except changing settings, shutting down or restoring a backup, \
             which prompt",
            &[],
            vec![
                rule("device", &["PATCH", "POST"], DEVICE, "ask"),
                rule("all", &["*"], &["/**"], "allow"),
            ],
        ),
    ]
}

/// A hosted sbomify profile pointed at a host the caller names — a staging
/// deployment or an install of their own.
///
/// Same paths, same levels and same probe: the deployment decides the host,
/// not the API, and a level that meant something different on staging would
/// be one nobody could test against before production.
fn sbomify_self_hosted(hosted: Profile, id: &str) -> Profile {
    let Service::Http { base_url, auth } = hosted.service else {
        unreachable!("the hosted sbomify profiles are HTTP");
    };
    let path = base_url
        .strip_prefix("https://app.sbomify.com")
        .expect("the hosted sbomify profiles front app.sbomify.com");
    Profile {
        id: id.into(),
        title: hosted
            .title
            .replacen("sbomify API", "sbomify API, self-hosted", 1),
        summary: format!("{} On staging or an install of your own.", hosted.summary),
        credential: Credential {
            about: "a personal access token from *that* install, under workspace settings → \
                    Tokens — an app.sbomify.com token is not valid anywhere else"
                .into(),
            url: "https://github.com/sbomify/sbomify/blob/master/docs/deployment.md".into(),
        },
        vars: vec![
            v(
                "host",
                "your sbomify host, e.g. `sbomify.example.com` or a staging host — no \
                 scheme, no `/api/…`; a port goes here too (`localhost:8000`)",
                None,
            ),
            v(
                "scheme",
                "`https`, or `http` for an install that terminates TLS nowhere — the \
                 token crosses that wire in a header",
                Some("https"),
            ),
        ],
        service: Service::Http {
            base_url: format!("{{scheme}}://{{host}}{path}"),
            auth,
        },
        note: hosted.note.map(|note| {
            format!(
                "The same API and the same rules as `{}`, at the host you name. What \
                 answers is that install's release, not app.sbomify.com's: an endpoint \
                 it predates is a 404 rather than a denial. {note}",
                hosted.id
            )
        }),
        ..hosted
    }
}

pub fn catalog() -> Vec<Profile> {
    let mut profiles = vec![
        // ---------------- Google ----------------
        google(
            "google-search-console",
            "Google Search Console",
            "Search analytics, sitemaps and URL inspection for a verified property.",
            "https://searchconsole.googleapis.com",
            vec![
                access(
                    "read",
                    "search analytics and site listings; the query endpoints are POST",
                    &["https://www.googleapis.com/auth/webmasters.readonly"],
                    vec![
                        rule("reads", &["GET"], &["/webmasters/v3/**", "/v1/**"], "allow"),
                        // `searchAnalytics.query` and `urlInspection` are reads
                        // that happen to be POSTs, so a GET-only rule would make
                        // the read-only level unable to read anything.
                        rule(
                            "queries",
                            &["POST"],
                            &[
                                "/webmasters/v3/sites/*/searchAnalytics/query",
                                "/v1/urlInspection/index:inspect",
                            ],
                            "allow",
                        ),
                    ],
                ),
                access(
                    "write",
                    "also sitemap submission and site management",
                    &["https://www.googleapis.com/auth/webmasters"],
                    vec![rule("all", &["*"], &["/webmasters/v3/**", "/v1/**"], "allow")],
                ),
            ],
        )
        .probing("/webmasters/v3/sites"),
        google(
            "google-analytics-data",
            "Google Analytics 4 — Data API",
            "runReport, runRealtimeReport and the rest of the GA4 reporting surface.",
            "https://analyticsdata.googleapis.com",
            vec![access(
                "read",
                "the whole Data API, which has no mutations — its reads are POSTs",
                &["https://www.googleapis.com/auth/analytics.readonly"],
                vec![rule("reports", &["GET", "POST"], &["/v1beta/**"], "allow")],
            )],
        ),
        google(
            "google-analytics-admin",
            "Google Analytics 4 — Admin API",
            "Accounts, properties, data streams and custom dimensions.",
            "https://analyticsadmin.googleapis.com",
            vec![
                access(
                    "read",
                    "list and get",
                    &["https://www.googleapis.com/auth/analytics.readonly"],
                    vec![rule("reads", &["GET"], &["/v1beta/**", "/v1alpha/**"], "allow")],
                ),
                access(
                    "write",
                    "also create, update and delete",
                    &["https://www.googleapis.com/auth/analytics.edit"],
                    vec![rule("all", &["*"], &["/v1beta/**", "/v1alpha/**"], "allow")],
                ),
            ],
        )
        .probing("/v1beta/accounts"),
        google(
            "google-indexing",
            "Google Indexing API",
            "Notify Google that a URL was updated or deleted.",
            "https://indexing.googleapis.com",
            vec![access(
                "write",
                "publish notifications — the API has no read surface worth scoping",
                &["https://www.googleapis.com/auth/indexing"],
                vec![rule(
                    "publish",
                    &["POST"],
                    &["/v3/urlNotifications:publish"],
                    "allow",
                )],
            )],
        ),
        google(
            "google-bigquery",
            "Google BigQuery",
            "Run queries and read datasets, tables and job results.",
            "https://bigquery.googleapis.com",
            vec![
                access(
                    "read",
                    "list metadata and run queries",
                    &["https://www.googleapis.com/auth/bigquery.readonly"],
                    vec![
                        rule("reads", &["GET"], &["/bigquery/v2/**"], "allow"),
                        rule(
                            "queries",
                            &["POST"],
                            &["/bigquery/v2/projects/*/queries", "/bigquery/v2/projects/*/jobs"],
                            "allow",
                        ),
                    ],
                ),
                access(
                    "write",
                    "also create and delete datasets and tables",
                    &["https://www.googleapis.com/auth/bigquery"],
                    vec![rule("all", &["*"], &["/bigquery/v2/**"], "allow")],
                ),
            ],
        )
        .probing("/bigquery/v2/projects"),
        google(
            "google-drive",
            "Google Drive",
            "List, search, download and export files; edit and comment at `edit`.",
            "https://www.googleapis.com",
            google_drive_access(),
        )
        .noting(
            "A service account has a Drive of its own, and it is empty: `files.list` \
             answers 200 with nothing in it, which looks like a broken grant and is not \
             one. Either share the folders you mean with the service-account email — or \
             add it to a shared drive — or set `--var subject=<email>` to act as a \
             Workspace user through domain-wide delegation, in which case the token sees \
             everything that user can. Shared drives also need \
             `supportsAllDrives=true` (and `includeItemsFromAllDrives=true` on a list), \
             or their files are silently left out. Google Docs, Sheets and Slides have no \
             bytes to download: `?alt=media` 403s on them and `/files/<id>/export` is the \
             read. `edit` creates, uploads, copies, renames, moves and comments; it \
             denies DELETE and every change to `/permissions`, because sharing a file to \
             `anyone` is the one write that hands the content to someone outside this \
             proxy — but it cannot stop a file being moved into a folder that is already \
             shared more widely, and `trashed: true` in a PATCH is a delete that \
             Google keeps for 30 days. `/files/<id>/watch` and `/changes/watch` are \
             denied below `write`: a channel pushes notifications to any URL until it \
             expires — up to a day on a file, a week on changes — and does not stop when the agent's IAP token is revoked. \
             `POST /batch/drive/v3` carries sub-requests the ACL cannot see into, so no \
             level allows it. A resumable upload's `Location` is Google's own URL; send \
             the follow-up PUT to the same path through the proxy, or use \
             `uploadType=multipart`, which is one request.",
        )
        .probing("/drive/v3/about?fields=user"),
        google(
            "google-sheets",
            "Google Sheets",
            "Read and write spreadsheet values.",
            "https://sheets.googleapis.com",
            vec![
                access(
                    "read",
                    "get values and metadata",
                    &["https://www.googleapis.com/auth/spreadsheets.readonly"],
                    vec![rule("reads", &["GET"], &["/v4/spreadsheets/**"], "allow")],
                ),
                access(
                    "write",
                    "also update and append",
                    &["https://www.googleapis.com/auth/spreadsheets"],
                    vec![rule("all", &["*"], &["/v4/spreadsheets/**"], "allow")],
                ),
            ],
        ),
        // ---------------- Asana ----------------
        Profile {
            id: "asana".into(),
            title: "Asana REST API".into(),
            vendor: "Asana".into(),
            summary: "Tasks, projects, portfolios, goals and the rest of the Work Graph."
                .into(),
            default_name: "asana".into(),
            credential: Credential {
                about: "a personal access token, or a service account token on Enterprise — \
                        neither carries scopes, so this ACL is the only narrowing there is"
                    .into(),
                url: "https://app.asana.com/0/my-apps".into(),
            },
            vars: vec![],
            service: Service::Http {
                base_url: "https://app.asana.com/api/1.0".into(),
                auth: AuthTemplate::Bearer,
            },
            access: asana_rest_access(),
            note: Some(
                "An Asana token has no scopes. A personal access token is the whole of what \
                 its owner can see in every workspace they belong to, and the ACL cannot \
                 narrow that by workspace or project: most of this API addresses objects by \
                 gid — `/tasks/<gid>` is the entire path — so there is nothing in the path \
                 for a rule to match a workspace against. If \"which projects\" has to be a \
                 real limit, it belongs in Asana: a service account (Enterprise) or a bot \
                 user invited only to the projects you mean, whose token is then what this \
                 proxy holds. `POST /batch` is the hole that follows from that: it carries \
                 up to ten sub-requests, each naming its own method and path, so one \
                 allowed POST becomes every call the token can make and the audit log keeps \
                 one row reading `POST /batch`. `read` and `triage` deny it; `write` allows \
                 it, where it grants nothing new but does cost you the detail in the log. \
                 Two more things `write` hands over quietly: `POST /webhooks` registers a \
                 durable push of workspace changes to any URL, which outlives this policy \
                 and does not stop when the agent's IAP token is revoked, and \
                 `/organization_exports`, `/exports/graph` and `/exports/resource` dump the \
                 domain rather than read a record — reads in effect, POSTs in shape, and \
                 outside `read` for that reason. Finally, the MCP server is a separate \
                 credential and not this one: it answers a personal access token with \
                 `token was not issued by Asana OAuth`, and a token minted for an MCP app \
                 is refused here. `asana-mcp` is the profile for it."
                    .into(),
            ),
            // The documented "is this token good" call, and the reason the
            // profile declares one at all: the base URL answers `404 No
            // matching route for request` to a perfect token and a garbage one
            // alike, so probing the root would report a wrong base URL for a
            // credential that is fine. `/users/me` is a GET, free, on every
            // plan, and 401s with `Not Authorized` for a bad token.
            probe: Some("/users/me".into()),
        },
        Profile {
            id: "asana-mcp".into(),
            title: "Asana MCP server (V2)".into(),
            vendor: "Asana".into(),
            summary: "The Work Graph as MCP tools: search, tasks, projects, portfolios, \
                      status."
                .into(),
            default_name: "asana-mcp".into(),
            credential: Credential {
                about: "nothing this proxy holds — an Asana MCP app's client id and secret \
                        in a file the `mcp-remote` child reads, plus a browser sign-in on \
                        first use"
                    .into(),
                url: "https://app.asana.com/0/my-apps".into(),
            },
            vars: vec![v(
                "client_file",
                "absolute path to a JSON file holding your Asana MCP app's credentials — \
                 `{\"client_id\": \"…\", \"client_secret\": \"…\"}`, mode 600. `mcp-remote` \
                 reads the file itself, so `~` is not expanded and the secret stays off the \
                 command line. Register the app's redirect URL as \
                 `http://localhost:3334/oauth/callback`, which is the port below.",
                None,
            )],
            service: Service::McpStdio {
                command: "npx".into(),
                args: vec![
                    "-y".into(),
                    // Pinned to `@latest` because that is the invocation Asana
                    // documents for this server, and `mcp-remote`'s OAuth
                    // behaviour is what the setup depends on.
                    "mcp-remote@latest".into(),
                    "https://mcp.asana.com/v2/mcp".into(),
                    // The callback port, as a positional argument. Explicit
                    // rather than derived, because Asana requires the redirect
                    // URL to be registered on the app and to match exactly —
                    // `mcp-remote` then fails instead of walking to a free
                    // port, which is the behaviour you want when the port is
                    // half of a registration.
                    "3334".into(),
                    "--static-oauth-client-info".into(),
                    "@{client_file}".into(),
                    // RFC 8707 resource indicator. Asana's docs spell it
                    // `https://mcp.asana.com/v2` for one client and the full
                    // endpoint for another; this is what the server itself
                    // publishes as `resource` in its protected-resource
                    // metadata, and `mcp-remote` sends none unless told.
                    "--resource".into(),
                    "https://mcp.asana.com/v2/mcp".into(),
                ],
                env: vec![],
            },
            access: asana_mcp_access(),
            note: Some(
                "Asana's MCP server does OAuth and nothing else: it answers a personal \
                 access token with `Invalid token signature - token was not issued by Asana \
                 OAuth`, and its authorization server offers only the authorization-code \
                 and refresh-token grants — there is no exchange the proxy could perform on \
                 its own. So this profile runs the server through `npx mcp-remote`, which \
                 does the browser flow and caches the grant in `~/.mcp-auth` on the host \
                 running the proxy: every JSON-RPC message is still ruled on and logged \
                 here, but the credential lives in the child rather than in the proxy, and \
                 the client secret lives in the file `--var client_file=…` points at. That \
                 file is read by `mcp-remote`, not by this proxy, so it is outside the \
                 credential machinery `agent-iap list credentials` inventories. `mcp-remote` \
                 is community software Asana does not support. An authorized session is \
                 pinned to the one workspace chosen at sign-in and carries whatever the \
                 authorizing user can see — MCP apps take no scopes — so the tool rules \
                 here are the only narrowing, and `asana` is the profile to reach for when \
                 the credential has to stay with the proxy. If the token exchange is \
                 refused, the `--resource` argument is the one to try without. The beta \
                 server at `https://mcp.asana.com/sse` is deprecated and shuts down on \
                 11 May 2026; this profile uses the V2 endpoint. Command by Asana has its \
                 own server at `https://mcp.asana.com/v2/command/mcp`, which needs a \
                 Command licence and is not this profile."
                    .into(),
            ),
            probe: None,
        },
        // ---------------- Object storage (S3 API) ----------------
        object_store(
            "s3",
            "Amazon S3",
            "Amazon Web Services",
            "Buckets and objects, path-style, signed with an IAM access key.",
            Credential {
                about: "an IAM access key's Secret Access Key — the Access Key ID goes beside \
                        it as `--var access_key_id=…`"
                    .into(),
                url: "https://console.aws.amazon.com/iam/home#/security_credentials".into(),
            },
            vec![v(
                "region",
                "the bucket's AWS region, e.g. `eu-west-1`. A request signed for another \
                 region is refused by S3 with `AuthorizationHeaderMalformed`",
                Some("us-east-1"),
            )],
            "https://s3.{region}.amazonaws.com",
            "{region}",
            "Path-style (`/<bucket>/<key>`) on the regional endpoint, which every bucket \
             answers; a bucket name containing a `.` needs it, too. Short-lived STS \
             credentials (a session token) are not supported — use a long-lived IAM user key.",
        ),
        object_store(
            "r2",
            "Cloudflare R2",
            "Cloudflare",
            "R2 buckets and objects over R2's S3-compatible API.",
            Credential {
                about: "an R2 API token's Secret Access Key — its Access Key ID goes beside it \
                        as `--var access_key_id=…`. Not the Cloudflare API token the same page \
                        also shows"
                    .into(),
                url: "https://dash.cloudflare.com/?to=/:account/r2/api-tokens".into(),
            },
            vec![v(
                "account_id",
                "the Cloudflare account id — the hex string in the dashboard URL, and the \
                 first label of `<account_id>.r2.cloudflarestorage.com`",
                None,
            )],
            "https://{account_id}.r2.cloudflarestorage.com",
            "auto",
            "Region is `auto`, which R2 requires. Buckets in an EU or FedRAMP \
             jurisdiction live on `<account_id>.eu.r2.cloudflarestorage.com` (or `.fedramp.`) \
             — enrol those with `s3-compatible` and that host. R2 has no object ACLs, so \
             `x-amz-acl` cannot make an object public there.",
        ),
        object_store(
            "s3-compatible",
            "S3-compatible storage",
            "Any",
            "MinIO, Backblaze B2, Wasabi, DigitalOcean Spaces, Ceph, SeaweedFS, GCS \
             interoperability — anything that verifies AWS SigV4.",
            Credential {
                about: "the store's secret key (the S3 \"secret access key\") — the key id goes \
                        beside it as `--var access_key_id=…`"
                    .into(),
                url: "the store's own console".into(),
            },
            vec![
                v(
                    "host",
                    "the S3 endpoint's host, and port if it is not the scheme's — \
                     `s3.us-west-004.backblazeb2.com`, `minio.internal:9000`",
                    None,
                ),
                v(
                    "scheme",
                    "`https`, or `http` for an endpoint with no TLS. The request is signed \
                     either way, so the key never crosses the wire — but the objects do",
                    Some("https"),
                ),
                v(
                    "region",
                    "the signing region the store expects. `us-east-1` is what MinIO, Ceph and \
                     SeaweedFS accept by default; B2 and Wasabi want the region in their host",
                    Some("us-east-1"),
                ),
            ],
            "{scheme}://{host}",
            "{region}",
            "Path-style (`/<bucket>/<key>`), which every one of these accepts.",
        ),
        // ---------------- PostHog ----------------
        Profile {
            id: "posthog".into(),
            title: "PostHog REST API".into(),
            vendor: "PostHog".into(),
            summary: "Projects, insights, events, feature flags and HogQL queries.".into(),
            default_name: "posthog".into(),
            credential: Credential {
                about: "a personal API key, scoped to the projects you want reachable".into(),
                url: "https://app.posthog.com/settings/user-api-keys".into(),
            },
            vars: vec![v(
                "region",
                "PostHog cloud region: `us` or `eu`",
                Some("us"),
            )],
            service: Service::Http {
                base_url: "https://{region}.posthog.com".into(),
                auth: AuthTemplate::Bearer,
            },
            access: vec![
                access(
                    "read",
                    "GET the API, plus the HogQL query endpoint, which is a POST",
                    &[],
                    vec![
                        rule("reads", &["GET"], &["/api/**"], "allow"),
                        rule(
                            "queries",
                            &["POST"],
                            &["/api/projects/*/query", "/api/projects/*/query/", "/api/environments/*/query/"],
                            "allow",
                        ),
                    ],
                ),
                access(
                    "write",
                    "every method",
                    &[],
                    vec![rule("all", &["*"], &["/api/**"], "allow")],
                ),
            ],
            note: Some(
                "One proxy fronts as many PostHog accounts as you have keys — add the \
                 profile once per account with `--as posthog-<account> --secret <that \
                 account's key>`. Each gets its own rules, its own audit rows and its own \
                 line in `agent-iap list`, and an agent scoped to one cannot reach the other."
                    .into(),
            ),
            // The route PostHog's own docs name for checking a personal API
            // key. The base URL is the app, whose root answers a browser
            // redirect to the login page however good the key is — so without
            // this the only thing `verify` could report was `redirected`, which
            // reads as a wrong base URL and is not one. A key scoped away from
            // `user:read` answers 403 here, which `verify` names as a scope
            // problem rather than a bad credential.
            probe: Some("/api/users/@me/".into()),
        },
        Profile {
            id: "posthog-mcp".into(),
            title: "PostHog MCP server".into(),
            vendor: "PostHog".into(),
            summary: "PostHog's hosted MCP server, fronted with a personal API key.".into(),
            default_name: "posthog-mcp".into(),
            credential: Credential {
                about: "a personal API key — the MCP server takes it as a bearer token".into(),
                url: "https://app.posthog.com/settings/user-api-keys".into(),
            },
            vars: vec![],
            service: Service::McpHttp {
                url: "https://mcp.posthog.com/mcp".into(),
                auth: AuthTemplate::Bearer,
            },
            access: vec![
                access(
                    "read",
                    "read-shaped tools; everything else prompts",
                    &[],
                    vec![
                        // PostHog names over a thousand tools by verb, and the
                        // read verbs are a closed set: `-get`, `-list`,
                        // `-retrieve`, `-search`, `query-`. Anything outside it
                        // falls to the `ask` rule below rather than being
                        // denied, because a catalog this size will always have
                        // a read this list has not met yet.
                        rule(
                            "reads",
                            &["tools/call"],
                            &[
                                "get-*",
                                "*-get",
                                "*-get-*",
                                "list-*",
                                "*-list",
                                "*-retrieve",
                                "*-search",
                                "*-describe",
                                "query-*",
                                "*-query",
                                "*-stats",
                                "*-count",
                                "*-summary",
                                "*-status",
                                "*-history",
                                "*-logs",
                                "*-reference",
                                "read-*",
                            ],
                            "allow",
                        ),
                        rule("other-tools", &["tools/call"], &["**"], "ask"),
                    ],
                ),
                access(
                    "write",
                    "every tool",
                    &[],
                    vec![rule("tools", &["tools/call"], &["**"], "allow")],
                ),
            ],
            note: Some(
                "PostHog exposes well over a thousand tools, so the `read` level allows the \
                 read verbs and sends everything else to `ask` rather than denying it — an \
                 unrecognised tool prompts instead of failing silently. Watch the audit log \
                 for `ask` rows and turn the ones you want into their own rule. One proxy \
                 fronts several accounts: add the profile once per account with `--as \
                 posthog-<account>` and its own key."
                    .into(),
            ),
            probe: None,
        },
        // ---------------- Cloudflare ----------------
        Profile {
            id: "cloudflare".into(),
            title: "Cloudflare REST API".into(),
            vendor: "Cloudflare".into(),
            summary: "The whole client/v4 surface: DNS, zones, Workers, R2, WAF, Access."
                .into(),
            default_name: "cloudflare".into(),
            credential: Credential {
                about: "an API token, scoped to the zones and permissions you want reachable"
                    .into(),
                url: "https://dash.cloudflare.com/profile/api-tokens".into(),
            },
            vars: vec![v(
                "account_id",
                "your Cloudflare account ID — the 32-hex string in the dashboard URL, or \
                 under Manage Account",
                None,
            )],
            service: Service::Http {
                base_url: "https://api.cloudflare.com/client/v4".into(),
                auth: AuthTemplate::Bearer,
            },
            access: vec![
                access(
                    "read",
                    "GET across every service",
                    &[],
                    vec![
                        rule("reads", &["GET"], &["/**"], "allow"),
                        // GraphQL analytics is a POST to one path, and it is a read.
                        rule("graphql", &["POST"], &["/graphql"], "allow"),
                    ],
                ),
                access(
                    "write",
                    "every method across every service",
                    &[],
                    vec![rule("all", &["*"], &["/**"], "allow")],
                ),
                access(
                    "ask-writes",
                    "reads allowed, writes prompt, DELETE denied outright",
                    &[],
                    vec![
                        rule("reads", &["GET"], &["/**"], "allow"),
                        rule("graphql", &["POST"], &["/graphql"], "allow"),
                        rule("deletes", &["DELETE"], &["/**"], "deny"),
                        rule("writes", &["POST", "PUT", "PATCH"], &["/**"], "ask"),
                    ],
                ),
            ],
            note: Some(
                "This is the profile that gives full coverage of Cloudflare's services: \
                 one base URL and one token reach all of them, and the token's own scopes \
                 are a second limit under the ACL. The account ID is asked for because a \
                 Cloudflare token is only half an address: most of the API lives under \
                 `/accounts/<id>/…`, and an account-owned token (`cfat_`, the durable \
                 service-principal kind) can only be verified at that account's own \
                 endpoint — `/user/tokens/verify` is for user tokens and rejects it. \
                 Cloudflare's MCP servers are separate profiles (`cloudflare-mcp-*`) and \
                 authenticate differently."
                    .into(),
            ),
            // Documented as *the* "is this token good" call, and the reason the
            // account ID is a var: without it the only path this profile could
            // probe is the root, which answers `7000 No route for that URI` to
            // a good token and a bad one alike.
            probe: Some("/accounts/{account_id}/tokens/verify".into()),
        },
        // ---------------- DataForSEO ----------------
        Profile {
            id: "dataforseo".into(),
            title: "DataForSEO API".into(),
            vendor: "DataForSEO".into(),
            summary: "SERP, Keywords Data, Backlinks, On-Page and the rest of v3.".into(),
            default_name: "dataforseo".into(),
            credential: Credential {
                about: "the API password that pairs with your API login".into(),
                url: "https://app.dataforseo.com/api-access".into(),
            },
            vars: vec![v("login", "your DataForSEO API login (an email)", None)],
            service: Service::Http {
                base_url: "https://api.dataforseo.com".into(),
                auth: AuthTemplate::Basic {
                    username_var: "login".into(),
                },
            },
            access: vec![
                access(
                    "queued",
                    "task_post / task_get and every GET; the `live` endpoints prompt",
                    &[],
                    vec![
                        rule("reads", &["GET"], &["/v3/**"], "allow"),
                        // `live` bills per call at a higher rate than the queued
                        // equivalent, and nothing in method or path shape tells
                        // an agent that. Making it prompt is the whole point of
                        // having an `ask` action.
                        rule("live", &["POST"], &["/v3/**/live/**"], "ask"),
                        rule("tasks", &["POST"], &["/v3/**"], "allow"),
                    ],
                ),
                access(
                    "all",
                    "every endpoint including the live ones, no prompt",
                    &[],
                    vec![rule("all", &["GET", "POST"], &["/v3/**"], "allow")],
                ),
            ],
            note: Some(
                "DataForSEO bills per call and its `live` endpoints cost more than the \
                 queued ones, so the default level makes those prompt. `agent-iap audit tail \
                 --target dataforseo` is the per-agent spend trail."
                    .into(),
            ),
            // Free, and the one call that tells a wrong password from a wrong
            // login: DataForSEO answers a bad pair with `40100 You are not
            // authorized` rather than a 401 shaped like a routing mistake.
            probe: Some("/v3/appendix/user_data".into()),
        },
        Profile {
            id: "dataforseo-mcp".into(),
            title: "DataForSEO MCP server".into(),
            vendor: "DataForSEO".into(),
            summary: "DataForSEO's hosted MCP server, over the same login and password."
                .into(),
            default_name: "dataforseo-mcp".into(),
            credential: Credential {
                about: "the API password that pairs with your API login".into(),
                url: "https://app.dataforseo.com/api-access".into(),
            },
            vars: vec![v("login", "your DataForSEO API login (an email)", None)],
            service: Service::McpHttp {
                url: "https://mcp.dataforseo.com/mcp".into(),
                auth: AuthTemplate::Basic {
                    username_var: "login".into(),
                },
            },
            access: vec![
                access(
                    "read",
                    "every tool, since the API has no mutations — only charges",
                    &[],
                    vec![rule("tools", &["tools/call"], &["**"], "allow")],
                ),
                access(
                    "ask",
                    "prompt for every tool call, because every call bills",
                    &[],
                    vec![rule("tools", &["tools/call"], &["**"], "ask")],
                ),
            ],
            note: None,
            probe: None,
        },
        // ---------------- Discourse ----------------
        Profile {
            id: "discourse".into(),
            title: "Discourse API".into(),
            vendor: "Discourse".into(),
            summary: "Topics, posts, categories, users and search on a Discourse forum — \
                      yours, or one hosted for you."
                .into(),
            default_name: "discourse".into(),
            credential: Credential {
                about: "an API key from the forum's admin panel (Admin → Advanced → API \
                        keys) with *User Level* set to **Single User** — an All Users key \
                        needs an `Api-Username` header this profile does not send"
                    .into(),
                url: "https://meta.discourse.org/t/create-and-configure-an-api-key/230124"
                    .into(),
            },
            vars: vec![
                v(
                    "host",
                    "your forum's host, e.g. `forum.example.com` or `example.discourse.group` \
                     — no scheme, no path; a port goes here too (`localhost:4200`)",
                    None,
                ),
                v(
                    "scheme",
                    "`https`, or `http` for a forum that terminates TLS nowhere — the key \
                     crosses that wire in a header",
                    Some("https"),
                ),
            ],
            service: Service::Http {
                base_url: "{scheme}://{host}".into(),
                auth: AuthTemplate::Header {
                    header: "Api-Key".into(),
                    prefix: None,
                },
            },
            access: discourse_access(),
            note: Some(
                "Every Discourse forum is its own host, hosted by Discourse or not, so there \
                 is no default: `--var host=…` is the forum's address, and a second forum is \
                 a second enrolment `--as` another name. The key goes upstream as `Api-Key` \
                 and acts as the user it was created for, so a Single User key needs nothing \
                 else. An All Users key acts as whoever an `Api-Username` header names — \
                 every account on the forum, the agent's choice — and without that header \
                 it is anonymous; enrol one by hand with `upstream add --auth header \
                 --header Api-Key --set-header Api-Username=…` if you really mean it. The \
                 ACL decides which paths an agent reaches; the key's Granular scopes, where \
                 you set them, decide what the forum lets that user do. A key belonging to \
                 an admin reaches the admin panel, which every level but `write` prompts \
                 for. Routes answer JSON with a `.json` suffix or `Accept: \
                 application/json`, and HTML otherwise."
                    .into(),
            ),
            // The user the key acts as. A Single User key gets 200 here; a key
            // the forum does not recognise is refused before routing.
            probe: Some("/session/current.json".into()),
        },
        // ---------------- Graylog ----------------
        Profile {
            id: "graylog".into(),
            title: "Graylog REST API".into(),
            vendor: "Graylog".into(),
            summary: "Search messages, and read streams, dashboards and system state."
                .into(),
            default_name: "graylog".into(),
            credential: Credential {
                about: "a REST API access token (User → Edit tokens), *not* your password"
                    .into(),
                url: "https://go2docs.graylog.org/current/setting_up_graylog/rest_api_access_tokens.htm"
                    .into(),
            },
            vars: vec![v(
                "host",
                "your Graylog host and port, e.g. `graylog.example.com:9000`",
                None,
            )],
            service: Service::Http {
                base_url: "https://{host}/api".into(),
                auth: AuthTemplate::BasicSecretUser {
                    // Graylog authenticates `<token>:token`: the token goes in
                    // the user field and the password is this fixed word. It is
                    // documented and public, so it is a `literal:` on purpose —
                    // the credential is the user half, and that stays a
                    // reference.
                    password: "token".into(),
                },
            },
            access: vec![
                access(
                    "read",
                    "search and read; searches are POSTs",
                    &[],
                    vec![
                        rule("reads", &["GET"], &["/**"], "allow"),
                        rule(
                            "searches",
                            &["POST"],
                            &["/views/search", "/views/search/**", "/search/**"],
                            "allow",
                        ),
                    ],
                ),
                access(
                    "write",
                    "every method",
                    &[],
                    vec![rule("all", &["*"], &["/**"], "allow")],
                ),
            ],
            note: Some(
                "Graylog authenticates an access token as basic `<token>:token` — the \
                 credential is the *user* field. This profile puts it in `username_secret`, \
                 so the token stays a reference and the policy file stays committable. \
                 A session token works the same way with `session` as the password."
                    .into(),
            ),
            probe: None,
        },
        // ---------------- Semrush ----------------
        Profile {
            id: "semrush".into(),
            title: "Semrush API (v3)".into(),
            vendor: "Semrush".into(),
            summary: "Domain, keyword and backlink reports, Trends traffic data, and Projects."
                .into(),
            default_name: "semrush".into(),
            credential: Credential {
                about: "the v3 API key — a different key from the v4 one, and not \
                        interchangeable with it"
                    .into(),
                url: "https://www.semrush.com/accounts/api-keys/active".into(),
            },
            vars: vec![],
            service: Service::Http {
                base_url: "https://api.semrush.com".into(),
                // v3 takes the key nowhere but the query string. The proxy
                // appends it on the way out, which is the only reason an agent
                // can call this API without ever holding the key — a scheme
                // that would otherwise put the credential in every URL the
                // agent writes, and every log that URL passes through.
                auth: AuthTemplate::Query {
                    param: "key".into(),
                },
            },
            access: vec![
                access(
                    "read",
                    "every report: analytics, backlinks, Trends, and Projects reads",
                    &[],
                    vec![rule(
                        "reads",
                        &["GET"],
                        &[
                            // The SEO/analytics reports are all one path with a
                            // `type=` parameter — `/?type=domain_ranks`. There
                            // is nothing else at the root.
                            "/",
                            // Backlinks v3, documented with the trailing slash;
                            // both spellings reach the same handler.
                            "/analytics/v1",
                            "/analytics/v1/**",
                            // Trends: `/analytics/ta/api/v3/summary` and friends.
                            "/analytics/ta/api/**",
                            // Position Tracking and Site Audit reads.
                            "/management/v1/**",
                        ],
                        "allow",
                    )],
                ),
                access(
                    "ask-writes",
                    "reads allowed, Projects mutations prompt, DELETE denied",
                    &[],
                    vec![
                        rule(
                            "reads",
                            &["GET"],
                            &[
                                "/",
                                "/analytics/v1",
                                "/analytics/v1/**",
                                "/analytics/ta/api/**",
                                "/management/v1/**",
                            ],
                            "allow",
                        ),
                        rule("deletes", &["DELETE"], &["/management/v1/**"], "deny"),
                        rule("writes", &["*"], &["/management/v1/**"], "ask"),
                    ],
                ),
                access(
                    "write",
                    "the reads, plus every method on the Projects API",
                    &[],
                    vec![
                        rule(
                            "reads",
                            &["GET"],
                            &[
                                "/",
                                "/analytics/v1",
                                "/analytics/v1/**",
                                "/analytics/ta/api/**",
                                "/management/v1/**",
                            ],
                            "allow",
                        ),
                        // Projects is the only part of v3 that mutates
                        // anything: creating a campaign, launching a crawl,
                        // adding tracked keywords. The report surface is GET
                        // and stays GET at every level.
                        rule("projects", &["*"], &["/management/v1/**"], "allow"),
                    ],
                ),
            ],
            note: Some(
                "Semrush v3 authenticates with `?key=` in the query string, so this profile \
                 enrols it as `query` auth and the proxy appends the key on the way out — \
                 the agent's own URLs never carry it. Two things the ACL cannot do here: \
                 every analytics report lives at the same path (`/?type=domain_ranks`), so \
                 rules cannot tell one report from another, and every report bills API \
                 units, which no method or path reveals — `agent-iap audit tail --target \
                 semrush` is the per-agent spend trail. The unit-balance endpoints are not \
                 reachable through this upstream: one is on `www.semrush.com` and the other \
                 wants the key as a path segment. The v4 surface is a separate key and a \
                 separate profile (`semrush-v4`)."
                    .into(),
            ),
            probe: None,
        },
        Profile {
            id: "semrush-trends".into(),
            title: "Semrush Trends API".into(),
            vendor: "Semrush".into(),
            summary: "Traffic Analytics: visits, sources, audience overlap and market share."
                .into(),
            default_name: "semrush-trends".into(),
            credential: Credential {
                about: "the v3 API key — the same key `semrush` uses, on an account with a \
                        Trends subscription"
                    .into(),
                url: "https://www.semrush.com/accounts/api-keys/active".into(),
            },
            vars: vec![],
            service: Service::Http {
                base_url: "https://api.semrush.com/analytics/ta/api/v3".into(),
                auth: AuthTemplate::Query {
                    param: "key".into(),
                },
            },
            access: vec![
                access(
                    "read",
                    "every Trends report — the API has no mutations",
                    &[],
                    vec![rule("reads", &["GET"], &["/**"], "allow")],
                ),
                access(
                    "ask",
                    "prompt for every report, because every report bills",
                    &[],
                    vec![rule("reports", &["GET"], &["/**"], "ask")],
                ),
            ],
            note: Some(
                "Trends reports are reachable through `semrush` too — this profile exists \
                 for the budget rather than the paths. Trends bills against its own monthly \
                 allowance rather than Standard API units, so an agent can exhaust one \
                 without touching the other, and only a separate upstream makes that \
                 visible in the audit log and grantable on its own: one agent can be given \
                 Trends and not the reports. Same v3 key, different endpoint."
                    .into(),
            ),
            probe: None,
        },
        Profile {
            id: "semrush-v4".into(),
            title: "Semrush API (v4)".into(),
            vendor: "Semrush".into(),
            summary: "Backlinks, Projects and the Local APIs — listings, reviews, map rank."
                .into(),
            default_name: "semrush-v4".into(),
            credential: Credential {
                about: "a v4 API key, with its own permissions and expiry; shown once when \
                        you create it"
                    .into(),
                url: "https://www.semrush.com/accounts/api-keys/active".into(),
            },
            vars: vec![],
            service: Service::Http {
                base_url: "https://api.semrush.com/apis/v4".into(),
                auth: AuthTemplate::Header {
                    header: "authorization".into(),
                    // `Apikey`, not `Bearer` — Semrush rejects the latter.
                    prefix: Some("Apikey ".into()),
                },
            },
            access: vec![
                access(
                    "read",
                    "GET across every v4 API",
                    &[],
                    vec![rule("reads", &["GET"], &["/**"], "allow")],
                ),
                access(
                    "ask-writes",
                    "reads allowed, writes prompt, DELETE denied outright",
                    &[],
                    vec![
                        rule("reads", &["GET"], &["/**"], "allow"),
                        rule("deletes", &["DELETE"], &["/**"], "deny"),
                        rule("writes", &["POST", "PUT", "PATCH"], &["/**"], "ask"),
                    ],
                ),
                access(
                    "write",
                    "every method across every v4 API",
                    &[],
                    vec![rule("all", &["*"], &["/**"], "allow")],
                ),
            ],
            note: Some(
                "v4 keys are separate from the v3 key and the two are not interchangeable, \
                 so a working `semrush` upstream tells you nothing about this one. Unlike \
                 v3, a v4 key carries its own permissions and expiry — set them narrow at \
                 Semrush as well, since that limit holds even where the ACL is wide. The \
                 Local APIs write: `ask-writes` is the level to start from if listings or \
                 reviews are in scope."
                    .into(),
            ),
            probe: None,
        },
        Profile {
            id: "semrush-mcp".into(),
            title: "Semrush MCP server".into(),
            vendor: "Semrush".into(),
            summary: "Semrush's hosted MCP server: discover a report, then run it.".into(),
            default_name: "semrush-mcp".into(),
            credential: Credential {
                about: "a v4 API key — the server's OAuth flow is the alternative, and the \
                        one the proxy cannot hold"
                    .into(),
                url: "https://www.semrush.com/accounts/api-keys/active".into(),
            },
            vars: vec![],
            service: Service::McpHttp {
                url: "https://mcp.semrush.com/v2/mcp".into(),
                auth: AuthTemplate::Header {
                    header: "authorization".into(),
                    prefix: Some("Apikey ".into()),
                },
            },
            access: vec![
                access(
                    "read",
                    "every tool: the surface is read-only, and only bills",
                    &[],
                    vec![rule("tools", &["tools/call"], &["**"], "allow")],
                ),
                access(
                    "discovery",
                    "browsing the catalog is free; running a report prompts",
                    &[],
                    vec![
                        // Unusually for an MCP server, the tool that costs
                        // money is the one you can name: `execute_report` runs
                        // the report and bills for it, and everything else only
                        // describes what is available.
                        rule("run", &["tools/call"], &["execute_report"], "ask"),
                        rule("catalog", &["tools/call"], &["**"], "allow"),
                    ],
                ),
                access(
                    "ask",
                    "prompt for every tool call",
                    &[],
                    vec![rule("tools", &["tools/call"], &["**"], "ask")],
                ),
            ],
            note: Some(
                "This server prefers OAuth, which would put the grant in the agent's own \
                 client rather than in the proxy; the profile uses the API-key header \
                 instead, so the credential stays on this side of the boundary. The tools \
                 are two-step — a discovery tool names a report, `get_report_schema` gives \
                 its parameters, `execute_report` runs it — and only the last one bills, \
                 which is what the `discovery` level is for. Everything reachable here is a \
                 read: the MCP server exposes the SEO and Trends APIs plus the read-only \
                 Projects methods, and nothing that mutates."
                    .into(),
            ),
            probe: None,
        },
        // ---------------- Sentry ----------------
        Profile {
            id: "sentry".into(),
            title: "Sentry API (sentry.io)".into(),
            vendor: "Sentry".into(),
            summary: "Issues, events, releases, alerts and Discover, on Sentry's own cloud."
                .into(),
            default_name: "sentry".into(),
            credential: Credential {
                about: "a user auth token (`sntryu_…`), or an internal-integration token, \
                        with the scopes you want reachable"
                    .into(),
                url: "https://sentry.io/settings/account/api/auth-tokens/".into(),
            },
            vars: vec![v(
                "region",
                "the region your organization is in: `us` or `de` — its settings page says which",
                Some("us"),
            )],
            service: Service::Http {
                base_url: "https://{region}.sentry.io/api/0".into(),
                auth: AuthTemplate::Bearer,
            },
            access: sentry_rest_access(),
            note: Some(
                "Sentry has shipped one version of this API and the `0` in `/api/0` is it — \
                 there is no `v1` to move to, which is why the same rules front sentry.io \
                 and an install of your own. What does differ is the region. Every \
                 organization lives in one, `us` or `de`, and an organization auth token \
                 (`sntrys_…`) carries its own region inside it, so pointing one at the \
                 other host is a 401 or a redirect from a token that is perfectly good. \
                 Plain `sentry.io` routes to either; the region host is what this profile \
                 writes because it is the one that does not, and a wrong region is better \
                 found by `verify` than by an agent. Organization tokens are CI \
                 credentials — releases and source maps — so a token for reading issues \
                 should be a user one. For an install of your own, use \
                 `sentry-self-hosted`."
                    .into(),
            ),
            // Free, on every plan and every version, and the call that separates
            // a rejected token from an unentitled one: a good token with no
            // `org:read` gets a 403 here, which `verify` reports as a warning
            // rather than a failure.
            probe: Some("/organizations/".into()),
        },
        Profile {
            id: "sentry-self-hosted".into(),
            title: "Sentry API (self-hosted)".into(),
            vendor: "Sentry".into(),
            summary: "The same v0 API on an install of your own — no regions, and whatever \
                      endpoints your version has."
                .into(),
            default_name: "sentry".into(),
            credential: Credential {
                about: "an auth token from *your* install — a sentry.io token is not valid \
                        against it"
                    .into(),
                url: "https://develop.sentry.dev/self-hosted/".into(),
            },
            vars: vec![
                v(
                    "host",
                    "your Sentry host, e.g. `sentry.example.com` — no scheme, no `/api/0`",
                    None,
                ),
                v(
                    "scheme",
                    "`https`, or `http` for an install that terminates TLS nowhere — the \
                     token crosses that wire in a header",
                    Some("https"),
                ),
            ],
            service: Service::Http {
                base_url: "{scheme}://{host}/api/0".into(),
                auth: AuthTemplate::Bearer,
            },
            access: sentry_rest_access(),
            note: Some(
                "Self-hosted Sentry has been on calendar versions since 20.6.0 — `YY.MM.PATCH`, \
                 cut monthly — and the API you get is that release's, not sentry.io's. The \
                 paths these rules name have been there throughout, but what answers them \
                 has not: anything sentry.io shipped after the version you run 404s rather \
                 than being denied, and Seer is not in self-hosted at all. Older than the \
                 calendar versions, a 9.x install predates the organization-wide issue and \
                 event endpoints and has only the project-scoped ones \
                 (`/projects/{org}/{project}/issues/`); both spellings are inside the rules \
                 here, so the access level means the same thing on either — only the \
                 answers change. There are no regions and no `sntrys_` organization tokens \
                 here: the token comes from your own instance, under Settings → Auth Tokens \
                 (Settings → Account → API → Auth Tokens on the 9.x line)."
                    .into(),
            ),
            probe: Some("/organizations/".into()),
        },
        Profile {
            id: "sentry-mcp".into(),
            title: "Sentry MCP server".into(),
            vendor: "Sentry".into(),
            summary: "Sentry's hosted MCP server, fronted with a token instead of a browser."
                .into(),
            default_name: "sentry-mcp".into(),
            credential: Credential {
                about: "a user auth token (`sntryu_…`) — the same one the REST profile takes"
                    .into(),
                url: "https://sentry.io/settings/account/api/auth-tokens/".into(),
            },
            vars: vec![],
            service: Service::McpHttp {
                url: "https://mcp.sentry.dev/mcp".into(),
                // The remote server's documented alternative to its OAuth flow:
                // `Sentry-Bearer`, not `Bearer`, in the ordinary authorization
                // header. It is what lets the proxy hold this credential rather
                // than hand the whole exchange to `mcp-remote`.
                auth: AuthTemplate::Header {
                    header: "authorization".into(),
                    prefix: Some("Sentry-Bearer ".into()),
                },
            },
            access: sentry_mcp_access(),
            note: Some(
                "Sentry's hosted MCP server offers OAuth first, and every client that takes \
                 the plain URL does the browser flow. It also accepts a token in the \
                 authorization header as `Sentry-Bearer <token>`, and that is what this \
                 profile enrols — so the credential stays in the proxy, the way it does for \
                 the REST profiles, rather than in a child process's cache the way the \
                 `cloudflare-mcp-*` profiles have to. `analyze_issue_with_seer` is left out \
                 of the `read` level's allow list on purpose: Seer is the one tool here \
                 that spends against the organization's budget, so it lands on `ask` with \
                 the writes. The server can be scoped to one organization or project by \
                 adding it to the URL (`/mcp/<org>/<project>`); edit the `url` this writes \
                 if you want that. Self-hosted Sentry has no hosted MCP — use \
                 `sentry-mcp-self-hosted`."
                    .into(),
            ),
            probe: None,
        },
        Profile {
            id: "sentry-mcp-self-hosted".into(),
            title: "Sentry MCP server (self-hosted)".into(),
            vendor: "Sentry".into(),
            summary: "The same MCP server as a child process, pointed at an install of your own."
                .into(),
            default_name: "sentry-mcp".into(),
            credential: Credential {
                about: "an auth token from your own install, with `org:read`, `project:read` \
                        and `event:write`"
                    .into(),
                url: "https://develop.sentry.dev/self-hosted/".into(),
            },
            vars: vec![v(
                "host",
                "your Sentry host, e.g. `sentry.example.com` — no scheme, no `/api/0`",
                None,
            )],
            service: Service::McpStdio {
                command: "npx".into(),
                args: vec![
                    "-y".into(),
                    "@sentry/mcp-server@latest".into(),
                    "--host={host}".into(),
                    // Seer is not part of self-hosted, and a skill whose tools
                    // 404 on every call is worse than one that is not offered.
                    "--disable-skills=seer".into(),
                ],
                env: vec![("SENTRY_ACCESS_TOKEN".into(), "{secret}".into())],
            },
            access: sentry_mcp_access(),
            note: Some(
                "There is no hosted MCP endpoint for an install of your own, so this one runs \
                 `@sentry/mcp-server` as a child and points it at your host. The token goes \
                 to the child in `SENTRY_ACCESS_TOKEN` as the same `--secret` reference every \
                 other profile takes, and the proxy still rules on and logs every JSON-RPC \
                 message. Two things the flags cover and the rules cannot: Seer is disabled \
                 because self-hosted does not have it, and an install that terminates TLS \
                 nowhere needs `--insecure-http` added to `args` by hand. Tools that name a \
                 product your version predates fail as tool errors, not as denials."
                    .into(),
            ),
            probe: None,
        },
        // ---------------- sbomify ----------------
        Profile {
            id: "sbomify".into(),
            title: "sbomify API (v2)".into(),
            vendor: "sbomify".into(),
            summary: "SBOMs and other artifacts, products, components, releases, \
                      vulnerabilities and compliance."
                .into(),
            default_name: "sbomify".into(),
            credential: Credential {
                about: "a personal access token — optionally pinned to one workspace and \
                        narrowed to a list of actions when you create it"
                    .into(),
                url: "https://app.sbomify.com/workspaces/settings/#tokens".into(),
            },
            vars: vec![],
            service: Service::Http {
                base_url: "https://app.sbomify.com/api/v2".into(),
                auth: AuthTemplate::Bearer,
            },
            access: sbomify_access(&SBOMIFY_V2),
            note: Some(
                "A token acts as its owner, so their role in each workspace still applies \
                 underneath this ACL: `publish` at an `operator` is a 403 from sbomify. \
                 Narrow it there too — a token can be pinned to one workspace and given an \
                 action list, and that holds wherever the ACL is wide. Not reachable \
                 through a token at all: `POST /artifacts/upload-file/…` and `/user/**` \
                 are session-only, and the CI upload paths are \
                 `/artifacts/cyclonedx/<component>` and `/artifacts/spdx/<component>`. \
                 `POST /auth/oidc/github/exchange` is denied at every level, because it \
                 answers with a new sbomify token and through this proxy that token goes \
                 to the agent. What the ACL cannot see: publishing a product or component \
                 to the Trust Center is a field in an ordinary `PATCH`, the same call that \
                 renames it, so `triage` and `publish` prompt for both. A path without its \
                 trailing slash gets a 301 rather than an answer — `/workspaces/`, not \
                 `/workspaces`. Staging or an install of your own is \
                 `sbomify-self-hosted`. v1 is a separate profile, `sbomify-v1`."
                    .into(),
            ),
            // Every plan, every role, and a 401 for a garbage token — unlike the
            // public routes (`/products/<id>`, `/releases`), which answer an
            // anonymous caller and would pass a token sbomify never issued.
            probe: Some("/workspaces/".into()),
        },
        Profile {
            id: "sbomify-v1".into(),
            title: "sbomify API (v1, deprecated)".into(),
            vendor: "sbomify".into(),
            summary: "The original surface, `/sboms` and `team_key` — for clients that \
                      have not moved to v2."
                .into(),
            default_name: "sbomify-v1".into(),
            credential: Credential {
                about: "a personal access token — the same kind v2 takes, and the same one \
                        works on both"
                    .into(),
                url: "https://app.sbomify.com/workspaces/settings/#tokens".into(),
            },
            vars: vec![],
            service: Service::Http {
                base_url: "https://app.sbomify.com/api/v1".into(),
                auth: AuthTemplate::Bearer,
            },
            access: sbomify_access(&SBOMIFY_V1),
            note: Some(
                "v1 has been deprecated since 26 August 2026: every response carries \
                 `Deprecation` and a `Link` to v2. No sunset date is set, so it still \
                 answers, but new work belongs on `sbomify`. The two are the same views \
                 under different names — `/sboms` for `/artifacts`, \
                 `/sboms/artifact/cyclonedx/<component>` for `/artifacts/cyclonedx/…`, \
                 `/sboms/sbom/<id>` for `/artifacts/<id>`, and `team_key` where v2 says \
                 `workspace_key` — so the levels mean the same on both. What v2 dropped and \
                 v1 still mounts is `/internal`, which this profile denies at every level. \
                 Everything else in the `sbomify` note holds here: the token owner's role \
                 applies underneath, `/sboms/upload-file/…` and `/user/**` are \
                 session-only, the OIDC exchange is denied because it answers with a \
                 token, and Trust Center visibility rides on an ordinary `PATCH`."
                    .into(),
            ),
            probe: Some("/workspaces/".into()),
        },
        Profile {
            id: "sbomify-mcp".into(),
            title: "sbomify MCP server".into(),
            vendor: "sbomify".into(),
            summary: "sbomify's hosted MCP server, fronted with a personal access token \
                      instead of a browser sign-in."
                .into(),
            default_name: "sbomify-mcp".into(),
            credential: Credential {
                about: "a personal access token — the same kind the REST profiles take; \
                        its scopes decide which tools the server lists"
                    .into(),
                url: "https://app.sbomify.com/workspaces/settings/#tokens".into(),
            },
            vars: vec![],
            service: Service::McpHttp {
                url: "https://app.sbomify.com/mcp".into(),
                auth: AuthTemplate::Bearer,
            },
            access: sbomify_mcp_access(),
            note: Some(SBOMIFY_MCP_NOTE.into()),
            probe: None,
        },
        Profile {
            id: "sbomify-mcp-self-hosted".into(),
            title: "sbomify MCP server (self-hosted)".into(),
            vendor: "sbomify".into(),
            summary: "The same MCP server on staging or an install of your own.".into(),
            default_name: "sbomify-mcp".into(),
            credential: Credential {
                about: "a personal access token from *that* install, under workspace \
                        settings → Tokens — an app.sbomify.com token is not valid anywhere \
                        else"
                    .into(),
                url: "https://github.com/sbomify/sbomify/blob/master/docs/mcp.md".into(),
            },
            vars: vec![
                v(
                    "host",
                    "your sbomify host, the one in its `APP_BASE_URL`, e.g. \
                     `sbomify.example.com` — no scheme, no `/mcp`; a port goes here too \
                     (`localhost:8000`)",
                    None,
                ),
                v(
                    "scheme",
                    "`https`, or `http` for an install that terminates TLS nowhere — the \
                     token crosses that wire in a header",
                    Some("https"),
                ),
            ],
            service: Service::McpHttp {
                url: "{scheme}://{host}/mcp".into(),
                auth: AuthTemplate::Bearer,
            },
            access: sbomify_mcp_access(),
            note: Some(format!(
                "The same server and the same rules as `sbomify-mcp`, at the host you \
                 name. It needs sbomify 26.12.0 or later — an older install answers \
                 `/mcp` with a 404 — and it answers only on the hostname in that \
                 install's `APP_BASE_URL` (or `MCP_ALLOWED_HOSTS`): any other name, a \
                 custom Trust Center domain included, is a 421 Misdirected Request. \
                 {SBOMIFY_MCP_NOTE}"
            )),
            probe: None,
        },
        // ---------------- Screenly ----------------
        Profile {
            id: "screenly".into(),
            title: "Screenly API (v4)".into(),
            vendor: "Screenly".into(),
            summary: "Screens, assets, playlists, labels and Edge Apps on a Screenly account."
                .into(),
            default_name: "screenly".into(),
            credential: Credential {
                about: "an API token (Account → Security → API tokens)".into(),
                url: "https://login.screenlyapp.com/manage/account/security".into(),
            },
            vars: vec![],
            service: Service::Http {
                base_url: "https://api.screenlyapp.com".into(),
                auth: AuthTemplate::Header {
                    header: "authorization".into(),
                    // `Token`, not `Bearer`. The reference calls the scheme
                    // "Bearer" and then documents `Authorization: Token
                    // <token>`; the CLI sends `Token`, and that is the spelling
                    // to trust.
                    prefix: Some("Token ".into()),
                },
            },
            access: screenly_rest_access(),
            note: Some(
                "The API is PostgREST: a call names its rows in the query string — \
                 `PATCH /v4/assets?id=eq.<id>` — and rules match the path and never the query, \
                 so the ACL can say *which kind* of object an agent may change but not *which \
                 one*. A PATCH or DELETE without a filter is a statement about every row the \
                 token can see; Screenly decides what that does, not this proxy, which is why \
                 `content` prompts for its DELETEs rather than allowing them. The version is \
                 part of the path — `/v4/…` and `/v4.1/…` are served side by side and the \
                 rules name both. `/v3/…` is still live too (`/v3/me`, Edge App deploys): its GETs \
                 are reads like any other, and nothing below `write` allows it more. Pairing a \
                 screen is `POST /v4/screens` with its PIN and adds a billed device to the \
                 account, so `content` prompts for it. Edge App secrets are write-only: \
                 Screenly answers a GET on them with a 405."
                    .into(),
            ),
            // The call the CLI makes to check a token at `screenly login`. A
            // garbage token is a 401 here, and a good one on an account with
            // no screens is a 200 with an empty list.
            probe: Some("/v4/screens?limit=1".into()),
        },
        Profile {
            id: "screenly-mcp".into(),
            title: "Screenly MCP server".into(),
            vendor: "Screenly".into(),
            summary: "The Screenly CLI's built-in MCP server — screens, assets, playlists, \
                      labels and Edge Apps as tools."
                .into(),
            default_name: "screenly-mcp".into(),
            credential: Credential {
                about: "an API token — the same one the `screenly` profile takes".into(),
                url: "https://login.screenlyapp.com/manage/account/security".into(),
            },
            vars: vec![],
            service: Service::McpStdio {
                command: "screenly".into(),
                args: vec!["mcp".into()],
                env: vec![("API_TOKEN".into(), "{secret}".into())],
            },
            access: screenly_mcp_access(),
            note: Some(
                "Screenly has no hosted MCP endpoint: the server is `screenly mcp`, so the \
                 Screenly CLI has to be installed where the proxy runs. The token reaches the \
                 child as `API_TOKEN`, from the same `--secret` reference every other profile \
                 takes, and the child calls Screenly with it directly — the proxy rules on and \
                 logs every JSON-RPC message, but it is not between the child and Screenly. \
                 `edge_app_publish_from_html` creates an Edge App, deploys it and makes an \
                 instance in one call, and remembers what it made in `~/.screenly.d` on the \
                 machine running the child; below `write` it prompts. For a credential the \
                 proxy itself attaches, use the `screenly` REST profile."
                    .into(),
            ),
            probe: None,
        },
        // ---------------- Anthias ----------------
        Profile {
            id: "anthias".into(),
            title: "Anthias API (v2)".into(),
            vendor: "Screenly".into(),
            summary: "One self-hosted Anthias player: its assets and playlist, settings and \
                      system information."
                .into(),
            default_name: "anthias".into(),
            credential: Credential {
                about: "the password set under Settings → Authentication on the device — the \
                        username goes beside it as `--var username=…`"
                    .into(),
                url: "https://anthias.screenly.io/api/".into(),
            },
            vars: vec![
                v(
                    "host",
                    "the player's address, e.g. `anthias.local` or `192.168.1.20` — add \
                     `:8000` for a development install; no scheme, no `/api`",
                    None,
                ),
                v(
                    "username",
                    "the username set beside the password under Settings → Authentication. \
                     Names the account rather than proving it, so it goes in the file in \
                     the clear.",
                    None,
                ),
                Var {
                    check: Some(http_scheme),
                    ..v(
                        "scheme",
                        "`https` for a device with TLS enabled (`bin/enable_ssl.sh`), or \
                         `http` for a stock install — the password then crosses that \
                         network in a header",
                        Some("https"),
                    )
                },
            ],
            service: Service::Http {
                base_url: "{scheme}://{host}/api".into(),
                auth: AuthTemplate::Basic {
                    username_var: "username".into(),
                },
            },
            access: anthias_access(),
            note: Some(
                "Authentication is off on a new Anthias device, and while it is off the device \
                 ignores the credential: every call succeeds, `verify` proves only that the \
                 player answered, and anything else on its network can drive it without \
                 coming through this proxy. Turn it on under Settings → Authentication first. \
                 Then a wrong password is a 401, and a request with no credential at all is a \
                 302 to `/login/` rather than a 401. A stock install serves plain HTTP on port \
                 80, so it needs `--var scheme=http`; the default is `https`, which only a \
                 device set up with `bin/enable_ssl.sh` answers. Anthias logs HTTP Basic as \
                 deprecated, but it is the only credential its API takes outside a browser \
                 session today. One upstream fronts one player: add the profile once per \
                 device with `--as anthias-<where>`. `GET /v2/assets/control/<command>` \
                 changes what is on the screen, so `read` prompts for it. Changing settings \
                 can change the very username and password this proxy holds, or switch \
                 authentication off, so no level allows it without asking, and the same \
                 goes for shutdown and restoring a backup. The Screenly migration and import endpoints under \
                 `/v2/integrations` take another service's token in the request body, which \
                 the agent would have to hold; they prompt below `write`. Rules name v2; the \
                 v1, v1.1 and v1.2 surfaces fall through to the default below `write`."
                    .into(),
            ),
            // Authenticated on a device with auth on — a 401 for a wrong
            // password — and cheap enough to call: no side effect, unlike the
            // unauthenticated `/v2/network/ip-addresses`.
            probe: Some("/v2/info".into()),
        },
        // ---------------- Stripe ----------------
        Profile {
            id: "stripe".into(),
            title: "Stripe API".into(),
            vendor: "Stripe".into(),
            summary: "Customers, products, prices, subscriptions, invoices, payments and payouts."
                .into(),
            default_name: "stripe".into(),
            credential: Credential {
                about: "a restricted API key (`rk_live_…`, or `rk_test_…` for a sandbox), \
                        tagged as an agent key — not the account's secret key"
                    .into(),
                url: "https://dashboard.stripe.com/apikeys".into(),
            },
            vars: vec![],
            service: Service::Http {
                base_url: "https://api.stripe.com".into(),
                auth: AuthTemplate::Bearer,
            },
            access: stripe_access(),
            note: Some(
                "Use a restricted key, and tag it as an agent key when Stripe asks what it is \
                 for: its permissions are checked before this policy is, so a call the ACL \
                 allows still comes back 403 for a resource the key was not given, and an \
                 agent-tagged key is held to Stripe's own approval rules, which park payouts, \
                 refunds and account changes for a reviewer in the Dashboard. A secret key \
                 (`sk_…`) can do everything and makes the ACL the only limit. Sandbox and live \
                 are separate keys over separate data: enrol a sandbox key `--as \
                 stripe-sandbox` beside the live one. Several endpoints hand back a credential \
                 or a signed-in link rather than data — ephemeral keys, Terminal connection \
                 tokens, Connect account links, account sessions and login links, and Stripe \
                 Apps secrets, whose `find` is a GET that returns the secret — so every level \
                 denies them, `write` included. `records` allows editing customers, products, \
                 prices, coupons and promotion codes and nothing that charges, refunds, pays \
                 out or transfers; rules see the path and not the form body, so a customer \
                 update that sets `balance` (a credit against future invoices) or a default \
                 payment method is inside it. Webhook endpoints and v2 event destinations \
                 push every event to any URL until somebody deletes them, so `records` and \
                 `ask-writes` prompt for them. A `Stripe-Account` header from the agent acts \
                 on a connected account with a platform key, and the ACL does not read \
                 headers — give a platform key only the connected-account permissions you \
                 mean. File uploads and downloads are on `files.stripe.com`, and Connect \
                 OAuth on `connect.stripe.com`; neither is this upstream's host."
                    .into(),
            ),
            // A GET, free, on every account. A wrong key is a 401 here; a
            // restricted key without Balance read is a 403, which `verify`
            // reports as a key that works but is not entitled — tell the two
            // apart rather than calling both a failure.
            probe: Some("/v1/balance".into()),
        },
        Profile {
            id: "stripe-mcp".into(),
            title: "Stripe MCP server".into(),
            vendor: "Stripe".into(),
            summary: "Stripe's hosted MCP server — the API, docs search and analytics as tools, \
                      fronted with a key instead of a browser."
                .into(),
            default_name: "stripe-mcp".into(),
            credential: Credential {
                about: "an agent-tagged restricted API key — from December 2026 the server \
                        refuses any other key"
                    .into(),
                url: "https://dashboard.stripe.com/apikeys".into(),
            },
            vars: vec![],
            service: Service::McpHttp {
                url: "https://mcp.stripe.com".into(),
                // The documented alternative to the OAuth flow for a client
                // that cannot do one: the key as an ordinary bearer token.
                auth: AuthTemplate::Bearer,
            },
            access: stripe_mcp_access(),
            note: Some(
                "Stripe's MCP server offers OAuth first; it also takes an API key as `Bearer`, \
                 and that is what this profile enrols, so the credential stays in the proxy. \
                 From 30 November 2026 it accepts only restricted keys tagged as agent keys — \
                 a secret key or an untagged restricted key gets a 401 carrying an OAuth \
                 challenge, which reads like a broken server rather than a wrong key. Most of \
                 the API is reached through two tools, `stripe_api_read` for any GET and \
                 `stripe_api_write` for any POST or DELETE, so a tool rule cannot tell \
                 updating a customer from issuing a refund: the narrowing below `write` is \
                 the key's own permissions and Stripe's approval rules for agent keys, which \
                 send a refund or an outbound payment to a human before it happens. `read` \
                 refuses the Treasury tools that move money and Atlas company formation \
                 outright, and prompts for `stripe_api_write`, `stripe_analytics` (Sigma, \
                 which bills) and anything Stripe adds later; `write` still prompts for the \
                 money movers. A `Stripe-Account` header on the session acts on a connected \
                 account, and the ACL does not read headers."
                    .into(),
            ),
            probe: None,
        },
        // ---------------- Shopify ----------------
        Profile {
            id: "shopify".into(),
            title: "Shopify Admin API".into(),
            vendor: "Shopify".into(),
            summary: "Products, orders, customers and inventory on one store, with a \
                      long-lived Admin API access token."
                .into(),
            default_name: "shopify".into(),
            credential: Credential {
                about: "a custom app's Admin API access token (`shpat_…`) — Shopify stopped \
                        issuing these for new apps on 1 January 2026; for a new app use \
                        `shopify-client-credentials`"
                    .into(),
                url: "https://help.shopify.com/en/manual/apps/app-types/custom-apps".into(),
            },
            vars: shopify_vars(),
            service: Service::Http {
                base_url: "https://{store}.myshopify.com/admin/api/{version}".into(),
                auth: AuthTemplate::Header {
                    header: "x-shopify-access-token".into(),
                    prefix: None,
                },
            },
            access: shopify_access(),
            note: Some(format!(
                "{} The token goes upstream as `X-Shopify-Access-Token`, not `Authorization`; \
                 a token copied from a legacy custom app keeps working until the app is \
                 uninstalled, but no new one can be made in the store admin since 1 January \
                 2026, and an app built in the Dev Dashboard has a client id and secret \
                 instead — that is `shopify-client-credentials`.",
                SHOPIFY_NOTE
            )),
            // Every Admin API token can read its own shop, whatever its
            // scopes. A wrong token is a 401 here and a wrong store a 404, so
            // `verify` tells a bad credential from a typo in `store`.
            probe: Some("/shop.json".into()),
        },
        Profile {
            id: "shopify-client-credentials".into(),
            title: "Shopify Admin API (Dev Dashboard app)".into(),
            vendor: "Shopify".into(),
            summary: "The same Admin API for an app made in the Dev Dashboard: the proxy \
                      trades its client secret for a 24-hour token."
                .into(),
            default_name: "shopify".into(),
            credential: Credential {
                about: "the app's Client secret, from its settings in the Dev Dashboard — the \
                        Client ID goes beside it as `--var client_id=…`"
                    .into(),
                url: "https://dev.shopify.com/dashboard".into(),
            },
            vars: {
                let mut vars = shopify_vars();
                vars.push(v(
                    "client_id",
                    "the app's Client ID, off the same settings page as the secret. It names \
                     the app rather than authenticating it, so it goes in the file in the \
                     clear.",
                    None,
                ));
                vars
            },
            service: Service::Http {
                base_url: "https://{store}.myshopify.com/admin/api/{version}".into(),
                auth: AuthTemplate::Oauth2ClientCredentials {
                    token_url: "https://{store}.myshopify.com/admin/oauth/access_token".into(),
                    client_id_var: "client_id".into(),
                    // Shopify mints with the standard grant and then reads
                    // the token from its own header only.
                    header: Some("x-shopify-access-token".into()),
                },
            },
            access: shopify_access(),
            note: Some(format!(
                "{} Shopify issues no long-lived token to an app made in the Dev Dashboard: \
                 the proxy holds the client secret, trades it for an access token at the \
                 store's `/admin/oauth/access_token` (form-encoded `client_credentials`), \
                 caches it for the 24 hours it lives and sends it as `X-Shopify-Access-Token`. \
                 The grant only works when the app and the store belong to the same Shopify \
                 organization — any other store answers `shop_not_permitted`, which `verify` \
                 reports as a failed token request. Scopes are not requested: the token \
                 carries whatever the app's released version in the Dev Dashboard declares, \
                 so narrowing them is a new app version, not an edit here.",
                SHOPIFY_NOTE
            )),
            probe: Some("/shop.json".into()),
        },
        // ---------------- Common neighbours ----------------
        Profile {
            id: "anthropic".into(),
            title: "Anthropic API".into(),
            vendor: "Anthropic".into(),
            summary: "Messages, batches and models.".into(),
            default_name: "anthropic".into(),
            credential: Credential {
                about: "an API key".into(),
                url: "https://console.anthropic.com/settings/keys".into(),
            },
            vars: vec![],
            service: Service::Http {
                base_url: "https://api.anthropic.com".into(),
                auth: AuthTemplate::Header {
                    header: "x-api-key".into(),
                    prefix: None,
                },
            },
            access: vec![
                access(
                    "inference",
                    "messages and token counting",
                    &[],
                    vec![rule(
                        "messages",
                        &["POST"],
                        &["/v1/messages", "/v1/messages/count_tokens"],
                        "allow",
                    ), rule("models", &["GET"], &["/v1/models", "/v1/models/*"], "allow")],
                ),
                access(
                    "all",
                    "every endpoint",
                    &[],
                    vec![rule("all", &["*"], &["/v1/**"], "allow")],
                ),
            ],
            note: None,
            probe: Some("/v1/models".into()),
        },
        Profile {
            id: "openai".into(),
            title: "OpenAI API".into(),
            vendor: "OpenAI".into(),
            summary: "Responses, chat completions, embeddings and models.".into(),
            default_name: "openai".into(),
            credential: Credential {
                about: "an API key".into(),
                url: "https://platform.openai.com/api-keys".into(),
            },
            vars: vec![],
            service: Service::Http {
                base_url: "https://api.openai.com".into(),
                auth: AuthTemplate::Bearer,
            },
            access: vec![
                access(
                    "inference",
                    "the endpoints that generate, and nothing that manages the account",
                    &[],
                    vec![
                        rule(
                            "generate",
                            &["POST"],
                            &["/v1/responses", "/v1/chat/completions", "/v1/embeddings"],
                            "allow",
                        ),
                        rule("models", &["GET"], &["/v1/models", "/v1/models/*"], "allow"),
                    ],
                ),
                access(
                    "all",
                    "every endpoint",
                    &[],
                    vec![rule("all", &["*"], &["/v1/**"], "allow")],
                ),
            ],
            note: None,
            probe: Some("/v1/models".into()),
        },
        Profile {
            id: "xai".into(),
            title: "xAI API".into(),
            vendor: "xAI".into(),
            summary: "Responses, chat completions and the Grok model list.".into(),
            default_name: "xai".into(),
            credential: Credential {
                about: "an API key".into(),
                url: "https://console.x.ai/team/default/api-keys".into(),
            },
            vars: vec![],
            service: Service::Http {
                base_url: "https://api.x.ai".into(),
                auth: AuthTemplate::Bearer,
            },
            access: vec![
                access(
                    "inference",
                    "the endpoints that generate text, and nothing that bills per asset",
                    &[],
                    vec![
                        rule(
                            "generate",
                            &["POST"],
                            &["/v1/responses", "/v1/chat/completions", "/v1/tokenize-text"],
                            "allow",
                        ),
                        // A `deferred` chat completion and a stored response
                        // are both collected by id on a later request, so a
                        // level that could only start one would never get to
                        // read what it produced.
                        rule(
                            "results",
                            &["GET"],
                            &["/v1/responses/*", "/v1/chat/deferred-completion/*"],
                            "allow",
                        ),
                        rule(
                            "models",
                            &["GET"],
                            &[
                                "/v1/models",
                                "/v1/models/*",
                                "/v1/language-models",
                                "/v1/language-models/*",
                            ],
                            "allow",
                        ),
                        // What the probe calls. It describes the key rather
                        // than the account, so it belongs to the narrowest
                        // level the way `/v1/models` does for the neighbours.
                        rule("key", &["GET"], &["/v1/api-key"], "allow"),
                    ],
                ),
                access(
                    "all",
                    "every endpoint",
                    &[],
                    vec![rule("all", &["*"], &["/v1/**"], "allow")],
                ),
            ],
            note: Some(
                "An xAI key carries its own allow-list of endpoints and models, chosen in the \
                 console when the key is made and checked before this policy is ever \
                 consulted: a call the ACL allows can still come back 403, and nothing \
                 written here widens what the key may do. `verify` probes `/v1/api-key`, \
                 which describes the key itself rather than the account — its permissions, \
                 and whether it has been blocked or disabled. Read the verdict carefully: \
                 xAI answers a wrong key with `400 invalid-argument` rather than a 401, so \
                 a rejected credential is reported as `http error` and not as `rejected`. \
                 It is still not a pass, and the status is in the detail line. A \
                 Zero Data Retention team cannot use the two paths the `results` rule \
                 allows: `deferred` is refused with a 400 naming ZDR, `store` comes back \
                 `false` however it was sent, and reading a response by id is a 404. The \
                 rule stays because ZDR is a property of the team rather than of the API, \
                 but on one of those teams it is a rule that never matches. Image and \
                 video generation bill per asset and are reachable only at `--access all`. \
                 The base URL is the global endpoint; `https://us.api.x.ai` pins request \
                 handling and inference to the United States, and is an edit to `base_url` \
                 rather than a profile of its own. The management API is a different host \
                 and a different credential — a management key, not an API key — and this \
                 profile does not front it."
                    .into(),
            ),
            probe: Some("/v1/api-key".into()),
        },
        // ---------------- balena ----------------
        Profile {
            id: "balena".into(),
            title: "balenaCloud API".into(),
            vendor: "balena".into(),
            summary: "Fleets, devices, releases and variables on balenaCloud, plus device \
                      actions relayed to the supervisor."
                .into(),
            default_name: "balena".into(),
            credential: Credential {
                about: "an API key — `balena api-key generate <name>`, or the dashboard's \
                        Preferences → Access tokens; it acts as its user, everywhere"
                    .into(),
                url: "https://dashboard.balena-cloud.com/preferences/access-tokens".into(),
            },
            vars: vec![],
            service: Service::Http {
                base_url: "https://api.balena-cloud.com".into(),
                auth: AuthTemplate::Bearer,
            },
            access: balena_access(),
            note: Some(BALENA_NOTE.into()),
            // Names whatever key it is given — user, fleet or device — where
            // `/user/v1/whoami` takes only a user's, and a bad key is a 401.
            probe: Some("/actor/v1/whoami".into()),
        },
        Profile {
            id: "openbalena".into(),
            title: "openBalena API".into(),
            vendor: "balena".into(),
            summary: "The same API on an openBalena install of your own.".into(),
            default_name: "openbalena".into(),
            credential: Credential {
                about: "an API key from *that* install — `balena api-key generate <name>` \
                        with the CLI pointed at it; a balenaCloud key is not valid there"
                    .into(),
                url: "https://github.com/balena-io/open-balena#getting-started".into(),
            },
            vars: vec![
                v(
                    "host",
                    "your openBalena API host — `api.` and the domain the install was \
                     configured with, e.g. `api.balena.example.com`; no scheme",
                    None,
                ),
                v(
                    "scheme",
                    "`https`, or `http` for an install that terminates TLS nowhere — the \
                     key crosses that wire in a header",
                    Some("https"),
                ),
            ],
            service: Service::Http {
                base_url: "{scheme}://{host}".into(),
                auth: AuthTemplate::Bearer,
            },
            access: balena_access(),
            note: Some(format!(
                "openBalena is the core of balenaCloud's API — the routes, the OData model \
                 and the rules are the same as `balena`'s — but it has one user and no \
                 dashboard, so keys come from the CLI. Teams, billing, OS image downloads, \
                 public device URLs, remote builds and host OS updates are balenaCloud's: a path an install \
                 does not have answers 404 rather than being denied. {BALENA_NOTE}"
            )),
            probe: Some("/actor/v1/whoami".into()),
        },
        // ---------------- Hugging Face ----------------
        Profile {
            id: "huggingface".into(),
            title: "Hugging Face Hub API".into(),
            vendor: "Hugging Face".into(),
            summary: "Models, datasets and Spaces — search, metadata, downloads and commits."
                .into(),
            default_name: "huggingface".into(),
            credential: huggingface_token(),
            vars: vec![],
            service: Service::Http {
                base_url: "https://huggingface.co".into(),
                auth: AuthTemplate::Bearer,
            },
            access: huggingface_access(),
            note: Some(HUGGINGFACE_HUB_NOTE.into()),
            // Answers for the token itself — its name, its role and, for a
            // fine-grained one, what it was scoped to. A bad token is a 401.
            probe: Some("/api/whoami-v2".into()),
        },
        Profile {
            id: "huggingface-inference".into(),
            title: "Hugging Face Inference Providers".into(),
            vendor: "Hugging Face".into(),
            summary: "Open-weight models behind one OpenAI-compatible router, billed to the \
                      Hugging Face account."
                .into(),
            default_name: "huggingface-inference".into(),
            credential: huggingface_token(),
            vars: vec![],
            service: Service::Http {
                base_url: "https://router.huggingface.co".into(),
                auth: AuthTemplate::Bearer,
            },
            access: vec![
                access(
                    "inference",
                    "chat completions, the one OpenAI-compatible endpoint, and the model list",
                    &[],
                    vec![
                        rule(
                            "generate",
                            &["POST"],
                            &["/v1/chat/completions"],
                            "allow",
                        ),
                        rule("models", &["GET"], &["/v1/models", "/v1/models/**"], "allow"),
                    ],
                ),
                access(
                    "all",
                    "every provider route — images, audio, video and embeddings included",
                    &[],
                    vec![rule("all", &["*"], &["/**"], "allow")],
                ),
            ],
            note: Some(HUGGINGFACE_INFERENCE_NOTE.into()),
            probe: None,
        },
        Profile {
            id: "huggingface-mcp".into(),
            title: "Hugging Face MCP server".into(),
            vendor: "Hugging Face".into(),
            summary: "Hugging Face's hosted MCP server — Hub search, repo details, docs and \
                      papers as tools, fronted with a token instead of a browser."
                .into(),
            default_name: "huggingface-mcp".into(),
            credential: huggingface_token(),
            vars: vec![],
            service: Service::McpHttp {
                url: "https://huggingface.co/mcp".into(),
                // The documented alternative to `?login`, the OAuth flow.
                auth: AuthTemplate::Bearer,
            },
            access: huggingface_mcp_access(),
            note: Some(
                "Which tools the server offers is chosen per account, at \
                 https://huggingface.co/settings/mcp, not here: the token decides the set and \
                 the ACL rules on names. Without a token it serves an anonymous, rate-limited \
                 set — `hf_fs`, `hf_whoami`, `hub_repo_search`, `hub_repo_details` — so a \
                 session that lists only those is one whose token did not arrive. `read` \
                 allows the tools shaped like lookups and prompts for everything else, which \
                 is where creating repos, Jobs, sandboxes and Gradio Space tools live; \
                 `write` allows every tool but still prompts for Jobs and sandboxes, which run \
                 on the account's compute credits. A Gradio Space tool runs on that Space's \
                 hardware — ZeroGPU quota for most — and `write` allows it."
                    .into(),
            ),
            probe: None,
        },
        bearer_api(BearerApi {
            id: "github",
            title: "GitHub REST API",
            vendor: "GitHub",
            summary: "Repos, issues, pull requests and actions.",
            base_url: "https://api.github.com",
            credential: Credential {
                about: "a fine-grained personal access token".into(),
                url: "https://github.com/settings/personal-access-tokens".into(),
            },
            read_paths: &["/**"],
            write_paths: &["/**"],
        })
        .probing("/user"),
        github_git(),
        bearer_api(BearerApi {
            id: "linear",
            title: "Linear API",
            vendor: "Linear",
            summary: "Issues and projects, over GraphQL.",
            base_url: "https://api.linear.app",
            credential: Credential {
                about: "a personal API key".into(),
                url: "https://linear.app/settings/api".into(),
            },
            read_paths: &["/graphql"],
            write_paths: &["/graphql"],
        }),
        bearer_api(BearerApi {
            id: "slack",
            title: "Slack Web API",
            vendor: "Slack",
            summary: "Post messages and read channel history.",
            base_url: "https://slack.com/api",
            credential: Credential {
                about: "a bot user OAuth token (`xoxb-…`)".into(),
                url: "https://api.slack.com/apps".into(),
            },
            read_paths: &["/conversations.*", "/users.*", "/team.info"],
            write_paths: &["/**"],
        }),
        // Spotify issues no long-lived API key at all: every call carries an
        // OAuth access token that expires in an hour. So the credential the
        // proxy holds is the app's client secret, and the token is minted here
        // per request cycle and cached — a `bearer` profile would have enrolled
        // something that worked once and then 401'd for good.
        Profile {
            id: "spotify".into(),
            title: "Spotify Web API".into(),
            vendor: "Spotify".into(),
            summary: "Search, artists, albums, tracks, shows and episodes — the public catalogue."
                .into(),
            default_name: "spotify".into(),
            credential: Credential {
                about: "an app's Client Secret — the Client ID goes beside it as `--var client_id=…`"
                    .into(),
                url: "https://developer.spotify.com/dashboard".into(),
            },
            vars: vec![v(
                "client_id",
                "the app's Client ID, off the same dashboard page as the secret. Public by \
                 design — it identifies the app rather than authenticating it, so it goes in \
                 the file in the clear.",
                None,
            )],
            service: Service::Http {
                base_url: "https://api.spotify.com".into(),
                auth: AuthTemplate::Oauth2ClientCredentials {
                    // Spotify documents the Basic-header spelling of RFC 6749
                    // §2.3.1 and accepts the form-body one, which is what
                    // `credentials::fetch_client_credentials` sends for every
                    // provider. Written down because the docs read as if only
                    // the header works.
                    token_url: "https://accounts.spotify.com/api/token".into(),
                    client_id_var: "client_id".into(),
                    header: None,
                },
            },
            access: vec![
                access(
                    "catalogue",
                    "the catalogue an app-only token can actually read",
                    &[],
                    vec![rule(
                        "reads",
                        &["GET"],
                        &[
                            "/v1/search",
                            "/v1/artists/**",
                            "/v1/albums/**",
                            "/v1/tracks/**",
                            "/v1/shows/**",
                            "/v1/episodes/**",
                            "/v1/audiobooks/**",
                            "/v1/chapters/**",
                            // The two browse endpoints that survived the 2024
                            // restrictions; `featured-playlists` and
                            // `categories/*/playlists` did not, so `/v1/browse/**`
                            // here would be a level that grants what the vendor
                            // refuses.
                            "/v1/browse/categories",
                            "/v1/browse/categories/*",
                            "/v1/markets",
                        ],
                        "allow",
                    )],
                ),
                access(
                    "read",
                    "every GET, including the endpoints Spotify has since retired",
                    &[],
                    vec![rule("reads", &["GET"], &["/v1/**"], "allow")],
                ),
            ],
            // No write level, and that is the scheme rather than caution: a
            // client-credentials token belongs to the app and to no listener,
            // so there is nothing it may write. Saying so here is the only
            // place an operator finds out before an agent does.
            note: Some(
                "App-only. The client-credentials grant reaches the public catalogue and \
                 nothing belonging to a person: `/v1/me/**`, playlists, the library and \
                 playback need a listener's authorization-code grant with a refresh token, \
                 which this proxy does not perform — those calls come back 401 from Spotify, \
                 not denied by the ACL. Spotify also retired several catalogue endpoints for \
                 apps created after 27 November 2024 — audio features, audio analysis, \
                 recommendations, related artists and the featured/category playlist lists — \
                 and refuses them for a perfectly good token, which is why they are outside \
                 the `catalogue` level rather than inside it."
                    .into(),
            ),
            // A GET, free, on every plan, and one an app-only token is entitled
            // to — which rules out anything under `/v1/me`. It answers 401 for
            // a bad credential rather than an empty 200, so it can tell the two
            // apart.
            probe: Some("/v1/markets".into()),
        },
    ];

    // Cloudflare ships a remote MCP server per product area, and "full coverage"
    // means all of them rather than the two everyone remembers.
    for (slug, host, title, summary) in [
        (
            "api",
            "mcp.cloudflare.com",
            "Cloudflare API MCP",
            "The account-wide API surface as MCP tools.",
        ),
        (
            "docs",
            "docs.mcp.cloudflare.com",
            "Cloudflare Documentation MCP",
            "Search Cloudflare's documentation. No account access.",
        ),
        (
            "bindings",
            "bindings.mcp.cloudflare.com",
            "Workers Bindings MCP",
            "KV, R2, D1 and Durable Object bindings for Workers.",
        ),
        (
            "builds",
            "builds.mcp.cloudflare.com",
            "Workers Builds MCP",
            "Inspect Workers build history and logs.",
        ),
        (
            "observability",
            "observability.mcp.cloudflare.com",
            "Workers Observability MCP",
            "Query Workers logs and analytics.",
        ),
        (
            "radar",
            "radar.mcp.cloudflare.com",
            "Cloudflare Radar MCP",
            "Global internet traffic and routing insights.",
        ),
        (
            "containers",
            "containers.mcp.cloudflare.com",
            "Cloudflare Containers MCP",
            "Run a sandboxed container.",
        ),
        (
            "browser",
            "browser.mcp.cloudflare.com",
            "Browser Rendering MCP",
            "Fetch and render pages in a managed browser.",
        ),
        (
            "logs",
            "logs.mcp.cloudflare.com",
            "Logpush MCP",
            "Manage and inspect Logpush jobs.",
        ),
        (
            "ai-gateway",
            "ai-gateway.mcp.cloudflare.com",
            "AI Gateway MCP",
            "Inspect AI Gateway logs and configuration.",
        ),
        (
            "autorag",
            "autorag.mcp.cloudflare.com",
            "AI Search (AutoRAG) MCP",
            "Query AutoRAG indexes.",
        ),
        (
            "auditlogs",
            "auditlogs.mcp.cloudflare.com",
            "Audit Logs MCP",
            "Read Cloudflare account audit logs.",
        ),
        (
            "dns-analytics",
            "dns-analytics.mcp.cloudflare.com",
            "DNS Analytics MCP",
            "DNS query analytics and reporting.",
        ),
        (
            "dex",
            "dex.mcp.cloudflare.com",
            "Digital Experience Monitoring MCP",
            "Cloudflare One endpoint and network insights.",
        ),
        (
            "casb",
            "casb.mcp.cloudflare.com",
            "Cloudflare One CASB MCP",
            "SaaS security posture findings.",
        ),
        (
            "graphql",
            "graphql.mcp.cloudflare.com",
            "Cloudflare GraphQL MCP",
            "Run GraphQL analytics queries.",
        ),
    ] {
        profiles.push(cloudflare_mcp(slug, host, title, summary));
    }
    profiles.extend(google_cloud_profiles());
    // Staging, or an install of your own, is the same API at another host.
    for (hosted, id) in [
        ("sbomify", "sbomify-self-hosted"),
        ("sbomify-v1", "sbomify-v1-self-hosted"),
    ] {
        let hosted = profiles
            .iter()
            .find(|profile| profile.id == hosted)
            .expect("the hosted sbomify profiles are in the catalog")
            .clone();
        profiles.push(sbomify_self_hosted(hosted, id));
    }

    profiles.sort_by(|a, b| a.id.cmp(&b.id));
    profiles
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_profile_is_internally_consistent() {
        for profile in catalog() {
            assert!(
                !profile.access.is_empty(),
                "{}: no access levels",
                profile.id
            );
            assert!(
                !profile.default_name.is_empty(),
                "{}: no default name",
                profile.id
            );
            for level in &profile.access {
                assert!(
                    !level.rules.is_empty(),
                    "{}/{}: no rules",
                    profile.id,
                    level.name
                );
                for rule in &level.rules {
                    assert!(
                        matches!(rule.action.as_str(), "allow" | "deny" | "ask"),
                        "{}/{}: bad action `{}`",
                        profile.id,
                        level.name,
                        rule.action
                    );
                    assert!(!rule.methods.is_empty() && !rule.paths.is_empty());
                }
            }
        }
    }

    /// Shopify mints with the ordinary client-credentials grant, on the
    /// store's own host, and then reads the token from a header of its own. A
    /// profile that sent it as `Authorization: Bearer`, or minted at a
    /// `token_url` with `{store}` still in it, would be a 401 with nothing to
    /// say why.
    #[test]
    fn shopify_client_credentials_mints_on_the_store_and_names_its_header() {
        let profile = get("shopify-client-credentials").unwrap();
        let vars = BTreeMap::from([
            ("store".to_string(), "acme".to_string()),
            ("version".to_string(), "2026-10".to_string()),
            ("client_id".to_string(), "0a1b2c".to_string()),
        ]);
        let auth = build_auth(
            &profile.service,
            "op://Private/Shopify/client-secret",
            &vars,
            &profile.default_access().scopes,
        )
        .unwrap();
        let AuthSpec::Oauth2ClientCredentials {
            token_url,
            client_id,
            client_secret,
            scope,
            header,
            prefix,
            ..
        } = auth
        else {
            panic!("shopify-client-credentials must enrol as the client-credentials grant");
        };
        assert_eq!(
            token_url,
            "https://acme.myshopify.com/admin/oauth/access_token"
        );
        assert_eq!(client_id, "0a1b2c");
        assert_eq!(client_secret, "op://Private/Shopify/client-secret");
        assert_eq!(
            scope, None,
            "the app's version decides the scopes, not the request"
        );
        assert_eq!(header.as_deref(), Some("x-shopify-access-token"));
        assert_eq!(prefix, None);

        let legacy = get("shopify").unwrap();
        let AuthSpec::Header { header, prefix, .. } =
            build_auth(&legacy.service, "env:SHOPIFY_TOKEN", &vars, &[]).unwrap()
        else {
            panic!("shopify must enrol its token as a header");
        };
        assert_eq!(header, "x-shopify-access-token");
        assert_eq!(prefix, None);
    }

    /// `store` and `version` are address material, and a wrong one is a 404
    /// from a store that is otherwise answering — so they are refused where
    /// they are typed.
    #[test]
    fn shopify_refuses_a_store_or_version_that_names_no_endpoint() {
        assert!(shopify_store("acme").is_ok());
        assert!(shopify_store("acme-eu-2").is_ok());
        let hint = shopify_store("acme.myshopify.com").unwrap_err();
        assert!(hint.contains("`acme`"), "{hint}");
        for bad in [
            "",
            "Acme",
            "acme.com",
            "https://acme",
            "acme/admin",
            "-acme",
        ] {
            assert!(shopify_store(bad).is_err(), "`{bad}` was accepted");
        }
        assert!(shopify_version("2026-10").is_ok());
        assert!(shopify_version("unstable").is_ok());
        for bad in ["2026-11", "26-10", "2026-1", "latest", "2026/10"] {
            assert!(shopify_version(bad).is_err(), "`{bad}` was accepted");
        }
    }

    /// The narrow Stripe levels are about money, not verbs: no level allows a
    /// credential-minting endpoint, and `records` allows no POST that charges,
    /// refunds, pays out or transfers.
    #[test]
    fn stripes_levels_keep_credentials_out_and_money_behind_a_human() {
        let stripe = get("stripe").unwrap();
        assert!(matches!(
            stripe.service,
            Service::Http {
                auth: AuthTemplate::Bearer,
                ..
            }
        ));
        assert_eq!(stripe.default_access().name, "read");
        assert_eq!(stripe.probe.as_deref(), Some("/v1/balance"));
        for level in &stripe.access {
            let first = &level.rules[0];
            assert_eq!(
                (first.suffix.as_str(), first.action.as_str()),
                ("credentials", "deny"),
                "{}: the credential endpoints must be decided before anything allows",
                level.name
            );
            assert!(first.paths.iter().any(|p| p == "/v1/apps/secrets/**"));
        }
        let records = stripe.find_access("records").unwrap();
        let allowed_posts: Vec<&str> = records
            .rules
            .iter()
            .filter(|rule| rule.action == "allow" && rule.methods.iter().any(|m| m == "POST"))
            .flat_map(|rule| rule.paths.iter().map(String::as_str))
            .collect();
        for money in [
            "/v1/refunds",
            "/v1/payouts",
            "/v1/transfers",
            "/v1/charges",
            "/v1/**",
        ] {
            assert!(
                !allowed_posts.contains(&money),
                "`records` allows POST {money}"
            );
        }
    }

    /// Spotify issues no long-lived API key: every call carries an OAuth
    /// access token that expires within the hour. So the profile has to enrol
    /// the scheme that *mints* one — a `bearer` profile would have written a
    /// credential that worked when it was added and 401'd for good by the time
    /// an agent used it, which is the failure a profile exists to prevent.
    #[test]
    fn spotify_enrols_the_grant_that_mints_its_token() {
        let spotify = get("spotify").unwrap();
        let vars = BTreeMap::from([("client_id".to_string(), "1a2b3c".to_string())]);
        let auth = build_auth(
            &spotify.service,
            "op://Private/Spotify/secret",
            &vars,
            &spotify.default_access().scopes,
        )
        .unwrap();
        let AuthSpec::Oauth2ClientCredentials {
            token_url,
            client_id,
            client_secret,
            scope,
            ..
        } = auth
        else {
            panic!("spotify must enrol as the client-credentials grant");
        };
        assert_eq!(token_url, "https://accounts.spotify.com/api/token");
        // The client id identifies the app rather than authenticating it, so
        // it is a `--var` in the clear and only the secret is a reference.
        assert_eq!(client_id, "1a2b3c");
        assert_eq!(client_secret, "op://Private/Spotify/secret");
        assert_eq!(scope, None, "the app-only grant asks for no scopes");
    }

    /// What the grant can reach, written down as the ACL rather than found out
    /// as a 401 or a 403.
    ///
    /// A client-credentials token belongs to the app and to no listener, so
    /// there is nothing it may write and no user data it may read — and
    /// Spotify refuses several catalogue endpoints outright for apps
    /// registered after November 2024. The default level names what survived
    /// both, so the policy does not grant what the vendor will not serve.
    #[test]
    fn spotifys_default_level_is_what_an_app_only_token_can_actually_read() {
        let spotify = get("spotify").unwrap();
        let default = spotify.default_access();
        assert_eq!(default.name, "catalogue");

        let paths: Vec<&str> = default
            .rules
            .iter()
            .flat_map(|rule| rule.paths.iter().map(String::as_str))
            .collect();
        assert!(paths.contains(&"/v1/search"));
        for wider in ["/v1/**", "/v1/browse/**"] {
            assert!(
                !paths.contains(&wider),
                "`{wider}` would grant the endpoints Spotify itself refuses"
            );
        }
        assert!(
            default.rules.iter().all(|rule| rule.methods == ["GET"]),
            "an app-only token may write nothing, so no rule here names a write"
        );
        assert!(
            spotify.access.iter().all(|level| level.name != "write"),
            "a `write` level would be a level that cannot work"
        );

        // The two things an operator would otherwise find out from a 401: the
        // limit, and a probe that can tell a bad credential from a bad plan.
        assert_eq!(spotify.probe.as_deref(), Some("/v1/markets"));
        let note = spotify.note.as_deref().expect("the limit is written down");
        assert!(note.contains("/v1/me/**"), "{note}");
    }

    /// What the narrowest xAI level covers, and what it leaves for `all`.
    ///
    /// xAI puts more than a text API behind one key and one `/v1` prefix:
    /// image and video generation sit alongside the chat endpoints and bill
    /// per asset. A default level spelled `/v1/**` would therefore be a spend
    /// nobody reviewed, so `inference` names the endpoints that generate text,
    /// the two ways a result is collected afterwards, the model lists and the
    /// probe — and nothing else.
    #[test]
    fn xais_default_level_generates_text_and_bills_for_nothing_else() {
        let xai = get("xai").unwrap();
        let vars = BTreeMap::new();
        match build_auth(&xai.service, "env:XAI_API_KEY", &vars, &[]).unwrap() {
            AuthSpec::Bearer { secret } => assert_eq!(secret, "env:XAI_API_KEY"),
            other => panic!("xAI authenticates a bearer token, got {other:?}"),
        }

        let default = xai.default_access();
        assert_eq!(default.name, "inference");
        let paths: Vec<&str> = default
            .rules
            .iter()
            .flat_map(|rule| rule.paths.iter().map(String::as_str))
            .collect();
        for reachable in [
            "/v1/responses",
            "/v1/chat/completions",
            // Started with `deferred`, collected later by id: without this the
            // level could spend the tokens and never read the answer.
            "/v1/chat/deferred-completion/*",
            "/v1/models",
        ] {
            assert!(paths.contains(&reachable), "{reachable} is not reachable");
        }
        assert!(
            !paths.contains(&"/v1/**"),
            "the narrowest level would grant image and video generation"
        );

        // The probe has to be a call the level already allows, and it is the
        // one read that answers for the key rather than for the account.
        assert_eq!(xai.probe.as_deref(), Some("/v1/api-key"));
        assert!(paths.contains(&"/v1/api-key"));

        // The limits no rule here can fix, written down rather than met as a
        // 403 on a call the ACL said yes to, a `verify` verdict milder than
        // what happened, or a `results` rule that silently never matches.
        let note = xai.note.as_deref().expect("the limits are written down");
        assert!(note.contains("403"), "{note}");
        assert!(note.contains("400"), "{note}");
        assert!(note.contains("Zero Data Retention"), "{note}");
    }

    #[test]
    fn profile_ids_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for profile in catalog() {
            assert!(
                seen.insert(profile.id.clone()),
                "duplicate id {}",
                profile.id
            );
        }
    }

    #[test]
    fn google_read_and_write_ask_for_different_scopes() {
        let gsc = get("google-search-console").unwrap();
        let read = gsc.find_access("read").unwrap();
        let write = gsc.find_access("write").unwrap();
        assert!(read.scopes[0].ends_with("webmasters.readonly"));
        assert!(write.scopes[0].ends_with("/webmasters"));
    }

    #[test]
    fn every_google_profile_delegates_through_a_variable_not_a_flag() {
        // A profile refuses every credential flag but `--secret`, so a note
        // telling the operator to pass `--subject` sent them to a refusal.
        for profile in catalog()
            .into_iter()
            .filter(|p| p.vendor == "Google" && !p.id.starts_with("google-cloud-"))
        {
            assert!(
                profile.vars.iter().any(|var| var.name == "subject"),
                "`{}` has no `subject` variable",
                profile.id
            );
            assert!(
                !profile
                    .note
                    .as_deref()
                    .unwrap_or_default()
                    .contains("--subject"),
                "`{}` still points at `--subject`",
                profile.id
            );
        }

        let drive = get("google-drive").unwrap();
        let subject = |value: &str| {
            let vars = BTreeMap::from([("subject".to_string(), value.to_string())]);
            match build_auth(&drive.service, "op://P/GCP/key", &vars, &[]).unwrap() {
                AuthSpec::ServiceAccountJwt { subject, .. } => subject,
                other => panic!("google-drive enrolled as {other:?}"),
            }
        };
        assert_eq!(
            subject("person@example.com").as_deref(),
            Some("person@example.com")
        );
        // Blank is no delegation, not a `sub` claim of "".
        assert_eq!(subject(""), None);
        assert_eq!(subject("  "), None);
    }

    fn cloud_profiles() -> Vec<Profile> {
        let profiles: Vec<Profile> = catalog()
            .into_iter()
            .filter(|p| p.id.starts_with("google-cloud-"))
            .collect();
        assert_eq!(profiles.len(), 13, "a Cloud profile was added or lost");
        profiles
    }

    /// A Cloud API is reached through a role binding on the project, so the
    /// Workspace advice — share the property, or delegate to a person — is the
    /// wrong note, and a `subject` is a lever that swaps the service account's
    /// bindings for somebody else's. Refused where it is typed.
    #[test]
    fn a_cloud_profile_binds_through_iam_and_delegates_to_nobody() {
        for profile in cloud_profiles() {
            assert!(profile.vars.is_empty(), "`{}` takes a variable", profile.id);
            let err = resolve_vars(&profile, &["subject=person@example.com".into()])
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("no variable `subject`"),
                "{}: {err}",
                profile.id
            );
            match build_auth(&profile.service, "op://P/GCP/key", &BTreeMap::new(), &[]).unwrap() {
                AuthSpec::ServiceAccountJwt { subject, .. } => assert_eq!(subject, None),
                other => panic!("`{}` enrolled as {other:?}", profile.id),
            }

            let note = profile.note.as_deref().unwrap_or_default();
            assert!(
                note.contains("roles/"),
                "`{}` names no role: {note}",
                profile.id
            );
            assert!(
                !note.contains("domain-wide") && !note.contains("Search Console"),
                "`{}` carries the Workspace note: {note}",
                profile.id
            );
            // The recipe points gcloud at the token file the agent already
            // has, rather than having it write a second copy.
            assert!(
                note.contains(&format!(
                    "auth/access_token_file {}",
                    crate::agent_token::DEFAULT_FILE_DISPLAY
                )),
                "`{}`: {note}",
                profile.id
            );
        }
    }

    /// gcloud's property is not always the API's name, and some of its
    /// clients carry the API path in the endpoint. Getting either wrong is a
    /// gcloud that quietly keeps talking to Google directly, or a 404.
    #[test]
    fn each_cloud_note_names_the_override_gcloud_actually_reads() {
        for (id, override_url) in [
            (
                "google-cloud-compute",
                "api_endpoint_overrides/compute http://<proxy>/google-cloud-compute/compute/v1/`",
            ),
            (
                "google-cloud-container",
                "api_endpoint_overrides/container http://<proxy>/google-cloud-container/`",
            ),
            (
                "google-cloud-sql",
                "api_endpoint_overrides/sql http://<proxy>/google-cloud-sql/`",
            ),
            (
                "google-cloud-redis",
                "api_endpoint_overrides/redis http://<proxy>/google-cloud-redis/`",
            ),
            (
                "google-cloud-monitoring",
                "api_endpoint_overrides/monitoring http://<proxy>/google-cloud-monitoring/`",
            ),
            (
                "google-cloud-resource-manager",
                "api_endpoint_overrides/cloudresourcemanager \
                 http://<proxy>/google-cloud-resource-manager/`",
            ),
            (
                "google-cloud-iam",
                "api_endpoint_overrides/iam http://<proxy>/google-cloud-iam/`",
            ),
            (
                "google-cloud-dns",
                "api_endpoint_overrides/dns http://<proxy>/google-cloud-dns/dns/v1/`",
            ),
            (
                "google-cloud-pubsub",
                "api_endpoint_overrides/pubsub http://<proxy>/google-cloud-pubsub/`",
            ),
            (
                "google-cloud-secret-manager",
                "api_endpoint_overrides/secretmanager \
                 http://<proxy>/google-cloud-secret-manager/`",
            ),
            (
                "google-cloud-artifact-registry",
                "api_endpoint_overrides/artifactregistry \
                 http://<proxy>/google-cloud-artifact-registry/`",
            ),
            (
                "google-cloud-logging",
                "api_endpoint_overrides/logging http://<proxy>/google-cloud-logging/`",
            ),
            (
                "google-cloud-storage",
                "api_endpoint_overrides/storage http://<proxy>/google-cloud-storage/storage/v1/`",
            ),
        ] {
            let note = get(id).unwrap().note.unwrap();
            assert!(note.contains(override_url), "`{id}`: {note}");
        }
        // gcloud derives the compute batch URL from the endpoint's host alone,
        // which through the proxy is an address nothing is enrolled at.
        let compute = get("google-cloud-compute").unwrap().note.unwrap();
        assert!(
            compute.contains("compute/disable_batch_request true"),
            "{compute}"
        );
    }

    /// The narrowest scope each API's discovery document accepts for its
    /// reads, and a `write` level only where the API has a write scope of its
    /// own — never one that mints `cloud-platform`.
    #[test]
    fn cloud_levels_ask_for_the_narrowest_scope_each_api_has() {
        let auth = |name: &str| format!("https://www.googleapis.com/auth/{name}");
        for (id, read, write) in [
            ("google-cloud-compute", "compute.readonly", Some("compute")),
            (
                "google-cloud-container",
                "container.read-only",
                Some("container"),
            ),
            (
                "google-cloud-sql",
                "sqlservice.admin",
                Some("sqlservice.admin"),
            ),
            (
                "google-cloud-redis",
                "redis.read-only",
                Some("redis.read-write"),
            ),
            (
                "google-cloud-monitoring",
                "monitoring.read",
                Some("monitoring"),
            ),
            (
                "google-cloud-dns",
                "ndev.clouddns.readonly",
                Some("ndev.clouddns.readwrite"),
            ),
            ("google-cloud-pubsub", "pubsub", Some("pubsub")),
            (
                "google-cloud-resource-manager",
                "cloud-platform.read-only",
                None,
            ),
            (
                "google-cloud-artifact-registry",
                "cloud-platform.read-only",
                None,
            ),
            ("google-cloud-iam", "cloud-platform", None),
            ("google-cloud-secret-manager", "cloud-platform", None),
            ("google-cloud-logging", "logging.read", None),
            (
                "google-cloud-storage",
                "devstorage.read_only",
                Some("devstorage.read_write"),
            ),
        ] {
            let profile = get(id).unwrap();
            assert_eq!(profile.default_access().name, "read", "{id}");
            assert_eq!(profile.default_access().scopes, [auth(read)], "{id}");
            let levels: Vec<&str> = profile.access.iter().map(|l| l.name.as_str()).collect();
            match write {
                Some(write) => {
                    assert_eq!(levels, ["read", "write"], "{id}");
                    assert_eq!(profile.find_access("write").unwrap().scopes, [auth(write)]);
                }
                None => assert_eq!(levels, ["read"], "{id}"),
            }
            // Where the only scopes are Google's catch-all ones, the note
            // says the ACL and the role are all the narrowing there is.
            let note = profile.note.as_deref().unwrap();
            if read.starts_with("cloud-platform") {
                assert!(note.contains("the role and this ACL"), "{id}: {note}");
            }
        }
    }

    /// How the proxy itself decides: first matching rule, `*` stopping at `/`.
    fn acl_decide<'a>(level: &'a Access, method: &str, path: &str) -> Option<&'a str> {
        level
            .rules
            .iter()
            .find(|rule| {
                let paths: Vec<_> = rule
                    .paths
                    .iter()
                    .map(|pattern| crate::acl::path_glob(pattern).unwrap())
                    .collect();
                rule.methods.iter().any(|m| m == method || m == "*")
                    && crate::acl::path_matches(&paths, path)
            })
            .map(|rule| rule.action.as_str())
    }

    /// `read` is GETs and the named POSTs that only report. Each API's
    /// read-only scope is a backstop where one exists, but not everywhere —
    /// Resource Manager takes `cloud-platform.read-only` for creating a lien,
    /// and Secret Manager, IAM and Pub/Sub have no read-only scope at all.
    #[test]
    fn cloud_read_levels_allow_reports_and_nothing_that_changes_state() {
        // Per profile: what `read` allows, what it refuses by name, and what
        // it leaves to `acl_default` because no rule of its own covers it.
        type Calls = &'static [&'static str];
        let cases: &[(&str, Calls, Calls, Calls)] = &[
            (
                "google-cloud-compute",
                &[
                    "GET /compute/v1/projects/p/aggregated/instances",
                    "GET /compute/v1/projects/p/regions/r/routers/nat/getNatMappingInfo",
                    "POST /compute/v1/projects/p/global/backendServices/b/getHealth",
                    "POST /compute/v1/projects/p/zones/z/instances/i/testIamPermissions",
                    "POST /compute/v1/projects/p/zones/z/operations/o/wait",
                ],
                &[
                    "POST /batch/compute/v1",
                ],
                &[
                    "POST /compute/v1/projects/p/zones/z/instances",
                    "POST /compute/v1/projects/p/zones/z/instances/i/stop",
                    "DELETE /compute/v1/projects/p/zones/z/instances/i",
                ],
            ),
            (
                "google-cloud-container",
                &[
                    "GET /v1/projects/p/locations/l/clusters/c/nodePools",
                ],
                &[],
                &[
                    "POST /v1/projects/p/locations/l/clusters/c/nodePools",
                ],
            ),
            (
                "google-cloud-sql",
                &[
                    "GET /sql/v1beta4/projects/p/instances/db-replica",
                    "GET /v1/projects/p/instances",
                ],
                &[],
                &[
                    "POST /sql/v1beta4/projects/p/instances/db/executeSql",
                    "POST /v1/projects/p/instances/db:generateEphemeralCert",
                ],
            ),
            (
                "google-cloud-redis",
                &[
                    "GET /v1/projects/p/locations/l/instances",
                    "GET /v1/projects/p/locations/l/instances/cache",
                ],
                &[
                    "GET /v1/projects/p/locations/l/instances/cache/authString",
                ],
                &[
                    "GET /v1/projects/p/locations/l/clusters",
                ],
            ),
            (
                "google-cloud-monitoring",
                &[
                    "POST /v3/projects/p/timeSeries:query",
                    "POST /v1/projects/p/location/global/prometheus/api/v1/query_range",
                    "GET /v3/projects/p/alertPolicies",
                ],
                &[],
                &[
                    "POST /v3/projects/p/alertPolicies",
                    "POST /v3/projects/p/timeSeries",
                ],
            ),
            (
                "google-cloud-resource-manager",
                &[
                    "GET /v3/projects:search",
                    "POST /v1/projects/p:getIamPolicy",
                    "POST /v3/projects/p:getIamPolicy",
                    "POST /v3/tagKeys/123:getIamPolicy",
                    "POST /v1/projects/p:getEffectiveOrgPolicy",
                ],
                &[],
                &[
                    "POST /v3/projects/p:setIamPolicy",
                    "POST /v1/liens",
                    "POST /v3/liens",
                    "DELETE /v3/liens/l",
                ],
            ),
            (
                "google-cloud-iam",
                &[
                    "GET /v1/projects/p/serviceAccounts/sa@p.iam.gserviceaccount.com/keys",
                    "GET /v2/policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fp/denypolicies",
                    "POST /v1/projects/p/serviceAccounts/sa@p.iam.gserviceaccount.com:getIamPolicy",
                    "POST /v1/roles:queryGrantableRoles",
                ],
                &[
                    "POST /v1/projects/p/serviceAccounts/sa@p.iam.gserviceaccount.com:signJwt",
                    "POST /v1/projects/p/serviceAccounts/sa@p.iam.gserviceaccount.com:signBlob",
                    "POST /v1/projects/p/serviceAccounts/sa@p.iam.gserviceaccount.com/keys",
                    "POST /v1/projects/p/serviceAccounts/sa@p.iam.gserviceaccount.com/keys:upload",
                ],
                &[
                    "POST /v1/projects/p/serviceAccounts/sa@p.iam.gserviceaccount.com:setIamPolicy",
                ],
            ),
            (
                "google-cloud-dns",
                &[
                    "GET /dns/v1/projects/p/managedZones/z/rrsets",
                    "POST /dns/v1/projects/p/managedZones/z:getIamPolicy",
                ],
                &[],
                &[
                    "POST /dns/v1/projects/p/managedZones/z/changes",
                ],
            ),
            (
                "google-cloud-pubsub",
                &[
                    "GET /v1/projects/p/subscriptions/s",
                    "POST /v1/projects/p/topics/t:testIamPermissions",
                ],
                &[
                    "POST /v1/projects/p/subscriptions/s:pull",
                    "POST /v1/projects/p/subscriptions/s:acknowledge",
                ],
                &[
                    "POST /v1/projects/p/topics/t:publish",
                ],
            ),
            (
                "google-cloud-artifact-registry",
                &[
                    "GET /v1/projects/p/locations/l/repositories/r/packages",
                    "POST /v1/projects/p/locations/l/repositories/r:testIamPermissions",
                ],
                &[],
                &[
                    "POST /v1/projects/p/locations/l/repositories/r:prewarmArtifact",
                ],
            ),
        ];
        for (id, allowed, denied, unmatched) in cases {
            let read = get(id).unwrap().default_access().clone();
            for (calls, expected) in [
                (allowed, Some("allow")),
                (denied, Some("deny")),
                (unmatched, None),
            ] {
                for call in calls.iter() {
                    let (method, path) = call.split_once(' ').unwrap();
                    assert_eq!(
                        acl_decide(&read, method, path),
                        expected,
                        "`{id}` read: {call}"
                    );
                }
            }
        }
    }

    /// Secret Manager's `read` is metadata. The payload is `…/versions/<v>:access`,
    /// a GET like every read beside it, so a GET-only level would hand it over;
    /// it is refused by name, for global and regional secrets and for `latest`.
    #[test]
    fn secret_manager_read_refuses_the_payload() {
        let read = get("google-cloud-secret-manager")
            .unwrap()
            .default_access()
            .clone();
        for path in [
            "/v1/projects/p/secrets/db-password/versions/latest:access",
            "/v1/projects/p/secrets/db-password/versions/3:access",
            "/v1/projects/p/locations/europe-west1/secrets/db-password/versions/1:access",
        ] {
            for method in ["GET", "POST"] {
                assert_eq!(
                    acl_decide(&read, method, path),
                    Some("deny"),
                    "{method} {path}"
                );
            }
        }
        for path in [
            "/v1/projects/p/secrets",
            "/v1/projects/p/secrets/db-password",
            "/v1/projects/p/secrets/db-password/versions",
            "/v1/projects/p/secrets/db-password/versions/latest",
            "/v1/projects/p/secrets/db-password:getIamPolicy",
        ] {
            assert_eq!(acl_decide(&read, "GET", path), Some("allow"), "{path}");
        }
        for path in [
            "/v1/projects/p/secrets/db-password:addVersion",
            "/v1/projects/p/secrets/db-password/versions/1:destroy",
        ] {
            assert_eq!(acl_decide(&read, "POST", path), None, "{path}");
        }
        assert_eq!(
            read.rules[0].suffix, "payloads",
            "the denial must come first"
        );
    }

    #[test]
    fn drive_scopes_follow_the_level_and_only_write_may_share() {
        let drive = get("google-drive").unwrap();
        assert_eq!(drive.default_access().name, "read");
        let read = drive.find_access("read").unwrap();
        assert_eq!(
            read.scopes,
            ["https://www.googleapis.com/auth/drive.readonly"]
        );
        let edit = drive.find_access("edit").unwrap();
        assert_eq!(edit.scopes, ["https://www.googleapis.com/auth/drive"]);
        let action = |level: &Access, suffix: &str| {
            level
                .rules
                .iter()
                .find(|rule| rule.suffix == suffix)
                .map(|rule| rule.action.clone())
        };
        assert_eq!(action(edit, "sharing").as_deref(), Some("deny"));
        assert_eq!(action(edit, "deletes").as_deref(), Some("deny"));
        // Denials come before the allows they would otherwise lose to.
        let position = |suffix: &str| edit.rules.iter().position(|r| r.suffix == suffix);
        assert!(position("sharing") < position("edits"));
        assert!(position("deletes") < position("creates"));
        assert!(position("watch") < position("creates"));
    }

    #[test]
    fn expand_substitutes_vars_and_the_secret() {
        let vars = BTreeMap::from([("host".to_string(), "graylog.example.com".to_string())]);
        assert_eq!(
            expand("https://{host}/api", &vars, "op://x/y/z").unwrap(),
            "https://graylog.example.com/api"
        );
        assert_eq!(expand("{secret}", &vars, "env:TOKEN").unwrap(), "env:TOKEN");
        assert!(expand("{nope}", &vars, "").is_err());
        assert!(expand("{unterminated", &vars, "").is_err());
    }

    #[test]
    fn graylog_puts_the_token_in_the_user_field() {
        let profile = get("graylog").unwrap();
        let vars = BTreeMap::from([("host".to_string(), "g.example.com".to_string())]);
        let service = substitute_service(&profile.service, &vars, "op://P/Graylog/token").unwrap();
        let auth = build_auth(&service, "op://P/Graylog/token", &vars, &[]).unwrap();
        match auth {
            AuthSpec::Basic {
                username,
                username_secret,
                secret,
            } => {
                assert!(username.is_none());
                assert_eq!(username_secret.as_deref(), Some("op://P/Graylog/token"));
                assert_eq!(secret, "literal:token");
            }
            other => panic!("expected basic, got {other:?}"),
        }
    }

    /// R2's `account_id` and `access_key_id` may both be references, kept in
    /// 1Password beside the secret — spaces and all. The account id is read
    /// when the service is enrolled, since it lands in the base URL; the key
    /// id stays a reference, for `aws_sigv4` to resolve when it signs.
    #[test]
    fn r2_takes_its_account_id_and_key_id_as_references() {
        std::env::set_var("AGENT_IAP_TEST_R2_ACCOUNT", "0123abcd\n");
        let profile = get("r2").unwrap();
        let vars = resolve_vars(
            &profile,
            &[
                "account_id=env:AGENT_IAP_TEST_R2_ACCOUNT".into(),
                "access_key_id=op://Private/r2 token/access key id".into(),
                "bucket=reports".into(),
            ],
        )
        .unwrap();
        assert_eq!(vars["account_id"], "0123abcd");
        assert_eq!(vars["access_key_id"], "op://Private/r2 token/access key id");

        let secret = "op://Private/r2 token/secret access key";
        let service = substitute_service(&profile.service, &vars, secret).unwrap();
        assert_eq!(
            service.endpoint(),
            "https://0123abcd.r2.cloudflarestorage.com"
        );
        match build_auth(&service, secret, &vars, &[]).unwrap() {
            AuthSpec::AwsSigv4 {
                access_key_id,
                secret: written,
                ..
            } => {
                assert_eq!(access_key_id, "op://Private/r2 token/access key id");
                assert_eq!(written, secret);
            }
            other => panic!("expected aws_sigv4, got {other:?}"),
        }

        // A reference that does not resolve is named, rather than written
        // into the URL to fail there as `https://op://….r2…`.
        let error = resolve_vars(
            &profile,
            &[
                "account_id=env:AGENT_IAP_TEST_R2_ACCOUNT_UNSET".into(),
                "access_key_id=AKIDEXAMPLE".into(),
                "bucket=reports".into(),
            ],
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("`--var account_id`"),
            "{error:#}"
        );
    }

    /// The object stores sign rather than attach, take the key id as a plain
    /// var, and write their grant for one bucket — never every bucket the key
    /// can reach unless somebody typed `*`.
    #[test]
    fn object_stores_sign_and_grant_one_bucket() {
        for (id, vars, base_url, region) in [
            (
                "s3",
                vec!["region=eu-west-1"],
                "https://s3.eu-west-1.amazonaws.com",
                "eu-west-1",
            ),
            (
                "r2",
                vec!["account_id=0123abcd"],
                "https://0123abcd.r2.cloudflarestorage.com",
                "auto",
            ),
            (
                "s3-compatible",
                vec!["host=minio.internal:9000", "scheme=http"],
                "http://minio.internal:9000",
                "us-east-1",
            ),
        ] {
            let profile = get(id).unwrap();
            let mut given: Vec<String> = vars.iter().map(|v| v.to_string()).collect();
            given.push("access_key_id=AKIDEXAMPLE".into());

            // No bucket, no profile: the wide grant is not what silence means.
            let error = resolve_vars(&profile, &given).unwrap_err().to_string();
            assert!(error.contains("--var bucket="), "{id}: {error}");

            given.push("bucket=reports".into());
            let vars = resolve_vars(&profile, &given).unwrap();
            let service = substitute_service(&profile.service, &vars, "env:KEY").unwrap();
            assert_eq!(service.endpoint(), base_url, "{id}");
            match build_auth(&service, "env:KEY", &vars, &[]).unwrap() {
                AuthSpec::AwsSigv4 {
                    access_key_id,
                    secret,
                    region: signed_for,
                    service,
                } => {
                    assert_eq!(access_key_id, "AKIDEXAMPLE");
                    assert_eq!(secret, "env:KEY");
                    assert_eq!(signed_for, region, "{id}");
                    assert_eq!(service, None, "s3 is the default");
                }
                other => panic!("{id}: expected aws_sigv4, got {other:?}"),
            }

            // `read` is the default and reads one bucket.
            assert_eq!(profile.default_access().name, "read");
            let rules = planned_rules(id, &service, profile.default_access(), &vars).unwrap();
            assert_eq!(rules.len(), 1);
            assert_eq!(rules[0].methods, ["GET", "HEAD"]);
            assert_eq!(rules[0].paths, ["/reports", "/reports/", "/reports/**"]);

            // `write` writes objects, never the bucket itself — a PUT or POST
            // there is CreateBucket, a bucket policy, or DeleteObjects — and
            // deleting an object asks.
            let write = profile.find_access("write").unwrap();
            let rules = planned_rules(id, &service, write, &vars).unwrap();
            for rule in &rules {
                if rule.methods.iter().any(|m| m != "GET" && m != "HEAD") {
                    assert_eq!(rule.paths, ["/reports/**"], "{id}: {}", rule.name);
                }
                if rule.methods == ["DELETE"] {
                    assert_eq!(rule.action, "ask");
                }
            }
            assert!(profile.note.as_deref().unwrap().contains("X-IAP-Token"));
        }
    }

    /// git's smart-HTTP endpoints, authenticated the way github.com wants a
    /// token: as the password, under a user name that is a constant.
    #[test]
    fn github_git_signs_as_x_access_token_and_only_write_pushes() {
        let profile = get("github-git").unwrap();
        let vars = resolve_vars(&profile, &[]).unwrap();
        let service = substitute_service(&profile.service, &vars, "op://P/GitHub/token").unwrap();
        assert_eq!(service.endpoint(), "https://github.com");
        match build_auth(&service, "op://P/GitHub/token", &vars, &[]).unwrap() {
            AuthSpec::Basic {
                username,
                username_secret,
                secret,
            } => {
                assert_eq!(username.as_deref(), Some("x-access-token"));
                assert!(username_secret.is_none());
                assert_eq!(secret, "op://P/GitHub/token");
            }
            other => panic!("expected basic, got {other:?}"),
        }

        // `read` is the default: it fetches any repository, `.git` or not,
        // and a push stops on a rule that says so rather than on the default.
        let read = profile.default_access();
        assert_eq!(read.name, "read");
        let read = expanded(&profile, read, &vars);
        for (method, path) in [
            ("GET", "/acme/api.git/info/refs"),
            ("POST", "/acme/api.git/git-upload-pack"),
            ("GET", "/acme/api/info/refs"),
            ("POST", "/acme/api/git-upload-pack"),
        ] {
            assert_eq!(
                decide(&read, method, path),
                Some("allow"),
                "{method} {path}"
            );
        }
        assert_eq!(
            decide(&read, "POST", "/acme/api.git/git-receive-pack"),
            Some("deny")
        );
        // Nothing but git: the website and its other routes are not this.
        for (method, path) in [
            ("GET", "/acme/api"),
            ("GET", "/acme/api.git/objects/info/packs"),
            ("POST", "/acme/api.git/info/refs"),
            ("GET", "/login"),
        ] {
            assert_eq!(decide(&read, method, path), None, "{method} {path}");
        }

        let write = expanded(&profile, profile.find_access("write").unwrap(), &vars);
        assert_eq!(
            decide(&write, "POST", "/acme/api.git/git-receive-pack"),
            Some("allow")
        );
        assert!(profile.note.as_deref().unwrap().contains("git-credential"));
        assert!(profile.note.as_deref().unwrap().contains("git-config"));
        // `/` on github.com is the home page whatever the token; a public
        // repository's refs are a 401 to a bad one.
        assert!(profile
            .probe
            .as_deref()
            .unwrap()
            .ends_with(".git/info/refs?service=git-upload-pack"));
    }

    /// `--var repo=` narrows every rule to one repository, or one owner.
    #[test]
    fn github_git_grants_one_repository_when_told_which() {
        let profile = get("github-git").unwrap();
        let vars = resolve_vars(&profile, &["repo=acme/api".into()]).unwrap();
        let read = expanded(&profile, profile.default_access(), &vars);
        assert_eq!(
            read.rules[0].paths,
            ["/acme/api.git/info/refs", "/acme/api/info/refs"]
        );
        assert_eq!(
            decide(&read, "POST", "/acme/api.git/git-upload-pack"),
            Some("allow")
        );
        assert_eq!(decide(&read, "POST", "/acme/web.git/git-upload-pack"), None);
        assert_eq!(decide(&read, "GET", "/other/api.git/info/refs"), None);

        let vars = resolve_vars(&profile, &["repo=acme/*".into()]).unwrap();
        let read = expanded(&profile, profile.default_access(), &vars);
        assert_eq!(
            decide(&read, "GET", "/acme/web.git/info/refs"),
            Some("allow")
        );
        assert_eq!(decide(&read, "GET", "/other/web.git/info/refs"), None);

        // A value that would write rules no clone URL matches is refused where
        // it is typed, not discovered as a prompt on every fetch.
        for bad in [
            "api",
            "acme/api.git",
            "acme/**",
            "acme/api/extra",
            "/api",
            "acme/{x}",
        ] {
            let error = resolve_vars(&profile, &[format!("repo={bad}")])
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(&format!("--var repo={bad}")),
                "{bad}: {error}"
            );
        }
    }

    /// An access level with its `{var}`s filled in, as `planned_rules` writes it.
    fn expanded(profile: &Profile, level: &Access, vars: &BTreeMap<String, String>) -> Access {
        let service = substitute_service(&profile.service, vars, "").unwrap();
        let planned = planned_rules(&profile.id, &service, level, vars).unwrap();
        Access {
            name: level.name.clone(),
            about: level.about.clone(),
            scopes: level.scopes.clone(),
            rules: planned
                .into_iter()
                .zip(&level.rules)
                .map(|(rule, template)| RuleTemplate {
                    suffix: template.suffix.clone(),
                    methods: rule.methods,
                    paths: rule.paths,
                    action: rule.action,
                })
                .collect(),
        }
    }

    #[test]
    fn semrush_keeps_the_two_key_versions_on_two_schemes() {
        // The keys are version-specific and Semrush does not accept one for the
        // other, so the profiles differ in the credential scheme itself — not
        // merely in which paths they allow.
        let v3 = get("semrush").unwrap();
        let vars = BTreeMap::new();
        match build_auth(&v3.service, "env:SEMRUSH_V3", &vars, &[]).unwrap() {
            AuthSpec::Query { param, secret } => {
                assert_eq!(param, "key");
                assert_eq!(secret, "env:SEMRUSH_V3");
            }
            other => panic!("expected query auth, got {other:?}"),
        }

        let v4 = get("semrush-v4").unwrap();
        match build_auth(&v4.service, "env:SEMRUSH_V4", &vars, &[]).unwrap() {
            AuthSpec::Header {
                header,
                secret,
                prefix,
            } => {
                assert_eq!(header, "authorization");
                assert_eq!(secret, "env:SEMRUSH_V4");
                // The trailing space is load-bearing: the prefix is
                // concatenated verbatim, and `ApikeyKEY` is not a credential.
                assert_eq!(prefix.as_deref(), Some("Apikey "));
            }
            other => panic!("expected header auth, got {other:?}"),
        }
    }

    #[test]
    fn the_semrush_reports_are_reachable_at_the_root_path() {
        // Every v3 report is `/` with a `type=` parameter, so a read level that
        // only lists sub-paths would be a profile that can read nothing.
        let read = get("semrush").unwrap().default_access().clone();
        assert!(
            read.rules
                .iter()
                .any(|rule| rule.paths.iter().any(|path| path == "/")),
            "the v3 read level does not allow the root path"
        );
    }

    /// A probe is a request fired at somebody's account on a keystroke, so the
    /// table has rules. Two of them a machine can check: it is a path under the
    /// profile's own base URL, and it is a GET the profile's *narrowest* access
    /// level already allows — so the operator is verifying a call the agent
    /// they are enrolling could also make. The third, that it is free and has
    /// no side effect, is a judgement recorded beside each entry.
    #[test]
    fn every_declared_probe_is_a_get_the_narrowest_access_level_allows() {
        for profile in catalog() {
            let Some(probe) = &profile.probe else {
                continue;
            };
            assert!(
                probe.starts_with('/'),
                "`{}`: a probe is relative to the base URL — `{probe}`",
                profile.id
            );
            assert!(
                matches!(profile.service, Service::Http { .. }),
                "`{}`: only an HTTP upstream has a path to probe",
                profile.id
            );

            // `{var}` stands in for a value the operator supplies, and a glob
            // has to see something concrete to match a path segment.
            let path = probe.split('?').next().unwrap_or(probe);
            let concrete = regex_free_expand(path);
            let allowed = profile.default_access().rules.iter().any(|rule| {
                rule.action == "allow"
                    && rule.methods.iter().any(|m| m == "GET" || m == "*")
                    && rule.paths.iter().any(|pattern| {
                        // As an enrolment with no `--var` writes it: a default
                        // is the value, as `github-git`'s `*/*` is every
                        // repository, the probe's public one included.
                        let pattern = profile.vars.iter().fold(pattern.clone(), |pattern, var| {
                            match &var.default {
                                Some(value) => pattern.replace(&format!("{{{}}}", var.name), value),
                                None => pattern,
                            }
                        });
                        globset::Glob::new(&pattern)
                            .map(|glob| glob.compile_matcher().is_match(&concrete))
                            .unwrap_or(false)
                    })
            });
            assert!(
                allowed,
                "`{}`: probe `{concrete}` is not a GET the `{}` level allows, so an agent \
                 could not make the call the operator just verified",
                profile.id,
                profile.default_access().name
            );
        }
    }

    /// `{account_id}` → a value, so the path can be matched against a glob.
    fn regex_free_expand(path: &str) -> String {
        let mut out = String::new();
        let mut rest = path;
        while let Some(open) = rest.find('{') {
            let close = rest[open..].find('}').map(|at| open + at).unwrap_or(open);
            out.push_str(&rest[..open]);
            out.push_str("VALUE");
            rest = &rest[close + 1..];
        }
        out.push_str(rest);
        out
    }

    /// The fallback, and the two cases it has to decline.
    #[test]
    fn a_probe_is_found_by_base_url_but_never_an_unexpanded_one() {
        assert_eq!(
            probe_for("https://api.github.com").as_deref(),
            Some("/user")
        );
        // A trailing slash is the same service.
        assert_eq!(
            probe_for("https://api.github.com/").as_deref(),
            Some("/user")
        );
        // Cloudflare's probe names an account the catalogue does not know, so
        // the fallback cannot supply it — only the enrolment, which expanded it.
        assert!(get("cloudflare").unwrap().probe.unwrap().contains('{'));
        assert_eq!(probe_for("https://api.cloudflare.com/client/v4"), None);
        // A known service with no free read-only route stays unprobed.
        assert_eq!(probe_for("https://api.semrush.com/apis/v4"), None);
        assert_eq!(probe_for("https://api.example.com"), None);
        // The regional profiles: the upstream holds the expanded URL, and the
        // catalogue holds the template it came from.
        assert_eq!(
            probe_for("https://us.posthog.com").as_deref(),
            Some("/api/users/@me/")
        );
        assert_eq!(
            probe_for("https://eu.posthog.com/").as_deref(),
            Some("/api/users/@me/")
        );
        assert_eq!(
            probe_for("https://us.sentry.io/api/0").as_deref(),
            Some("/organizations/")
        );
        // A var fills one component and never reaches across a `/`, so
        // `https://{region}.posthog.com` does not claim somebody else's path.
        assert_eq!(probe_for("https://us.posthog.com/api"), None);
        assert_eq!(probe_for("https://posthog.com"), None);
    }

    /// The matching a templated base URL needs, and the ways it says no.
    #[test]
    fn a_var_in_a_base_url_matches_one_component_of_the_enrolled_one() {
        assert!(is_the_same_service(
            "https://{region}.posthog.com",
            "https://us.posthog.com"
        ));
        assert!(is_the_same_service(
            "{scheme}://{host}/api/0",
            "https://sentry.example.com/api/0"
        ));
        assert!(is_the_same_service(
            "https://{host}/api",
            "https://g.lan/api"
        ));
        // A var is never empty: the template names a component, and an
        // upstream that has not got one is not this service.
        assert!(!is_the_same_service(
            "https://{region}.posthog.com",
            "https://.posthog.com"
        ));
        assert!(!is_the_same_service("https://{host}/api", "https:///api"));
        // ...and never spans a `/`.
        assert!(!is_the_same_service(
            "https://{region}.posthog.com",
            "https://evil.example.com/us.posthog.com"
        ));
        assert!(!is_the_same_service(
            "https://{host}/api",
            "https://g.lan/nested/api"
        ));
        // A literal template is still an equality test.
        assert!(is_the_same_service(
            "https://api.github.com",
            "https://api.github.com"
        ));
        assert!(!is_the_same_service(
            "https://api.github.com",
            "https://api.github.com/v3"
        ));
    }

    /// The reason there is a Sentry MCP profile at all rather than another
    /// `mcp-remote` child: the hosted server takes a token in the ordinary
    /// authorization header, so the proxy can hold the credential.
    #[test]
    fn sentry_mcp_holds_the_token_instead_of_delegating_the_oauth_flow() {
        let profile = get("sentry-mcp").unwrap();
        let auth = build_auth(
            &profile.service,
            "op://Private/Sentry/token",
            &BTreeMap::new(),
            &[],
        )
        .unwrap();
        match auth {
            AuthSpec::Header {
                header,
                secret,
                prefix,
            } => {
                assert_eq!(header, "authorization");
                assert_eq!(secret, "op://Private/Sentry/token");
                // `Sentry-Bearer`, not `Bearer` — the plain one is the OAuth
                // access token's scheme and this is not that.
                assert_eq!(prefix.as_deref(), Some("Sentry-Bearer "));
            }
            other => panic!("sentry-mcp should front the hosted server directly: {other:?}"),
        }
    }

    /// Self-hosted has no hosted endpoint, so the credential goes to a child
    /// process — still as the reference the operator gave, never as a value.
    #[test]
    fn the_self_hosted_mcp_passes_a_reference_to_the_child_and_points_it_at_the_host() {
        let profile = get("sentry-mcp-self-hosted").unwrap();
        let vars = BTreeMap::from([("host".to_string(), "sentry.example.com".to_string())]);
        let service = substitute_service(&profile.service, &vars, "env:SENTRY_TOKEN").unwrap();
        let Service::McpStdio { args, env, .. } = service else {
            panic!("self-hosted Sentry has no hosted MCP endpoint to front");
        };
        assert!(args.contains(&"--host=sentry.example.com".to_string()));
        // Seer is not part of a self-hosted install, and a skill whose every
        // tool fails is worse than one that was never offered.
        assert!(args.contains(&"--disable-skills=seer".to_string()));
        assert_eq!(
            env,
            vec![(
                "SENTRY_ACCESS_TOKEN".to_string(),
                "env:SENTRY_TOKEN".to_string()
            )]
        );
    }

    /// Seer is the one tool on the MCP server that spends, so it sits with the
    /// writes rather than with the reads whose shape it otherwise shares.
    #[test]
    fn the_sentry_mcp_read_level_holds_back_the_tool_that_bills() {
        let read = get("sentry-mcp").unwrap().default_access().clone();
        let matches = |tool: &str| {
            read.rules
                .iter()
                .find(|rule| {
                    rule.paths.iter().any(|pattern| {
                        globset::Glob::new(pattern)
                            .map(|glob| glob.compile_matcher().is_match(tool))
                            .unwrap_or(false)
                    })
                })
                .map(|rule| rule.action.as_str())
        };
        assert_eq!(matches("whoami"), Some("allow"));
        assert_eq!(matches("find_organizations"), Some("allow"));
        assert_eq!(matches("search_issues"), Some("allow"));
        assert_eq!(matches("get_issue_details"), Some("allow"));
        assert_eq!(matches("analyze_issue_with_seer"), Some("ask"));
        assert_eq!(matches("update_issue"), Some("ask"));
        // The generic escape hatch runs whatever it is handed, so it cannot be
        // read-shaped however it is spelled.
        assert_eq!(matches("execute_sentry_tool"), Some("ask"));
    }

    /// Four profiles, one vocabulary: `--access triage` has to mean the same
    /// thing whichever Sentry you are pointing at, or it means nothing.
    #[test]
    fn every_sentry_profile_offers_the_same_three_levels() {
        for id in [
            "sentry",
            "sentry-self-hosted",
            "sentry-mcp",
            "sentry-mcp-self-hosted",
        ] {
            let names: Vec<_> = get(id)
                .unwrap()
                .access
                .iter()
                .map(|level| level.name.clone())
                .collect();
            assert_eq!(names, ["read", "triage", "write"], "`{id}`");
        }
    }

    /// The issue endpoint has three spellings and a self-hosted install may
    /// only have the oldest of them.
    #[test]
    fn sentry_triage_covers_the_issue_paths_every_version_has() {
        let triage = get("sentry-self-hosted")
            .unwrap()
            .find_access("triage")
            .unwrap()
            .clone();
        let put = triage
            .rules
            .iter()
            .find(|rule| rule.methods == ["PUT"])
            .expect("`triage` is the level that writes to issues");
        for path in [
            // sentry.io and a current self-hosted install
            "/organizations/acme/issues/4242/",
            // the project-scoped one a 9.x install has instead
            "/projects/acme/web/issues/4242/",
            // and the one an issue's own URL resolves to
            "/issues/4242/",
        ] {
            assert!(
                put.paths.iter().any(|pattern| {
                    globset::Glob::new(pattern)
                        .map(|glob| glob.compile_matcher().is_match(path))
                        .unwrap_or(false)
                }),
                "`triage` does not reach `{path}`"
            );
        }
    }

    /// The first rule that matches, which is how the ACL itself decides.
    fn decide<'a>(level: &'a Access, method: &str, path: &str) -> Option<&'a str> {
        level
            .rules
            .iter()
            .find(|rule| {
                rule.methods.iter().any(|m| m == method || m == "*")
                    && rule.paths.iter().any(|pattern| {
                        globset::Glob::new(pattern)
                            .map(|glob| glob.compile_matcher().is_match(path))
                            .unwrap_or(false)
                    })
            })
            .map(|rule| rule.action.as_str())
    }

    /// The scheme, and the one route that can answer for the credential.
    ///
    /// Asana's base URL answers `404 No matching route for request` to a good
    /// token and a garbage one alike, so a profile that probed the root would
    /// report a wrong base URL for a token that is fine.
    #[test]
    fn asana_authenticates_a_bearer_token_and_probes_a_route_that_can_fail() {
        let asana = get("asana").unwrap();
        match build_auth(
            &asana.service,
            "op://Private/Asana/pat",
            &BTreeMap::new(),
            &[],
        )
        .unwrap()
        {
            AuthSpec::Bearer { secret } => assert_eq!(secret, "op://Private/Asana/pat"),
            other => panic!("Asana authenticates a bearer token, got {other:?}"),
        }
        assert_eq!(asana.probe.as_deref(), Some("/users/me"));
        // Nothing here is the operator's to supply: the token is the whole
        // address, so a var would be a field the console asks for and the
        // policy never uses.
        assert!(asana.vars.is_empty());
    }

    /// `POST /batch` runs up to ten sub-requests, each naming its own method
    /// and path, under the same credential. To the ACL it is one POST to one
    /// path — so a level that allowed it would allow everything the token can
    /// reach, and leave the audit log one row reading `POST /batch`. Denying it
    /// by name is also what makes the refusal name a rule instead of
    /// `<default>`.
    #[test]
    fn the_narrow_asana_levels_refuse_the_endpoint_that_tunnels_every_other_call() {
        let asana = get("asana").unwrap();
        for level in ["read", "triage"] {
            let level = asana.find_access(level).unwrap();
            for method in ["POST", "GET", "DELETE"] {
                assert_eq!(
                    decide(level, method, "/batch"),
                    Some("deny"),
                    "`{}` does not deny `{method} /batch`",
                    level.name
                );
            }
        }
        // `write` is every method on every path and says so; what batch costs
        // there is the audit detail, which is in the note rather than a rule.
        assert_eq!(
            decide(asana.find_access("write").unwrap(), "POST", "/batch"),
            Some("allow")
        );
        let note = asana.note.as_deref().expect("the limits are written down");
        assert!(note.contains("/batch"), "{note}");
        assert!(note.contains("/webhooks"), "{note}");
    }

    /// What `triage` is for: an agent that works a task queue. Reads, comments,
    /// task edits — and not the project, team, membership or webhook
    /// endpoints `write` also hands over.
    #[test]
    fn asana_triage_writes_to_tasks_and_asks_before_anything_else() {
        let triage = get("asana").unwrap().find_access("triage").unwrap().clone();

        assert_eq!(decide(&triage, "GET", "/projects/1201"), Some("allow"));
        assert_eq!(
            decide(&triage, "GET", "/workspaces/1337/tasks/search"),
            Some("allow"),
            "every Asana search is a GET, so the read rule has to cover them"
        );
        // Commenting, creating, completing and re-filing a task.
        for path in [
            "/tasks",
            "/tasks/1204/stories",
            "/tasks/1204/subtasks",
            "/tasks/1204/addProject",
            "/sections/1205/addTask",
        ] {
            assert_eq!(decide(&triage, "POST", path), Some("allow"), "{path}");
        }
        assert_eq!(decide(&triage, "PUT", "/tasks/1204"), Some("allow"));

        // One path over is a project edit, a new team member or a webhook
        // pointed at a URL of the caller's choosing. `ask` with nobody at the
        // console resolves to a denial, which is the safe end of it.
        for (method, path) in [
            ("POST", "/projects"),
            ("PUT", "/projects/1201"),
            ("POST", "/webhooks"),
            ("POST", "/teams/1300/addUser"),
            ("POST", "/organization_exports"),
            ("POST", "/exports/graph"),
        ] {
            assert_eq!(
                decide(&triage, method, path),
                Some("ask"),
                "`{method} {path}` is not a triage action"
            );
        }
        // Deleting a task takes its subtasks with it and cannot be undone, so
        // it is refused rather than put to a human.
        assert_eq!(decide(&triage, "DELETE", "/tasks/1204"), Some("deny"));
    }

    /// Asana's MCP server issues its own tokens and accepts nothing else: a
    /// personal access token comes back `token was not issued by Asana OAuth`,
    /// and its authorization server offers only the authorization-code and
    /// refresh-token grants. There is no exchange the proxy can perform, so
    /// the grant goes to an `mcp-remote` child — and the note has to say so,
    /// because "the proxy holds the credential" is the reason this proxy
    /// exists and this is the profile where it is not true.
    #[test]
    fn the_asana_mcp_profile_delegates_an_oauth_flow_the_proxy_cannot_perform() {
        let profile = get("asana-mcp").unwrap();
        let vars = BTreeMap::from([(
            "client_file".to_string(),
            "/etc/agent-iap/asana-client.json".to_string(),
        )]);
        let service = substitute_service(&profile.service, &vars, "").unwrap();
        let Service::McpStdio { command, args, env } = &service else {
            panic!("the V2 server takes no credential this proxy could inject");
        };
        assert_eq!(command, "npx");
        assert!(args.contains(&"https://mcp.asana.com/v2/mcp".to_string()));
        // The port is half of a registered redirect URL, so it is pinned
        // rather than derived.
        assert!(args.contains(&"3334".to_string()));
        assert!(args.contains(&"@/etc/agent-iap/asana-client.json".to_string()));
        // Nothing of the operator's goes into the child's environment: the
        // client secret is in the file the flag points at, which `mcp-remote`
        // reads itself.
        assert!(env.is_empty());
        assert!(matches!(
            build_auth(&service, "", &vars, &[]).unwrap(),
            AuthSpec::None
        ));

        let note = profile.note.as_deref().expect("where the grant lives");
        assert!(note.contains("mcp-remote"), "{note}");
        assert!(note.contains("not issued by Asana OAuth"), "{note}");
    }

    /// The V2 tool catalog, sorted by what each tool does rather than by the
    /// verb it starts with: `search_objects` reads, `update_tasks` writes, and
    /// `delete_task` is the one that cannot be undone.
    #[test]
    fn the_asana_mcp_levels_sort_the_tools_by_what_they_do() {
        let profile = get("asana-mcp").unwrap();
        let tool = |level: &str, name: &str| -> Option<String> {
            decide(profile.find_access(level).unwrap(), "tools/call", name).map(str::to_string)
        };
        for read in ["search_objects", "get_my_tasks", "get_status_overview"] {
            assert_eq!(tool("read", read).as_deref(), Some("allow"), "{read}");
        }
        for write in ["create_tasks", "update_tasks", "add_comment", "delete_task"] {
            assert_eq!(tool("read", write).as_deref(), Some("ask"), "{write}");
        }
        for triage in ["create_tasks", "update_tasks", "add_comment"] {
            assert_eq!(tool("triage", triage).as_deref(), Some("allow"), "{triage}");
        }
        // Permanent, and it takes subtasks with it.
        assert_eq!(tool("triage", "delete_task").as_deref(), Some("ask"));
        assert_eq!(tool("write", "delete_task").as_deref(), Some("allow"));
        // Asana says the catalog moves, so a tool nobody here has met prompts
        // rather than failing as a denial nothing explains.
        assert_eq!(
            tool("read", "some_tool_shipped_next_month").as_deref(),
            Some("ask")
        );
    }

    /// Two profiles, one vocabulary: `--access triage` has to mean the same
    /// thing whether it is given to the REST API or to the MCP server.
    #[test]
    fn both_asana_profiles_offer_the_same_three_levels() {
        for id in ["asana", "asana-mcp"] {
            let names: Vec<_> = get(id)
                .unwrap()
                .access
                .iter()
                .map(|level| level.name.clone())
                .collect();
            assert_eq!(names, ["read", "triage", "write"], "`{id}`");
        }
    }

    /// The first rule that matches, matched the way the proxy matches it —
    /// `*` stopping at `/` — because sbomify's rules lean on that: an upload
    /// is `/artifacts/cyclonedx/*`, and its metadata enrichment one segment
    /// deeper is a different rule.
    fn sbomify_decides(id: &str, level: &str, method: &str, path: &str) -> Option<String> {
        decides(id, level, method, path)
    }

    /// The action of the first rule in `level` that matches, or `None` when the
    /// request falls through to `acl_default`. For an MCP profile the method is
    /// `tools/call` and the path is the tool's name.
    fn decides(id: &str, level: &str, method: &str, path: &str) -> Option<String> {
        let profile = get(id).unwrap();
        let level = profile.find_access(level).unwrap();
        level
            .rules
            .iter()
            .find(|rule| {
                let patterns: Vec<_> = rule
                    .paths
                    .iter()
                    .map(|pattern| crate::acl::path_glob(pattern).unwrap())
                    .collect();
                rule.methods.iter().any(|m| m == method || m == "*")
                    && crate::acl::path_matches(&patterns, path)
            })
            .map(|rule| rule.action.clone())
    }

    #[test]
    fn both_sbomify_versions_authenticate_a_bearer_token_and_probe_the_workspace_list() {
        for (id, base_url) in [
            ("sbomify", "https://app.sbomify.com/api/v2"),
            ("sbomify-v1", "https://app.sbomify.com/api/v1"),
        ] {
            let profile = get(id).unwrap();
            match build_auth(
                &profile.service,
                "op://Private/sbomify/pat",
                &BTreeMap::new(),
                &[],
            )
            .unwrap()
            {
                AuthSpec::Bearer { secret } => assert_eq!(secret, "op://Private/sbomify/pat"),
                other => panic!("`{id}` authenticates a bearer token, got {other:?}"),
            }
            assert_eq!(profile.endpoint(), base_url, "`{id}`");
            // A garbage token gets a 401 here. Much of the API answers an
            // anonymous caller, so a public route would pass any token at all.
            assert_eq!(profile.probe.as_deref(), Some("/workspaces/"), "`{id}`");
            assert_eq!(
                probe_for(base_url).as_deref(),
                Some("/workspaces/"),
                "`{id}`"
            );
            let names: Vec<_> = profile.access.iter().map(|l| l.name.clone()).collect();
            assert_eq!(names, ["read", "triage", "publish", "write"], "`{id}`");
        }
    }

    /// The OIDC exchange answers with a fresh sbomify token, which through this
    /// proxy is a credential handed to the agent — `write` included.
    #[test]
    fn no_sbomify_level_lets_an_agent_mint_itself_a_token() {
        for id in ["sbomify", "sbomify-v1"] {
            for level in ["read", "triage", "publish", "write"] {
                for path in ["/auth/oidc/github/exchange", "/user/delete", "/user/export"] {
                    for method in ["GET", "POST"] {
                        assert_eq!(
                            sbomify_decides(id, level, method, path).as_deref(),
                            Some("deny"),
                            "`{id} --access {level}` lets `{method} {path}` through"
                        );
                    }
                }
            }
        }
        // v1 alone mounts `/internal`, unauthenticated.
        assert_eq!(
            sbomify_decides("sbomify-v1", "write", "GET", "/internal/domains").as_deref(),
            Some("deny")
        );
    }

    #[test]
    fn the_sbomify_read_level_reads_and_writes_nothing() {
        let read = |method, path| sbomify_decides("sbomify", "read", method, path);
        assert_eq!(read("GET", "/workspaces/").as_deref(), Some("allow"));
        assert_eq!(
            read("GET", "/artifacts/abc123/download").as_deref(),
            Some("allow")
        );
        // POSTs that store nothing.
        assert_eq!(
            read("POST", "/licensing/license-expressions/validate").as_deref(),
            Some("allow")
        );
        assert_eq!(
            read("POST", "/artifacts/cyclonedx/1.6/abc123/metadata").as_deref(),
            Some("allow")
        );
        // Everything else falls through to `acl_default` — no rule allows it.
        for (method, path) in [
            ("POST", "/artifacts/cyclonedx/abc123"),
            ("POST", "/releases"),
            ("PATCH", "/products/abc123"),
            ("DELETE", "/artifacts/abc123"),
        ] {
            assert_eq!(read(method, path), None, "`{method} {path}` at `read`");
        }
    }

    /// `publish` is sbomify's CI bot and `triage` its operator: each gets the
    /// writes that role exists for, and neither reaches the other's, a
    /// product, a workspace or a DELETE.
    #[test]
    fn sbomify_triage_and_publish_write_what_their_role_writes_and_nothing_else() {
        for (id, upload, metadata, attach) in [
            (
                "sbomify",
                "/artifacts/cyclonedx/abc123",
                "/artifacts/cyclonedx/1.6/abc123/metadata",
                "/artifacts/abc123/releases",
            ),
            (
                "sbomify-v1",
                "/sboms/artifact/cyclonedx/abc123",
                "/sboms/artifact/cyclonedx/1.6/abc123/metadata",
                "/sboms/abc123/releases",
            ),
        ] {
            let at = |level, method, path| sbomify_decides(id, level, method, path);
            let triage = "/vulnerability-scanning/components/abc123/triage";

            assert_eq!(
                at("publish", "POST", upload).as_deref(),
                Some("allow"),
                "`{id}`"
            );
            assert_eq!(
                at("publish", "POST", attach).as_deref(),
                Some("allow"),
                "`{id}`"
            );
            assert_eq!(at("publish", "POST", "/releases").as_deref(), Some("allow"));
            // One segment deeper is the read-shaped enrichment, not an upload.
            assert_eq!(
                at("read", "POST", metadata).as_deref(),
                Some("allow"),
                "`{id}`"
            );
            assert_eq!(
                at("publish", "POST", triage).as_deref(),
                Some("ask"),
                "`{id}`"
            );

            assert_eq!(
                at("triage", "POST", triage).as_deref(),
                Some("allow"),
                "`{id}`"
            );
            assert_eq!(
                at("triage", "POST", upload).as_deref(),
                Some("ask"),
                "`{id}`"
            );

            for level in ["triage", "publish"] {
                // Trust Center visibility is a field in this PATCH.
                assert_eq!(
                    at(level, "PATCH", "/products/abc123").as_deref(),
                    Some("ask")
                );
                assert_eq!(
                    at(level, "POST", "/workspaces/k3y/invitations").as_deref(),
                    Some("ask")
                );
                assert_eq!(at(level, "DELETE", "/releases/r1").as_deref(), Some("deny"));
            }
        }
    }

    /// `write` is every method, with the two calls whose cost outlives the
    /// agent still asking: a plan change bills, and a GitHub binding is a
    /// standing publish grant to a repository this proxy never sees.
    #[test]
    fn sbomify_write_still_asks_before_billing_or_binding_a_repository() {
        let write = |method, path| sbomify_decides("sbomify", "write", method, path);
        assert_eq!(
            write("DELETE", "/artifacts/abc123").as_deref(),
            Some("allow")
        );
        assert_eq!(write("PATCH", "/products/abc123").as_deref(), Some("allow"));
        assert_eq!(
            write("POST", "/billing/change-plan/").as_deref(),
            Some("ask")
        );
        assert_eq!(
            write("POST", "/billing/change-plan").as_deref(),
            Some("ask")
        );
        assert_eq!(
            write("POST", "/auth/oidc/github/bindings").as_deref(),
            Some("ask")
        );
        assert_eq!(
            write("GET", "/auth/oidc/github/bindings").as_deref(),
            Some("allow")
        );
    }

    /// The self-hosted profiles are the hosted ones with the host left to the
    /// caller — and because that host could be anything, they never claim an
    /// upstream by URL, or every `/api/v2` API would be probed at `/workspaces/`.
    #[test]
    fn self_hosted_sbomify_is_the_hosted_api_and_claims_no_other_upstream() {
        for (hosted, id, path) in [
            ("sbomify", "sbomify-self-hosted", "/api/v2"),
            ("sbomify-v1", "sbomify-v1-self-hosted", "/api/v1"),
        ] {
            let hosted = get(hosted).unwrap();
            let profile = get(id).unwrap();
            assert_eq!(profile.endpoint(), format!("{{scheme}}://{{host}}{path}"));
            assert_eq!(profile.probe, hosted.probe, "`{id}`");
            assert_eq!(profile.default_name, hosted.default_name, "`{id}`");
            let levels = |p: &Profile| {
                p.access
                    .iter()
                    .map(|l| (l.name.clone(), format!("{:?}", l.rules)))
                    .collect::<Vec<_>>()
            };
            assert_eq!(levels(&profile), levels(&hosted), "`{id}`");
            assert!(resolve_vars(&profile, &[]).is_err(), "`{id}` needs a host");
        }
        assert_eq!(probe_for("https://api.example.com/api/v2"), None);
        assert_eq!(probe_for("https://sbomify.example.com/api/v1"), None);
        assert_eq!(
            probe_for("https://app.sbomify.com/api/v2").as_deref(),
            Some("/workspaces/")
        );
        assert!(host_is_a_var("{scheme}://{host}/api/v2"));
        assert!(!host_is_a_var("https://{region}.posthog.com"));
        assert!(!host_is_a_var("https://app.sbomify.com/api/v2"));
    }

    /// The tools sbomify 26.12.0 registers that only read, from
    /// `sbomify/apps/mcp/tools/` — every one without `writes=True`.
    const SBOMIFY_MCP_READS: &[&str] = &[
        "list_advisories",
        "get_advisory",
        "list_advisory_proposals",
        "list_artifacts",
        "get_artifact",
        "get_artifact_packages",
        "list_documents",
        "get_document",
        "get_assessments",
        "get_crypto_inventory",
        "list_plugins",
        "get_workspace_summary",
        "list_products",
        "get_product",
        "list_components",
        "get_component",
        "list_releases",
        "get_release",
        "get_component_metadata",
        "get_cra_assessment",
        "get_cra_step",
        "get_cra_export",
        "list_cra_reports",
        "get_cra_report",
        "list_control_catalogs",
        "list_controls",
        "get_control",
        "search_licenses",
        "validate_license_expression",
        "get_product_eol_readiness",
        "list_contact_profiles",
        "get_contact_profile",
        "get_vulnerability_summary",
        "list_vulnerabilities",
        "get_release_risk_report",
        "list_suppliers",
        "get_fix_prompt",
        "list_vex_submissions",
        "get_vex_submission",
        "get_vulnerability_kpis",
        "get_vulnerability_trends",
        "get_component_triage",
        "preview_vex",
        "list_lifecycle_events",
        "list_support_definitions",
    ];

    /// And the ones that write — `writes=True` in the same files.
    const SBOMIFY_MCP_WRITES: &[&str] = &[
        "create_advisory",
        "update_advisory",
        "set_advisory_product_status",
        "add_advisory_product",
        "post_advisory_update",
        "rerun_assessment",
        "create_product",
        "update_product",
        "add_component_to_product",
        "add_product_identifier",
        "update_product_identifier",
        "add_product_link",
        "update_product_link",
        "create_component",
        "update_component",
        "update_component_metadata",
        "update_release",
        "link_release",
        "start_cra_assessment",
        "save_cra_step",
        "update_cra_finding",
        "add_cra_observation",
        "generate_cra_document",
        "create_document",
        "update_document",
        "create_contact_profile",
        "update_contact_profile",
        "assign_contact_profile",
        "upload_artifact",
        "upload_vex",
        "create_release",
        "tag_artifact_to_release",
        "create_supplier",
        "update_supplier",
        "submit_vex_for_approval",
        "withdraw_vex_submission",
    ];

    /// The server's alternative to OAuth is a PAT in the ordinary bearer
    /// header, which is what lets the proxy hold the credential rather than an
    /// OAuth session in the agent's client — one that could not write anyway.
    #[test]
    fn sbomify_mcp_holds_a_bearer_token_on_both_hosts() {
        let hosted = get("sbomify-mcp").unwrap();
        assert_eq!(hosted.endpoint(), "https://app.sbomify.com/mcp");
        let self_hosted = get("sbomify-mcp-self-hosted").unwrap();
        assert!(
            resolve_vars(&self_hosted, &[]).is_err(),
            "self-hosted needs a host"
        );
        let vars = resolve_vars(&self_hosted, &["host=sbomify.example.com".into()]).unwrap();
        let service = substitute_service(&self_hosted.service, &vars, "").unwrap();
        assert_eq!(service.endpoint(), "https://sbomify.example.com/mcp");
        for profile in [&hosted.service, &service] {
            match build_auth(profile, "op://Private/sbomify/pat", &vars, &[]).unwrap() {
                AuthSpec::Bearer { secret } => assert_eq!(secret, "op://Private/sbomify/pat"),
                other => panic!("sbomify's MCP server takes a bearer PAT, got {other:?}"),
            }
        }
        // Not an upstream: an MCP profile has no probe, and must not claim the
        // REST profile's `/workspaces/` for the host it shares.
        assert_eq!(hosted.probe, None);
        assert_eq!(self_hosted.probe, None);
        for id in ["sbomify-mcp", "sbomify-mcp-self-hosted"] {
            let profile = get(id).unwrap();
            let names: Vec<_> = profile.access.iter().map(|l| l.name.clone()).collect();
            // The REST profile's vocabulary, so `--access publish` means the
            // CI bot whichever surface the agent is on.
            assert_eq!(names, ["read", "triage", "publish", "write"], "`{id}`");
            assert_eq!(
                format!("{:?}", profile.access),
                format!("{:?}", hosted.access),
                "`{id}` should be the hosted rules at another host"
            );
        }
    }

    /// Every tool sbomify 26.12.0 registers, at every level: a read is allowed
    /// everywhere, and a write only where its role writes it. If the read verbs
    /// ever caught a write, `read` would hand it over without asking.
    #[test]
    fn sbomify_mcp_levels_decide_every_tool_the_server_registers() {
        let at = |level: &str, tool: &str| decides("sbomify-mcp", level, "tools/call", tool);
        let triage = ["submit_vex_for_approval", "withdraw_vex_submission"];
        let publish = [
            "upload_artifact",
            "upload_vex",
            "create_document",
            "create_release",
            "tag_artifact_to_release",
        ];
        for level in ["read", "triage", "publish", "write"] {
            for tool in SBOMIFY_MCP_READS {
                assert_eq!(
                    at(level, tool).as_deref(),
                    Some("allow"),
                    "`{tool}` at `{level}`"
                );
            }
        }
        for tool in SBOMIFY_MCP_WRITES {
            let expect = |level: &str, allowed: bool| {
                assert_eq!(
                    at(level, tool).as_deref(),
                    Some(if allowed { "allow" } else { "ask" }),
                    "`{tool}` at `{level}`"
                );
            };
            expect("read", false);
            expect("triage", triage.contains(tool));
            expect("publish", publish.contains(tool));
            expect("write", true);
        }
        // A tool this list has not met yet prompts at the narrow levels rather
        // than being denied or waved through.
        for level in ["read", "triage", "publish"] {
            assert_eq!(at(level, "approve_vex_submission").as_deref(), Some("ask"));
        }
    }

    /// Discourse has no hosted default: every forum is its own host, and the
    /// key goes in `Api-Key`, not `Authorization`.
    #[test]
    fn discourse_needs_a_host_and_sends_the_key_as_api_key() {
        let profile = get("discourse").unwrap();
        assert!(resolve_vars(&profile, &[]).is_err(), "no host was demanded");
        let vars = resolve_vars(&profile, &["host=forum.example.com".into()]).unwrap();
        let service = substitute_service(&profile.service, &vars, "").unwrap();
        assert_eq!(service.endpoint(), "https://forum.example.com");
        match build_auth(&service, "env:KEY", &vars, &[]).unwrap() {
            AuthSpec::Header { header, prefix, .. } => {
                assert_eq!(header, "Api-Key");
                assert_eq!(prefix, None);
            }
            other => panic!("discourse enrolled as {other:?}"),
        }
        // Any forum at all would otherwise be probed as Discourse.
        assert_eq!(probe_for("https://forum.example.com"), None);
        // The admin panel comes before the blanket GET in every level that
        // has one, or first-match would let it through.
        for level in &profile.access {
            if let Some(reads) = level.rules.iter().position(|r| r.suffix == "reads") {
                let admin = level.rules.iter().position(|r| r.suffix == "admin");
                assert!(admin.is_some_and(|admin| admin < reads), "`{}`", level.name);
            }
        }
    }

    #[test]
    fn an_unknown_var_is_rejected_rather_than_ignored() {
        let profile = get("posthog").unwrap();
        let err = resolve_vars(&profile, &["regoin=eu".to_string()]).unwrap_err();
        assert!(err.to_string().contains("no variable `regoin`"));
    }

    #[test]
    fn a_var_without_a_default_must_be_supplied() {
        let profile = get("graylog").unwrap();
        assert!(resolve_vars(&profile, &[]).is_err());
        assert!(resolve_vars(&profile, &["host=g.example.com".to_string()]).is_ok());
    }

    #[test]
    fn screenly_authenticates_as_token_and_probes_the_call_the_cli_checks_with() {
        let profile = get("screenly").unwrap();
        match build_auth(
            &profile.service,
            "op://P/Screenly/token",
            &BTreeMap::new(),
            &[],
        )
        .unwrap()
        {
            // The reference calls it bearer; `Bearer <token>` is a 401.
            AuthSpec::Header {
                header,
                secret,
                prefix,
            } => {
                assert_eq!(header, "authorization");
                assert_eq!(secret, "op://P/Screenly/token");
                assert_eq!(prefix.as_deref(), Some("Token "));
            }
            other => panic!("`screenly` authenticates `Token <token>`, got {other:?}"),
        }
        assert_eq!(profile.endpoint(), "https://api.screenlyapp.com");
        assert_eq!(profile.probe.as_deref(), Some("/v4/screens?limit=1"));
        assert_eq!(
            probe_for("https://api.screenlyapp.com/").as_deref(),
            Some("/v4/screens?limit=1")
        );
        let names: Vec<_> = profile.access.iter().map(|l| l.name.clone()).collect();
        assert_eq!(names, ["read", "content", "write"]);
    }
    #[test]
    fn screenly_content_edits_what_plays_and_not_the_fleet() {
        let at = |level: &str, method: &str, path: &str| decides("screenly", level, method, path);
        for version in ["v4", "v4.1"] {
            for resource in ["assets", "playlists", "playlist-items", "labels/screens"] {
                let path = format!("/{version}/{resource}");
                assert_eq!(at("read", "GET", &path).as_deref(), Some("allow"));
                assert_eq!(at("read", "PATCH", &path), None, "`PATCH {path}` at `read`");
                assert_eq!(at("content", "POST", &path).as_deref(), Some("allow"));
                assert_eq!(at("content", "PATCH", &path).as_deref(), Some("allow"));
                // The row is in the query string, which no rule sees.
                assert_eq!(at("content", "DELETE", &path).as_deref(), Some("ask"));
            }
            // Pairing bills for a device, unpairing releases one, sharing hands
            // a playlist to another team.
            let screens = format!("/{version}/screens");
            assert_eq!(at("content", "POST", &screens).as_deref(), Some("ask"));
            assert_eq!(at("content", "DELETE", &screens).as_deref(), Some("deny"));
            let shared = format!("/{version}/playlists/shared");
            assert_eq!(at("content", "POST", &shared).as_deref(), Some("ask"));
        }
        assert_eq!(
            at("content", "POST", "/v3/edge-apps/abc/deploy").as_deref(),
            Some("ask")
        );
        assert_eq!(
            at("write", "DELETE", "/v4/screens").as_deref(),
            Some("allow")
        );
    }

    #[test]
    fn screenly_mcp_hands_the_child_the_token_reference_and_scopes_its_tools() {
        let profile = get("screenly-mcp").unwrap();
        let Service::McpStdio { command, args, env } =
            substitute_service(&profile.service, &BTreeMap::new(), "op://P/Screenly/token")
                .unwrap()
        else {
            panic!("`screenly-mcp` is `screenly mcp` as a child process");
        };
        assert_eq!(command, "screenly");
        assert_eq!(args, ["mcp"]);
        assert_eq!(
            env,
            [("API_TOKEN".to_string(), "op://P/Screenly/token".to_string())]
        );

        let at = |level: &str, tool: &str| decides("screenly-mcp", level, "tools/call", tool);
        for tool in ["screen_list", "asset_get", "edge_app_list_settings"] {
            assert_eq!(at("read", tool).as_deref(), Some("allow"), "`{tool}`");
        }
        for tool in ["asset_create", "playlist_item_update", "label_link_screen"] {
            assert_eq!(
                at("read", tool).as_deref(),
                Some("ask"),
                "`{tool}` at `read`"
            );
            assert_eq!(at("content", tool).as_deref(), Some("allow"), "`{tool}`");
        }
        for tool in [
            "asset_delete",
            "shared_playlist_create",
            "edge_app_publish_from_html",
        ] {
            assert_eq!(at("content", tool).as_deref(), Some("ask"), "`{tool}`");
            assert_eq!(at("write", tool).as_deref(), Some("allow"), "`{tool}`");
        }
    }

    #[test]
    fn anthias_signs_in_as_the_device_user_and_refuses_a_scheme_it_cannot_dial() {
        let profile = get("anthias").unwrap();
        let vars = resolve_vars(
            &profile,
            &[
                "host=anthias.local".to_string(),
                "username=pi".to_string(),
                "scheme=http".to_string(),
            ],
        )
        .unwrap();
        let service = substitute_service(&profile.service, &vars, "op://P/Anthias/pw").unwrap();
        assert_eq!(service.endpoint(), "http://anthias.local/api");
        match build_auth(&service, "op://P/Anthias/pw", &vars, &[]).unwrap() {
            AuthSpec::Basic {
                username,
                username_secret,
                secret,
            } => {
                assert_eq!(username.as_deref(), Some("pi"));
                assert!(username_secret.is_none());
                assert_eq!(secret, "op://P/Anthias/pw");
            }
            other => panic!("`anthias` authenticates HTTP Basic, got {other:?}"),
        }
        // TLS is opt-in on the device, but the default is not to send the
        // password in the clear.
        let defaulted = resolve_vars(
            &profile,
            &["host=anthias.local".to_string(), "username=pi".to_string()],
        )
        .unwrap();
        assert_eq!(defaulted["scheme"], "https");
        let err = resolve_vars(
            &profile,
            &[
                "host=anthias.local".to_string(),
                "username=pi".to_string(),
                "scheme=ftp".to_string(),
            ],
        )
        .unwrap_err();
        assert!(err.to_string().contains("scheme=ftp"), "{err:#}");
        // The enrolment writes the probe; the base-URL fallback cannot, since
        // `{scheme}://{host}/api` is also the shape of every Graylog upstream.
        assert_eq!(profile.probe.as_deref(), Some("/v2/info"));
        assert_eq!(probe_for("http://192.168.1.20:8000/api"), None);
        assert_eq!(probe_for("https://graylog.example.com:9000/api"), None);
    }

    #[test]
    fn anthias_read_never_changes_the_screen_and_no_level_rewrites_its_password() {
        let at = |level: &str, method: &str, path: &str| decides("anthias", level, method, path);
        for path in ["/v2/assets", "/v2/assets/abc123/content", "/v2/info"] {
            assert_eq!(
                at("read", "GET", path).as_deref(),
                Some("allow"),
                "`{path}`"
            );
        }
        // A GET that switches what is on screen — including the spelling that
        // also matches `/v2/assets/*/content`.
        for path in ["/v2/assets/control/next", "/v2/assets/control/content"] {
            assert_eq!(at("read", "GET", path).as_deref(), Some("ask"), "`{path}`");
            assert_eq!(at("content", "GET", path).as_deref(), Some("allow"));
        }
        // Rules name v2; the legacy versions are left to the default.
        assert_eq!(at("read", "GET", "/v1/assets/control/next"), None);
        assert_eq!(at("read", "PATCH", "/v2/device_settings"), None);

        assert_eq!(
            at("content", "POST", "/v2/assets").as_deref(),
            Some("allow")
        );
        assert_eq!(
            at("content", "POST", "/v2/file_asset").as_deref(),
            Some("allow")
        );
        assert_eq!(
            at("content", "PATCH", "/v2/assets/abc123").as_deref(),
            Some("allow")
        );
        assert_eq!(
            at("content", "DELETE", "/v2/assets/abc123").as_deref(),
            Some("ask")
        );
        for (method, path) in [
            ("POST", "/v2/reboot"),
            ("POST", "/v2/integrations/screenly/migrate"),
            ("PATCH", "/v2/device_settings"),
        ] {
            assert_eq!(
                at("content", method, path).as_deref(),
                Some("ask"),
                "`{path}`"
            );
        }

        for (method, path) in [
            ("PATCH", "/v2/device_settings"),
            ("POST", "/v2/shutdown"),
            ("POST", "/v1/shutdown"),
            ("POST", "/v2/recover"),
            ("POST", "/v1/recover"),
        ] {
            assert_eq!(
                at("write", method, path).as_deref(),
                Some("ask"),
                "`{path}`"
            );
        }
        assert_eq!(
            at("write", "GET", "/v2/device_settings").as_deref(),
            Some("allow")
        );
        assert_eq!(at("write", "POST", "/v2/reboot").as_deref(), Some("allow"));
    }

    /// One token, a bearer header, and a probe that names the token rather
    /// than answering anyone.
    #[test]
    fn huggingface_authenticates_a_bearer_token_and_probes_whoami() {
        let hub = get("huggingface").unwrap();
        match build_auth(&hub.service, "env:HF_TOKEN", &BTreeMap::new(), &[]).unwrap() {
            AuthSpec::Bearer { secret } => assert_eq!(secret, "env:HF_TOKEN"),
            other => panic!("the Hub takes a bearer token, got {other:?}"),
        }
        assert_eq!(hub.endpoint(), "https://huggingface.co");
        assert_eq!(hub.probe.as_deref(), Some("/api/whoami-v2"));
        assert_eq!(
            probe_for("https://huggingface.co").as_deref(),
            Some("/api/whoami-v2")
        );
    }

    /// `read` is what an agent pulling a model needs, and none of what lets it
    /// push one — including the GET that hands back an upload token.
    #[test]
    fn huggingface_read_downloads_and_writes_nothing() {
        let at = |method: &str, path: &str| decides("huggingface", "read", method, path);
        for path in [
            "/api/whoami-v2",
            "/api/models",
            "/api/models/acme/tiny-llm",
            "/api/models/acme/tiny-llm/tree/main",
            "/api/datasets/acme/reviews/revision/main",
            "/api/spaces/acme/demo",
            "/acme/tiny-llm/resolve/main/config.json",
            "/datasets/acme/reviews/resolve/main/data/train.parquet",
            // A legacy repo with no owner.
            "/gpt2/resolve/main/config.json",
            "/api/models/acme/tiny-llm/xet-read-token/main",
        ] {
            assert_eq!(at("GET", path).as_deref(), Some("allow"), "GET {path}");
        }
        // `huggingface_hub` asks for a file's metadata with a HEAD first.
        assert_eq!(
            at("HEAD", "/acme/tiny-llm/resolve/main/model.safetensors").as_deref(),
            Some("allow")
        );
        assert_eq!(
            at("POST", "/api/models/acme/tiny-llm/paths-info/main").as_deref(),
            Some("allow")
        );

        assert_eq!(
            at("GET", "/api/models/acme/tiny-llm/xet-write-token/main").as_deref(),
            Some("deny"),
            "a token that uploads is a write, whatever the verb"
        );
        assert_eq!(at("POST", "/api/models/acme/tiny-llm/commit/main"), None);
        assert_eq!(at("POST", "/api/repos/create"), None);
        assert_eq!(at("DELETE", "/api/repos/delete"), None);
        assert_eq!(at("POST", "/api/jobs/acme"), None);
    }

    /// `write` commits freely and still asks before what bills or what cannot
    /// be taken back.
    #[test]
    fn huggingface_write_still_asks_before_compute_and_exposure() {
        let at = |method: &str, path: &str| decides("huggingface", "write", method, path);
        for (method, path) in [
            ("POST", "/api/models/acme/tiny-llm/commit/main"),
            ("POST", "/api/models/acme/tiny-llm/preupload/main"),
            ("POST", "/api/repos/create"),
            ("POST", "/api/models/acme/tiny-llm/discussions"),
            ("GET", "/api/models/acme/tiny-llm/xet-write-token/main"),
            // Reading a Job back is not running one.
            ("GET", "/api/jobs/acme"),
        ] {
            assert_eq!(
                at(method, path).as_deref(),
                Some("allow"),
                "{method} {path}"
            );
        }
        for (method, path) in [
            ("POST", "/api/jobs/acme"),
            ("POST", "/api/spaces/acme/demo/hardware"),
            ("POST", "/api/spaces/acme/demo/sleeptime"),
            ("DELETE", "/api/repos/delete"),
            ("POST", "/api/repos/move"),
            ("PUT", "/api/models/acme/tiny-llm/settings"),
            ("POST", "/api/spaces/acme/demo/secrets"),
        ] {
            assert_eq!(at(method, path).as_deref(), Some("ask"), "{method} {path}");
        }

        let ask = |method: &str, path: &str| decides("huggingface", "ask-writes", method, path);
        assert_eq!(
            ask("GET", "/acme/tiny-llm/resolve/main/config.json").as_deref(),
            Some("allow")
        );
        assert_eq!(
            ask("GET", "/api/models/acme/tiny-llm/xet-write-token/main").as_deref(),
            Some("ask")
        );
        assert_eq!(
            ask("POST", "/api/models/acme/tiny-llm/commit/main").as_deref(),
            Some("ask")
        );
        assert_eq!(ask("DELETE", "/api/repos/delete").as_deref(), Some("deny"));
    }

    /// The router bills per call and its model list is public, so the default
    /// level is the one chat endpoint and nothing is probed.
    #[test]
    fn huggingface_inference_chats_by_default_and_probes_nothing() {
        let router = get("huggingface-inference").unwrap();
        assert_eq!(router.endpoint(), "https://router.huggingface.co");
        assert_eq!(router.default_access().name, "inference");
        // `/v1/models` answers without a token, so it would pass a bad one.
        assert_eq!(router.probe, None);
        let at = |level: &str, method: &str, path: &str| {
            decides("huggingface-inference", level, method, path)
        };
        assert_eq!(
            at("inference", "POST", "/v1/chat/completions").as_deref(),
            Some("allow")
        );
        assert_eq!(
            at("inference", "GET", "/v1/models").as_deref(),
            Some("allow")
        );
        // The per-provider routes are where the per-asset bills are.
        assert_eq!(at("inference", "POST", "/fal-ai/fal-ai/flux/dev"), None);
        assert_eq!(
            at(
                "inference",
                "POST",
                "/hf-inference/models/acme/embedder/pipeline/feature-extraction"
            ),
            None
        );
        assert_eq!(
            at("all", "POST", "/fal-ai/fal-ai/flux/dev").as_deref(),
            Some("allow")
        );
    }

    /// Lookups pass, and what spends the account's compute credits asks at
    /// every level.
    #[test]
    fn the_huggingface_mcp_levels_hold_back_jobs_and_sandboxes() {
        let mcp = get("huggingface-mcp").unwrap();
        assert!(matches!(mcp.service, Service::McpHttp { .. }));
        let tool = |level: &str, name: &str| {
            let level = mcp.find_access(level).unwrap();
            level
                .rules
                .iter()
                .find(|rule| {
                    rule.paths
                        .iter()
                        .any(|pattern| crate::acl::plain_glob(pattern).unwrap().is_match(name))
                })
                .map(|rule| rule.action.clone())
        };
        for name in [
            "hf_fs",
            "hf_whoami",
            "hub_repo_search",
            "hub_repo_details",
            "hf_doc_search",
            "hf_docs_read",
            "hf_jobs_list",
            "hf_job_get",
        ] {
            assert_eq!(tool("read", name).as_deref(), Some("allow"), "{name}");
            assert_eq!(tool("write", name).as_deref(), Some("allow"), "{name}");
        }
        for name in [
            "hf_jobs",
            "hf_job_run",
            "sandbox_create",
            "gr1_flux1_schnell_infer",
        ] {
            assert_eq!(tool("read", name).as_deref(), Some("ask"), "{name}");
        }
        for name in ["hf_jobs", "hf_job_run", "sandbox_create"] {
            assert_eq!(tool("write", name).as_deref(), Some("ask"), "{name}");
        }
        assert_eq!(tool("write", "hf_repo_create").as_deref(), Some("allow"));
        assert_eq!(
            tool("write", "gr1_flux1_schnell_infer").as_deref(),
            Some("allow")
        );
    }

    /// balenaCloud and openBalena are one API at two hosts: a bearer key, the
    /// probe that answers for a key rather than only a session, and the same
    /// rules — and openBalena's host, being anything, claims no other upstream.
    #[test]
    fn balena_and_openbalena_are_one_api_with_a_bearer_key() {
        let cloud = get("balena").unwrap();
        let open = get("openbalena").unwrap();
        for profile in [&cloud, &open] {
            match build_auth(&profile.service, "env:BALENA_TOKEN", &BTreeMap::new(), &[]).unwrap() {
                AuthSpec::Bearer { secret } => assert_eq!(secret, "env:BALENA_TOKEN"),
                other => panic!("`{}` takes a bearer key, got {other:?}", profile.id),
            }
            assert_eq!(profile.probe.as_deref(), Some("/actor/v1/whoami"));
            assert_eq!(profile.default_access().name, "read");
        }
        assert_eq!(cloud.endpoint(), "https://api.balena-cloud.com");
        assert_eq!(open.endpoint(), "{scheme}://{host}");
        let levels = |p: &Profile| {
            p.access
                .iter()
                .map(|l| (l.name.clone(), format!("{:?}", l.rules)))
                .collect::<Vec<_>>()
        };
        assert_eq!(levels(&open), levels(&cloud));
        assert!(resolve_vars(&open, &[]).is_err(), "openBalena needs a host");
        assert_eq!(
            probe_for("https://api.balena-cloud.com").as_deref(),
            Some("/actor/v1/whoami")
        );
        assert_eq!(probe_for("https://api.balena.example.com"), None);
    }

    /// `read` is every GET but the three that hand back a credential, and the
    /// two supervisor POSTs that only look.
    #[test]
    fn balena_read_reads_and_mints_nothing() {
        let at = |method: &str, path: &str| decides("balena", "read", method, path);
        for path in [
            "/actor/v1/whoami",
            "/v7/application",
            "/v7/device",
            "/v7/device(123)",
            "/v7/device(@id)",
            "/v7/release",
            "/v7/device_environment_variable",
            "/device/v2/0123456789abcdef/logs",
            "/device-types/v1",
        ] {
            assert_eq!(at("GET", path).as_deref(), Some("allow"), "GET {path}");
        }
        for path in [
            "/supervisor/ping",
            "/supervisor/v1/device",
            "/supervisor/v1/healthy",
        ] {
            assert_eq!(at("POST", path).as_deref(), Some("allow"), "POST {path}");
        }
        for (method, path) in [
            ("GET", "/user/v1/refresh-token"),
            ("GET", "/auth/v1/token"),
            ("GET", "/download-config"),
            ("POST", "/download-config"),
            ("POST", "/api-key/user/full"),
            ("POST", "/api-key/v2"),
            ("POST", "/api-key/application/42/provisioning"),
            ("POST", "/api-key/device/7/device-key"),
            ("POST", "/application/42/generate-api-key"),
            ("POST", "/login_"),
        ] {
            assert_eq!(
                at(method, path).as_deref(),
                Some("deny"),
                "{method} {path} hands back a credential"
            );
        }
        assert_eq!(at("POST", "/supervisor/v1/reboot"), None);
        assert_eq!(at("PATCH", "/v7/device(123)"), None);
        assert_eq!(at("DELETE", "/v7/device(123)"), None);
    }

    /// `operate` is the person on call: they may kick a device, not lose one.
    #[test]
    fn balena_operate_reboots_and_asks_before_a_shutdown() {
        let at = |method: &str, path: &str| decides("balena", "operate", method, path);
        for path in [
            "/supervisor/v1/blink",
            "/supervisor/v1/restart",
            "/supervisor/v1/reboot",
            "/supervisor/v1/update",
            "/supervisor/v2/applications/42/restart-service",
            "/supervisor/v2/applications/42/start-service",
        ] {
            assert_eq!(at("POST", path).as_deref(), Some("allow"), "POST {path}");
        }
        for (method, path) in [
            ("POST", "/supervisor/v1/shutdown"),
            ("POST", "/supervisor/v1/purge"),
            ("POST", "/supervisor/v2/applications/42/stop-service"),
            ("POST", "/supervisor/v1/device/host-config"),
            ("POST", "/supervisor/v1/regenerate-api-key"),
            // A whole fleet at once, on balenaCloud.
            ("POST", "/application/42/restart"),
            ("PATCH", "/v7/device(123)"),
            ("POST", "/v7/device_environment_variable"),
        ] {
            assert_eq!(at(method, path).as_deref(), Some("ask"), "{method} {path}");
        }
        assert_eq!(at("DELETE", "/v7/device(123)").as_deref(), Some("deny"));
        assert_eq!(at("GET", "/user/v1/refresh-token").as_deref(), Some("deny"));
    }

    /// `write` changes the fleet freely and still asks before what cannot be
    /// taken back, what lets someone else in, and a key of the agent's own.
    #[test]
    fn balena_write_still_asks_before_loss_and_access() {
        let at = |method: &str, path: &str| decides("balena", "write", method, path);
        for (method, path) in [
            ("PATCH", "/v7/device(123)"),
            ("POST", "/v7/application"),
            ("POST", "/v7/device_environment_variable"),
            ("DELETE", "/v7/device_environment_variable(9)"),
            ("DELETE", "/v7/device_tag(9)"),
            ("POST", "/supervisor/v1/reboot"),
            ("GET", "/v7/api_key"),
        ] {
            assert_eq!(
                at(method, path).as_deref(),
                Some("allow"),
                "{method} {path}"
            );
        }
        for (method, path) in [
            ("POST", "/api-key/user/full"),
            ("GET", "/download-config"),
            ("POST", "/supervisor/v1/shutdown"),
            ("POST", "/supervisor/v1/purge"),
            ("DELETE", "/v7/application(42)"),
            ("DELETE", "/v7/device"),
            ("DELETE", "/v7/release(5)"),
            ("DELETE", "/v7/organization(1)"),
            ("POST", "/v7/organization_membership"),
            ("POST", "/v7/invitee__is_invited_to__application"),
            ("POST", "/v7/user__has__public_key"),
            ("PATCH", "/v7/api_key(3)"),
        ] {
            assert_eq!(at(method, path).as_deref(), Some("ask"), "{method} {path}");
        }

        let ask = |method: &str, path: &str| decides("balena", "ask-writes", method, path);
        assert_eq!(ask("GET", "/v7/device").as_deref(), Some("allow"));
        assert_eq!(ask("GET", "/auth/v1/token").as_deref(), Some("ask"));
        assert_eq!(ask("POST", "/supervisor/v1/reboot").as_deref(), Some("ask"));
        assert_eq!(ask("DELETE", "/v7/device(123)").as_deref(), Some("deny"));
    }
}
