//! The access-control engine.
//!
//! One ordered rule list covers both surfaces the proxy fronts. An HTTP call is
//! `(agent, http, upstream, "POST", "/v1/messages")`; an MCP call is
//! `(agent, mcp, server, "tools/call", "create_issue")`. First match wins, and
//! anything that matches nothing falls through to the default — which is `deny`.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use globset::{Glob, GlobMatcher};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::config::{AclRuleConfig, Action, Config};
use crate::schedule::Schedule;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Http,
    Mcp,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Http => "http",
            Kind::Mcp => "mcp",
        }
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One thing an agent is trying to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRequest {
    pub agent: String,
    pub kind: Kind,
    pub target: String,
    /// HTTP verb, or JSON-RPC method.
    pub method: String,
    /// URL path, or MCP tool / resource name.
    pub path: String,
}

impl AccessRequest {
    pub fn http(agent: &str, upstream: &str, method: &str, path: &str) -> Self {
        AccessRequest {
            agent: agent.to_string(),
            kind: Kind::Http,
            target: upstream.to_string(),
            method: method.to_uppercase(),
            path: path.to_string(),
        }
    }

    pub fn mcp(agent: &str, server: &str, method: &str, name: &str) -> Self {
        AccessRequest {
            agent: agent.to_string(),
            kind: Kind::Mcp,
            target: server.to_string(),
            method: method.to_string(),
            path: name.to_string(),
        }
    }

    /// One line a human can judge in the TUI without reading the config.
    pub fn summary(&self) -> String {
        match self.kind {
            Kind::Http => format!("{} {} {}", self.target, self.method, self.path),
            Kind::Mcp if self.path.is_empty() => format!("{} {}", self.target, self.method),
            Kind::Mcp => format!("{} {} → {}", self.target, self.method, self.path),
        }
    }

    /// Key under which a "remember for this session" decision is cached.
    pub fn session_key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.agent, self.kind, self.target, self.method, self.path
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    /// Which rule decided, for the audit log. `None` means the default applied.
    pub rule: Option<String>,
    /// Where that rule sits in the file. First match wins, so a rule written to
    /// override this decision has to land *before* this position — which is the
    /// one thing the label alone cannot say.
    pub index: Option<usize>,
    /// A rule earlier in the file that matched this request in every respect
    /// but the clock: its `schedule` was closed. The difference between "no
    /// rule lets you do this" and "a rule does, at 03:00" is the whole of what
    /// an agent refused at 06:00 needs to know, and without this the refusal
    /// names only the `<default>` it fell through to.
    pub outside_window: Option<OutsideWindow>,
}

/// The first scheduled rule a request passed over because its window was shut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutsideWindow {
    pub label: String,
    /// `mon-fri 03:00-05:00 Europe/London`.
    pub schedule: String,
    /// `closed, opens in 3h0m`.
    pub status: String,
}

impl Decision {
    pub fn rule_label(&self) -> &str {
        self.rule.as_deref().unwrap_or("<default>")
    }

    /// What to add to a refusal: empty, or ` — `nightly` applies only
    /// mon-fri 03:00-05:00 Europe/London (closed, opens in 3h0m)`.
    pub fn window_note(&self) -> String {
        match &self.outside_window {
            Some(w) => format!(
                " — `{}` applies only {} ({})",
                w.label, w.schedule, w.status
            ),
            None => String::new(),
        }
    }
}

/// A path pattern, plus whether it is the unconstrained one.
///
/// Some access requests have no path at all — `tools/list` names no tool. An
/// empty path is "not applicable" rather than an empty string to glob against,
/// so it is accepted only by a rule that places no constraint on the path.
pub(crate) struct PathPattern {
    matcher: GlobMatcher,
    unconstrained: bool,
}

/// Whether a list of path patterns covers one path, with the empty-path rule.
///
/// Shared with workload scopes so a scope narrows a request the same way a rule
/// matches one: two spellings of "does this pattern cover this path" that could
/// drift apart is exactly the bug an IAP cannot afford.
pub(crate) fn path_matches(patterns: &[PathPattern], path: &str) -> bool {
    if path.is_empty() {
        return patterns.iter().any(|p| p.unconstrained);
    }
    patterns.iter().any(|p| p.matcher.is_match(path))
}

struct CompiledRule {
    label: String,
    agent: GlobMatcher,
    kind: Option<Kind>,
    target: GlobMatcher,
    methods: Vec<GlobMatcher>,
    paths: Vec<PathPattern>,
    action: Action,
    /// When this rule stops applying, if it does. Checked against the clock
    /// rather than swept by a timer, so a grant that ran out while the proxy
    /// was stopped is already over when it comes back.
    expires: Option<DateTime<Utc>>,
    /// When, each week, it applies at all. The same clock reading as
    /// `expires`, for the same reason.
    schedule: Option<Schedule>,
}

/// How one rule stands against one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Match {
    Yes,
    No,
    /// It would have matched, but its window is shut.
    OutsideWindow,
}

impl CompiledRule {
    fn matches(&self, request: &AccessRequest, now: Option<DateTime<Utc>>) -> Match {
        // Checked first and cheaply: an expired rule is not a rule, and the
        // glob work below is wasted on it.
        if let (Some(expires), Some(now)) = (self.expires, now) {
            if now >= expires {
                return Match::No;
            }
        }
        if let Some(kind) = self.kind {
            if kind != request.kind {
                return Match::No;
            }
        }
        let covers = self.agent.is_match(&request.agent)
            && self.target.is_match(&request.target)
            && self.methods.iter().any(|m| m.is_match(&request.method))
            && self.matches_path(&request.path);
        if !covers {
            return Match::No;
        }
        // After the globs rather than before them, unlike expiry: a shut
        // window is worth reporting only about a rule that otherwise covered
        // the request.
        match (&self.schedule, now) {
            (Some(schedule), Some(now)) if !schedule.contains(now) => Match::OutsideWindow,
            _ => Match::Yes,
        }
    }

    fn matches_path(&self, path: &str) -> bool {
        path_matches(&self.paths, path)
    }
}

/// The rule list as one unit, so a reload swaps the rules and the default
/// together. Two locks would let a request be weighed against the new rules and
/// the old default, which is a policy that was never written down anywhere.
struct Compiled {
    rules: Vec<CompiledRule>,
    default: Action,
    /// Whether any rule has a deadline or a schedule at all. When none does —
    /// the ordinary case — evaluating a request never has to ask what time it
    /// is.
    any_timed: bool,
    /// Upstreams that take only GET, HEAD and OPTIONS. In `Compiled` so a
    /// reload swaps them with the rules they override.
    read_only_upstreams: HashSet<String>,
}

/// A rule list that has compiled, waiting to be put in charge.
pub struct Prepared(Compiled);

/// What the audit log and a refusal call the lockdown, where they would
/// otherwise name the rule that decided. Not a rule: it is in no file, it has
/// no position, and nothing can be written in front of it.
pub const LOCKDOWN: &str = "<lockdown>";

/// What a refusal names when an upstream marked `read_only` was asked to
/// write. Like the lockdown, it is not a rule and sits in front of all of them.
pub const READ_ONLY: &str = "<read-only>";

/// The methods a `read_only` upstream still answers.
pub const READ_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

/// The compiled rule list, behind a lock so the console can replace it.
///
/// Every read is a whole decision taken under one guard: the point of an ACL is
/// that a request is weighed against one policy, not against the first half of
/// one and the second half of another.
pub struct Acl {
    compiled: RwLock<Compiled>,
    /// Block everything, whatever the file says.
    ///
    /// Deliberately outside `Compiled`, which is what a reload swaps: the
    /// state this is for is "something is wrong and I want it to stop", and a
    /// kill switch that a reload — or the agent's own `acl add`, or a
    /// config-management tool rewriting the file a minute later — could lift
    /// without anybody deciding to is not one. Nothing turns it off but the
    /// operator, and it does not outlive the process, so the file stays the
    /// record of what the policy actually is.
    lockdown: AtomicBool,
}

impl Acl {
    pub fn compile(config: &Config) -> Result<Self> {
        Ok(Acl {
            compiled: RwLock::new(compile_all(config)?),
            lockdown: AtomicBool::new(false),
        })
    }

    /// Compile a config's rules without installing them.
    ///
    /// The half of a reload that can fail, separated from the half that cannot,
    /// so a caller swapping several things at once can find out that all of
    /// them compile before any of them is live. A proxy running half of one
    /// policy and half of another is running a policy nobody wrote.
    pub fn prepare(config: &Config) -> Result<Prepared> {
        Ok(Prepared(compile_all(config)?))
    }

    /// Put prepared rules in charge. Infallible, and the whole list at once.
    pub fn install(&self, prepared: Prepared) {
        *self.compiled.write() = prepared.0;
    }

    /// Prepare and install in one go, for callers with nothing else to swap.
    pub fn reload(&self, config: &Config) -> Result<()> {
        self.install(Acl::prepare(config)?);
        Ok(())
    }

    /// Block everything, or stop blocking everything.
    ///
    /// Takes effect on the next request and needs no file edit, which is the
    /// point: the moment an operator wants everything to stop is not the
    /// moment to be editing TOML and waiting for a watcher to notice.
    pub fn set_lockdown(&self, on: bool) {
        self.lockdown.store(on, Ordering::SeqCst);
    }

    pub fn locked_down(&self) -> bool {
        self.lockdown.load(Ordering::SeqCst)
    }

    pub fn evaluate(&self, request: &AccessRequest) -> Decision {
        // Before the rule list, and before the lock: under lockdown there is
        // no rule that can decide, including an `allow` sitting at the top of
        // the file and including the default. "Block everything" that a rule
        // could get in front of would be a promise this could not keep.
        if self.locked_down() {
            return Decision {
                action: Action::Deny,
                rule: Some(LOCKDOWN.to_string()),
                index: None,
                outside_window: None,
            };
        }
        let compiled = self.compiled.read();
        if request.kind == Kind::Http
            && compiled.read_only_upstreams.contains(&request.target)
            && !READ_METHODS
                .iter()
                .any(|method| request.method.eq_ignore_ascii_case(method))
        {
            return Decision {
                action: Action::Deny,
                rule: Some(READ_ONLY.to_string()),
                index: None,
                outside_window: None,
            };
        }
        // One clock reading for the whole rule list, so two rules in the same
        // decision cannot disagree about whether the deadline between them has
        // passed. Skipped entirely when nothing in the file is timed.
        let now = compiled.any_timed.then(Utc::now);
        let mut outside_window = None;
        for (index, rule) in compiled.rules.iter().enumerate() {
            match rule.matches(request, now) {
                Match::Yes => {
                    return Decision {
                        action: rule.action,
                        rule: Some(rule.label.clone()),
                        index: Some(index),
                        outside_window,
                    }
                }
                Match::OutsideWindow if outside_window.is_none() => {
                    if let (Some(schedule), Some(now)) = (&rule.schedule, now) {
                        outside_window = Some(OutsideWindow {
                            label: rule.label.clone(),
                            schedule: schedule.to_string(),
                            status: schedule.status(now),
                        });
                    }
                }
                Match::OutsideWindow | Match::No => {}
            }
        }
        Decision {
            action: compiled.default,
            rule: None,
            index: None,
            outside_window,
        }
    }

    pub fn rule_count(&self) -> usize {
        self.compiled.read().rules.len()
    }

    /// Rules whose deadline has passed. They are still in the file and still
    /// listed — a grant that ran out is a thing to have a record of — but they
    /// match nothing, and a count of them is what tells an operator why a call
    /// that worked this morning is being asked about again.
    pub fn expired_count(&self) -> usize {
        let compiled = self.compiled.read();
        if !compiled.any_timed {
            return 0;
        }
        let now = Utc::now();
        compiled
            .rules
            .iter()
            .filter(|rule| rule.expires.is_some_and(|at| now >= at))
            .count()
    }

    /// How many rules could ever apply to a target. Used to catch a config that
    /// grants an agent an upstream the policy never mentions, which leaves every
    /// call to it to the default.
    pub fn rules_mentioning(&self, target: &str) -> usize {
        self.compiled
            .read()
            .rules
            .iter()
            .filter(|rule| rule.target.is_match(target))
            .count()
    }

    /// Positions of the rules whose agent glob matches, in file order — which is
    /// match order, and therefore the policy. Used by `agent-iap list --agent` to
    /// show one agent's slice of the rule list without renumbering it.
    pub fn rule_indices_for_agent(&self, agent: &str) -> Vec<usize> {
        self.compiled
            .read()
            .rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| rule.agent.is_match(agent))
            .map(|(index, _)| index)
            .collect()
    }

    /// How many rules could ever apply to this agent against this target.
    ///
    /// Zero is the answer worth seeing: a target an agent is allowed to address
    /// but that no rule ever names falls through to the default on every call —
    /// refused under `deny`, held for a human under `ask`.
    pub fn rules_for(&self, agent: &str, kind: Kind, target: &str) -> usize {
        self.compiled
            .read()
            .rules
            .iter()
            .filter(|rule| {
                rule.kind.is_none_or(|k| k == kind)
                    && rule.agent.is_match(agent)
                    && rule.target.is_match(target)
            })
            .count()
    }

    /// What an unmatched request falls through to. The *file's* answer, even
    /// under lockdown: this is what `list` and the console's header report,
    /// and a policy that reads `deny` because a kill switch is on hides the
    /// `allow` that is still written down and comes back when it is lifted.
    pub fn default_action(&self) -> Action {
        self.compiled.read().default
    }

    /// Can this policy ever stop a request on a human? A proxy running without
    /// the console loses nothing if it cannot, and silently denies if it can.
    pub fn can_ask(&self) -> bool {
        if self.locked_down() {
            return false;
        }
        let compiled = self.compiled.read();
        compiled.default == Action::Ask
            || compiled.rules.iter().any(|rule| rule.action == Action::Ask)
    }
}

fn compile_all(config: &Config) -> Result<Compiled> {
    let mut rules = Vec::with_capacity(config.acl.len());
    for (index, rule) in config.acl.iter().enumerate() {
        rules.push(compile_rule(index, rule)?);
    }
    let any_timed = rules
        .iter()
        .any(|rule| rule.expires.is_some() || rule.schedule.is_some());
    Ok(Compiled {
        rules,
        default: config.acl_default.action,
        any_timed,
        read_only_upstreams: config
            .upstreams
            .iter()
            .filter(|upstream| upstream.read_only)
            .map(|upstream| upstream.name.clone())
            .collect(),
    })
}

fn compile_rule(index: usize, rule: &AclRuleConfig) -> Result<CompiledRule> {
    let label = rule.name.clone().unwrap_or_else(|| format!("acl[{index}]"));

    let kind = match rule.kind.as_str() {
        "http" => Some(Kind::Http),
        "mcp" => Some(Kind::Mcp),
        _ => None,
    };

    Ok(CompiledRule {
        agent: plain_glob(&rule.agent).with_context(|| format!("{label}: agent"))?,
        kind,
        target: plain_glob(&rule.target).with_context(|| format!("{label}: target"))?,
        methods: rule
            .methods
            .iter()
            .map(|m| method_glob(m))
            .collect::<Result<_>>()
            .with_context(|| format!("{label}: methods"))?,
        paths: rule
            .paths
            .iter()
            .map(|p| path_glob(p))
            .collect::<Result<_>>()
            .with_context(|| format!("{label}: paths"))?,
        action: rule.action,
        expires: rule.expires,
        schedule: rule.schedule.clone(),
        label,
    })
}

/// Does this spelling match names that are not in the policy file yet?
///
/// The question every `allow` rule has to answer about its `target`. A rule
/// that names `github` is a decision about GitHub; a rule whose target is `*`,
/// or `google-*`, is a decision about every service this proxy will ever front
/// — including the one enrolled tomorrow, which nobody will be asked about
/// because a rule written before it existed already says yes.
///
/// One implementation, because three surfaces ask it: `acl add` refuses to
/// write one unasked, `check` names the ones already in the file, and
/// `upstream add` says so at the moment the new service walks into one.
pub fn is_pattern(spec: &str) -> bool {
    spec.contains(['*', '?', '[', '{'])
}

/// `*` matches anything, including `/`. Used for names and for JSON-RPC methods,
/// which contain a separator of their own (`tools/call`).
pub(crate) fn plain_glob(pattern: &str) -> Result<GlobMatcher> {
    Ok(Glob::new(pattern)
        .with_context(|| format!("invalid pattern `{pattern}`"))?
        .compile_matcher())
}

/// HTTP verbs are conventionally upper-case and JSON-RPC methods lower-case, and
/// a JSON-RPC method carries its own separator (`tools/call`), so `*` spans `/`.
pub(crate) fn method_glob(pattern: &str) -> Result<GlobMatcher> {
    Ok(globset::GlobBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .with_context(|| format!("invalid method pattern `{pattern}`"))?
        .compile_matcher())
}

/// `*` stops at `/`, `**` crosses it — the behaviour people expect from URL paths.
pub(crate) fn path_glob(pattern: &str) -> Result<PathPattern> {
    Ok(PathPattern {
        matcher: globset::GlobBuilder::new(pattern)
            .literal_separator(true)
            .build()
            .with_context(|| format!("invalid path pattern `{pattern}`"))?
            .compile_matcher(),
        unconstrained: matches!(pattern, "*" | "**" | "/**"),
    })
}

#[cfg(test)]
mod tests {
    #![allow(non_snake_case)]
    use super::*;
    use crate::config::AclDefault;
    use chrono::Utc;

    fn config_from(toml_text: &str) -> Config {
        let config: Config = toml::from_str(toml_text).unwrap();
        config
    }

    fn acl(toml_text: &str) -> Acl {
        Acl::compile(&config_from(toml_text)).unwrap()
    }

    #[test]
    fn empty_acl_denies_everything() {
        let acl = acl("");
        let decision = acl.evaluate(&AccessRequest::http("a", "u", "GET", "/x"));
        assert_eq!(decision.action, Action::Deny);
        assert_eq!(decision.rule_label(), "<default>");
    }

    #[test]
    fn first_matching_rule_wins() {
        let acl = acl(r#"
[[acl]]
name = "block-writes"
target = "gh"
methods = ["POST", "DELETE"]
action = "deny"

[[acl]]
name = "allow-gh"
target = "gh"
action = "allow"
"#);
        assert_eq!(
            acl.evaluate(&AccessRequest::http("a", "gh", "DELETE", "/repos/x"))
                .rule_label(),
            "block-writes"
        );
        let read = acl.evaluate(&AccessRequest::http("a", "gh", "GET", "/repos/x"));
        assert_eq!(read.action, Action::Allow);
        assert_eq!(read.rule_label(), "allow-gh");
    }

    #[test]
    fn single_star_does_not_cross_a_path_separator() {
        let acl = acl(r#"
[[acl]]
target = "gh"
paths = ["/repos/*"]
action = "allow"
"#);
        assert_eq!(
            acl.evaluate(&AccessRequest::http("a", "gh", "GET", "/repos/one"))
                .action,
            Action::Allow
        );
        assert_eq!(
            acl.evaluate(&AccessRequest::http("a", "gh", "GET", "/repos/one/issues"))
                .action,
            Action::Deny,
            "`/repos/*` must not silently grant everything below /repos"
        );
    }

    #[test]
    fn double_star_crosses_separators() {
        let acl = acl(r#"
[[acl]]
target = "gh"
paths = ["/repos/**"]
action = "allow"
"#);
        assert_eq!(
            acl.evaluate(&AccessRequest::http("a", "gh", "GET", "/repos/one/issues"))
                .action,
            Action::Allow
        );
    }

    #[test]
    fn kind_separates_http_from_mcp() {
        let acl = acl(r#"
[[acl]]
kind = "mcp"
target = "gh"
methods = ["tools/call"]
paths = ["get_*"]
action = "allow"

[[acl]]
kind = "mcp"
target = "gh"
methods = ["tools/list", "initialize", "notifications/*"]
action = "allow"
"#);
        assert_eq!(
            acl.evaluate(&AccessRequest::mcp("a", "gh", "tools/call", "get_issue"))
                .action,
            Action::Allow
        );
        assert_eq!(
            acl.evaluate(&AccessRequest::mcp("a", "gh", "tools/call", "delete_repo"))
                .action,
            Action::Deny
        );
        assert_eq!(
            acl.evaluate(&AccessRequest::mcp(
                "a",
                "gh",
                "notifications/initialized",
                ""
            ))
            .action,
            Action::Allow,
            "a slash inside a JSON-RPC method must still be globbable"
        );
        assert_eq!(
            acl.evaluate(&AccessRequest::http("a", "gh", "TOOLS/CALL", "get_issue"))
                .action,
            Action::Deny,
            "an mcp rule must never apply to an http request"
        );
    }

    #[test]
    fn a_call_with_no_path_needs_a_rule_that_does_not_constrain_the_path() {
        let acl = acl(r#"
[[acl]]
name = "named-tools"
kind = "mcp"
paths = ["get_*"]
action = "allow"

[[acl]]
name = "handshake"
kind = "mcp"
methods = ["initialize"]
action = "allow"
"#);
        // `tools/list` names no tool, so the path-constrained rule must not apply.
        assert_eq!(
            acl.evaluate(&AccessRequest::mcp("a", "gh", "tools/list", ""))
                .action,
            Action::Deny
        );
        let handshake = acl.evaluate(&AccessRequest::mcp("a", "gh", "initialize", ""));
        assert_eq!(handshake.action, Action::Allow);
        assert_eq!(handshake.rule_label(), "handshake");
    }

    #[test]
    fn methods_match_case_insensitively() {
        let acl = acl(r#"
[[acl]]
methods = ["get"]
action = "allow"
"#);
        assert_eq!(
            acl.evaluate(&AccessRequest::http("a", "u", "GET", "/x"))
                .action,
            Action::Allow
        );
    }

    #[test]
    fn ask_is_a_first_class_action() {
        let acl = acl(r#"
[[acl]]
name = "confirm-writes"
methods = ["POST"]
action = "ask"
"#);
        let decision = acl.evaluate(&AccessRequest::http("a", "u", "POST", "/x"));
        assert_eq!(decision.action, Action::Ask);
        assert_eq!(decision.rule_label(), "confirm-writes");
    }

    #[test]
    fn default_action_is_configurable_but_deny_out_of_the_box() {
        let mut config = config_from("");
        assert_eq!(
            Acl::compile(&config).unwrap().default_action(),
            Action::Deny
        );
        config.acl_default = AclDefault {
            action: Action::Ask,
        };
        assert_eq!(Acl::compile(&config).unwrap().default_action(), Action::Ask);
    }

    #[test]
    fn a_rule_stops_deciding_once_its_deadline_has_passed() {
        // The grant an operator can hand out without having to remember to
        // take it back. Past the deadline the request falls through to
        // whatever is behind it — here, the `ask` the grant was written over.
        let past = (Utc::now() - chrono::TimeDelta::try_minutes(1).unwrap())
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let future = (Utc::now() + chrono::TimeDelta::try_hours(1).unwrap())
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        let acl = acl(&format!(
            r#"
[[acl]]
name = "ran-out"
target = "gh"
action = "allow"
expires = "{past}"

[[acl]]
name = "still-good"
target = "anthropic"
action = "allow"
expires = "{future}"

[[acl]]
name = "writes-need-a-human"
target = "gh"
action = "ask"
"#
        ));

        let spent = acl.evaluate(&AccessRequest::http("a", "gh", "POST", "/x"));
        assert_eq!(spent.action, Action::Ask);
        assert_eq!(
            spent.rule_label(),
            "writes-need-a-human",
            "an expired rule must not decide, and must not shadow the one behind it"
        );

        let live = acl.evaluate(&AccessRequest::http("a", "anthropic", "POST", "/x"));
        assert_eq!(live.action, Action::Allow);
        assert_eq!(live.rule_label(), "still-good");

        assert_eq!(
            acl.expired_count(),
            1,
            "and it is still in the file, counted"
        );
    }

    /// `HH:00-HH:00` around the current UTC hour: `from` hours away, `len` long.
    fn window_from_now(from: i64, len: i64) -> String {
        use chrono::Timelike;
        let hour = |offset: i64| (Utc::now().hour() as i64 + offset).rem_euclid(24);
        format!("{:02}:00-{:02}:00", hour(from), hour(from + len))
    }

    #[test]
    fn a_rule_outside_its_window_falls_through_and_the_decision_says_why() {
        // The schedule twin of the deadline test above. Wide margins either
        // side of the current hour, so a run at 59 minutes past is not flaky.
        let open = window_from_now(-1, 3);
        let shut = window_from_now(4, 2);
        let acl = acl(&format!(
            r#"
[[acl]]
name = "nightly-backup"
target = "s3"
action = "allow"
schedule = {{ hours = ["{shut}"], tz = "UTC" }}

[[acl]]
name = "business-hours"
target = "warehouse"
action = "allow"
schedule = {{ hours = ["{open}"], tz = "UTC" }}

[[acl]]
name = "writes-need-a-human"
target = "s3"
action = "ask"
"#
        ));

        let shut_out = acl.evaluate(&AccessRequest::http("a", "s3", "PUT", "/bucket/key"));
        assert_eq!(shut_out.action, Action::Ask);
        assert_eq!(
            shut_out.rule_label(),
            "writes-need-a-human",
            "a closed window must not decide, and must not shadow the rule behind it"
        );
        let note = shut_out.window_note();
        assert!(
            note.contains("`nightly-backup` applies only") && note.contains(&shut),
            "the refusal has to say a rule would allow this at another hour: {note}"
        );
        assert!(note.contains("closed, opens in"), "{note}");

        let let_in = acl.evaluate(&AccessRequest::http("a", "warehouse", "GET", "/x"));
        assert_eq!(let_in.action, Action::Allow);
        assert_eq!(let_in.rule_label(), "business-hours");
        assert_eq!(let_in.outside_window, None);

        // A request the scheduled rule would not have covered anyway gets no
        // note: blaming the clock for a path the rule never named is the kind
        // of wrong cause this repo exists to avoid.
        let unrelated = acl.evaluate(&AccessRequest::http("a", "elsewhere", "GET", "/x"));
        assert_eq!(unrelated.outside_window, None);
    }

    #[test]
    fn a_policy_with_no_deadlines_never_asks_what_time_it_is() {
        // Not a behaviour test — a cost one. Every request reads this list, and
        // a clock reading per decision for a feature nobody used is a tax.
        let acl = acl(r#"
[[acl]]
target = "gh"
action = "allow"
"#);
        assert!(!acl.compiled.read().any_timed);
        assert_eq!(acl.expired_count(), 0);
    }

    const READ_ONLY_POLICY: &str = r#"
[[upstreams]]
name = "gh"
base_url = "https://api.github.com"
read_only = true

[[upstreams]]
name = "linear"
base_url = "https://api.linear.app"

[[acl]]
name = "wide-open"
target = "*"
methods = ["*"]
paths = ["**"]
action = "allow"
"#;

    #[test]
    fn test_evaluate__when_a_read_only_upstream_gets_a_write__should_deny_over_the_allow_rule() {
        let acl = acl(READ_ONLY_POLICY);
        assert_eq!(
            acl.evaluate(&AccessRequest::http("a", "gh", "post", "/repos/x/issues")),
            Decision {
                action: Action::Deny,
                rule: Some("<read-only>".to_string()),
                index: None,
                outside_window: None,
            }
        );
    }

    #[test]
    fn test_evaluate__when_a_read_only_upstream_gets_a_read__should_let_the_rules_decide() {
        let acl = acl(READ_ONLY_POLICY);
        let decisions: Vec<Decision> = ["GET", "HEAD", "OPTIONS"]
            .iter()
            .map(|method| acl.evaluate(&AccessRequest::http("a", "gh", method, "/user")))
            .collect();
        let allowed_by_wide_open = Decision {
            action: Action::Allow,
            rule: Some("wide-open".to_string()),
            index: Some(0),
            outside_window: None,
        };
        assert_eq!(
            decisions,
            vec![
                allowed_by_wide_open.clone(),
                allowed_by_wide_open.clone(),
                allowed_by_wide_open,
            ]
        );
    }

    #[test]
    fn test_evaluate__when_a_writable_upstream_gets_a_write__should_let_the_rules_decide() {
        let acl = acl(READ_ONLY_POLICY);
        assert_eq!(
            acl.evaluate(&AccessRequest::http("a", "linear", "POST", "/graphql")),
            Decision {
                action: Action::Allow,
                rule: Some("wide-open".to_string()),
                index: Some(0),
                outside_window: None,
            }
        );
    }

    #[test]
    fn test_evaluate__when_a_reload_lifts_read_only__should_let_the_rules_decide() {
        let acl = acl(READ_ONLY_POLICY);
        acl.reload(&config_from(
            &READ_ONLY_POLICY.replace("read_only = true", ""),
        ))
        .unwrap();
        assert_eq!(
            acl.evaluate(&AccessRequest::http("a", "gh", "POST", "/repos/x/issues")),
            Decision {
                action: Action::Allow,
                rule: Some("wide-open".to_string()),
                index: Some(0),
                outside_window: None,
            }
        );
    }

    #[test]
    fn lockdown_denies_what_the_file_allows() {
        let acl = acl(r#"
[[acl]]
name = "wide-open"
target = "*"
methods = ["*"]
paths = ["**"]
action = "allow"

[acl_default]
action = "allow"
"#);
        let request = AccessRequest::http("a", "gh", "GET", "/x");
        assert_eq!(acl.evaluate(&request).action, Action::Allow);

        acl.set_lockdown(true);
        let stopped = acl.evaluate(&request);
        assert_eq!(
            stopped.action,
            Action::Deny,
            "an `allow` at the top of the file must not survive a lockdown"
        );
        assert_eq!(stopped.rule_label(), LOCKDOWN);
        assert_eq!(
            stopped.index, None,
            "it is not a rule, so it has no position to write in front of"
        );

        // And the file is still the file: lifting it restores the policy that
        // was written down, rather than whatever the lockdown left behind.
        acl.set_lockdown(false);
        assert_eq!(acl.evaluate(&request).action, Action::Allow);
    }

    #[test]
    fn lockdown_survives_a_reload() {
        // The kill switch is for the minute in which somebody is also editing
        // the file — or in which the watcher picks up an edit made before it.
        // A reload that lifted it would be the one that mattered.
        let acl = acl("");
        acl.set_lockdown(true);
        acl.reload(&config_from(
            r#"
[[acl]]
target = "*"
action = "allow"
"#,
        ))
        .unwrap();
        assert!(acl.locked_down());
        assert_eq!(
            acl.evaluate(&AccessRequest::http("a", "gh", "GET", "/x"))
                .action,
            Action::Deny
        );
    }

    #[test]
    fn nothing_is_asked_under_lockdown() {
        // The console cannot release a request that lockdown has already
        // refused, so a startup that promises `ask` would be promising a
        // prompt that never comes.
        let acl = acl(r#"
[[acl]]
action = "ask"
"#);
        assert!(acl.can_ask());
        acl.set_lockdown(true);
        assert!(!acl.can_ask());
    }

    #[test]
    fn the_file_is_still_reported_under_lockdown() {
        let mut config = config_from("");
        config.acl_default = AclDefault {
            action: Action::Ask,
        };
        let acl = Acl::compile(&config).unwrap();
        acl.set_lockdown(true);
        assert_eq!(
            acl.default_action(),
            Action::Ask,
            "the header must show the policy that comes back, not the switch that is on"
        );
    }

    #[test]
    fn session_key_distinguishes_agents_and_targets() {
        let one = AccessRequest::http("a", "gh", "GET", "/x").session_key();
        let two = AccessRequest::http("b", "gh", "GET", "/x").session_key();
        let three = AccessRequest::http("a", "anthropic", "GET", "/x").session_key();
        assert_ne!(one, two);
        assert_ne!(one, three);
    }
}
