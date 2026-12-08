use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_iap::agent_token;
use agent_iap::audit;
use agent_iap::clipboard;
use agent_iap::config::{Action, Config};
use agent_iap::enroll;
use agent_iap::git;
use agent_iap::identity;
use agent_iap::init::{self, InitOptions, Template};
use agent_iap::list::{Inventory, ListOptions, What};
use agent_iap::mcp;
use agent_iap::paths;
use agent_iap::profiles;
use agent_iap::reload::Watcher;
use agent_iap::secrets::{self, SecretResolver};
use agent_iap::state::AppState;
use agent_iap::stdio;
use agent_iap::store;
use agent_iap::tls::{self, Listener, ServerTls};
use agent_iap::tui::{self, Console};
use agent_iap::verify;

#[derive(Parser)]
#[command(
    name = "agent-iap",
    // The commit and the build date, not just the version: with no tagged
    // release, every install is somebody's own build, and `2026.9.0` cannot
    // tell two of them apart. See `agent_iap::version`.
    version = agent_iap::version(),
    about = "Identity-aware proxy for LLM agents — authenticated, ACL-gated, audited access to APIs and MCP servers without handing over the credential."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args, Clone)]
struct ConfigArg {
    /// Path to the TOML policy file. Defaults to `./iap.toml` when one is
    /// already there, and otherwise to the user config directory —
    /// `~/.config/agent-iap/iap.toml` on Linux and macOS.
    #[arg(
        short,
        long,
        default_value_os_t = paths::default_config_file(),
        env = "IAP_CONFIG",
        global = true
    )]
    config: PathBuf,
}

/// Where a command an agent runs finds the agent's own token. The order is
/// `agent_iap::agent_token`'s: the token, then the file named, then
/// `~/.config/agent-iap/token`.
#[derive(Args, Clone)]
struct TokenArg {
    /// The agent's IAP token.
    #[arg(long, env = "IAP_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// A file holding the agent's IAP token, mode 0600. Read when no token is
    /// given; `~/.config/agent-iap/token` when neither is.
    #[arg(long, value_name = "PATH", env = "IAP_TOKEN_FILE")]
    token_file: Option<PathBuf>,
}

impl TokenArg {
    fn source(&self) -> agent_token::TokenSource {
        agent_token::TokenSource {
            token: self.token.clone(),
            file: self.token_file.clone(),
        }
    }
}

/// The opt-out for the one convenience that touches a secret.
///
/// A token is printed once and has to be pasted somewhere; putting it on the
/// clipboard is the point. But a desktop clipboard is shared with everything
/// else on that desktop and is often kept in a history, so the operator gets a
/// say — per command here, or once and for all with `IAP_NO_CLIPBOARD`.
#[derive(Args, Clone, Copy)]
struct ClipboardArg {
    /// Do not put the minted token on the terminal's clipboard. The
    /// `IAP_NO_CLIPBOARD` environment variable does the same for every command.
    #[arg(long)]
    no_clipboard: bool,
}

impl ClipboardArg {
    fn allowed(self) -> bool {
        !self.no_clipboard
    }
}

#[derive(Subcommand)]
enum Command {
    /// Write a policy file the proxy will start with.
    Init {
        #[command(flatten)]
        config: ConfigArg,
        /// Id of the agent to mint a token for.
        #[arg(long, default_value = init::DEFAULT_AGENT_ID)]
        agent: String,
        /// Credential reference for the starter upstream: `env:NAME`,
        /// `file:/path`, `op://vault/item/field` or `iap://NAME`. Starter
        /// template only.
        #[arg(long, value_name = "REF")]
        secret: Option<String>,
        /// `minimal` is the proxy and nothing else; `starter` adds one agent
        /// and one Anthropic upstream; `full` is the annotated example, with
        /// GitHub, MCP and a service account worked out.
        #[arg(long, value_enum, default_value_t = TemplateArg::Minimal)]
        template: TemplateArg,
        /// Replace an existing file. Mints a new token, retiring the old one.
        #[arg(short, long)]
        force: bool,
        #[command(flatten)]
        clipboard: ClipboardArg,
    },
    /// Run the proxy, with the approval console on a terminal.
    Run {
        #[command(flatten)]
        config: ConfigArg,
        /// Where agents connect: `HOST:PORT`, or a bare port to keep the
        /// interface the config file chose. Overrides `server.listen`.
        #[arg(long, value_name = "ADDR", env = "IAP_LISTEN")]
        listen: Option<String>,
        /// Where the control plane listens, or `off` to disable it. Overrides
        /// `server.admin_listen`.
        #[arg(long, value_name = "ADDR", env = "IAP_ADMIN_LISTEN")]
        admin_listen: Option<String>,
        /// Open the approval console. The default wherever there is a
        /// terminal to draw it on; pass it to insist on one we did not
        /// recognise.
        #[arg(long)]
        tui: bool,
        /// Run without the console: the log on stderr, and an `ask` answered
        /// over the control plane or not at all. The default with no terminal,
        /// so a unit file or a container needs neither this flag nor a TTY.
        #[arg(long, conflicts_with = "tui")]
        no_tui: bool,
        /// Start blocking everything: every request denied, whatever the
        /// policy file says, and no `ask` reaches a human.
        ///
        /// The switch for the minute in which something is going wrong and
        /// the answer is "stop". It writes nothing, so the file stays the
        /// record of what the policy is and lifting it — `L` in the console —
        /// brings that policy straight back. Deliberately not something a
        /// reload can undo: a kill switch a config-management tool could turn
        /// off a minute later is not one. `agent-iap acl reset --deny` is the
        /// other half of this — the same state, written down, for keeps.
        #[arg(long)]
        lockdown: bool,
        /// Do not ring the terminal bell when a request stops on a human.
        /// `approval_bell = false` in the policy file and the `IAP_NO_BELL`
        /// environment variable do the same.
        #[arg(long)]
        no_bell: bool,
    },
    /// Bridge one MCP server for an agent. Requires a running `agent-iap run`.
    Mcp {
        #[command(flatten)]
        config: ConfigArg,
        /// Name of the `[[mcp_servers]]` entry to front.
        #[arg(short, long)]
        server: String,
        #[command(flatten)]
        token: TokenArg,
        /// Control-plane address of the running proxy.
        #[arg(long, env = "IAP_ADMIN_URL")]
        admin_url: Option<String>,
    },
    /// Serve agent-iap's own MCP gateway on stdio for a client that cannot speak
    /// HTTP MCP. Requires a running `agent-iap run`.
    Gateway {
        #[command(flatten)]
        config: ConfigArg,
        #[command(flatten)]
        token: TokenArg,
        /// Data-plane address of the running proxy.
        #[arg(long, env = "IAP_PROXY_URL")]
        proxy_url: Option<String>,
    },
    /// Print the git settings that send `https://github.com/` through the proxy.
    ///
    /// `eval "$(agent-iap git-config)"` and then `git clone
    /// https://github.com/<owner>/<repo>.git` reaches the `github-git` upstream.
    /// The token is in none of the settings: git asks `agent-iap
    /// git-credential` for it, which reads `$IAP_TOKEN` or the token file.
    /// `--global` prints `git config --global` commands instead, for `| sh`.
    GitConfig {
        #[command(flatten)]
        config: ConfigArg,
        /// The upstream enrolled from the `github-git` profile.
        #[arg(long, default_value = "github-git")]
        upstream: String,
        /// Data-plane address of the running proxy. Defaults to `IAP_URL`, and
        /// then to `server.listen` in the policy file.
        #[arg(long, env = "IAP_PROXY_URL")]
        proxy_url: Option<String>,
        /// Print `git config --global` commands rather than variables for this
        /// shell, so every later shell has them. Neither form holds the token.
        #[arg(long)]
        global: bool,
        #[command(flatten)]
        token: TokenArg,
    },
    /// Git's credential helper for the proxy: `get` answers with the agent's
    /// token as the password. `git-config` sets it up; git runs it.
    GitCredential {
        /// The proxy it answers for. Asked about any other host, it answers
        /// nothing.
        #[arg(long, env = "IAP_PROXY_URL")]
        proxy_url: Option<String>,
        #[command(flatten)]
        token: TokenArg,
        /// `get`, `store` or `erase`, as git passes it.
        operation: String,
    },
    /// Print the agent's token as `{"Authorization": "Bearer …"}`, for an MCP
    /// client's header helper (Claude Code's `headersHelper`).
    Headers {
        #[command(flatten)]
        token: TokenArg,
    },
    /// Show every service this proxy exposes: agents, upstreams, MCP servers, ACL.
    List {
        #[command(flatten)]
        config: ConfigArg,
        /// Limit the view to one section. Omit for all of them.
        #[arg(value_enum)]
        what: Option<WhatArg>,
        /// Show only what this agent can reach: the targets it may address and
        /// the rules that match it.
        #[arg(long, value_name = "ID")]
        agent: Option<String>,
        /// `table` for a terminal, `json` for an inventory script.
        #[arg(long, value_enum, default_value_t = OutputArg::Table)]
        output: OutputArg,
    },
    /// Validate the policy file and resolve every secret reference in it.
    Check {
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Enrol, revoke or re-key the agents allowed to call the proxy.
    #[command(subcommand)]
    Agent(AgentCommand),
    /// Add or remove the services the proxy fronts.
    #[command(subcommand)]
    Upstream(UpstreamCommand),
    /// Add or remove an MCP server in the policy file.
    #[command(subcommand, name = "mcp-server")]
    McpServer(McpServerCommand),
    /// Ready-made service definitions: base URL, credential scheme and rules.
    #[command(subcommand)]
    Profile(ProfileCommand),
    /// Add or remove ACL rules.
    #[command(subcommand)]
    Acl(AclCommand),
    /// Mint an agent token and print the config block to paste.
    GenToken {
        /// Agent id to use in the printed block.
        #[arg(default_value = "my-agent")]
        id: String,
        #[command(flatten)]
        clipboard: ClipboardArg,
    },
    /// Print the sha256 of a token you already have (reads stdin when omitted).
    HashToken { token: Option<String> },
    /// Inspect the audit log.
    #[command(subcommand)]
    Audit(AuditCommand),
    /// Credentials agent-iap keeps itself, for a value with no vault behind it.
    #[command(subcommand)]
    Secret(SecretCommand),
}

/// `iap://<name>` — the scheme for a credential that has nowhere else to live.
///
/// `env:`, `file:` and `op://` all point at something that already holds the
/// credential. A read-only token on a personal account often has no such place,
/// and standing one up costs more than the token is worth — so agent-iap holds
/// it, under the state directory, and the policy file keeps a pointer like
/// every other entry.
#[derive(clap::Subcommand)]
enum SecretCommand {
    /// Store a credential under a name, and print the reference for it.
    ///
    /// The value is read from stdin, or typed at a prompt that does not echo.
    /// There is deliberately no flag carrying it: an argument is visible to
    /// every process on the machine through `ps`, and stays in the shell
    /// history afterwards.
    Set {
        /// Name to store it under. The reference is then `iap://<name>`.
        name: String,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Names this proxy is holding, and what references them. Never the values.
    List {
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Read every `op://` reference the policy names — once — and keep the
    /// values here instead, so nothing asks 1Password again.
    ///
    /// One authorization prompt for the whole file, and then none: not at
    /// startup, not on reload, not when an agent opens an MCP server, and not
    /// in any of the one-shot commands. The policy file keeps pointing at a
    /// name rather than holding a credential, so it stays safe to commit.
    ///
    /// The trade is the one `secret set` makes and prints: the store is
    /// plaintext on this machine, readable by this user. Worth it for a
    /// read-only token on a laptop; think twice for a credential that can
    /// spend money. `--dry-run` shows exactly what it would do.
    Import {
        /// Show what would be read, stored and repointed — and write nothing.
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Forget a stored credential.
    Rm {
        /// Name to forget.
        name: String,
        /// Remove it even though the policy file still points at it.
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
}

#[derive(Copy, Clone, PartialEq, Eq, clap::ValueEnum)]
enum WhatArg {
    Agents,
    Upstreams,
    Mcp,
    Acl,
    Credentials,
}

impl From<WhatArg> for What {
    fn from(arg: WhatArg) -> Self {
        match arg {
            WhatArg::Agents => What::Agents,
            WhatArg::Upstreams => What::Upstreams,
            WhatArg::Mcp => What::Mcp,
            WhatArg::Acl => What::Acl,
            WhatArg::Credentials => What::Credentials,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, clap::ValueEnum)]
enum OutputArg {
    Table,
    Json,
}

#[derive(Copy, Clone, PartialEq, Eq, clap::ValueEnum)]
enum TemplateArg {
    Minimal,
    Starter,
    Full,
}

impl From<TemplateArg> for Template {
    fn from(arg: TemplateArg) -> Self {
        match arg {
            TemplateArg::Minimal => Template::Minimal,
            TemplateArg::Starter => Template::Starter,
            TemplateArg::Full => Template::Full,
        }
    }
}

#[derive(Subcommand)]
enum AgentCommand {
    /// Mint a token, enrol the agent, and write only the hash to the file.
    Add {
        /// Id the agent authenticates as, and the name every audit record uses.
        id: String,
        #[command(flatten)]
        config: ConfigArg,
        /// Display name for the console, when the id is not what a human calls it.
        #[arg(long)]
        name: Option<String>,
        /// Upstream or MCP server this agent may address at all. Repeatable.
        ///
        /// One of this and `--any-target` is required. It used to default to
        /// "any", which is what the *file* still means by an absent `targets`
        /// — but it is the coarse gate in front of the ACL, and an agent that
        /// got a blanket grant because nobody typed a flag is the one grant
        /// nobody decided to give.
        #[arg(long = "target", value_name = "NAME")]
        targets: Vec<String>,
        /// Let this agent address every upstream and MCP server, including
        /// ones added later — the ACL still decides each call. The blanket
        /// grant, spelled out; `--target` is how you avoid needing it.
        #[arg(long, conflicts_with = "targets")]
        any_target: bool,
        #[command(flatten)]
        clipboard: ClipboardArg,
    },
    /// Revoke an agent: remove it, and its token stops being one.
    #[command(alias = "remove")]
    Rm {
        /// Id of the agent to remove.
        id: String,
        #[command(flatten)]
        config: ConfigArg,
        /// Also delete the ACL rules that name this agent outright. Without
        /// it they stay, matching nothing, and are listed by number.
        #[arg(long)]
        prune: bool,
    },
    /// Replace an agent's token with a new one. The leaked-token path: one
    /// command, and nothing upstream rotates.
    Rotate {
        /// Id of the agent to re-key.
        id: String,
        #[command(flatten)]
        config: ConfigArg,
        #[command(flatten)]
        clipboard: ClipboardArg,
    },
}

/// The opt-in that turns an enrolment into an enrolment plus a phone call.
///
/// Off by default, and after the write rather than before it: adding a service
/// should not depend on that service being up, and a base URL typed wrong is
/// fixed with `upstream edit`, not by doing the whole enrolment again. What it
/// buys is finding out now instead of on the agent's first call.
#[derive(Args, Clone, Copy)]
struct VerifyArg {
    /// After writing it, call the service: resolve the credential (minting the
    /// token, for a scheme that mints one), make one request, and check the ACL
    /// for a rule that reaches it. The entry is written either way; a failed
    /// verification only changes the exit status. Nothing is written by a dry
    /// run, so nothing is verified by one either.
    #[arg(long)]
    verify: bool,
    /// Write the entry even if its credential reference cannot be read from
    /// here. Without it the reference is read once the entry is written, and
    /// the file is put back if that fails — the proxy refuses to start with a
    /// reference it cannot read, so the mistake is caught here rather than at
    /// the next start. For a reference only the proxy's own host can read: an
    /// `env:` set in its unit file, a `file:` on another machine.
    #[arg(long)]
    no_check: bool,
}

/// What `--no-check` is for, said where it is needed.
fn no_check_hint(error: anyhow::Error) -> anyhow::Error {
    error.context(
        "fix the reference and run this again — or pass `--no-check` if only the proxy's \
         own host can read it",
    )
}

#[derive(Subcommand)]
enum UpstreamCommand {
    /// Add a service the proxy fronts, and the credential it attaches.
    ///
    /// Either start from a profile — `--profile github` brings the base URL and
    /// the credential scheme with it — or spell the service out with
    /// `--base-url` and the credential flags. `agent-iap profile list` shows
    /// every profile there is.
    ///
    /// Either way this grants nothing: what an agent may do with the service is
    /// a separate decision, taken at the console when it first calls, or up
    /// front with `acl add` or `--profile … --grant`.
    Add {
        /// Routing prefix and policy name: agents call `/<name>/<path>`.
        name: String,
        #[command(flatten)]
        config: ConfigArg,
        /// Start from a profile, from `agent-iap profile list`. Supplies the
        /// base URL and the credential scheme; the credential itself is still
        /// yours to name with `--secret`, and the rules are still nobody's
        /// until `--grant` or an answer at the console writes them.
        #[arg(long, value_name = "ID")]
        profile: Option<String>,
        /// Where the proxy forwards to, e.g. `https://api.anthropic.com`.
        /// Not needed with `--profile`, which already knows.
        #[arg(
            long,
            value_name = "URL",
            required_unless_present = "profile",
            conflicts_with = "profile"
        )]
        base_url: Option<String>,
        // Boxed only for its size: the credential flags dwarf every other
        // variant of this enum, `rm` most of all.
        #[command(flatten)]
        auth: Box<AuthFlags>,
        /// With `--profile`: which bundle of scopes the credential is minted
        /// with, and which rules `--grant` would write. Defaults to the
        /// narrowest the profile offers.
        #[arg(long, value_name = "LEVEL", requires = "profile")]
        access: Option<String>,
        /// With `--profile`: also write the access level's ACL rules — a
        /// standing `allow` for every call they cover.
        ///
        /// Off by default. Without it the service is enrolled and nothing is
        /// permitted: the first call stops at the `agent-iap run` console and
        /// the rule is written from the answer.
        #[arg(long, requires = "profile")]
        grant: bool,
        /// With `--profile`: a profile variable, `name=value`. Repeatable.
        #[arg(long = "var", value_name = "NAME=VALUE", requires = "profile")]
        vars: Vec<String>,
        /// With `--grant`: scope the granted rules to one agent or glob.
        /// Defaults to every agent.
        #[arg(long, value_name = "ID", requires = "grant")]
        agent: Option<String>,
        /// With `--profile`: print the TOML that would be appended, and write
        /// nothing.
        #[arg(long, requires = "profile")]
        dry_run: bool,
        /// Static header to send upstream, `Name=Value`. Repeatable. Never a
        /// credential — that is what `--secret` is for.
        #[arg(
            long = "set-header",
            value_name = "NAME=VALUE",
            conflicts_with = "profile"
        )]
        set_headers: Vec<String>,
        #[command(flatten)]
        verify: VerifyArg,
    },
    /// Call a service the proxy fronts and report what came back.
    ///
    /// The half of a policy file `check` cannot read: `check` proves the
    /// credential resolves, this proves the service accepts it. One GET, with
    /// the credential attached exactly the way the proxy attaches it — which
    /// for an OAuth or service-account upstream means the token is really
    /// minted. Name nothing to verify every upstream.
    Verify {
        /// Name of the `[[upstreams]]` entry. Every one of them when omitted.
        name: Option<String>,
        #[command(flatten)]
        config: ConfigArg,
        /// Endpoint to call, relative to the base URL — `/user`, or
        /// `/v1/models?limit=1`. Defaults to the root, which most APIs answer
        /// with a 404 that says nothing about the credential.
        #[arg(long, value_name = "PATH")]
        path: Option<String>,
        /// How long one call gets.
        #[arg(long, value_name = "SECS", default_value_t = 10)]
        timeout: u64,
    },
    /// More credentials for one service, taken in turn.
    ///
    /// Each request goes out on the next credential in the pool; one the
    /// upstream answers with 429 or 401 is set aside for a while and the
    /// request is sent again on the next. Pool members are attached exactly
    /// like `auth.secret` — same scheme, header and prefix.
    #[command(subcommand)]
    Pool(PoolCommand),
    /// Remove a service, and stop injecting its credential.
    #[command(alias = "remove")]
    Rm {
        /// Name of the `[[upstreams]]` entry to remove.
        name: String,
        #[command(flatten)]
        config: ConfigArg,
        /// Also delete the ACL rules aimed at it, and drop it from the
        /// `targets` of agents scoped to it. Without it, an agent still
        /// naming it makes the removal a refusal rather than a broken file.
        #[arg(long)]
        prune: bool,
    },
}

#[derive(Subcommand)]
enum PoolCommand {
    /// Add a credential reference to an upstream's pool.
    Add {
        /// Name of the `[[upstreams]]` entry.
        name: String,
        /// A credential *reference*: `op://…`, `env:…`, `file:…` or `iap://…`.
        reference: String,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Take a credential reference out of an upstream's pool.
    #[command(alias = "remove")]
    Rm {
        /// Name of the `[[upstreams]]` entry.
        name: String,
        /// The reference exactly as the pool holds it.
        reference: String,
        #[command(flatten)]
        config: ConfigArg,
    },
}

/// Add an MCP server to the policy file. `mcp` itself is the bridge an agent
/// runs, so enrolment lives under its own noun rather than shadowing it.
#[derive(Subcommand)]
enum McpServerCommand {
    /// Add a `[[mcp_servers]]` entry: a stdio server to spawn, or a remote one.
    Add {
        /// Policy name agents address, and the name every audit record uses.
        name: String,
        #[command(flatten)]
        config: ConfigArg,
        /// Remote endpoint for an HTTP MCP server. Omit for a stdio child.
        #[arg(long, value_name = "URL", conflicts_with = "command")]
        url: Option<String>,
        /// Executable to spawn for a stdio MCP server.
        #[arg(long, value_name = "BIN")]
        command: Option<String>,
        /// Argument for `--command`. Repeatable, in order.
        #[arg(long = "arg", value_name = "ARG", requires = "command")]
        args: Vec<String>,
        /// Child environment entry, `NAME=<secret-ref>`. Repeatable. This is
        /// how a stdio server gets its credential — the value is a reference,
        /// resolved in the proxy, never the credential itself.
        #[arg(long = "env", value_name = "NAME=REF", requires = "command")]
        env: Vec<String>,
        /// Working directory for the child.
        #[arg(long, value_name = "DIR", requires = "command")]
        cwd: Option<String>,
        // Boxed for size, as in `UpstreamCommand::Add`.
        #[command(flatten)]
        auth: Box<AuthFlags>,
        #[command(flatten)]
        verify: VerifyArg,
    },
    /// Open an MCP session with a configured server and report what came back.
    ///
    /// Spawns the child, or calls the remote endpoint, with the credential the
    /// policy file names, does the `initialize` handshake and asks for the tool
    /// list — which is the list the ACL's `tools/call` rules are written
    /// against. Name nothing to verify every server.
    Verify {
        /// Name of the `[[mcp_servers]]` entry. Every one of them when omitted.
        name: Option<String>,
        #[command(flatten)]
        config: ConfigArg,
        /// How long the handshake gets.
        #[arg(long, value_name = "SECS", default_value_t = 10)]
        timeout: u64,
    },
    /// Remove a `[[mcp_servers]]` entry.
    #[command(alias = "remove")]
    Rm {
        /// Name of the `[[mcp_servers]]` entry to remove.
        name: String,
        #[command(flatten)]
        config: ConfigArg,
        /// Also delete the ACL rules aimed at it, and drop it from the
        /// `targets` of agents scoped to it.
        #[arg(long)]
        prune: bool,
    },
}

#[derive(Subcommand)]
enum ProfileCommand {
    /// List every profile there is.
    List {
        /// Only profiles from this vendor, matched case-insensitively.
        #[arg(long)]
        vendor: Option<String>,
        #[arg(long, value_enum, default_value_t = OutputArg::Table)]
        output: OutputArg,
    },
    /// Show what a profile would add: endpoint, credential, scopes, rules.
    Show {
        /// Profile id, from `agent-iap profile list`.
        id: String,
    },
    /// Add a profile's service to the policy file. Grants nothing without
    /// `--grant`: the first call stops at the console, and the rule is written
    /// from the answer.
    Add {
        /// Profile id, from `agent-iap profile list`.
        id: String,
        #[command(flatten)]
        config: ConfigArg,
        /// Name to use in the policy file. Defaults to the profile's own, and
        /// is how one proxy fronts two accounts of the same service.
        #[arg(long = "as", value_name = "NAME")]
        name: Option<String>,
        /// Credential *reference*: `env:NAME`, `file:/path`, `op://vault/item/field`,
        /// or `iap://NAME` for one `agent-iap secret set` keeps.
        #[arg(long, value_name = "REF")]
        secret: Option<String>,
        /// Which bundle of scopes the credential is minted with, and which
        /// rules `--grant` would write. Defaults to the narrowest the profile
        /// offers.
        #[arg(long, value_name = "LEVEL")]
        access: Option<String>,
        /// Also write the access level's ACL rules — a standing `allow` for
        /// every call they cover.
        ///
        /// Off by default. Without it the service is enrolled and nothing is
        /// permitted: the first call stops at the `agent-iap run` console and
        /// the rule is written from the answer.
        #[arg(long)]
        grant: bool,
        /// Profile variable, `name=value`. Repeatable.
        #[arg(long = "var", value_name = "NAME=VALUE")]
        vars: Vec<String>,
        /// With `--grant`: scope the granted rules to one agent or glob.
        /// Defaults to every agent.
        #[arg(long, value_name = "ID", requires = "grant")]
        agent: Option<String>,
        /// Print the TOML that would be appended, and write nothing.
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        verify: VerifyArg,
    },
}

/// Everything the credential schemes need. Shared by `upstream add` and
/// `mcp-server add`, which inject credentials the same way.
#[derive(Args, Clone)]
struct AuthFlags {
    /// Credential scheme to inject on the way out.
    #[arg(long, value_enum, default_value_t = AuthArg::None)]
    auth: AuthArg,
    /// Credential *reference*: `env:NAME`, `file:/path`, `op://vault/item/field`,
    /// or `iap://NAME` for one `agent-iap secret set` keeps.
    #[arg(long, value_name = "REF")]
    secret: Option<String>,
    /// Header name for `--auth header`, e.g. `x-api-key`. With `--auth
    /// oauth2-client-credentials`, the header the minted token goes in instead
    /// of `Authorization: Bearer`.
    #[arg(long, value_name = "NAME")]
    header: Option<String>,
    /// Value prefix for `--header`, when the API wants one.
    #[arg(long, value_name = "PREFIX")]
    prefix: Option<String>,
    /// Username for `--auth basic`.
    #[arg(long)]
    username: Option<String>,
    /// Reference for a `--auth basic` user field that *is* the credential —
    /// Graylog authenticates an access token as `<token>:token`.
    #[arg(long, value_name = "REF", conflicts_with = "username")]
    username_secret: Option<String>,
    /// Query parameter for `--auth query`, e.g. `key`.
    #[arg(long, value_name = "NAME")]
    param: Option<String>,
    /// `--auth service-account-jwt`: reference to the service-account JSON
    /// key exactly as Google issues it. Supplies issuer, key id and token URL.
    #[arg(long, value_name = "REF")]
    key_file: Option<String>,
    /// Or spell the pieces out: reference to a PKCS#8 PEM private key.
    #[arg(long, value_name = "REF", conflicts_with = "key_file")]
    private_key: Option<String>,
    /// Assertion issuer, for `--private-key`.
    #[arg(long, value_name = "ISS")]
    issuer: Option<String>,
    /// Key id to put in the JWT header, for `--private-key`.
    #[arg(long, value_name = "KID")]
    key_id: Option<String>,
    /// Token endpoint to exchange the assertion at.
    #[arg(long, value_name = "URL")]
    token_url: Option<String>,
    /// The `aud` claim. Defaults to the token URL, which is what Google wants.
    #[arg(long, value_name = "AUD")]
    audience: Option<String>,
    /// Requested scope. Repeatable.
    #[arg(long = "scope", value_name = "SCOPE")]
    scopes: Vec<String>,
    /// Impersonate this user (Google domain-wide delegation).
    #[arg(long, value_name = "EMAIL")]
    subject: Option<String>,
    /// Assertion lifetime in seconds. Clamped to an hour, Google's ceiling.
    #[arg(long, value_name = "SECS")]
    lifetime_secs: Option<u64>,
    /// Client id for `--auth oauth2-client-credentials`.
    #[arg(long, value_name = "ID")]
    client_id: Option<String>,
    /// Client secret *reference* for `--auth oauth2-client-credentials`.
    #[arg(long, value_name = "REF")]
    client_secret: Option<String>,
    /// Access key id for `--auth aws-sigv4` — the id itself, or a reference
    /// to it (`op://…`); the secret access key is `--secret`.
    #[arg(long, value_name = "ID")]
    access_key_id: Option<String>,
    /// Signing region for `--auth aws-sigv4`: `us-east-1`, or `auto` for R2.
    #[arg(long, value_name = "REGION")]
    region: Option<String>,
    /// Signing service for `--auth aws-sigv4`. Defaults to `s3`.
    #[arg(long, value_name = "SERVICE")]
    service: Option<String>,
}

impl AuthFlags {
    /// Is `--secret` the only credential flag given?
    ///
    /// What `--profile` can live with: the profile already knows the scheme and
    /// everything it reads, and the credential reference is the one thing it
    /// cannot know. Spelled out field by field rather than derived from
    /// `to_spec`, because the point is to catch a flag that would be *ignored*
    /// — and an ignored `--header` is a credential attached the wrong way with
    /// nothing on screen to say so.
    fn only_secret(&self) -> bool {
        matches!(self.auth, AuthArg::None)
            && self.header.is_none()
            && self.prefix.is_none()
            && self.username.is_none()
            && self.username_secret.is_none()
            && self.param.is_none()
            && self.key_file.is_none()
            && self.private_key.is_none()
            && self.issuer.is_none()
            && self.key_id.is_none()
            && self.token_url.is_none()
            && self.audience.is_none()
            && self.scopes.is_empty()
            && self.subject.is_none()
            && self.lifetime_secs.is_none()
            && self.client_id.is_none()
            && self.client_secret.is_none()
            && self.access_key_id.is_none()
            && self.region.is_none()
            && self.service.is_none()
    }

    /// Hand the flags to `enroll`, which owns the rule about which scheme needs
    /// which of them. The console's form builds the same struct, so the two
    /// front ends cannot disagree about what a credential needs.
    fn to_spec(&self) -> Result<enroll::AuthSpec> {
        enroll::AuthInput {
            scheme: self.auth.as_str().to_string(),
            secret: self.secret.clone(),
            header: self.header.clone(),
            prefix: self.prefix.clone(),
            username: self.username.clone(),
            username_secret: self.username_secret.clone(),
            param: self.param.clone(),
            key_file: self.key_file.clone(),
            private_key: self.private_key.clone(),
            issuer: self.issuer.clone(),
            key_id: self.key_id.clone(),
            token_url: self.token_url.clone(),
            audience: self.audience.clone(),
            scopes: self.scopes.clone(),
            subject: self.subject.clone(),
            lifetime_secs: self.lifetime_secs,
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            access_key_id: self.access_key_id.clone(),
            region: self.region.clone(),
            service: self.service.clone(),
        }
        .to_spec()
    }
}

#[derive(Subcommand)]
// Parsed once per process, so the size of the `Add` variant costs nothing worth
// boxing for.
#[allow(clippy::large_enum_variant)]
enum AclCommand {
    /// Append a rule. Appended, not inserted: first match wins, so a new rule
    /// cannot silently shadow one already in the file.
    Add {
        #[command(flatten)]
        config: ConfigArg,
        /// Shown in the audit log and the TUI, so a decision traces to a rule.
        #[arg(long)]
        name: Option<String>,
        /// Agent id or glob. Defaults to every agent.
        #[arg(long, default_value = "*")]
        agent: String,
        /// `http`, `mcp`, or `*`.
        #[arg(long, default_value = "*")]
        kind: String,
        /// Upstream or MCP server name. Defaults to `*`, which `--action
        /// allow` will not accept without `--any-target`.
        #[arg(long, default_value = "*")]
        target: String,
        /// Mean the pattern in `--target`: allow every service it matches,
        /// including ones enrolled later.
        ///
        /// A grant is about a service, and `--target` defaults to `*` like
        /// every other flag here. Without this, `--action allow` over a
        /// pattern is refused rather than written — otherwise the next
        /// `agent-iap upstream add` walks into a decision taken before it
        /// existed, and the console that exists to ask about that first call
        /// never sees it.
        #[arg(long)]
        any_target: bool,
        /// HTTP verbs, or JSON-RPC methods such as `tools/call`. Repeatable.
        #[arg(long = "methods", value_name = "METHOD", default_values_t = [String::from("*")])]
        methods: Vec<String>,
        /// URL paths, or for MCP the tool name. Repeatable.
        #[arg(long = "paths", value_name = "PATH", default_values_t = [String::from("**")])]
        paths: Vec<String>,
        /// `allow`, `deny`, or `ask` to prompt a human at the `run` console.
        ///
        /// Defaults to `ask`, and deliberately. Every other flag here defaults
        /// to the widest thing it can mean — every agent, every target, every
        /// method, every path — so an `allow` default turned a bare `acl add`
        /// into one rule that grants everything to everyone, sitting in front
        /// of the `deny` that `acl_default` promises. The widest rule the
        /// command can write now stops on a human instead of waving the
        /// request through; `--action allow` is one word, and worth typing.
        #[arg(long, value_enum, default_value_t = ActionArg::Ask)]
        action: ActionArg,
        /// How long this rule lasts: `30s`, `5m`, `1h`, `7d`. Past it the rule
        /// matches nothing and whatever is behind it decides instead. The
        /// grant you can hand out without having to remember to take it back.
        #[arg(long, value_name = "DURATION")]
        expires_in: Option<String>,
        /// Days of the week this rule applies on: `mon-fri`, `sat,sun`, `wed`.
        /// Repeatable. Outside them the rule matches nothing. Needs `--tz`.
        #[arg(long, value_name = "DAYS")]
        days: Vec<String>,
        /// Hours of the day this rule applies in: `03:00-05:00`, or
        /// `22:00-02:00` across midnight. Repeatable. Needs `--tz`.
        #[arg(long, value_name = "HH:MM-HH:MM")]
        hours: Vec<String>,
        /// The zone `--days` and `--hours` are read in: an IANA name such as
        /// `Europe/London`, `UTC`, or `local` for this machine's clock. Never
        /// assumed — the same "03:00" is a different hour in a UTC container.
        #[arg(long, value_name = "ZONE")]
        tz: Option<String>,
    },
    /// Remove a rule by its number. Everything after it moves up one, so
    /// removing several means re-reading the list between them.
    #[command(alias = "remove")]
    Rm {
        /// Rule number — the `#` column of `agent-iap list acl`, counting from 0.
        index: usize,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Start over: delete every rule and set `acl_default` to `ask`.
    ///
    /// The rule list goes, and what replaces it is a proxy that stops every
    /// request on a human at the console — allow it once, allow it from now
    /// on, or refuse it — which is how the rules get built back from what
    /// actually shows up rather than from memory. Both halves are needed,
    /// since rules under the old default survive the new one and one
    /// surviving `allow` rule is never asked about.
    ///
    /// `--deny` is the quiet version: same wipe, nothing asked, every request
    /// refused. It edits the file, so either lasts. What neither does is stop
    /// a proxy that is already running from honouring an answer given earlier
    /// in this session; `agent-iap run --lockdown` is the switch for right now.
    Reset {
        #[command(flatten)]
        config: ConfigArg,
        /// Write `acl_default = "deny"` instead of `ask`: strict mode, where
        /// nothing matches and nothing prompts.
        #[arg(long)]
        deny: bool,
        /// Do not ask. Required when there is no terminal to ask at, so a
        /// script has to say it means this.
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Copy, Clone, PartialEq, Eq, clap::ValueEnum)]
enum AuthArg {
    None,
    Bearer,
    Header,
    Basic,
    Query,
    Oauth2ClientCredentials,
    ServiceAccountJwt,
    AwsSigv4,
}

impl AuthArg {
    fn as_str(self) -> &'static str {
        match self {
            AuthArg::None => "none",
            AuthArg::Bearer => "bearer",
            AuthArg::Header => "header",
            AuthArg::Basic => "basic",
            AuthArg::Query => "query",
            AuthArg::Oauth2ClientCredentials => "oauth2-client-credentials",
            AuthArg::ServiceAccountJwt => "service-account-jwt",
            AuthArg::AwsSigv4 => "aws-sigv4",
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, clap::ValueEnum)]
enum ActionArg {
    Allow,
    Deny,
    Ask,
}

impl ActionArg {
    fn as_str(self) -> &'static str {
        match self {
            ActionArg::Allow => "allow",
            ActionArg::Deny => "deny",
            ActionArg::Ask => "ask",
        }
    }
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Prove the log has not been edited, reordered or truncated.
    Verify {
        /// Log to read. Defaults to `audit.path` from the policy file, which is
        /// the one the proxy is writing.
        path: Option<PathBuf>,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Print the last N entries, one line each — with `-f`, keep printing as
    /// the proxy writes them.
    Tail {
        /// Log to read. Defaults to `audit.path` from the policy file, which is
        /// the one the proxy is writing.
        path: Option<PathBuf>,
        #[command(flatten)]
        config: ConfigArg,
        /// How many entries to show. With `-f`, how much history comes before
        /// the stream.
        #[arg(short = 'n', long, default_value_t = 20)]
        lines: usize,
        /// Stay open and print entries as they are written, like `tail -f`.
        /// Survives the log being rotated, waits for one that does not exist
        /// yet, and ends on Ctrl-C.
        #[arg(short = 'f', long)]
        follow: bool,
        /// Only this agent. One proxy fronts many agents, so the log is
        /// interleaved and "what has bravo been doing" is the usual question.
        #[arg(long, value_name = "ID")]
        agent: Option<String>,
        /// Only this upstream or MCP server.
        #[arg(long, value_name = "NAME")]
        target: Option<String>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Init {
            config,
            agent,
            secret,
            template,
            force,
            clipboard,
        } => init_config(
            &InitOptions {
                path: config.config,
                agent,
                secret,
                template: template.into(),
                force,
            },
            clipboard,
        ),
        Command::Run {
            config,
            listen,
            admin_listen,
            tui,
            no_tui,
            lockdown,
            no_bell,
        } => {
            let config_path = config.config.clone();
            // Held rather than applied once: the file is re-read under a
            // running proxy, and the watcher puts these back on top of every
            // read. Otherwise somebody else's unrelated edit would move the
            // proxy off the address `--listen` put it on.
            let overrides = agent_iap::config::Overrides {
                listen: listen.clone(),
                admin_listen: admin_listen.clone(),
                // Only ever a `no`: see `Overrides::bell`.
                bell: no_bell.then_some(false),
            };
            let overridden = overrides.any();
            let watcher = Arc::new(Watcher::new(&config_path, overrides));
            let config = watcher.read()?;

            let console = tui::choose(tui, no_tui, tui::at_a_terminal());
            init_tracing(console, &config)?;
            if overridden {
                // Otherwise the file and the socket disagree and nothing says why.
                tracing::info!(
                    listen = %config.server.listen,
                    admin_listen = ?config.server.admin_listen,
                    "listen addresses overridden outside the config file"
                );
            }
            tokio_runtime()?.block_on(run(config, console, watcher, lockdown))
        }
        Command::Mcp {
            config,
            server,
            token,
            admin_url,
        } => {
            let config = Config::load(&config.config)?;
            // stdout belongs to the JSON-RPC stream; diagnostics go to stderr.
            init_tracing(Console::Headless, &config)?;
            let admin_url = admin_url
                .or_else(|| {
                    let scheme = tls::scheme(config.server.admin_tls_material().is_some());
                    config
                        .server
                        .admin_listen
                        .map(|addr| format!("{scheme}://{addr}"))
                })
                .context(
                    "no control-plane address — pass --admin-url or set server.admin_listen",
                )?;
            let token = token.source().resolve()?;
            tokio_runtime()?.block_on(mcp::run(
                config,
                mcp::BridgeOptions {
                    server,
                    agent_token: token,
                    admin_url,
                },
            ))
        }
        Command::Gateway {
            config,
            token,
            proxy_url,
        } => {
            let config = Config::load(&config.config)?;
            // stdout belongs to the JSON-RPC stream; diagnostics go to stderr.
            init_tracing(Console::Headless, &config)?;
            let proxy_url = proxy_url.unwrap_or_else(|| {
                let scheme = tls::scheme(config.server.tls.is_some());
                format!("{scheme}://{}", config.server.listen)
            });
            let token = token.source().resolve()?;
            tokio_runtime()?.block_on(stdio::run(
                config,
                stdio::StdioOptions {
                    agent_token: token,
                    proxy_url,
                },
            ))
        }
        Command::GitConfig {
            config,
            upstream,
            proxy_url,
            global,
            token,
        } => git_config(&config.config, upstream, proxy_url, global, &token),
        Command::GitCredential {
            proxy_url,
            token,
            operation,
        } => git_credential(proxy_url, &token, &operation),
        Command::Headers { token } => {
            let token = token.source().resolve()?;
            println!(
                "{}",
                serde_json::json!({ "Authorization": format!("Bearer {token}") })
            );
            Ok(())
        }
        Command::List {
            config,
            what,
            agent,
            output,
        } => list_config(
            &config.config,
            &ListOptions {
                what: what.map(What::from).unwrap_or_default(),
                agent,
            },
            output,
        ),
        Command::Check { config } => check(&config.config),
        Command::Agent(AgentCommand::Add {
            id,
            config,
            name,
            targets,
            any_target,
            clipboard,
        }) => add_agent(
            &config.config,
            &id,
            name.as_deref(),
            match any_target {
                true => enroll::Reach::Any,
                false => enroll::Reach::Only(&targets),
            },
            clipboard,
        ),
        Command::Agent(AgentCommand::Rm { id, config, prune }) => {
            remove_agent(&config.config, &id, prune)
        }
        Command::Agent(AgentCommand::Rotate {
            id,
            config,
            clipboard,
        }) => rotate_agent(&config.config, &id, clipboard),
        Command::Upstream(UpstreamCommand::Add {
            name,
            config,
            profile,
            base_url,
            auth,
            access,
            grant,
            vars,
            agent,
            dry_run,
            set_headers,
            verify,
        }) => add_upstream(AddUpstream {
            path: config.config,
            name,
            profile,
            base_url,
            auth,
            access,
            grant,
            vars,
            agent,
            dry_run,
            set_headers,
            verify,
        }),
        Command::Upstream(UpstreamCommand::Verify {
            name,
            config,
            path,
            timeout,
        }) => verify_upstreams(&config.config, name.as_deref(), path, timeout),
        Command::Upstream(UpstreamCommand::Pool(PoolCommand::Add {
            name,
            reference,
            config,
        })) => {
            let size = enroll::pool_add(&config.config, &name, &reference)?;
            println!(
                "Upstream `{name}` now rotates over {size} credentials in {}.",
                config.config.display()
            );
            println!("Check that the new one is accepted: agent-iap upstream verify {name}");
            reload_notice("the running proxy rotates over the credentials it already resolved");
            Ok(())
        }
        Command::Upstream(UpstreamCommand::Pool(PoolCommand::Rm {
            name,
            reference,
            config,
        })) => {
            let size = enroll::pool_remove(&config.config, &name, &reference)?;
            println!(
                "Upstream `{name}` now rotates over {size} credential{} in {}.",
                if size == 1 { "" } else { "s" },
                config.config.display()
            );
            reload_notice("the running proxy still rotates over the credential you removed");
            Ok(())
        }
        Command::Upstream(UpstreamCommand::Rm {
            name,
            config,
            prune,
        }) => remove_upstream(&config.config, &name, prune),
        Command::Profile(ProfileCommand::List { vendor, output }) => {
            list_profiles(vendor.as_deref(), output)
        }
        Command::Profile(ProfileCommand::Show { id }) => show_profile(&id),
        Command::Profile(ProfileCommand::Add {
            id,
            config,
            name,
            secret,
            access,
            grant,
            vars,
            agent,
            dry_run,
            verify,
        }) => add_profile(
            &config.config,
            &id,
            profiles::AddOptions {
                name,
                secret,
                access,
                vars,
                agent,
                grant,
                dry_run,
            },
            verify,
        ),
        Command::McpServer(McpServerCommand::Add {
            name,
            config,
            url,
            command,
            args,
            env,
            cwd,
            auth,
            verify,
        }) => add_mcp_server(AddMcpServer {
            path: config.config,
            name,
            url,
            command,
            args,
            env,
            cwd,
            auth,
            verify,
        }),
        Command::McpServer(McpServerCommand::Verify {
            name,
            config,
            timeout,
        }) => verify_mcp_servers(&config.config, name.as_deref(), timeout),
        Command::McpServer(McpServerCommand::Rm {
            name,
            config,
            prune,
        }) => remove_mcp_server(&config.config, &name, prune),
        Command::Acl(AclCommand::Add {
            config,
            name,
            agent,
            kind,
            target,
            any_target,
            methods,
            paths,
            action,
            expires_in,
            days,
            hours,
            tz,
        }) => add_rule(AddRule {
            path: config.config,
            name,
            agent,
            kind,
            target,
            any_target,
            methods,
            paths,
            action,
            expires_in,
            days,
            hours,
            tz,
        }),
        Command::Acl(AclCommand::Rm { index, config }) => remove_rule(&config.config, index),
        Command::Acl(AclCommand::Reset { config, deny, yes }) => {
            let to = match deny {
                true => enroll::ResetTo::Deny,
                false => enroll::ResetTo::Ask,
            };
            reset_rules(&config.config, to, yes)
        }
        Command::GenToken { id, clipboard } => gen_token(&id, clipboard),
        Command::HashToken { token } => {
            let token = match token {
                Some(token) => token,
                None => {
                    let mut buffer = String::new();
                    std::io::stdin().read_to_string(&mut buffer)?;
                    buffer
                }
            };
            println!("{}", identity::token_hash(&token));
            Ok(())
        }
        Command::Secret(SecretCommand::Set { name, config }) => set_secret(&name, &config.config),
        Command::Secret(SecretCommand::List { config }) => list_secrets(&config.config),
        Command::Secret(SecretCommand::Import { dry_run, config }) => {
            import_secrets(&config.config, dry_run)
        }
        Command::Secret(SecretCommand::Rm {
            name,
            force,
            config,
        }) => remove_secret(&name, force, &config.config),
        Command::Audit(AuditCommand::Verify { path, config }) => {
            verify_audit(&audit_log_path(path, &config.config, true)?)
        }
        Command::Audit(AuditCommand::Tail {
            path,
            config,
            lines,
            follow,
            agent,
            target,
        }) => tail_audit(
            // A follower may legitimately start before the log exists; a
            // one-shot dump of a log that does not is a mistake worth naming.
            &audit_log_path(path, &config.config, !follow)?,
            &TailOptions {
                lines,
                follow,
                agent: agent.as_deref(),
                target: target.as_deref(),
            },
        ),
    }
}

/// Store a credential under a name and print the reference that reaches it.
///
/// The value never arrives as an argument. `ps` shows one to every user on the
/// machine, and the shell writes it to a history file that is not the store and
/// is not `0600` — so a credential passed as a flag has leaked before this
/// process starts, and adding the flag would be adding the leak.
fn set_secret(name: &str, config_path: &Path) -> Result<()> {
    store::Store::check_name(name)?;
    let store = store_for(config_path);
    let value = read_secret_value(name)?;

    let replaced = store.set(name, &value)?;
    println!(
        "{} `{name}`",
        match replaced {
            true => "replaced",
            false => "stored",
        }
    );
    println!("\n  iap://{name}\n");
    println!("Use it wherever a credential reference goes:");
    println!("  agent-iap upstream add <name> --base-url … --auth bearer --secret iap://{name}");
    // Said here rather than only in the docs, because this is the command
    // that makes the trade and the operator is standing in front of it. The
    // store is a place to keep a credential, not a way to protect one.
    println!(
        "\nStored in plaintext at `{}`, readable by this user. That is the trade against\n\
         `op://`: fine for a read-only token, not for a credential that can spend money.",
        store.path().display()
    );
    if store.exposed() {
        eprintln!(
            "\nwarning  `{}` is readable by more than its owner — `chmod 600` it",
            store.path().display()
        );
    }
    // A running proxy resolved this reference at startup and cached it. Saying
    // so here is cheaper than the alternative, which is an operator who rotated
    // a credential, saw `stored`, and spent the afternoon on the 401s that
    // followed.
    eprintln!(
        "\nA running proxy picks this up on its next reload: `SIGHUP`, or `r` in the console."
    );
    Ok(())
}

/// `secret import`: the whole policy off the vault, in one authorization.
///
/// The prompting this ends is structural rather than a bug left in one place.
/// A credential behind `op://` is read by whichever process needs it, and the
/// processes are many and short-lived: the daemon at startup and on every
/// reload that means it, `check`, `verify`, and — the one that made this
/// intolerable — the MCP bridge the agent spawns fresh for every session. Each
/// is a new client asking the desktop app for CLI access. agent-iap can make
/// each of those one dialogue rather than several, and it has; it cannot make
/// them zero while the credential lives somewhere that asks (SIRI-205).
///
/// So: read them all in one pass — one dialogue — write them into the store,
/// and repoint the file. After it, no `op` runs at all.
fn import_secrets(config_path: &Path, dry_run: bool) -> Result<()> {
    let config = Config::load(config_path)?;
    let planned = plan_import(&config);
    if planned.is_empty() {
        println!(
            "No `op://` references in {} — nothing to import.",
            config_path.display()
        );
        return Ok(());
    }

    println!(
        "{} `op://` reference(s) in {}:\n",
        planned.len(),
        config_path.display()
    );
    // Built before the plan is shown, because it is what knows which
    // 1Password account each reference is read from — the reference's own
    // `?account=`, its service's `op_account`, or `[secrets] op_account`.
    let resolver = agent_iap::secrets::SecretResolver::for_config(&config);
    for entry in &planned {
        match resolver.op_account(&entry.reference) {
            Some(account) => println!(
                "  {}  →  iap://{}   (from 1Password account `{account}`)",
                entry.reference, entry.name
            ),
            None => println!("  {}  →  iap://{}", entry.reference, entry.name),
        }
        for owner in &entry.owners {
            println!("      {owner}");
        }
    }

    if dry_run {
        println!("\n--dry-run: nothing read, nothing stored, nothing written.");
        return Ok(());
    }

    let references: Vec<String> = planned
        .iter()
        .map(|entry| entry.reference.clone())
        .collect();

    let accounts: std::collections::HashSet<Option<String>> = references
        .iter()
        .map(|reference| resolver.op_account(reference))
        .collect();
    match accounts.len() {
        1 => println!("\nReading them from 1Password — one prompt for all of them…"),
        n => println!("\nReading them from 1Password — one prompt for each of the {n} accounts…"),
    }
    let answers = resolver.resolve_all(&references);
    let failures: Vec<String> = answers
        .iter()
        .zip(&references)
        .filter_map(|(answer, reference)| {
            answer
                .as_ref()
                .err()
                .map(|error| format!("  {reference}: {error}"))
        })
        .collect();
    if !failures.is_empty() {
        // Nothing is stored and the file is untouched: a half-imported policy
        // pointing at a store that has half the credentials is worse than one
        // that still points at the vault.
        bail!(
            "{} of {} could not be read — nothing was stored and `{}` is unchanged\n{}",
            failures.len(),
            references.len(),
            config_path.display(),
            failures.join("\n")
        );
    }

    let store = store_for(config_path);
    let mut moves = Vec::new();
    let mut replaced = 0;
    for entry in &planned {
        let value = resolver
            .resolve(&entry.reference)
            .context("a reference that resolved a moment ago")?;
        if store.set(&entry.name, value.expose())? {
            replaced += 1;
        }
        moves.push((entry.reference.clone(), format!("iap://{}", entry.name)));
    }

    let moved = enroll::repoint_references(config_path, &moves)?;
    println!(
        "\nStored {} credential(s){} and repointed {moved} reference(s) in {}.",
        planned.len(),
        match replaced {
            0 => String::new(),
            n => format!(" ({n} replaced a name already in the store)"),
        },
        config_path.display()
    );
    println!(
        "\nNothing here reads 1Password now. The values are plaintext at `{}`,\n\
         readable by this user — that is the trade against `op://`. `agent-iap secret list`\n\
         shows the names; the policy file still holds pointers and is still safe to commit.",
        store.path().display()
    );
    if store.exposed() {
        eprintln!(
            "\nwarning  `{}` is readable by more than its owner — `chmod 600` it",
            store.path().display()
        );
    }
    eprintln!(
        "\nA running proxy picks this up on its next reload: `SIGHUP`, or `r` in the console."
    );
    Ok(())
}

/// One credential to move, the name it will have, and what points at it.
struct Import {
    reference: String,
    name: String,
    owners: Vec<String>,
}

/// Every `op://` reference in the policy, once each, with a name to keep it
/// under.
///
/// Grouped by reference rather than by field: twenty upstreams sharing a vault
/// item are one credential, and importing it twenty times under twenty names
/// would turn one rotation into twenty.
fn plan_import(config: &Config) -> Vec<Import> {
    let mut planned: Vec<Import> = Vec::new();
    let mut taken: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (owner, field, reference) in agent_iap::list::credential_sites(config) {
        if !matches!(
            agent_iap::secrets::SecretRef::parse(&reference),
            Ok(agent_iap::secrets::SecretRef::OnePassword { .. })
        ) {
            continue;
        }
        if let Some(entry) = planned
            .iter_mut()
            .find(|entry| entry.reference.trim() == reference.trim())
        {
            entry.owners.push(format!("{owner} {field}"));
            continue;
        }
        let name = unique_name(&owner, &field, &mut taken);
        planned.push(Import {
            reference: reference.trim().to_string(),
            name,
            owners: vec![format!("{owner} {field}")],
        });
    }
    planned
}

/// A store name from the thing that holds the credential.
///
/// `upstream github` + `auth.secret` is `github`, because that is what the
/// operator calls it. Anything the store would not take — and anything already
/// used — is narrowed until it would.
fn unique_name(owner: &str, field: &str, taken: &mut std::collections::HashSet<String>) -> String {
    let owner = owner
        .strip_prefix("upstream ")
        .or_else(|| owner.strip_prefix("mcp "))
        .unwrap_or(owner);
    // An environment variable already carries a name somebody chose —
    // `SEMRUSH_TOKEN` says more than `semrush-env-semrush-token` does, and a
    // collision between two servers is what the numbering below is for.
    let base = match field.strip_prefix("env.") {
        Some(variable) => slug(variable),
        // `auth.secret` is the ordinary case and adds nothing to the name;
        // every other field is there to tell two credentials on one service
        // apart.
        None => {
            let suffix = match field {
                "auth.secret" => String::new(),
                field => format!("-{}", field.trim_start_matches("auth.").replace('.', "-")),
            };
            slug(&format!("{owner}{suffix}"))
        }
    };
    let base = match store::Store::check_name(&base) {
        Ok(()) => base,
        Err(_) => "credential".to_string(),
    };
    let mut name = base.clone();
    let mut n = 2;
    while !taken.insert(name.clone()) {
        name = format!("{base}-{n}");
        n += 1;
    }
    name
}

fn slug(text: &str) -> String {
    let slug: String = text
        .chars()
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() => c.to_ascii_lowercase(),
            '-' | '_' | '.' => c,
            _ => '-',
        })
        .collect();
    slug.trim_matches('-').to_string()
}

/// Read the credential itself: piped in, or typed at a prompt that does not echo.
fn read_secret_value(name: &str) -> Result<zeroize::Zeroizing<String>> {
    if !std::io::stdin().is_terminal() {
        let mut buffer = zeroize::Zeroizing::new(String::new());
        std::io::stdin()
            .read_to_string(&mut buffer)
            .context("reading the credential from stdin")?;
        // The same trailing-newline rule `file:` references follow, and for the
        // same reason: `echo token | …` is how a value gets piped, and a
        // credential with a newline on the end is a 401 nobody can see.
        let trimmed = buffer.trim_end_matches(['\n', '\r']).to_string();
        if trimmed.is_empty() {
            bail!("nothing arrived on stdin — `agent-iap secret set {name}` needs the credential");
        }
        return Ok(zeroize::Zeroizing::new(trimmed));
    }
    prompt_for_secret(name)
}

/// Type a credential at a terminal without it appearing on the terminal.
///
/// Raw mode rather than a library: `crossterm` is already here for the console
/// and already owns this terminal's modes, and one more dependency to turn
/// echo off is one more dependency in a process that holds credentials.
fn prompt_for_secret(name: &str) -> Result<zeroize::Zeroizing<String>> {
    use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
    use crossterm::terminal::{disable_raw_mode, enable_raw_mode};

    // The prompt goes to stderr: stdout is this command's output, and a
    // redirect of it should not swallow the line telling somebody to type.
    eprint!("credential for `{name}` (not echoed): ");
    std::io::stderr().flush().ok();

    enable_raw_mode().context("putting the terminal into raw mode to read a credential")?;
    let mut typed = zeroize::Zeroizing::new(String::new());
    let outcome = loop {
        let pressed = match event::read() {
            Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => key,
            Ok(_) => continue,
            Err(error) => break Err(anyhow::Error::from(error).context("reading the credential")),
        };
        match (pressed.code, pressed.modifiers) {
            (KeyCode::Enter, _) => break Ok(()),
            (KeyCode::Backspace, _) => {
                typed.pop();
            }
            (KeyCode::Esc, _) | (KeyCode::Char('c'), KeyModifiers::CONTROL) => {
                break Err(anyhow::anyhow!("cancelled — nothing was stored"))
            }
            (KeyCode::Char(c), modifiers)
                if modifiers.is_empty() || modifiers == KeyModifiers::SHIFT =>
            {
                typed.push(c);
            }
            _ => {}
        }
    };
    // Raw mode off before anything else, including before the error is
    // returned: leaving a terminal in raw mode is leaving the operator without
    // a shell.
    disable_raw_mode().context("restoring the terminal")?;
    eprintln!();
    outcome?;

    if typed.is_empty() {
        bail!("nothing was typed — `agent-iap secret set {name}` needs the credential");
    }
    Ok(typed)
}

/// What is in the store, and what in the policy file points at it.
///
/// Both halves, because a name with nothing pointing at it is either a
/// credential enrolled somewhere this list cannot see or one that was left
/// behind, and a reference with nothing behind it is a proxy that will not
/// start. Neither is visible from the other list alone.
fn list_secrets(config_path: &Path) -> Result<()> {
    let store = store_for(config_path);
    let stored = store.list()?;
    let used = managed_references(config_path);

    if stored.is_empty() {
        println!("No credentials stored.\n");
        println!(
            "  agent-iap secret set <name>    stores one, for a token with no vault behind it"
        );
    } else {
        println!("{:<28} {:<22} USED BY", "NAME", "SET");
        for entry in &stored {
            let by = used.get(&entry.name).cloned().unwrap_or_default();
            println!(
                "{:<28} {:<22} {}",
                entry.name,
                entry.updated.as_deref().unwrap_or("-"),
                match by.is_empty() {
                    // Not an error: a name can be stored before the upstream
                    // that will use it exists, which is the order the console
                    // pushes an operator into.
                    true => "-".to_string(),
                    false => by.join(", "),
                }
            );
        }
        println!("\nStored in plaintext at `{}`.", store.path().display());
        if store.exposed() {
            eprintln!(
                "warning  `{}` is readable by more than its owner — `chmod 600` it",
                store.path().display()
            );
        }
    }

    // A reference the store cannot answer is a proxy that refuses to start, and
    // this is the one list where that is obvious — `check` reports it as a
    // resolution failure among all the others.
    let names: std::collections::HashSet<&str> =
        stored.iter().map(|entry| entry.name.as_str()).collect();
    let dangling: Vec<&String> = used
        .keys()
        .filter(|name| !names.contains(name.as_str()))
        .collect();
    if !dangling.is_empty() {
        println!();
        for name in &dangling {
            println!(
                "MISSING  `{}` names `iap://{name}`, which is not stored — `agent-iap secret set {name}`",
                config_path.display()
            );
        }
    }
    Ok(())
}

/// Forget a name, refusing to strand a reference that still points at it.
///
/// The refusal is the point. Removing a credential the policy file still names
/// leaves a file that parses, a daemon that will not start, and an error at
/// startup rather than at the command that caused it.
fn remove_secret(name: &str, force: bool, config_path: &Path) -> Result<()> {
    store::Store::check_name(name)?;
    let used = managed_references(config_path);
    if let Some(by) = used.get(name) {
        if !by.is_empty() && !force {
            bail!(
                "`iap://{name}` is still the credential for {} — repoint {} first, \
                 or `--force` to remove it anyway and leave the proxy unable to start",
                by.join(", "),
                match by.len() {
                    1 => "it",
                    _ => "them",
                }
            );
        }
    }
    match store_for(config_path).remove(name)? {
        true => println!("removed `{name}`"),
        false => println!("no credential named `{name}` was stored"),
    }
    Ok(())
}

/// The store this policy file points at.
///
/// `[server].secret_store` moves it, so every command that touches the store has
/// to read the same answer the daemon will: a `secret set` that wrote somewhere
/// the proxy does not read is a credential that is silently not there, found as
/// a failed resolution at the next restart.
///
/// A policy file that does not parse falls back to the default rather than
/// refusing. The operator is holding a credential and an unrelated syntax error
/// three sections down is not a reason to make them fix the file first — and the
/// default is where an unconfigured deployment keeps it anyway.
fn store_for(config_path: &Path) -> store::Store {
    match Config::load(config_path) {
        Ok(config) => store::Store::at(config.server.secret_store_path()),
        Err(_) => store::Store::at(store::Store::default_path()),
    }
}

/// Which `iap://` names the policy file uses, and what uses each of them.
///
/// Read best-effort: a policy file that does not parse is a real problem, but
/// it is not this command's problem, and refusing to list the store because of
/// it would hide the credentials from the operator trying to fix the file.
fn managed_references(config_path: &Path) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut used: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    let Ok(config) = Config::load(config_path) else {
        return used;
    };
    let mut note = |reference: &str, label: String| {
        if let Ok(secrets::SecretRef::Managed(name)) = secrets::SecretRef::parse(reference) {
            used.entry(name).or_default().push(label);
        }
    };
    for upstream in &config.upstreams {
        for reference in upstream.secret_refs() {
            note(reference, format!("upstream `{}`", upstream.name));
        }
    }
    for server in &config.mcp_servers {
        for reference in server.auth.secret_refs() {
            note(reference, format!("mcp `{}`", server.name));
        }
        for (variable, reference) in &server.env {
            note(reference, format!("mcp `{}` env {variable}", server.name));
        }
    }
    used
}

fn tokio_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")
}

fn init_tracing(console: Console, config: &Config) -> Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_env("IAP_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    if console.draws() {
        // The terminal is the console's; send diagnostics to a file beside the log.
        let path = config
            .audit
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .join("agent-iap.log");
        if let Some(parent) = path.parent() {
            paths::ensure_dir(parent).ok();
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("opening `{}`", path.display()))?;
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(file))
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .init();
    }
    Ok(())
}

async fn run(
    config: Config,
    console: Console,
    watcher: Arc<Watcher>,
    lockdown: bool,
) -> Result<()> {
    let listen = config.server.listen;
    let admin_listen = config.server.admin_listen;
    let audit_path = config.audit.path.clone();
    let audit_to_stderr = config.audit.stderr && !console.draws();

    let state = AppState::build(config, audit_to_stderr)?;
    // Before anything binds, so there is no window in which the proxy is
    // reachable and not yet locked down.
    state.acl.set_lockdown(lockdown);

    // Before anything binds. The secrets are already warm from `AppState`; this
    // is where a malformed certificate, or a key that belongs to a different
    // one, stops the process instead of becoming a failed handshake later.
    let tls = ServerTls::load(&state.config().server, &state.resolver)?;
    let (proxy_scheme, admin_scheme) = (tls.proxy_scheme(), tls.admin_scheme());

    state.log_startup()?;

    // The console and the control API are the only things that can answer an
    // `ask`. Without either, `ask` denies rather than hanging.
    state.broker.set_has_approver(console.draws());

    let mut proxy = Listener::bind(
        listen,
        agent_iap::proxy::router(Arc::clone(&state)),
        tls.proxy,
    )
    .context("binding the proxy")?;

    let mut admin = match admin_listen {
        Some(addr) => {
            let listener = Listener::bind(
                addr,
                agent_iap::admin::router_with_reload(Arc::clone(&state), Arc::clone(&watcher)),
                tls.admin,
            )
            .context("binding the control plane")?;
            let token_path = write_admin_token(&audit_path, &state.admin_token)?;
            if !console.draws() {
                eprintln!(
                    "control plane on {}://{addr} (token in {})",
                    admin_scheme,
                    token_path.display()
                );
            }
            Some(listener)
        }
        None => None,
    };

    if !console.draws() {
        // First line, before anything about the policy: when a fix is reported
        // to have landed, "which build is this?" is the first question and it
        // used to have no answer (SIRI-205).
        eprintln!("agent-iap {}", agent_iap::version());
        eprintln!(
            "agent-iap listening on {}://{listen} — {} agents, {} rules, default {}",
            proxy_scheme,
            state.agents.len(),
            state.acl.rule_count(),
            state.acl.default_action()
        );
        eprintln!("audit log: {}", audit_path.display());
        if state.acl.locked_down() {
            eprintln!(
                "LOCKDOWN: every request is denied, whatever the rules say — restart without \
                 --lockdown, or lift it with `L` in the console, to serve the policy again"
            );
        }
        // Running headless is what silences the `ask` rules: with no console,
        // nothing parks a request unless something is polling the queue. Say
        // so here rather than leaving it to be discovered in the audit log.
        if state.acl.can_ask() {
            match admin_listen {
                Some(addr) => eprintln!(
                    "no console: `ask` denies unless something polls {admin_scheme}://{addr}/pending"
                ),
                None => eprintln!("no console and no control plane: `ask` denies immediately"),
            }
        } else {
            // The other half of the same sentence: this policy would not have
            // parked a request even with a console attached.
            let config = state.config();
            if let Some(warning) =
                verify::cannot_ask_warning(&config.acl, config.acl_default.action)
            {
                for line in verify::wrap(&warning, 78) {
                    eprintln!("{line}");
                }
                for line in verify::wrap(verify::CANNOT_ASK_FIX, 78) {
                    eprintln!("{line}");
                }
                eprintln!("{}", verify::CANNOT_ASK_COMMAND);
            }
        }
    }

    // Running whether or not anything is drawn. This is what makes a `--no-tui`
    // unit file reload rather than restart — the deployment least able to take
    // a restart is exactly the one with nobody at a keyboard.
    tokio::spawn(Arc::clone(&watcher).run(Arc::clone(&state)));

    if !console.draws() {
        eprintln!(
            "watching {} — edit it, send SIGHUP, or POST /reload to the control plane, \
             and this picks it up without a restart",
            watcher.path().display()
        );
    }

    let mut drawing = console.draws().then(|| {
        let state = Arc::clone(&state);
        // The console shares the watcher rather than keeping its own, so `r`
        // and a form it just submitted do not look like somebody else's edit.
        let watcher = Arc::clone(&watcher);
        tokio::task::spawn_blocking(move || agent_iap::tui::run(state, watcher))
    });

    // The listeners are the one part of the proxy a lock cannot replace: a
    // socket is bound to an address, and a certificate is negotiated per
    // connection. So they are supervised instead. Everything else a reload
    // touches is already live by the time this hears about it.
    let mut reloads = state.subscribe_reloads();

    loop {
        tokio::select! {
            result = proxy.serving() => return Ok(result?),
            result = serving(&mut admin) => return Ok(result?),
            result = drawn(&mut drawing) => return result,
            _ = tokio::signal::ctrl_c() => return Ok(()),
            Ok(reloaded) = reloads.recv() => {
                if let Err(error) = adopt(&state, &watcher, &reloaded, &mut proxy, &mut admin).await {
                    // The policy itself is already in force; only the sockets
                    // did not follow. Loud, and not fatal — killing a proxy
                    // that is serving correctly because it could not move to a
                    // new port is worse than not moving to the new port.
                    tracing::error!(?error, "the listeners could not follow the edited config");
                }
            }
        }
    }
}

/// Await an optional listener, or never — so `select!` has an arm either way.
async fn serving(listener: &mut Option<Listener>) -> std::io::Result<()> {
    match listener {
        Some(listener) => listener.serving().await,
        None => std::future::pending().await,
    }
}

async fn drawn(drawing: &mut Option<tokio::task::JoinHandle<Result<()>>>) -> Result<()> {
    match drawing {
        Some(handle) => handle.await?,
        None => std::future::pending().await,
    }
}

/// Move the listeners onto an edited config.
///
/// A changed certificate is served from the next handshake and costs nothing. A
/// changed address means a new socket: the new one is bound *first*, so a port
/// already taken leaves the old listener exactly where it was rather than
/// leaving the proxy listening on nothing at all.
async fn adopt(
    state: &Arc<AppState>,
    watcher: &Arc<Watcher>,
    reloaded: &agent_iap::state::Reloaded,
    proxy: &mut Listener,
    admin: &mut Option<Listener>,
) -> Result<()> {
    let config = &reloaded.config;
    // A certificate is the one credential in the file *expected* to be replaced
    // under a running process, so a reload somebody asked for reads it again —
    // `systemctl reload agent-iap` after a renewal is the documented way to
    // pick one up. A reload that only followed an edit takes the material this
    // process already parsed, for the same reason the credentials do: an
    // `[[acl]]` rule said nothing about the certificate, and reading a `op://`
    // one costs a vault prompt (SIRI-205).
    let tls = match reloaded.why.rereads_credentials() {
        true => ServerTls::reload(&config.server, &state.resolver)?,
        false => ServerTls::load(&config.server, &state.resolver)?,
    };

    rebind(
        proxy,
        config.server.listen,
        tls.proxy,
        || agent_iap::proxy::router(Arc::clone(state)),
        "proxy",
    )
    .await?;

    match (config.server.admin_listen, admin.take()) {
        (Some(addr), Some(mut listening)) => {
            rebind(
                &mut listening,
                addr,
                tls.admin,
                || agent_iap::admin::router_with_reload(Arc::clone(state), Arc::clone(watcher)),
                "control plane",
            )
            .await?;
            *admin = Some(listening);
        }
        // Turned on while running.
        (Some(addr), None) => {
            *admin = Some(
                Listener::bind(
                    addr,
                    agent_iap::admin::router_with_reload(Arc::clone(state), Arc::clone(watcher)),
                    tls.admin,
                )
                .context("binding the control plane")?,
            );
            tracing::info!(%addr, "control plane opened");
        }
        // Turned off while running.
        (None, Some(listening)) => {
            tracing::info!(addr = %listening.addr, "control plane closed");
            listening.stop().await;
        }
        (None, None) => {}
    }
    Ok(())
}

async fn rebind(
    listener: &mut Listener,
    addr: std::net::SocketAddr,
    tls: Option<Arc<rustls::ServerConfig>>,
    router: impl Fn() -> axum::Router,
    what: &str,
) -> Result<()> {
    let same_address = listener.addr == addr;
    let same_mode = listener.tls == tls.is_some();

    if same_address && same_mode {
        if let Some(tls) = tls {
            listener.serve_certificate(tls);
        }
        return Ok(());
    }

    // Bound before the old one is told to stop, so a port that is taken is a
    // failed reload rather than a proxy serving nothing.
    let fresh = Listener::bind(addr, router(), tls)
        .with_context(|| format!("moving the {what} to {addr}"))?;
    let retired = std::mem::replace(listener, fresh);
    tracing::info!(from = %retired.addr, to = %addr, "{what} moved");
    retired.stop().await;
    Ok(())
}

/// Persist the control-plane token so the TUI and `curl` can find it, owner-only.
fn write_admin_token(audit_path: &Path, token: &str) -> Result<PathBuf> {
    let dir = audit_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    paths::ensure_dir(dir).ok();
    let path = dir.join("admin-token");

    // Created 0600 rather than created-then-chmodded: the old order left the
    // token world-readable for however long the chmod took, and discarded the
    // chmod's own failure on top of that.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .with_context(|| format!("creating `{}`", path.display()))?;

    // An existing file keeps its old mode, so tighten it either way.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting `{}` to the current user", path.display()))?;
    }

    use std::io::Write;
    file.write_all(token.as_bytes())
        .with_context(|| format!("writing `{}`", path.display()))?;
    Ok(path)
}

/// `list` reads the policy file and nothing else — no daemon, no network, and
/// no credential resolution, so it answers the same whether the proxy is up or
/// down and cannot turn a reference into a secret on the way.
fn list_config(path: &Path, options: &ListOptions, output: OutputArg) -> Result<()> {
    let config = Config::load(path)?;
    let inventory = Inventory::build(&config, options)?;
    match output {
        OutputArg::Table => print!("{}", inventory.render()),
        OutputArg::Json => println!("{}", serde_json::to_string_pretty(&inventory)?),
    }
    Ok(())
}

/// `git-config`: where the proxy is, then the settings that reach it.
///
/// An agent is usually handed `IAP_URL` and no policy file, so the address it
/// was given comes first. On the proxy's own host the file says where it
/// listens — and whether the upstream named is one it fronts, which is worth
/// saying now rather than as a `404 unknown_upstream` on the first clone.
fn git_config(
    path: &Path,
    upstream: String,
    proxy_url: Option<String>,
    global: bool,
    token: &TokenArg,
) -> Result<()> {
    let given = proxy_url.or_else(|| std::env::var("IAP_URL").ok());
    let proxy_url = match given.filter(|url| !url.trim().is_empty()) {
        Some(url) => url,
        None => {
            let config = Config::load(path).context(
                "no proxy address — pass --proxy-url, or set IAP_URL, or run this where the \
                 policy file is",
            )?;
            match config.upstream(&upstream) {
                None => eprintln!(
                    "warning: `{upstream}` is not an upstream in {} — \
                     `agent-iap profile add github-git` enrols it",
                    path.display()
                ),
                Some(found) if found.base_url.trim_end_matches('/') != "https://github.com" => {
                    eprintln!(
                        "warning: `{upstream}` fronts {}, not https://github.com",
                        found.base_url
                    )
                }
                Some(_) => {}
            }
            let scheme = tls::scheme(config.server.tls.is_some());
            format!("{scheme}://{}", config.server.listen)
        }
    };
    // The helper reads the token when git asks for it, which is later and in
    // another process. Reading it now as well is what makes a missing or
    // world-readable token file an error here, where somebody is looking,
    // rather than a `401` on the first clone.
    let source = token.source();
    source.resolve()?;
    // A file named here is named to the helper too, so the settings mean the
    // same thing in a shell where `IAP_TOKEN_FILE` is not set — which, for
    // `--global`, is every later one.
    let token_file = source
        .file
        .clone()
        .filter(|file| !file.as_os_str().is_empty());
    let exe = std::env::current_exe().context("finding this executable for the helper")?;
    let helper = git::helper_command(&exe, &proxy_url, token_file.as_deref());
    let entries = git::entries(&git::GitConfigOptions {
        proxy_url,
        upstream,
        helper,
    })?;
    if global {
        print!("{}", git::render_global(&entries));
    } else {
        print!("{}", git::render_env(&entries, &git::existing_keys()));
    }
    Ok(())
}

/// `git-credential`: one exchange of git's credential protocol.
fn git_credential(proxy_url: Option<String>, token: &TokenArg, operation: &str) -> Result<()> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .context("reading git's request")?;
    // Nothing to answer means nothing to read: `store` and `erase` are git
    // reporting back, and need neither the address nor the token.
    if operation != "get" {
        return Ok(());
    }
    let proxy_url = proxy_url
        .or_else(|| std::env::var("IAP_URL").ok())
        .filter(|url| !url.trim().is_empty())
        .context(
            "no proxy address — the helper answers only for the proxy, so it needs              --proxy-url (which `agent-iap git-config` writes), IAP_PROXY_URL or IAP_URL",
        )?;
    let proxy = git::proxy_address(&proxy_url)?;
    match git::credential(operation, &input, &proxy, || token.source().resolve())? {
        git::CredentialAnswer::Credential(lines) => print!("{lines}"),
        git::CredentialAnswer::NotTheProxy(asked) => eprintln!(
            "agent-iap git-credential: not answering for {asked}, which is not the proxy at {}",
            proxy.as_str().trim_end_matches('/')
        ),
        git::CredentialAnswer::Nothing => {}
    }
    Ok(())
}

fn check(path: &Path) -> Result<()> {
    // Before anything that can fail. This is the command an operator runs when
    // they are working out why something behaves the way it does, and "which
    // build is this?" is most worth answering on the run that goes wrong
    // (SIRI-205).
    println!("build       {}", agent_iap::version());
    let config = Config::load(path)?;
    println!("config      {}", path.display());
    println!(
        "proxy       {}://{}",
        tls::scheme(config.server.tls.is_some()),
        config.server.listen
    );
    println!(
        "control     {}",
        config
            .server
            .admin_listen
            .map(|a| format!(
                "{}://{a}",
                tls::scheme(config.server.admin_tls_material().is_some())
            ))
            .unwrap_or_else(|| "disabled".into())
    );
    println!("audit log   {}", config.audit.path.display());
    println!(
        "agents      {}",
        config
            .agents
            .iter()
            .map(|a| a.id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    // The blanket grant, counted. `targets` is the coarse gate in front of the
    // ACL and an absent one means *every* service this proxy fronts, which is
    // the widest thing the file can say about an agent — and the one that says
    // it by being silent. `agent add` will not write one unasked any more;
    // this is how the ones already written get seen.
    let blanket: Vec<&str> = config
        .agents
        .iter()
        .filter(|agent| agent.targets.is_empty())
        .map(|agent| agent.id.as_str())
        .collect();
    if !blanket.is_empty() {
        println!(
            "            {} may address every target ({}) — `targets = [...]` narrows it",
            plural(blanket.len(), "agent"),
            blanket.join(", ")
        );
    }
    println!(
        "upstreams   {}",
        config
            .upstreams
            .iter()
            .map(|u| format!("{} → {}", u.name, u.base_url))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!(
        "mcp servers {}",
        config
            .mcp_servers
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!(
        "acl         {} rules, default {}",
        config.acl.len(),
        config.acl_default.action
    );
    // The grants that are not about any service in this file. `allow` over a
    // `target` pattern covers whatever is enrolled next, so the file says yes
    // to a service before anybody has seen it — the same shape as an agent
    // with no `targets`, one line down from where that is counted, and the
    // reason a freshly added upstream could already be in accept mode.
    // `acl add` will not write one unasked any more; this is how the ones
    // already in the file get seen.
    for grant in verify::standing_grants(&config.acl) {
        // Wrapped under the same gutter the other lines use: this one is a
        // sentence rather than a list, and a line that runs off the terminal
        // is one an operator skips.
        for line in verify::wrap(&grant.line(), 66) {
            println!("            {line}");
        }
    }
    // Worth a line of its own: whether the data plane takes a standing grant or
    // an hour of one is the single biggest thing this file decides.
    let workload = &config.server.workload_identity;
    println!(
        "identity    agent tokens{}",
        match workload.mode {
            agent_iap::config::WorkloadMode::Off => String::new(),
            agent_iap::config::WorkloadMode::Optional => format!(
                ", workload tokens accepted ({}s) — set mode = \"required\" to insist",
                workload.lifetime_secs
            ),
            agent_iap::config::WorkloadMode::Required => format!(
                " to mint only, workload tokens required ({}s)",
                workload.lifetime_secs
            ),
        }
    );

    // Before the secrets, because a shape problem in the policy is worth
    // reporting even on a run that bails on an unresolvable credential.
    // `check` indents a warning's continuation lines under its label, so the
    // wrapping is this side's to decide: the shared sentence arrives as one
    // paragraph.
    let policy_warnings = verify::cannot_ask_warning(&config.acl, config.acl_default.action)
        .map(|warning| {
            let mut lines = verify::wrap(&warning, 66);
            lines.extend(verify::wrap(verify::CANNOT_ASK_FIX, 66));
            lines.push(verify::CANNOT_ASK_COMMAND.to_string());
            lines.join("\n")
        })
        .into_iter()
        .chain(verify::mcp_handshake_warnings(&config));
    for warning in policy_warnings {
        println!();
        for (index, line) in warning.lines().enumerate() {
            // First line under the `warning` label, the rest aligned to it, so
            // the copy-pasteable command comes out as one intact block.
            if index == 0 {
                println!("warning     {line}");
            } else {
                println!("            {line}");
            }
        }
    }

    let resolver = agent_iap::secrets::SecretResolver::for_config(&config);
    let references = config.secret_refs();
    if references.is_empty() {
        println!("secrets     none referenced");
    }
    // Every reference in one pass rather than one call each: the `op://` ones
    // then go to 1Password in a single `op`, which is a single authorization
    // dialogue. `check` asking eight times is `check` being the command an
    // operator stops running (SIRI-205).
    let answers = resolver.resolve_all(&references);
    let mut failed = 0;
    // Per 1Password account, in the order the file first needs each: how many
    // references it is asked for, how many it answered, and whether it refused.
    let mut accounts: Vec<(Option<String>, usize, usize, bool)> = Vec::new();
    for (reference, answer) in references.iter().zip(&answers) {
        if !matches!(
            agent_iap::secrets::SecretRef::parse(reference),
            Ok(agent_iap::secrets::SecretRef::OnePassword { .. })
        ) {
            continue;
        }
        let account = resolver.op_account(reference);
        let at = match accounts.iter().position(|(named, ..)| *named == account) {
            Some(at) => at,
            None => {
                accounts.push((account, 0, 0, false));
                accounts.len() - 1
            }
        };
        let entry = &mut accounts[at];
        entry.1 += 1;
        match answer {
            Ok(()) => entry.2 += 1,
            Err(error) => entry.3 |= agent_iap::secrets::is_authorization_failure(error),
        }
    }
    for (reference, answer) in references.iter().zip(answers) {
        // `display_ref` rather than the raw string, for the same reason
        // `agent-iap list` uses it: every scheme but one is a *pointer* and safe
        // on a terminal, and `literal:` is the credential itself. It is also the
        // reference as the resolver read it, so a stray space in the file is not
        // echoed back as though it were part of the vault's name.
        let mut shown = agent_iap::secrets::display_ref(reference);
        // The account the policy chose for it, where the reference does not
        // say so itself.
        let names_its_own = agent_iap::secrets::names_op_account(reference);
        if let (Some(account), false) = (resolver.op_account(reference), names_its_own) {
            shown = format!("{shown}  (1Password account `{account}`)");
        }
        match answer {
            Ok(()) => println!("secrets     ok      {shown}"),
            Err(error) => {
                failed += 1;
                println!("secrets     FAILED  {shown}: {error}");
            }
        }
    }
    // Only once a policy names an account: one that never does reads from
    // whichever account `op` defaults to, exactly as it always has, and the
    // `secrets` lines above already say everything there is to say about it.
    if accounts.iter().any(|(account, ..)| account.is_some()) {
        for (account, asked, answered, refused) in &accounts {
            let named = match account {
                Some(account) => format!("`{account}`"),
                None => "default account".to_string(),
            };
            let detail = format!("{named} — {answered} of {asked} reference(s) read");
            match (refused, answered == asked) {
                (true, _) => println!(
                    "1password   FAILED  {named} — not signed in, or the read was not authorized"
                ),
                (false, true) => println!("1password   ok      {detail}"),
                (false, false) => println!("1password   FAILED  {detail}"),
            }
        }
    }
    if failed > 0 {
        anyhow::bail!(
            "{failed} of {} secret references failed to resolve",
            references.len()
        );
    }

    // Resolving the certificate is not the same as it being usable: `check`
    // runs the same load the listener will, so a mismatched pair is found here
    // rather than by the first agent to connect.
    if config.server.tls.is_some() || config.server.admin_tls.is_some() {
        ServerTls::load(&config.server, &resolver)?;
        let named_a_ca = [&config.server.tls, &config.server.admin_tls]
            .iter()
            .any(|tls| tls.as_ref().is_some_and(|tls| tls.ca.is_some()));
        println!(
            "tls         ok      certificate and key parse and match{}",
            if named_a_ca {
                ", and the CA parses"
            } else {
                ""
            }
        );
    }

    // Said by the command an operator runs when they are trying to work out
    // why something behaves the way it does — which is exactly when the build
    // they are running matters.
    println!("\nconfig is valid.");
    Ok(())
}

// ---- verify ---------------------------------------------------------------

/// `--verify` on an enrolment: the service was written, now call it.
///
/// Whatever comes back, the entry stays — only the exit status carries the
/// verdict, so a script that adds a service and a script that proves it works
/// can be the same script without the first half having to be undone.
fn verify_after_write(path: &Path, name: &str, verify: VerifyArg) -> Result<()> {
    if !verify.verify {
        return Ok(());
    }
    let config = Config::load(path)?;
    let resolver = resolver_for(&config);
    let options = verify::Options {
        timeout: verify::DEFAULT_TIMEOUT,
        path: None,
        audit: None,
    };

    println!();
    let report = tokio_runtime()?.block_on(verify::target(&config, &resolver, name, &options))?;
    print_report(&report);
    match report.ok() {
        true => Ok(()),
        // The write stands; this is the verdict on the service, not on the
        // enrolment, and the message has to keep the two apart.
        false => bail!(
            "`{name}` was written to {} — but it did not verify",
            path.display()
        ),
    }
}

fn verify_upstreams(
    path: &Path,
    name: Option<&str>,
    probe: Option<String>,
    timeout: u64,
) -> Result<()> {
    let config = Config::load(path)?;
    let names = chosen(
        name,
        config.upstreams.iter().map(|u| u.name.as_str()),
        "upstream",
    )?;
    let resolver = resolver_for(&config);
    let options = verify::Options {
        timeout: Duration::from_secs(timeout),
        path: probe,
        audit: None,
    };

    let runtime = tokio_runtime()?;
    report_all(
        names
            .iter()
            .map(|name| runtime.block_on(verify::upstream(&config, &resolver, name, &options))),
    )
}

fn verify_mcp_servers(path: &Path, name: Option<&str>, timeout: u64) -> Result<()> {
    let config = Config::load(path)?;
    let names = chosen(
        name,
        config.mcp_servers.iter().map(|s| s.name.as_str()),
        "MCP server",
    )?;
    let resolver = resolver_for(&config);
    let options = verify::Options {
        timeout: Duration::from_secs(timeout),
        path: None,
        audit: None,
    };

    let runtime = tokio_runtime()?;
    report_all(
        names
            .iter()
            .map(|name| runtime.block_on(verify::mcp_server(&config, &resolver, name, &options))),
    )
}

/// The one that was named, or all of them — and a refusal rather than a silent
/// success when the file has none to verify.
fn chosen<'a>(
    name: Option<&str>,
    all: impl Iterator<Item = &'a str>,
    noun: &str,
) -> Result<Vec<String>> {
    if let Some(name) = name {
        return Ok(vec![name.to_string()]);
    }
    let all: Vec<String> = all.map(str::to_string).collect();
    if all.is_empty() {
        bail!("this policy file has no {noun} to verify");
    }
    Ok(all)
}

/// Print every report, and let the exit status carry the worst of them.
fn report_all(reports: impl Iterator<Item = Result<verify::Report>>) -> Result<()> {
    let mut failed = 0;
    let mut total = 0;
    for report in reports {
        let report = report?;
        total += 1;
        if !report.ok() {
            failed += 1;
        }
        print_report(&report);
        println!();
    }
    match (failed, total) {
        (0, total) => println!("{} verified.", plural(total, "service")),
        (_, 1) => bail!("verification failed"),
        (failed, total) => bail!("{failed} of {total} did not verify"),
    }
    Ok(())
}

/// One report, laid out on `check`'s column stops so the two read as one tool.
fn print_report(report: &verify::Report) {
    println!("{} `{}` → {}", report.kind, report.target, report.endpoint);
    for step in &report.steps {
        // The detail is the long half and wraps badly on its own, so it is
        // indented under itself rather than left to run back to column zero.
        let mut lines = verify::wrap(&step.detail, 58).into_iter();
        let first = lines.next().unwrap_or_default();
        println!("  {:<8} {:<11} {first}", step.outcome.label(), step.name);
        for line in lines {
            println!("  {:<8} {:<11} {line}", "", "");
        }
    }
}

fn resolver_for(config: &Config) -> Arc<SecretResolver> {
    Arc::new(SecretResolver::for_config(config))
}

/// Print a freshly minted token, and put it on the clipboard on the way past.
///
/// Every command that mints one goes through here, so the token is indented the
/// same way, the "shown once" warning is worded the same way, and the clipboard
/// is offered — or declined — on the same terms wherever it came from.
fn show_token(headline: &str, token: &str, clipboard: ClipboardArg) {
    println!("{headline}\n");
    println!("  {token}\n");
    // The note goes to stderr, unlike everything around it: it is about what
    // just happened to this machine's clipboard, not part of what the command
    // produced. `agent-iap gen-token > token.txt` should leave the operator
    // reading it on the terminal, not find it in the file a week later.
    if let Some(note) = clipboard::copy(token, clipboard.allowed()).note() {
        eprintln!("{note}\n");
    }
}

/// Write a policy file and tell the operator what is left to do.
///
/// The token is printed rather than stored: only its hash went into the file,
/// so this is the one moment it exists in plaintext.
fn init_config(options: &InitOptions, clipboard: ClipboardArg) -> Result<()> {
    let written = init::init(options)?;
    let path = written.path.display();
    // Only worth repeating back when the file is somewhere the next command
    // would not have looked anyway — which, now that `init` writes to the user
    // config directory, is the unusual case rather than the normal one.
    let flag = if written.path == paths::default_config_file() {
        String::new()
    } else {
        format!(" --config {path}")
    };

    let (Some(agent), Some(token)) = (written.agent.as_deref(), written.token.as_deref()) else {
        // The minimal template. Nothing was granted, so the useful thing to
        // print is the shortest path to a proxy that does something.
        // Not "denies everything": the template it just wrote has
        // `acl_default = "ask"`, so an uncovered call stops on a human. Reading
        // the file back is cheaper than keeping this sentence in step with the
        // template by hand.
        println!(
            "Wrote {path}. No agents, no upstreams, and nothing granted:\n\
             a call {}.\n",
            verify::fallthrough_clause(enroll::acl_default(&written.path)?)
        );
        // A profile first, because it brings the endpoint and the credential
        // scheme with it. It grants nothing on its own: the first call is the
        // one that asks.
        println!("Add what it should front. From a profile:");
        println!("  agent-iap profile list");
        println!(
            "  agent-iap upstream add anthropic --profile anthropic --secret env:ANTHROPIC_API_KEY"
        );
        println!("  agent-iap agent add claude-code --target anthropic\n");
        println!("Or spell the service out:");
        println!(
            "  agent-iap upstream add anthropic --base-url https://api.anthropic.com \\\n             \x20     --auth header --header x-api-key --secret env:ANTHROPIC_API_KEY"
        );
        println!("  agent-iap agent add claude-code --target anthropic\n");
        println!(
            "Either way nothing is permitted until you say so — at the console when the\n\
             agent calls, or up front:"
        );
        println!(
            "  agent-iap acl add --target anthropic --methods POST --paths /v1/messages \\\n             \x20     --action allow\n"
        );
        println!("Then:");
        println!("  agent-iap check{flag}   # resolves every credential reference");
        println!("  agent-iap run{flag}       # the approval console");
        return Ok(());
    };

    println!("Wrote {path} for agent `{agent}`.\n");
    show_token(
        "The agent's token — shown once, and not any upstream's credential:",
        token,
        clipboard,
    );

    println!("Next:");
    // Only `env:` has a step the operator can act on from here; anything else
    // is somewhere `check` can look for itself.
    if let Some(name) = written
        .secret
        .as_deref()
        .and_then(|reference| reference.strip_prefix("env:"))
    {
        println!("  export {name}=...   # the credential the proxy injects on the way out");
    }
    println!("  agent-iap check{flag}   # resolves every credential reference");
    println!("  agent-iap run{flag}       # the approval console\n");

    println!("Then point the agent at the proxy:");
    println!(
        "  export ANTHROPIC_BASE_URL=http://{}/anthropic",
        written.listen
    );
    println!("  export ANTHROPIC_AUTH_TOKEN={token}");
    println!("\nAdd another agent with `agent-iap agent add <id>`.");
    Ok(())
}

fn add_agent(
    path: &Path,
    id: &str,
    name: Option<&str>,
    reach: enroll::Reach<'_>,
    clipboard: ClipboardArg,
) -> Result<()> {
    let enrolled = enroll::add_agent(path, id, name, reach)?;
    println!("Added agent `{}` to {}.\n", enrolled.id, path.display());
    show_token(
        "Its token — shown once, and not any upstream's credential:",
        &enrolled.token,
        clipboard,
    );
    match reach {
        // Said plainly, and every time: this is the widest thing the file can
        // say about an agent, and it should not be something an operator finds
        // out about later by reading `list agents`.
        enroll::Reach::Any => println!(
            "It may address every upstream and MCP server, including ones added later — \
             only the ACL stands between it and all of them."
        ),
        enroll::Reach::Only(targets) => println!("It may address: {}.", targets.join(", ")),
    }
    // What to hand over, at the moment the operator is deciding what else to
    // write into the agent's environment: the token and the address are the
    // whole handover, because the proxy explains itself to whoever holds one.
    println!(
        "\nGive it the token and the proxy's address and it can work out the rest —\n\
         `GET /` there answers with what this agent may reach and how to call it."
    );
    // An agent with no rule matching it is the quiet failure: the file is
    // valid, the token works, and every call it makes stops somewhere. Which
    // somewhere is `acl_default`, so say what it actually says rather than
    // assuming the `deny` a fresh file has — after an `acl reset` it asks.
    if enroll::rule_count(path)? == 0 {
        match enroll::acl_default(path)? {
            agent_iap::config::Action::Ask => println!(
                "\nThere are no `[[acl]]` rules yet, so every request falls through to \
                 `acl_default`, which is `ask`: each one stops on a human at the console. \
                 Answer one from now on, or write the rule ahead of time with \
                 `agent-iap acl add`."
            ),
            action => println!(
                "\nThere are no `[[acl]]` rules yet, so every request still falls through to \
                 `acl_default`, which is `{action}`. Add one with `agent-iap acl add`."
            ),
        }
    }
    Ok(())
}

fn remove_agent(path: &Path, id: &str, prune: bool) -> Result<()> {
    let removal = enroll::remove_agent(path, id, prune)?;
    println!("Removed agent `{id}` from {}.", path.display());
    println!("Its token authenticates nothing now, and no upstream credential rotated.");
    report_removal(&removal, id);
    reload_notice("the running proxy still accepts the old token");
    Ok(())
}

fn rotate_agent(path: &Path, id: &str, clipboard: ClipboardArg) -> Result<()> {
    let rotated = enroll::rotate_agent(path, id)?;
    println!(
        "Rotated the token for agent `{id}` in {}.\n",
        path.display()
    );
    show_token(
        "Its new token — shown once, and not any upstream's credential:",
        &rotated.token,
        clipboard,
    );
    println!("The old hash is gone from the file. Hand this to the agent before you restart,");
    println!("so the two changes land together rather than as an outage in between.");
    reload_notice("the running proxy still accepts the old token and rejects this one");
    Ok(())
}

/// The half of a removal that is not the entry itself: the rules that pointed
/// at it and the agents that were scoped to it. Saying nothing here is the
/// failure these commands exist to prevent — a file that still names something
/// that is gone, or an operator who thinks it does not.
fn report_removal(removal: &enroll::Removal, subject: &str) {
    for agent in &removal.detached_agents {
        println!("Dropped `{subject}` from the targets of agent `{agent}`.");
    }
    if !removal.pruned_rules.is_empty() {
        println!(
            "Removed {} that named it: {}.",
            plural(removal.pruned_rules.len(), "ACL rule"),
            joined(&removal.pruned_rules)
        );
        println!("What is left has renumbered — `agent-iap list acl` for the current numbers.");
    }
    if !removal.orphaned_rules.is_empty() {
        println!(
            "\nStill naming `{subject}`, and now matching nothing: {}.",
            joined(&removal.orphaned_rules)
        );
        println!(
            "Remove with `agent-iap acl rm <#>` — one at a time, since the numbers shift — \
             or re-run this with `--prune`."
        );
    }
}

/// What an edit made from a shell costs before it is in force.
///
/// Any running proxy watches its own policy file — the daemon does it whether
/// or not a console is attached — and adopts the whole of it: rules, agents,
/// services, credentials, the listeners. So the honest answer is "about a
/// second", not "at the next restart", and saying otherwise sends the operator
/// who has just revoked a leaked token to restart a proxy twenty other agents
/// are using, for nothing.
///
/// The second sentence is for the operator who needs to *know*, rather than
/// expect: an edit is picked up once the file has held still, and there are two
/// ways to stop waiting and be told.
fn reload_notice(consequence: &str) {
    println!("\nThe running proxy picks this up within a second; until then {consequence}.");
    println!(
        "To apply it now: `systemctl reload agent-iap` (or `kill -HUP`), or \
         `curl -X POST -H \"Authorization: Bearer $(cat <state-dir>/admin-token)\" \
         <admin_listen>/reload`, which answers with the policy now in force."
    );
}

fn plural(count: usize, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

fn joined(rules: &[enroll::RuleRef]) -> String {
    rules
        .iter()
        .map(|rule| rule.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Grouped because clap hands back a base URL, a name and a whole auth scheme.
struct AddUpstream {
    path: PathBuf,
    name: String,
    profile: Option<String>,
    base_url: Option<String>,
    auth: Box<AuthFlags>,
    access: Option<String>,
    grant: bool,
    vars: Vec<String>,
    agent: Option<String>,
    dry_run: bool,
    set_headers: Vec<String>,
    verify: VerifyArg,
}

fn add_upstream(options: AddUpstream) -> Result<()> {
    let AddUpstream {
        path,
        name,
        profile,
        base_url,
        auth,
        access,
        grant,
        vars,
        agent,
        dry_run,
        set_headers,
        verify,
    } = options;

    // A profile is the same enrolment with the vendor's half already answered,
    // so it goes to the same place `profile add` does. The vendor's half is the
    // endpoint, the credential scheme and the scopes; what the agent may do
    // with them is this deployment's half, and stays unanswered until somebody
    // here answers it.
    if let Some(id) = profile {
        return add_upstream_from_profile(
            &path,
            &name,
            &id,
            &auth,
            profiles::AddOptions {
                name: Some(name.clone()),
                secret: auth.secret.clone(),
                access,
                vars,
                agent,
                grant,
                dry_run,
            },
            verify,
        );
    }

    // clap has already refused the case where neither is given.
    let base_url = base_url.context("`--base-url` is required without `--profile`")?;
    let auth = auth.to_spec()?;
    let headers = parse_pairs(&set_headers, "--set-header")?;

    enroll::checked(&path, !verify.no_check, || {
        enroll::add_upstream(&path, &name, &base_url, &auth, &headers)?;
        Ok(((), Some(name.clone())))
    })
    .map_err(no_check_hint)?;
    println!("Added upstream `{name}` to {}.", path.display());
    println!("Agents reach it at `/{name}/<path>`.");
    print!("{}", first_call_notice(&path, &name, "http")?);
    verify_after_write(&path, &name, verify)
}

/// What the first call to a freshly enrolled service will actually meet.
///
/// Read out of the policy file, never asserted about it. "No `[[acl]]` rules,
/// so it is not reachable" was the third time a message here guessed at the
/// effect of an empty rule list and guessed wrong — with `acl_default = ask`,
/// which is what `init` writes, an uncovered call is not refused, it stops on a
/// human. Guessing the other way is worse: the line it replaces went on to
/// suggest `--action allow`, which is the standing grant this enrolment
/// deliberately did not write.
///
/// Ends with a newline when it says anything at all.
fn first_call_notice(path: &Path, name: &str, kind: &str) -> Result<String> {
    let config = enroll::policy(path)?;
    // Before anything about `acl_default`: a rule that already allows this
    // service settles what the first call meets, and the sentence below would
    // be false. The enrolment granted nothing — and the policy granted it
    // anyway, in a rule written when this name meant nothing, which is what
    // "I added an upstream and it is already in accept mode" is (SIRI-186).
    let inherited = verify::standing_grants_for(&config.acl, name, kind);
    if let Some(grant) = inherited.first() {
        let mut lines = verify::wrap(
            &format!(
                "WARNING: `{name}` is already allowed, and nothing here granted it: {} allows \
                 every target matching `{}`, which now includes this one. Its first call goes \
                 out with the credential attached and nobody asked. Narrow that rule to the \
                 services it is about, or take it out:",
                grant.label, grant.target
            ),
            78,
        );
        lines.push(grant.fix());
        return Ok(format!("\n{}\n", lines.join("\n")));
    }
    // One diagnosis: the same one `check`, the headless banner and the console
    // show for a policy that can never stop a request on a human.
    if let Some(warning) = verify::cannot_ask_warning(&config.acl, config.acl_default.action) {
        // The shared sentence arrives as one paragraph; how wide it is drawn is
        // this surface's to decide, and here it is a terminal.
        let mut lines = verify::wrap(
            &format!("Nothing is granted to `{name}` — and {warning}"),
            78,
        );
        lines.extend(verify::wrap(verify::CANNOT_ASK_FIX, 78));
        lines.push(verify::CANNOT_ASK_COMMAND.to_string());
        return Ok(format!("\n{}\n", lines.join("\n")));
    }
    if config.acl_default.action == Action::Allow {
        return Ok(format!(
            "\nWARNING: `acl_default` is allow, so every agent can already call `{name}` and \n\
             nothing here narrows it. `agent-iap acl reset` makes the fallthrough a question.\n"
        ));
    }
    Ok(format!(
        "\nNothing is granted to `{name}` yet: a call to it falls through to `acl_default` \
         and\n{} — and the rule is written from your answer, for the\nagent that asked and \
         the call it asked for.\n",
        verify::fallthrough_clause(config.acl_default.action)
    ))
}

/// `upstream add --profile <id>`: the profile's service, under the name this
/// command was given — and its rules only if `--grant` asked for them.
///
/// Refuses an MCP profile rather than quietly writing an `[[mcp_servers]]`
/// entry from a command called `upstream add` — the two share one name space,
/// so a silent swap would put a service where nothing looks for it.
fn add_upstream_from_profile(
    path: &Path,
    name: &str,
    id: &str,
    flags: &AuthFlags,
    options: profiles::AddOptions,
    verify: VerifyArg,
) -> Result<()> {
    let profile = profiles::get(id)?;
    if profile.service.kind() != "http" {
        bail!(
            "profile `{id}` is an MCP server, not an upstream — add it with \
             `agent-iap profile add {id} --as {name}`, which writes it to `[[mcp_servers]]`"
        );
    }
    // The profile is the scheme. A `--header` next to it is an operator who
    // believes they are configuring something that is not going to be read.
    if !flags.only_secret() {
        bail!(
            "`--profile` supplies the credential scheme — `--secret` is the only credential flag \
             it reads. Drop the others, or drop `--profile` and spell the service out"
        );
    }
    add_from_profile(path, &profile, &options, verify)
}

fn remove_upstream(path: &Path, name: &str, prune: bool) -> Result<()> {
    let removal = enroll::remove_upstream(path, name, prune)?;
    println!("Removed upstream `{name}` from {}.", path.display());
    println!("`/{name}/…` routes nowhere now, and its credential is no longer resolved.");
    report_removal(&removal, name);
    reload_notice("the running proxy still fronts it with the credential it already resolved");
    Ok(())
}

/// `Name=Value` pairs from a repeatable flag. Splits on the *first* `=` only,
/// because a secret reference (`op://vault/item/field`) may contain more.
fn parse_pairs(raw: &[String], flag: &str) -> Result<Vec<(String, String)>> {
    raw.iter()
        .map(|entry| {
            entry
                .split_once('=')
                .map(|(key, value)| (key.trim().to_string(), value.to_string()))
                .with_context(|| format!("`{flag} {entry}` should be `Name=Value`"))
        })
        .collect()
}

struct AddMcpServer {
    path: PathBuf,
    name: String,
    url: Option<String>,
    command: Option<String>,
    args: Vec<String>,
    env: Vec<String>,
    cwd: Option<String>,
    auth: Box<AuthFlags>,
    verify: VerifyArg,
}

fn add_mcp_server(options: AddMcpServer) -> Result<()> {
    let AddMcpServer {
        path,
        name,
        url,
        command,
        args,
        env,
        cwd,
        auth,
        verify,
    } = options;

    let transport = match (url, command) {
        (Some(url), None) => enroll::McpTransportSpec::Http { url },
        (None, Some(command)) => enroll::McpTransportSpec::Stdio {
            command,
            args,
            env: parse_pairs(&env, "--env")?,
            cwd,
        },
        // Neither is the interesting case: there is no default transport that
        // would be right, and guessing one writes a server that cannot start.
        (None, None) => bail!(
            "`mcp-server add` needs `--url <URL>` for a remote server, or `--command <BIN>` \
             for a stdio one"
        ),
        (Some(_), Some(_)) => unreachable!("clap rejects --url with --command"),
    };

    let auth = auth.to_spec()?;
    enroll::checked(&path, !verify.no_check, || {
        enroll::add_mcp_server(&path, &name, &transport, &auth)?;
        Ok(((), Some(name.clone())))
    })
    .map_err(no_check_hint)?;
    println!("Added MCP server `{name}` to {}.", path.display());
    print!("{}", first_call_notice(&path, &name, "mcp")?);
    // The one thing that is specific to MCP and has no symptom when it is got
    // wrong: `initialize` names no tool, so a policy holding only tool-scoped
    // rules is a server whose session never opens.
    println!(
        "\nWriting the rules up front instead takes two, in this order — `initialize` names \
         no\ntool, so a tool-scoped rule alone is a handshake denied by `<default>`:\n  \
         agent-iap acl add --kind mcp --target {name} --methods initialize \\\n    \
             --methods 'notifications/*' --methods ping --methods 'tools/list' \\\n    \
             --paths '**' --action allow\n  \
         agent-iap acl add --kind mcp --target {name} --methods 'tools/call' \\\n    \
             --paths 'get_*' --action allow"
    );
    verify_after_write(&path, &name, verify)
}

fn remove_mcp_server(path: &Path, name: &str, prune: bool) -> Result<()> {
    let removal = enroll::remove_mcp_server(path, name, prune)?;
    println!("Removed MCP server `{name}` from {}.", path.display());
    println!("`agent-iap mcp --server {name}` has nothing to bridge now.");
    report_removal(&removal, name);
    reload_notice("the running proxy still relays to it");
    Ok(())
}

/// The flags of `agent-iap acl add`, carried together.
struct AddRule {
    path: PathBuf,
    name: Option<String>,
    agent: String,
    kind: String,
    target: String,
    any_target: bool,
    methods: Vec<String>,
    paths: Vec<String>,
    action: ActionArg,
    expires_in: Option<String>,
    days: Vec<String>,
    hours: Vec<String>,
    tz: Option<String>,
}

fn add_rule(options: AddRule) -> Result<()> {
    let expires = options
        .expires_in
        .as_deref()
        .map(|ttl| enroll::parse_ttl(ttl).map(|delta| chrono::Utc::now() + delta))
        .transpose()
        .context("--expires-in")?;
    let schedule = agent_iap::schedule::Schedule::from_parts(
        &options.days,
        &options.hours,
        options.tz.as_deref(),
    )
    .context("--days/--hours/--tz")?;

    enroll::add_rule(
        &options.path,
        &enroll::RuleSpec {
            name: options.name.as_deref(),
            agent: &options.agent,
            kind: &options.kind,
            target: &options.target,
            methods: &options.methods,
            paths: &options.paths,
            action: options.action.as_str(),
            expires,
            schedule: schedule.clone(),
            any_target: options.any_target,
        },
    )?;

    let count = enroll::rule_count(&options.path)?;
    println!(
        "Added rule {count} of {count} to {}: {} {} {} on `{}` for `{}`.",
        options.path.display(),
        options.action.as_str(),
        options.methods.join(","),
        options.paths.join(","),
        options.target,
        options.agent,
    );
    // Position is the whole semantics of an ACL, so say it rather than making
    // the operator infer it from the file.
    println!("Rules match in file order and the first match wins, so this one is checked last.");
    if let Some(expires) = expires {
        // A deadline nobody can see coming is a call that stops working for no
        // visible reason, so print the wall-clock time rather than the length.
        println!(
            "It stops applying at {} — after that, whatever is behind it decides.",
            expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        );
    }
    if let Some(schedule) = schedule {
        println!(
            "It applies only {schedule} ({}). Outside that, whatever is behind it decides.",
            schedule.status(chrono::Utc::now())
        );
    }
    Ok(())
}

/// Wipe the rule list and write the default that decides in its absence.
fn reset_rules(path: &Path, to: enroll::ResetTo, yes: bool) -> Result<()> {
    let action = to.action();
    // Read before asking, so the question names what is about to go rather
    // than asking an operator to confirm a number they have to go and look up.
    let count = enroll::rule_count(path).unwrap_or(0);
    if !yes {
        let question = match count {
            0 => format!(
                "Set `acl_default` to `{action}` in {}? There are no rules to remove.",
                path.display()
            ),
            _ => format!(
                "Delete all {} from {} and set `acl_default` to `{action}`?",
                plural(count, "rule"),
                path.display()
            ),
        };
        if !confirm(&question, "--yes")? {
            println!("Nothing changed.");
            return Ok(());
        }
    }

    let reset = enroll::reset_acl(path, to)?;

    // The rules by name, because this is the last place they exist. A count
    // is no help to the operator reconstructing the list afterwards, and
    // reconstructing it is the expected next step: strict mode is where you
    // start from, not where you stay.
    match reset.removed.len() {
        0 => println!("No rules to remove in {}.", path.display()),
        _ => {
            println!(
                "Removed {} from {}:",
                plural(reset.removed.len(), "rule"),
                path.display()
            );
            for rule in &reset.removed {
                println!("  {rule}");
            }
        }
    }
    match reset.was_default == reset.now_default {
        true => println!("`acl_default` was already `{action}`, and still is."),
        false => println!(
            "`acl_default` was `{}`, and is now `{action}`.",
            reset.was_default
        ),
    }
    match to {
        enroll::ResetTo::Ask => {
            println!("Nothing matches now, so every request stops on a human at the console.");
            println!(
                "Answer them as they arrive — `a` allows one, and a standing answer writes the \
                 rule back. `agent-iap acl add` still does too."
            );
        }
        enroll::ResetTo::Deny => {
            println!("Nothing matches now, so every request is denied, and nothing is asked.");
            println!(
                "Build it back up with `agent-iap acl add` — the audit log has what was being \
                 used."
            );
        }
    }
    reload_notice("the running proxy still decides by the old rules");
    Ok(())
}

/// Ask before something there is no undoing, or refuse to guess.
///
/// A prompt only protects anybody where there is somebody to read it. With
/// stdin redirected there is not, and a command that took silence for consent
/// is one a script runs by accident — so that case names the flag instead of
/// assuming either answer.
fn confirm(question: &str, flag: &str) -> Result<bool> {
    use std::io::{IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        bail!("{question}\nNothing here to ask at — pass `{flag}` to mean it.");
    }
    print!("{question} [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn remove_rule(path: &Path, index: usize) -> Result<()> {
    let removed = enroll::remove_rule(path, index)?;
    let rule = &removed.rule;
    println!(
        "Removed rule {index} from {}: {} {} {} on `{}` for `{}`.",
        path.display(),
        rule.action,
        rule.methods.join(","),
        rule.paths.join(","),
        rule.target,
        rule.agent,
    );
    if removed.remaining == 0 {
        println!(
            "No rules left, so every request falls through to `acl_default` — which this file \
             says is `{}`.",
            enroll::acl_default(path)?
        );
    } else if index == removed.remaining {
        // It was the last one, so nothing behind it moved.
        println!(
            "{} left, still numbered as they were.",
            plural(removed.remaining, "rule")
        );
    } else {
        println!(
            "{} left, and every rule after this one has moved up by one. Removing another means \
             re-reading `agent-iap list acl` first.",
            plural(removed.remaining, "rule")
        );
    }
    reload_notice("the running proxy still decides by the old rule");
    Ok(())
}

fn gen_token(id: &str, clipboard: ClipboardArg) -> Result<()> {
    let token = identity::generate_token()?;
    let hash = identity::token_hash(&token);
    show_token(
        "Give this token to the agent — it is not any upstream credential:",
        &token,
        clipboard,
    );
    println!("Add this to your policy file:\n");
    println!("[[agents]]");
    println!("id = \"{id}\"");
    println!("token_sha256 = \"{hash}\"");
    println!("# targets = [\"anthropic\"]   # optional: restrict which upstreams it may address");
    Ok(())
}

/// The log an `audit` subcommand should read: the one named on the command
/// line, or — since the policy file already says where the proxy writes — the
/// one it points at. Naming it is for the exceptions: a rotated file, or a log
/// copied off the host it was written on.
fn audit_log_path(path: Option<PathBuf>, config: &Path, must_exist: bool) -> Result<PathBuf> {
    match path {
        Some(path) => Ok(path),
        None => {
            let path = Config::audit_path_of(config)?;
            // A relative `audit.path` resolves against the working directory —
            // the proxy's when it wrote, ours when we read. Say where the name
            // came from, so a mismatch reads as that rather than a lost log.
            if must_exist && !path.exists() {
                bail!(
                    "no audit log at `{}` — that is `audit.path` from `{}`, and a relative path \
                     resolves against the current directory",
                    path.display(),
                    config.display()
                );
            }
            Ok(path)
        }
    }
}

fn verify_audit(path: &Path) -> Result<()> {
    let report = audit::verify_file(path)?;
    println!(
        "{} entries verified — the hash chain is intact.",
        report.entries
    );
    if let (Some(first), Some(last)) = (report.first_ts, report.last_ts) {
        println!("covering {first} → {last}");
    }
    Ok(())
}

/// How often a follower looks for new lines. `tail -f` polls too; the log is
/// appended a line at a time and flushed, so this is the whole of the machinery.
const FOLLOW_POLL: std::time::Duration = std::time::Duration::from_millis(200);

struct TailOptions<'a> {
    lines: usize,
    follow: bool,
    agent: Option<&'a str>,
    target: Option<&'a str>,
}

impl TailOptions<'_> {
    fn filtered(&self) -> bool {
        self.agent.is_some() || self.target.is_some()
    }

    /// What a filtered view was narrowed to, for the "nothing here" note.
    fn scope(&self) -> Option<String> {
        match (self.agent, self.target) {
            (Some(agent), Some(target)) => Some(format!("agent `{agent}` and target `{target}`")),
            (Some(agent), None) => Some(format!("agent `{agent}`")),
            (None, Some(target)) => Some(format!("target `{target}`")),
            (None, None) => None,
        }
    }

    /// One log line as it should be shown, or `None` if it is out of scope.
    fn render(&self, line: &str) -> Option<String> {
        if line.trim().is_empty() {
            return None;
        }
        match serde_json::from_str::<audit::AuditEvent>(line) {
            Ok(event) => event
                .matches(self.agent, self.target)
                .then(|| format!("{} {}", event.ts, event.oneline())),
            // A line this build cannot parse is still evidence, so it is shown
            // verbatim — but it cannot be matched against a filter, and passing
            // it through a filtered view would misreport it as a hit.
            Err(_) if !self.filtered() => Some(line.to_string()),
            Err(_) => None,
        }
    }
}

fn tail_audit(path: &Path, options: &TailOptions) -> Result<()> {
    let mut tail = audit::Tail::open(path)?;
    let mut out = std::io::stdout().lock();

    if options.follow && !tail.is_open() {
        eprintln!("waiting for `{}` to appear", path.display());
    }

    // The first file read is the dump — the last N *matching* entries, because
    // `-n 20 --agent bravo` means bravo's last twenty, not whatever bravo did
    // inside the log's last twenty. Everything after it streams in full.
    let mut dumping = true;
    let mut matched = 0usize;

    loop {
        let batch = tail.read()?;
        if batch.rotated {
            eprintln!("`{}` was replaced — following the new file", path.display());
        }

        let rendered: Vec<String> = batch
            .lines
            .iter()
            .filter_map(|line| options.render(line))
            .collect();
        matched += rendered.len();

        let skip = if dumping {
            rendered.len().saturating_sub(options.lines)
        } else {
            0
        };
        for line in rendered.iter().skip(skip) {
            if !write_line(&mut out, line)? {
                return Ok(());
            }
        }

        if !options.follow {
            // A path handed in by name is read directly, so a typo lands here
            // rather than in the policy-file check that fronts the other route.
            if !tail.is_open() {
                bail!("no audit log at `{}`", path.display());
            }
            break;
        }

        if dumping && tail.is_open() {
            dumping = false;
            if matched == 0 {
                if let Some(scope) = options.scope() {
                    eprintln!("no entries for {scope} yet — waiting");
                }
            }
        }

        std::thread::sleep(FOLLOW_POLL);
    }

    if matched == 0 {
        if let Some(scope) = options.scope() {
            eprintln!("no entries for {scope}");
        }
    }
    Ok(())
}

/// `false` once the reader has gone away. `audit tail -f | head -5` is an
/// ordinary way to end a stream, not a failure to report as one.
fn write_line(out: &mut impl std::io::Write, line: &str) -> Result<bool> {
    match writeln!(out, "{line}") {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(false),
        Err(error) => Err(error).context("writing to stdout"),
    }
}

fn list_profiles(vendor: Option<&str>, output: OutputArg) -> Result<()> {
    let wanted = vendor.map(str::to_lowercase);
    let profiles: Vec<_> = profiles::catalog()
        .into_iter()
        .filter(|profile| {
            wanted
                .as_ref()
                .is_none_or(|vendor| profile.vendor.to_lowercase() == *vendor)
        })
        .collect();

    if profiles.is_empty() {
        // Silence here reads as "there are none", which is a different answer
        // from "that vendor is not one of the ones with profiles".
        bail!(
            "no profiles for vendor `{}` — `agent-iap profile list` shows every vendor there is",
            vendor.unwrap_or("")
        );
    }

    if matches!(output, OutputArg::Json) {
        let rows: Vec<_> = profiles
            .iter()
            .map(|profile| {
                serde_json::json!({
                    "id": profile.id,
                    "title": profile.title,
                    "vendor": profile.vendor,
                    "kind": profile.service.kind(),
                    "endpoint": profile.endpoint(),
                    "summary": profile.summary,
                    "access": profile.access.iter().map(|a| &a.name).collect::<Vec<_>>(),
                    "vars": profile.vars.iter().map(|v| &v.name).collect::<Vec<_>>(),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }

    let width = profiles.iter().map(|p| p.id.len()).max().unwrap_or(0);
    let vendor_width = profiles.iter().map(|p| p.vendor.len()).max().unwrap_or(0);
    println!(
        "{:<width$}  {:<vendor_width$}  KIND  SUMMARY",
        "PROFILE", "VENDOR"
    );
    for profile in &profiles {
        println!(
            "{:<width$}  {:<vendor_width$}  {:<4}  {}",
            profile.id,
            profile.vendor,
            profile.service.kind(),
            profile.summary
        );
    }
    println!(
        "\n`agent-iap profile show <id>` for the detail, `profile add <id> --secret <ref>` to use one."
    );
    Ok(())
}

fn show_profile(id: &str) -> Result<()> {
    let profile = profiles::get(id)?;
    println!("{}  —  {}", profile.id, profile.title);
    println!("{}\n", profile.summary);
    println!("vendor      {}", profile.vendor);
    println!("kind        {}", profile.service.kind());
    println!("endpoint    {}", profile.endpoint());
    println!("default as  {}", profile.default_name);
    println!(
        "credential  {}\n            create one at {}",
        profile.credential.about, profile.credential.url
    );
    // What `verify` will do with this enrolment, before it is made. The absence
    // is as worth printing as the presence: it is the difference between a
    // check that proves the credential and one that proves DNS.
    match &profile.probe {
        Some(probe) => println!("verify      GET {probe}"),
        None => println!(
            "verify      nothing cheap and safe on file — `upstream verify` will reach \
             this service\n            without exercising the credential unless you pass \
             --path"
        ),
    }

    if !profile.vars.is_empty() {
        println!("\nVARIABLES");
        for var in &profile.vars {
            let default = match &var.default {
                Some(value) if value.is_empty() => " (optional)".to_string(),
                Some(value) => format!(" (default `{value}`)"),
                None => " (required)".to_string(),
            };
            println!("  --var {}=…{}\n      {}", var.name, default, var.about);
        }
    }

    // The scopes are written whichever level is picked; the rules under them
    // are not written at all unless `--grant` asks. Saying so here is the
    // difference between a catalogue entry and a promise.
    println!(
        "\nACCESS LEVELS  (the first is the default)\n  \
         The scopes are minted with the credential. The rules are what `--grant` would\n  \
         write — without it the service is enrolled and nothing is permitted, and the\n  \
         first call is the one that asks."
    );
    for level in &profile.access {
        println!("  {}  —  {}", level.name, level.about);
        for scope in &level.scopes {
            println!("      scope  {scope}");
        }
        for rule in &level.rules {
            println!(
                "      {:<5} {} on {}",
                rule.action,
                rule.methods.join(", "),
                rule.paths.join(", ")
            );
        }
    }

    if profile.service.kind() == "mcp" {
        println!(
            "\n  With `--grant`, an MCP profile writes a session rule allowing {} in front\n  \
             of the tool rules: `initialize` names no tool, so tool-scoped rules alone are a\n  \
             server whose handshake is denied by `<default>`.",
            profiles::MCP_SESSION_METHODS.join(", ")
        );
    }

    if let Some(note) = &profile.note {
        println!("\nNOTE\n  {note}");
    }
    Ok(())
}

fn add_profile(
    path: &Path,
    id: &str,
    options: profiles::AddOptions,
    verify: VerifyArg,
) -> Result<()> {
    let profile = profiles::get(id)?;
    add_from_profile(path, &profile, &options, verify)
}

/// Write a profile out and say what landed. Shared with `upstream add
/// --profile`, so the two doors to one enrolment report the same thing.
fn add_from_profile(
    path: &Path,
    profile: &profiles::Profile,
    options: &profiles::AddOptions,
    verify: VerifyArg,
) -> Result<()> {
    let added = enroll::checked(path, !verify.no_check, || {
        let added = profiles::add(path, profile, options)?;
        // A dry run wrote nothing, so there is nothing to read back.
        let name = added.plan.is_none().then(|| added.name.clone());
        Ok((added, name))
    })
    .map_err(no_check_hint)?;

    if let Some(plan) = &added.plan {
        println!("{plan}");
        println!("# nothing was written — drop `--dry-run` to apply this.");
        return Ok(());
    }

    println!(
        "Added `{}` ({}) to {} at access level `{}`.",
        added.name,
        added.kind,
        path.display(),
        added.access
    );
    println!("  endpoint  {}", added.endpoint);
    for scope in &added.scopes {
        println!("  scope     {scope}");
    }
    if added.granted {
        println!("  rules     {}", added.rules.join(", "));
    }

    if let Some(note) = &added.note {
        println!("\n{note}");
    }

    // The access level picked the scopes whether or not it wrote a rule, so
    // saying "access level `read`" and stopping would read as a grant. What
    // was and was not permitted is the whole of what this command decided.
    if !added.granted {
        print!(
            "{}",
            first_call_notice(path, &added.name, profile.service.kind())?
        );
        println!(
            "\n  agent-iap profile add {} --as {} --access {} --grant\n  \
             # the reviewed rules for this level, as a standing grant, if that is what you want",
            profile.id, added.name, added.access
        );
    }

    println!(
        "\nNext:\n  agent-iap agent add <agent-id> --target {}   # mints its token\n  \
         agent-iap check --config {}                  # proves the credential resolves",
        added.name,
        path.display()
    );
    verify_after_write(path, &added.name, verify)
}
