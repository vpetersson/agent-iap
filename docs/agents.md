# Agents

One proxy, many agents: what each of them can address, what a single run is
allowed to do, and what an agent handed nothing but a token can find out.

## How long a grant lasts

Policy is not a clock: a rule is true until you change it, an `ask` is answered
per call, and "remember for this session" dies with the process. Two things do
expire, and between them they are what "give it Google Analytics for the next
hour" means.

The agent's own credential expires under
[§ Workload identity](#workload-identity) — it trades its standing token for
one scoped to the work in front of it, valid for an hour at most, so the copy
left in a context window buys nothing once it lapses. The default mode is
`optional`; `required` is what turns that bound into one you imposed rather
than one the agent opted into.

The credentials the proxy mints *upstream* expire too
(`oauth2_client_credentials`, `service_account_jwt`), on the provider's clock.
The agent never sees those at all.

## What is exposed

`check` validates; `list` inventories. At twenty service accounts and MCP
servers on one proxy, "what does this front, and with whose credential?" is its
own question:

```console
$ agent-iap list upstreams
NAME       BASE URL                        AUTH                 CREDENTIAL
anthropic  https://api.anthropic.com       header x-api-key     op://Private/Anthropic API/credential
gcs        https://storage.googleapis.com  service_account_jwt  op://Private/GCP Service Account/credential
github     https://api.github.com          bearer               op://Private/GitHub/token
```

`agent-iap list` alone prints every section; `agents`, `upstreams`, `mcp`, `acl`
and `credentials` narrow it to one. ACL rules keep their position in the file,
because first match wins and that order *is* the policy. `credentials` is the
inventory of references — every credential the proxy holds, and which field of
which service reads it, with never a value:

```console
$ agent-iap list credentials
HOLDER             FIELD            REFERENCE
server             admin_token      file:/var/lib/agent-iap/admin-token
upstream anthropic auth.secret      op://Private/Anthropic API/credential
upstream gcs       auth.key_file    op://Private/GCP Service Account/credential
mcp notes          env.NOTES_TOKEN  op://Private/Notes/token
```

The question that actually matters once there is more than one agent is what a
single one of them can reach — `targets` and the ACL intersected:

```console
$ agent-iap list --agent ci-bot
Everything `ci-bot` can address. Rules are in match order — first match wins.

UPSTREAMS
NAME    BASE URL                AUTH    CREDENTIAL                 RULES
github  https://api.github.com  bearer  op://Private/GitHub/token  2
stripe  https://api.stripe.com  bearer  op://Private/Stripe/key    none
```

`RULES` counts the rules that could ever reach that target as this agent, so
`none` is the interesting value: `stripe` is in the agent's `targets`, which
reads like a grant, but no rule names it — every call falls through to the
default: denied under `deny`, held for approval under `ask`.

`--output json` gives the same inventory to something other than a human. All of
it reads only the policy file: no running daemon, no call to 1Password, and
credential *references* rather than resolved secrets. A `literal:` reference is
the credential rather than a pointer to one, so it prints as `literal:***`.

## Multiple agents

One proxy fronts many agents: they are the tenants, the upstream credential is
the shared thing they are kept away from, and the policy file is where the
difference between them is written.

```toml
[[agents]]
id = "claude-code"
token_sha256 = "…"

[[agents]]
id = "ci-runner"
token_sha256 = "…"
targets = ["github"]                # hard scope, checked before the ACL

# No `agent` key: this rule is every agent, including ones added later.
[[acl]]
target = "anthropic"
methods = ["POST"]
paths = ["/v1/messages"]
action = "allow"

# `agent` is a glob, so one rule can cover a fleet.
[[acl]]
agent = "ci-*"
target = "github"
methods = ["GET"]
paths = ["/repos/**"]
action = "allow"

# A grant with a deadline in it. Past `expires` this rule matches nothing and
# whatever is behind it decides instead — so the access ends on the clock
# rather than on somebody remembering to take it away.
[[acl]]
agent = "claude-code"
target = "github"
methods = ["POST"]
paths = ["/repos/acme/**"]
action = "allow"
expires = "2026-09-15T09:00:00Z"

# A grant with hours in it. Outside the window this rule matches nothing and
# whatever is behind it decides — here the backup agent can write to its bucket
# from 03:00 to 05:00 Stockholm time, every night, and is asked about (or
# refused) the rest of the day.
[[acl]]
agent = "backup"
target = "r2"
methods = ["PUT"]
paths = ["/backups/**"]
action = "allow"
schedule = { hours = ["03:00-05:00"], tz = "Europe/Stockholm" }
```

`expires` ends a grant once; `schedule` opens and closes one every week. They
combine — a window that also stops existing on a date — and either can sit on
`deny` or `ask` as well as `allow`: `deny` on `sat,sun` is a weekend freeze.
[§ Time-bound rules](enrolling.md#time-bound-rules) has the whole shape.

Each agent has its own token; the file holds only hashes, and two agents sharing
one is a startup error rather than a puzzle later. Every audit record names the
agent that caused it, so one interleaved log still answers per-agent questions:

```bash
agent-iap audit tail --agent ci-runner
agent-iap audit tail --agent ci-runner --target github

# `-f` follows, and the filter applies to the live stream too — one terminal
# per agent while a run is in flight.
agent-iap audit tail -f --agent ci-runner
```

Approvals are per agent too. A standing answer — "until quit" in the dialogue —
always names the agent that prompted it, however wide the rest of the scope is
set, so releasing a call for one agent never releases it for another.

Agents off this host need `[server.tls]`; without it their tokens are on the
wire in cleartext, and this is the process holding every upstream credential.

None of it needs a restart. Enrolling an agent, revoking one, rotating a leaked
token, adding an upstream, renewing a certificate — all of it reloads into the
running proxy, immediately from the console and within a second from a shell
([§ Reloading](policy-file.md#reloading)). Without a console attached nothing
is reading the file and a restart is what applies the change, which is what
every `rm` and `rotate` says on the way out.

What this does **not** do yet is **per-agent limits**: no rate limit, no
concurrency cap, no spend budget. The agents share one upstream credential and
therefore one quota and one bill, and one runaway agent is felt by all of them —
the audit log will tell you which one, afterwards.

## Workload identity

An agent token answers *who is calling*. It is long-lived, the same credential
for every call that agent will ever make, and says nothing about what any
particular piece of work needs — so a copy lifted out of a context window or a
crash dump is the agent's whole standing grant until somebody rotates it.

A **workload token** answers the other half: *what is this run allowed to do,
and until when*. The agent presents its agent token once, says which requests it
needs, and gets back a JWT this proxy signed that expires on its own and covers
nothing else.

```bash
# Exchange the standing credential for an hour of exactly what this run needs.
curl -s localhost:8080/_iap/token \
  -H "Authorization: Bearer $IAP_TOKEN" \
  -H 'content-type: application/json' \
  -d '{
        "workload": "nightly-summariser",
        "scope": [{ "target": "anthropic", "methods": ["POST"], "paths": ["/v1/messages"] }]
      }'
{
  "token": "eyJhbGciOiJFZERTQSIs…",
  "token_type": "Bearer",
  "expires_in": 3600,
  "lineage": "3f7c…", "generation": 0,
  "scope": [ … ]
}

# …and use it exactly where the agent token used to go.
curl -s localhost:8080/anthropic/v1/messages -H "Authorization: Bearer $WORKLOAD_TOKEN" …
```

Turn it on in the policy file:

```toml
[server.workload_identity]
mode = "required"      # off | optional | required
lifetime_secs = 3600   # ceiling as well as default; 60s–3600s
```

`optional` is the default and accepts either credential, so a fleet migrates
without a flag day — the audit log's `workload` field is empty for the calls
still running on a standing grant, which is how you tell when the migration is
finished. `required` is the posture worth landing on: the data plane takes
workload tokens only, and the agent token becomes a bootstrap credential whose
single remaining power is asking for one.

### The three properties

- **A scope can only narrow.** The ACL still runs on every request. The token
  says what the workload asked for; policy says what it may have; a call needs
  both. A rule you delete stops working immediately rather than at expiry. Which
  is why minting is not an approval step: asking for a wide scope gets a wide
  token and exactly the same set of allowed calls.
- **Renewal rotates.** `POST /_iap/token/renew` issues the next token in the
  lineage and retires the one that asked, in the same step. There is never a
  moment when two tokens in a lineage are live. A renewal may re-scope — that is
  the point of renewing rather than holding — and the new scope goes through the
  same checks the mint did, so an agent that lost a target in the meantime does
  not keep it by renewing.
- **Using a superseded token kills the lineage.** Either the workload raced its
  own renewal or somebody else is holding a copy, and from the proxy those are
  the same event. Both end the same way: the lineage is revoked, the log says
  `token_replayed`, and the agent has to come back to the mint. Renew *before*
  the token is on the wire in parallel, and this never fires.

`POST /_iap/token/revoke` ends a lineage early — the honest end of a finished
workload — and `GET /_iap/token` says what the token in your hand covers. All
four endpoints are on the control plane too, without the `_iap` prefix, because
the MCP bridge only ever sees that listener.

The signing key is generated per process and never leaves it; nothing is
persisted. A restart invalidates every outstanding token, which for a credential
measured in minutes is the right failure mode — the agents re-mint and carry on.

### What it costs

Two extra round trips an hour per workload, and an agent that has to handle a
401 by minting again. In exchange, the credential sitting in an agent's memory
for the next hour is worth an hour of one upstream's `/v1/messages` rather than
everything that agent is allowed to do, forever.

The MCP bridge does this on its own: when the daemon reports `workload_identity`
on `/health`, `agent-iap mcp --server github` exchanges its agent token for one
scoped to `github` alone, renews it two minutes before it lapses, and keeps the
agent token for nothing but asking again.

## The agent's token

`iap_request` over MCP needs no credential, but the programs an agent runs —
git, an SDK, `curl` — reach the same upstreams over the HTTP gateway, and that
takes the agent's own token. The commands an agent runs (`git-config`,
`git-credential`, `headers`, `gateway`, `mcp`) read it from the first of:

1. `--token`, or `IAP_TOKEN`;
2. `--token-file`, or `IAP_TOKEN_FILE`;
3. `token` in the config directory — `~/.config/agent-iap/token`, or under
   `$XDG_CONFIG_HOME` or `IAP_CONFIG_DIR` when those are set.

```bash
mkdir -p ~/.config/agent-iap
(umask 077; printf '%s\n' 'iap_...' > ~/.config/agent-iap/token)
```

A file is the better home. An agent's tool shell is often not a login shell,
so a token exported from a shell profile is simply not in it; the file is there
for every process, the MCP client's header helper and git read the same one
([§ MCP](mcp.md#the-gateway)), and a rotated token is picked up by the next
command without restarting anything. A file anybody but its owner may read or
write is refused, with the `chmod` that fixes it. The variable still wins, so a
setup that exports it works as before.

The gateway's `instructions` and `using-this-gateway` skill tell an MCP agent
the same thing: the gateway's address, the two headers, where the token is, and
that using it for those programs is intended rather than a way around the
proxy. Without that, an agent told only that it holds no credential concludes
it has none — and looking for one in its own configuration is, rightly, what an
agent's credential-exploration guard stops.

## Claude Code

Claude Code talks to the Anthropic API through `ANTHROPIC_BASE_URL`, so
pointing it at the proxy is two environment variables. The agent's IAP token
goes where the API key would:

```bash
export ANTHROPIC_BASE_URL=http://iap.internal:8080/anthropic
export ANTHROPIC_AUTH_TOKEN=iap_...                 # sent as Authorization: Bearer
# or: export ANTHROPIC_API_KEY=iap_...             # sent as x-api-key
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1  # telemetry and updates are not the proxy's
```

Either spelling is recognised. `x-api-key` is read as the agent's token only
when neither `Authorization` nor `X-IAP-Token` is present, and an `x-api-key`
that carried the token is dropped before the request leaves — the upstream sees
the real key the proxy attached and nothing else. `ANTHROPIC_AUTH_TOKEN` is the
quieter of the two: interactive Claude Code asks before it uses an
`ANTHROPIC_API_KEY` it did not see you log in with.

The upstream is the ordinary Anthropic one, and the calls Claude Code makes are
`POST /v1/messages` and `POST /v1/messages/count_tokens`, both with a
`?beta=true` query that the ACL does not look at.
`agent-iap init --template starter` writes the upstream and this rule; for an
existing file it is:

```toml
[[acl]]
name = "claude-code"
agent = "claude-code"
target = "anthropic"
methods = ["POST"]
paths = ["/v1/messages", "/v1/messages/count_tokens"]
action = "allow"
```

With that, every agent on the VLAN runs Claude Code holding only its own
token: the API key lives in the proxy, each call is attributed to the agent that
made it, and revoking one agent rotates nothing. To spread the load over more
than one API key, give the upstream a `pool`
([§ Several credentials for one service](policy-file.md#several-credentials-for-one-service)):
each request takes the next key, and a key that is rate limited is moved past
without Claude Code seeing the 429.

What this does not do:

- **It fronts API keys, not claude.ai logins.** A Claude Pro or Max
  subscription is one person's account; putting its OAuth token behind a proxy
  that several agents share, or rotating over several people's subscriptions,
  is account sharing under Anthropic's consumer terms. Use API keys from the
  Console — one organisation's, or one per workspace or organisation you run.
- **Pooling keys from one organisation does not raise its rate limit.**
  Anthropic's limits are per organisation; N keys in the same one share it.
  Within one organisation a pool buys key-level isolation and failover on a
  revoked key, not throughput.
- **No spend cap per agent.** The ACL cannot tell a cheap `/v1/messages` from an
  expensive one, and the proxy does not count tokens; use per-workspace limits
  in the Anthropic Console, one key per workspace, for that.

## Git

Git is a program rather than an SDK with a base URL, so it is pointed at the
proxy through its own configuration. With a `github-git` upstream enrolled
([§ Profiles](profiles.md)) and in the agent's `targets`:

```bash
agent-iap profile add github-git --secret op://Private/GitHub/token   # on the proxy's host

export IAP_URL=http://127.0.0.1:8080      # and the token in ~/.config/agent-iap/token
eval "$(agent-iap git-config)"
git clone https://github.com/acme/api.git # unchanged — it goes through the proxy
```

`git-config` writes nothing; it prints environment variables for that `eval`:

```bash
export GIT_CONFIG_COUNT=3
export GIT_CONFIG_KEY_0='url.http://127.0.0.1:8080/github-git/.insteadOf'
export GIT_CONFIG_VALUE_0='https://github.com/'
export GIT_CONFIG_KEY_1='credential.http://127.0.0.1:8080/github-git/.helper'
export GIT_CONFIG_VALUE_1=''
export GIT_CONFIG_KEY_2='credential.http://127.0.0.1:8080/github-git/.helper'
export GIT_CONFIG_VALUE_2='!'\''/usr/local/bin/agent-iap'\'' git-credential --proxy-url '\''http://127.0.0.1:8080'\'''
```

The first rewrites every `https://github.com/` URL to the upstream, so the
agent never needs to know the proxied address. The other two make
`agent-iap git-credential` git's credential helper for that prefix and nothing
else: the empty one clears the helpers configured before it, so a
`credential.helper = store` of your own is never handed the agent token to
write to `~/.git-credentials`. When the proxy answers git's first request with
`401` and a Basic challenge, git asks the helper, which answers with the token
from `$IAP_TOKEN` or the token file as the password — and only when git is
talking to the proxy's own address. The proxy takes the token from Basic as it
does from `Authorization: Bearer`, drops it, and github.com gets the profile's
`x-access-token:<PAT>`.

No setting holds the token, which is what makes the other form safe:
`agent-iap git-config --global | sh` writes the same three settings into
`~/.gitconfig`, so every later shell has them without an `eval` — the form to
use when each of an agent's tool calls is a fresh shell. Running either twice
leaves one copy. `git-config` reads the token once itself, so a missing or
world-readable token file is an error there rather than a `401` on the first
clone, and a `--token-file` it was given is written into the helper.

The address is `--proxy-url` (or `IAP_PROXY_URL`), then `IAP_URL`, then
`server.listen` in the policy file — where it also says if the upstream is not
in the file. `--upstream` names one enrolled under another name. Only
`https://github.com/` remotes are rewritten; an `ssh://` or `git@github.com:`
remote goes around the proxy and has no credential. A push is the profile's
`write` level, and is buffered up to `server.max_body_bytes`.

Git sends the first request of each command without a credential, because it
asks the helper only when challenged. That request is refused as
`missing_credentials` and is in the audit log like every refusal: one line from
`<anonymous>` per git command, just before the calls it then makes as the agent.

## Zero state

An agent handed a token and an address has everything it needs and no way to
find out what to do with it. The other two surfaces assume the explaining
already happened — an SDK reaches `/<upstream>` because a human set a base URL,
the gateway ([§ MCP](mcp.md)) because a human wrote it into a client config.

So the root of the proxy answers that. `GET /` with the token returns a skill
document generated from the running policy, for the agent that asked:

```console
$ curl -sH "Authorization: Bearer $IAP_TOKEN" http://127.0.0.1:8080/
# agent-iap

You have reached agent-iap 2026.9.0 at `http://127.0.0.1:8080`, as `claude`
(Claude Code).

This is an identity-aware proxy. It holds the credentials for the APIs below and
attaches them on the way out, after checking a policy and writing an audit
record. You are not holding any of those credentials, you do not need one, and
you should not go looking for one or ask a person for one …

## The short way: add this as an MCP server
…
## What you can reach

### `anthropic`

- proxied at `http://127.0.0.1:8080/anthropic/<path>`
- the API itself is `https://api.anthropic.com`
- the proxy attaches the credential — `header x-api-key` — and drops any you send

#### Rules that apply to you, in order

- **allow** `read-models` — GET `/v1/models`, `/v1/models/*`
- **ask a human** `confirm-sends` — POST `/v1/messages`
```

It offers MCP first, because for an agent that can add an MCP server that is the
shorter road: the catalog, the skills and the call itself arrive over one
connection, already structured, and the snippet is the address the agent
actually reached, ready to paste. The HTTP form is underneath for everything
else.

A client that turns out to *be* an MCP client is not handed prose at all. The
common misconfiguration — an MCP server entry pointing at the base URL rather
than at `/_iap/mcp` — is answered with a 307, which keeps the method and the
body, so the handshake frame it is already holding arrives at the gateway and
the connection simply works. A `GET /` asking for `text/event-stream` goes the
same way.

| | |
| --- | --- |
| `GET /` | the document — markdown, or `?format=json` for the same facts structured |
| `GET /.well-known/agent-iap` | the same, JSON by default |
| `GET /_iap/skill` | the document plus every skill behind it, as one file to save |
| `GET /_iap/skill/<name>` | one of them |
| `POST /` | 307 to `/_iap/mcp` |

Nothing here discloses more than the agent could learn by making one refused
call. The document is built per agent, so an agent granted a target no rule
names is told it can reach nothing when the default is `deny`, and that calls to
it stop for approval when the default is `ask`. Credential *schemes* are named;
credentials are not. Without a token the root says what this is and how to authenticate, and
nothing about the policy.

Reading it is an audit event. An anonymous read is not: it names no agent, no
upstream and no rule, which makes it `/_iap/health` with better prose.

The refusals follow the same rule. A request that names no upstream, or guesses
one wrong, comes back naming the upstreams that agent could have used:

```console
$ curl -sH "Authorization: Bearer $IAP_TOKEN" http://127.0.0.1:8080/gihtub/user
{"error":{"type":"unknown_upstream","message":"`gihtub` is not an upstream this
proxy fronts. Reachable from here: `anthropic`, `github`. `GET /` describes each
of them."},"proxy":"agent-iap"}
```
