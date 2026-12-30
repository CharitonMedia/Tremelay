# Tremelay

**A local credential broker, so your AI agents can use your credentials without ever seeing them.**

You already give agents real authority: read these issues, push this branch, call
that API. Today that means pasting a token into a config file, an environment
variable, or an MCP server, and hoping nothing logs it, echoes it, or wanders off
to the wrong host with it.

Tremelay splits **possession** of a secret from **authority** to use it. You keep
credentials in a local encrypted vault. Each agent gets its own identity and its own
narrow, expiring, revocable grants — "GET anything under
`https://api.github.com/repos/you/yourrepo` with this token", "authenticate to
`git.example.com` as `git` with this SSH key". The agent asks Tremelay to perform
the operation; Tremelay performs it with the credential and returns only the result
the grant allows. The agent never receives the secret, there is no `getSecret` tool
to call, and every attempt — allowed or denied — lands in a hash-chained audit log.

> The broker possesses secrets. Agents possess capabilities.

Agents connect over MCP (`list_capabilities`, `describe_capability`,
`invoke_capability`), or over an ssh-agent socket for SSH signing. Everything is
local: one SQLite vault file, one user-only socket or named pipe, no server, no account, no telemetry.

## Demo

A real session against a throwaway vault. The secret is the literal string
`dummy-demo-secret`. Every command except `vault create` also writes one
`vault_unlock id=… result=allowed` line to stderr; those are trimmed here,
nothing else is.

```
$ tremelay vault create --path demo.db
vault_create id=d8df6f8230cf55a9a8b1b7c7df424f1a result=allowed
vault created

$ CRED=$(tremelay credential put --path demo.db --label "demo api key" --type api_key --secret-file ./secret)
credential_put id=649cee93880ae731b17ea858a439d7fe type=api_key result=allowed reasons=
health_assess id=649cee93880ae731b17ea858a439d7fe type=api_key result=allowed reasons=
649cee93880ae731b17ea858a439d7fe

$ AGENT=$(tremelay agent create --path demo.db --label claude-code)
agent_create agent=3a0f2de100565eb2e4be158fdb9a8201 grant= result=allowed
3a0f2de100565eb2e4be158fdb9a8201

$ GRANT=$(tremelay grant create --path demo.db --agent $AGENT --credential $CRED \
    --operation http_broker --resource https://api.github.com/repos/CharitonMedia/Tremelay \
    --method GET --inject bearer --expires 2030-01-01T00:00:00Z)
grant_create agent=3a0f2de100565eb2e4be158fdb9a8201 grant=a0f8b04d64d8ece4a56130feb2607ce9 result=allowed
a0f8b04d64d8ece4a56130feb2607ce9

$ tremelay capability list --path demo.db --agent $AGENT
capability_list agent=3a0f2de100565eb2e4be158fdb9a8201 grant= result=allowed
{"grant_id":"a0f8b04d64d8ece4a56130feb2607ce9","agent_id":"3a0f2de100565eb2e4be158fdb9a8201","credential_id":"649cee93880ae731b17ea858a439d7fe","operations":["http_broker"],"resource":"https://api.github.com/repos/CharitonMedia/Tremelay","created_at":"2026-10-14T04:20:00.618845291Z","expires_at":"2030-01-01T00:00:00Z","status":"active"}

$ tremelay capability authorize --path demo.db --agent $AGENT --credential $CRED \
    --operation http_broker --resource https://api.github.com/repos/CharitonMedia/Tremelay
capability_authorize agent=3a0f2de100565eb2e4be158fdb9a8201 grant=a0f8b04d64d8ece4a56130feb2607ce9 result=allowed
allowed a0f8b04d64d8ece4a56130feb2607ce9

$ tremelay capability authorize --path demo.db --agent $AGENT --credential $CRED \
    --operation http_broker --resource https://api.github.com/repos/someone/else
capability_authorize agent=3a0f2de100565eb2e4be158fdb9a8201 grant=a0f8b04d64d8ece4a56130feb2607ce9 result=denied_scope
denied_scope

$ tremelay grant revoke --path demo.db --id $GRANT
grant_revoke agent=3a0f2de100565eb2e4be158fdb9a8201 grant=a0f8b04d64d8ece4a56130feb2607ce9 result=allowed
a0f8b04d64d8ece4a56130feb2607ce9

$ tremelay capability authorize --path demo.db --agent $AGENT --credential $CRED \
    --operation http_broker --resource https://api.github.com/repos/CharitonMedia/Tremelay
capability_authorize agent=3a0f2de100565eb2e4be158fdb9a8201 grant=a0f8b04d64d8ece4a56130feb2607ce9 result=denied_revoked
denied_revoked

$ tremelay audit list --path demo.db --agent $AGENT --action capability_authorize
{"seq":12,"time":"2026-10-14T04:20:00.755379639Z","action":"capability_authorize","credential_id":"649cee93880ae731b17ea858a439d7fe","credential_type":"api_key","result":"allowed","agent_id":"3a0f2de100565eb2e4be158fdb9a8201","grant_id":"a0f8b04d64d8ece4a56130feb2607ce9","operation":"http_broker","class":"routine","severity":"info","hash":"bcf38c87bf3038dafc6f1b0c52be3cb6b213cd202096d481370373e3abf847ab"}
{"seq":14,"time":"2026-10-14T04:20:00.821094153Z","action":"capability_authorize","credential_id":"649cee93880ae731b17ea858a439d7fe","credential_type":"api_key","result":"denied_scope","agent_id":"3a0f2de100565eb2e4be158fdb9a8201","grant_id":"a0f8b04d64d8ece4a56130feb2607ce9","operation":"http_broker","class":"expected_denial","severity":"low","hash":"2d2432203b7bbacf562c4f0433090f0647037d746e6d689492c44f25e3b2d2b1"}
{"seq":18,"time":"2026-10-14T04:20:00.951247858Z","action":"capability_authorize","credential_id":"649cee93880ae731b17ea858a439d7fe","credential_type":"api_key","result":"denied_revoked","agent_id":"3a0f2de100565eb2e4be158fdb9a8201","grant_id":"a0f8b04d64d8ece4a56130feb2607ce9","operation":"http_broker","class":"replay","severity":"high","hash":"f8b19ee681e76b1b6fc813116232e732e57644d47ebd3afbefab0a8e23ce2cf1"}

$ tremelay audit verify --path demo.db
84d0bf149dc187c9517fd9a0afce2571fb4fad648cac25ebb5298e5cf68e27a4
```

Both denials exited non-zero, and no row carries a secret. The passphrase came
from `TREMELAY_PASSPHRASE`; interactively you get a no-echo prompt instead.

## Install

Tremelay needs the pinned Go toolchain (1.26.12, see [go.mod](go.mod)); `go install`
switches to it for you.

```
go install github.com/CharitonMedia/Tremelay/cmd/tremelay@v1.2.0
```

From a clone, `make build` or `go build -o tremelay ./cmd/tremelay` does the same
thing. Check the build with `tremelay version` (or `tremelay --version`).

The [v1.2.0 release](https://github.com/CharitonMedia/Tremelay/releases/tag/v1.2.0)
carries per-platform archives named `tremelay_<version>_<os>_<arch>.tar.gz` (or
`.zip` on Windows). Each archive unpacks to a binary named `tremelay`
(`tremelay.exe` on Windows) plus `LICENSE`, along with a CycloneDX SBOM and a
`SHA256SUMS` file — a checksum detects a corrupt download, not a substituted
release. It also carries one MCP Bundle per platform,
`tremelay-mcp_<version>_<os>_<arch>.mcpb`, for clients that install MCP Bundles
(see the [generic MCP quickstart](docs/quickstarts/generic-mcp.md#install-as-an-mcp-bundle)).
The release workflow produces keyless Sigstore build provenance for new
artifacts and ships a downloadable Sigstore bundle
(`tremelay_<version>.sigstore.json`) covering every archive, MCP bundle, SBOM,
`SHA256SUMS`, and `server.json` ([ADR 0031](docs/adr/0031-release-provenance.md)).
Historical releases (`v1.0.0` through `v1.2.0`) predate provenance signing and
remain checksum-only. For a signed release tag `<version>`, verify the exact
downloaded archive or MCP bundle in one command — always pinning
`refs/tags/<version>` so a branch dry-run artifact cannot pass as a release:

```sh
# With GitHub CLI (online, zero extra downloads):
gh attestation verify FILE \
  --repo CharitonMedia/Tremelay \
  --signer-workflow CharitonMedia/Tremelay/.github/workflows/release.yml \
  --source-ref refs/tags/<version> \
  --deny-self-hosted-runners

# With GitHub CLI using the shipped bundle (add --custom-trusted-root trusted_root.jsonl for offline verification):
gh attestation verify FILE \
  --bundle tremelay_<version>.sigstore.json \
  --repo CharitonMedia/Tremelay \
  --signer-workflow CharitonMedia/Tremelay/.github/workflows/release.yml \
  --source-ref refs/tags/<version> \
  --deny-self-hosted-runners

# With Cosign (no GitHub account or gh CLI required; requires Cosign >= v3.1.3 or >= v2.6.5):
# (On Cosign v2.6.5+, also pass --new-bundle-format; Cosign v3.1.3+ uses it by default.)
cosign verify-blob-attestation FILE \
  --bundle tremelay_<version>.sigstore.json \
  --type https://slsa.dev/provenance/v1 \
  --certificate-identity "https://github.com/CharitonMedia/Tremelay/.github/workflows/release.yml@refs/tags/<version>" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
```

`make release-dry` builds unsigned artifacts locally; see
[ADR 0027](docs/adr/0027-release-artifacts.md) and
[ADR 0031](docs/adr/0031-release-provenance.md). To check integrity against
`SHA256SUMS` (or on historical checksum-only releases), download the archive you
want and `SHA256SUMS` into one directory, then check that archive by name:

```sh
grep tremelay_v1.2.0_linux_amd64.tar.gz SHA256SUMS | sha256sum -c - &&
  tar -xzf tremelay_v1.2.0_linux_amd64.tar.gz &&
  ./tremelay version
```

On macOS, `shasum -a 256 -c -` in place of `sha256sum -c -`.

Name the file you downloaded. `sha256sum -c --ignore-missing SHA256SUMS` over
the whole list exits 0 when your archive is the one that failed to download
and some other listed file is present.

## Quickstarts

Copy-paste setup from install to first successful call, one page per client:
[docs/quickstarts/](docs/quickstarts/) (Claude Code, Codex, Hermes, generic MCP).

The shape is the same everywhere. `tremelay daemon --vault PATH` prompts for
your passphrase at a terminal (non-empty `TREMELAY_PASSPHRASE` works without a
prompt but is not recommended; see [passphrase from the
environment](docs/headless-daemon.md#passphrase-from-the-environment)) and then
serves agents on a user-only local socket; `tremelay agent create --token-file FILE` gives each agent its own bearer
token file, and `tremelay agent token issue|rotate|revoke` manage it later without
recreating the agent; `tremelay mcp --daemon --token-file FILE` is the stdio command the
client launches. `tremelay lock`, the idle timeout, or losing the process
zeroises the key. See [the headless daemon guide](docs/headless-daemon.md), or
[local stdio MCP](docs/local-stdio-mcp.md) for the per-launch pinentry path
instead. For SSH, [`tremelay ssh-agent`](docs/ssh-agent.md) publishes an
`SSH_AUTH_SOCK` that signs with a key that never leaves the daemon.

## What it does not do

Read this before you trust it with anything.

- **One human.** Single user, single vault. No multi-user, no orgs, no shared
  vaults, no team policy.
- **One machine.** A user-only Unix socket or Windows named pipe, and stdio;
  there is no network or remote MCP transport. `tremelay ssh-agent` is Linux and
  macOS only and fails closed on Windows.
- **The agent still reads broker responses.** An `http_broker` grant returns the
  status code, an allowlisted set of response headers, and up to 32 KiB of the
  body with the credential redacted in its common encodings (raw, URL with any
  mix of percent-escapes, base64, hex, JSON-escaped). A response that carries
  the credential inside the base64 of something longer is withheld whole. The
  agent never sees the credential, but it does see the
  data that credential unlocks — and anything in that body can be prompt
  injection (H1). A hostile upstream that deliberately re-encodes or splits the
  credential is not caught; grant only origins you trust with the credential.
- **No file uploads through the broker.** A brokered request with a multipart
  body (`multipart/form-data`, file uploads) is refused as `denied_malformed`.
  Send JSON or a urlencoded form instead.
- **An unlocked daemon trusts your uid.** While it is unlocked, any code running
  as you can use your agents' granted capabilities. Through Tremelay it still
  cannot read a credential, change a grant, or learn your passphrase, and
  everything it does is audited — but that is the boundary. On Linux the
  process also refuses same-user debuggers and writes no core file. On macOS
  and Windows it does not, so code running as you that attaches a debugger can
  read its memory.
- **Alerts only if you name a command; no automatic containment, no breach
  check.** Every attempt, allowed or denied, is written to the audit log.
  `tremelay daemon --alert-command /absolute/path` runs your command with the
  high-risk ones (see [the daemon guide](docs/headless-daemon.md#alerts));
  without it nothing tells you, and you read them with `tremelay audit list`.
  No agent is suspended automatically. `credential policy --compromise-opt-in`
  stores your choice, but this version ships no breach lookup, so no password
  is ever checked against one.
- **The audit log grows until you archive it.** Every attempt adds at least
  one row, and every unlock and every daemon reload reads and verifies all of
  them, so commands slow down as the log grows and the daemon holds it all in
  memory. Pacing caps how fast one agent can make attempts, at about 20 a
  second. `tremelay audit archive` moves the old rows to a file you keep; it
  never runs by itself. See
  [docs/vault-lifecycle.md](docs/vault-lifecycle.md#archive-old-audit-rows).
- **No interactive OAuth login flows, no browser form fill.** OAuth 2.0
  refresh-token brokering (`oauth_broker`,
  [ADR 0036](docs/adr/0036-oauth-refresh-token-broker.md)) exchanges vault-held
  refresh tokens for short-lived Bearer access tokens without exposing either
  token to agents; obtaining the initial refresh token remains a human
  control-plane step. Provider-assisted rotation (`tremelay credential rotate`,
  [ADR 0037](docs/adr/0037-provider-assisted-rotation.md)) is available on the
  human control plane behind a general `RotationProvider` interface with
  Cloudflare User API Tokens (`cloudflare_api_token`) as the first built-in
  provider. Read-only PostgreSQL query brokering (`db_query`,
  [ADR 0038](docs/adr/0038-database-session-brokering.md)) executes
  human-defined immutable statements with typed driver parameters and fixed
  column projections without exposing passwords, SQL, or sessions to agents
  (other database engines, writes/DDL, and arbitrary SQL remain excluded). The
  remaining items are in [VISION.md](VISION.md) and on the roadmap, not in v1.
- **No third-party audit.** No independent security review yet. New releases
  built by the release workflow carry keyless Sigstore build provenance bundles
  ([ADR 0031](docs/adr/0031-release-provenance.md)); historical releases
  (`v1.0.0`–`v1.2.0`) remain checksum-only. The audit chain is tamper-evident
  to *you*; nobody else checkpoints it.
- **`credential get` prints the raw secret.** That is the human control plane, by
  design — it is not reachable from any agent interface.
- **Legacy GitHub issue grants block unlock (H2).** A vault that still holds a
  pre-v1 `github_issue_state` grant will not unlock until that grant is revoked
  with the pre-v1 binary.

## Security

- [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md) — the rules that outrank
  convenience.
- [THREAT_MODEL.md](THREAT_MODEL.md) — who the adversary is, including the agent.
- [SECURITY.md](SECURITY.md) — reporting a vulnerability.

## Docs

[ARCHITECTURE.md](ARCHITECTURE.md) · [VISION.md](VISION.md) ·
[ADRs](docs/adr/) · [vault lifecycle](docs/vault-lifecycle.md) ·
[HTTP broker](docs/adr/0025-http-broker-v1.md) · [database broker](docs/database-broker.md) · [SSH signing](docs/ssh-agent.md) ·
[measured client integrations](docs/named-client-mcp-tests.md) ·
[what is in v1](V1.md) · [milestone history](MILESTONES.md)

`tremelay --help` prints the full command list.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md). Apache License 2.0; see [LICENSE](LICENSE).
