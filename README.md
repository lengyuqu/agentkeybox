# AgentKeybox — AI agents use your existing vault

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.txt)
[![Release](https://img.shields.io/github/v/release/lengyuqu/agentkeybox?include_prereleases&label=release)](https://github.com/lengyuqu/agentkeybox/releases/latest)
[![Platform](https://img.shields.io/badge/platform-macOS%20%C2%B7%20Windows%20%C2%B7%20Linux-lightgrey)](AGENTKEYBOX.md)
[![MCP](https://img.shields.io/badge/MCP-server-green.svg)](#mcp-server-for-agent-frameworks)

**English** · [简体中文](README.zh-CN.md)

AgentKeybox (`akb`) is the way an AI agent uses a [Vaultwarden](https://github.com/dani-garcia/vaultwarden) or Bitwarden vault you already run. Passwords, TOTP seeds, SSH keys, and passkeys stay in that vault. The agent works with an item's name (`ref:github/ci`). The program that needs the secret receives the value.

Coding agents run commands, and those commands need secrets: push code, call an API, open a database, pass a second factor. Once a secret is pasted into the chat, written into a `.env`, or placed on the command line, it remains in the model context, the transcript, and the shell history. AgentKeybox separates the three jobs:

- **The agent picks the item.** It sees the name, username, folder, and purpose.
- **The program that needs the secret receives it.** `akb run` places the value in that process's environment. The command is started directly, and the value stays out of the conversation.
- **A person unlocks.** The master password is typed in your own terminal. By default, locking the screen pauses vault access. Unlocking the screen resumes access if the session is still valid. After an idle or maximum session timeout, you must unlock the vault again.

The vault stays on your server. This machine keeps an encrypted cache, and the session key lives in the operating system's credential store. The built-in [MCP](#mcp-server-for-agent-frameworks) server gives Cursor, Claude Code, and other clients the same boundary: they can find items, inject secrets, and sign passkeys, while secret fields stay in the local process.

> **Status: experimental development build.** End-to-end tested against real Vaultwarden, but not a security guarantee and not a production release. See [Security model & limitations](#security-model--limitations) and the full [verification log](AGENTKEYBOX.md).

## Table of contents

- [Features](#features)
- [Quick start](#quick-start)
- [Credential injection with `akb run`](#credential-injection-with-akb-run)
- [Credential proxy for HTTP clients](#credential-proxy-for-http-clients)
- [MCP server for agent frameworks](#mcp-server-for-agent-frameworks)
- [Security model & limitations](#security-model--limitations)
- [How AgentKeybox compares](#how-agentkeybox-compares)
- [FAQ](#faq)
- [Building from source](#building-from-source)
- [Documentation](#documentation)
- [Source and license](#source-and-license)
- [Security reports](#security-reports)

## Features

| Area                             | What you get                                                                                                                                                                                                                                                                                 |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Agent-safe secrets**           | `akb run` injects values into child-process env vars and redacts them from stdout/stderr; values never enter the agent's context, conversation, or logs                                                                                                                                      |
| **Local credential proxy**       | `akb proxy` serves loopback routes that attach a vault credential to outbound HTTP requests. The agent's own process never receives the value — useful when a tool only speaks HTTP                                                                                                           |
| **MCP server**                   | `akb mcp` for Claude Code, Cursor, and other MCP clients — find, create, rotate, and _use_ credentials, with no tool that returns a secret value                                                                                                                                             |
| **Password manager core**        | Search logins by text or URL, read metadata, generate/rotate passwords, soft-delete with restore — all against your own Vaultwarden server                                                                                                                                                   |
| **TOTP / 2FA**                   | Generate one-time codes from vault TOTP seeds; inject with `#totp`, including expiry-aware timing                                                                                                                                                                                            |
| **SSH keys**                     | Generate Ed25519 key pairs or import existing private keys; rotate keys; inject multi-line private keys as env vars                                                                                                                                                                          |
| **Passkeys (FIDO2/WebAuthn)**    | `passkey assert` to sign in and `passkey create` to register — the private key never leaves the vault                                                                                                                                                                                        |
| **Session & lock-screen gating** | Session key in the macOS Keychain, Windows Credential Manager, or Linux Secret Service (a private 0600 file on headless Linux, reported via `status`). Screen lock blocks reads by default on macOS, Windows, and local Linux graphical sessions. SSH, a TTY, and headless Linux have no lock screen, so only the idle and maximum session times apply there |
| **Configurable unlock prompt**   | `session unlock-hook` runs a command you choose (desktop notification, terminal) when a command finds the vault locked — never through a shell, never with secrets                                                                                                                           |
| **API key login**                | `auth login --apikey` for unattended hosts; the client secret only ever comes in over stdin                                                                                                                                                                                                  |
| **Audit log**                    | JSON-lines `audit.log` records which reference was used by which command, when — never the values                                                                                                                                                                                            |
| **Zero runtime deps**            | Prebuilt binaries need no Node.js, npm, or `bw` at runtime                                                                                                                                                                                                                                   |
| **Agent skill included**         | A ready-made [Claude-style agent skill](skills/agentkeybox/SKILL.md) teaching agents the "never touch the value" rules                                                                                                                                                                       |

## Quick start

### Install (prebuilt binaries)

**macOS Apple Silicon (arm64), via Homebrew:**

```sh
brew install lengyuqu/agentkeybox/agentkeybox
```

**Windows x64, via Scoop:**

```powershell
scoop bucket add agentkeybox https://github.com/lengyuqu/scoop-agentkeybox
scoop install agentkeybox
```

Both install the `akb` CLI and its platform helper in one directory; no Node.js, npm or `bw` is needed at runtime. Checksums are published in the [release notes](https://github.com/lengyuqu/agentkeybox/releases/latest).

### First commands

```bash
akb --profile home config server https://vault.example.com
akb --profile home auth login --email you@example.com   # master password is read hidden from the terminal
akb --profile home sync
akb --profile home account list --search github --json   # metadata only, never values
```

Then let an agent use a credential **without exposing it**:

```bash
akb --profile home run --env GH_TOKEN=ref:github/ci -- gh pr list
```

The value of `GH_TOKEN` exists only inside the child process environment. `gh` receives it; the agent's context and conversation logs never do.

## Credential injection with `akb run`

`run` is the primary way agents consume secrets:

```bash
akb --profile home run \
  --env GH_TOKEN=ref:github/ci \
  --env DB_USER=ref:db/prod#username \
  -- gh pr list
```

- `--env NAME=<reference>[#field]` — references are `ref:<exact-name>` or `id:<uuid>`; fields include `password`, `username`, `notes`, `private_key`, `totp`, `custom:<name>`.
- Values are resolved up front; if any reference fails, the command never starts.
- The command is executed directly, **not through a shell** — no argument interpretation, no expansion.
- Injected values are redacted from the child's stdout/stderr as `[REDACTED:<VAR>]`, covering raw, JSON-escaped, URL-encoded, base64, base64url and hex forms. This is best-effort leakage prevention, not a sandbox.
- Nothing is written to `.env`-style files; the command line only ever contains references.
- Exit codes pass through unchanged; `--json` distinguishes AKB errors from child exit codes.

## Credential proxy for HTTP clients

Some tools cannot take a secret from an environment variable — they only speak HTTP, and the agent has to drive them. `akb proxy` moves the value from the agent's process to AKB's own:

```bash
akb --profile home proxy route add github \
  --upstream https://api.github.com \
  --ref ref:github/ci \
  --header "Authorization: Bearer {value}"

akb --profile home proxy start --port 8787         # loopback only
curl -s -H "X-AKB-Token: $(akb --profile home proxy token --json | jq -r .data.token)" \
  http://127.0.0.1:8787/github/user
```

- `proxy start --detach` keeps it running in the background; `proxy status` and `proxy stop` find it through a small per-profile state file (port, pid, route names only).
- A route maps `/<name>/<path>` to one upstream origin. The path is forwarded as written; queries are kept.
- `{value}` is the route's field (default `password`); `{field:<name>}` reads another field of the same item, so one route can carry an authorization header and a username header.
- Headers the route declares replace the caller's, so a confused agent cannot swap in its own credentials. Absolute-form requests (`GET http://elsewhere/…`) are refused: the proxy is not an open relay.
- Every request needs the local `X-AKB-Token`, and requests carrying an `Origin` header are rejected, so a web page cannot drive the proxy through the user's loopback.
- Redirects are not followed. Values echoed back in textual responses are redacted; binary and compressed bodies are passed through unscanned.
- Each request resolves the credential again, so screen-lock and session gating apply immediately. `--cache` only shortens the lookup and re-checks the lock first; `totp` is never cached.
- The audit log records `op: "proxy"`, the route, method, path (no query) and upstream origin — never a value.

Routes are stored per profile in `proxy-routes.json` (references only, no values). The proxy terminates TLS itself, so clients that pin certificates are out of scope, and it only reaches upstreams that have a route.

## MCP server for agent frameworks

Register one MCP server and every agent framework can use your vault — with hard limits on what it can see:

```json
{ "mcpServers": { "agentkeybox": { "command": "/path/to/akb", "args": ["--profile", "home", "mcp"] } } }
```

| Tool                                                                | What it does                                                                                                      |
| ------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `akb_status`                                                        | Whether the vault is unlocked (it never asks the model for your master password)                                  |
| `akb_find` / `akb_show`                                             | Find and describe logins — **metadata only**                                                                      |
| `akb_run`                                                           | The only way to _use_ a credential: inject into env vars and run a command, output redacted                       |
| `akb_passkey_assert` / `akb_passkey_create` / `akb_passkey_discard` | Sign challenges, register passkeys, and undo a registration the site rejected; the private key stays in the vault |
| `akb_create` / `akb_rotate` / `akb_delete` / `akb_restore`          | Manage items — new values are generated by AKB or typed via stdin, never sent as tool arguments                   |

There is deliberately **no tool that returns a password, TOTP code, private key, or other secret field value**; the only field metadata exposes is the login's `username`. Need a code? Inject it with `akb_run` using `field: "totp"`. The `--read-only` flag keeps discovery, `akb_run` and passkey assert.

Use `akb_folders` to list folders and `akb_find` with `folder: null` to find unfiled imports. `akb_move` files existing items by ID. The CLI provides the same workflow through `folder list`, `account list --unfiled`, and `item move`.

Use `recursive: true` with a folder to search its subfolders. `akb_set_purpose` labels an existing item. For example, `akb_find` can filter a folder tree to `purpose: "api-token"`, then show the field to use for the token.

Use the returned `selector` directly as `ref`. Choose an `akb_run` field from `injectable_fields` or use the passkey tool listed in `operations`. `akb_find` returns 50 items per page by default (maximum 100). Pass `next_cursor` back as `cursor` with the same filters. For repository commands, supply an absolute `cwd`. Check `started`, `timed_out` and `child_exit_code` before retrying a command with side effects. To undo a rejected passkey registration, pass its `registration_id` to `akb_passkey_discard`.

For a generated rotation, choose a new non-secret `request_id` and pass it to `akb_rotate`, or use `akb item set <ref> --field password --generate --request-id <id>`. Retry in the same profile with the same ID and arguments. `replayed: true` confirms the earlier write. `ROTATION_UNCONFIRMED` means AKB could not verify the result and a replay will only check for confirmation. Keep the profile's `rotation-requests` receipts for historical retries.

## Security model & limitations

What AgentKeybox is designed to do:

- Keep credential values out of the agent's context, conversation records, and logs. The agent references `ref:github/ci`; only the child process ever holds the value.
- Store the session-recovery key in the macOS Keychain, Windows Credential Manager, or Linux Secret Service, and block reads by default when the screen locks or the session disconnects on macOS, Windows, and local Linux graphical sessions. On supported local Windows and Linux desktops, you can [grant time-limited access while locked](AGENTKEYBOX.md#手动授权锁屏期间使用). Session limits still apply. Standard macOS builds disable this option. SSH, a TTY, and a headless Linux host have no lock screen, so only the session time limits apply there. On a headless Linux host with no Secret Service the session key falls back to a private `0600` file in the profile directory — a deliberate downgrade that `status` reports as `session_store: file`.
- Optionally run a command you configure (`session unlock-hook`) when a command finds the vault locked, so a human is told an unlock is needed — the hook never goes through a shell and never receives secrets.
- Record a value-free audit trail (`audit.log`, 0600 on POSIX) of who used which reference and when.
- Soft-delete only: agents can trash items but never permanently destroy them.

What it is **not**:

- The redaction in `run` is best-effort, **not a sandbox for an untrusted agent** — an agent that deliberately transforms a value before printing it can still leak it.
- The proxy raises the bar rather than closing the gap: an agent that can reach a route can ask that upstream to do anything the credential allows, and only textual responses are scanned for leaks.
- Not yet verified against real browsers, real MCP clients, SSO/2FA-enrolled accounts, or organization-shared items; passkey creation is store-then-register, not atomic.
- No release-grade code signing/notarization yet. This is an **experimental development build**.

The full security boundary, platform notes (macOS/Windows/Linux), and the complete verification matrix live in [AGENTKEYBOX.md](AGENTKEYBOX.md) (Chinese).

## How AgentKeybox compares

|                                   | AgentKeybox                           | `bw` CLI + shell glue           | `.env` files / argv          | Cloud secret managers (Vault, KMS) |
| --------------------------------- | ------------------------------------- | ------------------------------- | ---------------------------- | ---------------------------------- |
| Designed for AI agents            | ✅ references, MCP, redaction         | ❌ prints values to stdout      | ❌ values visible everywhere | ⚠️ needs agent-side plumbing       |
| Secret never enters agent context | ✅ env injection + no-value MCP tools | ❌                              | ❌                           | ⚠️ depends on client               |
| Credential reaches the wire, not the tool | ✅ `akb proxy` loopback routes | ❌                     | ❌                           | ⚠️ differs per proxy               |
| Self-hosted / open source         | ✅ Vaultwarden, GPL-3.0               | ✅                              | n/a                          | ⚠️ varies                          |
| TOTP + SSH keys + passkeys        | ✅                                    | ⚠️ TOTP only (no SSH key items) | ❌                           | ❌                                 |
| Value-free audit log              | ✅                                    | ❌                              | ❌                           | ⚠️ varies                          |
| Extra server to run               | ❌ none                               | ❌ none                         | ❌ none                      | ✅ required                        |

## FAQ

**How do I let an AI coding agent use a password without putting it in the prompt?**
Store it in your Vaultwarden vault, give the agent the reference (`ref:github/ci`), and let it run `akb run --env NAME=ref:github/ci -- <command>`. The value is injected into the child process environment and never printed.

**Does AgentKeybox work with Vaultwarden / self-hosted Bitwarden?**
Yes — it is built for self-hosted Vaultwarden servers (HTTPS required). It speaks the Bitwarden vault format via the official GPL client stack.

**Can it log in without a master password (unattended / CI)?**
Yes, with a Bitwarden personal API key: `akb auth login --apikey --client-id user.xxx --client-secret-stdin`. The secret is read from stdin only. Note that this authenticates the account but does not decrypt the user key, so the vault stays `locked` and a master-password `auth unlock` is still needed to read items (upstream only auto-unlocks Key Connector accounts). Organization API keys and SSO (which needs a local browser) are not supported.

**How is this different from the official Bitwarden CLI (`bw`)?**
`bw` decrypts and prints values for a human at a terminal. AgentKeybox is built for the agent case: it returns metadata by default, exposes values only through env-var injection, ships an MCP server that cannot return secret values, and adds lock-screen gating plus a value-free audit log.

**Can the MCP server leak passwords to the model?**
No tool returns field values by design. Credentials are only used via `akb_run`, which passes them to a child process and redacts them from its output. (Redaction is best-effort; see limitations above.)

**Where is my data stored?**
Vault data stays with your Vaultwarden server; locally AKB keeps an encrypted vault cache under `~/.agentkeybox/profiles/`, with the session key in your OS keychain (or, on a headless Linux host without a Secret Service, a private `0600` file in that directory) and an audit log next to it. Details in [AGENTKEYBOX.md](AGENTKEYBOX.md).

**What does the proxy protect against, and what does it not?**
It keeps the value out of the calling process: an agent that can only reach `http://127.0.0.1:<port>/<route>/...` can use the credential against that one upstream, but never reads it. It does not stop the credential from being *used* — the agent can ask that upstream to do anything the credential allows — and only textual responses are scanned for leaks.

**Is it production-ready?**
Not yet — it's an experimental development build with a thorough testing record but real gaps (see [Security model & limitations](#security-model--limitations)).

## Building from source

Requires Node.js 24.17 or later and npm 11. From the repository root:

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run build:akb --workspace @bitwarden/cli
node apps/cli/build-akb/akb.js --help
```

The `./akb` launcher in the repository root can be used in place of `akb`. On Windows, run the build in a Visual Studio x64 developer shell so `cl.exe` is available. Windows and macOS packaging, testing, security boundaries and known limitations are documented in [AGENTKEYBOX.md](AGENTKEYBOX.md).

## Documentation

- [AGENTKEYBOX.md](AGENTKEYBOX.md) — full usage, acceptance criteria, verification matrix, security boundary (Chinese)
- [Agent skill for AI agents](skills/agentkeybox/SKILL.md) — teach Claude Code / compatible agents the safe-use rules
- [docs/cipher-types.md](docs/cipher-types.md) — vault item type notes
- [README.bitwarden.md](README.bitwarden.md) — upstream Bitwarden README
- [SECURITY.md](SECURITY.md) — reporting security issues

## Source and license

AgentKeybox is licensed under the [GNU General Public License v3.0](LICENSE.txt). Based on [Bitwarden clients](https://github.com/bitwarden/clients) CLI tag `cli-v2026.11.0`, commit `28b247ac34877882aaef4faea082a9f3bb201114`; upstream copyright and license notices are retained. Other third-party components may have their own licenses. Full attribution and the list of excluded components are in [NOTICE](NOTICE).

This repository contains only GPL-3.0 code. Bitwarden's separately licensed `bitwarden_license` commercial modules (Bitwarden License v1.0) are not present in any commit; commands that require those modules are outside this distribution. Bitwarden names and logos belong to their respective owners; this project is not an official Bitwarden product.

## Security reports

Please use GitHub's private vulnerability reporting for AgentKeybox-specific security issues. Do not include passwords, tokens or vault data in public issues. For issues in unmodified upstream Bitwarden components, consult the upstream project's security policy.
