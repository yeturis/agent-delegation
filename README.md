# Agent Delegation

Part of [Agent Kit](https://github.com/yeturis/agent-kit), a model-agnostic catalog of independent agent plugins and SDKs.

Rust SDK and CLI for task-scoped authority grants at an agent tool boundary.
It binds approval to one server, tool, resource, and canonical JSON argument
set. It does not authenticate users, define identity policy, or replace an
existing governance service.

**Approve one exact invocation, not an entire tool or agent.** The host retains identity and policy; this boundary records scoped evidence.

## Choose it when

- An approval must cover one exact server, tool, resource, and canonical JSON argument set, not a broad permission.
- A grant needs expiry, revocation, optional single use, and signed evidence that survives host-side verification.
- The host already owns identity and policy. This plugin does not authenticate users or replace an existing governance service.

Start with `cargo run -- help` to inspect the CLI, or run `cargo test --locked --offline --all-targets`. Pair it with [Agent Task-Bound Writes](https://github.com/yeturis/agent-task-bound-writes) when the current task must also match the proposed invocation.

## Security model

An `AuthorityGrant` records:

- principal, agent, and approver identities;
- exact `server`, `tool`, `resource`, and arguments;
- a SHA-256 hash of canonical invocation JSON;
- issue and expiry times, revocation epoch, and single-use behavior; and
- an optional parent grant.

Approval and receipt signatures use an Ed25519 host key. The boundary verifies
the approval before an invocation can proceed. It denies unknown grants,
malformed bindings, identity changes, argument changes, expiry, revocation,
replay, missing evidence, or invalid signatures. Single-use consumption and
receipts are persisted before the `allow` decision returns.

Child grants are attenuated copies: they retain the same principal, agent, and
exact invocation, cannot outlive their parent, cannot lower a parent's
single-use requirement, and must use the current revocation epoch.

The optional `PolicyAdapter` runs after the built-in checks. `CommandPolicyAdapter`
supplies the full grant and invocation as JSON on stdin. A command must exit
successfully and print `{"allowed":true}`; every other result denies.
Existing policy systems remain authoritative for their own rules.

## Rust SDK

```rust
use agent_delegation::{AuthorityGrant, BoundaryService, HostSigner};

let signer = HostSigner::from_hex("<64 hex characters>")?;
let service = BoundaryService::open("state.json", signer)?;
```

`HostSigner` accepts a 32-byte Ed25519 seed encoded as 64 hexadecimal
characters. Store this file as a host secret and use `--public-key` only for
offline receipt verification.

`BoundaryService::approve` stores signed approval evidence. `authorize`
returns a signed receipt only after all local checks, any optional policy
adapter, single-use reservation, and state persistence succeed.

## CLI

Run `cargo run -- help` for the complete contract. A typical sequence is:

```text
agent-delegation make-grant --request request.json --output grant.json
agent-delegation approve --state state.json --key host.key --grant grant.json
agent-delegation check --state state.json --key host.key \
  --grant-id grant-1 --principal principal.json --agent agent.json \
  --invocation invocation.json
```

The host key file contains 32 raw key bytes as lowercase or uppercase hex.
Generate one with a host-appropriate secrets facility; for example, OpenSSL:

```text
openssl rand -hex 32 > host.key
```

For command-policy integration:

```text
agent-delegation check ... \
  --policy-program ./governance-check \
  --policy-arg --tenant \
  --policy-arg production
```

The adapter treats a missing command, process failure, invalid JSON, or absent
`allowed: true` as a denial. This seam adds governance evidence; it
does not replace the governance command.

Use `set-epoch` for an epoch-wide key rotation/revocation event. Use
`revoke-grant` for one persisted grant. A new grant must carry the current
epoch. State writes use a same-directory replacement file and canonical
JSON-derived binding hashes.

Mutations acquire a state-directory lock and reload persisted state before
checking authority. A stale lock from a crashed host fails closed; remove it
only after confirming no process still owns it. Single-use ancestors are
consumed with their descendants, and revoked ancestors deny child grants.

## Plugin manifest

`plugin.json` describes the executable, SDK, commands, and fail-closed policy
seam for plugin hosts.

## Build and test

```text
cargo fmt --all -- --check
cargo test --locked --offline --all-targets
cargo clippy --locked --offline --all-targets -- -D warnings
```

## License

MIT. See [LICENSE](LICENSE).
