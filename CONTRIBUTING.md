# Contributing to agentmetry-guard

Guard is a small Rust binary with a strict evidence policy, so contributions
stay small too. Work in slices: claim a task on the
[contribution issue](https://github.com/blitzcrieg1/agentmetry-guard/issues/6),
one slice per pull request. Program rules follow the standing bounty in the
[main repository](https://github.com/blitzcrieg1/agentmetry/issues/454);
cash rewards apply only in separately announced rounds.

## Gates

Every pull request is expected to pass, on the platform it targets:

```sh
cargo test --locked
cargo clippy --all-targets -- -D warnings
cargo build --locked --release && bash scripts/smoke.sh ./target/release/agentmetry-guard
```

CI runs the suite on Linux and Windows. macOS-specific slices are verified by
a contributor on macOS and enforced by the macOS CI job once it exists.

## Invariants

These are the product's guarantees. A pull request that weakens one is
rejected even when its tests pass.

- **Zero third-party crates.** The binary is std-only so its review surface
  stays small. Adding a crate requires explicit justification in the pull
  request: what it replaces, and what it costs in review and supply-chain
  risk.
- **Destination-only evidence.** Egress events carry the method, host, port
  and a `connection_established` marker. Never a URL, userinfo, path, query,
  header or body.
- **Fail-closed configuration.** Configuration errors, unknown or duplicate
  keys and broken symlinks are rejected, never defaulted to allow-all.
- **Synthetic data only.** Tests, traces and examples use synthetic markers.
  Real trails, real credentials and real user paths never enter the
  repository.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open a public issue for a
vulnerability.
