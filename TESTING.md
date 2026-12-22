# Testing

Every change keeps the whole suite green and adds or updates tests for the
behaviour it changes. What each single test proves is written in the tests.

## The layers

| Layer | Where | What it proves | Run |
|---|---|---|---|
| Unit | `src/**`, `#[cfg(test)]` | Each module alone: detectors, vault, masking, audit, metrics | `cargo test` |
| Integration | `tests/*.rs` | The real proxy over HTTP against a mock upstream: no secret arrives, the reply is restored, auth headers pass unchanged, bad or oversized requests are refused | `cargo test --test proxy_integration` |
| Property | `tests/property.rs` | Random inputs: `restore(mask(x)) == x`, no planted secret in a masked body, streamed restore equals whole-buffer restore | `cargo test --test property` |
| Smoke | `scripts/smoke.sh` | The real binary against a dead upstream: a clean 502, a mask event, no secret in the audit file | `make smoke` |
| Dashboard in a browser | `tests/dashboard-browser/` | The embedded dashboard in Chromium: desktop, mobile, keyboard, strict and restore mode, 413 and 415 outcomes | `make dashboard-browser-test` |
| Providers and real tools | `tests/provider-harness/` | Provider protocols and pinned real CLIs, without credentials, on an internal network. See [its README](tests/provider-harness/README.md) | `make provider-harness` |
| Release | `tests/release-readiness/` | Packaging, clean install, selftest, and that tampered archives are rejected | `make release-readiness-test` |

The last three run in Docker only. `make docker-test` runs the format check,
Clippy and all Rust tests in Docker with the pinned toolchain.

CI runs every layer on each pull request and each push to `main`, plus
`cargo audit`. Coverage
(`make coverage`, needs `cargo install cargo-llvm-cov`) is only reported and
never fails a build.

## Rules

- **New detector:** at least one positive and one negative case. See
  [CONTRIBUTING.md](CONTRIBUTING.md).
- **Changed proxy behaviour:** update or extend `tests/proxy_integration.rs`.
- **New invariant:** prefer a property test over a single example. It covers the
  whole input space.
- **Never weaken an assertion** to make a test pass. Fix the code instead. A
  relaxed assertion is a hidden regression.
