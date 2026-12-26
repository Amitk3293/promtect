# Promtect

A local proxy in Rust. It masks secrets in requests to AI tools and restores them in the reply. This repository is public.

- How a request flows: [docs/architecture.md](docs/architecture.md)
- What it protects and what it doesn't: [THREAT-MODEL.md](THREAT-MODEL.md)
- Every setting: `promtect --help`, the text is in `src/main.rs`
- Judgement calls for code and tests: [docs/coding-standards.md](docs/coding-standards.md). Read it before writing code.

## Commands
Build and test in Docker, not on the host.

- `make docker-test`: format check, Clippy and all Rust tests.
- One test: `docker compose -f docker-compose.test.yml run --build --rm test cargo test <name>`
- The other suites, also in Docker: `make provider-harness`, `make dashboard-browser-test`, `make release-readiness-test`. What each one proves is in [TESTING.md](TESTING.md).

## Never break these
- Masking never panics. No `unwrap`, `expect`, `panic!` or `unsafe` that a request can reach.
- A bad setting stops the program. A failed audit write never stops masking.
- Every request gets its own vault. No secret value in a log, an error, a metric or the audit file.
- Whether a body is scanned depends on its bytes being valid UTF-8, never on its `Content-Type`.
- Detectors use the `regex` crate only. It has linear run time, so a hostile body can't hang the proxy.
- A missed secret is a leak. When the context is clear, mask too much rather than too little.

## When you change something
- **A detector:** follow [CONTRIBUTING.md](CONTRIBUTING.md), but test with `make docker-test` instead of the `cargo` and `make lint` commands there. Add a row to `docs/detectors.md` and raise both counts in `PRODUCT-CONTRACT.json` and `tests/product_contract.rs`. Tests fail without them.
- **Test secrets:** always made up. GitHub blocks a push with `sk_live_` and 24 or more characters after it, so keep them shorter.
- **README, FAQ or licensing FAQ:** `tests/release-readiness/inside.sh` checks exact sentences in them.
- **Public claims:** only what `PRODUCT-CONTRACT.json` approves. Say "source-available", never "open source". Nothing commercial goes in this repository.
- **Number of detectors:** don't write it in other texts, it changes with every release.

## Git
- Once per clone: `git config core.hooksPath .githooks`. The hook raises the patch version when code or tests change.
- Branch from `staging`, pull request into `staging`. Never push to `main`. Details are in [CONTRIBUTING.md](CONTRIBUTING.md), releases in [RELEASING.md](RELEASING.md).

## Agent skills
- Factory roles & HITL: build slices with `ticket-builder` (`~/amit/home/roles/builder.md`), review with `/cold-review` (plus `antigravity` Neon `cold-qa-reviewer` with `orca browser` on risky/visual changes), and flag ready PRs via `orca worktree set --worktree active --workspace-status in-review --unread --comment '<1-line status>' --json`.
- Issue tracker: GitHub Issues. See [docs/agents/issue-tracker.md](docs/agents/issue-tracker.md).
- Triage labels: the five default names. See [docs/agents/triage-labels.md](docs/agents/triage-labels.md).
- Domain docs: one context, `GLOSSARY.md` and `docs/adr/` once there is something to write. See [docs/agents/domain.md](docs/agents/domain.md).
