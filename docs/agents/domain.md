# Domain Docs

How the engineering skills should consume this repo's domain documentation when exploring the codebase.

## Before exploring, read these

- **`GLOSSARY.md`** at the repo root: what the words in the code and the tickets mean.
- **`docs/adr/`**: read ADRs that touch the area you're about to work in.
- **[docs/architecture.md](../architecture.md)**: how a request flows, and which module does what.
- **[THREAT-MODEL.md](../../THREAT-MODEL.md)**: what Promtect protects and what it doesn't. It's a promise to users, so a change to it is a decision.
- **[PRODUCT-CONTRACT.json](../../PRODUCT-CONTRACT.json)**: the approved names and claims, explained in [docs/product-contract.md](../product-contract.md). Tests read it. It stays as it is; code terms go to `GLOSSARY.md`.

If any of these files don't exist, **proceed silently**. Don't flag their absence; don't suggest creating them upfront. The `/domain-modeling` skill (reached via `/grill-with-docs` and `/improve-codebase-architecture`) creates them lazily when terms or decisions actually get resolved.

## File structure

One context:

```
/
├── GLOSSARY.md
├── docs/adr/
│   ├── 0001-event-sourced-orders.md
│   └── 0002-postgres-for-write-model.md
└── src/
```

## Use the glossary's vocabulary

When your output names a domain concept (in an issue title, a refactor proposal, a hypothesis, a test name), use the term as defined in `GLOSSARY.md`. Don't drift to synonyms the glossary explicitly avoids.

If the concept you need isn't in the glossary yet, that's a signal: either you're inventing language the project doesn't use (reconsider) or there's a real gap (note it for `/domain-modeling`).

## Flag ADR conflicts

If your output contradicts an existing ADR, `THREAT-MODEL.md` or `PRODUCT-CONTRACT.json`, surface it explicitly rather than silently overriding:

> _Contradicts ADR-0007 (event-sourced orders), but worth reopening because…_
