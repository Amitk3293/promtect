# Chaining Promtect with other proxies

Promtect only masks and restores — it does not care what the upstream does.
Point `PROMTECT_UPSTREAM` at another proxy and Promtect becomes the **first**
hop, so secrets are masked before anything else (token compressor, router,
corporate proxy) ever sees the request.

**Rule:** Promtect must be first in the chain (closest to your tool). It sees
plaintext, masks it, then forwards the clean request onward.

```
your AI tool ──▶ Promtect (mask) ──▶ <other proxy> ──▶ LLM
                         ◀── restore ──┘
```

## Promtect → Headroom (token compression) → Anthropic

```sh
# Headroom on 127.0.0.1:8788; Promtect in front on 18787
PROMTECT_PORT=18787 PROMTECT_UPSTREAM=http://127.0.0.1:8788 promtect &
ANTHROPIC_BASE_URL=http://127.0.0.1:18787 claude "refactor my S3 code"
```

Secrets are masked before Headroom; Headroom compresses an already-clean
context; Promtect restores the real values in the final response.

## Promtect → LiteLLM gateway → many models

```sh
PROMTECT_UPSTREAM=http://localhost:4000 promtect
# point your OpenAI-compatible client at http://127.0.0.1:8790
```

## Corporate proxies

Promtect ignores `HTTP_PROXY` and `HTTPS_PROXY` on purpose. A stale or hostile
proxy setting could otherwise receive your request together with its API key. A
gateway has to be chosen openly, as the upstream:

```sh
PROMTECT_UPSTREAM=https://ai-gateway.example.com promtect
```

This works for a gateway that accepts the API request itself. A classic forward
proxy, the kind that only tunnels HTTPS, is not supported.

## Notes

- `PROMTECT_UPSTREAM` always wins over `PROMTECT_MODE`.
- Trailing slashes are trimmed; Promtect appends your tool's full request path.
