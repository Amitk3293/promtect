# Coding standards

Judgement calls that no check can make. The hard rules are in [AGENTS.md](../AGENTS.md) under "Never break these", how to test is in [TESTING.md](../TESTING.md). The reviewer reads this page too.

## When something goes wrong

- **A bad setting stops the program, unless it only keeps things comfortable.** A wrong body limit or port is an error. A wrong read timeout falls back to its default. Say in the doc comment which of the two it is, and why. Example: `src/net.rs`.
- **Refuse before you connect upstream, with a fixed text.** Never put a `JoinError`, a header value or a piece of the body in the message: a panic can carry request text. The test proves that no upstream connection was opened.
- **"I couldn't read it" is never zero.** A failed, blocked or interrupted request doesn't count as clean, and a dashboard that can't read the audit file answers 503 instead of zeros.

## Work and memory

- **Everything a client can make bigger gets a named limit:** record size, labels, findings per request, scans at the same time. When the limit is reached, refuse or write a marker to the audit file. Never cut off silently.
- **Scanning and file work run in `spawn_blocking`, behind a permit taken without waiting.** A started blocking task can't be cancelled, so a queue would only hide the overload.
- **A timeout in a test is a question about the product first.** The "flaky" timeout of issue 103 was a proxy that stood still. Don't raise the limit or change the test runtime before you know the reason.

## Detectors

- **A guard that drops a match looks at the whole value, never at a part of it.** `A9f83(Kd0)more` leaked because a piece of it looked like a function call. Keep the lists of placeholder words short.
- **Mask and check with the same chain.** Whatever takes part in masking also takes part in the scan afterwards, on the complete body and not on pieces.
- **Don't trust a match just because a detector returned it.** Check the range and the text before you use it to skip something. If it's wrong, block the request.

## Tests

- **A leak is proven from outside.** Send a made-up secret through the real proxy, then look for it in everything that comes out: the upstream request, the client reply, stderr and the audit file.
- **A guard has to be able to fail.** Search the raw file for what's forbidden instead of testing that one key is missing. Twice a check here stayed green because it could no longer find anything.
