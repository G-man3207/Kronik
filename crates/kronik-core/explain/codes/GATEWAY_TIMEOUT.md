The gateway stopped waiting after `[gateway] timeout` (30 seconds by default). The 504 does not cancel the turn. It can still commit.

For an ordinary HTTP request to main, the retry hint names the header if the gateway accepted a key. Repeat the original request with the same input and the same nonempty key in that header (`[gateway] idempotency_header`, default `Idempotency-Key`). The repeat waits for the running turn or returns its saved response. After `idempotency_ttl` (24 hours by default), the same key can start another turn.

Without an accepted key, or if it may have expired, check the actor's history before retrying. Adding a key now cannot prevent a second turn. A missing result does not mean the turn stopped:

    kronik history billing/acme

Previews and WebSocket or SSE opens are never deduplicated, even with a key. Check the actor's history for an open. For a preview, inspect its own request count and samples with `kronik diff show <preview> --json`, not main's history.

See also: `IDEMPOTENCY_IN_FLIGHT`, `turn`.
