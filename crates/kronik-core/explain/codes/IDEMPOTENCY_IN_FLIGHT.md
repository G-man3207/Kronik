A repeat with the same key in `[gateway] idempotency_header` (`Idempotency-Key` by default) waited for the original request until the gateway timeout. The original still completes.

Repeat the original request with the same input and key in that header. Once the original commits, the repeat gets the stored response without a new turn until `idempotency_ttl` expires (24 hours by default). After that, check history before retrying.

See also: `GATEWAY_TIMEOUT`, `IDEMPOTENCY_KEY_REUSED`.
