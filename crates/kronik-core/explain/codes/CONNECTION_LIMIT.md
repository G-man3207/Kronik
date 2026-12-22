The gateway refused to open a WebSocket or SSE connection because it reached a limit: in total (`[connections] max_open`, which the open-file limit can lower further), for the actor that the route names (`max_per_actor`), or for the client's address (`max_per_client`). No turn ran and nothing was recorded. The answer is 503 with `retry-after: 5`.

`max_per_client` counts connections by the peer's address. If the peer is in `[gateway] trusted_proxies`, the gateway counts the rightmost `X-Forwarded-For` address that is not itself a trusted proxy. Only a trusted proxy that forwards no such address is exempt from this limit. IPv6 addresses count per /64.

Clients should reconnect with jittered backoff. Operators who expect more connections raise the limits in `kronik.toml` and give the daemon a higher open-file limit (the shipped unit has `LimitNOFILE=65536`); `kronik doctor` warns when the open-file limit is below `max_open`.

    kronik doctor

See also: `connections`, `UNAVAILABLE`.
