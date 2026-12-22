The gateway rejected the WebSocket handshake before running the actor. No open turn was recorded. A browser sends the origin of the page opening the socket, not the WebSocket URL.

Check that the proxy preserves the client's `Host` and `Origin`. The host and port must match, using 80 for HTTP or 443 for HTTPS when a port is omitted. A missing `Origin` is allowed; a repeated, malformed or `null` value is not.

For a trusted page on another origin, list its exact HTTP or HTTPS origin without a trailing slash in `kronik.toml` and restart the gateway:

```toml
[gateway]
websocket_origins = ["https://app.example"]
```

This applies to every WebSocket route. Do not allow `"*"` on a gateway serving cookie-authenticated apps.

See also: `connections`.
