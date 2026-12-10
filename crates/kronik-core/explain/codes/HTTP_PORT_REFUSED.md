The fetch URL names an explicit port, for example `https://api.example.com:8443`. An `http:` capability names only a host — a grant that itself spells a port is refused, because ports are not part of it — so no grant can cover another port of that host: it may be a different service than the one the operator intended. The guest gets `denied`, and the attempt is recorded in the turn. A fork denies such a fetch the same way when it has no recording of it, a `GET` to a host in `[fork] live_allowlist` included, and connects nowhere.

To fix it, fetch the scheme's default port by omitting `:port` from the URL. If the service has to stay on another port, give it a host name of its own that answers on the scheme's default port (for example a reverse proxy in front of it), fetch that name, and grant it as usual.

See also: `CAPABILITY_NOT_GRANTED`, `capability`, `effect`.
