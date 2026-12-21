An `http:` grant names a host, never a port. Outside loopback (`localhost`, `127.0.0.1`, `[::1]`), a fetch may use only the scheme's default port (80 for HTTP, 443 for HTTPS). For example, `http:api.example.com` allows `https://api.example.com:443` but not `https://api.example.com:8443`, which may reach a different service. The guest gets `denied`, and the attempt is recorded in the turn. A fork denies such a fetch the same way when it has no recording of it, a `GET` to a host in `[fork] live_allowlist` included, and connects nowhere.

To fix it, fetch the scheme's default port by omitting `:port` from the URL. If the service has to stay on another port, give it a host name of its own that answers on the scheme's default port (for example a reverse proxy in front of it), fetch that name, and grant it as usual.

See also: `CAPABILITY_NOT_GRANTED`, `capability`, `effect`.
