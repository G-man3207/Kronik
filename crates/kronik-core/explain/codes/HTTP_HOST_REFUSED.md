The request sets a `Host` header that does not name its URL's host and port, for example `Host: admin.internal` on a fetch of `https://shared.example/x`. The capability is checked against the URL's host and Kronik connects there, but a reverse proxy, load balancer or virtual-host listener at that address routes by `Host`, so the request could reach a host no grant covers. A second `Host` header, and one holding a secret, are refused the same way. The guest gets `denied`, and the attempt is recorded in the turn; a fork denies such a fetch the same way when it has no recording of it. A `Host` header that names the URL's host in any letter case, and its port with or without the scheme's default one, is sent as given.

To fix it, leave the `Host` header out (Kronik sends the URL's authority), or set it to the URL's host and port. To reach another host, fetch that host's own URL and grant it.

See also: `CAPABILITY_NOT_GRANTED`, `HTTP_PORT_REFUSED`, `capability`, `effect`.
