The admin listener recognizes the path, but not the method for that path. Unlike `BAD_REQUEST`, the request is well formed. The `Allow` response header lists the methods the path accepts.

Use `GET` for `/metrics` and `/healthz`, even if the monitor normally probes with `HEAD`. For an embedded UI asset, use `GET` for the content or `HEAD` for the headers alone.
