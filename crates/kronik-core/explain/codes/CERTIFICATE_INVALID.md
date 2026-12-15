The TLS certificate configured for the gateway cannot be used. It has expired, its PEM cannot be parsed, the certificate or private-key file cannot be read, or the private key is not the one the certificate was issued for. A TLS handshake with that material fails, so the gateway cannot serve HTTPS until it is replaced. `kronik doctor` reports this from the `tls` check (files or a cached ACME certificate) and from the `dns01_hook` check (a cached wildcard certificate).

Typical causes:

- `[tls] cert_file` or `key_file` is missing, unreadable, or not PEM.
- `cert_file` was replaced without `key_file`, or the reverse, so the key is not the certificate's.
- `cert_file` does not start with the certificate the key belongs to: in a chain, the server's certificate comes first.
- The certificate's not-after date has passed.
- ACME renewal failed, so the cache still holds an expired certificate.

To fix it, replace the files or let the gateway renew, then check again:

    kronik doctor
