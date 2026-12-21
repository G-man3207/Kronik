The TLS certificate configured for the gateway cannot be used. It has expired, its PEM cannot be parsed, the certificate or private-key file cannot be read, or the private key is not the one the certificate was issued for. A TLS handshake with that material fails, so the gateway cannot serve HTTPS until it is replaced. `kronik doctor` reports this from the `tls` check (files or a cached ACME certificate) and from the `dns01_hook` check (a cached wildcard certificate).

Typical causes:

- `[tls] cert_file` or `key_file` is missing, unreadable, or not PEM.
- `cert_file` was replaced without `key_file`, or the reverse, so the key is not the certificate's.
- `cert_file` does not start with the certificate the key belongs to: in a chain, the server's certificate comes first.
- The certificate's not-after date has passed.
- The certificate cached for `[tls] acme_directory` is unreadable or has expired. Certificates cached for other ACME servers do not count.

To fix it, replace the files or let the gateway renew, then check again:

    kronik doctor
