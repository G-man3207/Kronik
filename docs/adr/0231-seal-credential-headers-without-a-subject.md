# 0231. Seal credential headers without a subject

- **Status:** Proposed. [The ruling on #2544](https://github.com/G-man3207/Kronik/issues/2544#issuecomment-7968313365) sets the policy; the key name and lifecycle below await acceptance.
- **Date:** 2026-12-22

## Context

A browser can offer a bearer token in `Sec-WebSocket-Protocol` before the
actor knows the user. Redacting reads (ADR 0230) does not protect the log.
Omitting the header would change what the actor sees on crash recovery and
replay ([build brief](https://github.com/G-man3207/Kronik/wiki/Build-Brief#invariants), I1 and I14).

## Decision

With privacy mode on, seal each credential header of HTTP requests and
responses, connection opens and accepts at record assembly. Keep a value's
own subject if present. Otherwise use `kronik:credential headers` as the
key owner. The space puts it outside the application subject alphabet.
It is not the turn's or connection's subject. It does not conceal an
otherwise public request line, or appear as a subject in turn JSON.

Use the existing v1 `Sealable` tag and ciphertext, keystore and encrypted
backup. No schema or format change needs a version bump or fixture. Shard
0 grants the key on demand with the same majority commit as any other key
(ADR 0181). The key lives with the installation. Rewrapping the master
key keeps it; no application or `privacy erase` can retire it. Destroy it
only by retiring the keystore and all its backups. Loss of the key is a
missing key, not an intentional erasure that replay can count as
unverifiable (ADR 0109). Subject keys still follow ordinary erasure.

When a credential is also the ingress key, keep the header index instead
of a second plain copy. Index the saved response by a master-keyed digest
outside the HTTP header alphabet. Read old literal keys too, so changing
mode or upgrading cannot repeat an operation during its retry window.

## Alternatives

A normal application subject could collide with a customer and erase
unrelated credentials. A second keystore would duplicate grants, backups
and restore. Encrypting with privacy mode off would change the brief.

## Consequences

Crash recovery and ordinary replay use the real values. A fork without
personal data reads pseudonyms and the approval floor applies (ADR 0031).
Old untagged values stay plain until their copies expire; reseal cannot
find them. Rotate live tokens. Tests exercise a browser handshake, both
kinds of replay, a snapshot, saved retries and sealing on a second shard.
