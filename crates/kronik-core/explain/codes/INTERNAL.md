Something failed inside Kronik that should not fail: this is a bug. Kronik uses this code instead of guessing a more specific one, so that clients do not act on a wrong diagnosis.

To fix it, report the bug with the message, the request and the daemon log. Retrying may or may not help. A `privacy erase` whose commit fails after the keys were deleted also answers this code, or `UNAVAILABLE` if the log write failed, and stops the daemon: restart it so the start records the erasure, and do not erase again first. If a cross-shard `kronik send` says its message may have run, check `kronik history <KIND/KEY>` before sending again; the turn may already have performed effects. If it does not say that, the turn was refused before it was queued, and sending again does not repeat it.

A `kronik send` or `kronik dead-letters resend` answers this code after its turn has run when the turn's answer is larger than a JSON response may be, 128 MiB. The API sends a reply as base64 and, when it is text, as text too, so a reply of about 96 MiB, or about 55 MiB of text, reaches it under a `message_bytes` limit raised that far. The message names the turn: do not send it again, which would run it again. `kronik history` shows the turn; `GET /v1/turns/<id>` cannot show its reply either.

For a resend the API also returns the recorded turn in `Kronik-Turn-Id`. The admin UI marks the letter resent and shows the reply error.

If `kronik blobs gc` cannot list the branches or read a fork's blob roots, it stops before deleting blobs. Restore read access to the reported path and retry with `kronik blobs gc --dry-run`.
