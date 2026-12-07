Something failed inside Kronik that should not fail: this is a bug. Kronik uses this code instead of guessing a more specific one, so that clients do not act on a wrong diagnosis.

To fix it, report the bug with the message, the request and the daemon log. Retrying may or may not help. If a cross-shard `kronik send` says its message may have run, check `kronik history <KIND/KEY>` before sending again; the turn may already have performed effects. If it does not say that, the turn was refused before it was queued, and sending again does not repeat it.
