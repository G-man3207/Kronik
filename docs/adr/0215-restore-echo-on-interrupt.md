# 0215. Restore terminal echo on interruption of a secret prompt

- **Status:** Accepted
- **Date:** 2026-12-20

## Context

`secret set` and `secret restore` read a line without echoing it (I8,
[ADR 0177](0177-restore-a-secret-versions-value.md)). A signal that ends the
client skips the guard's destructor. The next command then runs without
echo, and an unfinished value can be waiting in the terminal's input queue
([#2161](https://github.com/G-man3207/Kronik/issues/2161)).

## Decision

On the single-threaded client path, install handlers for SIGINT, SIGTERM
and SIGHUP before clearing `ECHO`. Print the prompt only once echo is off.
Restore the terminal before removing the handlers, including on EOF and a
read error. Piped input does not install handlers.

The handler discards pending input. The prompt changes only `ECHO`, so the
choice of handler records the one bit it needs to restore. It sets that bit
only if it was on and is still off. This needs neither a pointer into the
interrupted code nor a shared buffer. The handler masks other signals, uses
only async-signal-safe POSIX operations and raises the same signal with its
default disposition. It never submits a value.

## Alternatives

Blocking signals across a blocking read would leave the prompt waiting for
input after Ctrl-C. A Tokio signal subscription would change the signal's
disposition for the rest of the process, including the later API request.

## Consequences

The CLI uses the workspace's `libc` for the scoped handlers. If the prompt
changes more settings, its interrupt path must restore those too. The CLI
tests drive the binary on a pseudo-terminal without a shell, check the exit
signal and inspect the terminal and daemon afterwards. No handler can
restore a terminal after SIGKILL.
