# 0195. Ratchet down implementation comments

- **Status:** Proposed. The hygiene check awaits maintainer acceptance of the source policy.
- **Date:** 2026-12-16

## Context

Narration drifts as code changes. A note that justifies a shortcut is not a
tracked fix. But removing all comment syntax would also change CLI help,
OpenAPI descriptions, generated bindings and build directives. Unsafe code
requires local justification. A single rewrite would obscure review of the
remaining decisions.

## Decision

Run `scripts/check-comments.py` in `scripts/ci.sh hygiene`, including the
[local hook](0163-commit-hook-and-duplicate-crates.md). Reject new ordinary
comments. Review old ones in small batches: delete redundant or disproved
claims, track concrete workarounds in issues, and keep non-obvious decisions
in the relevant ADR. A decision already recorded needs no second copy.

For each source path with ordinary comments, keep their count and a digest
of their sorted texts, including duplicates. A clean or new path starts at
zero. On removal, `--ratchet` checks the remaining texts against the file in
`HEAD` and writes the smaller baseline only if the whole tree passes. Review
that change alongside the source. Keep documentation, directives, notices
and safety proofs in place; see
[Contributing](https://github.com/G-man3207/Kronik/blob/main/CONTRIBUTING.md#implementation-comments)
for scope.

## Alternatives

A global line budget lets deletions pay for unrelated comments. A count per
file still permits swapping one explanation for another. Line numbers would
change with unrelated edits. Comparing only to the last commit would miss
earlier additions in a branch and would not work in a shallow checkout.

## Consequences

Normal checks need no network, extra packages or base branch. Removing the
last comment removes the path. Moving a commented file to a new path needs
review first. Lexical checks are not full parsers, especially for shell and
JavaScript; test new syntax rather than increasing the allowance. The lint
cannot decide whether a statement is true or a workaround is warranted.
