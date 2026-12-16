---
name: delete-comment
description: Review a Kronik file or directory, remove implementation comments, move decisions to ADRs and lower the comment baseline. Use for /delete-comment [path].
---

Work from the repository root. Read `AGENTS.md` and the relevant ADRs first.
Respect existing edits. If no path was given, choose one small file with a
nonzero entry in `scripts/comment-baseline.txt`. Do not mass-delete matches.

1. Run `python3 scripts/check-comments.py --list PATH` and
   `python3 scripts/check-comments.py --stats PATH`. Group consecutive lines
   explaining the same thing. Read the surrounding code, real callers, tests
   and relevant history; look for inline and block comments too.
2. Assign **one** disposition to each reviewed explanation:
   - **Tautology**: the code or assertion already says it. Delete it.
   - **Stale**: prove it wrong against current behavior, then delete it.
   - **Excuse**: identify the concrete implementation debt. Search open
     and closed issues for the same problem. Link an existing issue or, if
     authorized, file one with the affected paths, impact and acceptance
     test. Remove the excuse only after tracking the work. If blocked,
     keep it and report the blocker. Follow `SECURITY.md` for sensitive
     findings; never put them in a public issue.
   - **Decision Record**: find the matching ADR, add any missing rationale
     there, or use `docs/adr/0000-template.md` and the next free number.
     Preserve the constraint, alternatives and how to verify the choice.
     Remove the original once the ADR covers it. Do not copy prose into a
     new record when an existing decision already covers it.
3. Keep directives, licenses, unsafe justifications, generated code, fixtures,
   strings and documentation consumed as API, schemas or help. A marker like
   `shortcut:` is evidence to investigate, not an automatic classification.
   Defer ambiguous cases. Leave executable tokens, including separators
   around inline comments, unchanged. Do not hide prose in a doc comment.
4. Review the diff. Run `python3 scripts/check-comments.py --ratchet` once
   after the batch. Check that the baseline only shrank for the intended
   paths. Never raise counts or regenerate the baseline to pass a failure.
5. Run `scripts/ci.sh fmt hygiene`, the relevant tests and `git diff --check`.
   Repeat `--stats PATH`. Report categories, lines removed (inline edits
   separately), ADRs, issue links, remaining scope and verification. Do not
   commit or publish changes unless asked.
