# 0166. The quickstart and the privacy guide live on the wiki

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

The build brief's definition of done for v0.1 asks for "Docs in mdBook:
quickstart, concepts, CLI reference, WIT reference, error catalog,
operations guide, security model, privacy guide and `AGENT_GUIDE.md`".
v0.1.0 had them in the book.

#615 moved the user guides, the runbooks, the introduction and the
architecture page to the [project wiki](https://github.com/G-man3207/Kronik/wiki),
where they can be corrected without a change to the repository, and left
pointers at their old paths. What stayed in the repository is what has to
move with a commit:

- what the binary embeds: `AGENT_GUIDE.md`, and the operations guide that
  `kronik serve --init` reads;
- what is generated or checked against the binary or by tests: the CLI,
  JSON and WIT references, the error catalog, the glossary, and the
  operations and security guides;
- what is tied to the tree: `perf.md`, the ADRs and the design notes.

Since then the book's Quickstart and Privacy chapters
(`docs/guides/quickstart.md`, `docs/guides/privacy.md`) have only pointed to
the wiki pages. No decision recorded that this departs from the definition
of done, so the compliance audit counted the criterion as partial (#1022).

`scripts/ci.sh book` builds the book to check it; nothing publishes it.
Readers reach the guides through the repository on GitHub, the wiki and the
website, which links the pointer paths.

## Decision

- The quickstart and the privacy guide stay on the wiki, with the other user
  guides and the runbooks. They describe the latest release and `main`.
  `docs/guides/quickstart.md` and `docs/guides/privacy.md` stay pointers, so
  the book's chapters and the links into the repository still resolve.
- The book keeps what has to move with a commit, as listed above. A guide
  comes back into the repository when the binary starts reading it or a
  tool or test starts checking it.
- This departs from the v0.1 definition of done for those two documents. The
  rest of its list is in the book.
- When a release is published, the wiki pages that name the latest release
  (Home, Introduction, Installing, Quickstart, Upgrade and Project status)
  move to it, and the Quickstart is walked end to end with the published
  binary on a clean host, using the page's own commands. For v0.6.0 that
  walk passed on 2026-11-30, in a fresh Ubuntu 24.04 container.

### What the reference checks count as an example

`scripts/check-doc-surface.py` accepts a CLI example for an endpoint only
when the JSON reference maps that command to the endpoint. Otherwise it
requires an HTTP example. WIT exports need a guest definition, not a call;
resource methods are called on the resource, not the interface. Check the
operations guide against the top-level configuration tables and the
security guide against the isolation levels in the release history. A new
level needs its vocabulary in the check as well as a guide entry.

## Alternatives

- **Move the two guides back into the book**, with the wiki pages pointing
  to it. That meets the definition of done as written and versions the
  guides with the tags. But the user guides would then live in two places,
  and every correction would need a pull request, for a book that nothing
  publishes.
- **A copy in both places.** Two copies of a guide drift apart.

## Consequences

- The guides are not versioned with the tags: a reader of an older tag
  reaches the latest release's quickstart. Only the latest release is
  supported (`SECURITY.md`), so that is the one to follow.
- No test checks the wiki against the code; the walk at each release does.
  Before this step existed, the wiki still named v0.5.0 as the latest
  release after v0.6.0 was published.
- The compliance audit records the criterion as a deviation under this ADR.
- Revisit this if the book gets a publication that readers rely on, or a
  test starts checking the quickstart's commands.
