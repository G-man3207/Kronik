# 0227. Keep pre-merge approval separate from the Action

- **Status:** Accepted ([#2242](https://github.com/G-man3207/Kronik/issues/2242#issuecomment-7920355280))
- **Date:** 2026-12-21

## Context

The [M10 Action](../design/m10-remote.md#4-the-github-action) reports the
policy outcome. `require_approval` makes `Kronik proposal` neutral and the
step pass, so a merge can lead to review of the new proposal on `main`.
GitHub accepts a neutral required check. Neither the check nor the comment
changes when someone later approves the pull request's proposal.

## Decision

Leave the Action unchanged. A repository that requires a Kronik approval
before merging must require a **different check**, with the integration's
own GitHub App as its expected source. The pull request can change its own
workflow, but it cannot post a check as that App.

A control panel or a receiver run by the repository owner reads the proposal
from the intended installation with `read`. For `require_approval` it must
find a completed approval for the current head's proposal, full diff hash
and verified-through position. A denial, missing evidence, a stale or failed
proposal, lost contact or a failed check update must never allow a merge.
Show the policy and approval status separately and link to the review.
After [M30](https://github.com/G-man3207/Kronik/wiki/Build-Brief#v07-controllable-from-outside)
is accepted, an approval event can prompt a fresh read.

## Alternatives

Re-running `propose` creates a new proposal id even for the same head.
Waiting for approval in the Action would tie up a runner or require storing
the head-to-proposal mapping between runs. Neither makes a pull request's
own workflow an independent check.

## Consequences

Without an integration, [require a GitHub review](https://github.com/G-man3207/Kronik/wiki/GitHub-Action#requiring-approval-before-a-merge)
and dismiss stale approvals on new commits. This does not bind the review
to the behavior diff. An integration must also reject late approvals for a
superseded head, a previous run on the same head or a changed diff.

The pull request's workflow still builds the components and associates the
proposal with the head. This is a review control, not deployment authority.
No `approve` or `promote` token belongs in a pull request job. Neither form
of review deploys anything or replaces approval of the new `main` proposal
in the protected environment.
