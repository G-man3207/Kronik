No approval covers the proposal's current diff. Approval is required when the policy outcome is `require_approval` or the proposal rolls back a deployment by replay.

Typical causes:

- A rule such as `payments-must-be-exact` matched, for example because payment effects changed.
- `kronik rollback --by-replay` created the proposal. Promotion switches both state and code, so it needs approval even when the policy says `allow`.
- The proposal was approved, but catch-up at promote made the outcome stricter, changed new targets, or stopped replaying a root input the approved diff sampled. An approval applies only to the diff it was given for, so a new approval is required.

To fix it, a human reads the diff and approves the proposal (from M5 this needs the `approve` scope), and then it is promoted:

    kronik diff show p-7h3k --md
    kronik approve p-7h3k --reason "reviewed the VAT change"
    kronik promote p-7h3k --reason "Apply EU VAT"

See also: `proposal`, `behavior-diff`, `grounding`.
