An approval applies only to the diff it was given for, so `POST /v1/proposals/{id}/approve` can name the diff its caller read, by `diff_hash`. The proposal's current diff is another one, so nothing was recorded: no `Approval` is in the log and the proposal's status did not change. A dry run answers the same, since the real request would be refused the same way.

Typical causes:

- A reviewer read the diff, then they, a colleague or CI ran a real promote. Catch-up moved the verified point, the promote built a new diff and saved it before it answered `APPROVAL_REQUIRED`.
- Two people looked at the same proposal: one read it again after that promote, the other approved from the page or the output they had read before it.
- A script approved with the `diff_hash` of an earlier `kronik proposals show`.

To fix it, read the current diff again, then approve it:

    kronik diff show p-7h3k
    kronik approve p-7h3k --reason "reviewed the VAT change"

See also: `proposal`, `behavior-diff`, `APPROVAL_REQUIRED`.
