The requested `diff_hash` does not match the saved diff. Even a refused promote can save a new diff when it catches up to recent traffic. A mismatched approval writes no `Approval` record, and a dry run makes the same check.

Refresh the proposal and review its current diff. Only then pass that diff's full `b3:` hash to `kronik approve --diff-hash` or the approval API. Do not retry with a new hash automatically.
