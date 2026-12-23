# M10 remote control from CI

Status: binding for M10. Builds on `m1-core.md` §4 (the API), M5 (tokens
and the TCP API listener) and `m3-fork.md` §8 (proposals); brief section
"v0.2: Hela system i CI", M10.

CI and operators reach Kronik without being on the server: the CLI talks to
the API over TLS, proposals run as jobs that outlive their client, a short
diff summary is safe for public pull requests, and an official GitHub
Action runs the flow. No new concept (I13): a proposal is still a fork with
a diff.

## 1. What already existed

- `server.api_listen` (M5): the JSON API and MCP on TCP, every request with
  a bearer token, HTTPS with the gateway's certificate when `[tls]` is on,
  loopback only without TLS. Tokens with scopes, recorded with mutations.
- `POST /v1/proposals` ran the replay inside the request.

## 2. What M10 adds

| Area | Change | ADR |
| --- | --- | --- |
| CLI | Global `--url` / `$KRONIK_URL` (`https://host:port`; `http://` only to a loopback host) and `--token` / `$KRONIK_TOKEN`; a rustls client with the system's roots (`SSL_CERT_FILE`). | 0021 |
| Proposals | A job per proposal (`Env::spawn`): statuses `running` and `failed`, `error`, `progress`; a restart fails running jobs. `POST /v1/proposals` takes `"async": true`. | 0022 |
| CLI | `kronik propose --async`; `kronik proposal status <id>`; `kronik proposal wait <id> [--timeout 1h]` (progress on stderr, exit 1 on failure or timeout). | 0022 |
| Errors | `PROPOSAL_RUNNING` (409): approve, promote, request-approval, diff, `send --fork` or `wait --timeout` on a running proposal. `NOTHING_TO_PROPOSE` (409): propose when main already runs every component (was `BAD_REQUEST`; ADR 0012 amendment). | 0022 |
| Diff | `format=summary` / `kronik diff show --summary`: an allow-listed short Markdown summary. | 0023 |
| CI | `action/` (composite GitHub Action, logic in `action/kronik_action.py`), the reference workflow `docs/examples/kronik-ci.yml`, the guide `docs/guides/github-action.md`, the CI step `scripts/ci.sh action`. | guide |

## 3. The job

`Proposals::propose_job` runs `prepare` (all checks, the fork point, the set,
the id) in the request, saves the `running` proposal, then spawns
`execute` (replay, diff, policy, save). A waiting request awaits the job's
done signal (a closed semaphore, not `watch`: ADR 0004's determinism
rules); a dropped request does not cancel it. `replay::Progress` holds
relaxed counters of isolated and continuous root inputs, done and to do.

## 4. The GitHub Action

`propose` on `pull_request` (never `pull_request_target`; `workflow_run`
and `issue_comment` refused too unless `allow-forks: true`): skipped for
pull requests from forks unless `allow-forks: true`, checked by the action
itself and by the reference workflow's `if:`; runs `propose --async`,
`proposal wait`, `diff show --summary`, then a check run (allow → success,
require_approval → neutral, `NOTHING_TO_PROPOSE` → neutral with a notice,
deny or failure → failure) and one PR comment: only a comment by
`github-actions[bot]` starting with the hidden marker is updated, it names
the head commit, and it is left alone when the head moved on. Errors are
posted as code and hint with the daemon's address redacted. Every `kronik`
call is bounded by `timeout` (default 45m, longer than a 30-minute replay)
plus a margin.

After the event and fork checks, a `propose` failure sets `status=failed`
and `outcome=error` and names the reason in the job summary. Even if setup
fails before a proposal exists, the Action posts a failing check on the
head commit and updates the pull request comment when enabled. If GitHub
refuses the check or comment, the step still reports the failure locally.

`Kronik proposal` and the comment report the evaluation, not later
approvals. Requiring a Kronik approval before merge takes a separate
GitHub App check ([ADR 0227](../adr/0227-pre-merge-approval.md)).

The v0.7.0 Action is the first release to bind approval to the reviewed
diff. Both the [release workflow](../examples/kronik-ci.yml) and the
[source workflow](../examples/kronik-ci-source.yml) pass the hash between jobs.
An Action pinned to v0.6.5 approves by proposal ID alone, does not check
the deployment receipt and counts even a failed or cancelled newer push
run for a different commit on the branch as a successor.

After the merge, a `verify` job (no environment, the `read,propose` token)
proposes main's components and outputs `proposal-id` and `diff-hash`.
The `kronik-production` reviewers see the full diff hash in the summary.
Pass both outputs to `promote` as `proposal` and `diff-hash`. A nonempty
proposal requires a full hash, even for `allow` or an existing approval.
If the diff changed while the job waited, run verification again and
review the new diff. A completed promotion can itself change the diff
during catch-up; repeating that job makes no further change.
For `require_approval` without an existing approval, `promote`
first requires an `approved` entry for its environment in GitHub's
`GET /repos/{repo}/actions/runs/{run_id}/approvals` (`actions: read`) and
approves with a reason naming the reviewers (on a re-run, only an approval
whose comment names the proposal id counts); without one it fails and prints
the `kronik approve` command for a person. Both commands use `--diff-hash`
so that the daemon rejects a change even after the job's check.
It promotes nothing when the branch's head is no longer the run's commit
(`contents: read`): with a notice (status `skipped`) when a newer push run of
the workflow for the head is queued, running or finished with success
(`actions: read`), else it fails: a newer run that failed or was cancelled
promotes nothing. `allow` is promoted without an approval. A successful
`kronik promote` must return a non-dry-run deployment with an epoch and
LSN; without that receipt the outcome is unknown and the Action fails
without retrying.

A failed `promote` step sets `status` to `failed` and `outcome` to `error`,
including when the policy denies promotion, a reviewer is missing or a
GitHub API call fails. The step keeps `proposal-id` and any `diff-hash` it
verified, and the job summary says why promotion failed. A `propose` step
still reports the policy's own outcome, including `deny`.

The release workflow's `install` downloads the licensed release archive
and its `.tar.gz.sigstore.json` bundle from `https://`, `file://` or loopback
`http://`. It verifies the attestation against the exact release tag
([ADR 0100](../adr/0100-signed-reproducible-releases.md)), refuses missing
notices and atomically replaces the executable from a private destination-side
file. Token: `KRONIK_TOKEN` only in the
environment, masked; `read,propose` for `propose` and `verify`,
`read,approve,promote` in the environment.

## 5. Compatibility

- API and CLI JSON: `ProposeRequest.async`, `ProposalInfo.progress` and
  `.error` are added; `policy` and `summary` may be null while `running`.
  A client that waited for `POST /v1/proposals` gets the same answer.
- No log or diff format change.

## 6. Tests

- `crates/kronik/tests/remote.rs`: the CLI over HTTPS with `$KRONIK_URL` /
  `$KRONIK_TOKEN` and with the flags; untrusted certificate; no token;
  plain HTTP to another host refused and to 127.0.0.1 accepted (criterion
  1); a proposal outlives its killed client, `status` and `wait` show
  progress at points held by the permits hook, `PROPOSAL_RUNNING` while
  running, `--async` (criterion 2). A default run holds for
  `KRONIK_TEST_HOLD_SECS` seconds (0), so it does not prove the duration.
  The 30-minute proof, with `proposal wait` still attached, is not a
  `scripts/ci.sh` step; the nightly workflow's `m10-hold` job runs it.
  Locally, run `scripts/acceptance-m10-hold.sh`, which sets
  the hold to 1800 seconds and runs `KRONIK_TEST_HOLD_SECS=1800 cargo test --locked -p kronik --test remote a_proposal_outlives_its_client_and_wait_shows_progress -- --exact`.
  The test fails if the job is reaped, a token expires, or `proposal wait`
  gives up before that hold ends.
- `crates/kronik-fork/src/markdown.rs` (unit) and
  `crates/kronik/tests/privacy_mode.rs::the_diff_summary_shows_no_bodies_or_values`
  and `::the_diff_summary_shows_no_url_paths`: the summary against a marker
  in every string field (only deployed kind names, hashes, codes, rule
  names, declared input patterns, route methods and grant patterns may
  show; any other method is `(other)`, any other kind `(undeployed kind)`), and
  against a real diff with privacy `on`, subjects, plain values and an
  e-mail address in an effect's URL path, through the API and the CLI
  (criterion 3).
- `action/tests/test_action.py` (`scripts/ci.sh action`): checksums and
  `base-url` schemes, fork pull requests and unsafe events refused by
  default (criterion 5), comment created then updated (only the bot's,
  not after the head moved), check conclusions, nothing to propose, the
  daemon's address redacted (also in the log and kronik's stderr), the
  `kronik` call timeout, the promote flow with and without a reviewer's
  approval (a re-run needs one naming the proposal; API errors fail), no
  promotion after the branch moved on (skipped with a newer run of the head
  that is live or succeeded, failed without one, when it failed or was
  cancelled, or on an API error), the token never on a command line;
  the shape of both reference workflows and their Action pins against
  the release tag selected by `KRONIK_VERSION`.
- The maintainers accepted criterion 4 on 2026-12-21
  ([#2004](https://github.com/G-man3207/Kronik/issues/2004)). On two heads of
  a private PR, the Action updated one comment and posted a neutral
  `require_approval` check for each head. A reviewer approved the second
  proposal through the production Kronik Cloud service. The staging node
  retained the approval for the same diff hash and verified-through LSN
  across a restart. The synthetic change was neither merged nor promoted.
- `.github/workflows/kronik.yml` and `scripts/e2e-github-flow.py`: the bounded
  public-proof adaptation uses the existing pinned Action and two real prebuilt
  components, a private internal-network daemon with verified TLS, and an exact
  persisted proposal across the real environment gate. The artifact excludes
  plaintext credentials and private keys, binds metadata and data to repository/
  head/run/attempt/proposal, and restores without re-proposing. A fresh promote
  credential is minted by the actual Unix-authenticated operator CLI; unchanged
  proposal/code/diff hashes are checked before and after credential creation.
  The raw Approval's proposal ID, full diff hash and verified-through LSN are
  independently compared to the original validated gated artifact. Promotion's
  legitimate catch-up may rewrite the current diff; gated and post-promote hashes
  and verified ranges are reported separately, without changing promotion
  semantics or forcing equality. Local smoke also proves token scopes, trust
  failures, replay, restore, the actual Approval record, integrity and changed
  response; it explicitly is not GitHub approval.
- `action/tests/test_github_fixture.py`: strict component selection, secret
  exclusion, safe bounded archive extraction, composite identity and log decoding.
- The [public exercise](https://github.com/G-man3207/Kronik/blob/main/examples/github-flow/README.md) remains optional.
  Its App-authored push, GitHub Environment review, stale-head rejection and
  promotion on `main` were not part of the accepted run.
