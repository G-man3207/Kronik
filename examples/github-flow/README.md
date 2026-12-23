# The GitHub flow, as a repository

This directory is what goes in a repository that runs Kronik's
[GitHub Action](https://github.com/G-man3207/Kronik/wiki/GitHub-Action):
- one Rust actor, `counter`, as `kronik init --lang rust counter` makes it;
- the reference workflow in `.github/workflows/kronik.yml`.

The workflow posts a comment and a check on pull requests from the same
repository. After a merge to `main`, the `verify` job proposes the merged
code. A reviewer checks the proposal ID, full diff hash and summary before
approving the `promote` job. Use a `v0.7.0` daemon with this workflow.

> The maintainers accepted [M10 criterion 4](https://github.com/G-man3207/Kronik/issues/2004)
> on a real pull request with human approval through Kronik Cloud. That approval
> covered the PR proposal only. The optional public exercise below uses a
> separate GitHub Environment review to promote a proposal on `main`.

The files are kept in step with Kronik itself:
- `kronik.yml` is `docs/examples/kronik-ci.yml` itself, as a symlink, so the
  two cannot drift apart. A test in `action/tests` checks this.
- The actor is `kronik init`'s Rust template for the name `counter`. A test
  in `crates/kronik/src/project/init.rs` checks this.
- `vendor/kronik-sdk` (the SDK and the WIT) is not here. `kronik init`
  writes it from the binary (step 2).

## Bind approval to the reviewed diff (source builds)

The signed release workflow and the
[source workflow](../../docs/examples/kronik-ci-source.yml) both pass the
verified proposal ID and diff hash to `promote`. If you build Kronik from
source, use the source workflow **instead of** the release workflow for
pushes to `main`.

Copy it to `.github/workflows/kronik.yml`. Use the tokens, secrets and
protected `kronik-production` environment below, but omit `KRONIK_BASE_URL`.
Restrict the `kronik` runner group to the trusted workflow on `main`. Give
each job a fresh, isolated Linux runner with Python 3 and `kronik` on
`PATH`, and the verify runner the actor build tools. Both Action steps pin
the same release commit as the [release workflow](../../docs/examples/kronik-ci.yml).
Build the CLI and daemon from that commit. When upgrading, update both
pins and rebuild both binaries together. The promote job does not check
out or build actor code.

## This repository's bounded proof

The root [proof workflow](../../.github/workflows/kronik.yml) uses
[`scripts/e2e-github-flow.py`](../../scripts/e2e-github-flow.py), not the external
daemon/secrets setup below. Its strict manifest path is
`examples/github-flow/proof/change.json`. To run the exercise, open a PR adding:

```json
{"component":"counter-step2.wasm","reason":"M10 public proof, first head"}
```

A second PR head changes only the reason, after the first actual check/comment
exists, to prove that the same comment is updated for the new head/proposal.
The only other allowed component is the hash-pinned `counter.wasm` baseline.
Selecting it makes `verify` report `unchanged` and clean up the fixture
without taking a snapshot or uploading an artifact. With no proposal ID,
GitHub skips `promote` without requesting an environment review.
The repository ships without the manifest, so installing the workflow
does not itself start a proof run.

Each job allocates a bounded, non-root daemon in an owned internal Docker
network, with no published host port or external route. The runner reaches
its private bridge address using a freshly issued certificate for that exact
address; wrong/missing trust and missing/wrong tokens fail. The signed
v0.6.0 binary (Wasmtime 50.0.3) is hash-pinned. No Rust/guest build is added.

For `counter-step2.wasm`, `verify` stops the real daemon cleanly and
uploads only the synthetic state,
code, proposal/diff and correlation metadata. Plaintext bearer/bootstrap/master
credentials and all private CA/TLS keys are excluded; unknown-file bearer or
private-key material is refused. A digest binds both archive and metadata to
the repository, exact head, run, attempt and proposal. After the actual GitHub
gate, `promote` restores it without proposing again. It creates a fresh
`read,approve,promote` token through the existing real Unix-authenticated operator
CLI and verifies that proposal/code/diff bytes remain unchanged through that
credential creation. The final check binds the raw Approval's proposal ID, full
diff hash and verified-through LSN to the original validated gated artifact,
not to mutable post-promotion proposal metadata or the reason alone. Normal
promotion catch-up may rewrite the current diff and advance its verified range;
`gated_diff_hash` and `post_promote_diff_hash` report those distinct identities
without requiring equality. Deployment, integrity and the changed HTTPS response
are also checked. The synthetic fixture's public encryption seed is not a
production key.

The configured `kronik-production` environment has a single required
reviewer, prevents self-review, disallows administrator bypass and
allows only branch `main`; these properties were read back from GitHub.
The main event must be authored by a genuinely distinct installed App bot,
then actually approved by that human. No dispatch/PAT approval substitutes
for either step. Fork PRs are skipped. Before promotion, the same pinned
Action must refuse the push commit's parent. Its error must name the proposal
and say that `main` moved from the parent to the push commit. A GitHub API or
CLI failure does not count. The evaluated proposal and deployments must stay
unchanged.

Local smoke, with the exact public binary already installed:

```sh
KRONIK_BIN=/absolute/path/to/kronik \
GITHUB_REPOSITORY=G-man3207/Kronik GITHUB_SHA=$(git rev-parse HEAD) \
GITHUB_RUN_ID=10001 GITHUB_RUN_ATTEMPT=1 \
python3 scripts/e2e-github-flow.py smoke
```

This performs real local product approval with an explicit **not GitHub approval**
reason. It does not open a PR, post a check or comment, merge as an App,
request a GitHub Environment review or promote on `main`.


## 1. A daemon GitHub can reach

On the server, run `kronik serve` with TLS and the API on a public address.
In the config file:

```toml
[tls]
mode = "acme"
domains = ["kronik.example.com"]
acme_email = "ops@example.com"

[server]
api_listen = "0.0.0.0:7443"
```

Without TLS, `api_listen` refuses a non-loopback address. Then deploy the
first version of the actor from a checkout of the repository (step 2):

```sh
kronik build
kronik deploy dist/counter.wasm --reason 'first deploy'
```

Make two tokens, each with the least it needs:

```sh
kronik token create --name ci-propose --scopes read,propose --reason 'GitHub: propose and verify'
kronik token create --name ci-promote --scopes read,approve,promote --reason 'GitHub: promote after review'
```

## 2. The repository

```sh
gh repo create <owner>/kronik-github-flow --public --clone
cd kronik-github-flow
kronik init --lang rust counter    # with the kronik of the release you pin below
cp -r counter/. . && rm -r counter
mkdir -p .github/workflows
cp <kronik checkout>/examples/github-flow/.github/workflows/kronik.yml .github/workflows/
cargo test                         # the actor in a test host (kronik on PATH)
git add . && git commit -m 'counter' && git push -u origin main
```

The copied workflow pins the Kronik action to the commit tagged `v0.7.0`.
The `Build` steps run `kronik build`. On GitHub's Ubuntu runners rustup
installs the toolchain and the `wasm32-wasip2` target that
`rust-toolchain.toml` pins, on first use.

## 3. Settings

In the repository's settings:

| Where | Name | Value |
| --- | --- | --- |
| Variables → Actions | `KRONIK_BASE_URL` | `https://github.com/G-man3207/Kronik/releases/download/v0.7.0` or a mirror containing `kronik-x86_64-unknown-linux-musl.tar.gz` and `kronik-x86_64-unknown-linux-musl.tar.gz.sigstore.json` |
| Secrets → Actions | `KRONIK_URL` | `https://kronik.example.com:7443` |
| Secrets → Actions | `KRONIK_TOKEN` | The `ci-propose` token (`read`, `propose`) |
| Environments | `kronik-production` | Required reviewers, "Prevent self-review" on, administrators may not bypass, deployment branches: `main` only |
| Environment `kronik-production` → secrets | `KRONIK_URL` | As above |
| Environment `kronik-production` → secrets | `KRONIK_TOKEN` | The `ci-promote` token (`read`, `approve`, `promote`) |

The promote token lives only in the environment. So a job reaches it only
after a reviewer approves, and only on main.

Each install step passes the workflow's `env.KRONIK_VERSION` (`0.7.0`) as
`version`. The workflow checks `KRONIK_BASE_URL` before each install because
the pinned v0.7.0 Action ignores `version` when the URL is empty. With the
URL set, the Action verifies the archive's attestation against that exact
tag before installing it. To use another [signed release](https://github.com/G-man3207/Kronik/wiki/Installing),
update `KRONIK_BASE_URL`, `env.KRONIK_VERSION` and every
`G-man3207/Kronik/action@` pin to match; use the tag's full commit SHA.

## 4. A change, end to end

On a branch, make the counter count by 2: in `src/lib.rs`, change
`.unwrap_or(0) + 1` to `.unwrap_or(0) + 2`. Push the branch and open a pull
request to main. Send a few requests first, so there is traffic to replay
(`curl -X POST https://kronik.example.com/counter/a/increment`).

A successful run shows:

1. **On the pull request**, the `propose` job:
   - a check run named `Kronik proposal`, whose conclusion follows the
     policy (`success` for `allow`, `neutral` with a note for
     `require_approval`, `failure` for `deny`);
   - one comment from `github-actions[bot]` with the proposal's summary
     (`kronik diff show --summary`). That summary has counts, methods and
     hosts, but no bodies and no state values.

   A later push updates the same comment.
2. **After the merge**, `verify` proposes main's components again. It passes
   `proposal-id` and the full `b3:` `diff-hash` to `promote` as `proposal`
   and `diff-hash`. Never fetch a fresh hash in `promote`.
3. The `promote` job waits for a reviewer of `kronik-production`. Check
   both values and the summary in `verify` before approving the run. On a
   re-run, name the proposal ID in the approval comment.
4. If the policy requires approval, the Action runs `kronik approve` with
   `--diff-hash` and a reason naming the reviewers. If the diff changed,
   **rerun verification and review the new diff**. `kronik promote` must
   return a deployment with an epoch and LSN. Without a valid receipt the
   job fails and the outcome is unknown. Check `kronik proposal status <id>`
   and `kronik deployments list` before retrying.
5. On the server, confirm the `promote` deployment with
   `kronik deployments list` and check that `POST /counter/a/increment`
   now counts by 2.

What does not happen:
- A pull request from a fork is not proposed. The job's `if:` skips it, and
  so does the action.
- If `main` has moved, the Action does not promote the old commit.
  It reports `skipped` only if a newer push run of the same workflow for
  the current head is pending, running or completed successfully. Otherwise
  the job fails.
  After a skip, check the run for the current head and rerun it if needed.
- Without the reviewer's approval, nothing is approved or promoted.
