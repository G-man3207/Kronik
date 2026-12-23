# JSON output

<!-- Generated from crates/kronik/src/cli/schemas.rs and the API's types by
`KRONIK_UPDATE_DOCS=1 cargo test -p kronik --bin kronik json_output`.
Edit those, not this file; the test fails when it is out of date. -->

Most commands with `--json` print one object on stdout: the API response
unchanged or a result from the CLI itself. The table below lists the
schemas and commands without JSON output. API responses use the schemas
in [openapi.json](openapi.json), served at `GET /v1/openapi.json`.

**`events tail` is a stream.** Read newline-delimited JSON (NDJSON),
one object per line. Expect zero or more [`Event`](#event) lines
(`schema: kronik.event/v1`), then a [`ResumeCursor`](#resumecursor)
checkpoint (`schema: kronik.events-cursor/v1`) if available. The
[line schema](#events-tail-output) covers both, but only events count
toward `--limit`. On failure a final [`Error`](#error) can follow the
checkpoint or appear alone. Save the cursor by `schema`, not by line
number, and check the exit code. See the [partial event stream](cli.md#partial-event-stream).

**Exit 1 does not identify the schema.** A standalone [`Error`](#error)
has `error.code` and `error.message`. Do not test just for `error`:
some results contain an `Error` themselves. Check the command's result
fields. These commands can exit 1 with their own results:

- `upgrade check`: its report, when a verified difference remains (`code`
  is `ENGINE_UPGRADE_DIVERGED`);
- `upgrade roll`: [`RollOutput`](#rolloutput) when a step failed. Keep
  `members` and `steps`. With `outcome: rolled_back`, rollback succeeded;
  with `outcome: stopped`, rollback also failed. Read `error.error.code`
  for the original failure and `rollback_error.error.code` for a failed
  rollback. A refusal before the roll starts is a standalone `Error`.
  See the [failed rollout](cli.md#failed-rollout);
- `audit verify`: its report, when it is not `complete`;
- `doctor`: its report, when a check failed;
- `proposal status` and `proposals show`: the proposal, when its `status`
  is `failed`;
- `watch` (when it ends) and `watches show`: the watch, when it is
  `rolled_back` or `failed`, or a guard's rollback was refused or failed;
- `integrity`: its answer, when `keys_missing_count` is above 0;
- `blobs inspect --verify`: its report, when `verified` is false;
- `blobs gc --dry-run --verify` without `--reason`: its plan, when
  `drift` is not empty;
- `foreign cleanup`: its counts, when `failed` is above 0;
- `send` (also with `--fork`) and `dead-letters resend`: the turn, when it
  ran and did not commit.

If a client command cannot write or flush stdout, it exits 1 and reports
the failure on stderr. Discard any partial JSON and check whether the
daemon applied the change before repeating a mutation.

A usage error, such as an unknown flag, exits 2 with a message on
standard error and prints no JSON. The schemas are JSON Schema 2020-12;
`$ref`s name the definitions below.

Two bodies are not generated from types but written by hand, and also
stand alone for validators: the behavior diff,
[diff-v1.schema.json](diff-v1.schema.json) (`kronik diff show --json`,
[`Diff`](#diff) below), and the turn JSON of `GET /v1/turns/{id}`,
[turn.schema.json](turn.schema.json). Tests validate real diffs and turns
against both.

In the turn JSON of a connection's close, `input.close.restart_after_lsn` is
a number only when `cause` is `restart`, and null otherwise. Its connection
was lost with the process that held it: the daemon restarted or, in a
cluster, the leader of shard 0 changed. A frame in a record of the actor's
shard above that LSN was never written to the client; whether one at or
below it was is unknown, and `frames_written` is null.

| Command | `--json` prints |
| --- | --- |
| `kronik serve` | no JSON: the daemon; it refuses --json |
| `kronik doctor` | [`Report`](#report), from the CLI itself |
| `kronik serve --init` | [`InitOutput`](#initoutput), from the CLI itself |
| `kronik userns pin` | [`UsernsReport`](#usernsreport), from the CLI itself |
| `kronik userns unpin` | [`UsernsReport`](#usernsreport), from the CLI itself |
| `kronik userns status` | [`UsernsReport`](#usernsreport), from the CLI itself |
| `kronik restore` | [`RestoreOutput`](#restoreoutput), from the CLI itself |
| `kronik upgrade check` | [`UpgradeCheckOutput`](#upgradecheckoutput), from the CLI itself |
| `kronik upgrade roll` | [`RollOutput`](#rolloutput), from the CLI itself |
| `kronik cluster init` | no JSON: it prints the new cluster's id and refuses --json |
| `kronik cluster token` | no JSON: it prints the token and refuses --json |
| `kronik cluster join` | no JSON: it prints the member id it joined as and refuses --json |
| `kronik cluster status` | [`ClusterStatusResponse`](#clusterstatusresponse) (`GET /v1/cluster/status`) |
| `kronik cluster leave` | no JSON: it prints the member that left and refuses --json |
| `kronik node drain` | [`DrainOutput`](#drainoutput), from the CLI itself |
| `kronik init` | [`Created`](#created), from the CLI itself |
| `kronik build` | [`BuildOutput`](#buildoutput), from the CLI itself |
| `kronik deploy` | [`DeployResponse`](#deployresponse) (`POST /v1/deployments`) |
| `kronik deployments list` | [`DeploymentsResponse`](#deploymentsresponse) (`GET /v1/deployments`) |
| `kronik send` | [`TurnResponse`](#turnresponse) (`POST /v1/actors/{kind}/{key}/messages`); with --fork: [`ForkTurnResponse`](#forkturnresponse) (`POST /v1/forks/{name}/actors/{kind}/{key}/messages`) |
| `kronik actors list` | [`ActorsResponse`](#actorsresponse) (`GET /v1/actors`) |
| `kronik actors inspect` | [`InspectResponse`](#inspectresponse) (`GET /v1/actors/{kind}/{key}`) |
| `kronik actors timers` | [`TimersResponse`](#timersresponse) (`GET /v1/actors/{kind}/{key}/timers`) |
| `kronik history` | [`HistoryResponse`](#historyresponse) (`GET /v1/actors/{kind}/{key}/history`); with --orphans: [`OrphansResponse`](#orphansresponse) (`GET /v1/orphans`); with --operations: [`AuditResponse`](#auditresponse) (`GET /v1/audit`) |
| `kronik trace` | [`TraceResponse`](#traceresponse) (`GET /v1/turns/{id}/trace`) |
| `kronik dead-letters list` | [`DeadLettersResponse`](#deadlettersresponse) (`GET /v1/dead-letters`) |
| `kronik dead-letters resend` | [`TurnResponse`](#turnresponse) (`POST /v1/dead-letters/{id}/resend`) |
| `kronik connections list` | [`ConnectionsResponse`](#connectionsresponse) (`GET /v1/connections`) |
| `kronik connections inspect` | [`Connection`](#connection) (`GET /v1/connections/{id}`) |
| `kronik connections close` | [`ConnectionCloseResponse`](#connectioncloseresponse) (`POST /v1/connections/{id}/close`) |
| `kronik grant` | [`GrantResponse`](#grantresponse) (`POST /v1/grants`) |
| `kronik revoke` | [`RevokeResponse`](#revokeresponse) (`POST /v1/grants/revoke`) |
| `kronik grants list` | [`GrantsResponse`](#grantsresponse) (`GET /v1/grants`) |
| `kronik limits set` | [`LimitsResponse`](#limitsresponse) (`POST /v1/limits`) |
| `kronik limits show` | [`LimitsListResponse`](#limitslistresponse) (`GET /v1/limits`) |
| `kronik secret set` | [`SecretResponse`](#secretresponse) (`PUT /v1/secrets/{name}`) |
| `kronik secret list` | [`SecretsResponse`](#secretsresponse) (`GET /v1/secrets`) |
| `kronik secret delete` | [`SecretDeleteResponse`](#secretdeleteresponse) (`DELETE /v1/secrets/{name}`) |
| `kronik secret link` | [`SecretLinkResponse`](#secretlinkresponse) (`PUT /v1/secrets/{name}/link`) |
| `kronik secret unlink` | [`SecretLinkResponse`](#secretlinkresponse) (`DELETE /v1/secrets/{name}/link`) |
| `kronik secret refresh` | [`SecretResponse`](#secretresponse) (`POST /v1/secrets/{name}/refresh`) |
| `kronik secret restore` | [`SecretRestoreResponse`](#secretrestoreresponse) (`POST /v1/secrets/{name}/restore`) |
| `kronik secret history` | [`SecretHistoryResponse`](#secrethistoryresponse) (`GET /v1/secrets/{name}/history`) |
| `kronik secret backends` | [`SecretBackendsResponse`](#secretbackendsresponse) (`GET /v1/secrets/backends`) |
| `kronik keys status` | [`KeyStatus`](#keystatus) (`GET /v1/keys`) |
| `kronik keys rewrap` | [`KeysChangeResponse`](#keyschangeresponse) (`POST /v1/keys/rewrap`) |
| `kronik keys wrap` | [`KeysChangeResponse`](#keyschangeresponse), from the CLI itself |
| `kronik keys enroll` | [`Probe`](#probe), from the CLI itself |
| `kronik fork create` | [`ForkCreateResponse`](#forkcreateresponse) (`POST /v1/forks`) |
| `kronik fork list` | [`ForksResponse`](#forksresponse) (`GET /v1/forks`) |
| `kronik fork deploy` | [`ForkDeployResponse`](#forkdeployresponse) (`POST /v1/forks/{name}/deployments`) |
| `kronik fork delete` | [`ForkDeleteResponse`](#forkdeleteresponse) (`DELETE /v1/forks/{name}`) |
| `kronik replay` | [`ReplayResponse`](#replayresponse) (`POST /v1/forks/{name}/replay`) |
| `kronik diff show` | with a proposal: [`Diff`](#diff) (`GET /v1/proposals/{id}/diff`); with a fork: [`Diff`](#diff) (`GET /v1/forks/{name}/diff`) |
| `kronik propose` | [`ProposeResponse`](#proposeresponse) (`POST /v1/proposals`) |
| `kronik proposals list` | [`ProposalsResponse`](#proposalsresponse) (`GET /v1/proposals`) |
| `kronik proposals show` | [`ProposalInfo`](#proposalinfo) (`GET /v1/proposals/{id}`) |
| `kronik proposal status` | [`ProposalInfo`](#proposalinfo) (`GET /v1/proposals/{id}`) |
| `kronik proposal wait` | [`ProposalInfo`](#proposalinfo) (`GET /v1/proposals/{id}`) |
| `kronik approve` | [`ApproveResponse`](#approveresponse) (`POST /v1/proposals/{id}/approve`) |
| `kronik promote` | [`PromoteResponse`](#promoteresponse) (`POST /v1/proposals/{id}/promote`) |
| `kronik rollback` | [`RollbackResponse`](#rollbackresponse) (`POST /v1/deployments/{epoch}/rollback`); with --by-replay: [`ProposeResponse`](#proposeresponse) (`POST /v1/deployments/{epoch}/rebase`) |
| `kronik watch` | [`WatchInfo`](#watchinfo) (`GET /v1/watches/{id}`); with with --async or --dry-run: [`WatchResponse`](#watchresponse) (`POST /v1/deployments/{epoch}/watch`) |
| `kronik watches list` | [`WatchesResponse`](#watchesresponse) (`GET /v1/watches`) |
| `kronik watches show` | [`WatchInfo`](#watchinfo) (`GET /v1/watches/{id}`) |
| `kronik watches stop` | [`WatchResponse`](#watchresponse) (`POST /v1/watches/{id}/stop`) |
| `kronik policy show` | [`PolicyResponse`](#policyresponse) (`GET /v1/policy`) |
| `kronik policy set` | [`PolicySetResponse`](#policysetresponse) (`PUT /v1/policy`) |
| `kronik policy test` | [`PolicyEvaluation`](#policyevaluation) (`POST /v1/policy/test`) |
| `kronik preview create` | [`PreviewCreateResponse`](#previewcreateresponse) (`POST /v1/previews`) |
| `kronik preview list` | [`PreviewsResponse`](#previewsresponse) (`GET /v1/previews`) |
| `kronik preview delete` | [`PreviewDeleteResponse`](#previewdeleteresponse) (`DELETE /v1/previews/{id}`) |
| `kronik token create` | [`TokenCreateResponse`](#tokencreateresponse) (`POST /v1/tokens`) |
| `kronik token list` | [`TokensResponse`](#tokensresponse) (`GET /v1/tokens`) |
| `kronik token revoke` | [`TokenRevokeResponse`](#tokenrevokeresponse) (`POST /v1/tokens/{name}/revoke`) |
| `kronik foreign add` | [`ForeignAddResponse`](#foreignaddresponse) (`POST /v1/foreign`) |
| `kronik foreign list` | [`ForeignListResponse`](#foreignlistresponse) (`GET /v1/foreign`) |
| `kronik foreign logs` | [`ForeignLogsResponse`](#foreignlogsresponse) (`GET /v1/foreign/{name}/logs`) |
| `kronik foreign remove` | [`ForeignRemoveResponse`](#foreignremoveresponse) (`DELETE /v1/foreign/{name}`) |
| `kronik foreign cleanup` | [`CleanupOutput`](#cleanupoutput), from the CLI itself |
| `kronik stubs set` | [`SimulatorsSetResponse`](#simulatorssetresponse) (`PUT /v1/simulators/{target}`) |
| `kronik simulators list` | [`SimulatorsResponse`](#simulatorsresponse) (`GET /v1/simulators`) |
| `kronik privacy mode` | [`PrivacyModeResponse`](#privacymoderesponse) (`POST /v1/privacy/mode`) |
| `kronik privacy status` | [`PrivacyStatus`](#privacystatus) (`GET /v1/privacy`) |
| `kronik privacy erase` | [`ErasureResponse`](#erasureresponse) (`POST /v1/privacy/erase`) |
| `kronik privacy reseal` | [`ResealResponse`](#resealresponse) (`POST /v1/privacy/reseal`) |
| `kronik snapshot list` | [`SnapshotsResponse`](#snapshotsresponse) (`GET /v1/snapshots`) |
| `kronik snapshot create` | [`SnapshotCreateResponse`](#snapshotcreateresponse) (`POST /v1/snapshots`) |
| `kronik integrity` | [`IntegrityResponse`](#integrityresponse) (`GET /v1/integrity`) |
| `kronik blobs status` | [`BlobsStatusResponse`](#blobsstatusresponse) (`GET /v1/blobs`) |
| `kronik blobs inspect` | [`BlobInspectResponse`](#blobinspectresponse) (`GET /v1/blobs/{hash}`) |
| `kronik blobs list` | [`ActorBlobsResponse`](#actorblobsresponse) (`GET /v1/actors/{kind}/{key}/blobs`) |
| `kronik blobs get` | no JSON: writes the blob's bytes; with -o, --json prints the hash, path and bytes |
| `kronik blobs gc` | [`BlobGcResponse`](#blobgcresponse) (`POST /v1/blobs/gc`); with --dry-run without --reason: [`BlobGcPlanResponse`](#blobgcplanresponse) (`GET /v1/blobs/gc`) |
| `kronik export status` | [`ExportStatusResponse`](#exportstatusresponse) (`GET /v1/export`) |
| `kronik export rewind` | [`ExportRewindResponse`](#exportrewindresponse) (`POST /v1/export/{stream}/rewind`) |
| `kronik audit show` | [`AuditResponse`](#auditresponse) (`GET /v1/audit`) |
| `kronik audit verify` | [`Report2`](#report2), from the CLI itself |
| `kronik fleet enroll` | [`FleetStatus`](#fleetstatus) (`POST /v1/fleet/enroll`) |
| `kronik fleet status` | [`FleetStatus`](#fleetstatus) (`GET /v1/fleet`) |
| `kronik fleet revoke` | [`FleetStatus`](#fleetstatus) (`POST /v1/fleet/revoke`) |
| `kronik events list` | [`Page`](#page) (`GET /v1/events`) |
| `kronik events tail` | [events tail output](#events-tail-output), from the CLI itself |
| `kronik events schemas` | [kronik events schemas output](#kronik-events-schemas-output) (`GET /v1/events/schemas`) |
| `kronik events webhooks status` | [`WebhooksResponse`](#webhooksresponse) (`GET /v1/events/webhooks`) |
| `kronik events webhooks replay` | [`ReplayResponse2`](#replayresponse2) (`POST /v1/events/webhooks/{name}/replay`) |
| `kronik mcp` | no JSON: MCP's JSON-RPC on stdout instead; a failure to start is the error JSON |
| `kronik explain` | [explain output](#explain-output), from the CLI itself |

## Schemas

### events tail output

```json
{
  "oneOf": [
    {
      "$ref": "#/components/schemas/Event"
    },
    {
      "$ref": "#/components/schemas/ResumeCursor"
    }
  ]
}
```

### kronik events schemas output

```json
{
  "type": "object"
}
```

### explain output

```json
{
  "oneOf": [
    {
      "$ref": "#/components/schemas/Topic"
    },
    {
      "$ref": "#/components/schemas/TopicList"
    }
  ]
}
```

### Action

```json
{
  "description": "What a command did, or with `--dry-run` would do.",
  "oneOf": [
    {
      "const": "created",
      "description": "A namespace was pinned where there was none.",
      "type": "string"
    },
    {
      "const": "kept",
      "description": "The pinned namespace had the right owner and maps.",
      "type": "string"
    },
    {
      "const": "removed",
      "description": "The pinned namespace was removed.",
      "type": "string"
    },
    {
      "const": "absent",
      "description": "Nothing was pinned.",
      "type": "string"
    }
  ]
}
```

### Actor

```json
{
  "properties": {
    "key": {
      "type": "string"
    },
    "kind": {
      "type": "string"
    },
    "last_turn_id": {
      "type": "string"
    },
    "schema_version": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    },
    "sql": {
      "type": "boolean"
    },
    "turns": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "kind",
    "key",
    "schema_version",
    "turns",
    "last_turn_id",
    "sql"
  ],
  "type": "object"
}
```

### ActorBlobEntry

```json
{
  "description": "One blob an actor holds.",
  "properties": {
    "hash": {
      "type": "string"
    },
    "lsn": {
      "description": "The record that made the actor hold it.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "size": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "subject": {
      "description": "Null without `pii:read`, and for a blob without a subject.",
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "hash",
    "size",
    "lsn"
  ],
  "type": "object"
}
```

### ActorBlobsResponse

```json
{
  "description": "`GET /v1/actors/{kind}/{key}/blobs` (`kronik blobs list --actor`): the\nblobs the actor holds, by hash.",
  "properties": {
    "blobs": {
      "items": {
        "$ref": "#/components/schemas/ActorBlobEntry"
      },
      "type": "array"
    },
    "next": {
      "description": "Pass as `after` for the next page; null on the last.",
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "blobs"
  ],
  "type": "object"
}
```

### ActorBlobsSummary

```json
{
  "description": "What an actor holds (M26 §12).",
  "properties": {
    "bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "held": {
      "description": "Distinct blobs it holds, and their bytes (what its quota counts).",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "held",
    "bytes"
  ],
  "type": "object"
}
```

### ActorsResponse

```json
{
  "properties": {
    "actors": {
      "items": {
        "$ref": "#/components/schemas/Actor"
      },
      "type": "array"
    },
    "next": {
      "description": "`kind/key` to pass as `after` for the next page; null when no actor\nfollows this page.",
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "actors"
  ],
  "type": "object"
}
```

### ApprovalInfo

```json
{
  "properties": {
    "cluster": {
      "$ref": "#/components/schemas/DiffCluster"
    },
    "diff_hash": {
      "type": "string"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "proposal_id": {
      "type": "string"
    },
    "verified_through_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "proposal_id",
    "diff_hash",
    "verified_through_lsn",
    "lsn"
  ],
  "type": "object"
}
```

### ApprovalRequestInfo

```json
{
  "properties": {
    "command": {
      "type": "string"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "pending": {
      "description": "No approval followed it yet.",
      "type": "boolean"
    },
    "reason": {
      "type": "string"
    },
    "token_id": {
      "type": "string"
    }
  },
  "required": [
    "lsn",
    "command",
    "token_id",
    "reason",
    "pending"
  ],
  "type": "object"
}
```

### ApproveResponse

```json
{
  "properties": {
    "approval": {
      "$ref": "#/components/schemas/ApprovalInfo"
    },
    "dry_run": {
      "type": "boolean"
    }
  },
  "required": [
    "dry_run",
    "approval"
  ],
  "type": "object"
}
```

### AuditResponse

```json
{
  "oneOf": [
    {
      "allOf": [
        {
          "$ref": "#/components/schemas/MemberAuditResponse"
        },
        {
          "not": {
            "required": [
              "applied_lsn"
            ]
          },
          "properties": {
            "covered_from": {
              "maximum": 9223372036854775807,
              "minimum": 1
            },
            "next": {
              "anyOf": [
                {
                  "type": "null"
                },
                {
                  "maximum": 9223372036854775807,
                  "minimum": 1,
                  "type": "integer"
                }
              ]
            },
            "source": {
              "properties": {
                "index": {
                  "maximum": 9223372036854775807,
                  "minimum": 1
                },
                "kind": {
                  "const": "metadata"
                }
              },
              "required": [
                "kind",
                "index"
              ]
            }
          }
        }
      ]
    },
    {
      "allOf": [
        {
          "$ref": "#/components/schemas/NativeAuditResponse"
        },
        {
          "not": {
            "anyOf": [
              {
                "required": [
                  "source"
                ]
              },
              {
                "required": [
                  "covered_from"
                ]
              }
            ]
          }
        }
      ]
    }
  ]
}
```

### BlobGcEntry

```json
{
  "description": "One blob file without a root.",
  "properties": {
    "bytes": {
      "description": "The file's bytes on disk.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "candidate": {
      "description": "The previous pass found it without a root too: the next pass\ndeletes it.",
      "type": "boolean"
    },
    "hash": {
      "type": "string"
    },
    "last_ref_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "reason": {
      "description": "`loose` (no record ever referenced it), `released` (its last holder\nreleased it, and that record is below the floor), `out-of-retention`\n(its last reference is below the floor) or `erased`.",
      "type": "string"
    },
    "released_by": {
      "description": "The actor (`kind/key`) that released it last, when one did.",
      "type": [
        "string",
        "null"
      ]
    },
    "size": {
      "description": "From the index, when a record referenced it.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "subject": {
      "description": "Null without `pii:read`.",
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "hash",
    "reason",
    "bytes",
    "candidate"
  ],
  "type": "object"
}
```

### BlobGcPlanResponse

```json
{
  "description": "`GET /v1/blobs/gc` (`kronik blobs gc --dry-run`): every blob file of\nmain's store without a root now, ignoring the two-pass grace.",
  "properties": {
    "blobs": {
      "items": {
        "$ref": "#/components/schemas/BlobGcEntry"
      },
      "type": "array"
    },
    "bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "count": {
      "description": "How many, and their bytes.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "drift": {
      "description": "With `verify=true`: the differences between the index's pins and the\nrows they mirror, recomputed from those rows. Always empty unless\nthe index is wrong.",
      "items": {
        "$ref": "#/components/schemas/BlobPinDriftEntry"
      },
      "type": [
        "array",
        "null"
      ]
    },
    "enabled": {
      "description": "The node has a blob store (as in `GET /v1/blobs`).",
      "type": "boolean"
    },
    "floor": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "kept": {
      "description": "Files with a root.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "enabled",
    "blobs",
    "count",
    "bytes",
    "kept"
  ],
  "type": "object"
}
```

### BlobGcResponse

```json
{
  "description": "`POST /v1/blobs/gc` (`kronik blobs gc`).",
  "properties": {
    "bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "candidates": {
      "description": "Files without a root kept for the next pass.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "deleted": {
      "description": "Files deleted (a dry run: that a pass now would delete), and their\nbytes.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "dry_run": {
      "type": "boolean"
    },
    "enabled": {
      "description": "The node has a blob store (as in `GET /v1/blobs`).",
      "type": "boolean"
    },
    "floor": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "objects": {
      "description": "Blob files left in main's store.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "dry_run",
    "enabled",
    "deleted",
    "bytes",
    "candidates",
    "objects"
  ],
  "type": "object"
}
```

### BlobGcSummary

```json
{
  "description": "One pass of the blob collector.",
  "properties": {
    "bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "candidates": {
      "description": "Files without a root that the next pass deletes if they still have\nnone.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "deleted": {
      "description": "Files it deleted, and their bytes.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "deleted_bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "floor": {
      "description": "The floor of the pass.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "objects": {
      "description": "Blob files in main's store after the pass, and their bytes.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "objects",
    "bytes",
    "deleted",
    "deleted_bytes",
    "candidates",
    "floor"
  ],
  "type": "object"
}
```

### BlobInspectResponse

```json
{
  "description": "`GET /v1/blobs/{hash}` (`kronik blobs inspect`).",
  "properties": {
    "file_bytes": {
      "description": "The file's bytes on disk.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "first_ref_lsn": {
      "description": "The first and last records that referenced it.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "hash": {
      "type": "string"
    },
    "key_version": {
      "format": "uint32",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "last_ref_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "roots": {
      "description": "What keeps it; empty for a blob the collector deletes.",
      "items": {
        "$ref": "#/components/schemas/BlobRootEntry"
      },
      "type": "array"
    },
    "sealed": {
      "description": "Its frames are encrypted (privacy mode), when the file was opened.",
      "type": [
        "boolean",
        "null"
      ]
    },
    "size": {
      "description": "From the index, when a record referenced it.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "state": {
      "description": "`live`, `erased` (its subject was erased), `missing` (referenced,\nnot in the store: BLOB_MISSING) or `loose` (in the store, never\nreferenced: the collector deletes it).",
      "type": "string"
    },
    "subject": {
      "description": "Its subject: null without `pii:read`, and for a blob without one.",
      "type": [
        "string",
        "null"
      ]
    },
    "verified": {
      "description": "With `verify=true`: whether the whole file checked out.",
      "type": [
        "boolean",
        "null"
      ]
    },
    "verify_error": {
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "hash",
    "state",
    "roots"
  ],
  "type": "object"
}
```

### BlobPinDriftEntry

```json
{
  "description": "A difference between the index's pins and the rows they mirror.",
  "properties": {
    "hash": {
      "type": "string"
    },
    "owner": {
      "description": "The row, as `kronik blobs inspect` shows a pin's owner.",
      "type": "string"
    },
    "problem": {
      "description": "`missing`: the row references the blob and no pin keeps it, so the\ncollector could delete it under the row; `extra`: a pin no row\naccounts for, which keeps the blob too long.",
      "type": "string"
    },
    "source": {
      "description": "The row's kind: `message`, `timer`, `dead-letter`, `saved-response`,\n`saved-call`, `open-turn` or `open-effect`.",
      "type": "string"
    }
  },
  "required": [
    "hash",
    "source",
    "owner",
    "problem"
  ],
  "type": "object"
}
```

### BlobReference

```json
{
  "description": "An output identity, not permission to open a blob.",
  "properties": {
    "hash": {
      "type": "string"
    },
    "size": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "hash",
    "size"
  ],
  "type": "object"
}
```

### BlobRootEntry

```json
{
  "description": "What keeps a blob.",
  "properties": {
    "actor": {
      "description": "`held`: the actor, `kind/key`.",
      "type": [
        "string",
        "null"
      ]
    },
    "floor": {
      "description": "`log`: the floor.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "fork": {
      "description": "`fork`: its name.",
      "type": [
        "string",
        "null"
      ]
    },
    "kind": {
      "description": "`log` (a record at or after the floor), `held` (an actor holds it),\n`pin` (a row of the state), `snapshot`, `fork` or `lease`.",
      "type": "string"
    },
    "lsn": {
      "description": "`log`: the last record that references it; `held`: the record that\nmade the actor hold it; `pin`: the record that set the pin;\n`snapshot`: the snapshot's LSN.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "owner": {
      "description": "`pin`: the row: `kind/key/idempotency key`, an execution id, or\n`execution id/ordinal`.",
      "type": [
        "string",
        "null"
      ]
    },
    "source": {
      "description": "`pin`: the row that carries it: `message` (queued), `timer`,\n`dead-letter`, `saved-response`, `saved-call` (a call's saved\noutcome), `open-turn` or `open-effect`.",
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "kind"
  ],
  "type": "object"
}
```

### BlobsStatusResponse

```json
{
  "description": "`GET /v1/blobs` (`kronik blobs status`, M25 §15).",
  "properties": {
    "below_reserve": {
      "type": "boolean"
    },
    "enabled": {
      "description": "The node has a blob store, as every `kronik serve` does; a node\nembedded without one answers false and every count 0.",
      "type": "boolean"
    },
    "floor": {
      "description": "Records at or after this LSN keep their blobs (the lowest of the\nlog's first LSN, each fork's point + 1 and each replay's floor).",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "free_bytes": {
      "description": "Free bytes of the data directory's file system.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "indexed": {
      "description": "Blobs that a record within retention or the state references (not\nerased), and their bytes.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "indexed_bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "last_gc": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/BlobGcSummary"
        },
        {
          "type": "null"
        }
      ],
      "description": "The collector's last pass that deleted, since the daemon started."
    },
    "leases": {
      "description": "Leases held in the daemon's memory: turns, uploads, streams, downloads, replays.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "reserve_bytes": {
      "description": "`[blobs] disk_reserve` in bytes; below it new blobs are refused.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "enabled",
    "indexed",
    "indexed_bytes",
    "leases",
    "reserve_bytes",
    "below_reserve"
  ],
  "type": "object"
}
```

### BuildOutput

```json
{
  "description": "What `kronik build --json` prints.",
  "properties": {
    "bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "cached": {
      "description": "The inputs were unchanged since the last build, so the previous\ncomponent was kept.",
      "type": "boolean"
    },
    "code_hash": {
      "description": "`b3:` and 12 hex characters of the component's BLAKE3 hash, as\n`kronik deploy` and `kronik deployments list` show it.",
      "type": "string"
    },
    "imports": {
      "description": "The interfaces the component imports, all within the allowlist.",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "wasm": {
      "description": "The component, relative to the current directory when it is inside\nit.",
      "type": "string"
    }
  },
  "required": [
    "wasm",
    "code_hash",
    "bytes",
    "cached",
    "imports"
  ],
  "type": "object"
}
```

### Check

```json
{
  "properties": {
    "code": {
      "description": "An error code from the catalog. Set on every failure, and on a\nwarning when one applies.",
      "type": [
        "string",
        "null"
      ]
    },
    "hint": {
      "description": "What to do next. Set on every failure; a pass or a warning may omit it.",
      "type": [
        "string",
        "null"
      ]
    },
    "message": {
      "type": "string"
    },
    "name": {
      "description": "Stable: config, kernel, runsc, kvm, cgroup, root, runc, netns,\nrun_dir, caps, sandbox, data_dir, disk, clock, tls, dns01_hook,\nwildcard, ship, export, key_source, secrets; with `--rootless` also\nuserns, uid_view, subid, pin and delegate, and service_identity when a\nroot invocation becomes the service user; microvm where a microVM tool\nbundle is installed and the root service runs; retention, connections.",
      "type": "string"
    },
    "status": {
      "$ref": "#/components/schemas/Status"
    }
  },
  "required": [
    "name",
    "status",
    "message"
  ],
  "type": "object"
}
```

### CheckpointView

```json
{
  "description": "One checkpoint of a foreign actor (M14).",
  "properties": {
    "at_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "bytes": {
      "description": "The size of its copy of the data directory.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "lsn": {
      "description": "Main's LSN the checkpoint is at.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "lsn",
    "at_ms",
    "bytes"
  ],
  "type": "object"
}
```

### CleanupOutput

```json
{
  "description": "What `kronik foreign cleanup --json` prints: how many leftovers it\nremoved, and how many it could not (then it exits 1).",
  "properties": {
    "configs": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "failed": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "namespaces": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "sandboxes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "sandboxes",
    "namespaces",
    "configs",
    "failed"
  ],
  "type": "object"
}
```

### ClusterBackup

```json
{
  "additionalProperties": false,
  "description": "Off-host object coverage on a multi-shard cluster with shipping enabled. A complete inventory does not imply a verified restore or zero data loss.",
  "properties": {
    "error": {
      "type": "string"
    },
    "inventory_complete": {
      "type": "boolean"
    },
    "shards": {
      "items": {
        "additionalProperties": false,
        "properties": {
          "age_ms": {
            "minimum": 0,
            "type": "integer"
          },
          "error": {
            "type": [
              "string",
              "null"
            ]
          },
          "first_lsn": {
            "minimum": 0,
            "type": "integer"
          },
          "shard": {
            "minimum": 0,
            "type": "integer"
          },
          "shipped_lsn": {
            "minimum": 0,
            "type": "integer"
          },
          "term": {
            "minimum": 0,
            "type": "integer"
          }
        },
        "required": [
          "shard",
          "term",
          "first_lsn",
          "shipped_lsn",
          "age_ms",
          "error"
        ],
        "type": "object"
      },
      "type": "array"
    },
    "version": {
      "const": 1
    },
    "warning": {
      "type": "string"
    }
  },
  "required": [
    "version",
    "inventory_complete",
    "shards"
  ],
  "type": "object"
}
```

### ClusterGroupObservation

```json
{
  "additionalProperties": false,
  "properties": {
    "leader_member_id": {
      "$ref": "#/components/schemas/ClusterNullableMemberId"
    },
    "local": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/ClusterLocalGroupStatus"
        },
        {
          "type": "null"
        }
      ]
    },
    "shard_id": {
      "$ref": "#/components/schemas/ClusterNullableIndex"
    },
    "under_replicated": {
      "description": "Reported by the group's leader: true while a voter is behind its commit index or was not heard from. Null on a member that follows the group.",
      "type": [
        "boolean",
        "null"
      ]
    }
  },
  "required": [
    "shard_id",
    "leader_member_id",
    "local",
    "under_replicated"
  ],
  "type": "object"
}
```

### ClusterHostedGroupStatus

```json
{
  "additionalProperties": false,
  "properties": {
    "lag_reference_commit_index": {
      "$ref": "#/components/schemas/ClusterNullableIndex"
    },
    "replication_lag": {
      "$ref": "#/components/schemas/ClusterNullableIndex"
    },
    "shard_id": {
      "$ref": "#/components/schemas/ClusterNullableIndex"
    },
    "status": {
      "$ref": "#/components/schemas/ClusterLocalGroupStatus"
    }
  },
  "required": [
    "shard_id",
    "status",
    "lag_reference_commit_index",
    "replication_lag"
  ],
  "type": "object"
}
```

### ClusterLocalGroupStatus

```json
{
  "additionalProperties": false,
  "properties": {
    "applied_index": {
      "minimum": 0,
      "type": "integer"
    },
    "backfilling": {
      "type": "boolean"
    },
    "commit_index": {
      "minimum": 0,
      "type": "integer"
    },
    "configuration_index": {
      "minimum": 0,
      "type": "integer"
    },
    "durable_index": {
      "minimum": 0,
      "type": "integer"
    },
    "leader_member_id": {
      "$ref": "#/components/schemas/ClusterNullableMemberId"
    },
    "leader_term": {
      "$ref": "#/components/schemas/ClusterNullableIndex"
    },
    "learners": {
      "items": {
        "minimum": 1,
        "type": "integer"
      },
      "type": "array",
      "uniqueItems": true
    },
    "persisted_index": {
      "minimum": 0,
      "type": "integer"
    },
    "role": {
      "enum": [
        "LEADER",
        "FOLLOWER",
        "CANDIDATE"
      ]
    },
    "term": {
      "minimum": 0,
      "type": "integer"
    },
    "voters": {
      "items": {
        "minimum": 1,
        "type": "integer"
      },
      "type": "array",
      "uniqueItems": true
    }
  },
  "required": [
    "term",
    "role",
    "leader_term",
    "leader_member_id",
    "commit_index",
    "applied_index",
    "persisted_index",
    "durable_index",
    "voters",
    "learners",
    "configuration_index",
    "backfilling"
  ],
  "type": "object"
}
```

### ClusterMemberObservation

```json
{
  "additionalProperties": false,
  "properties": {
    "advertise": {
      "type": "string"
    },
    "clock_unix_ms": {
      "$ref": "#/components/schemas/ClusterNullableIndex",
      "description": "The member's wall clock, in the answering member's own row; null in another member's."
    },
    "committed_engine_version": {
      "description": "The answering member's engine, the same in every row: the cluster commits no engine per member.",
      "type": "string"
    },
    "drained": {
      "description": "Given no shard to lead until `kronik node drain --end`; it still votes and replicates.",
      "type": "boolean"
    },
    "engine_version": {
      "description": "The engine of the member's daemon, in the answering member's own row; null in another member's.",
      "type": [
        "string",
        "null"
      ]
    },
    "execution_admitted": {
      "description": "From the committed member book: true until the member is removed.",
      "type": "boolean"
    },
    "free_disk_bytes": {
      "$ref": "#/components/schemas/ClusterNullableIndex",
      "description": "Free bytes of the file system of the member's data directory, in the answering member's own row; null in another member's."
    },
    "fresh": {
      "description": "The same as `live`.",
      "type": "boolean"
    },
    "groups": {
      "description": "The shard groups the member hosts, in the answering member's own row. Another member's list is empty because the answering member does not observe it, not because that member hosts no group; that member's own report has it.",
      "items": {
        "$ref": "#/components/schemas/ClusterHostedGroupStatus"
      },
      "type": "array"
    },
    "labels": {
      "additionalProperties": {
        "type": "string"
      },
      "type": "object"
    },
    "live": {
      "description": "True in the answering member's own row, and for a peer that it heard from since its last quorum check while it leads shard 0. A member that follows shard 0 reports every other member as not live.",
      "type": "boolean"
    },
    "member_id": {
      "minimum": 1,
      "type": "integer"
    },
    "metadata_lag": {
      "$ref": "#/components/schemas/ClusterNullableIndex",
      "description": "Entries of shard 0's committed log that a peer has not matched, as the answering member measures it while it leads shard 0; null in its own row and for a member that follows shard 0."
    },
    "metadata_recovery_admitted": {
      "description": "From the committed member book: true until the member is removed.",
      "type": "boolean"
    },
    "name": {
      "type": "string"
    },
    "observation_age_ms": {
      "$ref": "#/components/schemas/ClusterNullableIndex",
      "description": "0 in the answering member's own row; null in another member's."
    },
    "observed_boot_id": {
      "$ref": "#/components/schemas/ClusterNullableBoot",
      "description": "Null: a member has no boot identity (M16)."
    },
    "observed_incarnation": {
      "$ref": "#/components/schemas/ClusterNullableMemberId",
      "description": "Null: a member has no incarnation (M16)."
    },
    "persisted_phase": {
      "enum": [
        "JOINING",
        "ACTIVE",
        "LEAVING",
        "REMOVED"
      ]
    },
    "ready": {
      "description": "`live`, and the member is not removed.",
      "type": "boolean"
    },
    "registered_boot_id": {
      "$ref": "#/components/schemas/ClusterNullableBoot",
      "description": "Null: a member has no boot identity (M16)."
    },
    "registered_incarnation": {
      "$ref": "#/components/schemas/ClusterNullableMemberId",
      "description": "Null: a member has no incarnation (M16)."
    },
    "registration_metadata_index": {
      "$ref": "#/components/schemas/ClusterNullableMemberId",
      "description": "Null: unsupported (M16)."
    }
  },
  "required": [
    "member_id",
    "name",
    "advertise",
    "labels",
    "persisted_phase",
    "drained",
    "committed_engine_version",
    "engine_version",
    "registered_boot_id",
    "registered_incarnation",
    "registration_metadata_index",
    "observed_boot_id",
    "observed_incarnation",
    "metadata_recovery_admitted",
    "execution_admitted",
    "live",
    "fresh",
    "observation_age_ms",
    "free_disk_bytes",
    "clock_unix_ms",
    "metadata_lag",
    "groups",
    "ready"
  ],
  "type": "object"
}
```

### ClusterMemberStatusResponse

```json
{
  "additionalProperties": false,
  "properties": {
    "active_barrier": {
      "anyOf": [
        {
          "type": "null"
        },
        {
          "additionalProperties": false,
          "properties": {
            "epoch": {
              "minimum": 1,
              "type": "integer"
            },
            "phase": {
              "enum": [
                "PROPOSED",
                "COMMITTING"
              ]
            }
          },
          "required": [
            "epoch",
            "phase"
          ],
          "type": "object"
        }
      ]
    },
    "backup": {
      "$ref": "#/components/schemas/ClusterBackup"
    },
    "cluster_id": {
      "type": "string"
    },
    "configuration_epoch": {
      "$ref": "#/components/schemas/ClusterNullableMemberId",
      "description": "Latest fully APPLIED configuration; null before the first applied epoch."
    },
    "local_member_id": {
      "minimum": 1,
      "type": "integer"
    },
    "member": {
      "const": true
    },
    "members": {
      "items": {
        "$ref": "#/components/schemas/ClusterMemberObservation"
      },
      "type": "array"
    },
    "metadata": {
      "$ref": "#/components/schemas/ClusterGroupObservation"
    },
    "metadata_durable_index": {
      "description": "Metadata Raft index, never an actor LSN or public SourcePos.",
      "minimum": 0,
      "type": "integer"
    },
    "observation_timeout_ms": {
      "description": "Existing MetaConfig call timeout; sample age uses Env monotonic time, never wall time.",
      "minimum": 0,
      "type": "integer"
    },
    "shards": {
      "items": {
        "$ref": "#/components/schemas/ClusterGroupObservation"
      },
      "type": "array"
    }
  },
  "required": [
    "member",
    "cluster_id",
    "local_member_id",
    "metadata_durable_index",
    "configuration_epoch",
    "active_barrier",
    "observation_timeout_ms",
    "metadata",
    "shards",
    "members"
  ],
  "type": "object"
}
```

### ClusterNullableBoot

```json
{
  "pattern": "^[0-9a-f]{64}$",
  "type": [
    "string",
    "null"
  ]
}
```

### ClusterNullableIndex

```json
{
  "minimum": 0,
  "type": [
    "integer",
    "null"
  ]
}
```

### ClusterNullableMemberId

```json
{
  "minimum": 1,
  "type": [
    "integer",
    "null"
  ]
}
```

### ClusterRestore

```json
{
  "properties": {
    "cluster_id": {
      "type": "string"
    },
    "shards": {
      "items": {
        "$ref": "#/components/schemas/ShardRestore"
      },
      "type": "array"
    },
    "uncertain_roots": {
      "format": "uint",
      "minimum": 0,
      "type": "integer"
    },
    "version": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "version",
    "cluster_id",
    "shards",
    "uncertain_roots"
  ],
  "type": "object"
}
```

### ClusterStatusResponse

```json
{
  "description": "Ordinary receiver-local cluster observations, not a ReadIndex certificate or execution authority. Null means unsupported, stale or unobserved; no fields are omitted. The answering member reports what it observes itself: its own row of `members` and its own replica of each group. Another member's row holds the committed member book and what the answering member's replica of shard 0 tells of that member; its engine, clock, free disk and observation age are null and its `groups` is empty, because the answering member does not observe them. Each member answers its own report (`kronik cluster status`).",
  "oneOf": [
    {
      "additionalProperties": false,
      "properties": {
        "member": {
          "const": false
        }
      },
      "required": [
        "member"
      ],
      "type": "object"
    },
    {
      "$ref": "#/components/schemas/ClusterMemberStatusResponse"
    }
  ]
}
```

### Compensation

```json
{
  "properties": {
    "message_id": {
      "type": "string"
    },
    "state": {
      "description": "pending, dead_letter or done.",
      "type": "string"
    }
  },
  "required": [
    "message_id",
    "state"
  ],
  "type": "object"
}
```

### Connection

```json
{
  "description": "A long-lived WebSocket or SSE connection (M24,\ndocs/design/m24-connections.md §12).",
  "properties": {
    "actor": {
      "description": "Its owner, as `kind/key`: the actor whose open turn accepted it.",
      "type": "string"
    },
    "closed": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/ConnectionClosed"
        },
        {
          "type": "null"
        }
      ],
      "description": "Its close input, once recorded."
    },
    "frames": {
      "$ref": "#/components/schemas/ConnectionFrames"
    },
    "id": {
      "description": "`c-` and 32 lowercase hex characters.",
      "type": "string"
    },
    "live": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/ConnectionLive"
        },
        {
          "type": "null"
        }
      ],
      "description": "While this node holds it."
    },
    "opened": {
      "$ref": "#/components/schemas/ConnectionOpened"
    },
    "protocol": {
      "description": "`websocket` or `sse`.",
      "type": "string"
    },
    "route": {
      "description": "The route pattern that it opened on.",
      "type": "string"
    },
    "state": {
      "description": "`open`; `closing` (its owner, the host or the operator closed it, and\nits close input is not recorded yet); or `closed`.",
      "type": "string"
    },
    "subject": {
      "description": "The connection's subject; only with `pii:read`.",
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "id",
    "actor",
    "protocol",
    "route",
    "state",
    "opened",
    "frames"
  ],
  "type": "object"
}
```

### ConnectionCloseResponse

```json
{
  "properties": {
    "connection": {
      "$ref": "#/components/schemas/Connection",
      "description": "The connection: `closing` after a close, unchanged after a dry run."
    },
    "dry_run": {
      "type": "boolean"
    }
  },
  "required": [
    "dry_run",
    "connection"
  ],
  "type": "object"
}
```

### ConnectionClosed

```json
{
  "properties": {
    "cause": {
      "description": "`client`, `actor`, `restart`, `ping-timeout`, `too-large`,\n`slow-consumer`, `protocol`, `operator`, `rebase`, `abandoned` or\n`unavailable`.",
      "type": "string"
    },
    "code": {
      "description": "The WebSocket close code received or sent.",
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    },
    "initiator": {
      "description": "`client`, `actor` or `host`.",
      "type": "string"
    },
    "turn_id": {
      "description": "The close input's turn.",
      "type": "string"
    }
  },
  "required": [
    "turn_id",
    "initiator",
    "cause",
    "code"
  ],
  "type": "object"
}
```

### ConnectionFates

```json
{
  "description": "How many frames of a send were written, are queued, were dropped (the\nconnection was gone, closing or not live) or have an unknown fate (a\nrestart hid it, or the connection's row is gone).",
  "properties": {
    "dropped": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "queued": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "unknown": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "written": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "written",
    "queued",
    "dropped",
    "unknown"
  ],
  "type": "object"
}
```

### ConnectionFrames

```json
{
  "description": "Counts of a connection's frames. Outgoing frames are `written`,\n`queued`, `dropped` or `unknown` (docs/design/m24-connections.md §4.7):\nafter a restart nobody knows which of the frames before it were\nwritten.",
  "properties": {
    "dropped": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "in": {
      "description": "Frames from the client, recorded as inputs.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "out": {
      "description": "Frames to the client, recorded by its owner's turns.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "queued": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "unknown": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "written": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "in",
    "out",
    "written",
    "queued",
    "dropped",
    "unknown"
  ],
  "type": "object"
}
```

### ConnectionLive

```json
{
  "properties": {
    "queued_bytes": {
      "description": "Outgoing bytes waiting for the client.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "queued_bytes"
  ],
  "type": "object"
}
```

### ConnectionOpSummary

```json
{
  "description": "A turn's `send`, `broadcast` or `close` of connections (M24,\ndocs/design/m24-connections.md §12), without the frame's data.",
  "properties": {
    "bytes": {
      "description": "A send's frame size in bytes.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "code": {
      "description": "A close's code.",
      "format": "uint32",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "connections": {
      "description": "The first 20 of them.",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "fates": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/ConnectionFates"
        },
        {
          "type": "null"
        }
      ],
      "description": "A send's frames by fate (§4.7), in an actor's history."
    },
    "kind": {
      "description": "A send's frame kind: `text`, `binary` or `event`.",
      "type": [
        "string",
        "null"
      ]
    },
    "op": {
      "description": "`send` (also a broadcast) or `close`.",
      "type": "string"
    },
    "targets": {
      "description": "How many connections it was for, those that were not live included.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "op",
    "targets",
    "connections"
  ],
  "type": "object"
}
```

### ConnectionOpened

```json
{
  "properties": {
    "logical_time_ms": {
      "description": "The open turn's logical time; null once retention removed it.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "turn_id": {
      "description": "The open turn that accepted it.",
      "type": "string"
    }
  },
  "required": [
    "turn_id"
  ],
  "type": "object"
}
```

### ConnectionsResponse

```json
{
  "properties": {
    "connections": {
      "items": {
        "$ref": "#/components/schemas/Connection"
      },
      "type": "array"
    },
    "next": {
      "description": "Pass as `after` for the next page; null at the end.",
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "connections"
  ],
  "type": "object"
}
```

### ContractView

```json
{
  "description": "The contract of a target.",
  "properties": {
    "bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "digest": {
      "description": "BLAKE3 of the document, `b3:` + hex.",
      "type": "string"
    },
    "title": {
      "description": "The document's `info.title`.",
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "digest",
    "bytes"
  ],
  "type": "object"
}
```

### Created

```json
{
  "description": "What `kronik init` made: its `--json` output.",
  "properties": {
    "files": {
      "description": "The files written, relative to the project; the vendored SDK and its\nWIT (`vendor/kronik-sdk`, for Go `kronik-sdk`) are not listed.",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "kind": {
      "description": "The project's actor type: the project's name.",
      "type": "string"
    },
    "lang": {
      "description": "`ts`, `rust`, `python` or `go`.",
      "type": "string"
    },
    "next": {
      "description": "The commands that follow, in order.",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "project": {
      "description": "The project's directory, relative to the current directory.",
      "type": "string"
    }
  },
  "required": [
    "project",
    "lang",
    "kind",
    "files",
    "next"
  ],
  "type": "object"
}
```

### DeadLetter

```json
{
  "properties": {
    "actor": {
      "type": "string"
    },
    "error_code": {
      "type": "string"
    },
    "id": {
      "type": "string"
    },
    "input": {
      "$ref": "#/components/schemas/InputSummary"
    },
    "message": {
      "type": "string"
    },
    "resent_as": {
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "id",
    "actor",
    "input",
    "error_code",
    "message"
  ],
  "type": "object"
}
```

### DeadLettersResponse

```json
{
  "properties": {
    "dead_letters": {
      "items": {
        "$ref": "#/components/schemas/DeadLetter"
      },
      "type": "array"
    },
    "next": {
      "default": null,
      "description": "The id to pass as `after` for the next page; null when no dead\nletter follows this page.",
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "dead_letters"
  ],
  "type": "object"
}
```

### DeployResponse

```json
{
  "properties": {
    "deployment": {
      "$ref": "#/components/schemas/Deployment"
    },
    "dry_run": {
      "type": "boolean"
    },
    "unchanged": {
      "type": "boolean"
    },
    "warnings": {
      "items": {
        "type": "string"
      },
      "type": "array"
    }
  },
  "required": [
    "dry_run",
    "unchanged",
    "deployment",
    "warnings"
  ],
  "type": "object"
}
```

### Deployment

```json
{
  "properties": {
    "capabilities": {
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "code_hash": {
      "type": "string"
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "kind": {
      "type": "string"
    },
    "lsn": {
      "description": "0 for dry runs and unchanged deploys.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "routes": {
      "items": {
        "$ref": "#/components/schemas/Route"
      },
      "type": "array"
    },
    "schema_version": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "epoch",
    "lsn",
    "kind",
    "code_hash",
    "schema_version",
    "routes",
    "capabilities"
  ],
  "type": "object"
}
```

### DeploymentEntry

```json
{
  "properties": {
    "cause": {
      "type": "string"
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "kinds": {
      "items": {
        "$ref": "#/components/schemas/DeploymentKind"
      },
      "type": "array"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "reason": {
      "default": "",
      "description": "Why, as recorded with the deployment.",
      "type": "string"
    },
    "token_id": {
      "default": "",
      "description": "Who: `token:<name>`, or `unix:uid=<n>` on the socket without a token.",
      "type": "string"
    }
  },
  "required": [
    "epoch",
    "lsn",
    "cause",
    "kinds"
  ],
  "type": "object"
}
```

### DeploymentKind

```json
{
  "properties": {
    "code_hash": {
      "type": "string"
    },
    "kind": {
      "type": "string"
    },
    "schema_version": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "kind",
    "code_hash",
    "schema_version"
  ],
  "type": "object"
}
```

### DeploymentsResponse

```json
{
  "properties": {
    "deployments": {
      "items": {
        "$ref": "#/components/schemas/DeploymentEntry"
      },
      "type": "array"
    }
  },
  "required": [
    "deployments"
  ],
  "type": "object"
}
```

### Diff

```json
{
  "additionalProperties": false,
  "description": "A behavior diff: how a fork's code behaves on main's root inputs, next to production (docs/design/m3-fork.md §5). The same fork, code and options always give the same bytes, except for answers of copies of foreign actors (`forked`, M14, ADR 0020), which are real and not reproducible. `kronik diff show --md` and `format=md` render the same diff as Markdown.",
  "properties": {
    "base": {
      "$ref": "#/components/schemas/DiffBase"
    },
    "causes": {
      "description": "Sorted by origins descending, then kind, then input.",
      "items": {
        "$ref": "#/components/schemas/DiffCause"
      },
      "type": "array"
    },
    "code": {
      "additionalProperties": false,
      "description": "The code of every changed actor kind, before (production) and after (the fork).",
      "properties": {
        "after": {
          "items": {
            "$ref": "#/components/schemas/DiffCodeEntry"
          },
          "type": "array"
        },
        "before": {
          "items": {
            "$ref": "#/components/schemas/DiffCodeEntry"
          },
          "type": "array"
        }
      },
      "required": [
        "before",
        "after"
      ],
      "type": "object"
    },
    "cumulative": {
      "$ref": "#/components/schemas/DiffCumulative"
    },
    "effects": {
      "$ref": "#/components/schemas/DiffEffects"
    },
    "errors": {
      "$ref": "#/components/schemas/DiffErrors"
    },
    "fork": {
      "description": "The fork: `p-<12 hex>` for a proposal, else the name it was created with.",
      "type": "string"
    },
    "frames": {
      "$ref": "#/components/schemas/DiffFrames",
      "description": "Long-lived connections (M24, ADR 0116): what the root inputs sent to WebSocket and SSE connections, production against the fork. Absent when the window has no connection input and no compared turn sent a frame, and in diffs written before M24."
    },
    "grounding": {
      "description": "One entry per external target, sorted by kind, host and route.",
      "items": {
        "$ref": "#/components/schemas/DiffGroundingRow"
      },
      "type": "array"
    },
    "irreversible": {
      "$ref": "#/components/schemas/DiffIrreversible"
    },
    "kinds": {
      "description": "Each actor kind on its own, sorted by kind: every kind of the fork's code and every kind a replayed turn ran as (M9). Absent from diffs written before M9.",
      "items": {
        "$ref": "#/components/schemas/DiffKind"
      },
      "type": "array"
    },
    "options": {
      "$ref": "#/components/schemas/DiffOptions"
    },
    "proposal_id": {
      "description": "The id the daemon keeps the diff under: the proposal's, or the plain fork's name.",
      "type": [
        "string",
        "null"
      ]
    },
    "resources": {
      "$ref": "#/components/schemas/DiffResources"
    },
    "responses": {
      "$ref": "#/components/schemas/DiffResponses"
    },
    "samples": {
      "$ref": "#/components/schemas/DiffSamples"
    },
    "schema": {
      "const": "kronik.diff/v1"
    },
    "state": {
      "$ref": "#/components/schemas/DiffState"
    },
    "summary": {
      "$ref": "#/components/schemas/DiffSummary"
    }
  },
  "required": [
    "schema",
    "fork",
    "proposal_id",
    "base",
    "code",
    "options",
    "summary",
    "causes",
    "grounding",
    "responses",
    "effects",
    "state",
    "cumulative",
    "errors",
    "resources",
    "samples"
  ],
  "title": "kronik.diff/v1",
  "type": "object"
}
```

### DiffActorState

```json
{
  "additionalProperties": false,
  "properties": {
    "actor": {
      "description": "`<kind>/<key>`.",
      "type": "string"
    },
    "blobs": {
      "description": "Blob identities held on only one side at the end of replay.",
      "items": {
        "$ref": "#/components/schemas/DiffBlobChange",
        "properties": {
          "op": {
            "const": "held"
          }
        }
      },
      "maxItems": 200,
      "type": "array"
    },
    "keys": {
      "items": {
        "$ref": "#/components/schemas/DiffKeyChange"
      },
      "maxItems": 200,
      "type": "array"
    },
    "sql": {
      "items": {
        "$ref": "#/components/schemas/DiffSqlChange"
      },
      "maxItems": 200,
      "type": "array"
    }
  },
  "required": [
    "actor",
    "keys",
    "sql"
  ],
  "type": "object"
}
```

### DiffBase

```json
{
  "additionalProperties": false,
  "description": "Where the fork starts and which root inputs ran. With cluster coverage the scalar positions describe shard 0.",
  "not": {
    "required": [
      "cluster",
      "shards"
    ]
  },
  "properties": {
    "branch": {
      "description": "The branch the fork was taken from: `main`.",
      "type": "string"
    },
    "cluster": {
      "$ref": "#/components/schemas/DiffCluster"
    },
    "fork_lsn": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "The fork point."
    },
    "from_lsn": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "The first main LSN of the window."
    },
    "shards": {
      "additionalProperties": false,
      "description": "Partial coverage only. The diff does not cover the actors of the other shards and can show differences the code did not make where actors of different shards send to or call each other.",
      "properties": {
        "count": {
          "$ref": "#/components/schemas/DiffCount",
          "description": "The cluster's number of shards."
        },
        "replayed": {
          "description": "The shards whose history was replayed: shard 0.",
          "items": {
            "$ref": "#/components/schemas/DiffCount"
          },
          "type": "array"
        }
      },
      "required": [
        "count",
        "replayed"
      ],
      "type": "object"
    },
    "to_lsn": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "The last main LSN of the window."
    },
    "window_cut": {
      "additionalProperties": false,
      "description": "Present when retention cut the proposal's window short: the window reaches back before the oldest point the log and snapshots still hold, so only the root inputs after `kept_from_lsn` were replayed.",
      "properties": {
        "kept_from_lsn": {
          "$ref": "#/components/schemas/DiffCount",
          "description": "The oldest snapshot the log continues; the fork starts there."
        },
        "window_ms": {
          "$ref": "#/components/schemas/DiffCount",
          "description": "The logical time the proposal asked to replay, back from the newest root input."
        }
      },
      "required": [
        "window_ms",
        "kept_from_lsn"
      ],
      "type": "object"
    }
  },
  "required": [
    "branch",
    "fork_lsn",
    "from_lsn",
    "to_lsn"
  ],
  "type": "object"
}
```

### DiffBlobChange

```json
{
  "additionalProperties": false,
  "properties": {
    "fork": {
      "description": "The fork performed the operation or holds the blob.",
      "type": "boolean"
    },
    "hash": {
      "pattern": "^b3s?:[0-9a-f]{64}$",
      "type": "string"
    },
    "op": {
      "enum": [
        "retain",
        "release",
        "held"
      ],
      "type": "string"
    },
    "prod": {
      "description": "Production performed the operation or holds the blob.",
      "type": "boolean"
    },
    "size": {
      "$ref": "#/components/schemas/DiffCount"
    }
  },
  "required": [
    "op",
    "hash",
    "size",
    "prod",
    "fork"
  ],
  "type": "object"
}
```

### DiffBodyOp

```json
{
  "additionalProperties": false,
  "properties": {
    "fork": {
      "$ref": "#/components/schemas/DiffValue"
    },
    "op": {
      "enum": [
        "add",
        "remove",
        "replace"
      ]
    },
    "path": {
      "description": "A JSON Pointer (`/a/0/b`); `\"\"` is the whole body. For a caller without `pii:read`, each of its keys and indexes is `[redacted]` (`/[redacted]/[redacted]/[redacted]`).",
      "type": "string"
    },
    "prod": {
      "$ref": "#/components/schemas/DiffValue"
    }
  },
  "required": [
    "op",
    "path",
    "prod",
    "fork"
  ],
  "type": "object"
}
```

### DiffCause

```json
{
  "additionalProperties": false,
  "description": "The differences of one actor kind and input.",
  "properties": {
    "consequences": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "input": {
      "description": "The method and route pattern for HTTP (`POST /counter/{key}/{op}`), else `message <name>` or `timer <name>`.",
      "type": "string"
    },
    "kind": {
      "description": "The actor kind.",
      "type": "string"
    },
    "origins": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "root_inputs": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Root inputs whose trees differ here."
    },
    "samples": {
      "description": "Fork turns, at most 5.",
      "items": {
        "$ref": "#/components/schemas/DiffTurnId"
      },
      "maxItems": 5,
      "type": "array"
    }
  },
  "required": [
    "kind",
    "input",
    "origins",
    "consequences",
    "root_inputs",
    "samples"
  ],
  "type": "object"
}
```

### DiffCluster

```json
{
  "additionalProperties": false,
  "description": "Closed cuts for all shards, including idle shards, in shard number order. The scalar LSNs alongside this object describe shard 0 only.",
  "properties": {
    "end_shortened": {
      "description": "The end was moved back for consistency.",
      "type": "boolean"
    },
    "start_shortened": {
      "description": "The requested start was adjusted for retention or consistency.",
      "type": "boolean"
    },
    "windows": {
      "items": {
        "additionalProperties": false,
        "description": "Local LSNs in (fork_lsn, to_lsn]. Verification stays at fork_lsn before replay or when isolated replay alone skips any root.",
        "properties": {
          "fork_lsn": {
            "$ref": "#/components/schemas/DiffCount"
          },
          "shard": {
            "$ref": "#/components/schemas/DiffCount"
          },
          "to_lsn": {
            "$ref": "#/components/schemas/DiffCount"
          },
          "verified_through_lsn": {
            "$ref": "#/components/schemas/DiffCount"
          }
        },
        "required": [
          "shard",
          "fork_lsn",
          "to_lsn",
          "verified_through_lsn"
        ],
        "type": "object"
      },
      "minItems": 1,
      "type": "array"
    }
  },
  "required": [
    "start_shortened",
    "end_shortened",
    "windows"
  ],
  "type": "object"
}
```

### DiffCodeEntry

```json
{
  "additionalProperties": false,
  "properties": {
    "code_hash": {
      "description": "The component's hash, shortened: `b3:<12 hex>`.",
      "pattern": "^b3:[0-9a-f]+$",
      "type": "string"
    },
    "kind": {
      "description": "The actor kind.",
      "type": "string"
    },
    "schema_version": {
      "$ref": "#/components/schemas/DiffCount"
    }
  },
  "required": [
    "kind",
    "code_hash",
    "schema_version"
  ],
  "type": "object"
}
```

### DiffCount

```json
{
  "minimum": 0,
  "type": "integer"
}
```

### DiffCumulative

```json
{
  "additionalProperties": false,
  "description": "Differences only continuous replay shows: actors whose final state differs although no single isolated tree explains it, or whose drift grows.",
  "properties": {
    "actors_changed": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "items": {
      "items": {
        "$ref": "#/components/schemas/DiffActorState"
      },
      "maxItems": 200,
      "type": "array"
    }
  },
  "required": [
    "actors_changed",
    "items"
  ],
  "type": "object"
}
```

### DiffEffectItem

```json
{
  "additionalProperties": false,
  "properties": {
    "change": {
      "enum": [
        "added",
        "removed",
        "changed"
      ]
    },
    "fields": {
      "description": "The parts that differ. Credential headers read `[redacted]` for every caller; a secret handle still shows its name and version hash with `pii:read`, never its value. When the request was recorded under a subject, its url, other header and body values appear as `{redacted, subject, hash}` (see DiffValue), like state values. Without `pii:read`, a url's user info, query and fragment each read `[redacted]` (`https://[redacted]@host/path?[redacted]`), and so does a body without a subject.",
      "items": {
        "additionalProperties": false,
        "properties": {
          "field": {
            "description": "`url`, `method`, `header:<name>` or `body`.",
            "type": "string"
          },
          "fork": {
            "$ref": "#/components/schemas/DiffValue"
          },
          "prod": {
            "$ref": "#/components/schemas/DiffValue"
          }
        },
        "required": [
          "field",
          "prod",
          "fork"
        ],
        "type": "object"
      },
      "type": "array"
    },
    "grounding": {
      "description": "How the fork's effect was answered (`forked`: a copy of a foreign actor, M14).",
      "enum": [
        "exact",
        "approximate",
        "synthetic",
        "live",
        "forked"
      ]
    },
    "host": {
      "type": "string"
    },
    "kind": {
      "type": "string"
    },
    "method": {
      "type": "string"
    },
    "route": {
      "type": "string"
    },
    "simulator": {
      "description": "The simulator of a synthetic answer (M12); absent for other groundings.",
      "enum": [
        "stub",
        "contract",
        "neighbor",
        "model",
        "fail-closed",
        "placeholder"
      ]
    },
    "turn_fork": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/DiffTurnId"
        },
        {
          "type": "null"
        }
      ]
    },
    "turn_prod": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/DiffTurnId"
        },
        {
          "type": "null"
        }
      ]
    }
  },
  "required": [
    "change",
    "kind",
    "method",
    "host",
    "route",
    "grounding",
    "turn_prod",
    "turn_fork",
    "fields"
  ],
  "type": "object"
}
```

### DiffEffects

```json
{
  "additionalProperties": false,
  "description": "External effects that differ.",
  "properties": {
    "added": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "changed": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "items": {
      "description": "Sorted by kind, host, route, then turn; at most 200.",
      "items": {
        "$ref": "#/components/schemas/DiffEffectItem"
      },
      "maxItems": 200,
      "type": "array"
    },
    "removed": {
      "$ref": "#/components/schemas/DiffCount"
    }
  },
  "required": [
    "added",
    "removed",
    "changed",
    "items"
  ],
  "type": "object"
}
```

### DiffErrorItem

```json
{
  "additionalProperties": false,
  "properties": {
    "error_code": {
      "type": "string"
    },
    "input": {
      "description": "The turn's input, as in `causes`.",
      "type": "string"
    },
    "kind": {
      "enum": [
        "introduced",
        "fixed",
        "new_orphan",
        "outcome_unknown"
      ]
    },
    "message": {
      "type": "string"
    },
    "turn_fork": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/DiffTurnId"
        },
        {
          "type": "null"
        }
      ]
    },
    "turn_prod": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/DiffTurnId"
        },
        {
          "type": "null"
        }
      ]
    }
  },
  "required": [
    "kind",
    "error_code",
    "message",
    "turn_prod",
    "turn_fork",
    "input"
  ],
  "type": "object"
}
```

### DiffErrors

```json
{
  "additionalProperties": false,
  "properties": {
    "fixed": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Turns that committed in the fork but failed in production."
    },
    "introduced": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Fork turns that fail where production committed, and new turns that fail."
    },
    "items": {
      "description": "At most 20 per kind.",
      "items": {
        "$ref": "#/components/schemas/DiffErrorItem"
      },
      "maxItems": 80,
      "type": "array"
    },
    "new_orphans": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Orphaned calls the fork created and production did not."
    },
    "outcome_unknown": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Fork effects matched to a production effect whose outcome was unknown."
    }
  },
  "required": [
    "introduced",
    "fixed",
    "new_orphans",
    "outcome_unknown",
    "items"
  ],
  "type": "object"
}
```

### DiffFrameChange

```json
{
  "additionalProperties": false,
  "properties": {
    "change": {
      "enum": [
        "added",
        "removed",
        "changed"
      ]
    },
    "code": {
      "additionalProperties": false,
      "description": "A close's code on each side, when they differ. Absent otherwise.",
      "properties": {
        "fork": {
          "minimum": 0,
          "type": [
            "integer",
            "null"
          ]
        },
        "prod": {
          "minimum": 0,
          "type": [
            "integer",
            "null"
          ]
        }
      },
      "required": [
        "prod",
        "fork"
      ],
      "type": "object"
    },
    "connections": {
      "description": "The first 5 of them, live ones first.",
      "items": {
        "pattern": "^c-[0-9a-f]{32}$",
        "type": "string"
      },
      "maxItems": 5,
      "type": "array"
    },
    "data": {
      "description": "The frame's data, or a close's reason: JSON Pointer operations when both sides are JSON (`ignore_json_paths` applies), otherwise one operation at `\"\"` with each side's value. A value with a subject is redacted, as everywhere in the diff.",
      "items": {
        "$ref": "#/components/schemas/DiffBodyOp"
      },
      "type": "array"
    },
    "event": {
      "anyOf": [
        {
          "additionalProperties": false,
          "properties": {
            "fork": {
              "anyOf": [
                {
                  "additionalProperties": false,
                  "properties": {
                    "event": {
                      "type": "string"
                    },
                    "id": {
                      "type": "string"
                    }
                  },
                  "required": [
                    "event",
                    "id"
                  ],
                  "type": "object"
                },
                {
                  "type": "null"
                }
              ]
            },
            "prod": {
              "anyOf": [
                {
                  "additionalProperties": false,
                  "properties": {
                    "event": {
                      "type": "string"
                    },
                    "id": {
                      "type": "string"
                    }
                  },
                  "required": [
                    "event",
                    "id"
                  ],
                  "type": "object"
                },
                {
                  "type": "null"
                }
              ]
            }
          },
          "required": [
            "prod",
            "fork"
          ],
          "type": "object"
        },
        {
          "type": "null"
        }
      ],
      "description": "The SSE `event:` and `id:` fields of an event frame on each side (null for any other operation), when they differ; null otherwise."
    },
    "index": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "The operation's position in the root input's tree: its turns in causal order, and in each turn the frames it sent with `send-now`, then its buffered sends, broadcasts and closes in call order. Seqs are never compared."
    },
    "kind": {
      "additionalProperties": false,
      "description": "`text`, `binary`, `event` or `close` on each side; null when that side has no operation at this position.",
      "properties": {
        "fork": {
          "enum": [
            "text",
            "binary",
            "event",
            "close",
            "unspecified",
            null
          ]
        },
        "prod": {
          "enum": [
            "text",
            "binary",
            "event",
            "close",
            "unspecified",
            null
          ]
        }
      },
      "required": [
        "prod",
        "fork"
      ],
      "type": "object"
    },
    "send_now": {
      "additionalProperties": false,
      "description": "Whether each side's frame went out with `send-now`. Absent when neither did.",
      "properties": {
        "fork": {
          "type": "boolean"
        },
        "prod": {
          "type": "boolean"
        }
      },
      "required": [
        "prod",
        "fork"
      ],
      "type": "object"
    },
    "targets": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "How many connections the operation names, live or not (production's, else the fork's)."
    }
  },
  "required": [
    "index",
    "change",
    "targets",
    "connections",
    "kind",
    "event",
    "data"
  ],
  "type": "object"
}
```

### DiffFrameItem

```json
{
  "additionalProperties": false,
  "properties": {
    "frames": {
      "description": "The changed operations, at most 20.",
      "items": {
        "$ref": "#/components/schemas/DiffFrameChange"
      },
      "maxItems": 20,
      "type": "array"
    },
    "input": {
      "description": "The root input's label, such as `connection frame WEBSOCKET /chat/{key}/ws` or `POST /chat/{key}/say`: never a connection id, a path or data.",
      "type": "string"
    },
    "open": {
      "anyOf": [
        {
          "additionalProperties": false,
          "properties": {
            "fork": {
              "type": "string"
            },
            "prod": {
              "type": "string"
            }
          },
          "required": [
            "prod",
            "fork"
          ],
          "type": "object"
        },
        {
          "type": "null"
        }
      ],
      "description": "An open input's answer on each side when it changed: `accept`, `refuse <status>` (the refusal's HTTP status), or `fail <error code>` when the open turn did not commit. Null otherwise."
    },
    "root_lsn": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "root_shard": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "The shard of root_lsn in a whole-cluster replay."
    },
    "turn_fork": {
      "$ref": "#/components/schemas/DiffTurnId"
    },
    "turn_prod": {
      "$ref": "#/components/schemas/DiffTurnId"
    }
  },
  "required": [
    "root_lsn",
    "input",
    "turn_prod",
    "turn_fork",
    "open",
    "frames"
  ],
  "type": "object"
}
```

### DiffFrames

```json
{
  "additionalProperties": false,
  "description": "Long-lived connections in the replay (M24 §7.5): built like `responses`, from isolated replay (from continuous replay when it runs alone).",
  "properties": {
    "changed": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Replayed root inputs whose outgoing operations or open answer differ: the inputs of `items`."
    },
    "inputs": {
      "additionalProperties": false,
      "description": "The connection root inputs of the window, by event.",
      "properties": {
        "close": {
          "$ref": "#/components/schemas/DiffCount"
        },
        "frame": {
          "$ref": "#/components/schemas/DiffCount"
        },
        "open": {
          "$ref": "#/components/schemas/DiffCount"
        }
      },
      "required": [
        "open",
        "frame",
        "close"
      ],
      "type": "object"
    },
    "items": {
      "description": "The changed inputs, in root LSN order, at most 200.",
      "items": {
        "$ref": "#/components/schemas/DiffFrameItem"
      },
      "maxItems": 200,
      "type": "array"
    },
    "send_now": {
      "additionalProperties": false,
      "description": "The fork's `connection.send-now` answers (M24 §7.3): from the recording (exact or approximate), or by the connection model (synthetic, simulator `connection`). Neither counts in `grounding` or `summary.confidence`.",
      "properties": {
        "modeled": {
          "$ref": "#/components/schemas/DiffCount"
        },
        "recorded": {
          "$ref": "#/components/schemas/DiffCount"
        }
      },
      "required": [
        "recorded",
        "modeled"
      ],
      "type": "object"
    },
    "sent": {
      "additionalProperties": false,
      "description": "Outgoing frame targets: every live target of a send or broadcast, and every `send-now` answered `ok`.",
      "properties": {
        "fork": {
          "$ref": "#/components/schemas/DiffCount"
        },
        "prod": {
          "$ref": "#/components/schemas/DiffCount"
        }
      },
      "required": [
        "prod",
        "fork"
      ],
      "type": "object"
    },
    "skipped": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Continuous replay: frame and close inputs that were not run because the fork's actor never accepted their connection (the fork refused the open production accepted). Their production turns are missing in the fork."
    },
    "unchanged": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Replayed root inputs (connection inputs, and any input whose tree sent frames) whose outgoing operations and open answer are identical."
    }
  },
  "required": [
    "inputs",
    "unchanged",
    "changed",
    "skipped",
    "sent",
    "send_now",
    "items"
  ],
  "type": "object"
}
```

### DiffGroundingRow

```json
{
  "additionalProperties": false,
  "description": "How the fork's effects to one target were answered. For crypto and secret reveals `method` and `route` are empty and `host` is the secret's name.",
  "properties": {
    "approximate": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "confidence": {
      "$ref": "#/components/schemas/DiffRatio",
      "description": "exact / (exact + approximate + synthetic + live + forked) of this target; 1.0 without effects."
    },
    "exact": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "forked": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Answers of a fork's copy of the foreign actor (M14)."
    },
    "host": {
      "type": "string"
    },
    "kind": {
      "description": "The effect kind: `http.fetch`, `foreign.http`, ...",
      "type": "string"
    },
    "live": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "method": {
      "type": "string"
    },
    "route": {
      "description": "The path with ids replaced by `{}`.",
      "type": "string"
    },
    "synthetic": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "synthetic_by": {
      "$ref": "#/components/schemas/DiffSyntheticBy"
    }
  },
  "required": [
    "kind",
    "method",
    "host",
    "route",
    "exact",
    "approximate",
    "synthetic",
    "live",
    "confidence"
  ],
  "type": "object"
}
```

### DiffIrreversible

```json
{
  "additionalProperties": false,
  "description": "A rollback via replay only (M13): main's external effects since the rolled-back deployment that the old code would not have made the same way (no exact match in the fork). The rebased state does not account for them.",
  "properties": {
    "count": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "items": {
      "description": "At most 200, in log order.",
      "items": {
        "additionalProperties": false,
        "properties": {
          "delivery": {
            "description": "`replay-safe`, `idempotency-keyed` or `unsafe`.",
            "type": "string"
          },
          "host": {
            "type": "string"
          },
          "idempotency_key": {
            "type": "string"
          },
          "kind": {
            "type": "string"
          },
          "method": {
            "type": "string"
          },
          "route": {
            "type": "string"
          },
          "status": {
            "description": "`ok`, `outcome_unknown`, `network`, `timeout`, ...",
            "type": "string"
          },
          "turn_prod": {
            "$ref": "#/components/schemas/DiffTurnId"
          }
        },
        "required": [
          "turn_prod",
          "kind",
          "method",
          "host",
          "route",
          "status",
          "delivery"
        ],
        "type": "object"
      },
      "type": "array"
    }
  },
  "required": [
    "count",
    "items"
  ],
  "type": "object"
}
```

### DiffKeyChange

```json
{
  "additionalProperties": false,
  "properties": {
    "fork": {
      "$ref": "#/components/schemas/DiffValue"
    },
    "key": {
      "type": "string"
    },
    "op": {
      "description": "What the fork did to the key; `unchanged-missing` when it did not write a key that production wrote.",
      "enum": [
        "set",
        "delete",
        "unchanged-missing"
      ]
    },
    "prod": {
      "$ref": "#/components/schemas/DiffValue"
    }
  },
  "required": [
    "key",
    "op",
    "prod",
    "fork"
  ],
  "type": "object"
}
```

### DiffKind

```json
{
  "additionalProperties": false,
  "description": "One actor kind's share of the diff: the counts of `summary`, `responses`, `effects`, `state` and `errors` over that kind's turns and actors.",
  "properties": {
    "actors_changed": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Actors of this kind whose state differs, in isolated or continuous replay."
    },
    "code": {
      "description": "The kind's code in the fork against production's at the fork point; `absent` when neither has code for it (only turns that found no deployed kind ran as it).",
      "enum": [
        "changed",
        "unchanged",
        "new",
        "absent"
      ]
    },
    "consequences": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "This kind's other differing turns."
    },
    "divergent_turns": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "This kind's turns that behave differently, both modes counted once by causal key. The kinds' counts add up to `summary.divergent_turns`."
    },
    "effects": {
      "additionalProperties": false,
      "description": "External effect differences of this kind's turns.",
      "properties": {
        "added": {
          "$ref": "#/components/schemas/DiffCount"
        },
        "changed": {
          "$ref": "#/components/schemas/DiffCount"
        },
        "removed": {
          "$ref": "#/components/schemas/DiffCount"
        }
      },
      "required": [
        "added",
        "removed",
        "changed"
      ],
      "type": "object"
    },
    "errors": {
      "additionalProperties": false,
      "description": "Errors of this kind's turns, as in `errors`.",
      "properties": {
        "fixed": {
          "$ref": "#/components/schemas/DiffCount"
        },
        "introduced": {
          "$ref": "#/components/schemas/DiffCount"
        },
        "new_orphans": {
          "$ref": "#/components/schemas/DiffCount"
        },
        "outcome_unknown": {
          "$ref": "#/components/schemas/DiffCount"
        }
      },
      "required": [
        "introduced",
        "fixed",
        "new_orphans",
        "outcome_unknown"
      ],
      "type": "object"
    },
    "frames": {
      "additionalProperties": false,
      "description": "Root inputs of this kind counted in `frames` (M24): connection inputs and inputs that sent frames. Absent for a kind without them.",
      "properties": {
        "changed": {
          "$ref": "#/components/schemas/DiffCount"
        },
        "unchanged": {
          "$ref": "#/components/schemas/DiffCount"
        }
      },
      "required": [
        "unchanged",
        "changed"
      ],
      "type": "object"
    },
    "kind": {
      "description": "The actor kind.",
      "type": "string"
    },
    "origins": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "This kind's differing turns whose input is the same as production's."
    },
    "responses": {
      "additionalProperties": false,
      "description": "HTTP root inputs served by this kind.",
      "properties": {
        "changed": {
          "$ref": "#/components/schemas/DiffCount"
        },
        "unchanged": {
          "$ref": "#/components/schemas/DiffCount"
        }
      },
      "required": [
        "unchanged",
        "changed"
      ],
      "type": "object"
    },
    "root_inputs": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Root inputs of the window addressed to an actor of this kind."
    },
    "turns_fork": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Fork turns of this kind in the replayed trees."
    },
    "turns_prod": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Production turns of this kind in the replayed trees."
    }
  },
  "required": [
    "kind",
    "code",
    "root_inputs",
    "turns_prod",
    "turns_fork",
    "divergent_turns",
    "origins",
    "consequences",
    "responses",
    "effects",
    "actors_changed",
    "errors"
  ],
  "type": "object"
}
```

### DiffOptions

```json
{
  "additionalProperties": false,
  "description": "The replay options the diff was made with.",
  "properties": {
    "foreign": {
      "description": "The fork's foreign actors with fork_mode sandbox (M14): the checkpoint a copy started from, or why the actor stayed recorded.",
      "items": {
        "additionalProperties": false,
        "properties": {
          "checkpoint_lsn": {
            "$ref": "#/components/schemas/DiffCount"
          },
          "mode": {
            "enum": [
              "sandbox",
              "recorded"
            ]
          },
          "name": {
            "type": "string"
          },
          "replayed_calls": {
            "$ref": "#/components/schemas/DiffCount"
          },
          "why": {
            "type": "string"
          }
        },
        "required": [
          "name",
          "mode",
          "replayed_calls"
        ],
        "type": "object"
      },
      "type": "array"
    },
    "fuel_threshold": {
      "description": "A fuel change below this share is not a change.",
      "minimum": 0,
      "type": "number"
    },
    "ignore_headers": {
      "description": "Response and effect headers left out of the comparison.",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "ignore_json_paths": {
      "description": "Parts of JSON bodies left out of the comparison, as JSONPath (`$.a.b[*].c`).",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "live_allowlist": {
      "description": "The `[fork] live_allowlist` hosts in force: a GET without a recording to one of them went out live.",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "mode": {
      "description": "Isolated replay (each root input on production's state at its LSN), continuous replay (the fork's state evolves), or both.",
      "enum": [
        "isolated",
        "continuous",
        "both"
      ]
    },
    "no_pii": {
      "description": "A fork without access to personal data: it ran on pseudonyms (M8).",
      "type": "boolean"
    },
    "sample": {
      "description": "The share of root inputs replayed in isolated mode, in (0, 1].",
      "exclusiveMinimum": 0,
      "maximum": 1,
      "type": "number"
    },
    "simulator_overrides": {
      "description": "Per-target simulator configuration the replay request carried, replacing main's for this fork (the fields of `PUT /v1/simulators/{target}`). Absent when there are none.",
      "items": {
        "$ref": "#/components/schemas/DiffSimulatorOverride"
      },
      "type": "array"
    },
    "simulators": {
      "description": "The simulator configuration the replay used, per target (M12): main's as of the fork point (I5), with the request's overrides. Absent when no target has one.",
      "items": {
        "$ref": "#/components/schemas/DiffSimulatorOption"
      },
      "type": "array"
    },
    "stubs": {
      "description": "Canned answers for effects without a recording, tried in order (synthetic grounding).",
      "items": {
        "$ref": "#/components/schemas/DiffStubRule"
      },
      "type": "array"
    }
  },
  "required": [
    "mode",
    "sample",
    "ignore_headers",
    "ignore_json_paths",
    "fuel_threshold",
    "stubs",
    "live_allowlist",
    "no_pii"
  ],
  "type": "object"
}
```

### DiffPercentiles

```json
{
  "additionalProperties": false,
  "properties": {
    "p50": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "p95": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "p99": {
      "$ref": "#/components/schemas/DiffCount"
    }
  },
  "required": [
    "p50",
    "p95",
    "p99"
  ],
  "type": "object"
}
```

### DiffPreviewInput

```json
{
  "additionalProperties": false,
  "description": "A request a preview fork took (M11): its root turn, the method and route pattern (never the path), the HTTP status of its answer (null when it answered with a reply or not at all) and its outcome.",
  "properties": {
    "method": {
      "type": "string"
    },
    "outcome": {
      "description": "committed, rejected, failed, trap, fuel_exhausted, memory_limit, effect_outcome_unknown or unspecified.",
      "type": "string"
    },
    "route": {
      "type": "string"
    },
    "status": {
      "type": [
        "integer",
        "null"
      ]
    },
    "turn": {
      "$ref": "#/components/schemas/DiffTurnId"
    }
  },
  "required": [
    "turn",
    "method",
    "route",
    "status",
    "outcome"
  ],
  "type": "object"
}
```

### DiffProdForkPercentiles

```json
{
  "additionalProperties": false,
  "properties": {
    "fork": {
      "$ref": "#/components/schemas/DiffPercentiles"
    },
    "prod": {
      "$ref": "#/components/schemas/DiffPercentiles"
    }
  },
  "required": [
    "prod",
    "fork"
  ],
  "type": "object"
}
```

### DiffRatio

```json
{
  "description": "A share from 0 to 1, with at most 6 decimals.",
  "maximum": 1,
  "minimum": 0,
  "type": "number"
}
```

### DiffResources

```json
{
  "additionalProperties": false,
  "description": "Fuel and memory of matched turns.",
  "properties": {
    "fuel": {
      "$ref": "#/components/schemas/DiffProdForkPercentiles"
    },
    "fuel_p99_change": {
      "description": "(fork - prod) / prod at p99; 0.0 when prod is 0.",
      "type": "number"
    },
    "memory": {
      "$ref": "#/components/schemas/DiffProdForkPercentiles"
    },
    "memory_p99_change": {
      "description": "(fork - prod) / prod at p99; 0.0 when prod is 0.",
      "type": "number"
    }
  },
  "required": [
    "fuel",
    "memory",
    "fuel_p99_change",
    "memory_p99_change"
  ],
  "type": "object"
}
```

### DiffResponseItem

```json
{
  "additionalProperties": false,
  "properties": {
    "body": {
      "description": "When both bodies are JSON, the operations from production's body to the fork's, by JSON Pointer; otherwise one `replace` at the path `\"\"` with each body as text (or base64). A blob body (M25) is compared by reference and shown as `{\"blob\": \"b3:…\", \"size\": N}`.",
      "items": {
        "$ref": "#/components/schemas/DiffBodyOp"
      },
      "type": "array"
    },
    "headers": {
      "description": "Headers that differ.",
      "items": {
        "additionalProperties": false,
        "properties": {
          "fork": {
            "$ref": "#/components/schemas/DiffValue"
          },
          "name": {
            "type": "string"
          },
          "prod": {
            "$ref": "#/components/schemas/DiffValue"
          }
        },
        "required": [
          "name",
          "prod",
          "fork"
        ],
        "type": "object"
      },
      "type": "array"
    },
    "root_lsn": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "root_shard": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "The shard of root_lsn in a whole-cluster replay."
    },
    "route": {
      "description": "The method and route pattern.",
      "type": "string"
    },
    "status": {
      "additionalProperties": false,
      "properties": {
        "fork": {
          "type": [
            "integer",
            "null"
          ]
        },
        "prod": {
          "type": [
            "integer",
            "null"
          ]
        }
      },
      "required": [
        "prod",
        "fork"
      ],
      "type": "object"
    },
    "turn_fork": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/DiffTurnId"
        },
        {
          "type": "null"
        }
      ],
      "description": "Null when the fork gave no response."
    },
    "turn_prod": {
      "$ref": "#/components/schemas/DiffTurnId"
    }
  },
  "required": [
    "root_lsn",
    "route",
    "turn_prod",
    "turn_fork",
    "status",
    "headers",
    "body"
  ],
  "type": "object"
}
```

### DiffResponses

```json
{
  "additionalProperties": false,
  "description": "HTTP root inputs in isolated replay.",
  "properties": {
    "changed": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "items": {
      "description": "The changed responses in root LSN order, at most 200.",
      "items": {
        "$ref": "#/components/schemas/DiffResponseItem"
      },
      "maxItems": 200,
      "type": "array"
    },
    "unchanged": {
      "$ref": "#/components/schemas/DiffCount"
    }
  },
  "required": [
    "unchanged",
    "changed",
    "items"
  ],
  "type": "object"
}
```

### DiffSampleList

```json
{
  "items": {
    "$ref": "#/components/schemas/DiffTurnId"
  },
  "maxItems": 20,
  "type": "array"
}
```

### DiffSamples

```json
{
  "additionalProperties": false,
  "description": "Fork turns per category, at most 20 each, for `kronik trace`.",
  "properties": {
    "consequences": {
      "$ref": "#/components/schemas/DiffSampleList"
    },
    "effects_changed": {
      "$ref": "#/components/schemas/DiffSampleList"
    },
    "errors_introduced": {
      "$ref": "#/components/schemas/DiffSampleList"
    },
    "frames_changed": {
      "$ref": "#/components/schemas/DiffSampleList",
      "description": "The fork's root turns of the inputs in `frames.items` (M24). Absent when empty."
    },
    "frames_skipped": {
      "$ref": "#/components/schemas/DiffSampleList",
      "description": "The production turns of the inputs counted in `frames.skipped` (M24): the fork has none. Absent when empty."
    },
    "origins": {
      "$ref": "#/components/schemas/DiffSampleList"
    },
    "pii_masked": {
      "$ref": "#/components/schemas/DiffSampleList",
      "description": "Turns counted in `summary.pii_masked`. Absent when empty."
    },
    "preview": {
      "description": "Requests counted in `summary.preview_inputs`, in log order, at most 20. Absent when empty.",
      "items": {
        "$ref": "#/components/schemas/DiffPreviewInput"
      },
      "maxItems": 20,
      "type": "array"
    },
    "responses_changed": {
      "$ref": "#/components/schemas/DiffSampleList"
    },
    "synthetic": {
      "$ref": "#/components/schemas/DiffSampleList"
    }
  },
  "required": [
    "origins",
    "consequences",
    "responses_changed",
    "effects_changed",
    "errors_introduced",
    "synthetic"
  ],
  "type": "object"
}
```

### DiffSimulatorOption

```json
{
  "additionalProperties": false,
  "description": "One target's simulator configuration (a `SimulatorConfig` record).",
  "properties": {
    "contract": {
      "description": "BLAKE3 of the OpenAPI document as stored (`b3:` + hex); absent without a contract.",
      "type": "string"
    },
    "epoch": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "lsn": {
      "$ref": "#/components/schemas/DiffCount"
    },
    "model": {
      "type": "boolean"
    },
    "neighbor": {
      "type": "boolean"
    },
    "request": {
      "const": true,
      "description": "From `simulator_overrides` (epoch and LSN are 0); absent for main's configuration."
    },
    "stubs": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "The number of stub rules."
    },
    "target": {
      "description": "`http:<host>` or `foreign:<name>`.",
      "type": "string"
    }
  },
  "required": [
    "target",
    "epoch",
    "lsn",
    "stubs",
    "neighbor",
    "model"
  ],
  "type": "object"
}
```

### DiffSimulatorOverride

```json
{
  "additionalProperties": false,
  "description": "One target's simulator configuration for this replay only.",
  "properties": {
    "contract": {
      "description": "An OpenAPI 3 document; absent for none.",
      "type": "object"
    },
    "model": {
      "type": "boolean"
    },
    "neighbor": {
      "type": "boolean"
    },
    "stubs": {
      "items": {
        "$ref": "#/components/schemas/DiffStubRule"
      },
      "type": "array"
    },
    "target": {
      "description": "`http:<host>` or `foreign:<name>`.",
      "type": "string"
    }
  },
  "required": [
    "target",
    "stubs",
    "neighbor",
    "model"
  ],
  "type": "object"
}
```

### DiffSqlChange

```json
{
  "additionalProperties": false,
  "description": "A row change. The values of a subject's row (a changeset with a subject, or a `_subject` column in the final state) appear as `[redacted:s:<12 hex>:k:<16 hex>]` (see DiffValue).",
  "properties": {
    "fork": {
      "$ref": "#/components/schemas/DiffValue"
    },
    "op": {
      "enum": [
        "insert",
        "update",
        "delete"
      ]
    },
    "pk": {
      "description": "The primary key's values.",
      "type": "array"
    },
    "prod": {
      "$ref": "#/components/schemas/DiffValue"
    },
    "table": {
      "type": "string"
    }
  },
  "required": [
    "table",
    "op",
    "pk",
    "prod",
    "fork"
  ],
  "type": "object"
}
```

### DiffState

```json
{
  "additionalProperties": false,
  "properties": {
    "continuous": {
      "description": "Each actor's final state that differs: the fork's store against production at `to_lsn`.",
      "items": {
        "$ref": "#/components/schemas/DiffActorState"
      },
      "type": "array"
    },
    "isolated": {
      "description": "The writes of each root input's tree that differ, at most 200 entries.",
      "items": {
        "additionalProperties": false,
        "properties": {
          "actor": {
            "description": "`<kind>/<key>`.",
            "type": "string"
          },
          "blobs": {
            "description": "Committed net hold operations that differ, by turn in this root input's tree.",
            "items": {
              "$ref": "#/components/schemas/DiffBlobChange",
              "properties": {
                "op": {
                  "enum": [
                    "retain",
                    "release"
                  ]
                }
              }
            },
            "maxItems": 200,
            "type": "array"
          },
          "keys": {
            "items": {
              "$ref": "#/components/schemas/DiffKeyChange"
            },
            "maxItems": 200,
            "type": "array"
          },
          "root_lsn": {
            "$ref": "#/components/schemas/DiffCount"
          },
          "root_shard": {
            "$ref": "#/components/schemas/DiffCount",
            "description": "The shard of root_lsn in a whole-cluster replay."
          },
          "sql": {
            "items": {
              "$ref": "#/components/schemas/DiffSqlChange"
            },
            "maxItems": 200,
            "type": "array"
          }
        },
        "required": [
          "root_lsn",
          "actor",
          "keys",
          "sql"
        ],
        "type": "object"
      },
      "maxItems": 200,
      "type": "array"
    }
  },
  "required": [
    "isolated",
    "continuous"
  ],
  "type": "object"
}
```

### DiffStubRule

```json
{
  "additionalProperties": false,
  "description": "Requests whose method (when given) and URL prefix match get this response, or this error.",
  "properties": {
    "body": {
      "description": "The response body as text.",
      "type": "string"
    },
    "error": {
      "description": "Instead of a response.",
      "enum": [
        "network",
        "timeout",
        "too-large",
        "denied"
      ]
    },
    "headers": {
      "description": "`[name, value]` pairs.",
      "items": {
        "items": false,
        "minItems": 2,
        "prefixItems": [
          {
            "type": "string"
          },
          {
            "type": "string"
          }
        ],
        "type": "array"
      },
      "type": "array"
    },
    "method": {
      "description": "GET, POST, ...; any method when absent.",
      "type": "string"
    },
    "status": {
      "maximum": 999,
      "minimum": 100,
      "type": "integer"
    },
    "url_prefix": {
      "type": "string"
    }
  },
  "required": [
    "url_prefix",
    "status",
    "headers",
    "body"
  ],
  "type": "object"
}
```

### DiffSummary

```json
{
  "additionalProperties": false,
  "description": "A behavior diff in numbers (kronik.diff/v1 `summary`).",
  "properties": {
    "approximate": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Fork effects answered by a similar recording (same target, different request)."
    },
    "changed": {
      "description": "Any difference in the diff that a replay verified: not a difference of a turn that read a pseudonym or met erased data, nor of a production turn missing below one, which cannot be verified as a change (S-16, ADR 0109). The policy floor still reads `pii_masked + pii_unverified` (ADR 0031).",
      "type": "boolean"
    },
    "confidence": {
      "$ref": "#/components/schemas/DiffRatio",
      "description": "exact / (exact + approximate + synthetic + live + forked); 1.0 without effects."
    },
    "consequences": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Every other difference in the same causal trees."
    },
    "divergent_turns": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Turns that behave differently, both modes counted once by causal key."
    },
    "exact": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Fork effects answered by an identical recording."
    },
    "forked": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Answers of the fork's copies of foreign actors (M14)."
    },
    "frames_changed": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "`frames.changed` (M24). Absent when 0."
    },
    "inter_shard_messages_changed": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Whole-cluster replay only: changed, added or removed cross-shard sends in the compared trees, by sender turn and operation ordinal."
    },
    "live": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Allowlisted GETs that went out live from the fork."
    },
    "origins": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Differing turns with the same input as production. A whole-cluster replay treats a changed callee reply as input to its caller."
    },
    "pii_masked": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Differing turns that read pseudonyms instead of personal data (a fork without personal data) or met erased data, and production turns missing below them. They are not verified: not counted as divergent, errors or causes (M8, ADR 0109), and the policy needs at least an approval while pii_masked + pii_unverified is above 0 (pii-masked-needs-approval, ADR 0031). Always written (0 when none); diffs written before v0.1 lack it when 0."
    },
    "pii_unverified": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "In a fork without personal data: turns of a kind whose code changed that read pseudonyms and came out identical to production. They did not run on the real values either, so they count for the approval floor (ADR 0031). 0 in identity replays. Always written; diffs written before v0.1 lack it."
    },
    "preview_inputs": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "In a preview fork (M11): the requests it took at its URL, root inputs of their own. They and their turns are never compared with production: not in `turns_fork`, divergence, effects, grounding or errors; their state changes are in `state.continuous`. Absent when 0."
    },
    "replayed": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Root inputs replayed in isolated mode."
    },
    "root_inputs": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Root inputs in the window."
    },
    "sample": {
      "$ref": "#/components/schemas/DiffRatio",
      "description": "replayed / root_inputs; 1.0 for an empty window."
    },
    "synthetic": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Fork effects with no recording: a simulator answered (stub, contract, neighbor, model), or the effect failed closed."
    },
    "synthetic_by": {
      "$ref": "#/components/schemas/DiffSyntheticBy"
    },
    "turns_fork": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Fork turns of the replayed trees."
    },
    "turns_prod": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Production turns of the replayed trees."
    },
    "unverifiable": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "Turns that met erased data, differing or not, each causal key once (S-16, ADR 0109): their recorded input or a state value they read was erased, or erased data shaped what they ran on (a message, call or timer of such a turn that production did not send the same way, state such a turn or a production turn missing below one left different, an actor database lacking an erased subject's rows that production still had, an unverifiable callee); and production turns missing below such a turn. The replay served their effects from the recording, so their behaviour was not verified and their differences are not changes. Every other difference still counts; a real divergence next to an unverifiable turn keeps `changed` true. Always written (0 when none); diffs and upgrade reports written before v0.5.0 lack it when 0."
    },
    "verified_through_lsn": {
      "$ref": "#/components/schemas/DiffCount",
      "description": "The last main LSN whose root inputs ran through the fork's code. For whole-cluster replay this is shard 0; see base.cluster.windows for every shard."
    }
  },
  "required": [
    "root_inputs",
    "replayed",
    "sample",
    "turns_prod",
    "turns_fork",
    "divergent_turns",
    "origins",
    "consequences",
    "exact",
    "approximate",
    "synthetic",
    "live",
    "confidence",
    "verified_through_lsn",
    "changed"
  ],
  "type": "object"
}
```

### DiffSyntheticBy

```json
{
  "additionalProperties": {
    "$ref": "#/components/schemas/DiffCount"
  },
  "description": "Synthetic answers per simulator (M12); absent when there are none.",
  "propertyNames": {
    "enum": [
      "stub",
      "contract",
      "neighbor",
      "model",
      "fail-closed",
      "placeholder"
    ]
  },
  "type": "object"
}
```

### DiffTurnId

```json
{
  "description": "A turn: `main:<lsn>` in production; in the fork `<fork>:<lsn>` (continuous) or `<fork>:r<root_lsn>.<n>` (isolated). Whole-cluster diffs use `<branch>:<shard>:<lsn>` or `<fork>:<shard>:r<root_shard>-<root_lsn>.<n>`.",
  "pattern": "^[^:]+:((r[0-9]+\\.)?|[0-9]+:(r[0-9]+-[0-9]+\\.)?)[0-9]+$",
  "type": "string"
}
```

### DiffValue

```json
{
  "description": "A value on one side: a state value, a header, a body or part of one, an SQL row; null when that side has none. A blob body (M25) is `{\"blob\": \"b3:…\", \"size\": N}`: its identity and size, never its bytes or its subject. A value with a subject is never shown, nor is the subject id: a state value, body or header value is `{\"redacted\": true, \"subject\": \"s:<12 hex>\", \"hash\": \"k:<16 hex>\"}`, a value in an SQL row `\"[redacted:s:<12 hex>:k:<16 hex>]\"`. `s:` is a keyed hash of the subject id (equal subjects give equal ones), `k:` a keyed hash of the subject and the value; both are `-` when the diff was built without the master key (`kronik upgrade check`). In a `--no-pii` fork, what a turn that used SQL produced is redacted under the subject `[sql]`, shown as is. Credential header values read `\"[redacted]\"` for every caller (a header's list of values keeps its length). Without `pii:read`, a response's, frame's or effect's plain body value also reads `\"[redacted]\"`."
}
```

### DoctorWarning

```json
{
  "description": "A warning of `kronik doctor`, as `serve --init` saw it.",
  "properties": {
    "check": {
      "description": "The check: `delegate`, `sandbox`, `caps`, ...",
      "type": "string"
    },
    "hint": {
      "type": [
        "string",
        "null"
      ]
    },
    "message": {
      "type": "string"
    }
  },
  "required": [
    "check",
    "message"
  ],
  "type": "object"
}
```

### DrainOutput

```json
{
  "description": "`kronik node drain`'s `--json` output.",
  "properties": {
    "cluster_id": {
      "type": "string"
    },
    "drained": {
      "description": "Whether the command leaves the member drained: `false` with `--end`. Of\na dry run, whether it would.",
      "type": "boolean"
    },
    "dry_run": {
      "description": "Whether this was a dry run, which wrote nothing.",
      "type": "boolean"
    },
    "led_shards": {
      "description": "The shards the member led when the command began. A drain that has\nsucceeded has moved them all.",
      "items": {
        "format": "uint64",
        "minimum": 0,
        "type": "integer"
      },
      "type": "array"
    },
    "member_id": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "dry_run",
    "cluster_id",
    "member_id",
    "drained",
    "led_shards"
  ],
  "type": "object"
}
```

### EffectSecret

```json
{
  "description": "A secret version an effect used (M23): what the effect's recorded request\nholds of the secret. A secret is a handle: the log and this view know its\nname, its version and a keyed hash of the version, never the value (I8).",
  "properties": {
    "name": {
      "description": "The secret's name, such as `stripe-key`.",
      "type": "string"
    },
    "version": {
      "description": "The version the name resolved to when the effect ran: 1, 2, ... per\nname. At most 2^53 - 1, so exact in a JSON number.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "version_hash": {
      "description": "The first 8 hex characters of the version's keyed hash (`kronik\nsecret list` shows all 32): enough to tell versions apart and to find\nthe row in `kronik secret history`.",
      "type": "string"
    }
  },
  "required": [
    "name",
    "version",
    "version_hash"
  ],
  "type": "object"
}
```

### EffectSummary

```json
{
  "properties": {
    "delivery": {
      "type": [
        "string",
        "null"
      ]
    },
    "error": {
      "type": [
        "string",
        "null"
      ]
    },
    "grounding": {
      "description": "Fork turns only: how the effect was answered, `exact`,\n`approximate`, `synthetic` or `forked` (a copy of a foreign actor,\nM14). Absent for production and live effects.",
      "type": [
        "string",
        "null"
      ]
    },
    "hint": {
      "description": "For denied effects: the exact command that grants the capability.",
      "type": [
        "string",
        "null"
      ]
    },
    "kind": {
      "type": "string"
    },
    "ordinal": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    },
    "request": {
      "description": "In history, for an HTTP effect: the request's method, host and path,\nsuch as `POST api.example.com/hooks`. Omitted otherwise, and when the\nrequest is sealed for a data subject.",
      "type": [
        "string",
        "null"
      ]
    },
    "secrets": {
      "description": "The secret versions the effect used, each once, in the order of first\nuse: the secrets in an HTTP effect's headers, or the one secret of a\n`crypto.*` effect or a `secret.reveal`. A rotation shows as a higher\nversion in a later turn, while earlier turns keep theirs. Never a\nvalue. Omitted when the effect used no secret (a denied one resolved\nnone) and, like `request`, when the request is sealed for a data\nsubject, also after the subject is erased.",
      "items": {
        "$ref": "#/components/schemas/EffectSecret"
      },
      "type": "array"
    },
    "simulator": {
      "description": "Synthetic fork effects only: the simulator that answered (`stub`,\n`contract`, `neighbor`, `model`, `fail-closed`, `placeholder`; M12). Absent for a\nfork turn recorded before M12.",
      "type": [
        "string",
        "null"
      ]
    },
    "status": {
      "description": "ok, denied, network, timeout, too_large, outcome_unknown, not_found,\nrejected, failed, reentrant, closed (M24).",
      "type": "string"
    },
    "target": {
      "type": "string"
    }
  },
  "required": [
    "ordinal",
    "kind",
    "target",
    "status"
  ],
  "type": "object"
}
```

### EnrollmentPhase

```json
{
  "enum": [
    "pending",
    "requested",
    "active",
    "revoked"
  ],
  "type": "string"
}
```

### EnrollmentPlan

```json
{
  "additionalProperties": false,
  "properties": {
    "ca_sha256": {
      "type": "string"
    },
    "controller_url": {
      "type": "string"
    },
    "identity": {
      "$ref": "#/components/schemas/FleetIdentity"
    },
    "scopes": {
      "items": {
        "type": "string"
      },
      "type": "array"
    }
  },
  "required": [
    "controller_url",
    "identity",
    "scopes",
    "ca_sha256"
  ],
  "type": "object"
}
```

### EnrollmentRecord

```json
{
  "additionalProperties": false,
  "properties": {
    "client_cert_der": {
      "items": {
        "format": "uint8",
        "maximum": 255,
        "minimum": 0,
        "type": "integer"
      },
      "type": [
        "array",
        "null"
      ]
    },
    "client_key_sha256": {
      "type": "string"
    },
    "controller_id": {
      "type": [
        "string",
        "null"
      ]
    },
    "csr_der": {
      "items": {
        "format": "uint8",
        "maximum": 255,
        "minimum": 0,
        "type": "integer"
      },
      "type": "array"
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "phase": {
      "$ref": "#/components/schemas/EnrollmentPhase"
    },
    "plan": {
      "$ref": "#/components/schemas/EnrollmentPlan"
    },
    "request_id": {
      "type": "string"
    }
  },
  "required": [
    "plan",
    "request_id",
    "epoch",
    "phase",
    "csr_der",
    "client_key_sha256"
  ],
  "type": "object"
}
```

### ErasureResponse

```json
{
  "description": "The answer to `POST /v1/privacy/erase`.",
  "properties": {
    "blobs": {
      "default": 0,
      "description": "The files of the subject's blobs deleted from this node's stores,\nmain's and the forks' (M26 §9.3); 0 for a dry run.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "complete_after_ms": {
      "default": 0,
      "description": "When shipped keystore backups of this erasure expire\n(`erased_at + privacy.keystore_backup_retention`, §6.7). For a dry\nrun, the would-be time.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "dry_run": {
      "type": "boolean"
    },
    "epoch": {
      "description": "The `Erasure` record's epoch (the would-be one for a dry run).",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "key_version": {
      "description": "The last erased key version (0: the subject had no key); 0 for a dry\nrun.",
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    },
    "lsn": {
      "description": "The record's LSN; `null` for a dry run.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "pending_blob_objects": {
      "default": 0,
      "description": "Its blobs' objects still in the bucket, which the shipper deletes in\nits next round; `privacy status` counts the erasure as pending until\nthen. 0 for a dry run.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "plain_values": {
      "description": "The subject's values still plain in the log until a reseal (§8):\n`off`-mode values and older records' plain ingress keys.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "subject": {
      "type": "string"
    }
  },
  "required": [
    "dry_run",
    "subject",
    "key_version",
    "epoch",
    "plain_values"
  ],
  "type": "object"
}
```

### Error

```json
{
  "description": "The stable error JSON, the same from the API, the CLI's --json and MCP.",
  "properties": {
    "error": {
      "properties": {
        "code": {
          "description": "Stable; `kronik explain <code>` documents it.",
          "enum": [
            "ACTOR_NOT_FOUND",
            "APPROVAL_DIFF_MISMATCH",
            "APPROVAL_REQUIRED",
            "AUDIT_RANGE_GONE",
            "BAD_REQUEST",
            "BLOB_MISSING",
            "BLOB_NOT_FOUND",
            "BLOB_NOT_HELD",
            "BLOB_QUOTA_EXCEEDED",
            "BLOB_STORE_FULL",
            "CAPABILITY_NOT_GRANTED",
            "CERTIFICATE_INVALID",
            "CONNECTION_LIMIT",
            "CONNECTION_NOT_FOUND",
            "DEAD_LETTER_ALREADY_RESENT",
            "DEAD_LETTER_NOT_FOUND",
            "DEPLOYMENT_NOT_FOUND",
            "EFFECT_BYTES_EXCEEDED",
            "EFFECT_OUTCOME_UNKNOWN",
            "ENGINE_UPGRADE_DIVERGED",
            "ENGINE_VERSION_MISMATCH",
            "ERASURE_BLOCKED",
            "EXPORT_NOT_CONFIGURED",
            "FOREIGN_EXISTS",
            "FOREIGN_NOT_FOUND",
            "FOREIGN_UNAVAILABLE",
            "FORK_NOT_FOUND",
            "FUEL_EXHAUSTED",
            "GATEWAY_TIMEOUT",
            "HOST_REDACTION_FAILURE",
            "HTTP_HOST_REFUSED",
            "HTTP_PORT_REFUSED",
            "IDEMPOTENCY_IN_FLIGHT",
            "IDEMPOTENCY_KEY_REUSED",
            "IMAGE_INVALID",
            "IMPORT_NOT_ALLOWED",
            "INTERNAL",
            "KEYSTORE_INCOMPLETE",
            "KEY_HELPER_FAILED",
            "KEY_PROTECTION_UNAVAILABLE",
            "KEY_SOURCE_UNAVAILABLE",
            "KVM_UNAVAILABLE",
            "MASTER_KEY_MISMATCH",
            "MASTER_KEY_MISSING",
            "METHOD_NOT_ALLOWED",
            "NOTHING_TO_PROPOSE",
            "NOT_IMPLEMENTED",
            "NOT_LEADER",
            "PAYLOAD_TOO_LARGE",
            "POLICY_DENIED",
            "PREVIEW_FULL",
            "PREVIEW_LIMIT",
            "PREVIEW_NOT_FOUND",
            "PROPOSAL_NOT_FOUND",
            "PROPOSAL_RUNNING",
            "PROPOSAL_STALE",
            "REASON_REQUIRED",
            "REPLAY_DIVERGED",
            "ROLLBACK_SCHEMA_CHANGED",
            "ROOTLESS_UNAVAILABLE",
            "ROUTE_CONFLICT",
            "ROUTE_NOT_FOUND",
            "RUNC_MISSING",
            "RUNSC_MISSING",
            "SCOPE_MISSING",
            "SECRET_BACKEND_UNKNOWN",
            "SECRET_CLEARTEXT_REFUSED",
            "SECRET_EXTERNAL",
            "SECRET_NOT_FOUND",
            "SECRET_REF_NOT_ALLOWED",
            "SECRET_UNAVAILABLE",
            "SECRET_VERSION_EXHAUSTED",
            "SECRET_VERSION_GONE",
            "STORAGE_CORRUPT",
            "SUBJECT_ERASED",
            "TOKEN_NOT_FOUND",
            "TURN_FAILED",
            "TURN_NOT_FOUND",
            "TURN_TOO_LARGE",
            "UNAUTHENTICATED",
            "UNAVAILABLE",
            "UPLOAD_TOO_SLOW",
            "VERIFY_REQUIRED",
            "WATCH_NOT_FOUND",
            "WEBSOCKET_ORIGIN_REFUSED"
          ],
          "type": "string"
        },
        "docs": {
          "description": "`kronik explain <code>`.",
          "type": "string"
        },
        "hint": {
          "description": "What to do next, often the exact command.",
          "type": "string"
        },
        "message": {
          "type": "string"
        }
      },
      "required": [
        "code",
        "message"
      ],
      "type": "object"
    }
  },
  "required": [
    "error"
  ],
  "type": "object"
}
```

### Event

```json
{
  "additionalProperties": false,
  "properties": {
    "branch": {
      "type": [
        "string",
        "null"
      ]
    },
    "data": {
      "$ref": "#/components/schemas/EventData"
    },
    "id": {
      "type": "string"
    },
    "installation": {
      "type": "string"
    },
    "record_kind": {
      "format": "uint8",
      "maximum": 255,
      "minimum": 0,
      "type": "integer"
    },
    "schema": {
      "type": "string"
    },
    "source": {
      "$ref": "#/components/schemas/SourcePos"
    },
    "subindex": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "schema",
    "id",
    "installation",
    "source",
    "subindex",
    "record_kind",
    "data"
  ],
  "type": "object"
}
```

### EventData

```json
{
  "additionalProperties": false,
  "description": "Free text and identity-bearing audit details stay behind the ordinary record API.",
  "properties": {
    "action": {
      "type": "string"
    },
    "adoption": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/NativeAdoption"
        },
        {
          "type": "null"
        }
      ]
    },
    "at_wall_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "effect": {
      "format": "uint32",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "kind": {
      "type": "string"
    },
    "phase": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/FleetPhase"
        },
        {
          "type": "null"
        }
      ]
    },
    "record_hash": {
      "description": "Sole shared M28 keyed identity, never a legacy plaintext digest.",
      "type": "string"
    },
    "schema": {
      "type": "string"
    }
  },
  "required": [
    "schema",
    "kind",
    "action",
    "at_wall_ms",
    "record_hash"
  ],
  "type": "object"
}
```

### ExportRewindResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "from": {
      "description": "The cursor before the rewind.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "stream": {
      "type": "string"
    },
    "to": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "dry_run",
    "stream",
    "from",
    "to"
  ],
  "type": "object"
}
```

### ExportStatusResponse

```json
{
  "description": "`GET /v1/export`: every export stream of the daemon.",
  "properties": {
    "streams": {
      "items": {
        "$ref": "#/components/schemas/ExportStream"
      },
      "type": "array"
    }
  },
  "required": [
    "streams"
  ],
  "type": "object"
}
```

### ExportStream

```json
{
  "properties": {
    "applied_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "cursor": {
      "description": "The last LSN the sink acknowledged.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "enabled": {
      "type": "boolean"
    },
    "gaps": {
      "description": "Ranges retention deleted before the stream read them, since the\nstart.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "lag": {
      "description": "`applied_lsn - cursor` while enabled, else 0.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "last_error": {
      "description": "The last failure's code (`http_503`, `connect`, `timeout`, ...),\nnever its text.",
      "type": [
        "string",
        "null"
      ]
    },
    "last_success_wall_ms": {
      "description": "Wall-clock milliseconds of the last delivered batch since the start.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "name": {
      "description": "`traces` or `audit`.",
      "type": "string"
    },
    "sink": {
      "description": "The sink's or endpoint's scheme and host only (never a path, query\nor credentials); empty when not configured.",
      "type": "string"
    },
    "stalled_ms": {
      "default": null,
      "description": "While there is lag: milliseconds since the last delivered batch, or\nsince the stream started without one. `kronik doctor` warns on it.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    }
  },
  "required": [
    "name",
    "enabled",
    "sink",
    "cursor",
    "applied_lsn",
    "lag",
    "gaps"
  ],
  "type": "object"
}
```

### FleetIdentity

```json
{
  "additionalProperties": false,
  "properties": {
    "cluster": {
      "type": [
        "string",
        "null"
      ]
    },
    "installation": {
      "type": "string"
    },
    "node": {
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "installation"
  ],
  "type": "object"
}
```

### FleetPhase

```json
{
  "enum": [
    "pending",
    "requested",
    "active",
    "revoked"
  ],
  "type": "string"
}
```

### FleetStatus

```json
{
  "properties": {
    "admission_error": {
      "description": "The error that withholds admission from an `active` enrollment:\n`UNAVAILABLE` when its restart credential is lost, `BAD_REQUEST` when\nthe configured plan is not the enrolled one. `null` otherwise,\nincluding for a state that is not `active`.",
      "type": [
        "string",
        "null"
      ]
    },
    "admitting": {
      "description": "Current local admission for reads; publication-time admission for mutation ACKs.",
      "type": "boolean"
    },
    "configured": {
      "type": "boolean"
    },
    "dry_run": {
      "type": "boolean"
    },
    "plan": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/EnrollmentPlan"
        },
        {
          "type": "null"
        }
      ]
    },
    "recovery_hint": {
      "description": "What restores admission for `admission_error`.",
      "type": [
        "string",
        "null"
      ]
    },
    "state": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/EnrollmentRecord"
        },
        {
          "type": "null"
        }
      ]
    }
  },
  "required": [
    "configured",
    "dry_run",
    "admitting"
  ],
  "type": "object"
}
```

### ForeignAddResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "foreign": {
      "$ref": "#/components/schemas/ForeignView"
    },
    "warnings": {
      "items": {
        "type": "string"
      },
      "type": "array"
    }
  },
  "required": [
    "dry_run",
    "foreign",
    "warnings"
  ],
  "type": "object"
}
```

### ForeignListResponse

```json
{
  "properties": {
    "foreign": {
      "items": {
        "$ref": "#/components/schemas/ForeignView"
      },
      "type": "array"
    },
    "unavailable": {
      "description": "Why this daemon runs no foreign actor (another daemon holds\n`run_dir`, or the foreign actors' directory could not be prepared).",
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "foreign"
  ],
  "type": "object"
}
```

### ForeignLogsResponse

```json
{
  "properties": {
    "lines": {
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "name": {
      "type": "string"
    },
    "truncated": {
      "type": "boolean"
    }
  },
  "required": [
    "name",
    "lines",
    "truncated"
  ],
  "type": "object"
}
```

### ForeignRemoveResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "removed": {
      "$ref": "#/components/schemas/ForeignRemoved"
    }
  },
  "required": [
    "dry_run",
    "removed"
  ],
  "type": "object"
}
```

### ForeignRemoved

```json
{
  "properties": {
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "name": {
      "type": "string"
    }
  },
  "required": [
    "name",
    "epoch",
    "lsn"
  ],
  "type": "object"
}
```

### ForeignStatusView

```json
{
  "description": "A foreign actor's supervision state.",
  "properties": {
    "error": {
      "type": [
        "string",
        "null"
      ]
    },
    "last_exit": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/LastExitView"
        },
        {
          "type": "null"
        }
      ]
    },
    "next_start_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "restarts": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "since_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "starts": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "state": {
      "description": "`starting`, `running`, `backoff`, `stopping` or `stopped`.",
      "type": "string"
    }
  },
  "required": [
    "state",
    "since_ms",
    "starts",
    "restarts"
  ],
  "type": "object"
}
```

### ForeignView

```json
{
  "description": "A declared foreign actor.",
  "properties": {
    "checkpoints": {
      "description": "Checkpoints for forks (`sandbox`), oldest first.",
      "items": {
        "$ref": "#/components/schemas/CheckpointView"
      },
      "type": "array"
    },
    "cpu_millis": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "fork_mode": {
      "description": "`recorded` or `sandbox` (M14).",
      "type": "string"
    },
    "image": {
      "type": "string"
    },
    "isolation": {
      "type": "string"
    },
    "lsn": {
      "description": "0 for a dry run.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "memory_bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "name": {
      "type": "string"
    },
    "platform": {
      "type": "string"
    },
    "port": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    },
    "reason": {
      "type": "string"
    },
    "secrets": {
      "description": "`ENV=secret-name`; never values.",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "status": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/ForeignStatusView"
        },
        {
          "type": "null"
        }
      ],
      "description": "Null for a dry run, or when this daemon does not run foreign actors."
    }
  },
  "required": [
    "name",
    "image",
    "port",
    "cpu_millis",
    "memory_bytes",
    "isolation",
    "platform",
    "secrets",
    "fork_mode",
    "checkpoints",
    "epoch",
    "lsn",
    "reason"
  ],
  "type": "object"
}
```

### ForkCreateResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "fork": {
      "$ref": "#/components/schemas/ForkInfo"
    }
  },
  "required": [
    "dry_run",
    "fork"
  ],
  "type": "object"
}
```

### ForkDeleteResponse

```json
{
  "properties": {
    "deleted": {
      "type": "string"
    },
    "dry_run": {
      "type": "boolean"
    }
  },
  "required": [
    "dry_run",
    "deleted"
  ],
  "type": "object"
}
```

### ForkDeployResponse

```json
{
  "properties": {
    "deployment": {
      "$ref": "#/components/schemas/DeploymentKind"
    },
    "dry_run": {
      "type": "boolean"
    },
    "fork": {
      "type": "string"
    }
  },
  "required": [
    "dry_run",
    "fork",
    "deployment"
  ],
  "type": "object"
}
```

### ForkEntry

```json
{
  "properties": {
    "cluster": {
      "$ref": "#/components/schemas/DiffCluster"
    },
    "diff_hash": {
      "description": "The saved whole-cluster diff's hash, once replay finishes.",
      "type": [
        "string",
        "null"
      ]
    },
    "fork_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "head_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "name": {
      "type": "string"
    },
    "proposal_id": {
      "type": [
        "string",
        "null"
      ]
    },
    "verified_through_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "name",
    "fork_lsn",
    "head_lsn",
    "verified_through_lsn"
  ],
  "type": "object"
}
```

### ForkInfo

```json
{
  "properties": {
    "cluster": {
      "$ref": "#/components/schemas/DiffCluster"
    },
    "fork_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "name": {
      "type": "string"
    },
    "no_pii": {
      "type": "boolean"
    },
    "proposal_id": {
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "name",
    "fork_lsn",
    "no_pii"
  ],
  "type": "object"
}
```

### ForkTurnResponse

```json
{
  "description": "A turn run in a fork (`POST /v1/forks/{name}/actors/{kind}/{key}/messages`).",
  "properties": {
    "effects": {
      "items": {
        "$ref": "#/components/schemas/EffectSummary"
      },
      "type": "array"
    },
    "fork": {
      "type": "string"
    },
    "outcome": {
      "$ref": "#/components/schemas/Outcome"
    },
    "reply": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/Reply"
        },
        {
          "type": "null"
        }
      ]
    },
    "turn_id": {
      "type": "string"
    }
  },
  "required": [
    "fork",
    "turn_id",
    "outcome",
    "effects"
  ],
  "type": "object"
}
```

### ForksResponse

```json
{
  "properties": {
    "forks": {
      "items": {
        "$ref": "#/components/schemas/ForkEntry"
      },
      "type": "array"
    }
  },
  "required": [
    "forks"
  ],
  "type": "object"
}
```

### Gap

```json
{
  "additionalProperties": false,
  "properties": {
    "from": {
      "$ref": "#/components/schemas/SourcePos"
    },
    "through": {
      "$ref": "#/components/schemas/SourcePos"
    }
  },
  "required": [
    "from",
    "through"
  ],
  "type": "object"
}
```

### GrantResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "grant": {
      "$ref": "#/components/schemas/GrantView"
    }
  },
  "required": [
    "dry_run",
    "grant"
  ],
  "type": "object"
}
```

### GrantView

```json
{
  "properties": {
    "capability": {
      "type": "string"
    },
    "delivery": {
      "type": [
        "string",
        "null"
      ]
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "in_forks": {
      "description": "`compute` or `recorded`. What a fork does with an unmatched crypto\ncall of this secret (ADR 0112).",
      "type": "string"
    },
    "kind": {
      "type": "string"
    },
    "lsn": {
      "description": "0 for dry runs.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "rate": {
      "type": [
        "string",
        "null"
      ]
    },
    "reason": {
      "default": "",
      "description": "Required: missing or blank answers REASON_REQUIRED.",
      "type": "string"
    }
  },
  "required": [
    "kind",
    "capability",
    "epoch",
    "lsn",
    "in_forks"
  ],
  "type": "object"
}
```

### GrantsResponse

```json
{
  "properties": {
    "grants": {
      "items": {
        "$ref": "#/components/schemas/GrantView"
      },
      "type": "array"
    }
  },
  "required": [
    "grants"
  ],
  "type": "object"
}
```

### GuardMetrics

```json
{
  "description": "What a guard sees: the deployment's kinds' turns after it and in the\nequally long window before it.",
  "properties": {
    "after": {
      "$ref": "#/components/schemas/GuardWindowMetrics"
    },
    "before": {
      "$ref": "#/components/schemas/GuardWindowMetrics"
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "kinds": {
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "observed_ms": {
      "description": "Logical time of the window after the deployment seen so far.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "schema_changed": {
      "description": "A rollback would move a schema version back: guards alert instead.",
      "type": "boolean"
    }
  },
  "required": [
    "epoch",
    "kinds",
    "schema_changed",
    "observed_ms",
    "before",
    "after"
  ],
  "type": "object"
}
```

### GuardWindowMetrics

```json
{
  "properties": {
    "error_rate": {
      "description": "`failed / turns`; 0 without turns.",
      "format": "double",
      "type": "number"
    },
    "failed": {
      "description": "Turns whose outcome is not committed.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "latency_p50_ms": {
      "format": "double",
      "type": "number"
    },
    "latency_p99_ms": {
      "format": "double",
      "type": "number"
    },
    "turns": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "turns",
    "failed",
    "error_rate",
    "latency_p50_ms",
    "latency_p99_ms"
  ],
  "type": "object"
}
```

### HistoryResponse

```json
{
  "properties": {
    "next": {
      "description": "LSN to pass as `before` for the next page; null when no older turn\nexists.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "turns": {
      "items": {
        "$ref": "#/components/schemas/TurnSummary"
      },
      "type": "array"
    }
  },
  "required": [
    "turns"
  ],
  "type": "object"
}
```

### Identity

```json
{
  "additionalProperties": false,
  "properties": {
    "branch": {
      "description": "Actor-feed selection only; metadata has no actor-branch provenance.",
      "type": "string"
    },
    "installation": {
      "type": "string"
    }
  },
  "required": [
    "installation",
    "branch"
  ],
  "type": "object"
}
```

### InitOutput

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "mode": {
      "$ref": "#/components/schemas/Mode"
    },
    "steps": {
      "items": {
        "$ref": "#/components/schemas/StepOutput"
      },
      "type": "array"
    },
    "warnings": {
      "description": "What `kronik doctor` warned about once the service was running\n(absent: nothing, or a dry run). A warning is not a failure: the install\nsucceeded, but nothing here proves that sandboxes work.",
      "items": {
        "$ref": "#/components/schemas/DoctorWarning"
      },
      "type": "array"
    }
  },
  "required": [
    "dry_run",
    "mode",
    "steps"
  ],
  "type": "object"
}
```

### InputSummary

```json
{
  "properties": {
    "summary": {
      "type": "string"
    },
    "type": {
      "description": "http, message, timer, migrate or connection (M24).",
      "type": "string"
    }
  },
  "required": [
    "type",
    "summary"
  ],
  "type": "object"
}
```

### InspectResponse

```json
{
  "properties": {
    "actor": {
      "$ref": "#/components/schemas/Actor"
    },
    "blobs": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/ActorBlobsSummary"
        },
        {
          "type": "null"
        }
      ],
      "description": "The blobs the actor holds (M26), when the node has blobs."
    },
    "sql": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/SqlSummary"
        },
        {
          "type": "null"
        }
      ]
    },
    "state": {
      "items": {
        "$ref": "#/components/schemas/StateEntry"
      },
      "type": "array"
    }
  },
  "required": [
    "actor",
    "state"
  ],
  "type": "object"
}
```

### IntegrityResponse

```json
{
  "properties": {
    "applied_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "keys_missing": {
      "default": [],
      "description": "Subjects with sealed values (in the state or the log) whose key the\nprivacy keystore lacks and that were not erased: those values can't\nbe read (`KEYSTORE_INCOMPLETE`). Empty on a healthy node. Only a\ncaller with `pii:read` gets the ids; for any other caller it is\nempty, and `keys_missing_count` says how many there are (#1518).",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "keys_missing_count": {
      "default": 0,
      "description": "How many subjects lack a key, for every caller: zero on a healthy\nnode. An older response that omits the field decodes as 0.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "log_first_lsn": {
      "description": "The first LSN the log still holds (retention deletes older segments).",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "log_hash": {
      "description": "BLAKE3 over the records `log_first_lsn..=through_lsn` (LSN, kind and\nencoded record of each).",
      "type": "string"
    },
    "newest_logical_time_ms": {
      "default": 0,
      "description": "Newest record's logical time (`time_hwm`). Zero when the node has\nno storage config, or when nothing has advanced logical time.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "retention_cutoff_ms": {
      "default": 0,
      "description": "Forks whose turn logical time is strictly before this are outside\nthe window. Zero when the node has no storage config.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "retention_history_ms": {
      "default": 0,
      "description": "`[retention] history` in milliseconds. Zero when the node has no\nstorage config (`Node::start` with `storage: None`, including DST).\n`start_local` and `kronik serve` always install one; the default is\n7 days. An older response that omits the field decodes as 0.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "state_hash": {
      "description": "BLAKE3 over the materialized state (m6-storage §8).",
      "type": "string"
    },
    "through_lsn": {
      "default": 0,
      "description": "The last LSN `log_hash` covers: `applied_lsn`, or the `through`\nasked for. An older response that omits it decodes as 0.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "applied_lsn",
    "state_hash",
    "log_first_lsn",
    "log_hash"
  ],
  "type": "object"
}
```

### Item

```json
{
  "description": "One item of a verification report.",
  "properties": {
    "action": {
      "type": "string"
    },
    "branch": {
      "description": "Authoritative logical branch; unverified sink claims remain omitted.",
      "type": "string"
    },
    "effect": {
      "format": "uint32",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "kind": {
      "type": "string"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "record_hash": {
      "description": "The current source hash; absent when no authoritative source item exists.",
      "type": "string"
    },
    "source": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/SourcePos"
        },
        {
          "type": "null"
        }
      ]
    }
  },
  "required": [
    "kind",
    "action"
  ],
  "type": "object"
}
```

### KeyStatus

```json
{
  "properties": {
    "check_ok": {
      "type": "boolean"
    },
    "key": {
      "type": [
        "string",
        "null"
      ]
    },
    "key_version": {
      "type": [
        "string",
        "null"
      ]
    },
    "source": {
      "type": "string"
    }
  },
  "required": [
    "source",
    "check_ok"
  ],
  "type": "object"
}
```

### KeysChangeResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "keys": {
      "$ref": "#/components/schemas/KeyStatus"
    }
  },
  "required": [
    "dry_run",
    "keys"
  ],
  "type": "object"
}
```

### KeystoreCounts

```json
{
  "description": "The keystore's counts.",
  "properties": {
    "erased": {
      "description": "Erased subjects.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "keys": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "subjects": {
      "description": "Subjects with at least one key.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "subjects",
    "keys",
    "erased"
  ],
  "type": "object"
}
```

### KronikUser

```json
{
  "description": "The `kronik` user and its subordinate ranges.",
  "properties": {
    "gid": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    },
    "name": {
      "type": "string"
    },
    "subgid": {
      "description": "`[start, count]` of its /etc/subgid range.",
      "items": {
        "format": "uint32",
        "minimum": 0,
        "type": "integer"
      },
      "maxItems": 2,
      "minItems": 2,
      "type": "array"
    },
    "subuid": {
      "description": "`[start, count]` of its /etc/subuid range.",
      "items": {
        "format": "uint32",
        "minimum": 0,
        "type": "integer"
      },
      "maxItems": 2,
      "minItems": 2,
      "type": "array"
    },
    "uid": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "name",
    "uid",
    "gid",
    "subuid",
    "subgid"
  ],
  "type": "object"
}
```

### LastExitView

```json
{
  "description": "How the last run of a foreign actor ended.",
  "properties": {
    "at_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "code": {
      "format": "int32",
      "type": [
        "integer",
        "null"
      ]
    },
    "oom": {
      "type": "boolean"
    }
  },
  "required": [
    "oom",
    "at_ms"
  ],
  "type": "object"
}
```

### LimitsListResponse

```json
{
  "properties": {
    "limits": {
      "items": {
        "$ref": "#/components/schemas/LimitsView"
      },
      "type": "array"
    }
  },
  "required": [
    "limits"
  ],
  "type": "object"
}
```

### LimitsResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "limits": {
      "$ref": "#/components/schemas/LimitsView"
    }
  },
  "required": [
    "dry_run",
    "limits"
  ],
  "type": "object"
}
```

### LimitsView

```json
{
  "properties": {
    "blob_bytes_per_actor": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "blob_threshold_bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "effect_bytes_per_turn": {
      "description": "The bytes one turn's effects may record inline (ADR 0145).",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "effect_response_bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "effect_timeout_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "epoch": {
      "description": "Set in responses to `POST /v1/limits` (lsn 0 for dry runs).",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "fingerprint_exclude_headers": {
      "default": [],
      "description": "Header names (lowercase) left out of the kind's HTTP fingerprints\nbesides the six default ones (ADR 0134), sorted.",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "fingerprint_exclude_query": {
      "default": [],
      "description": "Query-parameter names left out of them, sorted.",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "fuel": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "kind": {
      "type": "string"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "memory_bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "message_bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "sql_bytes_per_actor": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "state_value_bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "upload_bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "kind",
    "fuel",
    "memory_bytes",
    "message_bytes",
    "state_value_bytes",
    "sql_bytes_per_actor",
    "effect_timeout_ms",
    "effect_response_bytes",
    "blob_threshold_bytes",
    "upload_bytes",
    "blob_bytes_per_actor",
    "effect_bytes_per_turn"
  ],
  "type": "object"
}
```

### Line

```json
{
  "description": "One exported line, keys in §4.3's order.",
  "properties": {
    "action": {
      "type": "string"
    },
    "at_wall_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "branch": {
      "type": "string"
    },
    "details": {
      "additionalProperties": true,
      "type": "object"
    },
    "effect": {
      "description": "The effect ordinal of a reveal line; absent otherwise.",
      "format": "uint32",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "kind": {
      "type": "string"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "reason": {
      "type": "string"
    },
    "reason_truncated": {
      "type": "boolean"
    },
    "record_hash": {
      "type": "string"
    },
    "schema": {
      "type": "string"
    },
    "source": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/SourcePos"
        },
        {
          "type": "null"
        }
      ]
    },
    "token_id": {
      "type": "string"
    }
  },
  "required": [
    "schema",
    "kind",
    "action",
    "at_wall_ms",
    "token_id",
    "reason",
    "details",
    "record_hash"
  ],
  "type": "object"
}
```

### MemberAuditResponse

```json
{
  "properties": {
    "covered_from": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "lines": {
      "items": {
        "$ref": "#/components/schemas/Line"
      },
      "type": "array"
    },
    "next": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "source": {
      "$ref": "#/components/schemas/SourcePos"
    }
  },
  "required": [
    "source",
    "covered_from",
    "lines"
  ],
  "type": "object"
}
```

### MessageSummary

```json
{
  "properties": {
    "name": {
      "type": "string"
    },
    "to": {
      "type": "string"
    }
  },
  "required": [
    "to",
    "name"
  ],
  "type": "object"
}
```

### Mode

```json
{
  "description": "Which service `--init` installs: the root service of v0.1 to v0.4 or the\nnonroot one. `DEFAULT_MODE` says which is meant without a flag.",
  "enum": [
    "rootless",
    "root"
  ],
  "type": "string"
}
```

### ModelView

```json
{
  "description": "The server's model simulator (`[simulators.model]`); never the key.",
  "properties": {
    "configured": {
      "type": "boolean"
    },
    "endpoint_host": {
      "description": "The endpoint's host, when configured.",
      "type": [
        "string",
        "null"
      ]
    },
    "model": {
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "configured"
  ],
  "type": "object"
}
```

### NativeAdoption

```json
{
  "additionalProperties": false,
  "description": "Presence marks imported native history, never a new creation or permission\ngrant. False is archival history; true is the captured current projection.",
  "properties": {
    "current_projection": {
      "type": "boolean"
    }
  },
  "required": [
    "current_projection"
  ],
  "type": "object"
}
```

### NativeAuditResponse

```json
{
  "properties": {
    "applied_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "lines": {
      "items": {
        "$ref": "#/components/schemas/Line"
      },
      "type": "array"
    },
    "next": {
      "description": "The `from` of the next page; absent at the applied LSN.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    }
  },
  "required": [
    "lines",
    "applied_lsn"
  ],
  "type": "object"
}
```

### Orphan

```json
{
  "properties": {
    "actor": {
      "description": "The callee.",
      "type": "string"
    },
    "call_message_id": {
      "type": "string"
    },
    "caller": {
      "type": "string"
    },
    "caller_turn_id": {
      "type": "string"
    },
    "compensation": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/Compensation"
        },
        {
          "type": "null"
        }
      ]
    },
    "resolved_turn_id": {
      "type": [
        "string",
        "null"
      ]
    },
    "turn_id": {
      "description": "The callee's turn that made the change.",
      "type": "string"
    }
  },
  "required": [
    "actor",
    "turn_id",
    "caller",
    "caller_turn_id",
    "call_message_id"
  ],
  "type": "object"
}
```

### OrphansResponse

```json
{
  "properties": {
    "orphans": {
      "items": {
        "$ref": "#/components/schemas/Orphan"
      },
      "type": "array"
    }
  },
  "required": [
    "orphans"
  ],
  "type": "object"
}
```

### Outcome

```json
{
  "properties": {
    "error_code": {
      "type": [
        "string",
        "null"
      ]
    },
    "kind": {
      "description": "committed, rejected, failed, trap, fuel_exhausted, memory_limit,\neffect_outcome_unknown.",
      "type": "string"
    },
    "message": {
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "kind"
  ],
  "type": "object"
}
```

### Page

```json
{
  "additionalProperties": false,
  "properties": {
    "applied": {
      "$ref": "#/components/schemas/SourcePos"
    },
    "cursor": {
      "$ref": "#/components/schemas/ResumeCursor"
    },
    "events": {
      "items": {
        "$ref": "#/components/schemas/Event"
      },
      "type": "array"
    },
    "gap": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/Gap"
        },
        {
          "type": "null"
        }
      ]
    },
    "more": {
      "type": "boolean"
    }
  },
  "required": [
    "events",
    "cursor",
    "applied",
    "more"
  ],
  "type": "object"
}
```

### PolicyEvaluation

```json
{
  "description": "The policy's verdict on a behavior diff.",
  "properties": {
    "errors": {
      "description": "Rules that could not be evaluated; each also counts as fired, with at least require_approval.",
      "items": {
        "properties": {
          "message": {
            "type": "string"
          },
          "name": {
            "type": "string"
          }
        },
        "required": [
          "name",
          "message"
        ],
        "type": "object"
      },
      "type": "array"
    },
    "fired": {
      "description": "The rules that fired, in rule order, then pii-masked-needs-approval (a floor in code, ADR 0031) when the diff has pii-masked turns.",
      "items": {
        "properties": {
          "action": {
            "enum": [
              "allow",
              "require_approval",
              "deny"
            ],
            "type": "string"
          },
          "name": {
            "type": "string"
          },
          "reason": {
            "description": "Why, for the floor in code; absent for rules.",
            "type": "string"
          }
        },
        "required": [
          "name",
          "action"
        ],
        "type": "object"
      },
      "type": "array"
    },
    "outcome": {
      "allOf": [
        {
          "enum": [
            "allow",
            "require_approval",
            "deny"
          ],
          "type": "string"
        }
      ],
      "description": "The strictest action among the rules that fired; allow when none did."
    }
  },
  "required": [
    "outcome",
    "fired",
    "errors"
  ],
  "type": "object"
}
```

### PolicyGuard

```json
{
  "properties": {
    "action": {
      "description": "`alert` or `rollback`.",
      "type": "string"
    },
    "name": {
      "type": "string"
    },
    "when": {
      "type": "string"
    }
  },
  "required": [
    "name",
    "when",
    "action"
  ],
  "type": "object"
}
```

### PolicyResponse

```json
{
  "properties": {
    "default": {
      "type": "boolean"
    },
    "default_guards": {
      "description": "`guards` are the default guards: the policy has no `guard` key.",
      "type": "boolean"
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "guards": {
      "description": "The guards `kronik watch` evaluates (M11). The policy's own when its\nfile has a `guard` key (`guard = []`: none), else the defaults.",
      "items": {
        "$ref": "#/components/schemas/PolicyGuard"
      },
      "type": "array"
    },
    "rules_toml": {
      "type": "string"
    }
  },
  "required": [
    "rules_toml",
    "epoch",
    "default",
    "guards",
    "default_guards"
  ],
  "type": "object"
}
```

### PolicySetResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "dry_run",
    "epoch",
    "lsn"
  ],
  "type": "object"
}
```

### Position

```json
{
  "additionalProperties": false,
  "description": "Next event to read in one actual source, not a synthetic actor LSN.",
  "properties": {
    "source": {
      "$ref": "#/components/schemas/SourcePos"
    },
    "subindex": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "source",
    "subindex"
  ],
  "type": "object"
}
```

### PreviewCreateResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "preview": {
      "$ref": "#/components/schemas/PreviewInfo"
    }
  },
  "required": [
    "dry_run",
    "preview"
  ],
  "type": "object"
}
```

### PreviewDeleteResponse

```json
{
  "properties": {
    "deleted": {
      "type": "string"
    },
    "dry_run": {
      "type": "boolean"
    }
  },
  "required": [
    "dry_run",
    "deleted"
  ],
  "type": "object"
}
```

### PreviewInfo

```json
{
  "description": "A preview fork: where its requests go and when it expires.",
  "properties": {
    "expires_ms": {
      "description": "Wall-clock Unix milliseconds after which it is deleted.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "fork_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "id": {
      "description": "The fork's name, `v-<12 hex>`.",
      "type": "string"
    },
    "no_pii": {
      "type": "boolean"
    },
    "proposal": {
      "type": "string"
    },
    "url": {
      "description": "`<scheme>://<id>.<preview_domain>/` with `[gateway] preview_domain`,\nelse `<scheme>://<gateway host>/__preview/<id>/`; `https` when the\ngateway serves TLS, else `http`.",
      "type": "string"
    }
  },
  "required": [
    "id",
    "proposal",
    "url",
    "fork_lsn",
    "no_pii",
    "expires_ms"
  ],
  "type": "object"
}
```

### PreviewsResponse

```json
{
  "properties": {
    "previews": {
      "items": {
        "$ref": "#/components/schemas/PreviewInfo"
      },
      "type": "array"
    }
  },
  "required": [
    "previews"
  ],
  "type": "object"
}
```

### PrivacyModeName

```json
{
  "description": "A privacy mode as the API writes it: `\"off\"` or `\"on\"`.",
  "enum": [
    "off",
    "on"
  ],
  "type": "string"
}
```

### PrivacyModeResponse

```json
{
  "description": "The answer to `POST /v1/privacy/mode`.",
  "properties": {
    "changed": {
      "description": "False when the mode already was the one asked for; nothing was\nrecorded.",
      "type": "boolean"
    },
    "dry_run": {
      "type": "boolean"
    },
    "epoch": {
      "description": "The `PrivacyMode` record's configuration epoch (the would-be one for\na dry run); `null` before the first record.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "lsn": {
      "description": "The new record's LSN; `null` for a dry run or when nothing changed.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "mode": {
      "$ref": "#/components/schemas/PrivacyModeName"
    },
    "previous": {
      "$ref": "#/components/schemas/PrivacyModeName"
    }
  },
  "required": [
    "dry_run",
    "changed",
    "mode",
    "previous"
  ],
  "type": "object"
}
```

### PrivacyStatus

```json
{
  "description": "`GET /v1/privacy`.",
  "properties": {
    "epoch": {
      "description": "The latest `PrivacyMode` record's epoch; `null` before the first.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "keystore": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/KeystoreCounts"
        },
        {
          "type": "null"
        }
      ],
      "description": "`null` when the daemon runs without a keystore."
    },
    "mode": {
      "$ref": "#/components/schemas/PrivacyModeName"
    },
    "pending_erasures": {
      "default": 0,
      "description": "Erasures whose subject still has a plain value in the log, in\n`state.db` (§6.5, §8: a state value, a queued timer or message body,\na saved response, a dead letter, an open turn's effect), or in this\nprocess from before the erasure: an input still queued, or a turn\nthat runs across it (§6.8). Includes erasures still waiting for blob\ndeletion (M26 §9.3). The count names no subject.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "reseal": {
      "$ref": "#/components/schemas/ResealStatus",
      "default": {
        "blobs_sealed": 0,
        "pending_blobs": 0,
        "pending_segments": 0,
        "segments_done": 0,
        "segments_total": 0,
        "tombstones": 0,
        "values_sealed": 0
      },
      "description": "Reseal progress (§8). Zero until the first reseal."
    }
  },
  "required": [
    "mode"
  ],
  "type": "object"
}
```

### Probe

```json
{
  "additionalProperties": false,
  "properties": {
    "ciphertext": {
      "type": "string"
    },
    "nonce": {
      "type": "string"
    }
  },
  "required": [
    "nonce",
    "ciphertext"
  ],
  "type": "object"
}
```

### PromoteResponse

```json
{
  "properties": {
    "deployment": {
      "$ref": "#/components/schemas/SwitchInfo"
    },
    "dry_run": {
      "type": "boolean"
    },
    "policy": {
      "$ref": "#/components/schemas/PolicyEvaluation"
    },
    "rebase": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/RebaseSwitchInfo"
        },
        {
          "type": "null"
        }
      ],
      "description": "Set for a rollback via replay (M13)."
    },
    "warnings": {
      "description": "What the operator should know about the switch, such as a kind whose\nnew code does not handle connections while it holds open ones (M24).",
      "items": {
        "type": "string"
      },
      "type": "array"
    }
  },
  "required": [
    "dry_run",
    "deployment",
    "policy"
  ],
  "type": "object"
}
```

### ProposalInfo

```json
{
  "properties": {
    "approval_requests": {
      "default": [],
      "items": {
        "$ref": "#/components/schemas/ApprovalRequestInfo"
      },
      "type": "array"
    },
    "approvals": {
      "default": [],
      "description": "Completed approvals from the log, including the authenticated audit caller.",
      "items": {
        "$ref": "#/components/schemas/ReviewedApproval"
      },
      "type": "array"
    },
    "cluster": {
      "$ref": "#/components/schemas/DiffCluster"
    },
    "diff_hash": {
      "type": "string"
    },
    "error": {
      "$ref": "#/components/schemas/Error",
      "description": "When `failed`: why, as the error JSON (M10)."
    },
    "fork": {
      "type": "string"
    },
    "fork_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "id": {
      "type": "string"
    },
    "kinds": {
      "description": "The code the proposal switches: one entry per changed actor kind.",
      "items": {
        "$ref": "#/components/schemas/DeploymentKind"
      },
      "type": "array"
    },
    "policy": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/PolicyEvaluation"
        },
        {
          "type": "null"
        }
      ],
      "description": "The policy evaluation (§7); null while `running`."
    },
    "progress": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/ProposalProgress"
        },
        {
          "type": "null"
        }
      ],
      "description": "While `running`: how far the replay has come (M10)."
    },
    "rebase": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/RebaseView"
        },
        {
          "type": "null"
        }
      ],
      "description": "A rollback via replay (M13): what it rolls back."
    },
    "status": {
      "description": "`running`, `evaluated`, `approved`, `promoted`, `rejected`, `stale`\nor `failed`.",
      "type": "string"
    },
    "summary": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/DiffSummary"
        },
        {
          "type": "null"
        }
      ],
      "description": "The diff's summary (§5.1); null while `running`."
    },
    "unchanged": {
      "default": [],
      "description": "Components of the request whose code main already ran: skipped, not\nin the fork's code (M9).",
      "items": {
        "$ref": "#/components/schemas/DeploymentKind"
      },
      "type": "array"
    },
    "verified_through_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "warnings": {
      "description": "Limits on verification, such as retention cutting the window short\nor a saved partial proposal covering only shard 0.",
      "items": {
        "type": "string"
      },
      "type": "array"
    }
  },
  "required": [
    "id",
    "fork",
    "status",
    "fork_lsn",
    "verified_through_lsn",
    "diff_hash",
    "policy",
    "summary",
    "kinds"
  ],
  "type": "object"
}
```

### ProposalProgress

```json
{
  "description": "Root inputs replayed so far and to replay, per replay mode (0 and 0 for\na mode that does not run, or has not counted its inputs yet).",
  "properties": {
    "continuous_done": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "continuous_total": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "isolated_done": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "isolated_total": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "isolated_done",
    "isolated_total",
    "continuous_done",
    "continuous_total"
  ],
  "type": "object"
}
```

### ProposalsResponse

```json
{
  "properties": {
    "proposals": {
      "items": {
        "$ref": "#/components/schemas/ProposalInfo"
      },
      "type": "array"
    }
  },
  "required": [
    "proposals"
  ],
  "type": "object"
}
```

### ProposeResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "proposal": {
      "$ref": "#/components/schemas/ProposalInfo"
    }
  },
  "required": [
    "dry_run",
    "proposal"
  ],
  "type": "object"
}
```

### RebaseSwitchInfo

```json
{
  "description": "The switch of a rollback via replay (M13).",
  "properties": {
    "base_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "irreversible_effects": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "lsn": {
      "description": "The `StateRebase` record (0 for a dry run).",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "turns": {
      "description": "The replayed turns that became main's state.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "lsn",
    "base_lsn",
    "turns",
    "irreversible_effects"
  ],
  "type": "object"
}
```

### RebaseView

```json
{
  "description": "What a rebase proposal rolls back (M13).",
  "properties": {
    "base_lsn": {
      "description": "The fork point: main's last LSN before the rolled-back deployment.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "irreversible_effects": {
      "description": "External effects of the rolled-back code the old code would not\nhave made (the diff's `irreversible`).",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "rolled_back_epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "switch_lsn": {
      "description": "The `StateRebase` switch, once promoted.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    }
  },
  "required": [
    "rolled_back_epoch",
    "base_lsn",
    "irreversible_effects"
  ],
  "type": "object"
}
```

### ReplayResponse

```json
{
  "properties": {
    "cluster": {
      "$ref": "#/components/schemas/DiffCluster"
    },
    "diff_hash": {
      "type": "string"
    },
    "fork": {
      "type": "string"
    },
    "summary": {
      "$ref": "#/components/schemas/DiffSummary",
      "description": "The diff's summary (§5.1)."
    }
  },
  "required": [
    "fork",
    "summary",
    "diff_hash"
  ],
  "type": "object"
}
```

### ReplayResponse2

```json
{
  "properties": {
    "cursor": {
      "$ref": "#/components/schemas/ResumeCursor"
    },
    "dry_run": {
      "type": "boolean"
    }
  },
  "required": [
    "dry_run",
    "cursor"
  ],
  "type": "object"
}
```

### Reply

```json
{
  "description": "Inline text/base64 or a body blob identity; attachments are separate.",
  "not": {
    "anyOf": [
      {
        "properties": {
          "blob": {
            "type": "object"
          },
          "text": {
            "type": "string"
          }
        },
        "required": [
          "blob",
          "text"
        ]
      },
      {
        "properties": {
          "base64": {
            "type": "string"
          },
          "blob": {
            "type": "object"
          }
        },
        "required": [
          "blob",
          "base64"
        ]
      }
    ]
  },
  "properties": {
    "base64": {
      "type": [
        "string",
        "null"
      ]
    },
    "blob": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/BlobReference"
        },
        {
          "type": "null"
        }
      ]
    },
    "blobs": {
      "items": {
        "$ref": "#/components/schemas/BlobReference"
      },
      "type": "array"
    },
    "content_type": {
      "type": "string"
    },
    "name": {
      "type": "string"
    },
    "text": {
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "name",
    "content_type"
  ],
  "type": "object"
}
```

### Report

```json
{
  "description": "What `kronik doctor --json` prints.",
  "properties": {
    "checks": {
      "items": {
        "$ref": "#/components/schemas/Check"
      },
      "type": "array"
    },
    "fail": {
      "format": "uint",
      "minimum": 0,
      "type": "integer"
    },
    "pass": {
      "format": "uint",
      "minimum": 0,
      "type": "integer"
    },
    "warn": {
      "format": "uint",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "checks",
    "pass",
    "warn",
    "fail"
  ],
  "type": "object"
}
```

### Report2

```json
{
  "description": "`kronik audit verify` (§4.5): a sink's lines against the log's.",
  "properties": {
    "complete": {
      "description": "Nothing missing, extra or conflicting.",
      "type": "boolean"
    },
    "conflicting": {
      "description": "Lines whose (lsn, effect) the log has with a different record, or\nwith other fields.",
      "items": {
        "$ref": "#/components/schemas/Item"
      },
      "type": "array"
    },
    "expected": {
      "description": "Audited items of the log in the range.",
      "format": "uint",
      "minimum": 0,
      "type": "integer"
    },
    "extra": {
      "description": "Lines for no item of the log.",
      "items": {
        "$ref": "#/components/schemas/Item"
      },
      "type": "array"
    },
    "from": {
      "description": "The range checked, `(from, to]`.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "from_source": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/SourcePos"
        },
        {
          "type": "null"
        }
      ]
    },
    "lines": {
      "description": "Distinct sink lines in the range.",
      "format": "uint",
      "minimum": 0,
      "type": "integer"
    },
    "missing": {
      "items": {
        "$ref": "#/components/schemas/Item"
      },
      "type": "array"
    },
    "superseded": {
      "description": "Lines of a tail that a later `restore` event replaced: exported\nbefore the restore, with LSNs past its `through_lsn`.",
      "format": "uint",
      "minimum": 0,
      "type": "integer"
    },
    "to": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "to_source": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/SourcePos"
        },
        {
          "type": "null"
        }
      ]
    }
  },
  "required": [
    "complete",
    "from",
    "to",
    "expected",
    "lines",
    "missing",
    "extra",
    "conflicting",
    "superseded"
  ],
  "type": "object"
}
```

### ResealResponse

```json
{
  "description": "The answer to `POST /v1/privacy/reseal`.",
  "properties": {
    "blobs": {
      "default": 0,
      "description": "Subjects' plain blob files sealed in place, or that a dry run would\nseal (M26 §9.4).",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "dry_run": {
      "type": "boolean"
    },
    "segments": {
      "description": "Closed segments rewritten, or that a dry run would rewrite.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "started": {
      "description": "False for a dry run or when neither closed segments nor blob files\nneeded rewriting.",
      "type": "boolean"
    }
  },
  "required": [
    "dry_run",
    "started",
    "segments"
  ],
  "type": "object"
}
```

### ResealStatus

```json
{
  "description": "Progress of the latest reseal, and segments whose shipped copy is still\nthe pre-reseal bytes.",
  "properties": {
    "blobs_sealed": {
      "default": 0,
      "description": "Subjects' blob files the last reseal sealed (M26 §9.4).",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "pending_blobs": {
      "default": 0,
      "description": "Sealed blobs whose object in the bucket is still the plain file,\nuntil the shipper's next round replaces it.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "pending_segments": {
      "description": "Rewritten segments whose reseal is not finished: not yet replaced in\nobject storage, or their rows in state.db not fixed yet.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "segments_done": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "segments_total": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "tombstones": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "values_sealed": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "segments_done",
    "segments_total",
    "values_sealed",
    "tombstones",
    "pending_segments"
  ],
  "type": "object"
}
```

### RestoreOutput

```json
{
  "description": "What `kronik restore --json` prints.",
  "properties": {
    "blobs": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/RestoredBlobs"
        },
        {
          "type": "null"
        }
      ],
      "description": "The blobs the restored state and log reference. Absent for a dry\nrun."
    },
    "branch": {
      "type": "string"
    },
    "cluster": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/ClusterRestore"
        },
        {
          "type": "null"
        }
      ],
      "description": "The verified cluster cut, including on a dry run. No global LSN."
    },
    "components": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "data_dir": {
      "type": "string"
    },
    "dry_run": {
      "type": "boolean"
    },
    "endpoint": {
      "description": "Absent when no endpoint was given.",
      "type": [
        "string",
        "null"
      ]
    },
    "from": {
      "type": "string"
    },
    "keys_missing": {
      "description": "With `--allow-missing-keys`: subjects whose sealed values have no key\nand stay unreadable. Absent when there are none.",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "keystore": {
      "description": "The privacy keystore backup: `installed`, `none_in_bucket`, or\n`skipped` (`--without-keystore`). Absent for a dry run.",
      "type": [
        "string",
        "null"
      ]
    },
    "log_first_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "log_last_lsn": {
      "description": "The last LSN in the restored log. A snapshot newer than this was not\ninstalled, since its records are not in the bucket yet.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "segments": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "snapshot_id": {
      "type": [
        "string",
        "null"
      ]
    },
    "snapshot_lsn": {
      "description": "Set after a single-shard restore.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "snapshots_skipped": {
      "description": "Snapshots newer than `log_last_lsn` that were skipped, in LSN order.\nEmpty when the newest snapshot was restored.",
      "items": {
        "format": "uint64",
        "minimum": 0,
        "type": "integer"
      },
      "type": "array"
    },
    "state_hash": {
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "dry_run",
    "from",
    "data_dir",
    "branch",
    "snapshots_skipped",
    "keys_missing"
  ],
  "type": "object"
}
```

### RestoredBlobs

```json
{
  "description": "The blobs a restore installed.",
  "properties": {
    "bytes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "erased": {
      "description": "Of erased subjects: not downloaded.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "missing": {
      "description": "With `--allow-missing-blobs`: missing from the bucket or failing\ntheir check; the node reads them as BLOB_MISSING.",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "restored": {
      "description": "Downloaded and checked, and their bytes.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "restored",
    "bytes",
    "erased",
    "missing"
  ],
  "type": "object"
}
```

### ResumeCursor

```json
{
  "additionalProperties": false,
  "properties": {
    "identity": {
      "$ref": "#/components/schemas/Identity"
    },
    "schema": {
      "type": "string"
    },
    "streams": {
      "additionalProperties": {
        "$ref": "#/components/schemas/Position"
      },
      "type": "object"
    }
  },
  "required": [
    "schema",
    "identity",
    "streams"
  ],
  "type": "object"
}
```

### ReviewedApproval

```json
{
  "properties": {
    "cluster": {
      "$ref": "#/components/schemas/DiffCluster",
      "description": "Present only when the windows of this exact approval are still available."
    },
    "diff_hash": {
      "type": "string"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "reason": {
      "type": "string"
    },
    "token_id": {
      "type": "string"
    },
    "verified_identity": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/VerifiedApprovalIdentity"
        },
        {
          "type": "null"
        }
      ],
      "description": "Present only with pii:read and a stored protected identity; legacy approvals omit it."
    },
    "verified_through_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "wall_time_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "lsn",
    "diff_hash",
    "verified_through_lsn",
    "token_id",
    "reason",
    "wall_time_ms"
  ],
  "type": "object"
}
```

### RevokeResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "revoked": {
      "$ref": "#/components/schemas/Revoked"
    }
  },
  "required": [
    "dry_run",
    "revoked"
  ],
  "type": "object"
}
```

### Revoked

```json
{
  "properties": {
    "capability": {
      "type": "string"
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "kind": {
      "type": "string"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "kind",
    "capability",
    "epoch",
    "lsn"
  ],
  "type": "object"
}
```

### RollAction

```json
{
  "description": "What a step does.",
  "oneOf": [
    {
      "const": "drain",
      "description": "`kronik node drain`.",
      "type": "string"
    },
    {
      "const": "check",
      "description": "`kronik upgrade check` on the member's host, with the binary that the\nstep switches to.",
      "type": "string"
    },
    {
      "const": "switch",
      "description": "The service stops, its binary is replaced, and it starts.",
      "type": "string"
    },
    {
      "const": "health",
      "description": "Every member answers, the member runs the engine, and every shard\nhas a leader that every voter has caught up with, for five seconds.",
      "type": "string"
    },
    {
      "const": "undrain",
      "description": "`kronik node drain --end`.",
      "type": "string"
    }
  ]
}
```

### RollMember

```json
{
  "description": "A member of the cluster, as the roll found it and left it.",
  "properties": {
    "drained": {
      "description": "Whether the roll leaves it drained. Only a roll that `stopped` does.",
      "type": "boolean"
    },
    "engine": {
      "description": "The engine confirmed by the member, or `unverified` if a switch\nwas attempted but its health check has not passed.",
      "type": "string"
    },
    "engine_before": {
      "description": "The engine of its daemon when the roll began.",
      "type": "string"
    },
    "host": {
      "description": "Where the roll runs the member's commands: `local`, or the host that\n`ssh` reaches.",
      "type": "string"
    },
    "led_shards": {
      "description": "The shards it led when the roll began.",
      "items": {
        "format": "uint64",
        "minimum": 0,
        "type": "integer"
      },
      "type": "array"
    },
    "member_id": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "member_id",
    "host",
    "engine_before",
    "engine",
    "drained",
    "led_shards"
  ],
  "type": "object"
}
```

### RollOutcome

```json
{
  "description": "How the roll ended.",
  "oneOf": [
    {
      "const": "planned",
      "description": "A dry run: nothing was changed.",
      "type": "string"
    },
    {
      "const": "completed",
      "description": "Every member runs `to_engine`.",
      "type": "string"
    },
    {
      "const": "rolled_back",
      "description": "A step failed, and every member that the roll had switched runs\n`from_engine` again. No member is drained.",
      "type": "string"
    },
    {
      "const": "stopped",
      "description": "A step of the rollback failed too: `members` says where each member\nis, and `rollback_error` why.",
      "type": "string"
    }
  ]
}
```

### RollOutput

```json
{
  "description": "`kronik upgrade roll`'s `--json` output.",
  "properties": {
    "binary": {
      "description": "The new binary, at this path on every member's host.",
      "type": "string"
    },
    "cluster_id": {
      "type": "string"
    },
    "dry_run": {
      "description": "Whether this was a dry run, which changed nothing.",
      "type": "boolean"
    },
    "error": {
      "$ref": "#/components/schemas/Error",
      "description": "The failure that stopped the roll, as the error JSON."
    },
    "from_engine": {
      "description": "The engine of the members that the roll changes, when it began.",
      "type": "string"
    },
    "installed": {
      "description": "The binary that every member's service runs, which the roll\nreplaces. The binary it replaced stays next to it, with\n`.before-roll` appended to its name.",
      "type": "string"
    },
    "members": {
      "description": "The members in the roll's order, the leader of shard 0 last.",
      "items": {
        "$ref": "#/components/schemas/RollMember"
      },
      "type": "array"
    },
    "outcome": {
      "$ref": "#/components/schemas/RollOutcome"
    },
    "rollback_error": {
      "$ref": "#/components/schemas/Error",
      "description": "The failure that stopped the rollback, as the error JSON."
    },
    "steps": {
      "description": "What the roll did, in order, its rollback included.",
      "items": {
        "$ref": "#/components/schemas/RollStep"
      },
      "type": "array"
    },
    "to_engine": {
      "description": "The engine of `binary`.",
      "type": "string"
    }
  },
  "required": [
    "dry_run",
    "cluster_id",
    "from_engine",
    "to_engine",
    "binary",
    "installed",
    "outcome",
    "members",
    "steps"
  ],
  "type": "object"
}
```

### RollStep

```json
{
  "description": "One step on one member.",
  "properties": {
    "action": {
      "$ref": "#/components/schemas/RollAction"
    },
    "detail": {
      "description": "What came of it, or why it failed.",
      "type": "string"
    },
    "member_id": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "ok": {
      "type": "boolean"
    },
    "rollback": {
      "description": "Whether the step belongs to the rollback.",
      "type": "boolean"
    }
  },
  "required": [
    "member_id",
    "action",
    "rollback",
    "ok",
    "detail"
  ],
  "type": "object"
}
```

### RollbackResponse

```json
{
  "properties": {
    "deployment": {
      "$ref": "#/components/schemas/SwitchInfo"
    },
    "dry_run": {
      "type": "boolean"
    }
  },
  "required": [
    "dry_run",
    "deployment"
  ],
  "type": "object"
}
```

### Route

```json
{
  "properties": {
    "method": {
      "type": "string"
    },
    "pattern": {
      "type": "string"
    }
  },
  "required": [
    "method",
    "pattern"
  ],
  "type": "object"
}
```

### SecretBackendView

```json
{
  "properties": {
    "binding": {
      "type": "string"
    },
    "configured": {
      "type": "boolean"
    },
    "id": {
      "type": "string"
    },
    "inventory_complete": {
      "type": "boolean"
    },
    "kind": {
      "type": "string"
    },
    "last_error": {
      "description": "How it failed: `unavailable`, `denied`, `not_found`, `version_gone`\nor `invalid`. Never a provider's words.",
      "type": [
        "string",
        "null"
      ]
    },
    "last_error_ms": {
      "description": "When a request of this node to the backend last failed (wall clock,\nms). Absent when none has.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "last_success_ms": {
      "description": "When this node last got an answer from the backend (wall clock, ms).\nAbsent before its first answer, and for `file`.",
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "uncached": {
      "description": "Names linked to the backend that have no value an effect could use\nnow: the next effect that needs one asks the backend, and fails with\nSECRET_UNAVAILABLE while it does not answer.",
      "items": {
        "type": "string"
      },
      "type": "array"
    }
  },
  "required": [
    "id",
    "kind",
    "binding",
    "configured",
    "inventory_complete"
  ],
  "type": "object"
}
```

### SecretBackendsResponse

```json
{
  "properties": {
    "backends": {
      "items": {
        "$ref": "#/components/schemas/SecretBackendView"
      },
      "type": "array"
    }
  },
  "required": [
    "backends"
  ],
  "type": "object"
}
```

### SecretDeleteResponse

```json
{
  "properties": {
    "deleted": {
      "$ref": "#/components/schemas/SecretDeleted"
    },
    "dry_run": {
      "type": "boolean"
    }
  },
  "required": [
    "dry_run",
    "deleted"
  ],
  "type": "object"
}
```

### SecretDeleted

```json
{
  "properties": {
    "name": {
      "type": "string"
    },
    "versions": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "name",
    "versions"
  ],
  "type": "object"
}
```

### SecretHistoryResponse

```json
{
  "properties": {
    "name": {
      "type": "string"
    },
    "versions": {
      "items": {
        "$ref": "#/components/schemas/SecretVersionView"
      },
      "type": "array"
    }
  },
  "required": [
    "name",
    "versions"
  ],
  "type": "object"
}
```

### SecretLinkResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "link": {
      "$ref": "#/components/schemas/SecretLinkView"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    }
  },
  "required": [
    "dry_run",
    "link"
  ],
  "type": "object"
}
```

### SecretLinkView

```json
{
  "properties": {
    "backend": {
      "description": "Empty means an explicit unlink back to the built-in store.",
      "type": "string"
    },
    "binding": {
      "type": "string"
    },
    "canonical_ref": {
      "type": "string"
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "generation": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "name": {
      "type": "string"
    },
    "ref": {
      "type": "string"
    }
  },
  "required": [
    "name",
    "backend",
    "ref",
    "binding",
    "canonical_ref",
    "generation",
    "epoch"
  ],
  "type": "object"
}
```

### SecretResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "secret": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/SecretView"
        },
        {
          "type": "null"
        }
      ],
      "description": "Absent for dry runs."
    }
  },
  "required": [
    "dry_run"
  ],
  "type": "object"
}
```

### SecretRestoreResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "inventory_complete": {
      "description": "Whether the node can again remove every recorded secret value from\nwhat it shows. False while another recorded version is missing, or\nwhile the rebuild has not finished: `kronik secret backends` shows\nit.",
      "type": "boolean"
    },
    "secret": {
      "$ref": "#/components/schemas/SecretView",
      "description": "The version, as the log records it."
    }
  },
  "required": [
    "dry_run",
    "secret",
    "inventory_complete"
  ],
  "type": "object"
}
```

### SecretVersionPhase

```json
{
  "enum": [
    "reserved",
    "active",
    "failed"
  ],
  "type": "string"
}
```

### SecretVersionView

```json
{
  "properties": {
    "backend": {
      "type": "string"
    },
    "binding": {
      "type": "string"
    },
    "canonical_ref": {
      "type": "string"
    },
    "created_wall_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "deleted": {
      "type": "boolean"
    },
    "hash_revision": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    },
    "link_generation": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "name": {
      "type": "string"
    },
    "phase": {
      "$ref": "#/components/schemas/SecretVersionPhase"
    },
    "reason": {
      "type": "string"
    },
    "ref": {
      "type": "string"
    },
    "source_version": {
      "type": "string"
    },
    "token_id": {
      "type": "string"
    },
    "version": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "version_hash": {
      "type": "string"
    }
  },
  "required": [
    "name",
    "version",
    "version_hash",
    "hash_revision",
    "backend",
    "source_version",
    "ref",
    "binding",
    "canonical_ref",
    "link_generation",
    "phase",
    "deleted",
    "created_wall_ms",
    "token_id",
    "reason"
  ],
  "type": "object"
}
```

### SecretView

```json
{
  "properties": {
    "created_wall_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "name": {
      "type": "string"
    },
    "version": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "version_hash": {
      "description": "Hex of the keyed version hash; never the value.",
      "type": "string"
    }
  },
  "required": [
    "name",
    "version",
    "version_hash",
    "created_wall_ms"
  ],
  "type": "object"
}
```

### SecretsResponse

```json
{
  "properties": {
    "links": {
      "description": "Configured bindings, including names whose value has never been observed.",
      "items": {
        "$ref": "#/components/schemas/SecretLinkView"
      },
      "type": "array"
    },
    "secrets": {
      "items": {
        "$ref": "#/components/schemas/SecretView"
      },
      "type": "array"
    }
  },
  "required": [
    "secrets"
  ],
  "type": "object"
}
```

### ShardCheck

```json
{
  "description": "One shard's check on a member of a cluster of several shards.",
  "properties": {
    "checked_through_hash": {
      "type": "string"
    },
    "checked_through_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "diff_hash": {
      "type": "string"
    },
    "diff_path": {
      "description": "Set when the shard's diverging diff was written.",
      "type": [
        "string",
        "null"
      ]
    },
    "fork_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "from_engine": {
      "type": "string"
    },
    "passed": {
      "type": "boolean"
    },
    "report_path": {
      "description": "Set when the shard's report file was written.",
      "type": [
        "string",
        "null"
      ]
    },
    "root_inputs": {
      "description": "The inputs the replay started from: the shard's root inputs, and the\nmessages and calls that arrived from other shards.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "shard": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    },
    "to_engine": {
      "type": "string"
    },
    "turns": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "unverifiable": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "shard",
    "from_engine",
    "to_engine",
    "fork_lsn",
    "checked_through_lsn",
    "checked_through_hash",
    "root_inputs",
    "turns",
    "unverifiable",
    "diff_hash",
    "passed"
  ],
  "type": "object"
}
```

### ShardRestore

```json
{
  "properties": {
    "age_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "restored_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "shard": {
      "format": "uint32",
      "minimum": 0,
      "type": "integer"
    },
    "shipped_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "trimmed": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "shard",
    "shipped_lsn",
    "age_ms",
    "restored_lsn",
    "trimmed"
  ],
  "type": "object"
}
```

### SimulatorInfo

```json
{
  "description": "One simulator Kronik has.",
  "properties": {
    "description": {
      "type": "string"
    },
    "grounding": {
      "description": "`recorded` (exact and approximate matches) or `synthetic`.",
      "type": "string"
    },
    "name": {
      "description": "`recorded`, `stub`, `contract`, `neighbor`, `model`, `fail-closed`,\n`placeholder`.",
      "type": "string"
    }
  },
  "required": [
    "name",
    "grounding",
    "description"
  ],
  "type": "object"
}
```

### SimulatorsResponse

```json
{
  "properties": {
    "model": {
      "$ref": "#/components/schemas/ModelView"
    },
    "simulators": {
      "items": {
        "$ref": "#/components/schemas/SimulatorInfo"
      },
      "type": "array"
    },
    "targets": {
      "items": {
        "$ref": "#/components/schemas/TargetSimulatorsView"
      },
      "type": "array"
    }
  },
  "required": [
    "simulators",
    "targets",
    "model"
  ],
  "type": "object"
}
```

### SimulatorsSetResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "lsn": {
      "description": "0 for a dry run.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "target": {
      "type": "string"
    }
  },
  "required": [
    "dry_run",
    "target",
    "epoch",
    "lsn"
  ],
  "type": "object"
}
```

### SnapshotCreateResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "lsn": {
      "description": "The snapshot's LSN (for a dry run: the applied LSN it would take).",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "snapshot": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/SnapshotEntry"
        },
        {
          "type": "null"
        }
      ]
    }
  },
  "required": [
    "dry_run",
    "lsn"
  ],
  "type": "object"
}
```

### SnapshotEntry

```json
{
  "properties": {
    "bytes": {
      "description": "The files' total size.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "created_wall_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "engine_version": {
      "type": "string"
    },
    "id": {
      "description": "`<branch>-<lsn>`.",
      "type": "string"
    },
    "lsn": {
      "description": "The state is exactly the log's through this LSN.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "reason": {
      "description": "`interval`, `shutdown` or `manual`.",
      "type": "string"
    },
    "shipped": {
      "default": false,
      "description": "True when `<data_dir>/ship.json` records this LSN and manifest digest.\nFalse when shipping is off or the snapshot has not been uploaded.\nMissing on an older response decodes as false.",
      "type": "boolean"
    },
    "state_hash": {
      "description": "BLAKE3 over the materialized state at `lsn` (m6-storage §8).",
      "type": "string"
    }
  },
  "required": [
    "id",
    "lsn",
    "created_wall_ms",
    "engine_version",
    "bytes",
    "reason",
    "state_hash"
  ],
  "type": "object"
}
```

### SnapshotsResponse

```json
{
  "properties": {
    "snapshots": {
      "description": "Newest first.",
      "items": {
        "$ref": "#/components/schemas/SnapshotEntry"
      },
      "type": "array"
    }
  },
  "required": [
    "snapshots"
  ],
  "type": "object"
}
```

### SourcePos

```json
{
  "oneOf": [
    {
      "additionalProperties": false,
      "properties": {
        "kind": {
          "const": "actor",
          "type": "string"
        },
        "lsn": {
          "format": "uint64",
          "minimum": 0,
          "type": "integer"
        },
        "shard": {
          "format": "uint32",
          "minimum": 0,
          "type": [
            "integer",
            "null"
          ]
        }
      },
      "required": [
        "kind",
        "lsn"
      ],
      "type": "object"
    },
    {
      "additionalProperties": false,
      "properties": {
        "index": {
          "format": "uint64",
          "minimum": 0,
          "type": "integer"
        },
        "kind": {
          "const": "metadata",
          "type": "string"
        }
      },
      "required": [
        "kind",
        "index"
      ],
      "type": "object"
    }
  ]
}
```

### SqlSummary

```json
{
  "properties": {
    "tables": {
      "items": {
        "$ref": "#/components/schemas/SqlTable"
      },
      "type": "array"
    }
  },
  "required": [
    "tables"
  ],
  "type": "object"
}
```

### SqlTable

```json
{
  "properties": {
    "name": {
      "type": "string"
    },
    "rows": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "name",
    "rows"
  ],
  "type": "object"
}
```

### StateEntry

```json
{
  "description": "Bytes as JSON: `text` when valid UTF-8 (responses), and always `base64`.\nRequests give either one.",
  "properties": {
    "base64": {
      "type": [
        "string",
        "null"
      ]
    },
    "key": {
      "type": "string"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "subject": {
      "description": "The value's subject; null for a caller without `pii:read`.",
      "type": [
        "string",
        "null"
      ]
    },
    "text": {
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "key",
    "lsn"
  ],
  "type": "object"
}
```

### Status

```json
{
  "enum": [
    "pass",
    "warn",
    "fail"
  ],
  "type": "string"
}
```

### StepOutput

```json
{
  "properties": {
    "action": {
      "type": "string"
    },
    "what": {
      "type": "string"
    }
  },
  "required": [
    "action",
    "what"
  ],
  "type": "object"
}
```

### SwitchInfo

```json
{
  "properties": {
    "cluster": {
      "$ref": "#/components/schemas/DiffCluster"
    },
    "diff_hash": {
      "description": "Hash of the whole-cluster diff evaluated after catch-up.",
      "type": [
        "string",
        "null"
      ]
    },
    "effective_lsn": {
      "description": "0 means \"at its own LSN\".",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "kinds": {
      "items": {
        "$ref": "#/components/schemas/DeploymentKind"
      },
      "type": "array"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "unverified_inputs": {
      "description": "Root inputs after verification and before the switch. On a cluster this\ncounts shard 0 only; each shard records its own gap in its Deployment.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "verified_through_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "epoch",
    "lsn",
    "effective_lsn",
    "verified_through_lsn",
    "unverified_inputs",
    "kinds"
  ],
  "type": "object"
}
```

### TargetSimulatorsView

```json
{
  "description": "A target's simulator configuration in force.",
  "properties": {
    "contract": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/ContractView"
        },
        {
          "type": "null"
        }
      ]
    },
    "epoch": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "model": {
      "type": "boolean"
    },
    "neighbor": {
      "type": "boolean"
    },
    "reason": {
      "type": "string"
    },
    "stubs": {
      "description": "The number of stub rules.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "target": {
      "type": "string"
    }
  },
  "required": [
    "target",
    "stubs",
    "neighbor",
    "model",
    "epoch",
    "lsn",
    "reason"
  ],
  "type": "object"
}
```

### Timer

```json
{
  "properties": {
    "due_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "id": {
      "description": "Decimal string: the u64 does not fit a JSON number exactly.",
      "type": "string"
    },
    "name": {
      "type": "string"
    }
  },
  "required": [
    "id",
    "due_ms",
    "name"
  ],
  "type": "object"
}
```

### TimersResponse

```json
{
  "properties": {
    "timers": {
      "items": {
        "$ref": "#/components/schemas/Timer"
      },
      "type": "array"
    }
  },
  "required": [
    "timers"
  ],
  "type": "object"
}
```

### TokenCreateResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "secret": {
      "description": "The bearer token. It is returned only here, once, and never stored;\nabsent for dry runs.",
      "type": [
        "string",
        "null"
      ]
    },
    "token": {
      "$ref": "#/components/schemas/TokenView"
    }
  },
  "required": [
    "dry_run",
    "token"
  ],
  "type": "object"
}
```

### TokenRevokeResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "token": {
      "$ref": "#/components/schemas/TokenView"
    }
  },
  "required": [
    "dry_run",
    "token"
  ],
  "type": "object"
}
```

### TokenView

```json
{
  "properties": {
    "created_by": {
      "description": "The caller that created it.",
      "type": "string"
    },
    "created_wall_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "name": {
      "type": "string"
    },
    "reason": {
      "type": "string"
    },
    "revoke_reason": {
      "type": [
        "string",
        "null"
      ]
    },
    "revoked": {
      "type": "boolean"
    },
    "revoked_by": {
      "type": [
        "string",
        "null"
      ]
    },
    "revoked_wall_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "scopes": {
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "token_id": {
      "description": "How the token's actions are recorded: `token:<name>`.",
      "type": "string"
    }
  },
  "required": [
    "name",
    "token_id",
    "scopes",
    "created_wall_ms",
    "created_by",
    "reason",
    "revoked"
  ],
  "type": "object"
}
```

### TokensResponse

```json
{
  "properties": {
    "tokens": {
      "items": {
        "$ref": "#/components/schemas/TokenView"
      },
      "type": "array"
    }
  },
  "required": [
    "tokens"
  ],
  "type": "object"
}
```

### Topic

```json
{
  "description": "A `kronik explain` topic.",
  "properties": {
    "http_status": {
      "description": "Error codes only.",
      "type": "integer"
    },
    "kind": {
      "enum": [
        "concept",
        "guide",
        "error_code"
      ],
      "type": "string"
    },
    "milestone": {
      "type": "string"
    },
    "name": {
      "description": "A concept, a guide or an error code.",
      "type": "string"
    },
    "text": {
      "description": "Markdown.",
      "type": "string"
    },
    "title": {
      "type": "string"
    }
  },
  "required": [
    "name",
    "kind",
    "title",
    "milestone",
    "text"
  ],
  "type": "object"
}
```

### TopicList

```json
{
  "description": "`kronik explain --list`.",
  "properties": {
    "topics": {
      "items": {
        "$ref": "#/components/schemas/Topic"
      },
      "type": "array"
    }
  },
  "required": [
    "topics"
  ],
  "type": "object"
}
```

### TraceBound

```json
{
  "description": "A bound that left turns out of a trace (`TraceResponse::truncated_by`).",
  "oneOf": [
    {
      "const": "descendants",
      "description": "The turn caused more than 1000 turns: `descendants` holds the first\n1000, each turn's children in log order.",
      "type": "string"
    },
    {
      "const": "turns",
      "description": "The causal tree has more turns than a trace reads: the 2000 nearest\nthe turn in the log and the root input. `ancestors` and `descendants`\nleave out the turns beyond them.",
      "type": "string"
    }
  ]
}
```

### TraceNode

```json
{
  "description": "One node of a causal tree (`GET /v1/turns/{id}/trace`).",
  "properties": {
    "actor": {
      "type": "string"
    },
    "blobs": {
      "description": "The blob references the turn carries (M25/M26), as in `TurnSummary`;\nabsent when it has none.",
      "items": {
        "$ref": "#/components/schemas/BlobReference"
      },
      "type": "array"
    },
    "children": {
      "items": {
        "$ref": "#/components/schemas/TraceNode"
      },
      "type": "array"
    },
    "input": {
      "$ref": "#/components/schemas/InputSummary"
    },
    "outcome": {
      "$ref": "#/components/schemas/Outcome"
    },
    "turn_id": {
      "type": "string"
    }
  },
  "required": [
    "turn_id",
    "actor",
    "input",
    "outcome",
    "children"
  ],
  "type": "object"
}
```

### TraceResponse

```json
{
  "properties": {
    "actor": {
      "type": "string"
    },
    "ancestors": {
      "description": "From the root input down to the turn's parent.",
      "items": {
        "$ref": "#/components/schemas/TurnSummary"
      },
      "type": "array"
    },
    "descendants": {
      "description": "What the turn caused, as a tree (at most 1000 turns).",
      "items": {
        "$ref": "#/components/schemas/TraceNode"
      },
      "type": "array"
    },
    "root": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/TraceRoot"
        },
        {
          "type": "null"
        }
      ],
      "description": "The tree's root input (absent when it is outside the log)."
    },
    "truncated": {
      "description": "Whether a bound left turns of the tree out; `truncated_by` names it.",
      "type": "boolean"
    },
    "truncated_by": {
      "description": "The bounds that left turns out; absent when none did.",
      "items": {
        "$ref": "#/components/schemas/TraceBound"
      },
      "type": "array"
    },
    "turn": {
      "$ref": "#/components/schemas/TurnSummary"
    }
  },
  "required": [
    "turn",
    "actor",
    "ancestors",
    "descendants",
    "truncated"
  ],
  "type": "object"
}
```

### TraceRoot

```json
{
  "properties": {
    "blobs": {
      "description": "The blob references the root turn carries (M25/M26); absent when it\nhas none.",
      "items": {
        "$ref": "#/components/schemas/BlobReference"
      },
      "type": "array"
    },
    "input": {
      "$ref": "#/components/schemas/InputSummary"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "root_id": {
      "type": "string"
    }
  },
  "required": [
    "lsn",
    "root_id",
    "input"
  ],
  "type": "object"
}
```

### TurnResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "outcome": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/Outcome"
        },
        {
          "type": "null"
        }
      ]
    },
    "reply": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/Reply"
        },
        {
          "type": "null"
        }
      ]
    },
    "turn_id": {
      "description": "Absent for dry runs.",
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "dry_run"
  ],
  "type": "object"
}
```

### TurnSummary

```json
{
  "properties": {
    "blobs": {
      "description": "Every blob reference the turn carries (M25/M26): its input's body or\nmessage, its effects' bodies, the messages, timers and compensations\nit made, its hold operations and its reply, distinct and in walk\norder. Absent when it has none.",
      "items": {
        "$ref": "#/components/schemas/BlobReference"
      },
      "type": "array"
    },
    "code_hash": {
      "type": "string"
    },
    "connection_ops": {
      "description": "The turn's buffered connection operations, in call order (M24);\nabsent when it has none.",
      "items": {
        "$ref": "#/components/schemas/ConnectionOpSummary"
      },
      "type": "array"
    },
    "effects": {
      "default": [],
      "items": {
        "$ref": "#/components/schemas/EffectSummary"
      },
      "type": "array"
    },
    "fuel_used": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "input": {
      "$ref": "#/components/schemas/InputSummary"
    },
    "logical_time_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "messages": {
      "items": {
        "$ref": "#/components/schemas/MessageSummary"
      },
      "type": "array"
    },
    "outcome": {
      "$ref": "#/components/schemas/Outcome"
    },
    "sql_changes": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "turn_id": {
      "type": "string"
    },
    "writes": {
      "items": {
        "$ref": "#/components/schemas/WriteSummary"
      },
      "type": "array"
    }
  },
  "required": [
    "turn_id",
    "lsn",
    "logical_time_ms",
    "code_hash",
    "input",
    "outcome",
    "writes",
    "messages",
    "sql_changes",
    "fuel_used"
  ],
  "type": "object"
}
```

### UpgradeCheckOutput

```json
{
  "description": "What `kronik upgrade check --json` prints: the report, plus the diff\npath when one was written. `code` is set when the process exits 1.",
  "properties": {
    "checked_through_hash": {
      "description": "The hash of the record at `checked_through_lsn`: the log the report\nis of. A start reads that record again before it takes the report.",
      "type": "string"
    },
    "checked_through_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "checked_wall_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "code": {
      "description": "`ENGINE_UPGRADE_DIVERGED` when a verified difference remains.",
      "type": [
        "string",
        "null"
      ]
    },
    "diff_hash": {
      "type": "string"
    },
    "diff_path": {
      "description": "Set when a diverging diff was written.",
      "type": [
        "string",
        "null"
      ]
    },
    "dry_run": {
      "type": "boolean"
    },
    "fork_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "from_engine": {
      "type": "string"
    },
    "passed": {
      "description": "No shard has a verified difference. With `shards`, the fields beside\nit are shard 0's and this one is of every shard.",
      "type": "boolean"
    },
    "report_path": {
      "description": "Set when the report file was written.",
      "type": [
        "string",
        "null"
      ]
    },
    "root_inputs": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "schema": {
      "type": "string"
    },
    "shards": {
      "description": "On a member of a cluster of several shards: the check of each shard\nwhose log this member holds, shard 0 first. Each has a report of its\nown, which allows the engine for that shard only (ADR 0203).",
      "items": {
        "$ref": "#/components/schemas/ShardCheck"
      },
      "type": "array"
    },
    "shards_without_log": {
      "description": "On such a member: the shards it holds no log of yet. Nothing was\nreplayed and no report was written for them.",
      "items": {
        "format": "uint32",
        "minimum": 0,
        "type": "integer"
      },
      "type": "array"
    },
    "to_engine": {
      "type": "string"
    },
    "turns": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "unverifiable": {
      "default": 0,
      "description": "Turns the identity replay could not verify because they met erased\ndata: their recorded input, a state value they read, or an input or\nstate that erased data shaped, and production turns missing below one\n(S-16, ADR 0109). Always present (0 when none): a passing check did\nnot verify these turns.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "window_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "schema",
    "from_engine",
    "to_engine",
    "window_ms",
    "fork_lsn",
    "checked_through_lsn",
    "checked_through_hash",
    "root_inputs",
    "turns",
    "diff_hash",
    "passed",
    "checked_wall_ms",
    "dry_run",
    "shards",
    "shards_without_log"
  ],
  "type": "object"
}
```

### UsernsReport

```json
{
  "description": "What `kronik userns pin|unpin|status --json` prints.",
  "properties": {
    "action": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/Action"
        },
        {
          "type": "null"
        }
      ],
      "description": "What `pin` or `unpin` did (with `--dry-run`: would do); absent for\n`status`."
    },
    "dry_run": {
      "type": "boolean"
    },
    "gid_map": {
      "items": {
        "items": {
          "format": "uint32",
          "minimum": 0,
          "type": "integer"
        },
        "maxItems": 3,
        "minItems": 3,
        "type": "array"
      },
      "type": [
        "array",
        "null"
      ]
    },
    "maps_error": {
      "description": "Why the maps could not be read: only the owner and root may.",
      "type": [
        "string",
        "null"
      ]
    },
    "matches": {
      "description": "Whether the owner and maps are what `user` gives and `setgroups` is\ndenied (absent when either is unknown).",
      "type": [
        "boolean",
        "null"
      ]
    },
    "owner": {
      "description": "The uid that owns the pinned namespace.",
      "format": "uint32",
      "minimum": 0,
      "type": [
        "integer",
        "null"
      ]
    },
    "path": {
      "description": "Where the namespace is pinned: /run/kronik-userns/user.",
      "type": "string"
    },
    "pinned": {
      "description": "Whether a user namespace is pinned there now (with `--dry-run`:\nbefore the command).",
      "type": "boolean"
    },
    "setgroups": {
      "description": "The namespace's `setgroups` state, `deny` or `allow`: Kronik's\ndenies `setgroups(2)`, so that its uid 0 cannot drop the service's\nsupplementary groups (absent when it could not be read).",
      "type": [
        "string",
        "null"
      ]
    },
    "uid_map": {
      "description": "Its maps as `[inside, outside, count]` lines.",
      "items": {
        "items": {
          "format": "uint32",
          "minimum": 0,
          "type": "integer"
        },
        "maxItems": 3,
        "minItems": 3,
        "type": "array"
      },
      "type": [
        "array",
        "null"
      ]
    },
    "user": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/KronikUser"
        },
        {
          "type": "null"
        }
      ],
      "description": "The `kronik` user and its ranges, when they are set up."
    },
    "user_error": {
      "description": "Why the `kronik` user or its ranges are missing.",
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "path",
    "dry_run",
    "pinned"
  ],
  "type": "object"
}
```

### VerifiedApprovalIdentity

```json
{
  "oneOf": [
    {
      "properties": {
        "issuer": {
          "type": "string"
        },
        "state": {
          "const": "VERIFIED",
          "type": "string"
        },
        "subject": {
          "type": "string"
        }
      },
      "required": [
        "state",
        "issuer",
        "subject"
      ],
      "type": "object"
    },
    {
      "properties": {
        "state": {
          "const": "ERASED",
          "type": "string"
        }
      },
      "required": [
        "state"
      ],
      "type": "object"
    }
  ]
}
```

### WatchInfo

```json
{
  "description": "A watch of a deployment (M11).",
  "properties": {
    "created_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "deployment_lsn": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "deployment_time_ms": {
      "description": "Logical time where the window after the deployment starts.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "epoch": {
      "description": "The watched deployment's epoch and the LSN of its record.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "error": {
      "$ref": "#/components/schemas/Error",
      "description": "When `failed`: why, as the error JSON."
    },
    "for_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "id": {
      "description": "`w-` and 12 hex characters.",
      "type": "string"
    },
    "metrics": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/GuardMetrics"
        },
        {
          "type": "null"
        }
      ],
      "description": "The metrics of the last evaluation (the CEL variable `guard`);\nnull before the first."
    },
    "reason": {
      "type": "string"
    },
    "status": {
      "description": "`watching`, `done` (the window passed), `rolled_back`, `superseded`\n(a later deployment of its kinds replaced the watched one; nothing\nacted), `stopped` or `failed`.",
      "type": "string"
    },
    "stopped": {
      "anyOf": [
        {
          "$ref": "#/components/schemas/WatchStopped"
        },
        {
          "type": "null"
        }
      ],
      "description": "When `stopped`: who stopped it and why."
    },
    "token_id": {
      "type": "string"
    },
    "triggered": {
      "description": "The guards that fired, in order. Each fires once; a guard that could\nnot be evaluated also alerts once, with a reason starting \"the\nguard could not be evaluated: \".",
      "items": {
        "$ref": "#/components/schemas/WatchTriggered"
      },
      "type": "array"
    }
  },
  "required": [
    "id",
    "epoch",
    "deployment_lsn",
    "for_ms",
    "deployment_time_ms",
    "status",
    "reason",
    "token_id",
    "created_ms",
    "triggered"
  ],
  "type": "object"
}
```

### WatchResponse

```json
{
  "properties": {
    "dry_run": {
      "type": "boolean"
    },
    "watch": {
      "$ref": "#/components/schemas/WatchInfo",
      "description": "In a dry run: the current metrics, and in `triggered` (with `lsn`\n0) the guards that would fire now."
    }
  },
  "required": [
    "dry_run",
    "watch"
  ],
  "type": "object"
}
```

### WatchStopped

```json
{
  "description": "`kronik watches stop`'s audit.",
  "properties": {
    "reason": {
      "type": "string"
    },
    "token_id": {
      "type": "string"
    },
    "wall_time_ms": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "token_id",
    "reason",
    "wall_time_ms"
  ],
  "type": "object"
}
```

### WatchTriggered

```json
{
  "description": "A guard that fired: its `GuardTriggered` record.",
  "properties": {
    "action": {
      "description": "`alert` or `rollback`.",
      "type": "string"
    },
    "guard": {
      "type": "string"
    },
    "lsn": {
      "description": "The `GuardTriggered` record's LSN.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "outcome": {
      "description": "`alerted`, `rolled_back`, `rollback_refused_schema` or\n`rollback_failed`.",
      "type": "string"
    },
    "reason": {
      "type": "string"
    },
    "rollback_epoch": {
      "description": "The rollback deployment's epoch; 0 without one.",
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    }
  },
  "required": [
    "guard",
    "action",
    "outcome",
    "lsn",
    "rollback_epoch",
    "reason"
  ],
  "type": "object"
}
```

### WatchesResponse

```json
{
  "properties": {
    "watches": {
      "items": {
        "$ref": "#/components/schemas/WatchInfo"
      },
      "type": "array"
    }
  },
  "required": [
    "watches"
  ],
  "type": "object"
}
```

### WebhookStatus

```json
{
  "properties": {
    "cursor": {
      "$ref": "#/components/schemas/SourcePos"
    },
    "enabled": {
      "type": "boolean"
    },
    "gaps": {
      "format": "uint64",
      "minimum": 0,
      "type": "integer"
    },
    "last_error": {
      "type": [
        "string",
        "null"
      ]
    },
    "name": {
      "type": "string"
    }
  },
  "required": [
    "name",
    "enabled",
    "cursor",
    "gaps"
  ],
  "type": "object"
}
```

### WebhooksResponse

```json
{
  "properties": {
    "webhooks": {
      "items": {
        "$ref": "#/components/schemas/WebhookStatus"
      },
      "type": "array"
    }
  },
  "required": [
    "webhooks"
  ],
  "type": "object"
}
```

### WriteSummary

```json
{
  "properties": {
    "erased": {
      "description": "The value was sealed for a subject that has been erased since: it\nreads as `[erased]` (docs/design/m8-privacy.md §5). Omitted when\nfalse.",
      "type": "boolean"
    },
    "key": {
      "type": "string"
    },
    "op": {
      "type": "string"
    },
    "subject": {
      "description": "The value's subject; null for a caller without `pii:read`.",
      "type": [
        "string",
        "null"
      ]
    }
  },
  "required": [
    "op",
    "key"
  ],
  "type": "object"
}
```
