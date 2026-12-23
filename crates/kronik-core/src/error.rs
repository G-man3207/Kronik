//! Stable error codes and the error shape of the API, the gateway and the
//! CLI:
//!
//! ```json
//! {"error":{"code":"ACTOR_NOT_FOUND","message":"…","hint":"…","docs":"kronik explain ACTOR_NOT_FOUND"}}
//! ```
//!
//! Codes are part of the public contract: never rename or reuse one. Every
//! code has an HTTP status, a one-line title, a default hint and a long
//! explanation in `explain/codes/<CODE>.md`. `kronik explain <CODE>` prints
//! the explanation (see [`crate::explain`]), and `docs/errors.md` is
//! generated from this catalog with
//! `cargo run -p kronik-core --example errors_md > docs/errors.md`.

use std::borrow::Cow;
use std::fmt;

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

macro_rules! codes {
    ($($variant:ident = $name:literal, $status:literal, $milestone:literal, $title:literal, $hint:literal;)*) => {
        /// A stable error code.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum ErrorCode {
            $(
                #[doc = $title]
                $variant,
            )*
        }

        impl ErrorCode {
            /// Every code, in catalog order.
            pub const ALL: &'static [ErrorCode] = &[$(ErrorCode::$variant,)*];

            /// Every code as written in JSON, in catalog order.
            const NAMES: &'static [&'static str] = &[$($name,)*];

            /// The code as written in JSON, e.g. `STORAGE_CORRUPT`.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(ErrorCode::$variant => $name,)*
                }
            }

            /// HTTP status used by the API and the gateway.
            pub const fn http_status(self) -> u16 {
                match self {
                    $(ErrorCode::$variant => $status,)*
                }
            }

            /// The roadmap milestone that introduces the code, `M1` to `M8`
            /// for v0.1 (the build brief, "Roadmap").
            pub const fn milestone(self) -> &'static str {
                match self {
                    $(ErrorCode::$variant => $milestone,)*
                }
            }

            /// What the code means, in one line.
            pub const fn title(self) -> &'static str {
                match self {
                    $(ErrorCode::$variant => $title,)*
                }
            }

            /// One-line advice on what to do next. [`ApiError::new`] uses it
            /// as the error's hint.
            pub const fn hint(self) -> &'static str {
                match self {
                    $(ErrorCode::$variant => $hint,)*
                }
            }

            /// The long explanation in Markdown: what the code means, typical
            /// causes, how to fix it and the next command where one applies.
            pub const fn explain(self) -> &'static str {
                match self {
                    $(ErrorCode::$variant => {
                        include_str!(concat!("../explain/codes/", $name, ".md")).trim_ascii()
                    })*
                }
            }

            /// Parses a code as written in JSON. Matching is exact: codes are
            /// upper case.
            pub fn parse(s: &str) -> Option<ErrorCode> {
                match s {
                    $($name => Some(ErrorCode::$variant),)*
                    _ => None,
                }
            }
        }
    };
}

// Catalog order is alphabetical. Generic codes (not named in the brief) are
// justified in their explanation.
codes! {
    ActorNotFound = "ACTOR_NOT_FOUND", 404, "M1",
        "No such actor or actor type",
        "Check the kind and key with `kronik actors list`.";
    ApprovalDiffMismatch = "APPROVAL_DIFF_MISMATCH", 409, "M3",
        "The proposal's diff changed since the one the approval names",
        "Read the diff again with `kronik diff show <proposal>`, then `kronik approve <proposal> --diff-hash <hash> --reason '...'`.";
    ApprovalRequired = "APPROVAL_REQUIRED", 403, "M3",
        "The proposal needs approval before promotion",
        "Review `kronik diff show <proposal>`, then run `kronik approve <proposal> --diff-hash <hash> --reason '...'`.";
    AuditRangeGone = "AUDIT_RANGE_GONE", 410, "M28",
        "The requested log range is before the first retained record",
        "Start at the first retained LSN named in the message.";
    BadRequest = "BAD_REQUEST", 400, "M1",
        "The request is malformed",
        "Fix the field or value named in the message and send the request again.";
    BlobMissing = "BLOB_MISSING", 500, "M25",
        "A committed blob reference's bytes are not in the blob store",
        "Restore the blob store from the backup the data directory came from; never expected otherwise.";
    BlobNotFound = "BLOB_NOT_FOUND", 404, "M25",
        "This node knows no such blob",
        "Check the hash: `kronik blobs list --actor <kind/key>` lists the blobs an actor holds, and `kronik blobs gc --dry-run` the files nothing keeps; a blob nothing kept may have been collected.";
    BlobNotHeld = "BLOB_NOT_HELD", 403, "M25",
        "The turn used a blob reference it neither holds nor received",
        "Use the reference the turn received in its input, from a fetch or a writer, or one the actor holds; a hash stored as data is not a reference.";
    BlobQuotaExceeded = "BLOB_QUOTA_EXCEEDED", 409, "M26",
        "The actor would hold more blob bytes than its quota",
        "Release blobs the actor no longer needs (blobs.release), or raise the quota with `kronik limits set <kind> --blob-size-per-actor <size> --reason '...'`.";
    BlobStoreFull = "BLOB_STORE_FULL", 503, "M25",
        "The blob store is below its disk reserve or its file system is full",
        "Free space on the blob store's file system. If only the reserve was reached, you can lower [blobs] disk_reserve. Then retry.";
    CapabilityNotGranted = "CAPABILITY_NOT_GRANTED", 403, "M2",
        "The actor type lacks a capability for this effect",
        "Grant it with `kronik grant <kind> <capability> --reason '...'`.";
    CertificateInvalid = "CERTIFICATE_INVALID", 400, "M6",
        "The TLS certificate cannot be used",
        "Renew the certificate, or fix the path and permissions of the PEM files.";
    ConnectionLimit = "CONNECTION_LIMIT", 503, "M24",
        "The gateway holds as many connections as it may",
        "Try again later; operators raise `[connections] max_open`, `max_per_actor` or `max_per_client`.";
    ConnectionNotFound = "CONNECTION_NOT_FOUND", 404, "M24",
        "No such connection, or it is not open",
        "List connections with `kronik connections list`.";
    DeadLetterAlreadyResent = "DEAD_LETTER_ALREADY_RESENT", 409, "M1",
        "The dead letter was already resent",
        "See its `resent_as` turn in `kronik dead-letters list`.";
    DeadLetterNotFound = "DEAD_LETTER_NOT_FOUND", 404, "M1",
        "No such dead letter",
        "List dead letters with `kronik dead-letters list`.";
    DeploymentNotFound = "DEPLOYMENT_NOT_FOUND", 404, "M3",
        "No such deployment",
        "List the deployments and their epochs with `kronik deployments list`.";
    EffectBytesExceeded = "EFFECT_BYTES_EXCEEDED", 413, "M1",
        "The turn's effects would record more than its effect bytes allow",
        "Raise the kind's limit with `kronik limits set <kind> --effect-bytes-per-turn <size> --reason '...'`, move large bodies to blobs (streaming), or split the work over several turns.";
    EffectOutcomeUnknown = "EFFECT_OUTCOME_UNKNOWN", 500, "M2",
        "An unsafe effect may or may not have happened",
        "Check the target system; resend the dead letter only if the effect did not happen.";
    EngineUpgradeDiverged = "ENGINE_UPGRADE_DIVERGED", 409, "M6",
        "The new engine version changes behavior",
        "Keep the current binary and report the diff from `kronik upgrade check`.";
    EngineVersionMismatch = "ENGINE_VERSION_MISMATCH", 409, "M6",
        "The engine version differs from the recorded one",
        "Run the recorded engine version, or verify the new one with `kronik upgrade check`.";
    ErasureBlocked = "ERASURE_BLOCKED", 409, "M8",
        "Another subject's row references a row this erasure would delete",
        "Delete or reassign that row, then run `kronik privacy erase <subject> --reason '...'` again. Nothing was erased.";
    ExportNotConfigured = "EXPORT_NOT_CONFIGURED", 409, "M28",
        "The export stream is off",
        "Turn it on in kronik.toml ([audit] sink or [otel] endpoint) and restart; see `kronik export status`.";
    ForeignExists = "FOREIGN_EXISTS", 409, "M7",
        "A foreign actor with this name is already declared",
        "Remove it first with `kronik foreign remove <name> --reason '...'`, then add it again.";
    ForeignNotFound = "FOREIGN_NOT_FOUND", 404, "M7",
        "No foreign actor with this name is declared",
        "List the foreign actors with `kronik foreign list`.";
    ForeignUnavailable = "FOREIGN_UNAVAILABLE", 503, "M7",
        "The foreign actor is not reachable",
        "Check it with `kronik foreign list` and `kronik foreign logs <name>`.";
    ForkNotFound = "FORK_NOT_FOUND", 404, "M3",
        "No such fork",
        "List forks with `kronik fork list`.";
    FuelExhausted = "FUEL_EXHAUSTED", 500, "M1",
        "The turn ran out of fuel",
        "Make the handler cheaper, or raise the fuel with `kronik limits set <kind> --fuel <n> --reason '...'`.";
    GatewayTimeout = "GATEWAY_TIMEOUT", 504, "M1",
        "The turn outlived the gateway timeout",
        "Check the actor's history before retrying. The turn can still commit, and a retry may run the operation twice.";
    HostRedactionFailure = "HOST_REDACTION_FAILURE", 500, "M28",
        "The host could not safely disclose a recorded effect result",
        "Inspect the turn and its effects; repair the scrub inventory or reduce free output, and check the external system before resending.";
    HttpHostRefused = "HTTP_HOST_REFUSED", 403, "M2",
        "The fetch's Host header names another host or port than its URL",
        "Leave out the Host header, or set it to the URL's host and port; a capability covers the URL's host only, so fetch another host by its own URL.";
    HttpPortRefused = "HTTP_PORT_REFUSED", 403, "M2",
        "The fetch URL uses a non-default port outside loopback",
        "Fetch the scheme's default port by omitting `:port`; ports are not part of the capability.";
    IdempotencyInFlight = "IDEMPOTENCY_IN_FLIGHT", 409, "M1",
        "The original request with this key is still running",
        "Repeat the original request with the same input and the same key in the configured idempotency header before the key expires.";
    IdempotencyKeyReused = "IDEMPOTENCY_KEY_REUSED", 422, "M1",
        "The key was already used for a different request",
        "For a new operation, use a new key in the configured idempotency header. For a retry, keep the original key and input.";
    ImageInvalid = "IMAGE_INVALID", 400, "M7",
        "The image cannot be used",
        "Pin the image by digest (`<ref>@sha256:<digest>` or `oci-layout:<dir>`) and check that it is a linux image for this host.";
    ImportNotAllowed = "IMPORT_NOT_ALLOWED", 400, "M1",
        "The component imports an interface outside the allowlist",
        "Remove the listed imports; only kronik:actor and deterministic WASI are allowed.";
    Internal = "INTERNAL", 500, "M1",
        "An internal error in Kronik",
        "This is a bug in Kronik; please report it with the daemon log.";
    KeystoreIncomplete = "KEYSTORE_INCOMPLETE", 409, "M8",
        "A sealed value's subject key is not in the keystore",
        "Let the source ship its keystore again and restore again; if it is gone, `kronik restore --from <url> --allow-missing-keys` keeps every other subject readable.";
    KeyHelperFailed = "KEY_HELPER_FAILED", 503, "M23",
        "The isolated PKCS#11 key helper did not complete successfully",
        "Check the helper, trusted module digest, private PIN credential and enrolled token/key; do not replace the key or create a fallback master.";
    KeyProtectionUnavailable = "KEY_PROTECTION_UNAVAILABLE", 503, "M23",
        "The operating system could not protect the key's memory",
        "Check RLIMIT_MEMLOCK and available memory; key loading fails closed rather than keeping an unlocked key.";
    KeySourceUnavailable = "KEY_SOURCE_UNAVAILABLE", 503, "M23",
        "The configured KMS key source is unavailable",
        "Check the KMS endpoint, credentials, key version and start_timeout; Kronik never creates a fallback master key.";
    KvmUnavailable = "KVM_UNAVAILABLE", 503, "M7",
        "KVM is not available on this host",
        "Set `platform = \"auto\"` or `\"systrap\"` under `[foreign]`, or enable `/dev/kvm`.";
    MasterKeyMismatch = "MASTER_KEY_MISMATCH", 409, "M2",
        "The master key or wrapped source does not match this data directory",
        "For file/env, use the original key file or KRONIK_MASTER_KEY. For KMS, restore matching master.wrapped and [keys] source/provider key; KMS never falls back to an env or raw-file seed.";
    MasterKeyMissing = "MASTER_KEY_MISSING", 409, "M2",
        "The master key is missing, and the data directory holds encrypted stores",
        "For file/env, restore the original key file or KRONIK_MASTER_KEY. For KMS, restore matching master.wrapped and [keys] source/provider key; never substitute env/raw material or generate a replacement seed.";
    MethodNotAllowed = "METHOD_NOT_ALLOWED", 405, "M6",
        "The admin route does not accept this HTTP method",
        "Use one of the methods listed in the response's `Allow` header.";
    NothingToPropose = "NOTHING_TO_PROPOSE", 409, "M10",
        "Main already runs every component of the proposal",
        "Change a component and build it again. To replay the running code, choose a point before the inputs and run `kronik fork create --at <lsn> --reason '...'`, then `kronik replay <fork> --reason '...'`.";
    NotImplemented = "NOT_IMPLEMENTED", 501, "M1",
        "Not available in this version",
        "Use what this version supports; `kronik --version` shows the version.";
    NotLeader = "NOT_LEADER", 503, "M16",
        "This cluster member does not lead the log the request needs",
        "If the request may have run, check history before retrying. Otherwise retry shortly or use the leader named in the message.";
    PayloadTooLarge = "PAYLOAD_TOO_LARGE", 413, "M1",
        "The body or message is over the limit",
        "Send less data; messages are limited to 1 MiB by default.";
    PolicyDenied = "POLICY_DENIED", 403, "M3",
        "A policy rule denies the change",
        "Read the diff with `kronik diff show <proposal>`, change the code and propose again.";
    PreviewFull = "PREVIEW_FULL", 409, "M11",
        "The preview took as many requests, or as many blob bytes, as it can hold",
        "Delete it with `kronik preview delete <id> --reason '...'` and create a new one with `kronik preview create <proposal> --reason '...'`.";
    PreviewLimit = "PREVIEW_LIMIT", 409, "M11",
        "As many previews are live as there can be",
        "Delete one with `kronik preview delete <id> --reason '...'` (see `kronik preview list`), or wait until one expires.";
    PreviewNotFound = "PREVIEW_NOT_FOUND", 404, "M11",
        "No such preview, or it expired",
        "List the previews with `kronik preview list`; create one with `kronik preview create <proposal> --reason '...'`.";
    ProposalNotFound = "PROPOSAL_NOT_FOUND", 404, "M3",
        "No such proposal",
        "List the proposals with `kronik proposals list`.";
    ProposalRunning = "PROPOSAL_RUNNING", 409, "M10",
        "The proposal is still running its replay",
        "Follow it with `kronik proposal wait <proposal>`, then try again.";
    ProposalStale = "PROPOSAL_STALE", 409, "M3",
        "The proposal can no longer be promoted",
        "Propose again with `kronik propose <wasm> --reason '...'`.";
    ReasonRequired = "REASON_REQUIRED", 400, "M1",
        "The mutation has no reason",
        "Add --reason with a short explanation.";
    ReplayDiverged = "REPLAY_DIVERGED", 500, "M2",
        "Replay did not reproduce the recorded history",
        "This is a determinism bug; report it with the turn id and the daemon log.";
    RollbackSchemaChanged = "ROLLBACK_SCHEMA_CHANGED", 409, "M3",
        "The schema version changed since that deployment",
        "For the newest deployment, run `kronik rollback <epoch> --by-replay --reason '...'` (scopes `propose` and `pii:read`). Review `kronik diff show <proposal>` (`read`), then run `kronik approve <proposal> --diff-hash <hash> --reason '...'` (`approve`) and `kronik promote <proposal> --reason '...'` (`promote`). With more than one shard, review every shard's replay window.";
    RootlessUnavailable = "ROOTLESS_UNAVAILABLE", 503, "M21",
        "The rootless service boundary is unavailable",
        "Run `kronik doctor --rootless` under the service identity; repair its owned namespace pin and delegated cgroup, then retry.";
    RouteConflict = "ROUTE_CONFLICT", 409, "M1",
        "Another actor type already serves this route",
        "Change the method or pattern in the kind's describe, rebuild and deploy again.";
    RouteNotFound = "ROUTE_NOT_FOUND", 404, "M1",
        "No deployed route matches the request",
        "Check the method and path against the routes printed at deployment.";
    RuncMissing = "RUNC_MISSING", 503, "M7",
        "runc is not installed",
        "Install runc for `--isolation trusted`, or use the default `gvisor`.";
    RunscMissing = "RUNSC_MISSING", 503, "M7",
        "gVisor's runsc is not installed",
        "Install gVisor's runsc, then check the host with `kronik doctor`.";
    ScopeMissing = "SCOPE_MISSING", 403, "M5",
        "The token lacks the scope for this operation",
        "Use a token with the required scope.";
    SecretBackendUnknown = "SECRET_BACKEND_UNKNOWN", 400, "M23",
        "The requested secret backend is not configured",
        "List configured backends with `kronik secret backends`, or ask an administrator to configure the intended backend.";
    SecretCleartextRefused = "SECRET_CLEARTEXT_REFUSED", 403, "M2",
        "A secret header would transit cleartext http",
        "Use an https URL for this request, or a loopback host, or send the header without a secret.";
    SecretExternal = "SECRET_EXTERNAL", 409, "M23",
        "The secret is managed by an external backend",
        "Change the value in its backend, then run `kronik secret refresh <name> --reason '...'`.";
    SecretNotFound = "SECRET_NOT_FOUND", 404, "M2",
        "No such secret",
        "List secrets with `kronik secret list`.";
    SecretRefNotAllowed = "SECRET_REF_NOT_ALLOWED", 403, "M23",
        "The secret reference is outside the configured allowlist",
        "Use an allowed reference or have an administrator update this backend's allowed_refs.";
    SecretUnavailable = "SECRET_UNAVAILABLE", 503, "M23",
        "Secret values needed by this operation are unavailable",
        "Check `kronik doctor`, the secret backend and access to retained versions; retry after complete secret coverage is restored.";
    SecretVersionExhausted = "SECRET_VERSION_EXHAUSTED", 409, "M23",
        "The secret version domain is exhausted",
        "Use a new secret name; never reset or rewrite the durable version ledger.";
    SecretVersionGone = "SECRET_VERSION_GONE", 410, "M23",
        "The exact recorded secret version is no longer available",
        "Restore access to the matching source, immutable version and configuration; never substitute the current value.";
    StorageCorrupt = "STORAGE_CORRUPT", 500, "M1",
        "The log or state on disk is corrupt",
        "Stop the daemon and keep the data directory; do not delete log segments.";
    SubjectErased = "SUBJECT_ERASED", 410, "M8",
        "The subject's data was erased",
        "The subject was erased; its data cannot be read.";
    TokenNotFound = "TOKEN_NOT_FOUND", 404, "M5",
        "No API token with that name",
        "List the tokens with `kronik token list`.";
    TurnFailed = "TURN_FAILED", 500, "M1",
        "The turn failed",
        "Inspect the turn with `kronik history <kind/key>`; resend failed messages with `kronik dead-letters resend <id> --reason '...'`.";
    TurnNotFound = "TURN_NOT_FOUND", 404, "M1",
        "No turn with that id",
        "Check the full turn id, including the shard when present, with `kronik history <kind/key>`.";
    TurnTooLarge = "TURN_TOO_LARGE", 500, "M1",
        "The turn's record or host buffers would not fit its limits",
        "Split the work over several turns, or fetch and write less in one turn; see `kronik history <kind/key>`.";
    Unauthenticated = "UNAUTHENTICATED", 401, "M5",
        "No valid token",
        "Send a valid token as `Authorization: Bearer <token>`.";
    Unavailable = "UNAVAILABLE", 503, "M1",
        "The daemon is not accepting requests",
        "Retry shortly; if it persists, check the daemon log.";
    UploadTooSlow = "UPLOAD_TOO_SLOW", 408, "M25",
        "The request body arrived too slowly",
        "Send the body faster. Under `[gateway]`, an operator can lower the minimum rate or set `upload_min_rate = \"0B\"` to turn the check off.";
    VerifyRequired = "VERIFY_REQUIRED", 409, "M1",
        "The actor type has history; verify the change first",
        "A kind with history changes through `kronik propose <wasm> --reason '...'` and `kronik promote <proposal> --reason '...'`.";
    WatchNotFound = "WATCH_NOT_FOUND", 404, "M11",
        "No such watch",
        "List the watches with `kronik watches list`.";
    WebSocketOriginRefused = "WEBSOCKET_ORIGIN_REFUSED", 403, "M24",
        "The gateway refused the WebSocket handshake's Origin",
        "Preserve the client's Host at the proxy, or list the trusted page's exact origin in `[gateway] websocket_origins`.";
}

impl ErrorCode {
    /// The `docs` field of an error: `kronik explain <CODE>`.
    pub fn docs(self) -> String {
        format!("kronik explain {}", self.as_str())
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<ErrorCode, D::Error> {
        let code = Cow::<str>::deserialize(d)?;
        ErrorCode::parse(&code).ok_or_else(|| de::Error::unknown_variant(&code, ErrorCode::NAMES))
    }
}

/// An error as returned by the API, the gateway and the CLI. It serializes
/// as `{"error":{"code","message","hint","docs"}}`, where `docs` is derived
/// from the code and `hint` is omitted when it is `None`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub struct ApiError {
    pub code: ErrorCode,
    /// What happened, for this request.
    pub message: String,
    /// What to do next, ideally the exact next command (I12).
    pub hint: Option<String>,
}

impl ApiError {
    /// An error whose hint is the code's default hint ([`ErrorCode::hint`]).
    pub fn new(code: ErrorCode, message: impl Into<String>) -> ApiError {
        ApiError {
            code,
            message: message.into(),
            hint: Some(code.hint().to_owned()),
        }
    }

    /// Replaces the hint, typically with the exact next command, e.g.
    /// `kronik grant billing http:payments.internal --reason '...'`.
    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> ApiError {
        self.hint = Some(hint.into());
        self
    }

    /// The serialized form as a JSON value.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or_else(|e| {
            // Cannot fail: every field is a string. The daemon never unwraps,
            // so a failure would still answer an error.
            serde_json::json!({ "error": {
                "code": ErrorCode::Internal,
                "message": format!("encoding JSON failed: {e}"),
                "hint": ErrorCode::Internal.hint(),
                "docs": ErrorCode::Internal.docs(),
            }})
        })
    }
}

/// An error with the code's title as its message.
impl From<ErrorCode> for ApiError {
    fn from(code: ErrorCode) -> ApiError {
        ApiError::new(code, code.title())
    }
}

/// The derived `docs` field, written without allocating.
struct Docs(ErrorCode);

impl Serialize for Docs {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("kronik explain {}", self.0.as_str()))
    }
}

impl Serialize for ApiError {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            error: Body<'a>,
        }

        #[derive(Serialize)]
        struct Body<'a> {
            code: ErrorCode,
            message: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            hint: Option<&'a str>,
            docs: Docs,
        }

        Wire {
            error: Body {
                code: self.code,
                message: &self.message,
                hint: self.hint.as_deref(),
                docs: Docs(self.code),
            },
        }
        .serialize(s)
    }
}

/// Reads the shape that [`Serialize`] writes. `docs` is ignored, because it
/// follows from the code, and so are fields added in later versions.
impl<'de> Deserialize<'de> for ApiError {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<ApiError, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            error: Body,
        }

        #[derive(Deserialize)]
        struct Body {
            code: ErrorCode,
            message: String,
            hint: Option<String>,
        }

        let Wire {
            error:
                Body {
                    code,
                    message,
                    hint,
                },
        } = Wire::deserialize(d)?;
        Ok(ApiError {
            code,
            message,
            hint,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use serde_json::{Value, json};

    use super::*;

    /// The codes that the brief requires in v0.1 (the build brief, "Agent
    /// interface: API, CLI and MCP").
    const BRIEF_CODES: [&str; 26] = [
        "IMPORT_NOT_ALLOWED",
        "CAPABILITY_NOT_GRANTED",
        "ACTOR_NOT_FOUND",
        "ROUTE_CONFLICT",
        "VERIFY_REQUIRED",
        "PROPOSAL_STALE",
        "POLICY_DENIED",
        "APPROVAL_REQUIRED",
        "ROLLBACK_SCHEMA_CHANGED",
        "REPLAY_DIVERGED",
        "TURN_FAILED",
        "EFFECT_OUTCOME_UNKNOWN",
        "FUEL_EXHAUSTED",
        "IDEMPOTENCY_KEY_REUSED",
        "IDEMPOTENCY_IN_FLIGHT",
        "FORK_NOT_FOUND",
        "SUBJECT_ERASED",
        "FOREIGN_UNAVAILABLE",
        "RUNSC_MISSING",
        "KVM_UNAVAILABLE",
        "NOT_IMPLEMENTED",
        "STORAGE_CORRUPT",
        "ENGINE_VERSION_MISMATCH",
        "ENGINE_UPGRADE_DIVERGED",
        "SCOPE_MISSING",
        "REASON_REQUIRED",
    ];

    /// Statuses fixed by docs/design/m1-core.md §4, plus UNAUTHENTICATED.
    const FIXED_STATUSES: [(&str, u16); 13] = [
        ("ROUTE_NOT_FOUND", 404),
        ("GATEWAY_TIMEOUT", 504),
        ("BAD_REQUEST", 400),
        ("PAYLOAD_TOO_LARGE", 413),
        ("DEAD_LETTER_NOT_FOUND", 404),
        ("DEAD_LETTER_ALREADY_RESENT", 409),
        ("TURN_NOT_FOUND", 404),
        ("UNAVAILABLE", 503),
        ("INTERNAL", 500),
        ("IDEMPOTENCY_IN_FLIGHT", 409),
        ("IDEMPOTENCY_KEY_REUSED", 422),
        ("TURN_FAILED", 500),
        ("UNAUTHENTICATED", 401),
    ];

    #[test]
    fn catalog_has_the_required_codes_and_statuses() {
        for name in BRIEF_CODES {
            assert!(ErrorCode::parse(name).is_some(), "{name} is missing");
        }
        for (name, status) in FIXED_STATUSES {
            assert_eq!(
                ErrorCode::parse(name).map(ErrorCode::http_status),
                Some(status),
                "{name}"
            );
        }
    }

    #[test]
    fn every_code_round_trips_through_its_string() {
        let mut seen = HashSet::new();
        for &code in ErrorCode::ALL {
            let name = code.as_str();
            assert!(seen.insert(name), "{name} appears twice");
            assert!(
                name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'),
                "{name}"
            );
            assert_eq!(ErrorCode::parse(name), Some(code));
            assert_eq!(code.to_string(), name);
            let v = serde_json::to_value(code).unwrap();
            assert_eq!(v, Value::String(name.to_owned()));
            assert_eq!(serde_json::from_value::<ErrorCode>(v).unwrap(), code);
        }
    }

    #[test]
    fn parsing_is_exact() {
        assert_eq!(ErrorCode::parse("actor_not_found"), None);
        assert_eq!(ErrorCode::parse(" ACTOR_NOT_FOUND"), None);
        assert_eq!(ErrorCode::parse("NO_SUCH_CODE"), None);
        assert!(serde_json::from_value::<ErrorCode>(json!("NO_SUCH_CODE")).is_err());
        assert!(serde_json::from_value::<ErrorCode>(json!(404)).is_err());
    }

    /// Reading JSON names the code it does not know, and reads a code that
    /// arrives escaped: an escaped string cannot be borrowed.
    #[test]
    fn a_reader_names_an_unknown_code_and_reads_an_escaped_one() {
        let err = serde_json::from_value::<ErrorCode>(json!("NO_SUCH_CODE"))
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("unknown variant `NO_SUCH_CODE`, expected one of `ACTOR_NOT_FOUND`"),
            "{err}"
        );
        let code: ErrorCode = serde_json::from_str(r#""ACTOR\u005fNOT_FOUND""#).unwrap();
        assert_eq!(code, ErrorCode::ActorNotFound);
    }

    #[test]
    fn every_code_has_an_error_status_and_a_one_line_hint() {
        for &code in ErrorCode::ALL {
            assert!((400..600).contains(&code.http_status()), "{code}");
            let hint = code.hint();
            assert!(!hint.is_empty() && !hint.contains('\n'), "{code}");
        }
    }

    #[test]
    fn serializes_to_the_documented_shape() {
        let e = ApiError::new(
            ErrorCode::CapabilityNotGranted,
            "billing is not allowed to call payments.internal",
        )
        .with_hint("kronik grant billing http:payments.internal --reason '...'");
        let expected = json!({"error": {
            "code": "CAPABILITY_NOT_GRANTED",
            "message": "billing is not allowed to call payments.internal",
            "hint": "kronik grant billing http:payments.internal --reason '...'",
            "docs": "kronik explain CAPABILITY_NOT_GRANTED",
        }});
        assert_eq!(serde_json::to_value(&e).unwrap(), expected);
        assert_eq!(e.to_json(), expected);
    }

    #[test]
    fn new_uses_the_default_hint_and_none_omits_it() {
        let e = ApiError::new(ErrorCode::StorageCorrupt, "bad crc");
        assert_eq!(e.hint.as_deref(), Some(ErrorCode::StorageCorrupt.hint()));
        assert_eq!(
            e.to_json()["error"]["hint"],
            ErrorCode::StorageCorrupt.hint()
        );

        let bare = ApiError { hint: None, ..e };
        let v = bare.to_json();
        assert_eq!(v["error"].get("hint"), None);
        assert_eq!(v["error"]["docs"], "kronik explain STORAGE_CORRUPT");
        assert_eq!(serde_json::from_value::<ApiError>(v).unwrap(), bare);
    }

    #[test]
    fn every_code_round_trips_as_an_api_error() {
        for &code in ErrorCode::ALL {
            let errors = [
                ApiError::new(code, "what happened"),
                ApiError::new(code, "what happened").with_hint("kronik doctor"),
                ApiError {
                    hint: None,
                    ..ApiError::from(code)
                },
            ];
            for e in errors {
                let text = serde_json::to_string(&e).unwrap();
                assert_eq!(
                    serde_json::from_str::<ApiError>(&text).unwrap(),
                    e,
                    "{text}"
                );
                assert_eq!(serde_json::from_value::<ApiError>(e.to_json()).unwrap(), e);
            }
        }
    }

    #[test]
    fn deserializing_ignores_docs_and_rejects_other_shapes() {
        let e: ApiError = serde_json::from_value(json!({"error": {
            "code": "TURN_FAILED",
            "message": "boom",
            "docs": "anything",
            "added_later": 1,
        }}))
        .unwrap();
        assert_eq!(e.code, ErrorCode::TurnFailed);
        assert_eq!((e.message.as_str(), e.hint.as_deref()), ("boom", None));
        assert_eq!(e.to_json()["error"]["docs"], "kronik explain TURN_FAILED");

        for bad in [
            json!({"error": {"code": "NO_SUCH_CODE", "message": "x"}}),
            json!({"error": {"code": "TURN_FAILED"}}),
            json!({"code": "TURN_FAILED", "message": "x"}),
        ] {
            assert!(
                serde_json::from_value::<ApiError>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn display_is_code_and_message() {
        let e = ApiError::new(ErrorCode::TurnFailed, "boom");
        assert_eq!(e.to_string(), "TURN_FAILED: boom");
    }

    /// `kronik explain IMPORT_NOT_ALLOWED` is the remediation deploy prints.
    /// It must match the allowlist: the two outgoing `wasi:http` imports are
    /// allowed, and the page must not send a reader to strip them.
    #[test]
    fn import_not_allowed_names_the_allowed_wasi_http_imports() {
        let text = ErrorCode::ImportNotAllowed.explain();
        assert!(
            text.contains("`wasi:http/types` and `wasi:http/outgoing-handler` at 0.2.x"),
            "{text}"
        );
        assert!(
            text.contains("are allowed") && text.contains("`http.fetch` effect"),
            "{text}"
        );
        assert!(
            text.contains(
                "`wasi:http/incoming-handler`, `wasi:filesystem` and `wasi:sockets` are denied"
            ),
            "{text}"
        );
        assert!(
            !text.contains("wasi:http` are denied") && !text.contains("denied in v0.1"),
            "must not deny every wasi:http import: {text}"
        );
        assert!(
            !text.contains("http-client") && !text.contains("must go through"),
            "must not tell the reader to use only the http-client interface: {text}"
        );
    }
}
