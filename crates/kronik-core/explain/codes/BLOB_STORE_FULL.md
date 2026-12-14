`[blobs] disk_reserve` keeps room for the log and defaults to twice
`[log] disk_reserve`. Below the reserve, the store stops writing new blobs.
The gateway refuses an upload that would become a blob with
`503 BLOB_STORE_FULL` before starting a turn.

When a turn's blob write hits the reserve, the worker retries with backoff
from 100 ms up to 30 s while the store is below the reserve.
`kronik_blob_turn_retries_total` counts the retries. The worker stops
retrying after five consecutive attempts that each start with room above
the reserve and still fill the store. The caller gets `BLOB_STORE_FULL`.

Free disk space or lower `[blobs] disk_reserve`. If the error says the turn
was not recorded, retry the request. If the turn is open, do not resend it.
Its `TurnBegin` is in the log. At the next start the node runs that turn
again with its recorded effects, ahead of the actor's later inputs.
Check the result with `kronik history <kind/key>`.

See also: `blob`.
