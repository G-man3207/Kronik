The request body or the message is larger than the limit, so it was rejected before any turn ran. Messages and state values are limited to 1 MiB each by default, and the limits can be set per actor type; the gateway and the API also limit the size of requests. This code exists, rather than `BAD_REQUEST`, because the request is otherwise valid: only its size is the problem.

For an actor type whose code imports `kronik:actor/blobs` (M25, the SDKs' blob API), an HTTP request body may be larger than a message: a body above the type's blob threshold becomes a blob, up to the type's upload size (64 MiB by default). A larger body gets this code, at once when its `Content-Length` says so, and the hint names the limit:

    kronik limits set media --upload-size 1Gi --reason "albums take camera originals"

To fix it, send less data, or raise the actor type's limits with `kronik limits set` (M2) if larger messages are expected.

On a cluster of more than one shard, a request for an actor whose shard another member leads crosses the cluster port with its body read whole, and that port carries at most 63 MiB of body. A larger body gets this code even below the type's upload size, and the message says the request was for another member's shard. Send less data in one request.

A message, a call or `kronik send` for an actor on a shard that another member leads crosses that port too, which takes at most 64 MiB of them at once. Messages go in batches under that. One that alone is larger, which only a `message_bytes` limit raised to about 64 MiB or more allows, gets this code and is not sent: a call or `kronik send` returns it, and a message that an actor sent is logged as refused by the sending member, keeps its mailbox row, and does not hold back the messages after it. Send less data in one message, or pass a blob (M25), which crosses the port in chunks of its own.

A follower forwarding a request to the leader's gateway refuses a response larger than 64 MiB with this code and does not keep reading it. The leader may already have answered. Send that request to the member that leads shard 0 to receive it.

Shard 0's leader reads the records of a shard that another member leads for a page of `GET /v1/events` and for a webhook of that shard's source. That answer may hold one record of the log's 128 MiB record limit. A larger answer gets this code rather than `NOT_LEADER`, and the webhook's stream waits at that record, with this code as its last error in `kronik events webhooks status`, until a replay or a restart instead of asking for it again.
