The turn used up its fuel, the deterministic CPU budget per turn (50 million by default). The turn failed: nothing it buffered was committed, and a failed message or timer is in dead letters. This code is the error code of the failed turn in `history` and in dead letters; an HTTP client gets `TURN_FAILED`. Fuel is deterministic, so the same input fails the same way again.

Typical causes: an endless or very long loop, a loop that waits for a time to pass (a clock does not move during a turn), or work that is too large for one turn.

JavaScript runs in an interpreter inside the component, so a TypeScript actor runs out first: an empty turn costs about 2.3 million fuel, a host call such as `ctx.now()` or `ctx.state.get(...)` 35 000 to 120 000, and a simple statement about 1 000. JSON costs about 110 fuel per byte to parse and as much again to write, so under the default limit a JSON body above about 200 KB that is parsed and written back does not fit a turn. Prefer few host calls with more in each. The actor guide has the table and the figures of the other languages (https://github.com/G-man3207/Kronik/wiki/Writing-actors#fuel-in-javascript), and how to wait with a timer (https://github.com/G-man3207/Kronik/wiki/Writing-actors#time-inside-a-turn).

To fix it, make the handler cheaper or split the work over several turns, or raise the actor type's fuel limit (M2):

    kronik limits set billing --fuel 100000000 --reason "invoices with many lines"

See also: `turn`, `dead-letters`.
