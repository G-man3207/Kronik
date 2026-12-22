# SECRET_EXTERNAL

This name is linked to an external secret manager. `secret set` and `secret delete` apply only to built-in secrets, so Kronik refuses both even in a dry run. It does not write or delete values in the external service.

Change or rotate the value using the backend's own authorized tools, then run `kronik secret refresh <name> --reason '...'`. To return future turns to the built-in store, an administrator can explicitly unlink the name. Unlinking does not redirect historical versions or make an old recorded value equal to the current one.

A foreign actor gets a linked name through the node's secret cache, and a fork uses the value the node holds for the fork point's link; neither answers with this code. Releases before 0.5.0 refused a linked name there with it.

`kronik secret restore` puts back a lost version of a linked secret as its scrub-only copy and does not answer this code; in 0.6.5 it answered it for every version of a linked secret.
