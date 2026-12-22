# tuna-remote-relay

`tuna-remote-bootstrap`: a small server with a stable node id, where a helper
and a sharer find each other. [How to run one](../../docs/bootstrap-node.md).

It is not an iroh relay. Sessions use iroh's public relays, and a Tuna-hosted
relay follows only if sessions need it. See `docs/security-model.md`.
