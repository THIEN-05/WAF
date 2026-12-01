# NATS emergency command stream

The worker publishes signed edge emergency commands through the JetStream stream
`WAF_EMERGENCY`. Provision it once with an operator credential before starting
the worker or edges. Run the one-time provisioner with an admin URL kept only
in the operator's shell/secret manager:

```sh
NATS_ADMIN_URL='nats://<operator-user>:<secret>@<nats-host>:4222' go run ./controlplane/cmd/nats-provision
NATS_ADMIN_URL='nats://<operator-user>:<secret>@<nats-host>:4222' go run ./controlplane/cmd/nats-provision -region <region> -edge-id <edge-uuid>
```

The first invocation creates/updates the bounded stream. The second also
creates the edge's durable, subject-filtered consumer. The admin URL must not
be reused as `NATS_URL` or `EDGE_NATS_URL`.

```text
name: WAF_EMERGENCY
subjects: edge.emergency.>
storage: file
retention: limits
max_age: 10m
max_bytes: 67108864
max_message_size: 65536
replicas: 1 for a single-node dev server; use the NATS cluster size in production
```

Runtime code intentionally does not create or update this stream. The worker
identity needs publish permission for `config.changed`, `config.updated`, and
JetStream publish requests for `edge.emergency.<region>.<edge-id>`. It needs
subscribe permission for `config.changed` and its request inbox. It must not
have stream or account administration permissions.

Each edge must use its own NATS identity. Its subscribe permissions should be
limited to `config.updated` and its exact subject
`edge.emergency.<assigned-region>.<assigned-edge-id>`, plus the JetStream
consumer-next and ACK protocol subjects for `WAF_EMERGENCY` and its assigned
durable consumer. It must not be allowed to publish emergency commands or
manage streams. Provision the durable consumer when enrolling an edge or grant
only the consumer-create permission scoped to that edge's durable name. Do not
share a wildcard edge credential across production edges.

Supply credentials through separate `NATS_URL` (worker) and
`EDGE_NATS_URL` (edge) URLs using the NATS URL user-info form. Production
processes reject a URL without a username and password. Keep these URLs in the
deployment secret manager; do not put them in Compose files, checked-in env
files, or logs. The local Compose NATS server remains unauthenticated for
development and integration tests.

The emergency publisher uses a stable JetStream message ID derived from the
signed command nonce. Consumers use one durable pull consumer per region/edge,
explicit ACK, a 30-second ACK wait, five delivery attempts, one unacknowledged
message at a time, and a bounded stream. The edge checks replay state, applies
the idempotent action, then persists the nonce and ACKs. A transient action or
replay-store error is NACKed with a delay; after a crash the action may be
retried, so handlers must remain idempotent. Invalid, expired, replayed, and
wrong-audience commands are terminally ACKed and reported by the verifier.
JetStream consumer delivery advisories still need an operational dead-letter
sink and alerting before production rollout.
