# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- `spec.lease` (`sessionLease`, `objectSerialization`, `duration`) on both
  trigger kinds, with controller-wide defaults `--session-lease`,
  `--object-serialization`, `--lease-duration`.
- Per-trigger session `Lease` (`<controller>-watch-<hash>`) with unique
  incarnation holders, bounded renewal and automatic session rebuild through
  the reconcile queue when the lease is lost (`runtime_sessions_lost_total`).
- Per-object serialization for `PiTrigger`: mailbox `ConfigMap` FIFO +
  object `Lease`, one worker Job per object at a time, FIFO across restarts
  and failovers, completion-driven draining via the
  `triggers.harikube.info/worker-finished-requeue` stamp.
- Durable, at-least-once `HTTPTrigger` delivery on the same mailbox layer
  (persist-before-ack, retry-forever on the head, backlog scan at session
  start / on stamp / every minute). `objectSerialization: false` keeps the
  previous in-memory queue.
- Per-stream watch cursors with `status.watchCheckpoints` (contiguous accepted
  prefix, flushed every 10s and on stop), explicit `410 Gone` recovery
  (`WatchHistoryExpired` Warning event, `runtime_watch_history_expired_total`).
- Worker isolation policy: the controller's own ServiceAccount can never be
  used by a worker Job; optional `--worker-service-account-allowlist` and
  `--worker-image-allowlist`; `--controller-service-account` is populated from
  the Downward API (`POD_SERVICE_ACCOUNT`).
- Incarnation (UID) fencing for Jobs, mailboxes, locks, status patches and
  timeout deletions, so re-applying a trigger under the same name never mixes
  with the previous incarnation.
- `MailboxWriteRejected` Warning event: a permanently rejected mailbox write
  (object too large) is dropped and reported instead of wedging the stream.
- Mailbox observability metrics: `mailbox_events_enqueued_total`,
  `mailbox_events_dropped_total` (must stay at zero), `mailbox_dequeues_total`,
  `mailbox_object_drains_total` (`dispatched`/`busy`/`full`/`empty`/`error`)
  and `mailbox_object_lock_conflicts_total`.
- Watch reconnect metrics: `runtime_watch_reconnects_total` labelled by stable
  reason (`closed`/`error`/`history_expired`) and result
  (`reopened`/`failed`/`stopped`).
- Runbook and guarantee documentation in `README.md`
  ("Leases, locking and delivery guarantees").

### Changed
- `spec.timeout` is measured from `metadata.creationTimestamp` for
  `HTTPTrigger` as well; already-expired triggers are deleted on first
  reconcile.
- A live session that latched a runtime `Error` is no longer restarted by the
  reconciler; it keeps retrying and flips back to `Running` on success.
- Failed worker Jobs record `status.errorReason` before requesting a drain
  (no self-inflicted optimistic-lock conflicts).
- The default bundle's distribution labeler uses
  `admissionregistration.k8s.io/v1 MutatingAdmissionPolicy` and therefore
  requires Kubernetes 1.36+; older clusters use the webhook described in
  `docs/admission-webhook-setup.md`.
- `exec_kubectl` worker extension no longer exposes the ServiceAccount token
  in `commandExecuted`/logs and rejects shell composition (`| < > \` $`).
- `delivery.timeout` CRD default fixed from `'10s'` (quoted) to `10s`.

### Deprecated
- `spec.agent.noExtensions` is ignored; the helper extensions are always
  injected. Remove it from manifests.

### Security
- Worker Jobs can no longer run as the controller ServiceAccount
  (privilege escalation through the PiTrigger spec).
- ServiceAccount bearer token is no longer echoed to the model in the
  `exec_kubectl` tool output.
