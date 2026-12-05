# serverless-kube-watch-trigger
A lightweight Kubernetes operator that turns **Kubernetes API server watch events into trigger sources** for serverless functions, AI workflows, and pi agent jobs. It allows you to declaratively define *when* and *how* webhooks, model calls, or pi-based workers should fire in response to changes in Kubernetes resources — without modifying the API server or deploying heavy eventing frameworks.

## Description
`Serverless-kube-watch-trigger` bridges the gap between **Kubernetes-native resource events** and **serverless workloads**.  
At its core, it watches selected Kubernetes resources (built-in or CRDs) using efficient watch streams, and then dispatches structured trigger events based on user-defined specifications. These triggers can launch serverless functions (e.g. OpenFaaS, Knative), send webhooks, call OpenAI-compatible AI model APIs, spawn pi agent Jobs, or integrate with external systems such as CI/CD pipelines or monitoring tools.

## Installation

Please follow the guide in the [release](https://github.com/HariKube/serverless-kube-watch-trigger/releases) section.

> Note: The default install manifests do not grant arbitrary list/watch RBAC for every possible watched resource kind — if your triggers will watch additional kinds (CRDs or built-in types), grant the controller additional list/watch RBAC for those kinds.

### Supported Kubernetes versions

| Component | Requirement |
| --- | --- |
| Controller, CRDs, RBAC | Kubernetes **v1.36+** (the client libraries track `k8s.io/api` v0.33; envtest runs against that version). |
| Default install bundle (`config/default`, `package/bundle-*.yaml`) | Kubernetes **v1.33+** — controller, CRDs and RBAC only. The operator runs single-worker mode with leader election by default. The distribution labeler is **not** deployed by default; see below. |
| Distribution labeler (optional, leaderless mode only) | Kubernetes **v1.36+** for the shipped CEL `MutatingAdmissionPolicy` (GA in v1.36): uncomment `distribution_mutating_policy.yaml` in `config/default/kustomization.yaml`. On v1.33-v1.35 use the `MutatingWebhookConfiguration` from [`docs/admission-webhook-setup.md`](docs/admission-webhook-setup.md) (or the `v1beta1`/`v1alpha1` policy with the matching feature gate), or set the `triggers.harikube.info/distribution` label explicitly on every trigger. |

The operator defaults to single-worker mode (`--enable-leader-election=true`), where the elected leader runs every trigger and no labeler is needed. To scale trigger processing across replicas, switch to leaderless (distributed partition) mode with `--enable-leader-election=false` — see [`docs/leaderless-mode.md`](docs/leaderless-mode.md) for setup and the guarantees it provides. Leaderless mode requires the `triggers.harikube.info/distribution` label on every trigger; without it every replica ignores unlabeled triggers until the session timeout cleanup fires.

The bundle's `MutatingAdmissionPolicyBinding` references the prefixed policy name (`serverless-kube-watch-trigger-trigger-distribution-labeler`); `config/default/kustomizeconfig/namereference.yaml` teaches kustomize about that reference, so keep it when you build your own overlay. The integration suite deploys the labeler explicitly (`00-operator` applies `config/default/distribution_mutating_policy.yaml`) and runs on kind v1.36.

#### How the distribution labeler works

Distributed mode routes each trigger to the replica that owns the partition named in its `triggers.harikube.info/distribution` label (`item-1`…`item-100`). The label is assigned at admission time, not by the controller, so the routing decision is stable and visible on the object itself:

- The repo ships a CEL `MutatingAdmissionPolicy` + `MutatingAdmissionPolicyBinding` (`config/default/distribution_mutating_policy.yaml`, Kubernetes v1.36+), commented out of the default kustomize bundle — enable it by uncommenting the resource line. On every `CREATE`/`UPDATE` of an `HTTPTrigger` or `PiTrigger` whose label is **absent** (guarded by a `matchConditions` expression), the policy computes a partition by sampling characters of the trigger's name (front, tail, and positions anchored to dashes, where name templates vary) plus the namespace length, mixes them with fixed weights, and writes `item-<1-100>`.
- The policy is **default-only**: because the `matchConditions` guard fires only when the label is missing, a label you set yourself (explicit placement or manual rebalancing) is never overwritten on create or update.
- CEL has no built-in hash function, so the expression is positional sampling, not a digest. It spreads realistic names — including equal-length UUID-style names — across all 100 partitions, but it is best-effort: an adversarial name template whose only varying characters fall between every sampled position can still collapse onto one partition. If you need a strict spread for such names, set the label explicitly and the policy will preserve it.
- On clusters older than v1.36 (or if you prefer a real digest), use the `MutatingWebhookConfiguration` from the doc below instead. The default single-worker (leader-elected) deployment does not consult the label at all, so the labeler is only needed for leaderless mode.

## Documentation

Additional operator documentation lives under [`docs/`](docs/):

- [`docs/admission-webhook-setup.md`](docs/admission-webhook-setup.md) — reference setup for assigning stable `triggers.harikube.info/distribution` labels to `HTTPTrigger` and `PiTrigger` resources, including the CEL `MutatingAdmissionPolicy` (shipped in the default bundle) and a `MutatingWebhookConfiguration` fallback for older clusters, for distributed partition mode.

### Leases, locking and delivery guarantees

The controllers use three independent locking layers; the session lease exists only in the distributed-partition deployment (for both `HTTPTrigger` and `PiTrigger` — the leader-elected single-worker deployment skips it, because leader election already guarantees a single owner), the other two are optional. All of them are built on Kubernetes primitives only (no external store), are owned by the trigger via `ownerReferences` (so they are garbage-collected with it), expire on their own if a replica crashes, and are released explicitly on every normal exit path.

| Layer | Object | Scope | Default | Purpose |
| --- | --- | --- | --- | --- |
| Reconcile annotation lock | annotation `triggers.harikube.info/lock-timestamp` on the trigger | one reconcile pass | **off** (`spec.lockDuration` enables it) | Prevents two replicas from running reconcile logic for the same trigger at the same time. |
| Session lease | `coordination.k8s.io/v1` `Lease` named `<controller>-watch-<hash>` in the trigger namespace, labelled `triggers.harikube.info/session-lease=true` | lifetime of the watcher session | **distributed-partition mode only** (both controllers; only the TTL is tunable via `spec.lease.duration`) | Guarantees exactly one live watcher per trigger across replicas; a replica that loses the lease stops its watcher immediately. Implemented once in `sessionRegistry` and shared by both controllers. |
| Per-object serialization (both controllers) | `Lease` `<trigger>-<hash>-lock` plus a mailbox `ConfigMap` `<trigger>-<hash>-mailbox` per watched object, labelled `triggers.harikube.info/trigger-kind=<PiTrigger\|HTTPTrigger>` | one dispatch / delivery / drain critical section | **on** (`spec.lease.objectSerialization`, `--object-serialization`) | `PiTrigger`: at most one worker Job per watched object at a time and FIFO dispatch of queued events by `resourceVersion`. `HTTPTrigger`: every accepted event is persisted to the mailbox **before** it is acknowledged, and deliveries for one object run one at a time in `resourceVersion` order under the object `Lease` (durable, at-least-once delivery). |

Delivery guarantees that follow from these layers (precise wording matters here — see the limits below):

* **At-least-once delivery of watch events to the dispatcher.** A Job that fails to be created is retried by the watcher backoff; events that arrive while an object is busy are durably queued in the mailbox `ConfigMap` and dispatched later. Every durable enqueue that is not immediately followed by a Job (lock held by another holder, duplicate of an already-finished Job) also stamps a drain request on the trigger, so a queued event always has a future wake-up even if the lock holder crashes before creating its Job and no Job completion will ever arrive. The last mailbox entry is removed with a `resourceVersion`/UID precondition, so an event accepted concurrently by another replica is never deleted together with an emptied mailbox. **Boundary:** an event is durable once it is either a Job or a mailbox entry.
* **Durable, at-least-once HTTP delivery** (when `objectSerialization` is on — the default): an `HTTPTrigger` event is durable once its mailbox write has committed, which happens before the reader reads the next event (a transient write failure blocks the reader with back-off; it never drops on its own — see the mailbox size bound below for the one exception). A mailbox entry is removed only after the endpoint answered successfully, so a pod restart, a session failover or an endpoint outage can delay a delivery but not lose it: every new session scans the trigger's mailboxes (uncached) on start, on a drain-request stamp and every minute, and delivers whatever is queued even if no new watch event ever arrives. Delivery failures retry forever on the same head (with the sustained-failure gate), so a dead endpoint stalls that object's queue — by design, since the alternative is reordering or loss. Objects are hashed onto `concurrency` workers, so a stalled object also delays the *other* objects that hash to the same worker (head-of-line blocking) until the head is delivered or the worker gives up on a contended lock after `2m` and hands the object back to the periodic scan; raise `concurrency` if independent objects must not wait on each other. While the head is failing the trigger reports `phase: Error` with the last error, but its session stays up and keeps retrying — the reconciler does not restart a live session on a runtime error (that would replay the event and reset `spec.timeout`); the phase flips back to `Running` on the next successful delivery. **Boundary:** the delivery and the dequeue are two operations. If the object lock is lost between them (renewal failure, pod death right after the 2xx) the next owner redelivers that one event; endpoints should therefore treat `(object, resourceVersion)` as an idempotency key. With `objectSerialization: false` the `HTTPTrigger` falls back to the in-memory queue: events accepted but not yet delivered are lost when the pod restarts, and are only re-observed if the watch is resumed from an earlier `resourceVersion`.
* **No concurrent worker Jobs for the same object** (when `objectSerialization` is on): the watcher, the mailbox drain and any failover replica all take the same object `Lease` before creating a Job, and the in-flight check lists Jobs through the **uncached** API reader (`triggers.harikube.info/object-key` annotation, non-terminal status) so a Job created a moment ago cannot be missed because the informer lags. The whole critical section runs under a context that expires `2s` before the lock TTL, so a slow API server cannot push a stale holder into *starting* a side effect after a peer may legally have taken over. **Boundary:** this is a client-side deadline, not server-side fencing — a Job `create` that was already submitted when the deadline hit can still commit *after* a peer has taken the lock. Job-name dedup only collapses replays of the **same** `resourceVersion`; if the late commit is for RV *n* while the new holder already created RV *n+1*'s Job, two workers for the same object run concurrently for that one object. Keep the lock TTL ≥ 3× your p99 API write latency to make this window negligible; it cannot be eliminated client-side.
* **FIFO per object.** The watcher routes every event for a given object to the same dispatch worker (hash of namespace/name), so ordering is established at ingestion even with `spec.concurrency > 1`. With serialization on, an `HTTPTrigger` reader appends every accepted event to the object's mailbox and only then advances its watch cursor; a delivery worker drains the mailbox head-first under the object `Lease`, so an endpoint only ever sees one request per object at a time and in `resourceVersion` order. When a `PiTrigger` backlog exists the newest event is appended to the mailbox and the oldest entry is dispatched, so a late arrival can never overtake an older one. Mailbox and `Lease` reads that feed these decisions bypass the informer cache (uncached API reader; writes keep their optimistic-lock preconditions), so a lagging cache can neither hide an older queued event nor make a replica believe it lost a Lease it still holds. A mailbox head whose Job already finished (replay after a restart) is popped and the drain continues with the next entry instead of waiting for a completion that already happened.
* **At most one live watcher per trigger**: in the single-worker (leader-elected) deployment this follows from leader election — only the elected leader reconciles and opens sessions, so no per-trigger fencing is spent. In the distributed-partition deployment a watcher session cannot start without first claiming the session Lease. Every session incarnation uses a unique Lease holder identity, so a torn-down session can never release its replacement's Lease. The lease expiry is computed from the time the acquisition request was *sent*, not when it returned; an acquisition that returns with less than one renew interval of TTL left is rejected (the Lease is released and the reconcile requeues) instead of starting a watcher that could outlive its Lease. The renewer schedules each renewal from the *remaining* lifetime (first renewal once a third of the TTL is consumed, measured from the request), enforces expiry on its own even if the renewal call itself never fails, and gives up as soon as a renewal cannot complete before the current TTL lapses; the session is then detached (its context is cancelled and the Lease is left to expire — the reader/worker goroutines exit asynchronously, bounded by their in-flight API call) and the trigger is re-queued through an internal recovery source so the reconcile loop rebuilds the session (or requeues with the remaining TTL if a peer now holds it). A trigger that reports `Running` but has no local session is always rebuilt on its next reconcile. **Boundary:** between the moment the TTL lapses and the moment the old watcher's stop completes there is a window of at most one bounded lease operation in which two watchers may be alive; events dispatched in that window are deduplicated by Job name, not prevented.
* **Watch resume is per stream and tied to durable acceptance.** Every namespace in `spec.namespaces` (or the single cluster-wide stream) is its own watch stream with its own cursor; a stream that drops is reopened from *its* last position, never from the newest `resourceVersion` seen on a sibling namespace (a quiet namespace B is not fast-forwarded past an unread event because namespace A was busy). Watch bookmarks advance both the cursor and the checkpoint, so a quiet stream does not fall behind the API server's watch-cache window between events. Each stream also keeps an **acceptance checkpoint**: the highest `resourceVersion` such that every event up to it has been durably accepted (Job created, mailbox entry committed, HTTP call answered, or filtered out). Right after the streams open, the session **persists this recovery floor before accepting its first event** — a crash ahead of the first periodic flush resumes from the floor, never from a heuristic cursor. Checkpoints are then flushed to `status.watchCheckpoints` every `10s` and on clean session stop with a UID/generation-fenced optimistic-lock patch, and the next session of the same generation resumes each stream from its checkpoint. For a local (same-cluster) watch with no persisted checkpoint — the very first start — the trigger's own `metadata.resourceVersion` is the starting position: the trigger object is created before any event the user expects, so its RV is a strict lower bound on those events and replaying from it cannot skip them. A remote watch (`watcherKubeconfigSecret`) has no such anchor; its first session performs a one-time list and starts at the list's `resourceVersion`, which becomes the persisted recovery floor — anything older than that moment on the remote cluster is out of scope and must be re-synced out of band if it matters. Once an incarnation has run (a checkpoint or an error position exists), the fallback cursor is the newest of the recorded error position, the trigger's resourceVersion (local watches) and the newest dispatched Job's watched-object resourceVersion, so an already-dispatched event is replayed rather than skipped. **Boundary:** a checkpoint is a contiguous prefix, so with `concurrency > 1` and an event stuck in a worker the checkpoint stays behind it; a restart then *replays* the already-dispatched newer events (deduplicated by Job name / idempotency key), it does not skip the stuck one.
* **Expired watch history is recovered explicitly, not retried.** When a stream gets `410 Gone`/`ResourceExpired` (on open, on reconnect or as an error event) the controller does **not** reopen from the same cursor. It lists the resource (`limit=1`) to learn the current `resourceVersion`, reopens the stream from there, resets the stream's checkpoint, emits a `Warning` event `WatchHistoryExpired` on the trigger with the skipped range and increments `<ns>_runtime_watch_history_expired_total{controller}`. The events between the old cursor and the new head are **lost from the watch's point of view** — that is the gap policy, made observable; alert on the metric and re-sync out of band (for example by touching the objects) if it fires.
* **Effectively-once at the Job level** is approximated by deterministic Job names (`<trigger>-<hash(object, resourceVersion)>`), so a duplicate dispatch of the same event is rejected by the API server (`WorkerJobDuplicate` event) instead of producing a second Job. It does not survive a Job being deleted and the same event being replayed.
* **`spec.maxJobs` is honoured on every dispatch path of the session owner**: the watcher, the FIFO backlog path and the completion-driven mailbox drain all reserve a slot from the same per-trigger counter before creating a Job; a drain that finds no free slot leaves the event queued and requeues the trigger. Mailbox drains run **only** in the replica that owns the session (a non-owner requeues the trigger and lets the owner pick the stamp up), so the counter is effectively trigger-wide. **Boundary:** the counter is process-local and refreshed from the API every `60s`, so a Job-completion callback that lands within one refresh window of a recount can transiently free a slot early; the next recount corrects it. During the one-lease-operation takeover window described above two owners may briefly exist and the limit may be exceeded by at most the number of in-flight dispatches of the dying owner. Treat `maxJobs` as a soft bound with a small transient overshoot, not a hard fence.

Operational details:

* All `Lease` API calls run under a 10s operation timeout; releases use a detached 5s context so they still complete when the caller context is already cancelled. Session renewals additionally run under a deadline equal to the current lease expiry.
* Acquisition retries API conflicts five times with a short backoff. If the conflict persists the caller requeues with a 1-2s jitter instead of failing the reconcile.
* `Lease` TTL is `spec.lease.duration`, falling back to `spec.lockDuration`, then `--lease-duration` (default `30s`). Object locks are clamped to `[20s, 2m]` because they only guard a short critical section. Keep the session TTL well above your API server's p99 write latency times three (one renewal must complete inside `duration/3`); session TTLs below `3s` are clamped up to `3s` (three times the `1s` renew floor) and logged.
* Reads of `Lease` objects and mailbox `ConfigMaps` go through the manager's uncached `APIReader`. If you wire the reconcilers yourself, keep `APIReader: mgr.GetAPIReader()` set on both; with a cache selector that excludes `Leases` a cache-only client would loop on `Get → NotFound / Create → AlreadyExists`.
* A mailbox is a single `ConfigMap`, so its backlog is bounded by the `1MiB` object size limit (roughly a few hundred to a few thousand events depending on object size). When a write is permanently rejected (the entry does not fit — `413 RequestEntityTooLarge` — or the API server reports it invalid) the controller does **not** block the stream forever: it drops that single event from the durable queue, emits a `Warning MailboxWriteRejected` event naming the object and `resourceVersion`, records the error in `status.errorReason`, and checkpoints past the event so a restart does not replay the same rejection. Transient errors (timeouts, 5xx, conflicts) still block the reader with back-off and never drop. The fix for repeated rejections is to drain faster (`maxJobs`, worker runtime, endpoint latency) or to reduce the watched object size (`spec.lease.objectSerialization: false` disables mailboxes entirely).
* **Mailbox contents are copies of the watched object.** Every queued entry embeds the full object as it was observed, so a `PiTrigger` or `HTTPTrigger` that watches `Secrets` (or any resource carrying sensitive data) writes that data into `ConfigMaps` in the trigger namespace. Restrict `get/list` on `configmaps` in that namespace accordingly, or disable `objectSerialization` for such triggers.
* **Pre-durability window.** An event is durable once it is a Job or a mailbox entry (`HTTPTrigger`: a mailbox entry). Between the watch delivering it and that write committing it lives only in memory. The session's recovery floor is persisted before the first event is accepted and then every `10s`, so a pod restart resumes from the last *accepted* RV and the usual outcome is a replay, not a loss. The residue is the crash window shorter than one event: an event accepted into memory microseconds before a kill may be neither persisted nor replayed if the floor was already at it. Keep `spec.lease.objectSerialization` on (the default) to make acceptance itself durable at ingestion.
* **Delete/recreate isolation.** Mailbox, object-lock **and worker-Job** names embed the trigger UID, mailboxes are only read/written when their `ownerReference` matches, worker Jobs carry `triggers.harikube.info/trigger-uid` (legacy Jobs without it are matched through their controller `ownerReference`), and a Job that already exists under the expected name is accepted as "already delivered" only after the uncached reader confirms it belongs to this incarnation. The `maxJobs` counter, the in-flight check, the restart cursor and the terminal-Job handler all ignore Jobs of other incarnations, and drain-request stamps / status patches are pinned to the incarnation (UID) and revision (optimistic lock) that was validated. A trigger deleted and recreated under the same name therefore starts with empty queues and full capacity; the old incarnation's mailboxes, locks and Jobs are garbage-collected with it and never drive the replacement's drains, counters or error status.
* **Fenced timeout deletion.** `spec.timeout` is measured from `metadata.creationTimestamp` for both kinds — a session rebuilt after a runtime error, a failover or a controller restart never restarts the clock, and a trigger whose lifetime already elapsed while no controller was running is deleted on its first reconcile instead of starting a session. The `spec.timeout` handlers delete the trigger with a `metadata.uid` precondition, so a handler that fires after the user re-applied the trigger under the same name cannot delete the replacement (the server answers `Conflict`, which is treated as "already gone").
* **Backlog recovery is part of the session, not of the reconcile.** With serialization on, both controllers persist every accepted event to the object mailbox **at ingestion** (the reader appends, then advances the stream checkpoint, then hands the object key to a dispatch worker). Nothing is ever only "in a worker's memory". Every session (whether started by a reconcile or by the controller's start-up replay) runs a backlog scanner that lists the trigger's mailboxes through the uncached reader when the session starts, whenever a drain-request stamp arrives and every minute as anti-entropy, and re-hints every non-empty mailbox it owns. A mailbox entry that survived a crash therefore always gets another dispatch attempt within a minute, without a stamp and without a new watch event. A `PiTrigger` worker that cannot dispatch a head (object lock held elsewhere, `maxJobs` reached) retries every `2s` for up to `2m` and then leaves the object to the scanner so one busy object cannot pin a worker.
* **Graceful shutdown.** On SIGTERM the manager stops accepting reconciles and both controllers run one shutdown pass: every running session is detached first (so no new session work can start), then all sessions are stopped **in parallel** — each stop cancels the watcher immediately, which unblocks the watch readers, dispatch workers and mailbox drains, and the final `status.watchCheckpoints` flush runs with its own `10s` timeout. On distributed-mode sessions the Lease renewer is joined (≤ 2s) and the session Lease released so a peer replica can take the trigger over without waiting for the TTL. The whole pass is bounded by a single `10s` deadline (plus the final checkpoint write), matching the Deployment's `terminationGracePeriodSeconds: 10`; anything still blocked after that is an in-flight API call that resolves on its own, and the next owner recovers from the last persisted checkpoint and the mailbox contents. The stop path is idempotent, so a session that was already stopped by the reconcile loop is not stopped twice.
* **Drains stop with the session.** A mailbox drain runs under a context bound to the owning session incarnation; when that session loses its fencing (distributed mode: the session Lease) mid-drain the drain stops before acquiring the next object lock, keeps the drain stamp, and the new owner continues. An `HTTPTrigger` delivery aborted by session loss (or by a lost object lock) is likewise treated as shutdown, not as an endpoint failure — it never flips the status of a healthy replacement session to `Error`; the undelivered entry stays in the mailbox for the next owner. HTTP object locks are kept alive during long deliveries (renewed at a third of the TTL); a renewal that fails cancels the in-flight request before a peer may legally take over.
* **Partition handoff is fail-closed (distributed mode).** A replica only advertises ownership of a partition *after* its claim has been committed to the `distribution-partition-map` ConfigMap — never speculatively, so `OwnsObject` never routes a trigger to a replica that has not provably claimed it. The liveness watchdog on that ConfigMap checks its deadman timer *inside* the watch loop, so a silent-but-open watch still triggers a wipe-and-restart of this replica's claims, letting peers reclaim promptly. And when a trigger's session cannot start during a partition change (the session Lease is held by a peer, or acquisition conflicts), the trigger is re-queued through the internal recovery source instead of being dropped — so a quiet trigger whose session was skipped is retried promptly rather than waiting for the next `--partition-refresh-period` tick. Together these mean a replica crash or a partition rebalance hands triggers over without leaving them unwatched.
* "Expired" always means the logical TTL (`renewTime + leaseDurationSeconds` in the past). Deleting a `Lease` object by hand is equivalent to an expiry for *acquirers*: the next acquirer recreates it. It does **not** fence a holder that is still alive — that holder keeps running until its next renewal fails, so two watchers can coexist for up to one renew interval after a manual delete. Deleting a mailbox `ConfigMap` by hand **loses the queued events** in it.
* A worker Job reaching a terminal state stamps `triggers.harikube.info/worker-finished-requeue=<timestamp>` on its `PiTrigger`. The session owner drains every mailbox of that trigger and acknowledges exactly that stamp with an optimistic-lock patch (a newer stamp written meanwhile survives) only when nothing is left pending; while any mailbox still has work it could not dispatch (lock held elsewhere, `maxJobs` reached, transient API error) the stamp is **kept** and the trigger requeues after `5s`, so the retry can never be forgotten. The same stamp is written by the watcher whenever it queues an event without creating a Job. On an `HTTPTrigger` the stamp simply asks the session owner to re-scan its mailboxes (`kubectl annotate httptrigger <name> triggers.harikube.info/worker-finished-requeue=$(date -u +%Y-%m-%dT%H:%M:%SZ) --overwrite` is the manual wake-up); it is acknowledged immediately because the scan itself is what retries.
* The session lease only exists in the distributed-partition deployment — the leader-elected single-worker deployment needs no redundant fencing and spends no API calls on it. Disabling object serialization trades safety for throughput: with `objectSerialization: false` events for the same object are dispatched / delivered concurrently and in watch order only (logged at watcher start), and `HTTPTrigger` delivery becomes in-memory (not restart-safe). Durable HTTP delivery costs roughly two extra API writes per event (enqueue, dequeue) plus one `Lease` acquire/release per object backlog; disable it for very high-volume, idempotent, loss-tolerant HTTP triggers. When `spec.lease` is omitted entirely, or a field inside it is omitted, the controller flags decide — the CRD applies no defaults, so a cluster with `--object-serialization=false` is not overridden by an empty `lease: {}` block.
* Metrics: `<ns>_runtime_sessions_lost_total{controller}` counts sessions torn down because of a lost session Lease (distributed-partition mode); a steadily increasing value means the TTL is too short for your API latency or replicas are fighting over partition ownership. `<ns>_runtime_watch_history_expired_total{controller}` counts watch streams that had to skip ahead after a `410` (each one is a potential gap, see above).
* **Failed worker Jobs** record `status.errorReason`/`errorResourceVersion` on the `PiTrigger` *before* the drain-request stamp is written (status patch, metadata patch, then the stamp), so the optimistic-lock status patch is never built from a revision the stamp just invalidated.

#### Runbook

| Symptom | Diagnosis | Action |
| --- | --- | --- |
| `Warning WatchHistoryExpired` events / `runtime_watch_history_expired_total` increasing | the event message names the stream (namespace or `*`) and the skipped `resourceVersion` range | The watch could not be resumed without a gap (controller was down longer than the API server's watch cache / etcd compaction window, typically ~5 min). Re-sync the affected objects out of band (e.g. annotate them) and shorten downtime / add replicas. |
| `status.watchCheckpoints` not advancing although events are flowing | `concurrency > 1` and one event stuck in a worker (a hanging endpoint, a Job that cannot be created) | The checkpoint is a contiguous prefix by design. Fix the stuck delivery; a restart in this state replays newer events (idempotent) rather than skipping the stuck one. |
| Trigger `Running`, no Jobs/HTTP calls | `kubectl get lease -n <ns> -l triggers.harikube.info/session-lease=true` — holder is a pod that no longer exists, or `sessions_lost_total` is climbing | Nothing if the holder's TTL is about to lapse; otherwise delete the Lease to let another replica take over. **Only do this when the holder pod is really gone** — deleting the Lease does not stop a live holder, it only lets a second one start. Raise `spec.lease.duration` if losses recur. |
| Mailbox `ConfigMap` keeps growing / stays non-empty | `kubectl get cm -n <ns> -l triggers.harikube.info/pitrigger-mailbox=true -o yaml` (`-l triggers.harikube.info/trigger-kind=HTTPTrigger` to narrow down); `PiTrigger`: check for a non-terminal Job with the same `triggers.harikube.info/object-key`; `HTTPTrigger`: check the trigger status / events for `retry failed` (the head is retried until the endpoint accepts it); both: an object `Lease` `<trigger>-<hash>-lock` with a live holder | `HTTPTrigger`: fix the endpoint; the queue resumes by itself. A stuck worker Job blocks the queue by design. Let it reach a terminal state (or lower `activeDeadlineSeconds`): the terminal transition stamps the trigger and the drain resumes. **Deleting** the Job removes the in-flight marker but produces no completion stamp — follow it with `kubectl annotate pitrigger <name> triggers.harikube.info/worker-finished-requeue=$(date -u +%Y-%m-%dT%H:%M:%SZ) --overwrite` to wake the drain (otherwise it waits for the next event on that object). A Lease held by a dead pod expires within its TTL (≤ 2m). |
| `Warning MailboxWriteRejected` events, `status.errorReason: durable queue write rejected…` | The watched object (copied into the mailbox) is too large for the remaining `ConfigMap` capacity, or the mailbox is full. | That event was dropped from the durable path. Shrink the watched object or drain faster; for very large objects run with `spec.lease.objectSerialization: false` (in-memory queue, no size bound) or trigger on a smaller companion resource. |
| `worker-finished-requeue` annotation never disappears | Controller logs `Mailbox drain left work pending` | Expected while work is pending (`maxJobs` reached or lock contention); it is deliberately kept until a drain finishes with nothing pending. Persisting errors in the log point at RBAC (`configmaps`, `leases`, `jobs` verbs) or API availability. |

#### Handling missed messages

The guarantee is **at-least-once within a bounded mailbox**, so "missed" has exactly three enumerable sources — each is observable and each has a defined recovery. There is no silent loss: every drop is a `Warning` event plus a metric.

| How a message can be missed | Signal | Recovery |
| --- | --- | --- |
| **Mailbox full / entry too large** — the backlog exceeds the `1MiB` `ConfigMap` bound, so the new event is dropped from the durable path and checkpointed past | `Warning MailboxWriteRejected` event naming the object and `resourceVersion`; `status.errorReason: durable queue write rejected…` | Drain faster (raise `maxJobs`, speed up workers/endpoints), shrink the watched object, or set `spec.lease.objectSerialization: false` for that trigger. Then re-drive the missed object by touching it (`kubectl annotate` / a no-op label bump) so a fresh event is emitted. |
| **Watch history expired** — the controller was down longer than the API server's watch-cache / etcd compaction window (typically ~5 min), so the stream resumed past a gap | `Warning WatchHistoryExpired` event with the skipped `resourceVersion` range; `<ns>_runtime_watch_history_expired_total{controller}` increments | Re-sync the affected objects out of band (annotate them) or accept the gap. Prevent recurrence: run ≥2 replicas and keep downtime below the compaction window. |
| **Pre-durability crash** — an event was in memory between the watch delivering it and its mailbox/Job write committing when the pod was killed | No event; bounded to at most the events in flight in one sub-second window; the watch resumes from the last persisted checkpoint, so the common outcome is a replay, not a loss | None needed in the replay case (the object is re-observed). To shrink the window keep `objectSerialization` on (acceptance is durable at ingestion). To eliminate it entirely you would need a different, unbounded-queue design — out of scope for this policy. |

**General recovery pattern:** because every watched object is re-driven by *any* new event on it, the universal way to recover a missed message is to **touch the object** (`kubectl annotate <kind> <name> trigger.example.com/resync=$(date +%s) --overwrite`). The resulting `Modified` event flows through the normal path. For a whole-namespace resync, list and re-annotate the objects you care about. Endpoints and worker Jobs must stay idempotent on `(object, resourceVersion)` because recovery, failover and mailbox replay can all deliver the same event twice.

Alert on the two metrics/events above; if neither is firing and the controller was not down, no message was missed.
| Two Jobs / two concurrent HTTP calls for the same object at once | `objectSerialization` disabled, or `APIReader` missing from a custom wiring of the reconciler | Enable serialization; keep `mgr.GetAPIReader()` wired on both reconcilers. |
| Events never reach a trigger that watches `ConfigMaps` or `Leases` | The trigger would otherwise see its own mailboxes / session and object Leases and feed back into itself; objects carrying the `pitrigger-mailbox`, `pitrigger-object-lock` or `session-lease` labels are skipped by both controllers | Expected; do not remove the label filter. |

#### Multi-replica annotation lock

Both `HTTPTrigger` and `PiTrigger` controllers support an optional annotation-based reconcile lease for multi-replica deployments:

* `spec.lockDuration` enables the lease logic for that trigger when set to a non-zero duration.
* The lease is stored on the trigger itself as `triggers.harikube.info/lock-timestamp` with an RFC3339 UTC timestamp.

When enabled, a replica must atomically write the annotation before starting trigger work. If another replica already holds an unexpired lease, the reconcile is **not dropped**: it returns `reconcile.Result{RequeueAfter: remaining}` and retries after the remaining lease window. If two replicas race to acquire the lease, the loser requeues with a short backoff and re-evaluates. After a successful reconcile the controller clears the annotation; if a pod crashes mid-flight, the timestamp expires naturally so another replica can safely resume.

#### Controller flags

| Flag | Default | Effect |
| --- | --- | --- |
| `--object-serialization` | `true` | Cluster-wide default for `spec.lease.objectSerialization` (both controllers). |
| `--lease-duration` | `30s` | Cluster-wide default lease TTL used when a trigger sets neither `spec.lease.duration` nor `spec.lockDuration`. |
| `--controller-service-account` | `$POD_SERVICE_ACCOUNT` | The controller's own ServiceAccount. `PiTrigger` worker Jobs in the controller namespace are never allowed to run as it (a worker that can create `PiTriggers` could otherwise borrow the controller's cluster-wide permissions). Set from the Downward API in the shipped manifests. |
| `--worker-service-account-allowlist` | *(empty = any)* | Comma-separated `name` or `namespace/name` entries; when set, `spec.agent.serviceAccountName` must match one (an empty field means `default`). Violations put the trigger in `Error` (`worker policy denied`). |
| `--worker-image-allowlist` | *(empty = any)* | Comma-separated image prefixes (e.g. `ghcr.io/acme/`); when set, `spec.agent.image` must start with one. |

Other flags (full list: `manager --help`):

| Flag | Default | Effect |
| --- | --- | --- |
| `--enable-leader-election` (`--leader-elect` is a deprecated alias) | `true` | `true` (default): the elected leader runs every trigger (single-worker mode; no labeler needed). `false`: leaderless distributed partition mode — all replicas run, each owning the triggers labelled with its partition. Requires the `triggers.harikube.info/distribution` label on every trigger; see [`docs/leaderless-mode.md`](docs/leaderless-mode.md) for setup and guarantees. |
| `--partition-refresh-period` | `4m` | Distributed mode only: how often replicas refresh/reclaim their partition state. |
| `--namespace`, `--label-selectors`, `--field-selectors` | *(all)* | Restrict which `HTTPTrigger`/`PiTrigger` objects this controller reconciles. |
| `--max-concurrent-reconciles`, `--httptrigger-max-concurrent-reconciles`, `--pitrigger-max-concurrent-reconciles` | `1` / inherit / inherit | Reconcile worker count per controller (watcher sessions are independent of this; `1` keeps reconcile ordering). |
| `--metrics-bind-address`, `--metrics-secure`, `--metrics-cert-path/-name/-key`, `--enable-http2` | `0` (off), `true`, *(self-signed)*, `false` | Metrics endpoint exposure and TLS. |
| `--health-probe-bind-address` | `:8081` | Liveness/readiness probes. |
| `--webhook-cert-path/-name/-key` | *(none)* | Only used when the optional admission webhook from `docs/admission-webhook-setup.md` is served by the manager. |

## Getting Started

### 📌 Overview

An `HTTPTrigger` watches a target Kubernetes resource (e.g., `Deployment` or any other Custom Resources), filters events, and sends HTTP requests when matching events happen.

A `PiTrigger` uses the same watch/filter/retry mechanics, but creates a Kubernetes Job that runs `pi` against the matching event payload.

Each trigger consists of:

* **Resource selector** (what to watch)
* **Event filters** (when to trigger)
* **Kind-specific execution target** (where to send or what to run)
* **Payload / runtime configuration** (what to send or how to execute)
* **Delivery / execution policies** (how to deliver or run)

---

### 🧱 Example

```yaml
apiVersion: triggers.harikube.info/v1
kind: HTTPTrigger
metadata:
  name: full-httptrigger-example
  namespace: default
spec:
  resource:
    apiVersion: apps/v1
    kind: Deployment
  namespaces: # Optional
    - default
    - kube-system
  labelSelectors: # Optional
    - app=frontend
    - tier=prod
  fieldSelectors: # Optional
    - metadata.name=my-deployment
  eventTypes: # Optional
    - ADDED
    - MODIFIED
    - DELETED
  eventFilter: 'ne .status.availableReplicas 0' # Optional
  concurrency: 5 # Optional
  sendInitialEvents: false # Optional
  lockDuration: 45s # Optional, enables annotation locking for this trigger using a 45s lease

  # Optional: point watcher loops at an alternate cluster by referencing a Secret (must contain kubeconfig under key "kubeconfig")
  watcherKubeconfigSecret:
    name: external-cluster-kubeconfig

  # --- Endpoint ---
  url: # Select one option
    static: "https://example.com/hook"
    # template: "https://example.com/hook/{{ .metadata.name }}"
    # service:
    #   name: webhook-svc
    #   namespace: default
    #   portName: https # Optional
    #   scheme: https # Optional 
    #   uri:
    #     template: "/hook/{{ .metadata.name }}"
  method: POST # Optional

  # --- Authentication ---
  auth:
    basicAuth: # Optional
      user: ci-bot
      secretKeyRef:
        name: webhook-pass
        key: password
    tls: # Optional
      caRef:
        name: webhook-ca
        key: ca.crt
      certRef:
        name: webhook-cert
        key: tls.crt
      keyRef:
        name: webhook-cert
        key: tls.key
      insecureSkipVerify: false

  # --- Headers ---
  headers:
    static: # Optional
      X-Static-Token: "fixed-token-value"
      X-Cluster-ID: "cluster-001"
    template: # Optional
      X-Resource-Name: "{{ .metadata.name }}"
      X-Resource-Namespace: "{{ .metadata.namespace }}"
    fromSecretRef: # Optional
      X-Api-Key:
        name: api-secret
        key: api-key
      X-Other-Token:
        name: extra-secrets
        key: token

  # --- Body ---
  body:
    contentType: application/json # Optional
    template: | # Optional
      {{ toJson . }}
    signature: # Optional
      header: X-Signature
      keySecretRef:
        name: sig-key
        key: key
      hmac:
        hashType: SHA512

  # --- Delivery ---
  delivery:
    timeout: 30s # Optional
    retries: 5 # Optional
```

---

### 🖍 Spec Details

#### 🎯 **Resource Selection**

| Field               | Description                                                                            |
| ------------------- | -------------------------------------------------------------------------------------- |
| `resource`          | Target resource kind + API version to watch.                                           |
| `namespaces`        | List of namespaces to watch.                                                           |
| `labelSelectors`    | Optional label selectors to filter resources.                                          |
| `fieldSelectors`    | Optional field selectors to filter resources.                                          |
| `eventTypes`        | Which events to trigger on (`ADDED`, `MODIFIED`, `DELETED`).                           |
| `eventFilter`       | Go template expression evaluated on objects. Return true to trigger. |
| `concurrency`       | Max parallel triggers.                                                                 |
| `sendInitialEvents` | Whether to emit initial events for existing objects.                                   |
| `lockDuration`      | Optional per-trigger annotation lease duration; a non-zero value enables annotation locking for that trigger. Also used as the session/object lease TTL when `lease.duration` is unset. |
| `lease`             | Optional lease tuning: `objectSerialization` (bool, default `true`; `HTTPTrigger`: durable mailbox delivery, one call per object at a time in `resourceVersion` order; `PiTrigger`: one Job per object at a time), `duration` (TTL of the session lease — distributed-partition mode only — and of object locks). See [Leases, locking and delivery guarantees](#leases-locking-and-delivery-guarantees). |
| `watcherKubeconfigSecret` | Optional Secret reference (LocalObjectReference). When set, the controller reads the Secret's `kubeconfig` data and uses it to point watcher loops at an alternate Kubernetes cluster; omit this field to preserve the default in-cluster watcher behavior. |

---

#### 🌐 **Endpoint**

One of:

* `url.static` - fixed URL
* `url.template` - URL template with Go template syntax
* `url.service` - service name + optional URI strategy (static/template)

`method` defines the HTTP verb (default: `POST`).

---

#### 🔐 **Authentication**

Under `auth`, you may configure one or more of:

* `basicAuth`:
  Uses username and password from a secret key reference.

* `tls`:
  mTLS configuration with CA, client cert, and key references.

---

#### 📨 **Headers**

Headers can be defined in three ways:

* `static`: fixed key/value pairs
* `template`: dynamic values using Go templates
* `fromSecretRef`: load header values from Kubernetes secrets

---

#### 🧰 **Body**

Controls the request payload.

| Field         | Description                                                                             |
| ------------- | --------------------------------------------------------------------------------------- |
| `contentType` | Content type of the body (default: `application/json`).                                 |
| `template`    | Go template to generate the request body. `{{ toJson . }}` dumps the full event object. |
| `signature`   | Optional HMAC or static signature added to a header.                                    |

---

#### 🚚 **Delivery**

| Field     | Description                             |
| --------- | --------------------------------------- |
| `timeout` | Maximum request duration (default: `10s`). |
| `retries` | Number of retry attempts on failure.    |

**Retry backoff.** Failed attempts are retried with an exponentially growing
delay between attempts, starting at `1s` and doubling up to a `30s` cap. Every
attempt also honors the per-request `timeout`.

**Sustained-failure gate.** After `3` consecutive failed deliveries the operator
activates a *delivery gate* that spaces out further deliveries to a failing
endpoint, growing from `1s` up to `30s` per delivery. The gate is keyed per
trigger and persists across watcher session restarts, so an endpoint that keeps
failing is not hammered again by a recovering watcher replaying events. Any
successful delivery resets the gate.

**Observability.** Metrics are registered on the controller-runtime `/metrics` endpoint (they are disabled by default in the install manifests—enable the optional metrics service/patches in the install bundle to expose `/metrics`).

The operator exports delivery, runtime and PiTrigger job metrics under the `serverless_kube_watch_trigger` namespace; key measured families are:

| Metric                                      | Labels                                      | Meaning |
| ------------------------------------------- | ------------------------------------------- | ------- |
| `delivery_calls_total`                      | `kind`, `trigger`, `method`, `result`, `status_code` | Outgoing endpoint calls by outcome (success/error) and HTTP status code. |
| `delivery_calls_failed_total`               | `kind`, `trigger`, `method`, `reason`       | Failed calls with legacy reason (`request` vs `status`). |
| `delivery_calls_failed_class_total`         | `kind`, `trigger`, `method`, `class`        | Failed calls classified by a stable, low-cardinality HTTP/transport class (see note). |
| `delivery_call_duration_seconds`            | `kind`, `trigger`, `method`, `result`       | Call latency histogram. |
| `delivery_retries_total`                    | `kind`, `trigger`, `method`, `result`       | Number of retry attempts. |
| `delivery_backoffs_total`                   | `kind`, `trigger`                           | Times deliveries were spaced out by the sustained-failure gate. |
| `runtime_controllers_running`              | `controller`                                | Gauge of active controller sessions/workers by controller. |
| `runtime_sessions_lost_total`               | `controller`                                | Sessions torn down because their session Lease could not be renewed or was taken over. |
| `runtime_watch_history_expired_total`       | `controller`                                | Times a watch stream resumed from the current resourceVersion because the stored cursor expired (HTTP 410); events in the gap were not delivered. |
| `runtime_watch_reconnects_total`            | `controller`, `reason`, `result`            | Watch stream reconnection attempts by stable reason (`closed`, `error`, `history_expired`) and result (`reopened`, `failed`, `stopped`). |
| `runtime_reconciles_running`                | `controller`                                | Gauge of concurrently running reconcile calls by controller. |
| `runtime_watcher_goroutines_running`        | `controller`                                | Gauge of watcher goroutines currently running by controller. |
| `mailbox_events_enqueued_total`             | `kind`, `trigger`                           | Events durably written to the per-object mailbox (durable mode). |
| `mailbox_events_dropped_total`              | `kind`, `trigger`                           | Accepted events permanently rejected by the API server and dropped from the durable queue (usually the watched object exceeds the ConfigMap size limit). **Must stay at zero**; every drop also raises a `MailboxWriteRejected` warning event. |
| `mailbox_dequeues_total`                    | `kind`, `trigger`                           | Mailbox head entries popped after their Job/HTTP delivery completed. |
| `mailbox_object_drains_total`               | `kind`, `trigger`, `result`                 | Per-object mailbox drain cycles by outcome (`dispatched`, `busy`, `full`, `empty`, `error`). |
| `mailbox_object_lock_conflicts_total`       | `kind`, `trigger`                           | Drains that could not acquire the per-object lock because another holder was inside the critical section. |
| `pitrigger_jobs_running`                    | `trigger`                                   | Gauge of Pi worker Jobs currently running or reserved, per trigger. |
| `pitrigger_job_duration_seconds`            | `trigger`, `outcome`                        | Duration of PiTrigger worker Jobs (dispatch → terminal). |
| `pitrigger_job_terminals_total`             | `trigger`, `outcome`, `reason`              | Counts of PiTrigger job terminal outcomes and stable reasons. |
| `pitrigger_job_requeues_total`              | `trigger`, `reason`                         | Times PiTrigger jobs were requeued by stable reason. |

Note: the `kind` label denotes the delivery/trigger type (e.g. `httptrigger` for HTTP deliveries, `pitrigger` for PiTrigger-related deliveries); `trigger` is always the trigger's `namespace/name`.

Stable HTTP/transport failure class labels include (high-level): `timeout`, `network`, `request_error`, `client_error`, `server_error`, and `status_unknown` — these are exported via `delivery_calls_failed_class_total` for low-cardinality aggregation while the legacy `reason` label still exposes `request` vs `status` in `delivery_calls_failed_total`.

---

### ⚡ Usage Tips

* Use `{{ toJson . }}` to include the **entire event** as JSON in the body.
* Combine `eventFilter` with label/field selectors for fine-grained control.
* TLS and BasicAuth can be used together if the target requires both mutual TLS and credentials.
* Upon any error, the operator first updates the trigger's status field. It then tries to restart the watcher, resuming from the status.lastResourceVersion.

---

### 🚀 Apply the Trigger

```bash
kubectl apply -f full-httptrigger-example.yaml
```

Then modify or create a matching `Deployment` — the webhook endpoint will receive JSON payloads for every matching event.

---

## 🧠 PiTrigger

`PiTrigger` reuses the same Kubernetes watch semantics as `HTTPTrigger`, but instead of calling an endpoint directly it spawns a Kubernetes Job that runs `pi` directly for each matching event.

### Example

```yaml
apiVersion: triggers.harikube.info/v1
kind: PiTrigger
metadata:
  name: deployment-investigator
  namespace: default
spec:
  resource:
    apiVersion: apps/v1
    kind: Deployment
  namespaces:
    - default
  eventTypes:
    - ADDED
    - MODIFIED
  eventFilter: 'ne .status.availableReplicas 0'
  lockDuration: 5m # Optional, enables annotation locking for this trigger using a 5m lease
  # Recommended: set lockDuration ≈ spec.timeout + 5s so the reconcile lease slightly outlives the PiTrigger watcher/session timeout.
  lease: # Optional, all fields default to the controller flags; the session lease itself applies only in distributed-partition mode
    objectSerialization: true # one worker Job per watched object at a time, FIFO backlog in a mailbox ConfigMap
    duration: 30s             # TTL for the session lease and object locks
  # Optional: point watcher loops at an alternate cluster by referencing a Secret (must contain kubeconfig under key "kubeconfig")
  watcherKubeconfigSecret:
    name: external-cluster-kubeconfig
  timeout: 24h # Optional, limits the watcher/session lifetime for this PiTrigger (enforced from trigger creation timestamp; not reset on reconcile)
  agent:
    image: docker.io/mhmxs/pi-agent-empty:latest
    configSecretRef:
      name: pi-agent-config
    promptsConfigMapRef:
      name: pi-agent-prompts
    skillsConfigMapRef:
      name: pi-agent-skills
    provider: openai
    model: gpt-4o-mini
    prompt: "Review the triggering Kubernetes event and summarize the most important changes."
    workingDir: /workspace
    timeout: 10m
    serviceAccountName: pi-agent-worker
    imagePullPolicy: IfNotPresent
    env:
      - name: PI_ENVIRONMENT
        value: production
    envFrom:
      - secretRef:
          name: pi-agent-credentials
    resources:
      requests:
        cpu: 100m
        memory: 256Mi
      limits:
        cpu: 500m
        memory: 512Mi
    backoffLimit: 3
    activeDeadlineSeconds: 1800
    ttlSecondsAfterFinished: 600
```

### Supporting Secret and ConfigMaps

`PiTrigger` expects one Secret and two ConfigMaps for the pi runtime mounted into each worker Job.

#### Example agent config Secret

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: pi-agent-config
  namespace: default
type: Opaque
stringData:
  settings.json: |
    {
      "provider": "freetoken",
      "model": "gtp-oss-20b"
    }
  models.json: |
    {
      "providers": {
        "freetoken": {
          "baseUrl": "http://172.17.0.1:1919/v1",
          "api": "openai-completions",
          "apiKey": "lm-studio",
          "models": [
            {
              "id": "gtp-oss-20b",
              "input": ["text"]
            }
          ]
        }
      }
    }
  models-store.json: |
    {}
  auth.json: |
    {}
```

#### Example prompts ConfigMap

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: pi-agent-prompts
  namespace: default
data:
  review.md: |
    Review the triggering Kubernetes event and summarize the most important changes.
```

#### Example skills ConfigMap

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: pi-agent-skills
  namespace: default
data:
  SKILL.md: |
    # Example skill
    Use this directory for custom worker skills loaded by PiTrigger jobs.
```

Sample manifests are also available under `config/samples/`.
**Worker isolation.** The worker Role lets a worker create `PiTriggers`, and a `PiTrigger` chooses the ServiceAccount its Job runs as — which is why the controller enforces a worker policy: a worker Job may never run as the controller's own ServiceAccount (`--controller-service-account`, set from the Downward API in the shipped manifests), and operators can pin the allowed ServiceAccounts (`--worker-service-account-allowlist`) and image prefixes (`--worker-image-allowlist`). Triggers that violate the policy go to `Error` with reason `worker policy denied`; the check runs again when every Job is built. Prefer running workers in their own namespaces with the unprefixed sample RBAC rather than in the controller namespace, and keep `--worker-service-account-allowlist` set in multi-tenant clusters.

The default install rendered from `config/default` now includes the PiTrigger worker ServiceAccount plus its Role, RoleBinding, ClusterRole, and ClusterRoleBinding. Because `config/default` applies a `namePrefix`, the rendered worker ServiceAccount name becomes `serverless-kube-watch-trigger-pi-agent-worker` by default. The standalone example at `config/samples/pi-agent-worker-rbac.yaml` is still available when you want to install the worker RBAC separately into another namespace and keep the unprefixed name `pi-agent-worker`.

### Ephemeral PiTrigger Sessions & Sleep/Wake Agent Orchestration

HariKube supports a zero-idle, event-driven pattern for multi-agent workflows using **session Secrets plus short-lived worker `PiTrigger`s**. This is distinct from `spec.lockDuration`, which still applies only to the optional per-trigger reconcile lease described above.

Instead of keeping heavy agent processes, long-lived WebSocket connections, or external polling loops continuously running in memory, agents can persist session state in Kubernetes, create temporary worker watchers, and yield compute resources entirely until woken up.

#### How It Works

1. **Create or Update the Session Secret:** When a parent agent hibernates, it first writes the session context and worker plan into a Kubernetes Secret.
2. **Refetch the Secret for Its UID:** The flow then reads that Secret back so the real Kubernetes UID is known and can be used for owner references.
3. **Create Secret-Owned Worker Watchers:** Only after that second pass does the parent create one worker `PiTrigger` per pending sub-agent, with each worker trigger owned by the session Secret.
4. **Job-Watch Fan-Out:** Each worker `PiTrigger` watches the matching worker Job, and when needed creates the `pi` Job for that worker flow with the trigger event/metadata injected as a base64 environment payload; those worker resources are owned by the `PiTrigger`, not directly by the Secret.
5. **Timeout-Bounded Sessions:** `spec.timeout` limits the lifetime of the worker watcher/session and is enforced from the trigger's creation timestamp (it is not restarted on each reconcile); when it expires the controller emits a final deleted-event timeout cleanup (PiTrigger: a final cleanup Job/message; HTTPTrigger: a deleted-event timeout callback/message) and then removes the timed-out trigger.
6. **State Reload & Resume:** When a worker reports back, the wake-up flow reads the stored session Secret, records the result, and resumes the parent with the accumulated context.
7. **Terminal Cleanup by Secret Deletion:** Final cleanup deletes the session Secret, which garbage-collects the Secret-owned worker `PiTrigger`s; each `PiTrigger` then cleans up its owned Jobs.

#### What Is It Good For?

* **Zero-Idle Multi-Agent Workflows:** Run complex multi-step AI pipelines without paying for idle server time. Agents only consume resources when actively processing data.
* **Resilient Distributed Checkpointing:** Since execution state is committed to Kubernetes objects (for example, Secrets) before sleeping, agents can survive node restarts, rescheduling, or pod evictions without losing progress.
* **Leaderless Parallel Concurrency:** Bypasses traditional single-leader `etcd` bottlenecks. Hundreds of transient triggers can reconcile simultaneously across independent storage partition workers.
* **No External Queue Dependencies:** Eliminates the need for Redis, Celery, or external pub/sub brokers. Session persistence, watch fan-out, and cleanup stay inside native Kubernetes objects and controller workflows.
* **Native RBAC & Network Security:** Ephemeral agent triggers inherit standard Kubernetes security semantics out of the box—no custom permission systems required.

### Building a custom PiTrigger worker image

Because `PiTrigger` now runs `pi` directly in the Job container, the worker image can use a normal `pi` image `ENTRYPOINT`.

A good baseline looks like this:

```dockerfile
FROM node:24-bookworm-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends bash ca-certificates git ripgrep \
  && rm -rf /var/lib/apt/lists/*
RUN npm install -g --ignore-scripts @earendil-works/pi-coding-agent

# Required: the controller always starts the worker with these three helper
# extensions (see hack/pi-agent/extensions in this repository). Copy them to
# exactly this path or the worker fails at startup.
COPY hack/pi-agent/extensions/pitrigger-input.ts \
     hack/pi-agent/extensions/job-status.ts \
     hack/pi-agent/extensions/kubernetes-service-discovery.ts \
     hack/pi-agent/extensions/kubectl-lib.mjs \
     /root/.pi/agent/extensions/

WORKDIR /workspace
ENTRYPOINT ["pi"]
```

You need:

* the `pi` CLI
* the controller-injected helper extensions at `/root/.pi/agent/extensions/` (`pitrigger-input.ts`, `job-status.ts`, `kubernetes-service-discovery.ts` and `kubectl-lib.mjs`, which `job-status.ts` imports) — the controller passes them as `--extension <path>` on every Job, unconditionally
* any OS tools your prompts or skills need (`bash`, `git`, `ripgrep`, etc.)
* an existing working directory such as `/workspace`

The simplest way to get all of this right is to build from [`hack/pi-agent/Dockerfile`](hack/pi-agent/Dockerfile), which is what `docker.io/mhmxs/pi-agent-empty` is built from.

Optional extensions can still be baked into the image, for example:

```dockerfile
FROM node:24-bookworm-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    git \
    ripgrep \
  && rm -rf /var/lib/apt/lists/*

RUN npm install -g --ignore-scripts @earendil-works/pi-coding-agent

# Required helper extensions (see the minimal image above)
COPY hack/pi-agent/extensions/*.ts hack/pi-agent/extensions/*.mjs /root/.pi/agent/extensions/

# Optional: bake extensions directly into the image
# RUN npm install -g --ignore-scripts pi-graft

WORKDIR /workspace
ENTRYPOINT ["pi"]
```

Build and push it like any other container image:

```bash
docker build -t ghcr.io/<your-org>/pi-trigger-worker:latest -f Dockerfile.pi-worker .
docker push ghcr.io/<your-org>/pi-trigger-worker:latest
```

Then reference it from `spec.agent.image`.

### Including extensions

| Tool | Reason | Where to find |
| --- | --- | --- |
| `exec_kubectl` | Run one bounded in-cluster `kubectl` command from a worker. | `hack/pi-agent/exec-kubectl.ts` |
| `resolve_subagent_defaults` | Resolve worker delegation defaults from runtime env or legacy prompt prefix. | `hack/pi-agent/subagent-defaults.ts` |
| `decision_maker` | Validate whether work should stay local or be delegated. | `hack/pi-agent/decision-maker.ts` |
| `headless` | Run one bounded dependent task in a separate headless `pi` process. | `hack/pi-agent/headless.ts` |
| `create_pitrigger` | Create or prepare a standalone `PiTrigger`, optionally reusing runtime sub-agent defaults for namespace and agent settings. | `hack/pi-agent/create-pitrigger.ts` |
| `prepare_session_hibernation` | Generate session Secret and worker PiTrigger manifests for delegated flows. | `hack/pi-agent/prepare-session-hibernation.ts` |
| `process_session_wakeup` | Fold a worker report back into stored session state. | `hack/pi-agent/process-session-wakeup.ts` |
| `hibernate_session` | Persist a parent session and create delegated worker PiTriggers. | `hack/pi-agent/session-backup.ts` |
| `handle_session_wakeup` | Fetch wake-up state from Kubernetes and persist the updated session Secret. | `hack/pi-agent/session-wakeup.ts` |
| `choose_execution_mode` | Choose `stay-local`, `headless`, or `delegate` using shared timeout rules. | `hack/pi-agent/execution-mode.ts` |
| `orchestrate_subagent_execution` | Combine execution-mode selection with optional delegation/hibernation setup. | `hack/pi-agent/subagent-orchestrator.ts` |
| `exit_pi` | Terminate the worker process cleanly after state is persisted or intentionally abandoned. | `hack/pi-agent/exit.ts` |

The worker image also bundles runtime-skill extensions that PiTrigger workers add automatically and that do not register tools directly:

| Extension | Runtime skill(s) | Reason | Where to find |
| --- | --- | --- | --- |
| `pitrigger-input` | `pi-trigger-runtime-input`, `pi-subagent-defaults-runtime` | Decode injected PiTrigger payloads once at startup and publish them as runtime skills. | `hack/pi-agent/pitrigger-input.ts` |
| `kubernetes-service-discovery` | `kubernetes-service-discovery-runtime` | Query Kubernetes discovery once at startup and publish the service-related API kinds available in the current cluster. | `hack/pi-agent/kubernetes-service-discovery.ts` |

You can load pi extensions in two ways:

#### Bake extensions into the image

Install them with `npm install -g` during image build:

```dockerfile
RUN npm install -g --ignore-scripts @earendil-works/pi-coding-agent
RUN npm install -g --ignore-scripts pi-graft
```

Then explicitly enable them in the trigger:

```yaml
agent:
  extensions:
    - npm:pi-graft
```

> `noExtensions` is accepted by the API for compatibility but is **not** passed to `pi`: the controller always loads its helper extensions plus everything in `extensions`, and does not pass `--no-extensions` (which would also disable the helpers). Ambient extensions baked into the image are therefore always loaded; control them by what you put in the image.

#### Mount prompts and skills dynamically

Use `promptsConfigMapRef` and `skillsConfigMapRef` to provide runtime content without rebuilding the image. The controller mounts them into the worker home under:

* `~/.pi/agent/prompts`
* `~/.pi/agent/skills`

This is the easiest way to ship team-specific prompts, reusable skills, or per-environment customizations.

### Image and runtime notes

* `configSecretRef` is mounted into the worker home as the pi agent config directory.
* `promptsConfigMapRef` and `skillsConfigMapRef` are mounted on top of that same worker home.
* `provider`, `model`, and `extensions` are passed to `pi` as container args (`noExtensions` is ignored, see above).
* `prompt` (optional) is prepended to the controller-generated worker prompt and becomes the worker's prompt prefix.
* `workingDir` is applied as the container working directory.
* Trigger-level `spec.timeout` limits the watcher/session lifetime for the trigger and is enforced from the trigger's creation timestamp (not reset on reconcile); when it expires the controller emits a final deleted-event timeout cleanup (PiTrigger: final cleanup Job/message; HTTPTrigger: deleted-event timeout callback/message) before deleting the trigger.  Recommended: for safe handover, set the trigger's `spec.lockDuration` to `spec.timeout + 5s` so the reconcile lease slightly outlives the PiTrigger watcher/session timeout.
* Agent-level `spec.agent.timeout` limits worker runtime by defaulting `activeDeadlineSeconds` when that field is not set explicitly.
* `ttlSecondsAfterFinished` defaults to `86400` seconds (`24h`) when unset.
* `workingDir` should exist in the image, for example `/workspace`.
* If your prompts run shell commands, install the required binaries in the image.

### PiTrigger fields

`PiTrigger` supports the same:

* resource selection (`resource`, `namespaces`, `labelSelectors`, `fieldSelectors`, `eventTypes`, `eventFilter`)
* watcher controls (`concurrency`, `sendInitialEvents`, `timeout`, `lockDuration`, `lease`, `watcherKubeconfigSecret`)
* status handling and automatic watcher restart behavior

In addition, `spec.timeout` controls the watcher/session lifetime and is enforced from the trigger's creation timestamp (not reset on reconcile); `spec.agent` defines the spawned worker Job:

| Field | Description |
| --- | --- |
| `image` | Required container image used for the spawned pi worker Job. |
| `configSecretRef` | Required Secret mounted into `~/.pi/agent`; it must contain `settings.json`, `models.json`, `models-store.json`, and `auth.json`. |
| `promptsConfigMapRef` | Required ConfigMap mounted into `~/.pi/agent/prompts`. |
| `skillsConfigMapRef` | Required ConfigMap mounted into `~/.pi/agent/skills`. |
| `provider` | Optional pi provider passed to the spawned `pi` process. |
| `model` | Optional pi model passed to the spawned `pi` process. |
| `prompt` | Optional string prefixed to the controller-generated worker prompt (becomes the worker's prompt prefix). |
| `workingDir` | Optional working directory used by the worker container. |
| `noExtensions` | Deprecated, ignored by the controller (kept for API compatibility). The worker always loads the controller helper extensions and `extensions`. |
| `extensions` | Optional explicit pi extensions to load for the worker. |
| `timeout` | Optional worker runtime limit that defaults `activeDeadlineSeconds` when not set explicitly. |
| `serviceAccountName` | Optional ServiceAccount override for spawned Jobs. |
| `imagePullPolicy` | Optional pull policy for the worker image. |
| `env` | Optional extra environment variables added to the worker container. |
| `envFrom` | Optional bulk environment imports from Secrets or ConfigMaps. |
| `resources` | Optional CPU and memory requests and limits for the worker container. |
| `backoffLimit` | Optional Kubernetes Job retry limit for a failed worker. |
| `activeDeadlineSeconds` | Optional maximum total runtime for a worker Job. |
| `ttlSecondsAfterFinished` | Optional automatic cleanup TTL for completed Jobs; defaults to `86400` seconds (`24h`) when unset. |

### Notes

* Each matching event is rendered as base64-encoded JSON in `PI_TRIGGER_INPUT_BASE64`, and the worker's PiTrigger delegation defaults are rendered as base64-encoded JSON in `PI_SUBAGENT_DEFAULTS_BASE64`, before the operator creates a Job to run `pi`.
* The bundled `pitrigger-input.ts` extension decodes both environment variables once at startup, fails fast if either is missing, and publishes dynamic `pi-trigger-runtime-input` and `pi-subagent-defaults-runtime` skills with the decoded runtime payloads.
* The bundled `kubernetes-service-discovery.ts` extension queries Kubernetes discovery once per worker execution and publishes `kubernetes-service-discovery-runtime`, a runtime skill listing the service-related API kinds available in the current cluster.
* The bundled helper skill `hack/pi-agent/kubernetes-service-discovery.md` tells workers to prefer that runtime snapshot over guessing which service CRDs exist.
* The bundled helper skill `hack/pi-agent/create-pitrigger.md` documents the standalone `create_pitrigger` extension and when to prefer the higher-level session helpers instead.
* In session-hibernation fan-out, worker `PiTrigger`s are created in a second pass after the session Secret exists and its UID has been read back; the Secret owns those worker triggers, and each worker `PiTrigger` owns its own Job.
* Use `promptsConfigMapRef` and `skillsConfigMapRef` to ship custom prompts and skills with the worker image.
* The Job keeps the image `ENTRYPOINT` and passes `pi` runtime options through container args.

---

### 🧪 Debugging

* Use `kubectl describe httptrigger <name>` or `kubectl describe pitrigger <name>` to inspect status and events.
* Check controller logs for the trigger type you are debugging, and inspect spawned PiTrigger Jobs with `kubectl get jobs` / `kubectl logs job/<name>` when using `PiTrigger`.
* Use `toPrettyJson` in templates to make payloads human-readable during testing.

## Development

### Prerequisites
- go version v1.24.0+
- docker version 17.03+.
- kubectl version v1.11.3+.
- Access to a Kubernetes v1.11.3+ cluster.

### To Deploy on the cluster
**Build and push your image to the location specified by `IMG`:**

```sh
make docker-build docker-push IMG=<some-registry>/serverless-kube-watch-trigger:tag
```

**NOTE:** This image ought to be published in the personal registry you specified.
And it is required to have access to pull the image from the working environment.
Make sure you have the proper permission to the registry if the above commands don’t work.

**Install the CRDs into the cluster:**

```sh
make install
```

**Deploy the Manager to the cluster with the image specified by `IMG`:**

```sh
make deploy IMG=<some-registry>/serverless-kube-watch-trigger:tag
```

> **NOTE**: If you encounter RBAC errors, you may need to grant yourself cluster-admin
privileges or be logged in as admin.

**Create instances of your solution**
You can apply the samples (examples) from the config/samples/:

```sh
kubectl apply -k config/samples/
```

>**NOTE**: Ensure that the samples has default values to test it out.

### To Uninstall
**Delete the instances (CRs) from the cluster:**

```sh
kubectl delete -k config/samples/
```

**Delete the APIs(CRDs) from the cluster:**

```sh
make uninstall
```

**UnDeploy the controller from the cluster:**

```sh
make undeploy
```

## Project Distribution

Following the options to release and provide this solution to the users.

### By providing a bundle with all YAML files

1. Build the installer for the image built and published in the registry:

```sh
make build-installer IMG=<some-registry>/serverless-kube-watch-trigger:tag
```

**NOTE:** The makefile target mentioned above generates an 'install.yaml'
file in the dist directory. This file contains all the resources built
with Kustomize, which are necessary to install this project without its
dependencies.

2. Using the installer

Users can just run 'kubectl apply -f <URL for YAML BUNDLE>' to install
the project, i.e.:

```sh
kubectl apply -f https://github.com/HariKube/serverless-kube-watch-trigger/releases/download/<tag>/bundle-<tag>.yaml
```

`package/bundle-<tag>.yaml`, `package/bundle-rbac-<tag>.yaml` (produced by `make package`) and `dist/install.yaml` (`make build-installer`) are not committed; they are generated at release time from a clean, tagged tree and published as release assets. Always regenerate them after changing anything under `config/` or `api/`.

### By providing a Helm Chart

1. Build the chart using the optional helm plugin

```sh
kubebuilder edit --plugins=helm/v1-alpha
```

2. See that a chart was generated under 'dist/chart', and users
can obtain this solution from there.

**NOTE:** If you change the project, you need to update the Helm Chart
using the same command above to sync the latest changes. Furthermore,
if you create webhooks, you need to use the above command with
the '--force' flag and manually ensure that any custom configuration
previously added to 'dist/chart/values.yaml' or 'dist/chart/manager/manager.yaml'
is manually re-applied afterwards.

## 🤝 Contribution Guide

We welcome and encourage contributions from the community! Whether it's a bug fix, a new feature, or an improvement to the documentation, your help is greatly appreciated.

Before you get started, please take a moment to review our guidelines:

- Read the Documentation: Start with this README and the additional documents under [`docs/`](docs/) to familiarize yourself with the operator's architecture and existing features.
- Open an Issue: For any significant changes or new features, please open an issue first to discuss the idea. This helps prevent duplicated work and ensures alignment with the project's goals.
- Fork the Repository: Fork the repository to your own GitHub account.
- Create a Branch: Create a new branch for your feature or bug fix: git checkout -b feature-my-awesome-feature.
- Commit Your Changes: Make your changes and commit them with a clear and descriptive message.
- Submit a Pull Request: Push your branch to your forked repository and open a pull request against the main branch of this repository. Please provide a clear description of your changes in the PR.

We are committed to providing a friendly, safe, and welcoming environment for all, regardless of background or experience. We are following Kubernetes Please see them [Code of Conduct](https://kubernetes.io/community/code-of-conduct/) for more details.

## 🙏 Share Feedback and Report Issues

Your feedback is invaluable in helping us improve this operator. If you encounter any issues, have a suggestion for a new feature, or simply want to share your experience, we want to hear from you!

- Report Bugs: If you find a bug, please open a [GitHub Issue](https://github.com/HariKube/serverless-kube-watch-trigger/issues). Include as much detail as possible, such as steps to reproduce the bug, expected behavior, and your environment (e.g., Kubernetes version, Go version).
- Request a Feature: If you have an idea for a new feature, open a [GitHub Issue](https://github.com/HariKube/serverless-kube-watch-trigger/issues) and use the `enhancement` label. Describe the use case and how the new feature would benefit the community.
- Ask a Question: For general questions or discussions, please use the [GitHub Discussions](https://github.com/HariKube/serverless-kube-watch-trigger/discussions).

## 📝 License

This project is licensed under the BSD 3-Clause "New" or "Revised" License. See the LICENSE file for details.

## ✨ Special Thanks

We'd like to extend our gratitude to the Kubernetes community and the developers of related projects like controller-runtime and kubebuilder for their foundational work that inspired and enabled the creation of this framework.
