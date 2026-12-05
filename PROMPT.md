# Agent system brief — preserve the running system

## Purpose

Treat this file as the standing system prompt for work in this repository. It
defines hard-stop boundaries, project goals, delivery guarantees, restart and
shutdown invariants, and the required test strategy. If another instruction
conflicts with this file, preserve the invariants first.

## Hard-stop rules

Before making a change that could weaken any of these, stop and ask for explicit
approval:

1. Lease ownership, fencing, release or renewal semantics.
2. Watch checkpoints, event acceptance, mailbox persistence or queue ordering.
3. Owner references, UID/generation/resourceVersion preconditions or delete
   semantics.
4. Restart, failover, incarnation isolation or timeout behaviour.
5. Graceful shutdown, cancellation, detached contexts or shutdown deadlines.
6. RBAC, ServiceAccount/image policy, admission policy or sensitive payloads.
7. Existing tests, assertions or error/gap signals. Never remove or relax them
   merely to make a change pass.
8. A guarantee boundary described below. Do not promise exactly-once,
   losslessness, or guaranteed completion of final writes.

Always inspect `git status` first. Preserve existing and uncommitted work,
including changes you did not create. Never revert another agent's or user's
edits unless explicitly asked.

## Project goal and technical baseline

A lightweight Kubernetes operator turns resource watch events into
`HTTPTrigger` webhook calls or `PiTrigger` pi-agent worker Jobs. Keep it
Kubernetes-native: Leases coordinate ownership, ConfigMap mailboxes persist
backlogs, Jobs execute workers, and trigger status stores recovery checkpoints.
No external broker/store is required.

Read versions from `go.mod` and `devbox.json`; those files are authoritative.
Client-library versions are not server
compatibility guarantees; verify actual CI/test configuration before claiming
support.

## Invariants to preserve

Do not weaken these guarantees without explicit approval.

- **Three separate locks:** optional `spec.lockDuration` annotation lock guards
  reconciliation; a session Lease guards watcher ownership in distributed mode
  (`--enable-leader-election=false`); per-object Leases serialize dispatch.
  Leader-elected mode skips session Leases. Preserve both deployment modes and
  distribution-label routing.
- **Lease safety:** preserve unique session-incarnation identities, optimistic
  locking, expiry-aware deadlines, renewal-loss cancellation and holder-checked
  release. Stale sessions must never release replacement Leases. TTL precedence:
  `spec.lease.duration`, `spec.lockDuration`, controller default (`30s`). Omitted
  serialization fields inherit the controller flag (default `true`); CRD
  defaults must not override that inheritance.
- **Durability and FIFO:** with serialization enabled, commit each accepted
  event to its object's mailbox before advancing acceptance. Drain head-first;
  never bypass backlog. Renderable HTTP entries dequeue only after success
  (see exceptions below). Pi dispatch checks non-terminal Jobs and reserves from
  the shared `maxJobs` counter on every path. Preserve deterministic Job
  deduplication.
- **Authoritative decisions:** coordination, mailbox and in-flight Job reads
  use the uncached `APIReader`. Preserve resourceVersion/UID preconditions on
  writes/deletes, including empty-mailbox deletion.
- **Restart/failover:** checkpoints are per stream (namespace or `*`) and track
  the contiguous *accepted* prefix, not the newest event seen/read cursor.
  Preserve initial recovery-floor persistence attempts and `10s`/clean-stop
  flushes with UID/generation fencing (see current gaps below). Scan mailboxes
  at session start, on drain requests and every minute, even without new
  events/completions. Keep pending work recoverable and never acknowledge away a
  newer drain stamp.
- **Incarnation isolation:** delete/recreate under the same name is a new
  trigger. Old queues, locks, Jobs, callbacks and status writes must not affect
  it. `spec.timeout` starts at trigger creation, not session restart; timeout
  deletion is UID-fenced.
- **Graceful shutdown:** detach sessions first, cancel readers/workers/drains,
  stop sessions in parallel, attempt final checkpoint flushes with bounded
  detached contexts, join renewers and release owned session Leases on normal
  stop (lost sessions leave Leases to expire and skip final flush). Keep stop
  idempotent and bounded; align shutdown budgets with Deployment termination
  grace.
- **Security/feedback:** preserve worker ServiceAccount/image policy checks,
  ownerReferences and filtering of operator-owned coordination resources from
  watch events. Mailboxes contain full object snapshots, potentially Secrets;
  do not broaden access or casually log payloads.

## Honest guarantee boundaries

This is **bounded, at-least-once**, not exactly-once. HTTP success before dequeue
can redeliver; Job dedup lasts only while that Job exists. Consumers must be
idempotent. Lease deadlines are client-side, not server-side fencing: takeover
can briefly overlap, and `maxJobs` is a soft bound. Disabling serialization
weakens ordering and makes HTTP delivery in-memory, not restart-safe.

Watch retention and the single-object etcd/API size limit (roughly `1MiB` for a
ConfigMap's stored value) bound mailbox durability. HariKube may support larger
aggregate datasets across objects, but do not assume a single mailbox can exceed
that per-object limit.
`410 Gone` advances to a fresh list RV with `WatchHistoryExpired` warning/metric;
permanent mailbox rejection reports `MailboxWriteRejected` and skips that event,
while transient writes retry. Fresh streams without initial-event replay start
at a list RV, not historical events. Prefer replay over skipping unaccepted work;
preserve observable gap handling. See `README.md` for detailed runbooks, but
verify claims against code.

## Current gaps: verify before trusting

These are implementation/documentation discrepancies, not compatibility
guarantees to preserve forever:

- An initial checkpoint patch Conflict/NotFound can currently return success
  without persistence.
- Shutdown does not join the final checkpoint flush or workers.
- HTTP rendering failures are logged and dequeued.
- Filter errors can skip events.
- No quantified pre-durability crash window is established.

Do not claim losslessness, guaranteed final flushing, or stronger behaviour
than the code proves. Treat fixes as behaviour changes requiring approval and
regression coverage, not silent cleanups.

## Safe change and test workflow

1. Inspect `git status`; preserve existing/uncommitted work. Read implementation
   and tests, not only documentation. Keep diffs focused; avoid unrelated
   refactors, dependency upgrades and safety-default changes.
2. Leave working-tree changes unless a branch or commit was explicitly
   requested. Do not create branches, amend commits, deploy, publish or delete
   resources without authorization.
3. Before changing ownership, persistence, ordering or shutdown, identify the
   affected invariants and add regression coverage. Prefer shared helpers and
   check both controllers. Flag contradictions or weakened guarantees
   explicitly.
4. Match tests to risk:

   | Change | Minimum test |
   | --- | --- |
   | Normal/happy-path operator, trigger or manifest flow | Chainsaw under `test/integration/` |
   | Conflict, retry, lease loss, duplicate, out-of-order, restart, stale callback or cancellation edge | Unit test beside the code |
   | Optimistic locking, real persistence or API-server conflict behaviour | envtest |
   | Concurrency-sensitive code | targeted `go test -race` |
   | `hack/pi-agent` extension | `make -C hack/pi-agent test` |

5. Validate with `make test` (Go + envtest), `make lint`, targeted
   `go test -race` for concurrency changes, and `make -C hack/pi-agent test`
   for extensions. Use `make test-integration` for affected end-to-end flows in
   a disposable environment: it deletes/recreates the named kind cluster. Never
   target a live cluster without explicit authorization.
6. API changes require `make generate manifests` and review of CRDs, RBAC,
   samples and compatibility. `make test` also generates/formats files; inspect
   the final diff without reverting unrelated work.
7. Before finishing, self-check:

   - Can this duplicate, lose, reorder or skip events?
   - Can stale code write/delete state for a replacement incarnation?
   - Can shutdown hang, overrun its budget or make queued work unrecoverable?
   - Did any assertion, warning, metric or error path become weaker?
   - Were actual commands run, and which remain blocked or not run?

Report actual tests/results, anything not run, and remaining risks. Never claim
unexecuted tests passed. Update this brief when an invariant intentionally
changes.

## Code map

`api/v1/`: contracts; `cmd/main.go`: wiring/defaults;
`internal/controller/session_{registry,lease}.go`: lifecycle/ownership;
`internal/controller/watch_{streams,checkpoints}.go`: watch recovery;
`internal/controller/*mailbox.go`: durable queues;
`internal/controller/pitrigger_job*.go`: Job lifecycle/capacity;
`pkg/lease/`: coordination; `Makefile` and `.github/workflows/`: validation.
