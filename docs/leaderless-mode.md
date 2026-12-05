# Leaderless (distributed partition) mode

By default the operator runs **single-worker mode**: `--enable-leader-election=true`
(the default flag value) makes every replica participate in leader election and only
the elected leader reconciles triggers. This mode needs no extra setup and works on
any supported Kubernetes version.

**Leaderless mode** (`--enable-leader-election=false`) runs *every* replica in
parallel and shards trigger ownership across them, so throughput scales with the
replica count and there is no leader-election failover pause. This document explains
how to enable it and exactly what guarantees it provides.

## How it works

In leaderless mode the replicas coordinate through a single ConfigMap
(`distribution-partition-map` in the operator namespace) instead of a leader Lease:

- The trigger space is split into **100 fixed partitions**, `item-1` … `item-100`.
- Each replica claims partitions by writing `partition.item-N: <pod-name>` keys plus a
  `heartbeat.<pod-name>: <timestamp>` key into the ConfigMap. A replica may only claim
  partitions that are unclaimed or whose owner's heartbeat is stale (older than the
  deadman timeout, 5 minutes). Claims are refreshed on a ticker
  (`--partition-refresh-period`, default 4 minutes).
- On startup, and on every refresh tick, a replica **prunes claims owned by pods that
  no longer exist** in the API (fast reclaim after a rollout or node loss), then falls
  back to heartbeat-expiry pruning for everything else.
- Every trigger carries a `triggers.harikube.info/distribution: item-N` label that
  pins it to one partition. A replica only reconciles triggers whose partition it
  currently owns; ownership changes cause the losing replica to tear down its
  watches/state and the gaining replica to pick the trigger up.

## Enabling leaderless mode

Two things are required:

### 1. Run the operator with `--enable-leader-election=false`

```sh
kubectl -n serverless-kube-watch-trigger-system patch deployment \
  serverless-kube-watch-trigger-controller-manager --type=strategic -p '{
    "spec": {"template": {"spec": {"containers": [{
      "name": "manager",
      "args": ["--enable-leader-election=false", "--health-probe-bind-address=:8081"]
    }]}}}
  }'
```

Scale to as many replicas as you want to share the load:

```sh
kubectl -n serverless-kube-watch-trigger-system scale deployment \
  serverless-kube-watch-trigger-controller-manager --replicas=3
```

### 2. Make sure every trigger has the `triggers.harikube.info/distribution` label

A trigger **without** the label is ignored by every replica in leaderless mode (until
the session-timeout cleanup fires), so the label is mandatory. Three ways to get it:

1. **Set it explicitly on each trigger** you create:
   ```yaml
   metadata:
     labels:
       triggers.harikube.info/distribution: item-42
   ```
   Valid values are `item-1` … `item-100`. Pick per trigger, or hash the trigger name
   yourself for an even spread.

2. **CEL `MutatingAdmissionPolicy` (Kubernetes v1.36+)** — the repo ships
   `config/default/distribution_mutating_policy.yaml`, commented out of the default
   kustomize bundle. Uncomment the resource line in `config/default/kustomization.yaml`
   and redeploy; the policy then stamps a stable, well-spread `item-N` onto every
   trigger that lacks the label (existing labels are preserved, so triggers never move
   partitions).

3. **Mutating webhook** — on older clusters (v1.33–v1.35, or if you prefer a real
   digest function) deploy the `MutatingWebhookConfiguration` described in
   [admission-webhook-setup.md](admission-webhook-setup.md).

## Guarantees

### What leaderless mode guarantees

- **Per-trigger single ownership at any instant.** A trigger is only reconciled by
  replicas that own its partition in the ConfigMap, and a partition has exactly one
  owner key. Reconciliation state (watches, sessions, mailbox) is per-replica and
  handed over on ownership change.
- **At-least-once event delivery.** Events may be re-delivered after an ownership
  handover, a watch reconnect, or an operator restart — workers and webhooks must be
  idempotent. Job dispatch is deduplicated by deterministic job names keyed on the
  object's resourceVersion, so replays of the *same* event do not double-dispatch.
- **Liveness without a leader.** Any replica can claim any orphaned partition; there
  is no leader-election window during which no work happens.
- **Bounded failover.** Orphaned partitions are reclaimed when (a) another replica's
  periodic prune notices the owner pod no longer exists (worst case: one
  `--partition-refresh-period`, default 4 minutes), or (b) the owner's heartbeat ages
  past the deadman timeout (5 minutes) — whichever comes first.
- **Graceful shutdown releases claims immediately.** A replica that receives
  SIGTERM/SIGINT wipes its own claims from the ConfigMap, so controlled rollouts hand
  partitions over within seconds instead of minutes.

### What it does *not* guarantee

- **No exactly-once delivery.** Retries, reconnects and failovers can duplicate
  events (see at-least-once above).
- **No automatic handling of unlabeled triggers.** A trigger missing the
  `distribution` label is not reconciled by any replica. Deploy a labeler or set the
  label explicitly.
- **No protection against pathological clock skew.** Heartbeat staleness is compared
  against each replica's local clock; skewed nodes can delay (or, with large future
  timestamps, briefly steal) ownership.
- **No strong consistency of the claim map.** Claims are plain ConfigMap keys with
  last-writer-wins updates. Two replicas booting simultaneously can both briefly
  believe they own a partition until the next refresh settles the ConfigMap state;
  the preflight re-checks ownership on every reconcile so the window closes quickly.

## Operational notes

- Inspect ownership: `kubectl -n serverless-kube-watch-trigger-system get configmap
  distribution-partition-map -o yaml` — `partition.item-N` values are pod names,
  `heartbeat.*` values are RFC3339 timestamps.
- The ConfigMap is a coordination artifact; do not edit it by hand except to force a
  rebalance (deleting keys is safe — replicas re-claim on the next refresh).
- RBAC: leaderless mode needs `configmaps` get/list/watch/create/update (already in
  the shipped `config/rbac/role.yaml`) plus `pods` get/list/watch for the dead-pod
  pruning. The pods rule is generated from the kubebuilder annotation on the
  PiTrigger controller; run `make manifests` if you regenerate RBAC.
- Switching back to single-worker mode is safe at any time: set
  `--enable-leader-election=true` and scale to 1 (or keep multiple replicas as hot
  standbys via leader election). The ConfigMap claims are ignored in single-worker
  mode.
