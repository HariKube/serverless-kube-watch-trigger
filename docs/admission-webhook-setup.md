# Admission webhook setup for trigger distribution labels

This operator's distributed partition mode expects every `HTTPTrigger` and `PiTrigger` custom resource to carry a `triggers.harikube.info/distribution: item-<1..100>` label.

When `--enable-leader-election=false`, operator replicas divide responsibility by matching that label against the partitions they currently own in the shared `distribution-partition-map` ConfigMap. When leader election stays enabled, the elected leader acts as a single worker and effectively owns all 100 partitions.

> This document is intentionally reference-only. Do **not** embed these examples into `config/webhook`, `config/default`, or runtime deployment manifests unless you explicitly want webhook infrastructure managed separately.

## Label contract

- Label key: `triggers.harikube.info/distribution`
- Allowed values: `item-1` through `item-100`
- Recommended assignment strategy: deterministic hashing from `<namespace>/<name>` into the 1..100 range
- Enforce on both create and update operations so relabeling remains consistent after trigger edits

## Option 1: Native CEL `MutatingAdmissionPolicy` (Kubernetes v1.36+ for `admissionregistration.k8s.io/v1`)

`MutatingAdmissionPolicy` is GA (`v1`) in Kubernetes v1.36. On v1.34-v1.35 use `admissionregistration.k8s.io/v1beta1` with the `MutatingAdmissionPolicy` feature gate; on v1.32-v1.33 use `v1alpha1`. Older clusters must use Option 2. The repo ships the `v1` form below in `config/default/distribution_mutating_policy.yaml` (with the `serverless-kube-watch-trigger-` name prefix applied to both the policy and the binding's `policyName`), commented out of the default kustomize bundle — uncomment the resource line in `config/default/kustomization.yaml` to deploy it. The labeler is only needed for leaderless mode (`--enable-leader-election=false`, see [leaderless-mode.md](leaderless-mode.md)); the default leader-elected deployment ignores the label. If you run leaderless without a labeler you must set the `triggers.harikube.info/distribution` label on every trigger yourself.

The following example computes a stable partition from the trigger namespace and name and writes the label during create and update requests.

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingAdmissionPolicy
metadata:
  name: trigger-distribution-labeler
spec:
  failurePolicy: Fail
  reinvocationPolicy: Never
  matchConstraints:
    resourceRules:
      - apiGroups: ["triggers.harikube.info"]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["httptriggers", "pitriggers"]
  # Default only when the label is absent; an explicit label is preserved.
  matchConditions:
    - name: distribution-label-absent
      expression: >-
        !has(object.metadata.labels) ||
        !('triggers.harikube.info/distribution' in object.metadata.labels)
  mutations:
  - patchType: ApplyConfiguration
    applyConfiguration:
      # CEL has no built-in hash function, so this samples ~20 content
      # positions of the trigger name (front, middle, tail, and positions
      # anchored to the first/last dash, where name templates vary) and
      # mixes them with fixed weights; equal-length names — including
      # UUID-style names — spread across partitions by content. See
      # config/default/distribution_mutating_policy.yaml for the same
      # expression and its validation notes.
      expression: >
        Object{metadata: Object.metadata{labels: {
          "triggers.harikube.info/distribution": "item-" + string(1 + (0 + (size(object.metadata.name) > 0 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(0)) * 83 : 0) + (size(object.metadata.name) > 1 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(1)) * 8 : 0) + (size(object.metadata.name) > 2 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(2)) * 41 : 0) + (size(object.metadata.name) > 3 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(3)) * 17 : 0) + (size(object.metadata.name) > 4 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(4)) * 59 : 0) + (size(object.metadata.name) > 5 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(5)) * 26 : 0) + (size(object.metadata.name) > 6 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(6)) * 71 : 0) + (size(object.metadata.name) > 7 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(7)) * 33 : 0) + (size(object.metadata.name) > 4 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(size(object.metadata.name)/4)) * 35 : 0) + (size(object.metadata.name) > 6 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(size(object.metadata.name)/2)) * 18 : 0) + (size(object.metadata.name) > 2 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(size(object.metadata.name)-1)) * 78 : 0) + (size(object.metadata.name) > 3 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(size(object.metadata.name)-2)) * 29 : 0) + (size(object.metadata.name) > 4 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(size(object.metadata.name)-3)) * 13 : 0) + (size(object.metadata.name) > 5 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(size(object.metadata.name)-4)) * 5 : 0) + (size(object.metadata.name) > 6 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(size(object.metadata.name)-5)) * 40 : 0) + (size(object.metadata.name) > 7 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(size(object.metadata.name)-6)) * 37 : 0) + (size(object.metadata.name) > 8 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(size(object.metadata.name)-7)) * 21 : 0) + (size(object.metadata.name) > 10 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(size(object.metadata.name)-9)) * 47 : 0) + (object.metadata.name.indexOf('-') >= 0 && size(object.metadata.name) > object.metadata.name.indexOf('-') + 1 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(object.metadata.name.indexOf('-')+1)) * 62 : 0) + (object.metadata.name.lastIndexOf('-') >= 0 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt((object.metadata.name.lastIndexOf('-') + size(object.metadata.name)) / 2)) * 44 : 0) + (object.metadata.name.indexOf('-') > 0 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(object.metadata.name.indexOf('-') / 2)) * 42 : 0) + (object.metadata.name.lastIndexOf('-') > 0 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt(object.metadata.name.lastIndexOf('-') / 2)) * 45 : 0) + (object.metadata.name.indexOf('-') >= 0 && object.metadata.name.lastIndexOf('-') > object.metadata.name.indexOf('-') + 1 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt((object.metadata.name.indexOf('-') + object.metadata.name.lastIndexOf('-')) / 2)) * 57 : 0) + (object.metadata.name.indexOf('-') >= 0 && object.metadata.name.lastIndexOf('-') > object.metadata.name.indexOf('-') + 2 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt((3*object.metadata.name.indexOf('-') + object.metadata.name.lastIndexOf('-')) / 4)) * 53 : 0) + (object.metadata.name.indexOf('-') >= 0 && object.metadata.name.lastIndexOf('-') > object.metadata.name.indexOf('-') + 3 ? '0123456789abcdefghijklmnopqrstuvwxyz-.'.indexOf(object.metadata.name.charAt((object.metadata.name.indexOf('-') + 3*object.metadata.name.lastIndexOf('-')) / 4)) * 49 : 0) + size(object.metadata.namespace) * 3) % 100)
          )
        }}}
---
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingAdmissionPolicyBinding
metadata:
  name: trigger-distribution-labeler
spec:
  policyName: trigger-distribution-labeler
  matchResources:
    resourceRules:
      - apiGroups: ["triggers.harikube.info"]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["httptriggers", "pitriggers"]
```

CEL exposes no built-in hash function, so the expression above derives the partition from sampled name characters instead of a digest. The `distribution-label-absent` match condition makes the policy *default-only*: it fires only when the label is not set, so a value you assign yourself (for explicit placement or manual rebalancing) is never overwritten on create or update. If you need a different mapping (e.g. a real digest via a CEL extension on your platform), replace the expression with your preferred deterministic hash or fall back to the webhook approach below.

## Option 2: Standard `MutatingWebhookConfiguration`

Use a dedicated admission service that patches the label for both trigger types.

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  name: trigger-distribution-labeler
webhooks:
  - name: httptrigger-distribution.triggers.harikube.info
    admissionReviewVersions: ["v1"]
    sideEffects: None
    failurePolicy: Fail
    reinvocationPolicy: IfNeeded
    clientConfig:
      service:
        namespace: trigger-system
        name: trigger-distribution-webhook
        path: /mutate-httptrigger
    rules:
      - apiGroups: ["triggers.harikube.info"]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["httptriggers"]
  - name: pitrigger-distribution.triggers.harikube.info
    admissionReviewVersions: ["v1"]
    sideEffects: None
    failurePolicy: Fail
    reinvocationPolicy: IfNeeded
    clientConfig:
      service:
        namespace: trigger-system
        name: trigger-distribution-webhook
        path: /mutate-pitrigger
    rules:
      - apiGroups: ["triggers.harikube.info"]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pitriggers"]
```

Example JSONPatch response body from the webhook implementation:

```json
[
  {
    "op": "add",
    "path": "/metadata/labels",
    "value": {}
  },
  {
    "op": "add",
    "path": "/metadata/labels/triggers.harikube.info~1distribution",
    "value": "item-42"
  }
]
```

## Operational notes

1. Keep the label stable across updates for a given trigger name so ownership does not flap unexpectedly.
2. If you rename a trigger resource, the hash input changes and the label may move to a different partition.
3. In distributed mode, unlabeled triggers are ignored by the partition controller and will not start watcher sessions.
4. The webhook should mutate both `HTTPTrigger` and `PiTrigger` resources before they reach the controller cache.
