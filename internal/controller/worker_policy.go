package controller

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
)

// WorkerPolicy bounds what a PiTrigger may ask the controller to run. The
// controller creates worker Jobs with cluster-wide list/watch permissions of
// its own, and the default worker role lets workers create PiTriggers, so
// without a policy a worker could request a Job under a more privileged
// ServiceAccount (notably the controller's own) and escalate. The policy is
// enforced both when a trigger is admitted and again when each Job is built.
type WorkerPolicy struct {
	// ControllerNamespace is the namespace the controller runs in.
	ControllerNamespace string
	// ControllerServiceAccount is the controller's own ServiceAccount. Worker
	// Jobs are never allowed to run as it.
	ControllerServiceAccount string
	// ServiceAccountAllowlist, when non-empty, restricts
	// spec.agent.serviceAccountName to the listed entries. Entries are either
	// "name" (any namespace) or "namespace/name". An empty serviceAccountName
	// resolves to "default".
	ServiceAccountAllowlist []string
	// ImageAllowlist, when non-empty, restricts spec.agent.image to images
	// with one of the listed prefixes (e.g. "ghcr.io/acme/").
	ImageAllowlist []string
}

// ErrWorkerPolicyDenied marks triggers the worker policy refuses. It is joined
// with ErrInvalidTriggerContent so the trigger lands in the Error phase with
// the reason visible in status instead of being retried forever.
var ErrWorkerPolicyDenied = errors.New("worker policy denied")

var (
	workerPolicyMu sync.RWMutex
	workerPolicy   WorkerPolicy
)

// ConfigureWorkerPolicy installs the process-wide worker policy.
func ConfigureWorkerPolicy(p WorkerPolicy) {
	p.ServiceAccountAllowlist = splitPolicyList(p.ServiceAccountAllowlist)
	p.ImageAllowlist = splitPolicyList(p.ImageAllowlist)
	workerPolicyMu.Lock()
	workerPolicy = p
	workerPolicyMu.Unlock()
}

func currentWorkerPolicy() WorkerPolicy {
	workerPolicyMu.RLock()
	defer workerPolicyMu.RUnlock()
	return workerPolicy
}

// splitPolicyList accepts both repeated entries and comma-separated values and
// drops blanks.
func splitPolicyList(values []string) []string {
	var out []string
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

// Validate reports why a trigger's agent configuration is not allowed to run.
func (p WorkerPolicy) Validate(trigger *triggersv1.PiTrigger) error {
	if trigger == nil {
		return nil
	}
	sa := strings.TrimSpace(trigger.Spec.Agent.ServiceAccountName)
	if sa == "" {
		sa = "default"
	}
	if p.ControllerServiceAccount != "" && sa == p.ControllerServiceAccount &&
		(p.ControllerNamespace == "" || trigger.Namespace == p.ControllerNamespace) {
		return fmt.Errorf("%w: worker Jobs may not run as the controller's ServiceAccount %q", ErrWorkerPolicyDenied, sa)
	}
	if len(p.ServiceAccountAllowlist) > 0 && !p.serviceAccountAllowed(trigger.Namespace, sa) {
		return fmt.Errorf("%w: ServiceAccount %s/%s is not in --worker-service-account-allowlist", ErrWorkerPolicyDenied, trigger.Namespace, sa)
	}
	if len(p.ImageAllowlist) > 0 && !p.imageAllowed(trigger.Spec.Agent.Image) {
		return fmt.Errorf("%w: image %q does not match --worker-image-allowlist", ErrWorkerPolicyDenied, trigger.Spec.Agent.Image)
	}
	return nil
}

func (p WorkerPolicy) serviceAccountAllowed(namespace, name string) bool {
	for _, entry := range p.ServiceAccountAllowlist {
		if ns, n, qualified := strings.Cut(entry, "/"); qualified {
			if ns == namespace && n == name {
				return true
			}
		} else if entry == name {
			return true
		}
	}
	return false
}

func (p WorkerPolicy) imageAllowed(image string) bool {
	for _, prefix := range p.ImageAllowlist {
		if strings.HasPrefix(image, prefix) {
			return true
		}
	}
	return false
}

// validateWorkerPolicy applies the process-wide policy and wraps denials as
// invalid trigger content.
func validateWorkerPolicy(trigger *triggersv1.PiTrigger) error {
	if err := currentWorkerPolicy().Validate(trigger); err != nil {
		return errors.Join(ErrInvalidTriggerContent, err)
	}
	return nil
}
