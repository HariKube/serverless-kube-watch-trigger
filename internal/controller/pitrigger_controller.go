/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"regexp"
	"strings"
	"sync"
	"text/template"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"

	"github.com/facette/natsort"
	"github.com/go-logr/logr"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/lease"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/partition"
	triggerwatcher "github.com/harikube/serverless-kube-watch-trigger/pkg/watcher"
)

const (
	piTriggerManagedLabel                    = "triggers.harikube.info/pitrigger-job"
	piTriggerTriggerNameLabel                = "triggers.harikube.info/pitrigger-name"
	piTriggerEventTypeAnnotation             = "triggers.harikube.info/event-type"
	piTriggerResourceVersionAnnotation       = "triggers.harikube.info/resource-version"
	piTriggerSessionLabel                    = "harikube.info/session"
	piTriggerRoundLabel                      = "harikube.info/round"
	piTriggerWorkerLabel                     = "harikube.info/worker"
	piTriggerTraceIDLabel                    = "harikube.info/trace-id"
	triggerEventReasonJobDuplicate           = "WorkerJobDuplicate"
	triggerEventReasonJobRecreated           = "WorkerJobRecreated"
	piTriggerWorkerFinishedRequeueAnnotation = "triggers.harikube.info/worker-finished-requeue"
	// piTriggerTimeoutResourceVersionAnnotation records the resourceVersion
	// pinned for the session/owner-lease timeout Job so re-dispatches while a
	// terminating trigger lingers (finalizers) reuse the same Job identity
	// instead of spawning a new Job per resourceVersion bump.
	piTriggerTimeoutResourceVersionAnnotation = "triggers.harikube.info/timeout-resource-version"
	piTriggerObjectKeyAnnotation              = "triggers.harikube.info/object-key"
	// piTriggerUIDAnnotation records the UID of the PiTrigger incarnation that
	// created a worker Job, so completion handling and in-flight checks never
	// correlate Jobs of a deleted trigger with a same-name replacement.
	piTriggerUIDAnnotation                   = "triggers.harikube.info/trigger-uid"
	piTriggerSessionSecretAnnotation         = "harikube.info/session-secret"
	piTriggerOutputLocationAnnotation        = "harikube.info/output-location"
	piTriggerWorkerContainerName             = "pi-agent"
	piTriggerWorkerInputEnvVar               = "PI_TRIGGER_INPUT_BASE64"
	piTriggerSubAgentDefaultsEnvVar          = "PI_SUBAGENT_DEFAULTS_BASE64"
	piTriggerRuntimeExtensionPath            = "/root/.pi/agent/extensions/pitrigger-input.ts"
	piTriggerTimeoutDiagnosticsExtensionPath = "/root/.pi/agent/extensions/job-status.ts"
	piTriggerServiceDiscoveryExtensionPath   = "/root/.pi/agent/extensions/kubernetes-service-discovery.ts"
	piTriggerAgentSecretVolumeName           = "pi-agent-config"
	piTriggerAgentConfigWritableVolumeName   = "pi-agent-config-home"
	piTriggerPromptsVolumeName               = "pi-agent-prompts"
	piTriggerSkillsVolumeName                = "pi-agent-skills"
	piTriggerWorkerHomeDir                   = "/tmp/pi-home"
	piTriggerAgentConfigMountPath            = piTriggerWorkerHomeDir + "/.pi/agent"
	piTriggerAgentPromptsMountPath           = piTriggerAgentConfigMountPath + "/prompts"
	piTriggerAgentSkillsMountPath            = piTriggerAgentConfigMountPath + "/skills"
)

var (
	piTriggerSessionTriggerNamePattern   = regexp.MustCompile(`^pi-subagent-(.+)-r([0-9]+)-w([0-9]+)-trigger$`)
	piTriggerSessionTriggerNamePatternV2 = regexp.MustCompile(`^pi-session-[0-9a-f]{8}-(.+)-r([0-9]+)-w([0-9]+)-trigger$`)
	piTriggerAgentConfigKeys             = []string{"settings.json", "models.json", "models-store.json", "auth.json"}
)

type piTriggerEventInput struct {
	TriggerRefName    string                 `json:"triggerRefName"`
	TriggerName       string                 `json:"triggerName"`
	TriggerNamespace  string                 `json:"triggerNamespace"`
	EventType         string                 `json:"eventType"`
	ResourceVersion   string                 `json:"resourceVersion"`
	Message           string                 `json:"message,omitempty"`
	TimedOutLeaseName string                 `json:"timedOutLeaseName,omitempty"`
	Object            map[string]interface{} `json:"object"`
}

type piTriggerJobMetadata struct {
	TriggerRefName    string `json:"triggerRefName"`
	TriggerName       string `json:"triggerName"`
	TriggerNamespace  string `json:"triggerNamespace"`
	EventType         string `json:"eventType"`
	ResourceVersion   string `json:"resourceVersion"`
	Message           string `json:"message,omitempty"`
	TimedOutLeaseName string `json:"timedOutLeaseName,omitempty"`

	// Structured session/job identity useful for wake-up and restore
	SessionID         string `json:"sessionId,omitempty"`
	Round             string `json:"round,omitempty"`
	WorkerIndex       string `json:"workerIndex,omitempty"`
	TraceID           string `json:"traceId,omitempty"`
	SessionSecretName string `json:"sessionSecretName,omitempty"`
	JobName           string `json:"jobName,omitempty"`
}

type piTriggerRuntimeInput struct {
	Payload  map[string]interface{} `json:"payload"`
	Metadata piTriggerJobMetadata   `json:"metadata"`
}

type piTriggerSubAgentDefaults struct {
	Namespace string                 `json:"namespace"`
	TraceID   string                 `json:"traceId,omitempty"`
	Agent     triggersv1.PiAgentSpec `json:"agent"`
}

// piTriggerSession is the per-controller name of the shared triggerSession handle.
type piTriggerSession = triggerSession

// PiTriggerReconciler reconciles a PiTrigger object.
type PiTriggerReconciler struct {
	client.Client
	// APIReader, when set, is an uncached reader (manager.GetAPIReader()). All
	// correctness decisions (in-flight Job check, Lease ownership, mailbox
	// head) read through it; the informer cache may lag or exclude them.
	APIReader     client.Reader
	Scheme        *runtime.Scheme
	DynamicClient *dynamic.DynamicClient
	Recorder      record.EventRecorder

	PartitionController *partition.Controller

	// sessionRegistry holds the lease-fenced watcher sessions (shared code).
	sessionRegistry

	ctx context.Context

	triggerLocksLock sync.Mutex
	triggerLocks     map[string]*sync.Mutex

	// objectMutexes serializes same-process dispatch/drain callers per watched
	// object ahead of the durable per-object Lease.
	objectMutexes keyedMutex

	deliveryGateRegistry
}

func (r *PiTriggerReconciler) triggerLock(triggerRefName string) *sync.Mutex {
	r.triggerLocksLock.Lock()
	defer r.triggerLocksLock.Unlock()

	if mu, ok := r.triggerLocks[triggerRefName]; ok {
		return mu
	}

	mu := &sync.Mutex{}
	r.triggerLocks[triggerRefName] = mu

	return mu
}

// +kubebuilder:rbac:groups=triggers.harikube.info,resources=pitriggers,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=triggers.harikube.info,resources=pitriggers/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=triggers.harikube.info,resources=pitriggers/finalizers,verbs=update
// +kubebuilder:rbac:groups=batch,resources=jobs,verbs=create;get;list;watch
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=create;delete;get;list;watch;patch;update
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=create;delete;get;list;watch;patch;update
// +kubebuilder:rbac:groups="",resources=events,verbs=create;delete;get;list;patch;update
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch

func (r *PiTriggerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	recordReconcileStart(metricControllerPiTrigger)
	defer recordReconcileDone(metricControllerPiTrigger)

	logger := logf.FromContext(ctx).WithValues("controller", "pitrigger", "name", req.NamespacedName)
	triggerRefName := req.String()

	triggerMu := r.triggerLock(triggerRefName)
	triggerMu.Lock()
	defer triggerMu.Unlock()

	trigger := triggersv1.PiTrigger{}
	if err := r.Get(ctx, req.NamespacedName, &trigger); err != nil {
		if apierrors.IsNotFound(err) {
			r.stopRunningTrigger(triggerRefName)
			r.remove(triggerRefName)
			sharedPiTriggerJobCounterRegistry.remove(triggerRefName)
			return ctrl.Result{}, nil
		}

		logger.Error(err, "Trigger fetch failed")
		return ctrl.Result{}, err
	}

	if result, err := r.preflightReconcile(ctx, logger, triggerRefName, &trigger); err != nil {
		return ctrl.Result{}, err
	} else if result != nil {
		return *result, nil
	}

	// Opt-in per-trigger reconcile lease (spec.lockDuration). It is claimed
	// before the running session is torn down so a trigger whose lease is held
	// by another replica keeps its current session instead of going dark until
	// the requeue fires.
	annotationLeaseToken, annotationLeaseRequeue, err := acquireAnnotationLease(
		ctx,
		logger,
		r.Client,
		&trigger,
		trigger.Spec.LockDuration.Duration,
	)
	if err != nil {
		return ctrl.Result{}, err
	}
	if annotationLeaseRequeue != nil {
		return *annotationLeaseRequeue, nil
	}
	triggerSettled := false
	if annotationLeaseToken != "" {
		defer func() {
			// A failed reconcile keeps the lease so the next attempt (or the
			// requeue that follows) still observes an exclusive claim.
			if !triggerSettled {
				return
			}
			_ = releaseAnnotationLease(ctx, logger, r.Client, &trigger, annotationLeaseToken)
		}()
	}

	r.stopRunningTrigger(triggerRefName)

	recoveryRestart := !trigger.Status.ErrorTime.IsZero() && trigger.Status.LastGeneration == trigger.Generation
	patchedTrigger := trigger.DeepCopy()
	patchedTrigger.Status.LastGeneration = trigger.Generation

	createResult, err := r.createTrigger(ctx, logger, triggerRefName, &trigger)
	if err != nil {
		permanent := errors.Is(err, ErrInvalidTriggerContent)
		if !permanent {
			logger.Error(err, "Trigger initialization failed")
		}

		patchedTrigger.Status.Phase = triggersv1.TriggerPhaseError
		patchedTrigger.Status.ErrorTime = metav1.Now()
		patchedTrigger.Status.ErrorReason = err.Error()
		patchedTrigger.Status.ErrorResourceVersion = "0"

		if err := r.Status().Patch(ctx, patchedTrigger, client.MergeFrom(&trigger)); err != nil {
			if apierrors.IsNotFound(err) {
				return ctrl.Result{}, nil
			}
			logger.Error(err, "Trigger status update failed")
			return ctrl.Result{}, err
		}

		if permanent {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if createResult != nil {
		return *createResult, nil
	}

	patchedTrigger.Status.Phase = triggersv1.TriggerPhaseRunning
	if !recoveryRestart {
		patchedTrigger.Status.ErrorTime = metav1.Time{}
		patchedTrigger.Status.ErrorReason = ""
		patchedTrigger.Status.ErrorResourceVersion = "0"
	}

	if err := r.Status().Patch(ctx, patchedTrigger, client.MergeFrom(&trigger)); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		logger.Error(err, "Trigger status update failed")
		return ctrl.Result{}, err
	}
	triggerSettled = true

	if trigger.GetAnnotations()[piTriggerWorkerFinishedRequeueAnnotation] != "" {
		// A drain request arrived while no session existed here (lost Lease,
		// restart, failover). Now that this replica owns the session it is the
		// one allowed to dispatch: reconcile again immediately to drain.
		return ctrl.Result{Requeue: true}, nil
	}

	// Durable enqueue and drain request are two writes; a crash between them
	// (or a stamp acked by a previous owner just before it died) leaves
	// queued entries with no wake-up. Each new session therefore scans the
	// authoritative mailbox list once and self-stamps when a backlog exists.
	backlog, err := r.hasMailboxBacklog(ctx, &trigger)
	if err != nil {
		logger.Error(err, "Mailbox backlog scan failed; retrying")
		return ctrl.Result{Requeue: true}, nil
	}
	if backlog {
		logger.Info("Mailbox backlog found on session start; requesting drain")
		if err := requestMailboxDrain(ctx, r.Client, piTriggerRecoveryObject(trigger.Namespace, trigger.Name), trigger.UID); err != nil && !apierrors.IsNotFound(err) && !errors.Is(err, errStaleTriggerIncarnation) {
			logger.Error(err, "Mailbox drain request failed; retrying")
			return ctrl.Result{Requeue: true}, nil
		}
	}

	return ctrl.Result{}, nil
}

// hasMailboxBacklog reports whether any mailbox owned by this trigger
// incarnation currently holds queued entries. It reads through the
// authoritative reader so a freshly written entry is never missed.
func (r *PiTriggerReconciler) hasMailboxBacklog(ctx context.Context, trigger *triggersv1.PiTrigger) (bool, error) {
	if !objectSerializationEnabledFor(&trigger.Spec.TriggerSpec) {
		return false, nil
	}
	mailboxes, err := listOwnedMailboxes(ctx, r.authoritativeReader(), trigger)
	if err != nil {
		return false, err
	}
	for i := range mailboxes {
		if len(mailboxes[i].Data) > 0 {
			return true, nil
		}
	}
	return false, nil
}

func (r *PiTriggerReconciler) preflightReconcile(ctx context.Context, logger logr.Logger, triggerRefName string, trigger *triggersv1.PiTrigger) (*ctrl.Result, error) {
	if trigger.DeletionTimestamp != nil || !trigger.DeletionTimestamp.IsZero() {
		logger.Info("Trigger deleted")
		// Prefer owner-lease timeout handling if an owner Lease reference exists
		_, leaseExpired, leaseErr := r.expiredOwnerLeaseName(ctx, trigger, time.Now().UTC())
		if leaseErr != nil {
			logger.Error(leaseErr, "Failed to check for expired owner lease")
		} else if leaseExpired {
			// Existing behavior: dispatch owner-lease timed out job
			if err := r.dispatchOwnerLeaseTimeoutJob(ctx, triggerRefName, trigger); err != nil {
				logger.Error(err, "Trigger deletion timeout job dispatch failed")
			}
		} else {
			// No expired owner lease; if the trigger session itself timed out, dispatch
			// a session-timeout job so that cleanup can run with a DELETED payload.
			sessionTimeout := trigger.Spec.Timeout.Duration
			if sessionTimeout > 0 && time.Now().UTC().After(trigger.CreationTimestamp.Add(sessionTimeout)) {
				if err := r.dispatchTriggerSessionTimeoutJob(ctx, triggerRefName, trigger); err != nil {
					logger.Error(err, "Trigger deletion session-timeout job dispatch failed")
				}
			}
		}
		r.stopRunningTrigger(triggerRefName)
		r.remove(triggerRefName)
		sharedPiTriggerJobCounterRegistry.remove(triggerRefName)
		return &ctrl.Result{}, nil
	}

	// If the trigger is not yet being deleted but its session timeout has already elapsed,
	// prefer executing the session-timeout cleanup path so restore-after-downtime cases
	// still run their TIMED_OUT cleanup even when partition ownership would otherwise
	// drop this reconcile. This mirrors the cleanup behavior in createTrigger/handleSessionTimeout.
	sessionTimeout := trigger.Spec.Timeout.Duration
	if sessionTimeout > 0 && time.Now().UTC().After(trigger.CreationTimestamp.Add(sessionTimeout)) && (trigger.GetDeletionTimestamp() == nil || trigger.GetDeletionTimestamp().IsZero()) {
		logger.Info("Trigger already timed out before reconcile; dispatching session-timeout job and requesting deletion")
		if err := r.dispatchTriggerSessionTimeoutJob(ctx, triggerRefName, trigger); err != nil {
			logger.Error(err, "Trigger session-timeout job dispatch failed")
		}
		deleteCtx, deleteCancel := context.WithTimeout(ctx, 10*time.Second)
		defer deleteCancel()
		if deleted, err := deleteTriggerIncarnation(deleteCtx, r.Client, trigger); err != nil {
			logger.Error(err, "Timed out trigger deletion failed")
		} else if !deleted {
			logger.V(1).Info("Timed out trigger was replaced or removed before deletion; skipping", "uid", trigger.UID)
		}
		r.stopRunningTrigger(triggerRefName)
		r.remove(triggerRefName)
		sharedPiTriggerJobCounterRegistry.remove(triggerRefName)
		return &ctrl.Result{}, nil
	}

	if r.PartitionController != nil {
		// Allow unlabeled triggers to proceed so their live session-timeout path can start;
		// only reject triggers that carry the distribution label and are not owned by this replica.
		if labels := trigger.GetLabels(); labels != nil {
			if dist := labels[partition.DistributionLabelKey]; dist != "" {
				if !r.PartitionController.OwnsObject(trigger) {
					r.stopRunningTrigger(triggerRefName)
					r.remove(triggerRefName)
					sharedPiTriggerJobCounterRegistry.remove(triggerRefName)
					return &ctrl.Result{}, nil
				}
			}
		}
	}
	if trigger.Status.Phase == triggersv1.TriggerPhaseRunning {
		if err := r.clearExpiredAnnotationLease(ctx, logger, trigger); err != nil {
			return nil, err
		}
		if trigger.Status.LastGeneration == trigger.Generation {
			return r.reconcileSettledRunningTrigger(ctx, logger, triggerRefName, trigger)
		}
	}
	if trigger.Generation == 1 && trigger.Status.LastGeneration == 0 {
		logger.Info("Trigger created")
		return nil, nil
	}

	logger.Info("Trigger updated")
	return nil, nil
}

// reconcileSettledRunningTrigger handles a Running trigger whose generation is
// already reconciled: it either falls through to session (re)creation when no
// local watcher session exists, or serves a pending mailbox drain request as
// the session owner.
func (r *PiTriggerReconciler) reconcileSettledRunningTrigger(ctx context.Context, logger logr.Logger, triggerRefName string, trigger *triggersv1.PiTrigger) (*ctrl.Result, error) {
	// A worker Job reaching a terminal state sets the completion-requeue
	// annotation (see PiTriggerJobReconciler). When present, drain any
	// events that were queued in per-object mailboxes while their Jobs
	// were in flight. The annotation is acknowledged with an optimistic
	// lock so a newer notification is never erased, and a drain that
	// could not finish (contention, maxJobs, errors) requeues instead
	// of stranding queued events.
	//
	// Draining is reserved for the replica that owns the watcher
	// session: maxJobs is accounted in-process, so dispatching from a
	// non-owner would let two replicas each spend the whole budget.
	sessionCtx, sessionCancel, ok := r.localSessionContext(ctx, triggerRefName)
	if !ok {
		// The trigger claims to be Running but no watcher session exists
		// in this process: the previous session was torn down after a
		// lost session Lease (or never started because the Lease was
		// held elsewhere). Fall through and rebuild it; the session
		// Lease decides whether this replica may do so now, and a
		// pending drain stamp is picked up right after (see Reconcile).
		logger.Info("Trigger is Running without a local watcher session; rebuilding session")
		return nil, nil
	}
	defer sessionCancel()
	if stamp := trigger.GetAnnotations()[piTriggerWorkerFinishedRequeueAnnotation]; stamp != "" {
		// The drain is bound to the session incarnation: if the Lease is
		// lost while draining, sessionCtx is cancelled and the drain
		// stops acquiring object locks and creating Jobs. The stamp is
		// kept and the replacement owner picks it up.
		result, err := r.handleWorkerFinishedDrain(sessionCtx, logger, triggerRefName, trigger, stamp)
		if err != nil {
			if sessionCtx.Err() != nil && ctx.Err() == nil {
				logger.Info("Mailbox drain interrupted because the session was lost; leaving drain request for the new owner")
				return &ctrl.Result{Requeue: true}, nil
			}
			return nil, err
		}
		if result != nil {
			return result, nil
		}
	}
	return &ctrl.Result{}, nil
}

// workerFinishedDrainRetryDelay is how long to wait before retrying a drain
// pass that left work pending.
const workerFinishedDrainRetryDelay = 5 * time.Second

// handleWorkerFinishedDrain runs one mailbox drain pass in response to the
// drain-request annotation whose current value is stamp. The stamp is only
// acknowledged when nothing is left pending: while work remains (lock held
// elsewhere, maxJobs reached, transient error) the annotation stays so the
// scheduled retry — and any reconcile in between — drains again instead of
// forgetting durable events.
func (r *PiTriggerReconciler) handleWorkerFinishedDrain(ctx context.Context, logger logr.Logger, triggerRefName string, trigger *triggersv1.PiTrigger, stamp string) (*ctrl.Result, error) {
	outcome, err := r.drainAllObjectMailboxes(ctx, logger, triggerRefName, trigger)
	if err != nil {
		// Keep the annotation so the next reconcile retries the full pass.
		return nil, err
	}
	if outcome.pending {
		logger.V(1).Info("Mailbox drain left work pending; keeping drain request and requeueing", "retryAfter", workerFinishedDrainRetryDelay.String())
		return &ctrl.Result{RequeueAfter: workerFinishedDrainRetryDelay}, nil
	}
	if err := r.ackWorkerFinishedAnnotation(ctx, trigger, stamp); err != nil {
		if apierrors.IsNotFound(err) {
			return &ctrl.Result{}, nil
		}
		if apierrors.IsConflict(err) {
			// A newer notification (or an unrelated update) landed meanwhile;
			// the watch event for it reconciles again, nothing to do here.
			logger.V(1).Info("Worker-finished annotation changed concurrently; leaving it for the next reconcile")
		} else {
			return nil, fmt.Errorf("acknowledge worker-finished annotation: %w", err)
		}
	}
	return nil, nil
}

// ackWorkerFinishedAnnotation removes the worker-finished annotation only if
// the trigger still carries the exact revision we drained for (optimistic
// lock). A concurrent re-stamp by the Job controller therefore survives.
func (r *PiTriggerReconciler) ackWorkerFinishedAnnotation(ctx context.Context, trigger *triggersv1.PiTrigger, stamp string) error {
	return ackDrainRequestAnnotation(ctx, r.Client, trigger, stamp)
}

// clearExpiredAnnotationLease removes an annotation lease that a previous
// reconcile left behind. A lease that is still valid is left in place so a
// replica that is mid-reconcile keeps its claim, and the current reconcile
// requeues on it instead of racing ahead.
func (r *PiTriggerReconciler) clearExpiredAnnotationLease(ctx context.Context, logger logr.Logger, trigger *triggersv1.PiTrigger) error {
	return clearExpiredAnnotationLease(ctx, logger, r.Client, trigger, trigger.Spec.LockDuration.Duration)
}

//nolint:gocyclo
func (r *PiTriggerReconciler) createTrigger(reconcileCtx context.Context, reconcileLogger logr.Logger, triggerRefName string, trigger *triggersv1.PiTrigger) (*ctrl.Result, error) {
	// Per-stream restart positions. The persisted checkpoints (contiguous
	// accepted prefix per stream) are authoritative for the same generation.
	// The legacy single cursor only seeds streams without a checkpoint. When
	// this incarnation already ran once, it is the max of the error RV, the
	// trigger's own RV (local watches only — a remote cluster's RVs are
	// unrelated to it) and the newest Job RV: all safe lower bounds on what
	// still needs replay. For a fresh first session on a local watch the
	// trigger's own RV is used directly: the trigger object is created before
	// any event the user expects, so its RV precedes them and replaying from
	// it cannot skip. A remote first session has no such anchor — its stream
	// start stays empty and openWatchStreams anchors on a list RV instead.
	var resourceVersion string
	if len(trigger.Status.WatchCheckpoints) > 0 || trigger.Status.ErrorResourceVersion != "" {
		resourceVersion = triggerResourceVersion(trigger.Status.ErrorResourceVersion)
		if trigger.Spec.WatcherKubeconfigSecret.Name == "" && trigger.ResourceVersion != "" && natsort.Compare(resourceVersion, trigger.ResourceVersion) {
			resourceVersion = trigger.ResourceVersion
		}
		if latestJobResourceVersion, err := r.latestDispatchedResourceVersion(r.ctx, trigger); err != nil {
			return nil, err
		} else if latestJobResourceVersion != "" && natsort.Compare(resourceVersion, latestJobResourceVersion) {
			resourceVersion = latestJobResourceVersion
		}
	} else if trigger.Spec.WatcherKubeconfigSecret.Name == "" {
		// Fresh first session on a local watch: the trigger object is created
		// before any event the user expects, so its own RV is a strict lower
		// bound on those events — replaying from it cannot skip. Remote
		// watches have no such anchor; their first session lists for one.
		resourceVersion = triggerResourceVersion(trigger.ResourceVersion)
	}
	// The informer cache can lag the checkpoint flusher (10s tick), so resume
	// positions are re-read through the uncached reader: restarting from a
	// stale, older checkpoint replays already-accepted events (at-least-once),
	// while restarting from a heuristic cursor that ran ahead can skip them.
	lastGeneration := trigger.Status.LastGeneration
	watchCheckpoints := trigger.Status.WatchCheckpoints
	latest := &triggersv1.PiTrigger{}
	if err := r.authoritativeReader().Get(reconcileCtx, client.ObjectKeyFromObject(trigger), latest); err == nil {
		if latest.UID == trigger.UID {
			if latest.Status.LastGeneration > lastGeneration {
				lastGeneration = latest.Status.LastGeneration
			}
			watchCheckpoints = latest.Status.WatchCheckpoints
		}
	} else if !apierrors.IsNotFound(err) {
		return nil, err
	}
	restartCheckpoints := restartCheckpointsFor(watchCheckpoints, lastGeneration, trigger.Generation)
	gvr, gvk := buildTriggerResourceInfo(trigger.Spec.Resource)
	eventTypes := buildTriggerEventTypes(trigger.Spec.EventType)

	compiledTemplates := map[string]*template.Template{}
	if trigger.Spec.EventFilter != "" {
		if err := addCompiledTemplate(compiledTemplates, filterTemplateName, fmt.Sprintf("{{if %s}}true{{end}}", trigger.Spec.EventFilter), nil); err != nil {
			return nil, errors.Join(err, ErrInvalidTriggerContent, errors.New("failed to parse filter template"))
		}
	}

	depFetchCtx, depFetchCancel := context.WithTimeout(r.ctx, time.Minute)
	defer depFetchCancel()

	if err := validatePiAgentConfigRefs(depFetchCtx, r, trigger.Namespace, trigger.Spec.Agent); err != nil {
		return nil, err
	}
	if err := validateWorkerPolicy(trigger); err != nil {
		return nil, err
	}

	concurrency := normalizeConcurrency(trigger.Spec.Concurrency)
	resourceClient, err := getWatcherResourceClient(depFetchCtx, r, trigger.Namespace, r.DynamicClient.Resource(gvr), trigger.Spec.WatcherKubeconfigSecret, gvr)
	if err != nil {
		return nil, err
	}
	streamStarts := buildWatchStreamStarts(resourceClient, trigger.Spec.Namespaces, restartCheckpoints, resourceVersion)
	deliveryGate := r.get(triggerRefName)
	jobCounter := sharedPiTriggerJobCounterRegistry.get(triggerRefName)
	maxJobs := int(trigger.Spec.MaxJobs)

	r.ensureSessionRegistry(metricControllerPiTrigger, piTriggerRecoveryObject)
	sessionLease, result, err := r.acquireSessionLease(reconcileCtx, r.leaseClient(), r.Scheme, reconcileLogger, triggerRefName, trigger, &trigger.Spec.TriggerSpec)
	if err != nil || result != nil {
		return result, err
	}

	sessionTimeout := trigger.Spec.Timeout.Duration
	sessionCtx, sessionCancel := context.WithCancel(r.ctx)
	ctx := sessionCtx
	var timeoutCancel context.CancelFunc
	if sessionTimeout > 0 {
		remainingTimeout := time.Until(trigger.CreationTimestamp.Add(sessionTimeout))
		ctx, timeoutCancel = context.WithTimeout(sessionCtx, remainingTimeout)
	}

	session := r.startSession(ctx, r.leaseClient(), reconcileLogger, triggerRefName, sessionLease, func() {
		if timeoutCancel != nil {
			timeoutCancel()
		}
		sessionCancel()
	})

	logger := reconcileLogger.WithValues("trigger", triggerRefName, "grv", gvr.String())
	triggerKey := client.ObjectKeyFromObject(trigger)
	triggerUID := trigger.UID
	triggerGeneration := trigger.Generation

	handleSessionTimeout := func() {
		logger.Info("Trigger session timed out", "timeout", sessionTimeout.String())

		deleteCtx, deleteCancel := context.WithTimeout(r.ctx, 10*time.Second)
		defer deleteCancel()

		latest := &triggersv1.PiTrigger{}
		if err := r.Get(deleteCtx, triggerKey, latest); err != nil {
			if !apierrors.IsNotFound(err) {
				logger.Error(err, "Timed out trigger fetch failed")
			}
		} else if latest.UID != triggerUID || latest.Generation != triggerGeneration {
			logger.V(1).Info("Skipping timed out trigger deletion for stale session", "uid", latest.UID, "generation", latest.Generation)
		} else if latest.GetDeletionTimestamp() == nil || latest.GetDeletionTimestamp().IsZero() {
			if err := r.dispatchTriggerSessionTimeoutJob(deleteCtx, triggerRefName, latest); err != nil {
				logger.Error(err, "Timed out trigger job dispatch failed")
			}
			if deleted, err := deleteTriggerIncarnation(deleteCtx, r.Client, latest); err != nil {
				logger.Error(err, "Timed out trigger deletion failed")
			} else if !deleted {
				logger.V(1).Info("Timed out trigger was replaced or removed before deletion; skipping", "uid", latest.UID)
			}
		}

		r.stopSessionIfCurrent(triggerRefName, session)
	}
	if sessionTimeout > 0 {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			handleSessionTimeout()
			return nil, nil
		}
		go func() {
			<-ctx.Done()
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				handleSessionTimeout()
			}
		}()
	}

	streamLogger := reconcileLogger.WithValues("trigger", triggerRefName, "grv", gvr.String())
	streams, err := openWatchStreams(ctx, streamLogger, metricControllerPiTrigger, streamStarts, trigger.Spec.SendInitialEvents, trigger.Spec.LabelSelector, trigger.Spec.FieldSelector,
		historyExpiredReporter(metricControllerPiTrigger, r.Recorder, trigger, triggerRefName))
	if err != nil {
		r.stopRunningTrigger(triggerRefName)
		return nil, err
	}
	streamLogger.V(1).Info("Watch streams opened", "checkpoints", describeCheckpoints(streams.checkpoints()))

	// Record the recovery floor before the session accepts its first event:
	// a crash ahead of the first periodic flush must resume from here, not
	// from a heuristic cursor that can skip accepted-but-unpersisted events.
	if err := persistInitialWatchCheckpoints(ctx, r.Client, func() checkpointTarget { return piTriggerCheckpointTarget{&triggersv1.PiTrigger{}} }, triggerKey, triggerUID, triggerGeneration, streams); err != nil {
		streams.stop()
		r.stopRunningTrigger(triggerRefName)
		return nil, fmt.Errorf("persist initial watch checkpoints: %w", err)
	}

	go runCheckpointFlusher(ctx, r.Client, streamLogger, session, func() checkpointTarget { return piTriggerCheckpointTarget{&triggersv1.PiTrigger{}} }, triggerKey, triggerUID, triggerGeneration, streams)

	recordRuntimeError := func(errorReason, errorResourceVersion string) {
		const maxAttempts = 6
		var lastErr error
		for attempt := 0; attempt < maxAttempts; attempt++ {
			// Stop retrying if the controller or session context is cancelled
			if r.ctx.Err() != nil || ctx.Err() != nil {
				return
			}

			patchCtx, patchCancel := context.WithTimeout(r.ctx, time.Minute)
			latest := &triggersv1.PiTrigger{}
			if err := r.Get(patchCtx, triggerKey, latest); err != nil {
				patchCancel()
				// If the trigger was deleted, there's nothing to do.
				if apierrors.IsNotFound(err) {
					return
				}
				lastErr = err
				logger.Error(err, "Trigger fetch failed while recording runtime error", "attempt", attempt)
				// transient fetch error - retry after a short delay
				select {
				case <-time.After(time.Second):
					continue
				case <-ctx.Done():
					return
				}
			}
			patchCancel()

			if latest.Generation != trigger.Generation {
				return
			}
			if latest.Status.Phase == triggersv1.TriggerPhaseError && latest.Status.ErrorReason == errorReason && latest.Status.ErrorResourceVersion == errorResourceVersion {
				return
			}

			patched := latest.DeepCopy()
			patched.Status.ErrorTime = metav1.Now()
			patched.Status.ErrorReason = errorReason
			patched.Status.ErrorResourceVersion = errorResourceVersion

			patchCtx2, patchCancel2 := context.WithTimeout(r.ctx, time.Minute)
			err := r.Status().Patch(patchCtx2, patched, client.MergeFrom(latest))
			patchCancel2()
			if err == nil {
				return
			}
			if apierrors.IsNotFound(err) {
				return
			}
			lastErr = err
			logger.Error(err, "Trigger status update failed while recording runtime error", "attempt", attempt)

			// On transient errors (conflicts, etc.) retry with backoff
			if attempt < maxAttempts-1 {
				backoff := time.Second * time.Duration(1<<uint(attempt))
				if backoff > 8*time.Second {
					backoff = 8 * time.Second
				}
				select {
				case <-time.After(backoff):
					continue
				case <-ctx.Done():
					return
				}
			}
		}
		if lastErr != nil {
			logger.Error(lastErr, "Giving up recording runtime error after retries")
		}
	}

	logger.Info("Watcher started")

	// Dispatch pipeline: one reader goroutine owns the watch streams and
	// performs the cheap, order-sensitive work (bookmarks, filters, metadata).
	// It hands every accepted event to one of `concurrency` worker goroutines,
	// chosen by hashing the watched object's identity. Events for the same
	// object therefore always flow through the same worker, in watch order,
	// which is what makes per-object FIFO hold even with concurrency > 1.
	//
	// With object serialization (the default) the reader persists each event
	// to the object's mailbox before acknowledging it on the stream, and the
	// workers only drain mailboxes: a crash between acceptance and Job
	// creation can never lose the event, and the restart checkpoint is tied to
	// that durable write rather than to the newest Job that happened to exist.
	durable := objectSerializationEnabledFor(&trigger.Spec.TriggerSpec)
	workerQueues := make([]chan piDispatchTask, concurrency)
	for i := range workerQueues {
		workerQueues[i] = make(chan piDispatchTask, piDispatchQueueCapacity)
	}
	// dispatchDirect is the non-serialized path: one Job per event, no mailbox.
	dispatchDirect := func(task piDispatchTask) bool {
		for {
			slotReserved := false
			for {
				reserved, runningJobs, err := jobCounter.reserveSlot(ctx, r.Client, trigger, maxJobs)
				if err != nil {
					logger.Error(err, "Pi worker job slot refresh failed, retrying", "name", task.metadata["name"], "namespace", task.metadata["namespace"], "resourceVersion", task.object.GetResourceVersion(), "retryAfter", piTriggerJobSlotRetryDelay.String())
					if !sleepContext(ctx, piTriggerJobSlotRetryDelay) {
						return false
					}
					continue
				}
				if reserved {
					slotReserved = true
					break
				}
				logger.V(1).Info("Pi worker event requeued because maxJobs is reached", "name", task.metadata["name"], "namespace", task.metadata["namespace"], "resourceVersion", task.object.GetResourceVersion(), "runningJobs", runningJobs, "maxJobs", maxJobs, "retryAfter", piTriggerJobSlotRetryDelay.String())
				if !sleepContext(ctx, piTriggerJobSlotRetryDelay) {
					return false
				}
			}

			jobName, rv, err := r.dispatchPiJob(ctx, triggerRefName, trigger, task.event, task.object)
			if errors.Is(err, errPiTriggerObjectBusy) {
				// Only reachable when serialization is toggled under a running
				// session; the event is durably queued, treat as deferred.
				if slotReserved {
					jobCounter.releaseReservedSlot()
				}
				deliveryGate.recordSuccess()
				logger.Info("Pi worker event queued for serialized dispatch", "resourceVersion", rv, "eventType", task.event.Type, "name", task.metadata["name"], "namespace", task.metadata["namespace"])
				task.stream.accept.done(task.object.GetResourceVersion())
				return true
			}
			if err != nil {
				if slotReserved {
					jobCounter.releaseReservedSlot()
				}
				deliveryGate.recordFailure()
				emitTriggerCallFailureEvent(r.Recorder, trigger, triggerRefName, "CREATE", "job", task.event.Type, task.metadata, err)
				recordRuntimeError(fmt.Sprintf("job dispatch failed: %v", err), task.object.GetResourceVersion())
				retryDelay := deliveryGate.delay()
				if retryDelay <= 0 {
					retryDelay = time.Second
				}
				logger.Error(err, "Pi worker job dispatch failed, retrying", "name", task.metadata["name"], "namespace", task.metadata["namespace"], "resourceVersion", task.object.GetResourceVersion(), "retryAfter", retryDelay.String())
				if !sleepContext(ctx, retryDelay) {
					return false
				}
				continue
			}

			deliveryGate.recordSuccess()
			logger.Info("Pi worker job dispatched", "job", jobName, "resourceVersion", rv, "eventType", task.event.Type)
			task.stream.accept.done(task.object.GetResourceVersion())
			return true
		}
	}
	// drainHinted is the serialized path: the event is already in the mailbox,
	// drain that object's mailbox (head first, one Job at a time). A Job
	// already in flight is not pending: its completion stamps a drain request.
	// Pending outcomes (lock held elsewhere, maxJobs reached) are retried here
	// for a bounded time, after which the periodic backlog scan takes over so
	// one object cannot pin a worker forever.
	drainHinted := func(objectKey string) bool {
		objectNamespace, objectName := splitMailboxObjectKey(objectKey)
		pendingSince := time.Time{}
		for {
			if delay := deliveryGate.delay(); delay > 0 {
				recordDeliveryBackoff(kindPiTrigger, triggerRefName)
				logger.V(1).Info("Delaying job creation due to sustained dispatch failure", "name", objectName, "namespace", objectNamespace, "delay", delay.String(), "consecutiveFailures", deliveryGate.consecutiveFailures())
				if !sleepContext(ctx, delay) {
					return false
				}
			}
			dispatched, pending, err := r.drainObjectMailbox(ctx, triggerRefName, trigger, objectNamespace, objectName)
			if err != nil {
				if ctx.Err() != nil {
					return false
				}
				deliveryGate.recordFailure()
				emitTriggerCallFailureEvent(r.Recorder, trigger, triggerRefName, "CREATE", "job", watch.Added, map[string]interface{}{"name": objectName, "namespace": objectNamespace}, err)
				recordRuntimeError(fmt.Sprintf("job dispatch failed: %v", err), "")
				retryDelay := deliveryGate.delay()
				if retryDelay <= 0 {
					retryDelay = time.Second
				}
				logger.Error(err, "Pi worker mailbox drain failed, retrying", "name", objectName, "namespace", objectNamespace, "retryAfter", retryDelay.String())
				if !sleepContext(ctx, retryDelay) {
					return false
				}
				continue
			}
			if dispatched > 0 {
				deliveryGate.recordSuccess()
			}
			if !pending {
				return true
			}
			if pendingSince.IsZero() {
				pendingSince = time.Now()
			}
			if time.Since(pendingSince) > piTriggerPendingRetryBudget {
				logger.V(1).Info("Pi worker mailbox left pending for the backlog scan", "name", objectName, "namespace", objectNamespace, "dispatched", dispatched)
				return true
			}
			logger.V(1).Info("Pi worker mailbox pending (lock held elsewhere or maxJobs reached), retrying", "name", objectName, "namespace", objectNamespace, "retryAfter", piTriggerJobSlotRetryDelay.String())
			if !sleepContext(ctx, piTriggerJobSlotRetryDelay) {
				return false
			}
		}
	}
	for i := range workerQueues {
		queue := workerQueues[i]
		recordWatcherGoroutineStart(metricControllerPiTrigger)
		go func() {
			defer recordWatcherGoroutineDone(metricControllerPiTrigger)
			for {
				var task piDispatchTask
				select {
				case <-ctx.Done():
					return
				case task = <-queue:
				}
				if task.objectKey != "" {
					if !drainHinted(task.objectKey) {
						return
					}
					continue
				}
				if delay := deliveryGate.delay(); delay > 0 {
					recordDeliveryBackoff(kindPiTrigger, triggerRefName)
					logger.V(1).Info("Delaying job creation due to sustained dispatch failure", "name", task.metadata["name"], "namespace", task.metadata["namespace"], "delay", delay.String(), "consecutiveFailures", deliveryGate.consecutiveFailures())
					if !sleepContext(ctx, delay) {
						return
					}
				}
				if !dispatchDirect(task) {
					return
				}
			}
		}()
	}

	// hintObject routes a mailbox key to the worker owning that object.
	hintObject := func(objectKey string) bool {
		objectNamespace, objectName := splitMailboxObjectKey(objectKey)
		select {
		case <-ctx.Done():
			return false
		case workerQueues[dispatchWorkerIndex(objectNamespace, objectName, len(workerQueues))] <- piDispatchTask{objectKey: objectKey}:
			return true
		}
	}
	if durable {
		startMailboxBacklogScanner(ctx, logger, metricControllerPiTrigger, r.authoritativeReader(), session, trigger, hintObject)
	}

	recordWatcherGoroutineStart(metricControllerPiTrigger)
	go func() {
		defer recordWatcherGoroutineDone(metricControllerPiTrigger)
		defer streams.stop()
		defer func() {
			if ctx.Err() == nil {
				logger.Info("Watcher reader stopped")
			}
		}()

		for {
			stream, event, ok := streams.next(ctx)
			if !ok {
				return
			}

			event.Object.GetObjectKind().SetGroupVersionKind(gvk)
			unstructuredObj, ok := event.Object.(*unstructured.Unstructured)
			if !ok {
				logger.Error(fmt.Errorf("event conversion to unstructured failed"), "Skipping malformed watch event", "eventType", event.Type)
				continue
			}
			rv := unstructuredObj.GetResourceVersion()
			stream.advanceCursor(rv)

			if _, ok := eventTypes[string(event.Type)]; !ok {
				stream.accept.mark(rv)
				continue
			}

			if isControllerInternalObject(unstructuredObj) {
				// Mailbox ConfigMaps and lock/session Leases are controller
				// bookkeeping. A trigger that watches ConfigMaps or Leases must
				// not feed on its own queues and locks, otherwise every
				// dispatch would produce another event (and another lock).
				stream.accept.mark(rv)
				continue
			}

			if trigger.Spec.EventFilter != "" {
				renderedMatch, err := renderTemplateToString(compiledTemplates, filterTemplateName, unstructuredObj.Object)
				if err != nil {
					logger.Error(err, "Skipping watch event because event filter evaluation failed", "eventType", event.Type, "resourceVersion", rv, "name", unstructuredObj.GetName(), "namespace", unstructuredObj.GetNamespace())
					stream.accept.mark(rv)
					continue
				}
				if renderedMatch != trueString {
					stream.accept.mark(rv)
					continue
				}
			}

			metadata, ok := unstructuredObj.Object["metadata"].(map[string]interface{})
			if !ok {
				logger.Error(fmt.Errorf("object metadata is missing or invalid"), "Skipping malformed watch event", "eventType", event.Type, "resourceVersion", rv)
				continue
			}
			if rv == "" {
				logger.Error(errors.New("object metadata.resourceVersion is missing"), "Skipping malformed watch event", "eventType", event.Type, "name", unstructuredObj.GetName(), "namespace", unstructuredObj.GetNamespace())
				continue
			}
			objNS, objName := watchedObjectIdentity(trigger, unstructuredObj.Object)

			if durable {
				// Persist first, acknowledge second: the mailbox write is the
				// acceptance point for the stream checkpoint.
				entry := piTriggerMailboxEntry{EventType: string(event.Type), ResourceVersion: rv, Object: unstructuredObj.Object}
				if err := enqueueWithBackpressure(ctx, logger, r.leaseClient(), trigger, entry); err != nil {
					if !errors.Is(err, errMailboxEntryRejected) {
						return
					}
					// Permanent rejection: surface it, checkpoint past the
					// event and keep the stream alive.
					reportRejectedMailboxEntry(logger, r.Recorder, trigger, triggerRefName, entry, err)
					recordRuntimeError(fmt.Sprintf("durable queue write rejected: %v", err), rv)
					stream.accept.mark(rv)
					continue
				}
				stream.accept.mark(rv)
				if !hintObject(mailboxObjectKey(objNS, objName)) {
					return
				}
				continue
			}

			stream.accept.begin(rv)
			task := piDispatchTask{event: event, object: unstructuredObj, metadata: metadata, stream: stream}
			select {
			case <-ctx.Done():
				return
			case workerQueues[dispatchWorkerIndex(objNS, objName, len(workerQueues))] <- task:
			}
		}
	}()

	return nil, nil
}

// piDispatchTask is one accepted watch event on its way to a dispatch worker.
type piDispatchTask struct {
	event    watch.Event
	object   *unstructured.Unstructured
	metadata map[string]interface{}
	// stream is the originating watch stream; its acceptance tracker is
	// advanced once the event turned into a Job (direct mode).
	stream *watchStream
	// objectKey, when set, is a mailbox hint instead of an event: the worker
	// drains that object's mailbox (serialized mode).
	objectKey string
}

// piDispatchQueueCapacity bounds each worker's backlog. When a worker falls
// behind (maxJobs reached, API slowness) the reader blocks on that queue, which
// applies back-pressure to the watch stream instead of growing memory.
const piDispatchQueueCapacity = 64

// piTriggerPendingRetryBudget bounds how long a dispatch worker keeps retrying
// a mailbox whose head cannot be dispatched because the object lock is held
// elsewhere or maxJobs is reached. Beyond it the periodic backlog scan
// (mailboxBacklogScanInterval) re-hints the mailbox, so the worker is free for
// other objects.
const piTriggerPendingRetryBudget = 2 * time.Minute

// dispatchWorkerIndex routes a watched object to a stable worker so that all
// events of one object are processed by the same goroutine in arrival order.
func dispatchWorkerIndex(objectNamespace, objectName string, workers int) int {
	if workers <= 1 {
		return 0
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(objectNamespace))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(objectName))
	return int(h.Sum32() % uint32(workers))
}

// errPiTriggerObjectBusy is a sentinel returned by dispatchPiJob when the event
// could not be dispatched immediately because another worker Job is in flight
// for the watched object (or older events are queued ahead of it). The event
// has been durably queued in the per-object mailbox, so the caller should treat
// it as a successful (deferred) dispatch and advance its lastResourceVersion.
var errPiTriggerObjectBusy = errors.New("pi worker dispatch deferred: object busy; event queued")

// objectLockPurposeDispatch/Drain tag the per-object Lease holder so operators
// can tell which code path is holding a lock.
const (
	objectLockPurposeDispatch = "dispatch"
	objectLockPurposeDrain    = "drain"
)

// dispatchPiJob delivers one watch event as a worker Job.
//
// When object serialization is enabled (the default) dispatch is serialized per
// watched object: at most one in-flight Job per object and strict
// resourceVersion order. The critical section (in-flight check + create) is
// fenced by an in-process mutex and the durable per-object Lease, so neither a
// concurrent same-pod drain nor a failover replica can start a second Job. If
// the object is busy, or older events are still queued, the event is appended
// to the object's mailbox and errPiTriggerObjectBusy is returned; the backlog
// drains when the running Job terminates.
//
// When object serialization is disabled the event is dispatched directly.
func (r *PiTriggerReconciler) dispatchPiJob(ctx context.Context, triggerRefName string, trigger *triggersv1.PiTrigger, event watch.Event, obj *unstructured.Unstructured) (string, string, error) {
	rv := obj.GetResourceVersion()
	if rv == "" {
		return "", "", errors.New("watched object has no resourceVersion")
	}

	eventPayload := piTriggerEventInput{
		TriggerRefName:   triggerRefName,
		TriggerName:      trigger.Name,
		TriggerNamespace: trigger.Namespace,
		EventType:        string(event.Type),
		ResourceVersion:  rv,
		Object:           obj.Object,
	}
	metadataPayload := piTriggerJobMetadata{
		TriggerRefName:   triggerRefName,
		TriggerName:      trigger.Name,
		TriggerNamespace: trigger.Namespace,
		EventType:        string(event.Type),
		ResourceVersion:  rv,
	}

	if !objectSerializationEnabledFor(&trigger.Spec.TriggerSpec) {
		jobName, _, err := r.createPiWorkerJob(ctx, triggerRefName, trigger, eventPayload, metadataPayload)
		return jobName, rv, err
	}

	objNS, objName := watchedObjectIdentity(trigger, obj.Object)
	entry := piTriggerMailboxEntry{EventType: string(event.Type), ResourceVersion: rv, Object: obj.Object}
	// enqueue durably records the event and reports the object as busy; the
	// job name is always empty because no Job is created on this path.
	//
	// Every successful enqueue is followed by an explicit drain request on
	// the trigger. The Job completion (or lock holder) that we are queuing
	// behind may already have stamped and been acknowledged before our
	// enqueue committed, and a lock expiring produces no event at all, so
	// without this stamp the queued event could have no future wake-up.
	enqueue := func() (string, error) {
		if err := enqueueMailboxEvent(ctx, r.leaseClient(), trigger, entry); err != nil {
			return "", err
		}
		if err := requestMailboxDrain(ctx, r.Client, piTriggerRecoveryObject(trigger.Namespace, trigger.Name), trigger.UID); err != nil {
			return "", err
		}
		return rv, errPiTriggerObjectBusy
	}

	unlock := r.objectMutexes.Lock(objectMutexKey(trigger, objNS, objName))
	defer unlock()

	holderIdentity := objectLockHolderIdentity(triggerSessionHolderIdentity("pitrigger", triggerRefName), objectLockPurposeDispatch)
	scope, acquired, err := acquireObjectLockScope(ctx, r.leaseClient(), trigger, objNS, objName, holderIdentity, objectLockDurationFor(&trigger.Spec.TriggerSpec))
	if err != nil {
		return "", "", err
	}
	if !acquired {
		// Someone else (a drain or a failover replica) is inside the critical
		// section. Queue the event; enqueue() stamps the drain request.
		rv, err := enqueue()
		return "", rv, err
	}
	defer scope.release()
	// Every side effect below runs under the lock-bounded context so a slow
	// API server cannot push us past the point where a peer may take over.
	ctx = scope.ctx

	busy, err := r.hasInFlightObjectJob(ctx, trigger, objNS, objName)
	if err != nil {
		return "", "", err
	}
	if busy {
		rv, err := enqueue()
		return "", rv, err
	}

	// FIFO: if older events are still queued, this one goes behind them and the
	// head of the queue is dispatched instead. The caller's reserved MaxJobs
	// slot is consumed by the head Job, so this is reported as a regular
	// dispatch (not busy) with the head's Job name.
	if _, found, err := peekMailboxHead(ctx, r.leaseClient(), trigger, objNS, objName); err != nil {
		return "", "", err
	} else if found {
		if err := enqueueMailboxEvent(ctx, r.leaseClient(), trigger, entry); err != nil {
			return "", "", err
		}
		headJob, created, dispatched, err := r.dispatchMailboxHead(ctx, triggerRefName, trigger, objNS, objName)
		if err != nil {
			return "", "", err
		}
		if dispatched && created {
			return headJob, rv, nil
		}
		if dispatched {
			// The head was a replay of a Job that already exists. If that Job
			// is terminal no completion will ever wake the rest of the queue,
			// so ask the reconcile to continue draining.
			if err := requestMailboxDrain(ctx, r.Client, piTriggerRecoveryObject(trigger.Namespace, trigger.Name), trigger.UID); err != nil {
				return "", "", err
			}
		}
		return "", rv, errPiTriggerObjectBusy
	}

	jobName, _, err := r.createPiWorkerJob(ctx, triggerRefName, trigger, eventPayload, metadataPayload)
	return jobName, rv, err
}

// objectMutexKey identifies a watched object of a trigger for the in-process
// mutex map.
func objectMutexKey(trigger *triggersv1.PiTrigger, objectNamespace, objectName string) string {
	return trigger.Namespace + "/" + trigger.Name + "|" + mailboxObjectKey(objectNamespace, objectName)
}

// hasInFlightObjectJob reports whether any non-terminal worker Job for this
// trigger is associated with the given watched object. The Job is the durable
// in-flight marker; a terminal (Complete/Failed) Job no longer blocks dispatch.
// jobBelongsToTrigger reports whether job was created by this trigger
// incarnation. Jobs that carry a UID annotation must match; Jobs without one
// (created before the annotation existed) are accepted by name only.
//
// A Job is accepted when its triggers.harikube.info/trigger-uid annotation
// matches; Jobs without that annotation (created before it existed) are
// accepted only when their controller ownerReference points at this trigger
// UID. A Job that carries neither is a foreign artefact and is rejected. When
// the trigger itself has no UID (unit tests with hand-built objects) the
// check is skipped.
func jobBelongsToTrigger(job *batchv1.Job, trigger *triggersv1.PiTrigger) bool {
	if trigger.UID == "" {
		return true
	}
	if uid := job.GetAnnotations()[piTriggerUIDAnnotation]; uid != "" {
		return uid == string(trigger.UID)
	}
	if owner := metav1.GetControllerOf(job); owner != nil {
		return owner.UID == trigger.UID
	}
	return false
}

// errForeignWorkerJob is returned when a worker Job with the expected name
// exists but was created by a different trigger incarnation.
var errForeignWorkerJob = errors.New("worker job belongs to another trigger incarnation")

func (r *PiTriggerReconciler) hasInFlightObjectJob(ctx context.Context, trigger *triggersv1.PiTrigger, objectNamespace, objectName string) (bool, error) {
	jobList := &batchv1.JobList{}
	if err := r.authoritativeReader().List(ctx, jobList,
		client.InNamespace(trigger.Namespace),
		client.MatchingLabels{
			piTriggerManagedLabel:     "true",
			piTriggerTriggerNameLabel: trigger.Name,
		},
	); err != nil {
		return false, err
	}
	wantKey := mailboxObjectKey(objectNamespace, objectName)
	for i := range jobList.Items {
		job := &jobList.Items[i]
		if job.GetAnnotations()[piTriggerObjectKeyAnnotation] != wantKey {
			continue
		}
		if !jobBelongsToTrigger(job, trigger) {
			continue
		}
		if _, terminal, _ := derivePiJobResult(job); !terminal {
			return true, nil
		}
	}
	return false, nil
}

// authoritativeReader returns the uncached reader when configured, otherwise
// the regular client. Serialization decisions must not be made on stale
// informer data, so callers inside the object-lock critical section use this.
func (r *PiTriggerReconciler) authoritativeReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

// leaseClient is the client used for every Lease and mailbox operation: writes
// go to the API server as usual, reads bypass the informer cache.
func (r *PiTriggerReconciler) leaseClient() client.Client {
	return newAuthoritativeClient(r.Client, r.APIReader)
}

// drainOutcome summarizes one pass over the trigger's object mailboxes.
type drainOutcome struct {
	// dispatched is the number of worker Jobs created from mailbox heads.
	dispatched int
	// pending is true when at least one mailbox still has work that could not
	// be dispatched now (lock contention, maxJobs reached, transient error).
	// The caller must schedule another drain instead of waiting for the next
	// event, which may never come.
	pending bool
}

// drainAllObjectMailboxes drains every per-object mailbox owned by this
// trigger. It is invoked from reconcile when a worker Job completes, so events
// that were queued behind that Job get dispatched without waiting for a new
// watch event. Errors on individual mailboxes are logged and reported through
// drainOutcome.pending; a listing failure is returned as an error.
func (r *PiTriggerReconciler) drainAllObjectMailboxes(ctx context.Context, logger logr.Logger, triggerRefName string, trigger *triggersv1.PiTrigger) (drainOutcome, error) {
	outcome := drainOutcome{}
	if !objectSerializationEnabledFor(&trigger.Spec.TriggerSpec) {
		return outcome, nil
	}
	// Only mailboxes owned by this incarnation are returned: ones left over
	// from a deleted same-name trigger are garbage-collected by their owner
	// and must never hand old events to the new trigger.
	mailboxes, err := listOwnedMailboxes(ctx, r.authoritativeReader(), trigger)
	if err != nil {
		return outcome, err
	}
	for i := range mailboxes {
		// The context is bound to the session incarnation (see
		// preflightReconcile): stop dispatching as soon as ownership is gone.
		if err := ctx.Err(); err != nil {
			return outcome, err
		}
		objectKey := mailboxes[i].GetAnnotations()[piTriggerMailboxObjectKeyAnnotation]
		objNS, objName := splitMailboxObjectKey(objectKey)
		if objName == "" {
			continue
		}
		n, pending, err := r.drainObjectMailbox(ctx, triggerRefName, trigger, objNS, objName)
		outcome.dispatched += n
		if err != nil {
			logger.Error(err, "Failed to drain object mailbox", "object", objectKey)
			outcome.pending = true
			continue
		}
		if pending {
			outcome.pending = true
		}
		if n > 0 {
			logger.Info("Drained queued object events", "object", objectKey, "dispatched", n)
		}
	}
	return outcome, nil
}

// splitMailboxObjectKey splits a stored "namespace/name" object key. A name
// with no namespace (cluster-scoped) yields an empty namespace.
func splitMailboxObjectKey(key string) (string, string) {
	if idx := strings.LastIndex(key, "/"); idx >= 0 {
		return key[:idx], key[idx+1:]
	}
	return "", key
}

// drainObjectMailbox dispatches at most one queued event for a single watched
// object: it takes the object lock, verifies no Job is in flight, reserves a
// MaxJobs slot and creates a Job for the mailbox head. It returns the number
// of Jobs created (0 or 1) and whether work remains that could not be
// dispatched right now (lock held elsewhere, maxJobs reached, or the mailbox
// still has entries behind the one dispatched).
func (r *PiTriggerReconciler) drainObjectMailbox(ctx context.Context, triggerRefName string, trigger *triggersv1.PiTrigger, objectNamespace, objectName string) (int, bool, error) {
	unlock := r.objectMutexes.Lock(objectMutexKey(trigger, objectNamespace, objectName))
	defer unlock()

	holderIdentity := objectLockHolderIdentity(triggerSessionHolderIdentity("pitrigger", triggerRefName), objectLockPurposeDrain)
	scope, acquired, err := acquireObjectLockScope(ctx, r.leaseClient(), trigger, objectNamespace, objectName, holderIdentity, objectLockDurationFor(&trigger.Spec.TriggerSpec))
	if err != nil {
		recordMailboxDrain(kindPiTrigger, triggerRefName, metricResultError)
		return 0, true, err
	}
	if !acquired {
		// Another holder is inside the critical section for this object; it
		// will dispatch the head, or we retry on the requeue.
		recordMailboxLockConflict(kindPiTrigger, triggerRefName)
		recordMailboxDrain(kindPiTrigger, triggerRefName, metricMailboxDrainBusy)
		return 0, true, nil
	}
	defer scope.release()
	ctx = scope.ctx

	jobCounter := sharedPiTriggerJobCounterRegistry.get(triggerRefName)
	slotReserved := false
	defer func() {
		if slotReserved {
			jobCounter.releaseReservedSlot()
		}
	}()

	// Loop because a head entry can be a replay whose Job already exists and
	// is already terminal: popping it must not stop the drain, since no
	// completion will ever come for it. The loop ends when a Job is created,
	// a live Job is found in flight, or the mailbox is empty.
	for {
		if _, found, err := peekMailboxHead(ctx, r.leaseClient(), trigger, objectNamespace, objectName); err != nil {
			recordMailboxDrain(kindPiTrigger, triggerRefName, metricResultError)
			return 0, true, err
		} else if !found {
			recordMailboxDrain(kindPiTrigger, triggerRefName, metricMailboxDrainEmpty)
			return 0, false, nil
		}

		busy, err := r.hasInFlightObjectJob(ctx, trigger, objectNamespace, objectName)
		if err != nil {
			recordMailboxDrain(kindPiTrigger, triggerRefName, metricResultError)
			return 0, true, err
		}
		if busy {
			// The in-flight Job's completion will trigger the next drain.
			recordMailboxDrain(kindPiTrigger, triggerRefName, metricMailboxDrainBusy)
			return 0, false, nil
		}

		// Honour spec.maxJobs exactly like the watcher path does: the head Job
		// consumes a slot; if none is free the mailbox stays queued and the
		// reconcile requeues.
		if !slotReserved {
			reserved, _, err := jobCounter.reserveSlot(ctx, r.Client, trigger, int(trigger.Spec.MaxJobs))
			if err != nil {
				recordMailboxDrain(kindPiTrigger, triggerRefName, metricResultError)
				return 0, true, err
			}
			if !reserved {
				recordMailboxDrain(kindPiTrigger, triggerRefName, metricMailboxDrainFull)
				return 0, true, nil
			}
			slotReserved = true
		}

		_, created, dispatched, err := r.dispatchMailboxHead(ctx, triggerRefName, trigger, objectNamespace, objectName)
		if err != nil {
			if created {
				slotReserved = false // the Job exists and owns the slot
			}
			recordMailboxDrain(kindPiTrigger, triggerRefName, metricResultError)
			return boolToInt(created), true, err
		}
		if !dispatched {
			recordMailboxDrain(kindPiTrigger, triggerRefName, metricMailboxDrainEmpty)
			return 0, false, nil
		}
		if created {
			// More entries may be queued behind the head; they are dispatched
			// when this Job completes, so they are not "pending" in the retry
			// sense.
			slotReserved = false
			recordMailboxDrain(kindPiTrigger, triggerRefName, metricMailboxDrainDispatched)
			return 1, false, nil
		}
		// Duplicate of an existing Job: re-check in-flight state on the next
		// iteration (non-terminal → busy; terminal → continue with next head).
	}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// dispatchMailboxHead creates a worker Job for the head mailbox entry and pops
// it on success. The caller must hold the object lock and have verified no Job
// is in flight. The head is only dequeued after the Job exists (its RV-stamped
// name dedups any replay), so a failed create leaves the event queued. It
// returns the Job name, whether a new Job was created (false when the head was
// a replay of an existing Job), whether the head was popped, and an error.
func (r *PiTriggerReconciler) dispatchMailboxHead(ctx context.Context, triggerRefName string, trigger *triggersv1.PiTrigger, objectNamespace, objectName string) (string, bool, bool, error) {
	head, found, err := peekMailboxHead(ctx, r.leaseClient(), trigger, objectNamespace, objectName)
	if err != nil {
		return "", false, false, err
	}
	if !found {
		return "", false, false, nil
	}

	eventPayload := piTriggerEventInput{
		TriggerRefName:   triggerRefName,
		TriggerName:      trigger.Name,
		TriggerNamespace: trigger.Namespace,
		EventType:        head.EventType,
		ResourceVersion:  head.ResourceVersion,
		Object:           head.Object,
	}
	metadataPayload := piTriggerJobMetadata{
		TriggerRefName:   triggerRefName,
		TriggerName:      trigger.Name,
		TriggerNamespace: trigger.Namespace,
		EventType:        head.EventType,
		ResourceVersion:  head.ResourceVersion,
	}
	jobName, created, err := r.createPiWorkerJob(ctx, triggerRefName, trigger, eventPayload, metadataPayload)
	if err != nil {
		return "", false, false, err
	}
	if err := dequeueMailboxHead(ctx, r.leaseClient(), trigger, objectNamespace, objectName, head.ResourceVersion); err != nil {
		return jobName, created, true, err
	}
	return jobName, created, true, nil
}

func (r *PiTriggerReconciler) dispatchTriggerSessionTimeoutJob(ctx context.Context, triggerRefName string, trigger *triggersv1.PiTrigger) error {
	timedOutTrigger := trigger.DeepCopy()
	if timedOutTrigger.GetDeletionTimestamp() == nil || timedOutTrigger.GetDeletionTimestamp().IsZero() {
		timedOutTrigger.DeletionTimestamp = ptr.To(metav1.Now())
	}

	payload, err := runtime.DefaultUnstructuredConverter.ToUnstructured(timedOutTrigger)
	if err != nil {
		return err
	}

	const timeoutMessage = "trigger session timed out"
	rv := timeoutPinnedResourceVersion(trigger)
	if rv == "" {
		rv = "0"
	}
	eventPayload := piTriggerEventInput{
		TriggerRefName:   triggerRefName,
		TriggerName:      timedOutTrigger.Name,
		TriggerNamespace: timedOutTrigger.Namespace,
		EventType:        string(triggersv1.EventTypeDeleted),
		ResourceVersion:  rv,
		Message:          timeoutMessage,
		Object:           payload,
	}
	metadataPayload := piTriggerJobMetadata{
		TriggerRefName:   triggerRefName,
		TriggerName:      timedOutTrigger.Name,
		TriggerNamespace: timedOutTrigger.Namespace,
		EventType:        string(triggersv1.EventTypeDeleted),
		ResourceVersion:  rv,
		Message:          timeoutMessage,
	}
	_, _, err = r.createPiWorkerJob(
		ctx,
		triggerRefName,
		timedOutTrigger,
		eventPayload,
		metadataPayload,
		"TIMED_OUT: The trigger session timed out. Use the payload and metadata to handle timeout cleanup for this deleted trigger.",
	)
	if err != nil {
		return err
	}
	return r.pinTimeoutResourceVersion(ctx, trigger, rv)
}

// pinTimeoutResourceVersion records the resourceVersion used for the timeout
// Job on the trigger so subsequent reconciles of the still-terminating
// trigger dispatch the same Job identity. Best-effort: conflicts and missing
// objects are ignored because the next reconcile will retry, and a failed
// stamp never blocks the dispatch that already happened.
func (r *PiTriggerReconciler) pinTimeoutResourceVersion(ctx context.Context, trigger *triggersv1.PiTrigger, rv string) error {
	annotations := trigger.GetAnnotations()
	if strings.TrimSpace(annotations[piTriggerTimeoutResourceVersionAnnotation]) == rv {
		return nil
	}
	latest := &triggersv1.PiTrigger{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: trigger.Namespace, Name: trigger.Name}, latest); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	if latest.UID != trigger.UID {
		return nil
	}
	if strings.TrimSpace(latest.GetAnnotations()[piTriggerTimeoutResourceVersionAnnotation]) == rv {
		return nil
	}
	updated := latest.DeepCopy()
	newAnnotations := updated.GetAnnotations()
	if newAnnotations == nil {
		newAnnotations = map[string]string{}
	}
	newAnnotations[piTriggerTimeoutResourceVersionAnnotation] = rv
	updated.SetAnnotations(newAnnotations)
	if err := r.Patch(ctx, updated, client.MergeFromWithOptions(latest, client.MergeFromWithOptimisticLock{})); err != nil {
		if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
			return nil
		}
		return err
	}
	return nil
}

func (r *PiTriggerReconciler) dispatchOwnerLeaseTimeoutJob(ctx context.Context, triggerRefName string, trigger *triggersv1.PiTrigger) error {
	leaseName, ok, err := r.expiredOwnerLeaseName(ctx, trigger, time.Now().UTC())
	if err != nil || !ok {
		return err
	}

	payload, err := runtime.DefaultUnstructuredConverter.ToUnstructured(trigger.DeepCopy())
	if err != nil {
		return err
	}

	timeoutMessage := fmt.Sprintf("owner lease %s timed out", leaseName)
	rv := timeoutPinnedResourceVersion(trigger)
	if rv == "" {
		rv = "0"
	}
	// Owner-lease timeouts use the lease name in the identity, so repeated
	// reconciles already converge on the same Job; pinning the resourceVersion
	// keeps the identity stable across annotation-driven RV bumps as well.
	eventPayload := piTriggerEventInput{
		TriggerRefName:    triggerRefName,
		TriggerName:       trigger.Name,
		TriggerNamespace:  trigger.Namespace,
		EventType:         string(triggersv1.EventTypeDeleted),
		ResourceVersion:   rv,
		Message:           timeoutMessage,
		TimedOutLeaseName: leaseName,
		Object:            payload,
	}
	metadataPayload := piTriggerJobMetadata{
		TriggerRefName:    triggerRefName,
		TriggerName:       trigger.Name,
		TriggerNamespace:  trigger.Namespace,
		EventType:         string(triggersv1.EventTypeDeleted),
		ResourceVersion:   rv,
		Message:           timeoutMessage,
		TimedOutLeaseName: leaseName,
	}
	_, _, err = r.createPiWorkerJob(
		ctx,
		triggerRefName,
		trigger,
		eventPayload,
		metadataPayload,
		fmt.Sprintf("TIMED_OUT: The trigger owner lease %s timed out. Use the payload and metadata to handle timeout cleanup for this deleted trigger.", leaseName),
	)
	return err
}

// createPiWorkerJob creates the worker Job for an event. It returns the Job
// name and whether a new Job was created; false means a Job with the same
// event identity already existed (benign replay) and nothing was created.
func (r *PiTriggerReconciler) createPiWorkerJob(ctx context.Context, triggerRefName string, trigger *triggersv1.PiTrigger, eventPayload piTriggerEventInput, metadataPayload piTriggerJobMetadata, extraPromptSections ...string) (string, bool, error) {
	rv := eventPayload.ResourceVersion
	if rv == "" {
		return "", false, errors.New("watched object has no resourceVersion")
	}
	// Defense in depth: the policy was checked at admission, but the Job is
	// the privileged artefact, so refuse here too if the policy changed.
	if err := validateWorkerPolicy(trigger); err != nil {
		return "", false, err
	}
	objectName := ""
	objectNamespace := trigger.Namespace
	if metadata, ok := eventPayload.Object["metadata"].(map[string]interface{}); ok {
		if name, ok := metadata["name"].(string); ok {
			objectName = name
		}
		if namespace, ok := metadata["namespace"].(string); ok && namespace != "" {
			objectNamespace = namespace
		}
	}

	// Session identity and fallback parsing
	sessionID, round, workerIndex := derivePiTriggerSessionIdentity(trigger)

	// capture restore-relevant annotations from the trigger
	sessionSecretName := strings.TrimSpace(trigger.GetAnnotations()[piTriggerSessionSecretAnnotation])
	outputLocation := strings.TrimSpace(trigger.GetAnnotations()[piTriggerOutputLocationAnnotation])
	traceID := buildPiTriggerTraceID(trigger, eventPayload)

	// The job name is a deterministic hash of the event identity, always
	// including the watched object's resourceVersion. Including rv makes each
	// distinct change produce a distinct job name, so a second event on the same
	// object (even within the same session/round/worker) creates a new job
	// instead of colliding with the still-running one and being silently
	// dropped via AlreadyExists. Replays of the same event (same rv) still map
	// to the same name, so reconnect/relisk duplicates remain idempotently
	// deduplicated by the AlreadyExists check below.
	//
	// The trigger UID is part of the identity so a deleted-and-recreated
	// trigger never maps its own events onto a Job left behind by the previous
	// incarnation (which would be taken for a successful delivery and
	// dequeued without any replacement worker having run).
	var nameHash string
	if sessionID != "" && round != "" && workerIndex != "" {
		nameHash = shortHash(strings.Join([]string{triggerRefName, string(trigger.UID), eventPayload.EventType, objectNamespace, objectName, sessionID, round, workerIndex, rv}, "|"))
	} else {
		nameHash = shortHash(strings.Join([]string{triggerRefName, string(trigger.UID), eventPayload.EventType, objectNamespace, objectName, rv}, "|"))
	}
	jobName := buildPiTriggerResourceName(trigger.Name, nameHash, "job")
	if eventPayload.Message != "" {
		eventPayload.Message = buildPiTriggerTimeoutMessage(eventPayload.Message, triggerRefName, rv, jobName)
	}
	if metadataPayload.Message != "" {
		metadataPayload.Message = buildPiTriggerTimeoutMessage(metadataPayload.Message, triggerRefName, rv, jobName)
	}

	// enrich metadata with structured session/job identity for restore
	metadataPayload.SessionID = sessionID
	metadataPayload.Round = round
	metadataPayload.WorkerIndex = workerIndex
	metadataPayload.TraceID = traceID
	metadataPayload.SessionSecretName = sessionSecretName
	metadataPayload.JobName = jobName

	inputBase64, err := buildPiTriggerRuntimeInputEnvValue(eventPayload, metadataPayload)
	if err != nil {
		return "", false, err
	}
	subAgentDefaultsBase64, err := buildPiTriggerSubAgentDefaultsEnvValue(trigger.Namespace, traceID, trigger.Spec.Agent)
	if err != nil {
		return "", false, err
	}

	// build prompt (no error path)
	workerPrompt := buildRecoverablePiTriggerWorkerPrompt(trigger, jobName, extraPromptSections...)
	workerArgs := buildPiTriggerWorkerArgs(workerPrompt, trigger.Spec.Agent)
	activeDeadlineSeconds := resolvePiTriggerActiveDeadlineSeconds(trigger.Spec.Agent)
	ttlSecondsAfterFinished := resolvePiTriggerTTLSecondsAfterFinished(trigger.Spec.Agent)

	jobLabels, podLabels, jobAnnotations := buildPiWorkerLabelsAndAnnotations(trigger, traceID, sessionID, round, workerIndex, eventPayload.EventType, rv, sessionSecretName, outputLocation)
	// Stamp the watched object's identity so the in-flight check and the
	// completion-driven drain can correlate this Job back to its object.
	jobAnnotations[piTriggerObjectKeyAnnotation] = mailboxObjectKey(objectNamespace, objectName)
	if trigger.UID != "" {
		jobAnnotations[piTriggerUIDAnnotation] = string(trigger.UID)
	}

	job := assemblePiWorkerJob(trigger, jobName, jobLabels, podLabels, jobAnnotations, workerArgs, buildPiTriggerWorkerEnv(trigger.Spec.Agent.Env, inputBase64, subAgentDefaultsBase64), activeDeadlineSeconds, ttlSecondsAfterFinished)

	if err := r.setPiTriggerChildOwnerReference(ctx, trigger, job); err != nil {
		return "", false, err
	}
	created := true
	if err := r.Create(ctx, job); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return "", false, err
		}
		created = false
		// A job already exists for this exact event identity (same object and
		// resourceVersion). This happens only when the same event is replayed
		// (e.g. a watch reconnect resumes from a stale resourceVersion), so it is
		// a benign idempotent duplicate rather than a lost trigger. Because the
		// job name now embeds the resourceVersion, a genuinely new change always
		// yields a distinct name and never lands here. Surface the duplicate so
		// it is observable instead of silent.
		//
		// Before accepting the duplicate as "already delivered", verify the
		// existing Job really was created by this trigger incarnation: the name
		// embeds the UID, but a defensive check against the authoritative
		// reader costs one GET and turns any residual collision into a hard
		// error instead of a silently dropped event.
		existing := &batchv1.Job{}
		if getErr := r.authoritativeReader().Get(ctx, client.ObjectKey{Namespace: job.Namespace, Name: job.Name}, existing); getErr != nil {
			if apierrors.IsNotFound(getErr) {
				// The Job with this identity was garbage-collected (e.g.
				// ttlSecondsAfterFinished) before we could confirm delivery.
				// The event was never actually processed, so treat this as a
				// lost delivery and re-create the Job rather than accepting the
				// duplicate. This prevents silent event loss when a terminating
				// trigger (finalizer-held) outlives its timeout Job.
				if r.Recorder != nil {
					r.Recorder.Eventf(
						trigger,
						corev1.EventTypeNormal,
						triggerEventReasonJobRecreated,
						"Pi worker job was garbage-collected before delivery; re-creating: job=%s eventType=%s resourceVersion=%s",
						jobName,
						eventPayload.EventType,
						rv,
					)
				}
				created = true
				if createErr := r.Create(ctx, job); createErr != nil {
					return "", false, fmt.Errorf("re-create garbage-collected worker job %s: %w", job.Name, createErr)
				}
			} else {
				return "", false, fmt.Errorf("verify existing worker job %s: %w", job.Name, getErr)
			}
		} else if !jobBelongsToTrigger(existing, trigger) {
			return "", false, fmt.Errorf("%w: job %s is owned by trigger uid %q, want %q", errForeignWorkerJob, job.Name, existing.Annotations[piTriggerUIDAnnotation], trigger.UID)
		} else {
			if r.Recorder != nil {
				r.Recorder.Eventf(
					trigger,
					corev1.EventTypeNormal,
					triggerEventReasonJobDuplicate,
					"Pi worker job already exists for event; skipping duplicate dispatch: job=%s eventType=%s resourceVersion=%s",
					jobName,
					eventPayload.EventType,
					rv,
				)
			}
		}
	}

	return jobName, created, nil
}

// derivePiTriggerSessionIdentity extracts session identity labels with fallback to parsing the trigger name
func derivePiTriggerSessionIdentity(trigger *triggersv1.PiTrigger) (string, string, string) {
	sessionID := strings.TrimSpace(trigger.GetLabels()[piTriggerSessionLabel])
	round := strings.TrimSpace(trigger.GetLabels()[piTriggerRoundLabel])
	workerIndex := strings.TrimSpace(trigger.GetLabels()[piTriggerWorkerLabel])
	if sessionID == "" || round == "" || workerIndex == "" {
		if dsid, dr, dw, ok := parsePiTriggerSessionIdentity(trigger.Name); ok {
			if sessionID == "" {
				sessionID = dsid
			}
			if round == "" {
				round = dr
			}
			if workerIndex == "" {
				workerIndex = dw
			}
		}
	}
	return sessionID, round, workerIndex
}

// buildPiWorkerLabelsAndAnnotations returns job labels, pod labels and job annotations
func buildPiWorkerLabelsAndAnnotations(trigger *triggersv1.PiTrigger, traceID, sessionID, round, workerIndex, eventType, rv, sessionSecretName, outputLocation string) (map[string]string, map[string]string, map[string]string) {
	jobLabels := map[string]string{
		piTriggerManagedLabel:     "true",
		piTriggerTriggerNameLabel: trigger.Name,
		piTriggerTraceIDLabel:     traceID,
	}
	if sessionID != "" {
		jobLabels[piTriggerSessionLabel] = sessionID
	}
	if round != "" {
		jobLabels[piTriggerRoundLabel] = round
	}
	if workerIndex != "" {
		jobLabels[piTriggerWorkerLabel] = workerIndex
	}
	jobAnnotations := map[string]string{
		piTriggerEventTypeAnnotation:       eventType,
		piTriggerResourceVersionAnnotation: rv,
	}
	if sessionSecretName != "" {
		jobAnnotations[piTriggerSessionSecretAnnotation] = sessionSecretName
	}
	if outputLocation != "" {
		jobAnnotations[piTriggerOutputLocationAnnotation] = outputLocation
	}
	podLabels := map[string]string{
		piTriggerManagedLabel:     "true",
		piTriggerTriggerNameLabel: trigger.Name,
		piTriggerTraceIDLabel:     traceID,
	}
	if sessionID != "" {
		podLabels[piTriggerSessionLabel] = sessionID
	}
	if round != "" {
		podLabels[piTriggerRoundLabel] = round
	}
	if workerIndex != "" {
		podLabels[piTriggerWorkerLabel] = workerIndex
	}
	return jobLabels, podLabels, jobAnnotations
}

// assemblePiWorkerJob constructs the Job object from pieces
func assemblePiWorkerJob(trigger *triggersv1.PiTrigger, jobName string, jobLabels, podLabels, jobAnnotations map[string]string, workerArgs []string, env []corev1.EnvVar, activeDeadlineSeconds *int64, ttlSecondsAfterFinished *int32) *batchv1.Job {
	// Build volumes and mounts: always include the required agent Secret, add optional ConfigMaps only when refs are provided
	agentSecretName := ""
	if trigger != nil {
		agentSecretName = trigger.Spec.Agent.ConfigSecretRef.Name
	}
	volumes := []corev1.Volume{
		{
			Name: piTriggerAgentConfigWritableVolumeName,
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{},
			},
		},
		{
			Name: piTriggerAgentSecretVolumeName,
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{SecretName: agentSecretName},
			},
		},
	}
	if trigger != nil && trigger.Spec.Agent.PromptsConfigMapRef != nil {
		volumes = append(volumes, corev1.Volume{
			Name: piTriggerPromptsVolumeName,
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: trigger.Spec.Agent.PromptsConfigMapRef.Name}},
			},
		})
	}
	if trigger != nil && trigger.Spec.Agent.SkillsConfigMapRef != nil {
		volumes = append(volumes, corev1.Volume{
			Name: piTriggerSkillsVolumeName,
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: trigger.Spec.Agent.SkillsConfigMapRef.Name}},
			},
		})
	}

	mounts := []corev1.VolumeMount{{
		Name:      piTriggerAgentConfigWritableVolumeName,
		MountPath: piTriggerAgentConfigMountPath,
	}}
	for _, key := range piTriggerAgentConfigKeys {
		mounts = append(mounts, corev1.VolumeMount{
			Name:      piTriggerAgentSecretVolumeName,
			MountPath: piTriggerAgentConfigMountPath + "/" + key,
			SubPath:   key,
		})
	}
	if trigger != nil && trigger.Spec.Agent.PromptsConfigMapRef != nil {
		mounts = append(mounts, corev1.VolumeMount{
			Name:      piTriggerPromptsVolumeName,
			MountPath: piTriggerAgentPromptsMountPath,
			ReadOnly:  true,
		})
	}
	if trigger != nil && trigger.Spec.Agent.SkillsConfigMapRef != nil {
		mounts = append(mounts, corev1.VolumeMount{
			Name:      piTriggerSkillsVolumeName,
			MountPath: piTriggerAgentSkillsMountPath,
			ReadOnly:  true,
		})
	}

	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:        jobName,
			Namespace:   trigger.Namespace,
			Labels:      jobLabels,
			Annotations: jobAnnotations,
		},
		Spec: batchv1.JobSpec{
			BackoffLimit:            trigger.Spec.Agent.BackoffLimit,
			ActiveDeadlineSeconds:   activeDeadlineSeconds,
			TTLSecondsAfterFinished: ttlSecondsAfterFinished,
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: podLabels,
				},
				Spec: corev1.PodSpec{
					RestartPolicy:      corev1.RestartPolicyNever,
					ServiceAccountName: trigger.Spec.Agent.ServiceAccountName,
					// Volumes: always include the agent Secret, add optional ConfigMaps only when refs are provided
					Volumes: volumes,
					Containers: []corev1.Container{{
						Name:            piTriggerWorkerContainerName,
						Image:           trigger.Spec.Agent.Image,
						ImagePullPolicy: trigger.Spec.Agent.ImagePullPolicy,
						WorkingDir:      trigger.Spec.Agent.WorkingDir,
						Args:            workerArgs,
						Env:             env,
						EnvFrom:         trigger.Spec.Agent.EnvFrom,
						Resources:       trigger.Spec.Agent.Resources,
						// Mounts: match the volumes explicitly
						VolumeMounts: mounts,
					}},
				},
			},
		},
	}
}

func (r *PiTriggerReconciler) setPiTriggerChildOwnerReference(ctx context.Context, trigger *triggersv1.PiTrigger, child client.Object) error {
	if trigger == nil || child == nil {
		return nil
	}

	sessionSecretName := strings.TrimSpace(trigger.GetAnnotations()[piTriggerSessionSecretAnnotation])
	if sessionSecretName != "" {
		sessionSecret := &corev1.Secret{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: trigger.Namespace, Name: sessionSecretName}, sessionSecret); err != nil {
			return err
		}
		return controllerutil.SetControllerReference(sessionSecret, child, r.Scheme)
	}

	persistAfterTriggerDeletion := trigger.GetDeletionTimestamp() != nil && !trigger.GetDeletionTimestamp().IsZero()
	if persistAfterTriggerDeletion {
		return nil
	}

	return controllerutil.SetControllerReference(trigger, child, r.Scheme)
}

func (r *PiTriggerReconciler) expiredOwnerLeaseName(ctx context.Context, trigger *triggersv1.PiTrigger, now time.Time) (string, bool, error) {
	if trigger == nil {
		return "", false, nil
	}

	for _, owner := range trigger.GetOwnerReferences() {
		if owner.APIVersion != coordinationv1.SchemeGroupVersion.String() || owner.Kind != "Lease" || owner.Name == "" {
			continue
		}

		ownerLease := &coordinationv1.Lease{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: trigger.Namespace, Name: owner.Name}, ownerLease); err != nil {
			if apierrors.IsNotFound(err) {
				return owner.Name, true, nil
			}
			return "", false, err
		}
		if lease.OwnerLeaseExpired(ownerLease, now) {
			return owner.Name, true, nil
		}
	}

	return "", false, nil
}

// timeoutPinnedResourceVersion returns the resourceVersion to use for a
// session/owner-lease timeout event. The trigger's live resourceVersion bumps
// every time a terminal worker Job stamps requeue annotations onto it, so
// using it for a timeout Job that may be re-dispatched on each reconcile of
// a finalizer-held terminating trigger would produce an unbounded stream of
// uniquely named Jobs. Instead the identity is pinned to the resourceVersion
// captured when the timeout was first detected (recorded on the trigger by
// the dispatch annotation below), falling back to the live resourceVersion
// only for the very first dispatch.
func timeoutPinnedResourceVersion(trigger *triggersv1.PiTrigger) string {
	annotations := trigger.GetAnnotations()
	if pinned := strings.TrimSpace(annotations[piTriggerTimeoutResourceVersionAnnotation]); pinned != "" {
		return pinned
	}
	return trigger.GetResourceVersion()
}

func buildPiTriggerTimeoutMessage(baseMessage, triggerRefName, resourceVersion, jobName string) string {
	parts := []string{baseMessage}
	if triggerRefName != "" {
		parts = append(parts, fmt.Sprintf("trigger=%s", triggerRefName))
	}
	if resourceVersion != "" {
		parts = append(parts, fmt.Sprintf("resourceVersion=%s", resourceVersion))
	}
	if jobName != "" {
		parts = append(parts, fmt.Sprintf("job=%s", jobName))
	}
	return strings.Join(parts, "; ")
}

func buildRecoverablePiTriggerWorkerPrompt(trigger *triggersv1.PiTrigger, jobName string, extraSections ...string) string {
	sections := []string{}
	// Prepend user-defined agent prompt prefix when provided (trimmed and non-empty)
	if trigger != nil {
		if agentPrefix := strings.TrimSpace(trigger.Spec.Agent.Prompt); agentPrefix != "" {
			sections = append(sections, agentPrefix)
		}
	}
	if wakeupPrompt := buildPiTriggerWakeupPrompt(trigger, jobName); wakeupPrompt != "" {
		sections = append(sections, wakeupPrompt)
	}
	sections = append(sections,
		"Important: Before exiting for any reason, persist the wake-up/session state (Session ID, Round, Worker Index and any session metadata) to the configured session store, then call `exit_pi`; on timeout or failure ensure the process terminates with a non-zero exit code (do not continue without persisting).",
		"Task: Handle the triggering Kubernetes event using the mounted Pi agent configuration and the runtime PiTrigger skills; when performing timeout cleanup (TIMED_OUT) explicitly load the runtime input skill and the runtime diagnostics (job_status) for this worker Job, use those diagnostics to determine task failure and pod termination reason, create a Kubernetes Event owned by the triggered object describing the timeout and reason, and preserve the session Secret named in the runtime metadata (do NOT delete it) so that coordinated finalization/cleanup can occur later before calling `exit_pi`.",
		"The `pi-trigger-runtime-input` skill is generated by the runtime extension from the injected job environment and contains the decoded triggering object payload plus trigger metadata for this execution.",
		"The `pi-subagent-defaults-runtime` skill is generated from the injected PiTrigger agent defaults and should be used whenever this worker needs to create or hibernate sub-agents.",
		"Use those runtime skills as the source of truth instead of looking for mounted event.json or metadata.json files or a prompt-prefixed sub-agent defaults payload.",
	)
	sections = append(sections, extraSections...)
	sections = append(sections, "Load the runtime skills before acting so you can inspect the decoded triggering object payload, trigger metadata, and sub-agent defaults.")
	return strings.Join(sections, "\n\n")
}

func buildPiTriggerSubAgentDefaultsEnvValue(namespace, traceID string, agent triggersv1.PiAgentSpec) (string, error) {
	payload, err := json.Marshal(piTriggerSubAgentDefaults{Namespace: namespace, TraceID: traceID, Agent: agent})
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(payload), nil
}

func buildPiTriggerTraceID(trigger *triggersv1.PiTrigger, eventPayload piTriggerEventInput) string {
	if trigger != nil {
		if traceID := strings.TrimSpace(trigger.GetLabels()[piTriggerTraceIDLabel]); traceID != "" {
			return traceID
		}
	}
	if metadata, ok := eventPayload.Object["metadata"].(map[string]interface{}); ok {
		if uid, ok := metadata["uid"].(string); ok && strings.TrimSpace(uid) != "" {
			return trimPiKubeLabelValue(fmt.Sprintf("%s-%d", uid, time.Now().Unix()), 63)
		}
	}
	if trigger != nil && strings.TrimSpace(trigger.Name) != "" {
		seed := trigger.Name
		if trigger.Namespace != "" {
			seed = trigger.Namespace + "-" + trigger.Name
		}
		return trimPiKubeLabelValue(fmt.Sprintf("%s-%d", seed, time.Now().Unix()), 63)
	}
	return trimPiKubeLabelValue(fmt.Sprintf("pi-%d", time.Now().Unix()), 63)
}

func buildPiTriggerRuntimeInputEnvValue(eventPayload piTriggerEventInput, metadataPayload piTriggerJobMetadata) (string, error) {
	payload, err := json.Marshal(piTriggerRuntimeInput{Payload: eventPayload.Object, Metadata: metadataPayload})
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(payload), nil
}

func mergePiTriggerWorkerExtensions(extensions []string) []string {
	merged := make([]string, 0, len(extensions)+3)
	seen := map[string]struct{}{}
	for _, extension := range append([]string{piTriggerRuntimeExtensionPath, piTriggerTimeoutDiagnosticsExtensionPath, piTriggerServiceDiscoveryExtensionPath}, extensions...) {
		trimmed := strings.TrimSpace(extension)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		merged = append(merged, trimmed)
	}
	return merged
}

func buildPiTriggerWorkerEnv(agentEnv []corev1.EnvVar, inputBase64, subAgentDefaultsBase64 string) []corev1.EnvVar {
	env := make([]corev1.EnvVar, 0, len(agentEnv)+3)
	env = append(env, corev1.EnvVar{Name: "HOME", Value: piTriggerWorkerHomeDir})
	for _, candidate := range agentEnv {
		if candidate.Name == "HOME" || candidate.Name == piTriggerWorkerInputEnvVar || candidate.Name == piTriggerSubAgentDefaultsEnvVar {
			continue
		}
		env = append(env, candidate)
	}
	env = append(env,
		corev1.EnvVar{Name: piTriggerWorkerInputEnvVar, Value: inputBase64},
		corev1.EnvVar{Name: piTriggerSubAgentDefaultsEnvVar, Value: subAgentDefaultsBase64},
	)
	return env
}

func buildPiTriggerWakeupPrompt(trigger *triggersv1.PiTrigger, jobName string) string {
	if trigger == nil {
		return ""
	}

	sessionID := strings.TrimSpace(trigger.GetLabels()[piTriggerSessionLabel])
	round := strings.TrimSpace(trigger.GetLabels()[piTriggerRoundLabel])
	workerIndex := strings.TrimSpace(trigger.GetLabels()[piTriggerWorkerLabel])
	if derivedSessionID, derivedRound, derivedWorkerIndex, ok := parsePiTriggerSessionIdentity(trigger.Name); ok {
		if sessionID == "" {
			sessionID = derivedSessionID
		}
		if round == "" {
			round = derivedRound
		}
		if workerIndex == "" {
			workerIndex = derivedWorkerIndex
		}
	}
	if sessionID == "" || round == "" || workerIndex == "" {
		return ""
	}

	lines := []string{
		fmt.Sprintf("Session ID: %s", sessionID),
		fmt.Sprintf("Namespace: %s", trigger.Namespace),
		fmt.Sprintf("Session Secret Label: %s=%s", piTriggerSessionLabel, sessionID),
		fmt.Sprintf("Round: %s", round),
		fmt.Sprintf("Worker Index: %s", workerIndex),
	}
	if jobName != "" {
		lines = append(lines, fmt.Sprintf("Job: %s", jobName))
	}
	return strings.Join(lines, "\n")
}

func parsePiTriggerSessionIdentity(triggerName string) (string, string, string, bool) {
	trimmed := strings.TrimSpace(triggerName)
	// Try the newer pi-session-<rand8>-<sessionId>-r<round>-w<worker>-trigger format first
	if matches := piTriggerSessionTriggerNamePatternV2.FindStringSubmatch(trimmed); len(matches) == 4 {
		return matches[1], matches[2], matches[3], true
	}
	// Fallback to legacy pi-subagent-<sessionId>-r<round>-w<worker>-trigger format
	if matches := piTriggerSessionTriggerNamePattern.FindStringSubmatch(trimmed); len(matches) == 4 {
		return matches[1], matches[2], matches[3], true
	}
	return "", "", "", false
}

func buildPiTriggerWorkerArgs(prompt string, agent triggersv1.PiAgentSpec) []string {
	args := []string{"--mode", "json"}
	for _, extension := range mergePiTriggerWorkerExtensions(agent.Extensions) {
		args = append(args, "--extension", extension)
	}
	if agent.Provider != "" {
		args = append(args, "--provider", agent.Provider)
	}
	if agent.Model != "" {
		args = append(args, "--model", agent.Model)
	}
	args = append(args, "-p", fmt.Sprintf("Execute the necessary tool or shell commands to complete the request below.\n\nPrompt: %s", strings.TrimSpace(prompt)))
	return args
}

func resolvePiTriggerActiveDeadlineSeconds(agent triggersv1.PiAgentSpec) *int64 {
	if agent.ActiveDeadlineSeconds != nil {
		return agent.ActiveDeadlineSeconds
	}
	if agent.Timeout.Duration <= 0 {
		return nil
	}

	seconds := int64(agent.Timeout.Duration / time.Second)
	if agent.Timeout.Duration%time.Second != 0 {
		seconds++
	}
	if seconds < 1 {
		seconds = 1
	}
	return ptr.To(seconds)
}

func resolvePiTriggerTTLSecondsAfterFinished(agent triggersv1.PiAgentSpec) *int32 {
	if agent.TTLSecondsAfterFinished != nil {
		return agent.TTLSecondsAfterFinished
	}
	return ptr.To(int32(86400))
}

func (r *PiTriggerReconciler) latestDispatchedResourceVersion(ctx context.Context, trigger *triggersv1.PiTrigger) (string, error) {
	jobList := &batchv1.JobList{}
	if err := r.List(ctx, jobList, &client.ListOptions{
		Namespace:     trigger.Namespace,
		LabelSelector: piTriggerJobLabelSelector(trigger.Name),
	}); err != nil {
		return "", err
	}

	latest := ""
	for i := range jobList.Items {
		job := &jobList.Items[i]
		if !jobBelongsToTrigger(job, trigger) {
			// A replacement trigger must not resume from where a previous
			// same-name incarnation left off.
			continue
		}
		rv := job.Annotations[piTriggerResourceVersionAnnotation]
		if rv == "" {
			continue
		}
		if latest == "" || natsort.Compare(latest, rv) {
			latest = rv
		}
	}

	return latest, nil
}

func validatePiAgentConfigRefs(ctx context.Context, getter kubeGetter, namespace string, agent triggersv1.PiAgentSpec) error {
	if strings.TrimSpace(agent.ConfigSecretRef.Name) == "" {
		return errors.Join(ErrInvalidTriggerContent, errors.New("agent.configSecretRef.name is required"))
	}

	// PromptsConfigMapRef and SkillsConfigMapRef are optional pointers; only validate them if present.
	if agent.PromptsConfigMapRef != nil {
		if strings.TrimSpace(agent.PromptsConfigMapRef.Name) == "" {
			return errors.Join(ErrInvalidTriggerContent, errors.New("agent.promptsConfigMapRef.name is required"))
		}
	}
	if agent.SkillsConfigMapRef != nil {
		if strings.TrimSpace(agent.SkillsConfigMapRef.Name) == "" {
			return errors.Join(ErrInvalidTriggerContent, errors.New("agent.skillsConfigMapRef.name is required"))
		}
	}

	secret := &corev1.Secret{}
	if err := getter.Get(ctx, client.ObjectKey{Namespace: namespace, Name: agent.ConfigSecretRef.Name}, secret); err != nil {
		if apierrors.IsNotFound(err) {
			return errors.Join(ErrInvalidTriggerContent, fmt.Errorf("agent.configSecretRef.name references missing Secret %s/%s", namespace, agent.ConfigSecretRef.Name))
		}
		return err
	}

	for _, key := range piTriggerAgentConfigKeys {
		if _, ok := secret.Data[key]; !ok {
			return errors.Join(ErrInvalidTriggerContent, fmt.Errorf("agent config secret %s/%s missing required key %q", namespace, agent.ConfigSecretRef.Name, key))
		}
	}

	// Only attempt to look up ConfigMaps that were actually provided (non-nil refs).
	refs := map[string]string{}
	if agent.PromptsConfigMapRef != nil {
		refs["agent.promptsConfigMapRef.name"] = agent.PromptsConfigMapRef.Name
	}
	if agent.SkillsConfigMapRef != nil {
		refs["agent.skillsConfigMapRef.name"] = agent.SkillsConfigMapRef.Name
	}

	for fieldName, configMapName := range refs {
		configMap := &corev1.ConfigMap{}
		if err := getter.Get(ctx, client.ObjectKey{Namespace: namespace, Name: configMapName}, configMap); err != nil {
			if apierrors.IsNotFound(err) {
				return errors.Join(ErrInvalidTriggerContent, fmt.Errorf("%s references missing ConfigMap %s/%s", fieldName, namespace, configMapName))
			}
			return err
		}
	}

	return nil
}

func trimPiKubeLabelValue(value string, maxLength int) string {
	lowered := strings.ToLower(value)
	replaced := strings.NewReplacer("_", "-", "/", "-", ":", "-", " ", "-").Replace(lowered)
	filtered := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			return r
		}
		return '-'
	}, replaced)
	collapsed := regexp.MustCompile(`-+`).ReplaceAllString(filtered, "-")
	trimmed := strings.Trim(collapsed, "-.")
	if maxLength > 0 && len(trimmed) > maxLength {
		trimmed = strings.Trim(trimmed[:maxLength], "-.")
	}
	if trimmed == "" {
		return "pi"
	}
	return trimmed
}

func buildPiTriggerResourceName(triggerName, suffix, kind string) string {
	base := strings.ToLower(triggerName)
	base = strings.ReplaceAll(base, "_", "-")
	base = strings.ReplaceAll(base, ".", "-")
	base = strings.ReplaceAll(base, "/", "-")
	base = strings.Trim(base, "-")
	if len(base) > 30 {
		base = base[:30]
	}
	return fmt.Sprintf("pi-%s-%s-%s", kind, base, suffix[:10])
}

func shortHash(raw string) string {
	sum := sha1.Sum([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (r *PiTriggerReconciler) WatchInit(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	existingTriggers := triggersv1.PiTriggerList{}
	if err := r.List(ctx, &existingTriggers); err != nil {
		return err
	}

	for _, trigger := range existingTriggers.Items {
		refName := trigger.Namespace + "/" + trigger.Name
		if r.PartitionController != nil && !r.PartitionController.OwnsObject(&trigger) {
			r.stopRunningTrigger(refName)
			r.remove(refName)
			sharedPiTriggerJobCounterRegistry.remove(refName)
			continue
		}
		if r.hasLocalSession(refName) {
			continue
		}
		triggerMu := r.triggerLock(refName)
		triggerMu.Lock()
		initResult, initErr := r.createTrigger(ctx, logf.FromContext(ctx).WithValues("controller", "pitrigger", "name", refName), refName, &trigger)
		triggerMu.Unlock()
		if initErr != nil {
			r.stopAll()
			return initErr
		}
		if initResult != nil {
			// The session did not start (e.g. the coordination Lease is held by
			// a peer or acquisition conflicted). Do not rely solely on
			// RequeueAfter: this resync bypasses the reconcile work queue, so a
			// dropped requeue here would leave a quiet trigger unwatched until
			// the next partition refresh. Re-notify through the recovery source
			// so the trigger is reconciled (and retried) promptly.
			if r.newRecoveryObject != nil {
				r.recovery.notify(logf.FromContext(ctx), r.newRecoveryObject(trigger.Namespace, trigger.Name))
			}
			continue
		}
	}

	return nil
}

func (r *PiTriggerReconciler) SetupWithManager(ctx context.Context, mgr ctrl.Manager, maxConcurrentReconciles int, wg *sync.WaitGroup) error {
	r.ctx = ctx
	r.Recorder = mgr.GetEventRecorderFor("pitrigger-controller")
	r.initSessionRegistry(metricControllerPiTrigger, piTriggerRecoveryObject)
	r.triggerLocksLock = sync.Mutex{}
	r.triggerLocks = map[string]*sync.Mutex{}
	r.init()
	if r.DeletionWatcher == nil {
		r.DeletionWatcher = triggerwatcher.NewGlobalDeletionWatcher()
	}
	if r.PartitionController == nil {
		r.PartitionController = partition.NewSingleWorkerController()
	}
	r.partitionController = r.PartitionController
	if informer, err := mgr.GetCache().GetInformer(ctx, &triggersv1.PiTrigger{}); err != nil {
		return err
	} else if err := r.DeletionWatcher.Start(ctx, informer); err != nil {
		return err
	}
	if r.PartitionController.Mode() == partition.ModeDistributedPartition {
		r.PartitionController.AddChangeListener(func(listenerCtx context.Context) {
			if err := r.WatchInit(listenerCtx); err != nil {
				logf.FromContext(listenerCtx).Error(err, "distributed PiTrigger resync failed")
			}
		})
	}

	recordControllerRegistered(metricControllerPiTrigger)

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer recordControllerStopped(metricControllerPiTrigger)
		<-ctx.Done()
		r.clear()
		sharedPiTriggerJobCounterRegistry.clear()
		r.shutdown()
	}()

	return ctrl.NewControllerManagedBy(mgr).
		For(&triggersv1.PiTrigger{}).
		WatchesRawSource(r.recovery.source()).
		Named("pitrigger").
		WithOptions(controller.Options{
			NeedLeaderElection:      ptr.To(true),
			MaxConcurrentReconciles: maxConcurrentReconciles,
			RecoverPanic:            ptr.To(true),
			Logger:                  mgr.GetLogger(),
		}).
		Complete(r)
}
