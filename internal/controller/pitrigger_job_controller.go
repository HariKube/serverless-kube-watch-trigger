package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
)

// PiTriggerJobReconciler updates PiTrigger status from spawned worker Jobs.
type PiTriggerJobReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// +kubebuilder:rbac:groups=batch,resources=jobs,verbs=get;list;watch
// +kubebuilder:rbac:groups=triggers.harikube.info,resources=pitriggers/status,verbs=get;update;patch

func (r *PiTriggerJobReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	recordReconcileStart(metricControllerPiTriggerJob)
	defer recordReconcileDone(metricControllerPiTriggerJob)

	logger := logf.FromContext(ctx).WithValues("controller", "pitrigger-job", "job", req.NamespacedName)

	job := &batchv1.Job{}
	if err := r.Get(ctx, req.NamespacedName, job); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if job.Labels[piTriggerManagedLabel] != "true" {
		return ctrl.Result{}, nil
	}

	triggerName := job.Labels[piTriggerTriggerNameLabel]
	if triggerName == "" {
		return ctrl.Result{}, nil
	}

	failed, terminal, reason := derivePiJobResult(job)
	if !terminal {
		return ctrl.Result{}, nil
	}

	triggerRef := job.Namespace + "/" + triggerName

	trigger := &triggersv1.PiTrigger{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: job.Namespace, Name: triggerName}, trigger); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if !jobBelongsToTrigger(job, trigger) {
		// The trigger was deleted and recreated under the same name; this Job
		// belongs to the old incarnation and must neither drive the new
		// trigger's mailbox drain nor its error status.
		logger.V(1).Info("Ignoring terminal Job of a previous trigger incarnation", "job", job.Name, "jobTriggerUID", job.Annotations[piTriggerUIDAnnotation], "triggerUID", trigger.UID)
		return ctrl.Result{}, nil
	}

	// Release the maxJobs slot only after the incarnation gate so an old Job
	// finishing cannot decrement the replacement's running count.
	sharedPiTriggerJobCounterRegistry.get(triggerRef).releaseTerminalJob(job, trigger)

	// Write ordering matters: the failure status/metadata patches below are
	// optimistic-lock patches built on the revision read above. The drain
	// stamp (requestMailboxDrain) bumps the trigger's resourceVersion, so it
	// must come AFTER them or every failed Job would conflict with its own
	// status update, requeue, stamp again and never record its error.
	if failed {
		// preserve existing status patch behaviour
		latest := trigger.DeepCopy()
		updated := latest.DeepCopy()
		// current tracks the newest revision we hold; a successful status
		// patch bumps the resourceVersion and the metadata patch below must
		// build on that revision or its optimistic lock would always fail.
		current := latest
		newErrorReason := fmt.Sprintf("pi worker job %s failed: %s", job.Name, reason)
		newErrorRV := job.Annotations[piTriggerResourceVersionAnnotation]
		if updated.Status.ErrorReason != newErrorReason || updated.Status.ErrorResourceVersion != newErrorRV {
			updated.Status.ErrorReason = newErrorReason
			updated.Status.ErrorTime = metav1.Now()
			updated.Status.ErrorResourceVersion = newErrorRV

			// Optimistic lock: the trigger read above is the incarnation and
			// revision we validated; if it changed underneath us (replaced,
			// or updated by its owner), re-run against the fresh object
			// instead of overwriting blindly.
			if err := r.Status().Patch(ctx, updated, client.MergeFromWithOptions(latest, client.MergeFromWithOptimisticLock{})); err != nil {
				if apierrors.IsNotFound(err) {
					return ctrl.Result{}, nil
				}
				if apierrors.IsConflict(err) {
					return ctrl.Result{Requeue: true}, nil
				}
				logger.Error(err, "Trigger status update failed")
				return ctrl.Result{}, err
			}
			current = updated
		}

		// classify reason into a small-cardinality label for metrics
		stableReason := classifyPiJobFailureReason(reason)

		// emit terminal metric (duration unknown here so record zero)
		recordPiTriggerJobTerminal(triggerRef, "error", stableReason, 0)
		// emit requeue metric
		recordPiTriggerJobRequeue(triggerRef, stableReason)

		// force a metadata change on the owning PiTrigger so its controller
		// observes the event and can perform recovery processing; this keeps
		// the status-based recovery flow intact while ensuring the trigger
		// controller is requeued.
		metaLatest := current.DeepCopy()
		metaUpdated := metaLatest.DeepCopy()
		if metaUpdated.Annotations == nil {
			metaUpdated.Annotations = map[string]string{}
		}
		metaUpdated.Annotations["triggers.harikube.info/worker-failed-requeue"] = time.Now().UTC().Format(time.RFC3339Nano)
		if err := r.Patch(ctx, metaUpdated, client.MergeFromWithOptions(metaLatest, client.MergeFromWithOptimisticLock{})); err != nil {
			if apierrors.IsNotFound(err) {
				return ctrl.Result{}, nil
			}
			if apierrors.IsConflict(err) {
				return ctrl.Result{Requeue: true}, nil
			}
			logger.Error(err, "Trigger metadata update (requeue) failed")
			return ctrl.Result{}, err
		}
	}

	// On ANY terminal job (success or failure), nudge the owning PiTrigger so
	// its reconcile drains events that were queued in per-object mailboxes while
	// this job was in flight. The PiTrigger controller is the sole Job creator,
	// so this only signals completion; it never creates Jobs here. The helper
	// re-reads the trigger, so it is not affected by the patches above.
	if err := r.enqueueOwningTriggerDrain(ctx, job, trigger); err != nil {
		if !apierrors.IsNotFound(err) && !errors.Is(err, errStaleTriggerIncarnation) {
			logger.Error(err, "Failed to enqueue owning trigger drain")
			return ctrl.Result{}, err
		}
	}

	return ctrl.Result{}, nil
}

// enqueueOwningTriggerDrain stamps the drain-request annotation on the owning
// PiTrigger so its reconcile drains any per-object mailbox backlog.
func (r *PiTriggerJobReconciler) enqueueOwningTriggerDrain(ctx context.Context, job *batchv1.Job, trigger *triggersv1.PiTrigger) error {
	return requestMailboxDrain(ctx, r.Client, piTriggerRecoveryObject(job.Namespace, trigger.Name), trigger.UID)
}

func derivePiJobResult(job *batchv1.Job) (failed bool, terminal bool, reason string) {
	for _, condition := range job.Status.Conditions {
		if condition.Status != corev1.ConditionTrue {
			continue
		}
		switch condition.Type {
		case batchv1.JobComplete:
			return false, true, condition.Reason
		case batchv1.JobFailed:
			reason := condition.Message
			if reason == "" {
				reason = condition.Reason
			}
			return true, true, reason
		}
	}
	return false, false, ""
}

// classifyPiJobFailureReason maps raw job failure messages/reasons to a
// small-cardinality stable label used for metrics and requeue classification.
// Keep this conservative to avoid label cardinality explosions.
func classifyPiJobFailureReason(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "" {
		return "error"
	}
	if strings.Contains(lower, "deadlinexceeded") || strings.Contains(lower, "deadline") || strings.Contains(lower, "timeout") {
		return "timeout"
	}
	if strings.Contains(lower, "backofflimit") || strings.Contains(lower, "backoff") || strings.Contains(lower, "retries") {
		return "retries"
	}
	if strings.Contains(lower, "oom") || strings.Contains(lower, "outofmemory") || strings.Contains(lower, "oomkill") {
		return "oom"
	}
	return "error"
}

func (r *PiTriggerJobReconciler) SetupWithManager(mgr ctrl.Manager) error {
	recordControllerRegistered(metricControllerPiTriggerJob)
	labelSelector, err := predicate.LabelSelectorPredicate(metav1.LabelSelector{
		MatchLabels: map[string]string{
			piTriggerManagedLabel: "true",
		},
	})
	if err != nil {
		return err
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&batchv1.Job{}, builder.WithPredicates(labelSelector)).
		Named("pitrigger-job").
		WithOptions(controller.Options{
			NeedLeaderElection: ptr.To(true),
			RecoverPanic:       ptr.To(true),
			Logger:             mgr.GetLogger(),
		}).
		Complete(r)
}
