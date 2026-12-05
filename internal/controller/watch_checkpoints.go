package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/facette/natsort"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
)

const (
	// watchCheckpointFlushInterval bounds how stale the persisted checkpoints
	// can be. After a crash the stream resumes from the last flushed value,
	// so at most this much of already-accepted work is replayed
	// (at-least-once); nothing is skipped.
	watchCheckpointFlushInterval = 10 * time.Second
	watchCheckpointWriteTimeout  = 10 * time.Second

	triggerEventReasonWatchHistoryExpired = "WatchHistoryExpired"
)

// checkpointTarget abstracts the two trigger kinds for status writes.
type checkpointTarget interface {
	object() client.Object
	watchCheckpoints() map[string]string
	setWatchCheckpoints(map[string]string)
}

type piTriggerCheckpointTarget struct{ *triggersv1.PiTrigger }

func (t piTriggerCheckpointTarget) object() client.Object { return t.PiTrigger }

func (t piTriggerCheckpointTarget) watchCheckpoints() map[string]string {
	return t.Status.WatchCheckpoints
}
func (t piTriggerCheckpointTarget) setWatchCheckpoints(cp map[string]string) {
	t.Status.WatchCheckpoints = cp
}

type httpTriggerCheckpointTarget struct{ *triggersv1.HTTPTrigger }

func (t httpTriggerCheckpointTarget) object() client.Object { return t.HTTPTrigger }

func (t httpTriggerCheckpointTarget) watchCheckpoints() map[string]string {
	return t.Status.WatchCheckpoints
}
func (t httpTriggerCheckpointTarget) setWatchCheckpoints(cp map[string]string) {
	t.Status.WatchCheckpoints = cp
}

// errCheckpointOwnerChanged is returned when the trigger was replaced or
// re-specified since the session started; the session's checkpoints belong
// to an older incarnation and must not be written.
var errCheckpointOwnerChanged = errors.New("trigger incarnation changed; checkpoints not persisted")

// persistWatchCheckpoints writes the per-stream checkpoints to the trigger
// status with an optimistic lock. It refuses to write when the trigger UID or
// generation differs from the session's and treats Conflict as "retry on the
// next flush". Keys that disappeared from the current set (namespace removed
// from spec) are dropped so a stale key cannot resurrect later.
func persistWatchCheckpoints(ctx context.Context, cl client.Client, fresh checkpointTarget, key types.NamespacedName, uid types.UID, generation int64, checkpoints map[string]string) error {
	if len(checkpoints) == 0 {
		return nil
	}
	obj := fresh.object()
	if err := cl.Get(ctx, key, obj); err != nil {
		if apierrors.IsNotFound(err) {
			return errCheckpointOwnerChanged
		}
		return err
	}
	if obj.GetUID() != uid || obj.GetGeneration() != generation {
		return errCheckpointOwnerChanged
	}
	// Monotonic per-stream merge: a late final flush of a torn-down session
	// (detached context) can race the replacement session's first flush of
	// the same incarnation; an older value must never overwrite a newer one.
	next := mergeCheckpoints(fresh.watchCheckpoints(), checkpoints)
	if !checkpointsChanged(fresh.watchCheckpoints(), next) {
		return nil
	}
	base := obj.DeepCopyObject().(client.Object)
	fresh.setWatchCheckpoints(next)
	err := cl.Status().Patch(ctx, obj, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
	if err != nil && (apierrors.IsConflict(err) || apierrors.IsNotFound(err)) {
		return nil
	}
	return err
}

// mergeCheckpoints returns desired with every stream key whose stored value
// is newer (natural resourceVersion order) kept at the stored value. Keys
// absent from desired are dropped (the stream no longer exists).
func mergeCheckpoints(stored, desired map[string]string) map[string]string {
	next := make(map[string]string, len(desired))
	for k, v := range desired {
		if cur, ok := stored[k]; ok && cur != "" && natsort.Compare(v, cur) {
			next[k] = cur
			continue
		}
		next[k] = v
	}
	return next
}

// persistInitialWatchCheckpoints records the per-stream recovery floor right
// after the streams open and before the session starts accepting events into
// durable storage. Without it a crash before the first periodic flush falls
// back to heuristic cursors (the trigger's own resourceVersion, the newest
// dispatched Job resourceVersion), which are not a contiguous accepted prefix
// and can skip events that were accepted but not yet persisted. A failure
// here aborts session creation; the reconcile retry starts the streams again
// from the same positions, so nothing is skipped.
func persistInitialWatchCheckpoints(ctx context.Context, cl client.Client, newTarget func() checkpointTarget, key types.NamespacedName, uid types.UID, generation int64, streams *watchStreamSet) error {
	writeCtx, cancel := context.WithTimeout(ctx, watchCheckpointWriteTimeout)
	defer cancel()
	return persistWatchCheckpoints(writeCtx, cl, newTarget(), key, uid, generation, streams.checkpoints())
}

// runCheckpointFlusher periodically persists the stream checkpoints for the
// lifetime of session ctx, and once more when the session ends (using a
// detached, bounded context so a clean shutdown records the final position).
// A lost session (lease taken over) skips the final write: the new owner is
// authoritative and our last accepted RV is covered by its restart logic.
func runCheckpointFlusher(ctx context.Context, cl client.Client, logger logr.Logger, session *triggerSession, newTarget func() checkpointTarget, key types.NamespacedName, uid types.UID, generation int64, streams *watchStreamSet) {
	ticker := time.NewTicker(watchCheckpointFlushInterval)
	defer ticker.Stop()
	flush := func(flushCtx context.Context) bool {
		err := persistWatchCheckpoints(flushCtx, cl, newTarget(), key, uid, generation, streams.checkpoints())
		switch {
		case err == nil:
			return true
		case errors.Is(err, errCheckpointOwnerChanged):
			logger.V(1).Info("Skipping checkpoint write; trigger incarnation changed")
			return false
		default:
			logger.Error(err, "Failed to persist watch checkpoints; will retry")
			return true
		}
	}
	for {
		select {
		case <-ctx.Done():
			// A lost session (lease taken over) skips the final write: the new
			// owner is free to start from its own floor. Leaseless sessions
			// (single-worker mode) always write.
			if session != nil && session.leased && session.lost.Load() {
				return
			}
			finalCtx, cancel := context.WithTimeout(context.Background(), watchCheckpointWriteTimeout)
			flush(finalCtx)
			cancel()
			return
		case <-ticker.C:
			if !flush(ctx) {
				return
			}
		}
	}
}

// historyExpiredReporter builds the onHistoryExpired callback: metric,
// Warning Event on the trigger and a log line, so an event gap is observable.
func historyExpiredReporter(controller string, recorder record.EventRecorder, trigger client.Object, triggerRefName string) func(key, from, to string) {
	return func(key, from, to string) {
		recordWatchHistoryExpired(controller)
		if recorder == nil {
			return
		}
		recorder.Eventf(trigger, corev1.EventTypeWarning, triggerEventReasonWatchHistoryExpired,
			"Watch history for stream %q of %s expired at resourceVersion %s; resumed from %s. Events between the two were not delivered, re-sync the affected objects if needed.",
			key, triggerRefName, from, to)
	}
}

// restartCheckpointsFor resolves the per-stream starting positions for a new
// session. Persisted checkpoints are only trusted for the same trigger
// generation and watcher source (the stream keys are scoped to the local
// trigger; a remote-cluster watch stores its own RVs under the same keys, so
// changing the watcher kubeconfig changes the generation and invalidates
// them).
func restartCheckpointsFor(status map[string]string, lastGeneration, generation int64) map[string]string {
	if lastGeneration != generation || len(status) == 0 {
		return nil
	}
	out := make(map[string]string, len(status))
	for k, v := range status {
		out[k] = v
	}
	return out
}

// describeCheckpoints renders checkpoints for log lines.
func describeCheckpoints(cp map[string]string) string {
	if len(cp) == 0 {
		return "none"
	}
	return fmt.Sprint(cp)
}
