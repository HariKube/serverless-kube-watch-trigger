// Mailbox concurrency and distributed interleavings that plain happy-path
// unit tests never produce: enqueue/dequeue races, exact-revision deletes,
// cache-lagged dispatch reads, lock contention, stamp acknowledgement races,
// drains behind a crashed lock holder, terminal-Job replays, cache-bypassing
// lease reads, and session-incarnation fencing.

package controller

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"

	"github.com/go-logr/logr"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlclientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// These tests force the distributed interleavings that plain happy-path unit
// tests cannot reach: a competing writer sneaking in between a read and a
// write, a cache that lags behind the API server, a renewal that cannot
// complete before the TTL lapses, and sessions being replaced while torn
// down. They are deterministic: every race is staged through interceptors or
// explicit state, never through timing luck.

// --- #1 mailbox final dequeue vs concurrent enqueue --------------------------

// TestDequeueMailboxHeadDoesNotDeleteConcurrentlyEnqueuedEvent stages an
// enqueue between the drain's GET and its final DELETE. The delete must fail
// its resourceVersion precondition and the retry must leave the new event in
// place instead of destroying a durably accepted mailbox entry.
func TestDequeueMailboxHeadDoesNotDeleteConcurrentlyEnqueuedEvent(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()

	var racedOnce atomic.Bool
	var raw client.WithWatch
	raw = ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).WithInterceptorFuncs(interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok && racedOnce.CompareAndSwap(false, true) {
				// Competing replica enqueues RV2 after our GET, before our DELETE.
				if err := enqueueMailboxEvent(ctx, raw, trigger, piTriggerMailboxEntry{EventType: "MODIFIED", ResourceVersion: "2", Object: mailboxTestObject("2")}); err != nil {
					t.Errorf("staged enqueue: %v", err)
				}
			}
			return c.Delete(ctx, obj, opts...)
		},
	}).Build()

	if err := enqueueMailboxEvent(ctx, raw, trigger, piTriggerMailboxEntry{EventType: "MODIFIED", ResourceVersion: "1", Object: mailboxTestObject("1")}); err != nil {
		t.Fatal(err)
	}
	if err := dequeueMailboxHead(ctx, raw, trigger, "default", "my-config", "1"); err != nil {
		t.Fatalf("dequeue: %v", err)
	}
	if !racedOnce.Load() {
		t.Fatal("test did not stage the race")
	}
	head, found, err := peekMailboxHead(ctx, raw, trigger, "default", "my-config")
	if err != nil || !found || head.ResourceVersion != "2" {
		t.Fatalf("concurrently enqueued RV2 must survive the final dequeue, got found=%v head=%q err=%v", found, head.ResourceVersion, err)
	}
	if depth, _ := mailboxDepthOf(ctx, raw, trigger, "default", "my-config"); depth != 1 {
		t.Fatalf("expected depth 1, got %d", depth)
	}
}

// TestDeleteMailboxRevisionRequiresExactRevision proves the precondition is
// what protects the mailbox: a stale revision must be rejected with Conflict.
func TestDeleteMailboxRevisionRequiresExactRevision(t *testing.T) {
	ctx := context.Background()
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).Build()
	if err := enqueueMailboxEvent(ctx, cl, trigger, piTriggerMailboxEntry{EventType: "ADDED", ResourceVersion: "1", Object: mailboxTestObject("1")}); err != nil {
		t.Fatal(err)
	}
	stale := &corev1.ConfigMap{}
	if err := cl.Get(ctx, client.ObjectKey{Namespace: trigger.Namespace, Name: mailboxName(trigger, "default", "my-config")}, stale); err != nil {
		t.Fatal(err)
	}
	if err := enqueueMailboxEvent(ctx, cl, trigger, piTriggerMailboxEntry{EventType: "MODIFIED", ResourceVersion: "2", Object: mailboxTestObject("2")}); err != nil {
		t.Fatal(err)
	}
	if err := deleteMailboxRevision(ctx, cl, stale); !apierrors.IsConflict(err) {
		t.Fatalf("expected Conflict for stale revision, got %v", err)
	}
	if depth, _ := mailboxDepthOf(ctx, cl, trigger, "default", "my-config"); depth != 2 {
		t.Fatalf("mailbox must be intact, depth=%d", depth)
	}
}

func mailboxTestObject(rv string) map[string]interface{} {
	return map[string]interface{}{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]interface{}{"name": "my-config", "namespace": "default", "resourceVersion": rv},
	}
}

// --- #2 cached Job reads vs serialization ------------------------------------

// laggingJobReader simulates an informer cache that has not yet observed Jobs
// created after a cut-off: Lists of Jobs through it return the snapshot taken
// at freeze time. Everything else passes through.
type laggingJobReader struct {
	client.Client
	mu       sync.Mutex
	frozen   bool
	snapshot []batchv1.Job
}

func (l *laggingJobReader) freeze(ctx context.Context, t *testing.T) {
	t.Helper()
	list := &batchv1.JobList{}
	if err := l.Client.List(ctx, list); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.frozen = true
	l.snapshot = list.Items
}

func (l *laggingJobReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	jobs, ok := list.(*batchv1.JobList)
	l.mu.Lock()
	frozen := l.frozen
	snapshot := l.snapshot
	l.mu.Unlock()
	if !ok || !frozen {
		return l.Client.List(ctx, list, opts...)
	}
	jobs.Items = append([]batchv1.Job(nil), snapshot...)
	return nil
}

// TestDispatchPiJobUsesAuthoritativeReaderWhenCacheLags freezes the cached
// view before the first Job is created. A second dispatch for the same object
// must still see the in-flight Job (via APIReader) and queue instead of
// starting a concurrent worker.
func TestDispatchPiJobUsesAuthoritativeReaderWhenCacheLags(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	api := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	cached := &laggingJobReader{Client: api}
	cached.freeze(ctx, t) // informer never sees any Job from now on

	r := &PiTriggerReconciler{Client: cached, APIReader: api, Scheme: scheme}
	e1, o1 := dispatchEvent(trigger, "1")
	if _, _, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e1, o1); err != nil {
		t.Fatalf("first dispatch: %v", err)
	}
	e2, o2 := dispatchEvent(trigger, "2")
	if _, _, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e2, o2); !errors.Is(err, errPiTriggerObjectBusy) {
		t.Fatalf("second dispatch must observe the in-flight Job through the uncached reader, got %v", err)
	}
	if got := countPiJobs(t, api); got != 1 {
		t.Fatalf("expected exactly one Job, got %d", got)
	}

	// Control: with only the lagging cache the invariant would break. This
	// documents why APIReader is mandatory in production wiring.
	broken := &PiTriggerReconciler{Client: cached, Scheme: scheme}
	e3, o3 := dispatchEvent(trigger, "3")
	if _, _, err := broken.dispatchPiJob(ctx, drainTestRef, trigger, e3, o3); err != nil {
		t.Fatalf("control dispatch: %v", err)
	}
	if got := countPiJobs(t, api); got != 2 {
		t.Fatalf("control: expected the lagging cache to allow a concurrent Job (2 total), got %d", got)
	}
}

// --- #3/#4 drain outcomes and annotation acknowledgement ---------------------

// TestDrainAllObjectMailboxesReportsPendingOnLockContention verifies that a
// mailbox whose object lock is held elsewhere is reported pending so the
// reconcile requeues rather than forgetting about it.
func TestDrainAllObjectMailboxesReportsPendingOnLockContention(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}

	if err := enqueueMailboxEvent(ctx, cl, trigger, piTriggerMailboxEntry{EventType: "ADDED", ResourceVersion: "1", Object: mailboxTestObject("1")}); err != nil {
		t.Fatal(err)
	}
	// A peer holds the object lock.
	if lock, err := tryAcquireObjectLock(ctx, cl, trigger, "default", "my-config", "peer/pitrigger/x/dispatch/1", time.Now().UTC(), time.Minute); err != nil || !lock.Acquired {
		t.Fatalf("peer acquire: %v %v", lock, err)
	}
	outcome, err := r.drainAllObjectMailboxes(ctx, logr.Discard(), drainTestRef, trigger)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.dispatched != 0 || !outcome.pending {
		t.Fatalf("expected pending outcome under contention, got %+v", outcome)
	}
	if got := countPiJobs(t, cl); got != 0 {
		t.Fatalf("no Job may be created while the lock is held elsewhere, got %d", got)
	}
}

// TestDrainObjectMailboxHonoursMaxJobs checks completion-driven dispatch
// reserves a MaxJobs slot like the watcher path and reports pending when none
// is free.
func TestDrainObjectMailboxHonoursMaxJobs(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	trigger.Spec.MaxJobs = 1
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}
	ref := "default/maxjobs-drain"
	t.Cleanup(func() { sharedPiTriggerJobCounterRegistry.remove(ref) })

	// One slot taken by an unrelated running Job (different object).
	e1, o1 := dispatchEvent(trigger, "1")
	o1.SetName("other")
	if _, _, err := r.dispatchPiJob(ctx, ref, trigger, e1, o1); err != nil {
		t.Fatal(err)
	}
	if err := enqueueMailboxEvent(ctx, cl, trigger, piTriggerMailboxEntry{EventType: "ADDED", ResourceVersion: "5", Object: mailboxTestObject("5")}); err != nil {
		t.Fatal(err)
	}
	n, pending, err := r.drainObjectMailbox(ctx, ref, trigger, "default", "my-config")
	if err != nil || n != 0 || !pending {
		t.Fatalf("expected drain to wait for a free slot (n=0,pending), got n=%d pending=%v err=%v", n, pending, err)
	}
	if got := countPiJobs(t, cl); got != 1 {
		t.Fatalf("maxJobs=1 must not be exceeded, got %d", got)
	}

	// Free the slot: the next drain dispatches.
	finished := inFlightJobName(t, cl)
	markJobTerminal(t, cl, finished)
	finishedJob := &batchv1.Job{}
	if err := cl.Get(ctx, client.ObjectKey{Namespace: trigger.Namespace, Name: finished}, finishedJob); err != nil {
		t.Fatal(err)
	}
	// A Job of another incarnation must not free the slot …
	foreignJob := finishedJob.DeepCopy()
	foreignJob.Annotations[piTriggerUIDAnnotation] = "someone-else"
	sharedPiTriggerJobCounterRegistry.get(ref).releaseTerminalJob(foreignJob, trigger)
	if n, pending, err := r.drainObjectMailbox(ctx, ref, trigger, "default", "my-config"); err != nil || n != 0 || !pending {
		t.Fatalf("foreign Job completion must not free capacity, got n=%d pending=%v err=%v", n, pending, err)
	}
	// … but our own does.
	sharedPiTriggerJobCounterRegistry.get(ref).releaseTerminalJob(finishedJob, trigger)
	n, pending, err = r.drainObjectMailbox(ctx, ref, trigger, "default", "my-config")
	if err != nil || n != 1 || pending {
		t.Fatalf("expected dispatch after slot freed, got n=%d pending=%v err=%v", n, pending, err)
	}
}

// TestAckWorkerFinishedAnnotationKeepsNewerStamp verifies the acknowledgement
// uses optimistic concurrency: if the Job controller re-stamped the annotation
// after we read the trigger, our clear must fail with Conflict and the newer
// stamp must survive.
func TestAckWorkerFinishedAnnotationKeepsNewerStamp(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	trigger.Annotations = map[string]string{piTriggerWorkerFinishedRequeueAnnotation: "t1"}
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}

	observed := &triggersv1.PiTrigger{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(trigger), observed); err != nil {
		t.Fatal(err)
	}
	// Newer completion lands after our read.
	newer := observed.DeepCopy()
	newer.Annotations[piTriggerWorkerFinishedRequeueAnnotation] = "t2"
	if err := cl.Update(ctx, newer); err != nil {
		t.Fatal(err)
	}

	if err := r.ackWorkerFinishedAnnotation(ctx, observed, "t1"); !apierrors.IsConflict(err) {
		t.Fatalf("expected Conflict, got %v", err)
	}
	latest := &triggersv1.PiTrigger{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(trigger), latest); err != nil {
		t.Fatal(err)
	}
	if latest.Annotations[piTriggerWorkerFinishedRequeueAnnotation] != "t2" {
		t.Fatalf("newer stamp must survive, got %q", latest.Annotations[piTriggerWorkerFinishedRequeueAnnotation])
	}

	// Stamp mismatch short-circuits without touching the API.
	if err := r.ackWorkerFinishedAnnotation(ctx, latest, "t1"); err != nil {
		t.Fatalf("mismatched stamp must be a no-op, got %v", err)
	}
	// Matching stamp clears it.
	if err := r.ackWorkerFinishedAnnotation(ctx, latest, "t2"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(trigger), latest); err != nil {
		t.Fatal(err)
	}
	if _, present := latest.Annotations[piTriggerWorkerFinishedRequeueAnnotation]; present {
		t.Fatal("annotation must be cleared")
	}
}

// TestHandleWorkerFinishedDrainKeepsStampWhilePending runs the full reconcile
// helper across two passes: contention leaves work pending → RequeueAfter and
// the drain request is kept; once the lock is free the second pass dispatches
// and only then acknowledges the stamp.
func TestHandleWorkerFinishedDrainKeepsStampWhilePending(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	trigger.Annotations = map[string]string{piTriggerWorkerFinishedRequeueAnnotation: "t1"}
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}

	if err := enqueueMailboxEvent(ctx, cl, trigger, piTriggerMailboxEntry{EventType: "ADDED", ResourceVersion: "1", Object: mailboxTestObject("1")}); err != nil {
		t.Fatal(err)
	}
	const peer = "peer/pitrigger/x/drain/1"
	if lock, err := tryAcquireObjectLock(ctx, cl, trigger, "default", "my-config", peer, time.Now().UTC(), time.Minute); err != nil || !lock.Acquired {
		t.Fatalf("peer acquire: %v %v", lock, err)
	}
	observed := &triggersv1.PiTrigger{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(trigger), observed); err != nil {
		t.Fatal(err)
	}
	result, err := r.handleWorkerFinishedDrain(ctx, logr.Discard(), drainTestRef, observed, "t1")
	if err != nil || result == nil || result.RequeueAfter != workerFinishedDrainRetryDelay {
		t.Fatalf("expected requeue after %s, got result=%v err=%v", workerFinishedDrainRetryDelay, result, err)
	}
	latest := &triggersv1.PiTrigger{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(trigger), latest); err != nil {
		t.Fatal(err)
	}
	if latest.Annotations[piTriggerWorkerFinishedRequeueAnnotation] != "t1" {
		t.Fatal("drain request must be kept while work is pending")
	}
	if got := countPiJobs(t, cl); got != 0 {
		t.Fatalf("no Job may be created under contention, got %d", got)
	}

	// Second pass (the scheduled retry): the peer released the lock.
	if err := releaseObjectLock(cl, trigger, "default", "my-config", peer); err != nil {
		t.Fatal(err)
	}
	result, err = r.handleWorkerFinishedDrain(ctx, logr.Discard(), drainTestRef, latest, "t1")
	if err != nil || result != nil {
		t.Fatalf("expected a clean drain on retry, got result=%v err=%v", result, err)
	}
	if got := countPiJobs(t, cl); got != 1 {
		t.Fatalf("retry must dispatch the queued event, got %d Jobs", got)
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(trigger), latest); err != nil {
		t.Fatal(err)
	}
	if _, present := latest.Annotations[piTriggerWorkerFinishedRequeueAnnotation]; present {
		t.Fatal("drain request must be acknowledged once nothing is pending")
	}
}

// TestQueuedEventBehindCrashedLockHolderGetsDrained is the "holder crashes
// before creating a Job" scenario: the watcher finds the object lock held,
// queues the event and must leave a drain request behind. After the lock
// expires (nobody ever completes a Job for it) the reconcile drains the
// mailbox from that request alone.
func TestQueuedEventBehindCrashedLockHolderGetsDrained(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}

	// A replica took the lock and then died: lock with a short TTL.
	const crashed = "crashed-pod/pitrigger/x/dispatch/1"
	if lock, err := tryAcquireObjectLock(ctx, cl, trigger, "default", "my-config", crashed, time.Now().UTC().Add(-time.Hour), time.Minute); err != nil || !lock.Acquired {
		t.Fatalf("crashed holder acquire: %v %v", lock, err)
	}
	// Make the lock look live for the watcher's attempt.
	l := &coordinationv1.Lease{}
	if err := cl.Get(ctx, client.ObjectKey{Namespace: trigger.Namespace, Name: objectLockName(trigger, "default", "my-config")}, l); err != nil {
		t.Fatal(err)
	}
	l.Spec.RenewTime = &metav1.MicroTime{Time: time.Now()}
	if err := cl.Update(ctx, l); err != nil {
		t.Fatal(err)
	}

	e1, o1 := dispatchEvent(trigger, "7")
	if _, rv, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e1, o1); !errors.Is(err, errPiTriggerObjectBusy) || rv != "7" {
		t.Fatalf("expected the event to be queued behind the foreign lock, got rv=%q err=%v", rv, err)
	}
	if got := countPiJobs(t, cl); got != 0 {
		t.Fatalf("no Job may be created, got %d", got)
	}
	stamped := &triggersv1.PiTrigger{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(trigger), stamped); err != nil {
		t.Fatal(err)
	}
	stamp := stamped.Annotations[piTriggerWorkerFinishedRequeueAnnotation]
	if stamp == "" {
		t.Fatal("queueing behind a foreign lock must leave a drain request")
	}

	// Reconcile while the holder is still (apparently) alive: pending.
	result, err := r.handleWorkerFinishedDrain(ctx, logr.Discard(), drainTestRef, stamped, stamp)
	if err != nil || result == nil || result.RequeueAfter != workerFinishedDrainRetryDelay {
		t.Fatalf("expected pending requeue, got %v %v", result, err)
	}

	// The holder never comes back; its lock expires.
	if err := cl.Get(ctx, client.ObjectKeyFromObject(l), l); err != nil {
		t.Fatal(err)
	}
	l.Spec.RenewTime = &metav1.MicroTime{Time: time.Now().Add(-time.Hour)}
	if err := cl.Update(ctx, l); err != nil {
		t.Fatal(err)
	}
	result, err = r.handleWorkerFinishedDrain(ctx, logr.Discard(), drainTestRef, stamped, stamp)
	if err != nil || result != nil {
		t.Fatalf("expected drain after lock expiry, got %v %v", result, err)
	}
	if got := countPiJobs(t, cl); got != 1 {
		t.Fatalf("expired lock must not strand the event, got %d Jobs", got)
	}
	if depth, _ := mailboxDepthOf(ctx, cl, trigger, "default", "my-config"); depth != 0 {
		t.Fatalf("mailbox must be empty, depth=%d", depth)
	}
}

// TestDrainContinuesPastTerminalReplay queues RV1 and RV2 where RV1's Job
// already exists and is terminal (a replay). The drain must pop RV1 without
// creating anything and continue to RV2 in the same pass — no completion
// will ever come for RV1.
func TestDrainContinuesPastTerminalReplay(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}

	// RV1 was dispatched earlier and its Job finished.
	e1, o1 := dispatchEvent(trigger, "1")
	if _, _, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e1, o1); err != nil {
		t.Fatal(err)
	}
	markJobTerminal(t, cl, inFlightJobName(t, cl))

	// A watch replay re-queues RV1, then a genuinely new RV2 lands behind it.
	for _, rv := range []string{"1", "2"} {
		if err := enqueueMailboxEvent(ctx, cl, trigger, piTriggerMailboxEntry{EventType: "MODIFIED", ResourceVersion: rv, Object: mailboxTestObject(rv)}); err != nil {
			t.Fatal(err)
		}
	}
	n, pending, err := r.drainObjectMailbox(ctx, drainTestRef, trigger, "default", "my-config")
	if err != nil || n != 1 || pending {
		t.Fatalf("expected the drain to skip the replay and dispatch RV2 (n=1), got n=%d pending=%v err=%v", n, pending, err)
	}
	if got := countPiJobs(t, cl); got != 2 {
		t.Fatalf("expected RV1 (old) and RV2 Jobs, got %d", got)
	}
	if depth, _ := mailboxDepthOf(ctx, cl, trigger, "default", "my-config"); depth != 0 {
		t.Fatalf("both entries must be popped, depth=%d", depth)
	}

	// Watcher path: the same replay as a FIFO backlog head must request a
	// drain instead of silently assuming a future completion.
	markJobTerminal(t, cl, inFlightJobName(t, cl))
	if err := enqueueMailboxEvent(ctx, cl, trigger, piTriggerMailboxEntry{EventType: "MODIFIED", ResourceVersion: "2", Object: mailboxTestObject("2")}); err != nil {
		t.Fatal(err)
	}
	e3, o3 := dispatchEvent(trigger, "3")
	if _, _, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e3, o3); !errors.Is(err, errPiTriggerObjectBusy) {
		t.Fatalf("expected busy (replayed head, RV3 queued), got %v", err)
	}
	latest := &triggersv1.PiTrigger{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(trigger), latest); err != nil {
		t.Fatal(err)
	}
	if latest.Annotations[piTriggerWorkerFinishedRequeueAnnotation] == "" {
		t.Fatal("a terminal replay at the head must leave a drain request for the rest of the queue")
	}
}

// TestLeaseClientReadsBypassTheCache verifies ownership decisions go to the
// uncached reader: with a cache that never sees the Lease, acquisition must
// still succeed and renewal must still observe ownership.
func TestLeaseClientReadsBypassTheCache(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	api := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	// A cache with a selector that excludes Leases: Get → NotFound forever.
	blind := &laggingJobReader{Client: api}
	blindClient := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*coordinationv1.Lease); ok {
				return apierrors.NewNotFound(coordinationv1.Resource("leases"), key.Name)
			}
			return api.Get(ctx, key, obj, opts...)
		},
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			return api.Create(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			return api.Patch(ctx, obj, patch, opts...)
		},
	}).Build()
	_ = blind

	// Without the authoritative reader: Create → AlreadyExists loop ends in Conflict.
	r := &PiTriggerReconciler{Client: blindClient, Scheme: scheme}
	r.ensureSessionRegistry("pitrigger", piTriggerRecoveryObject)
	first := newTriggerSessionLease("pitrigger", trigger, drainTestRef, time.Minute)
	if result, err := acquireTriggerSessionLease(ctx, r.leaseClient(), scheme, logr.Discard(), &first, trigger); err != nil || result != nil {
		t.Fatalf("first acquisition creates the Lease: %v %v", result, err)
	}
	second := newTriggerSessionLease("pitrigger", trigger, drainTestRef, time.Minute)
	if result, err := acquireTriggerSessionLease(ctx, r.leaseClient(), scheme, logr.Discard(), &second, trigger); err != nil || result == nil {
		t.Fatalf("control: a cache that hides the Lease must fail to acquire again, got %v %v", result, err)
	}
	if ok, _ := renewTriggerSessionLeaseUntil(ctx, r.leaseClient(), first, time.Time{}); ok {
		t.Fatal("control: a blind cache reports ownership lost")
	}

	// With APIReader wired, reads see the truth.
	r.APIReader = api
	if ok, err := renewTriggerSessionLeaseUntil(ctx, r.leaseClient(), first, time.Time{}); err != nil || !ok {
		t.Fatalf("renewal through the authoritative reader must succeed, got ok=%v err=%v", ok, err)
	}
	if result, err := acquireTriggerSessionLease(ctx, r.leaseClient(), scheme, logr.Discard(), &first, trigger); err != nil || result != nil {
		t.Fatalf("re-acquire by the holder must succeed, got %v %v", result, err)
	}
	if first.expiresAt.IsZero() {
		t.Fatal("acquisition must record the conservative expiry")
	}
}

// TestSessionExpiryIsMeasuredFromRequestTime verifies a slow acquisition
// shortens the usable TTL instead of extending it.
func TestSessionExpiryIsMeasuredFromRequestTime(t *testing.T) {
	ctx := context.Background()
	trigger := newDispatchTrigger()
	const delay = 300 * time.Millisecond
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			time.Sleep(delay)
			return c.Create(ctx, obj, opts...)
		},
	}).Build()
	sessionLease := newTriggerSessionLease("pitrigger", trigger, drainTestRef, 5*time.Second)
	before := time.Now()
	if result, err := acquireTriggerSessionLease(ctx, cl, cl.Scheme(), logr.Discard(), &sessionLease, trigger); err != nil || result != nil {
		t.Fatalf("acquire: %v %v", result, err)
	}
	after := time.Now()
	if after.Sub(before) < delay {
		t.Fatal("test setup: acquisition was not slow")
	}
	// expiresAt must be anchored at the request, not at the response.
	if sessionLease.expiresAt.After(before.Add(5*time.Second + 50*time.Millisecond)) {
		t.Fatalf("expiry %s must be measured from before the request (%s)", sessionLease.expiresAt, before)
	}
	if sessionLease.expiresAt.Before(before.Add(5 * time.Second).Add(-50 * time.Millisecond)) {
		t.Fatalf("expiry %s too early", sessionLease.expiresAt)
	}
}

// TestLeaseDurationForEnforcesMinimumTTL rejects TTLs the renewer cannot keep
// alive.
func TestLeaseDurationForEnforcesMinimumTTL(t *testing.T) {
	spec := &triggersv1.TriggerSpec{Lease: &triggersv1.LeaseSpec{Duration: metav1.Duration{Duration: 500 * time.Millisecond}}}
	if got := leaseDurationFor(spec); got != minSessionLeaseDuration {
		t.Fatalf("expected clamp to %s, got %s", minSessionLeaseDuration, got)
	}
	spec.Lease.Duration.Duration = 10 * time.Second
	if got := leaseDurationFor(spec); got != 10*time.Second {
		t.Fatalf("expected 10s, got %s", got)
	}
}

// TestPreflightDrainsOnlyWithLocalSession enforces that completion-driven
// dispatch runs exclusively in the session owner's process (maxJobs is an
// in-process budget), and that a stamp pending at session start triggers an
// immediate follow-up reconcile.
func TestPreflightDrainsOnlyWithLocalSession(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	trigger.Generation = 2
	trigger.Status.Phase = triggersv1.TriggerPhaseRunning
	trigger.Status.LastGeneration = 2
	trigger.Annotations = map[string]string{piTriggerWorkerFinishedRequeueAnnotation: "t1"}
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).WithStatusSubresource(trigger).Build()
	if err := enqueueMailboxEvent(ctx, cl, trigger, piTriggerMailboxEntry{EventType: "ADDED", ResourceVersion: "1", Object: mailboxTestObject("1")}); err != nil {
		t.Fatal(err)
	}
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}
	r.init()

	// No local session: must not dispatch, must fall through to session setup.
	result, err := r.preflightReconcile(ctx, logr.Discard(), drainTestRef, trigger)
	if err != nil || result != nil {
		t.Fatalf("expected fall-through, got %v %v", result, err)
	}
	if got := countPiJobs(t, cl); got != 0 {
		t.Fatalf("a non-owner must not dispatch from mailboxes, got %d Jobs", got)
	}

	// With the local session the same reconcile drains.
	r.runningTriggersLock.Lock()
	if r.runningTriggers == nil {
		r.runningTriggers = map[string]func(){}
	}
	r.runningTriggers[drainTestRef] = func() {}
	r.runningTriggersLock.Unlock()
	result, err = r.preflightReconcile(ctx, logr.Discard(), drainTestRef, trigger)
	if err != nil || result == nil {
		t.Fatalf("expected settled result, got %v %v", result, err)
	}
	if got := countPiJobs(t, cl); got != 1 {
		t.Fatalf("the owner must drain, got %d Jobs", got)
	}
}

// TestPreflightRestartsSessionWhenRunningWithoutLocalSession is the autonomous
// recovery check: a Running trigger with no in-process session must fall
// through to session creation instead of being skipped.
func TestPreflightRestartsSessionWhenRunningWithoutLocalSession(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	trigger.Generation = 3
	trigger.Status.Phase = triggersv1.TriggerPhaseRunning
	trigger.Status.LastGeneration = 3
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).WithStatusSubresource(trigger).Build()

	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}
	r.init()
	result, err := r.preflightReconcile(ctx, logr.Discard(), drainTestRef, trigger)
	if err != nil || result != nil {
		t.Fatalf("expected fall-through (nil result) without a local session, got %v %v", result, err)
	}

	// With a live local session the unchanged trigger is settled.
	r.runningTriggersLock.Lock()
	if r.runningTriggers == nil {
		r.runningTriggers = map[string]func(){}
	}
	r.runningTriggers[drainTestRef] = func() {}
	r.runningTriggersLock.Unlock()
	result, err = r.preflightReconcile(ctx, logr.Discard(), drainTestRef, trigger)
	if err != nil || result == nil {
		t.Fatalf("expected settled result with a local session, got %v %v", result, err)
	}

	h := &HTTPTriggerReconciler{Client: cl, Scheme: scheme}
	h.init()
	httpTrigger := &triggersv1.HTTPTrigger{ObjectMeta: trigger.ObjectMeta, Spec: triggersv1.HTTPTriggerSpec{TriggerSpec: trigger.Spec.TriggerSpec}}
	httpTrigger.Status.Phase = triggersv1.TriggerPhaseRunning
	httpTrigger.Status.LastGeneration = 3
	if done, err := h.preflightReconcile(ctx, logr.Discard(), drainTestRef, httpTrigger); err != nil || done {
		t.Fatalf("http: expected fall-through without a local session, got done=%v err=%v", done, err)
	}
}

// --- #5 expiry-aware renewal and bounded critical sections -------------------

// TestRenewerGivesUpBeforeTTLWhenRenewBlocks blocks the renew Patch for longer
// than the remaining TTL. The renewer must report loss at (roughly) expiry
// rather than waiting out the full 10s operation timeout.
func TestRenewerGivesUpBeforeTTLWhenRenewBlocks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).WithInterceptorFuncs(interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if _, ok := obj.(*coordinationv1.Lease); ok {
				<-ctx.Done() // hang until the caller's deadline fires
				return ctx.Err()
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
	}).Build()
	sessionLease := newTriggerSessionLease("pitrigger", trigger, drainTestRef, 3*time.Second)
	if result, err := acquireTriggerSessionLease(ctx, cl, cl.Scheme(), logr.Discard(), &sessionLease, trigger); err != nil || result != nil {
		t.Fatalf("acquire: %v %v", result, err)
	}

	start := time.Now()
	lost := make(chan struct{})
	go runSessionLeaseRenewer(ctx, cl, logr.Discard(), sessionLease, func() { close(lost) })
	select {
	case <-lost:
	case <-time.After(8 * time.Second):
		t.Fatal("renewer kept the session alive past the lease TTL")
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("renewer must give up at TTL (~3s), took %s", elapsed)
	}
}

// TestObjectLockScopeIsBoundedByLeaseLifetime ensures the critical-section
// context expires before the lock can be taken over, and that release is
// idempotent.
// safeDeadlineOf returns the end of the scope's safe window for assertions;
// it mirrors the removed objectLockScope.safeUntil accessor.
func safeDeadlineOf(s *objectLockScope) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deadline
}

func TestObjectLockScopeIsBoundedByLeaseLifetime(t *testing.T) {
	ctx := context.Background()
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).Build()

	const ttl = 3 * time.Second
	scope, acquired, err := acquireObjectLockScope(ctx, cl, trigger, "default", "my-config", "me/dispatch/1", ttl)
	if err != nil || !acquired {
		t.Fatalf("acquire: %v %v", acquired, err)
	}
	if remaining := time.Until(safeDeadlineOf(scope)); remaining > ttl-objectLockSafetyMargin || remaining <= 0 {
		t.Fatalf("safe window must be TTL minus safety margin, remaining=%s", remaining)
	}
	// A second holder cannot enter while the scope is live.
	if _, acquired2, err := acquireObjectLockScope(ctx, cl, trigger, "default", "my-config", "peer/dispatch/1", ttl); err != nil || acquired2 {
		t.Fatalf("peer must be excluded, got acquired=%v err=%v", acquired2, err)
	}
	scope.release()
	scope.release() // idempotent
	if scope.ctx.Err() == nil {
		t.Fatal("release must cancel the scope context")
	}
	if _, acquired2, err := acquireObjectLockScope(ctx, cl, trigger, "default", "my-config", "peer/dispatch/1", ttl); err != nil || !acquired2 {
		t.Fatalf("peer must acquire after release, got acquired=%v err=%v", acquired2, err)
	}

	// Very short TTLs still yield a positive window.
	scope3, acquired3, err := acquireObjectLockScope(ctx, cl, trigger, "default", "other", "me/dispatch/2", time.Second)
	if err != nil || !acquired3 {
		t.Fatalf("short ttl acquire: %v %v", acquired3, err)
	}
	defer scope3.release()
	if time.Until(safeDeadlineOf(scope3)) <= 0 {
		t.Fatal("short TTL must still leave a usable window")
	}

	// Without keepAlive the watchdog ends the scope when the window closes.
	scope4, acquired4, err := acquireObjectLockScope(ctx, cl, trigger, "default", "watchdog", "me/dispatch/3", objectLockSafetyMargin+200*time.Millisecond)
	if err != nil || !acquired4 {
		t.Fatalf("watchdog acquire: %v %v", acquired4, err)
	}
	defer scope4.release()
	select {
	case <-scope4.ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog must cancel the scope once the safe window lapses")
	}
}

// TestObjectLockScopeKeepAliveExtendsWindow checks a long critical section
// stays fenced: renewals push the safe window forward while the Lease is
// ours, and a renewal that finds the Lease taken over cancels the scope.
func TestObjectLockScopeKeepAliveExtendsWindow(t *testing.T) {
	ctx := context.Background()
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).Build()

	const ttl = 3 * time.Second // renew every 1s, safe window 1s
	scope, acquired, err := acquireObjectLockScope(ctx, cl, trigger, "default", "my-config", "me/deliver/1", ttl)
	if err != nil || !acquired {
		t.Fatalf("acquire: %v %v", acquired, err)
	}
	defer scope.release()
	scope.keepAlive(logr.Discard())

	// Outlive the initial window by a wide margin: still alive thanks to renewals.
	time.Sleep(2500 * time.Millisecond)
	if scope.ctx.Err() != nil {
		t.Fatal("keepAlive must keep the scope alive past the initial safe window")
	}
	if remaining := time.Until(safeDeadlineOf(scope)); remaining <= 0 {
		t.Fatalf("safe window must have been extended, remaining=%s", remaining)
	}

	// Simulate a takeover: a peer steals the Lease (as it legally may after
	// expiry). The next renewal must notice and cancel the scope.
	key := client.ObjectKey{Namespace: trigger.Namespace, Name: objectLockName(trigger, "default", "my-config")}
	// The keepAlive goroutine renews concurrently, so retry on conflict as a
	// real peer (TryAcquire) would.
	for attempt := 0; ; attempt++ {
		stolen := &coordinationv1.Lease{}
		if err := cl.Get(ctx, key, stolen); err != nil {
			t.Fatal(err)
		}
		stolen.Spec.HolderIdentity = ptr.To("peer/deliver/1")
		err := cl.Update(ctx, stolen)
		if err == nil {
			break
		}
		if !apierrors.IsConflict(err) || attempt > 20 {
			t.Fatal(err)
		}
	}
	select {
	case <-scope.ctx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("a lost renewal must cancel the scope")
	}
}

// --- #6 session incarnations -------------------------------------------------

// TestSessionIncarnationsHaveDistinctHolders checks two sessions for the same
// trigger on the same pod never share a Lease holder identity, while the
// stable prefix (used for object-lock holders) is preserved.
func TestSessionIncarnationsHaveDistinctHolders(t *testing.T) {
	trigger := newDispatchTrigger()
	a := newTriggerSessionLease("pitrigger", trigger, drainTestRef, time.Minute)
	b := newTriggerSessionLease("pitrigger", trigger, drainTestRef, time.Minute)
	if a.holderIdentity == b.holderIdentity {
		t.Fatalf("incarnations must not share holder identity: %q", a.holderIdentity)
	}
	base := triggerSessionHolderIdentity("pitrigger", drainTestRef)
	for _, h := range []string{a.holderIdentity, b.holderIdentity} {
		if len(h) <= len(base) || h[:len(base)+1] != base+"/" {
			t.Fatalf("holder %q must extend the stable identity %q", h, base)
		}
	}
	if a.name != b.name {
		t.Fatal("both incarnations must guard the same Lease object")
	}
}

// TestOldSessionTeardownNeverReleasesReplacementLease stages the race the
// reviewer described: session A loses its Lease, session B (same pod, same
// trigger) acquires it, then A's teardown runs. B's Lease must stay held.
func TestOldSessionTeardownNeverReleasesReplacementLease(t *testing.T) {
	ctx := context.Background()
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).Build()

	leaseA := newTriggerSessionLease("pitrigger", trigger, drainTestRef, time.Minute)
	if result, err := acquireTriggerSessionLease(ctx, cl, cl.Scheme(), logr.Discard(), &leaseA, trigger); err != nil || result != nil {
		t.Fatalf("acquire A: %v %v", result, err)
	}
	sessionA := newTriggerSession(context.Background(), cl, logr.Discard(), leaseA, func() {})
	close(sessionA.leaseRenewerDone) // renewer already exited

	// A's Lease "expires" and B takes over (what a peer or our own reconcile
	// would do after the loss callback fired).
	expired := &coordinationv1.Lease{}
	if err := cl.Get(ctx, leaseA.key(), expired); err != nil {
		t.Fatal(err)
	}
	expired.Spec.RenewTime = &metav1.MicroTime{Time: time.Now().Add(-2 * time.Minute)}
	if err := cl.Update(ctx, expired); err != nil {
		t.Fatal(err)
	}
	leaseB := newTriggerSessionLease("pitrigger", trigger, drainTestRef, time.Minute)
	if result, err := acquireTriggerSessionLease(ctx, cl, cl.Scheme(), logr.Discard(), &leaseB, trigger); err != nil || result != nil {
		t.Fatalf("acquire B: %v %v", result, err)
	}

	// Case 1: A knows it lost → must not touch the Lease at all.
	sessionA.lost.Store(true)
	sessionA.stop()
	assertLeaseHolder(t, cl, leaseB.key(), leaseB.holderIdentity)

	// Case 2: even a "clean" stop of a stale incarnation is harmless because
	// the holder identities differ: release is a no-op for a foreign holder.
	sessionA2 := newTriggerSession(context.Background(), cl, logr.Discard(), leaseA, func() {})
	close(sessionA2.leaseRenewerDone)
	sessionA2.stop()
	assertLeaseHolder(t, cl, leaseB.key(), leaseB.holderIdentity)
}

func assertLeaseHolder(t *testing.T, cl client.Client, key client.ObjectKey, holder string) {
	t.Helper()
	obj := &coordinationv1.Lease{}
	if err := cl.Get(context.Background(), key, obj); err != nil {
		t.Fatal(err)
	}
	if obj.Spec.HolderIdentity == nil || *obj.Spec.HolderIdentity != holder {
		t.Fatalf("expected holder %q, got %v", holder, obj.Spec.HolderIdentity)
	}
}

// TestSessionRecoveryNotifyIsNonBlocking fills the recovery queue and checks
// notify drops instead of wedging the renewer goroutine.
func TestSessionRecoveryNotifyIsNonBlocking(t *testing.T) {
	rec := newSessionRecovery()
	obj := &triggersv1.PiTrigger{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "t"}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < sessionRecoveryQueueDepth+10; i++ {
			rec.notify(logr.Discard(), obj)
		}
		var nilRec *sessionRecovery
		nilRec.notify(logr.Discard(), obj) // nil-safe
		rec.notify(logr.Discard(), nil)    // nil object ignored
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("notify blocked on a full queue")
	}
	if got := len(rec.events); got != sessionRecoveryQueueDepth {
		t.Fatalf("expected a full queue of %d, got %d", sessionRecoveryQueueDepth, got)
	}
	if rec.source() == nil {
		t.Fatal("source must be constructible")
	}
}
