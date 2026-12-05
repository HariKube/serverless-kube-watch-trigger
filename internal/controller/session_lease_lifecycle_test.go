package controller

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlclientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
)

// Session lease lifecycle: acquisition timing (a Lease with less than one
// renew interval of TTL left is rejected), renewal scheduling from the
// remaining lifetime, loss declaration, busy-enqueue wake-ups, drains bound
// to the session incarnation, and delete/recreate isolation.

// --- Slow acquisition -------------------------------------------------------

// TestAcquireRejectsSessionWhoseLeaseIsNearlyExpired: an acquisition reply
// that arrives with less than one renew interval of TTL left must not start a
// watcher. The Lease is handed back and the reconcile requeues.
func TestAcquireRejectsSessionWhoseLeaseIsNearlyExpired(t *testing.T) {
	ctx := context.Background()
	trigger := newDispatchTrigger()
	// TTL 3s (the minimum), renew interval 1s. A 2.5s acquisition leaves
	// 0.5s: unusable.
	const ttl = 3 * time.Second
	const delay = 2500 * time.Millisecond
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*coordinationv1.Lease); ok {
				time.Sleep(delay)
			}
			return c.Create(ctx, obj, opts...)
		},
	}).Build()
	sessionLease := newTriggerSessionLease("pitrigger", trigger, drainTestRef, ttl)
	result, err := acquireTriggerSessionLease(ctx, cl, cl.Scheme(), logr.Discard(), &sessionLease, trigger)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	if result == nil || result.RequeueAfter <= 0 {
		t.Fatalf("a nearly expired acquisition must requeue, got %v", result)
	}
	if !sessionLease.expiresAt.IsZero() {
		t.Fatal("a rejected acquisition must not publish an expiry")
	}
	// The Lease was released so a peer (or our retry) can take it at once.
	l := &coordinationv1.Lease{}
	if err := cl.Get(ctx, sessionLease.key(), l); err != nil {
		t.Fatal(err)
	}
	if l.Spec.HolderIdentity != nil && *l.Spec.HolderIdentity != "" {
		t.Fatalf("rejected acquisition must release the Lease, holder=%q", *l.Spec.HolderIdentity)
	}
}

// TestSessionRenewDelayFollowsRemainingLifetime: the renewer schedules from
// the remaining lifetime, so a window that is already partly consumed yields a
// shorter first delay, and an expired window yields zero.
func TestSessionRenewDelayFollowsRemainingLifetime(t *testing.T) {
	const ttl = 9 * time.Second
	const interval = 3 * time.Second
	now := time.Now()
	cases := []struct {
		name      string
		expiresAt time.Time
		min, max  time.Duration
	}{
		{"fresh window renews after a third", now.Add(ttl), 2900 * time.Millisecond, 3 * time.Second},
		{"half consumed renews sooner", now.Add(ttl / 2), 0, 1600 * time.Millisecond},
		{"nearly expired renews now", now.Add(500 * time.Millisecond), 0, 0},
		{"expired renews now", now.Add(-time.Second), 0, 0},
		{"far future is capped at the interval", now.Add(time.Hour), interval, interval},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sessionRenewDelay(tc.expiresAt, ttl, interval)
			if got < tc.min || got > tc.max {
				t.Fatalf("delay %s outside [%s, %s]", got, tc.min, tc.max)
			}
		})
	}
}

// TestRenewerDeclaresLossWhenWindowAlreadyLapsed: expiry is enforced by the
// renewer itself, not only by a failing renew call. A session whose expiry is
// already in the past must report loss without attempting to re-steal the
// Lease.
func TestRenewerDeclaresLossWhenWindowAlreadyLapsed(t *testing.T) {
	trigger := newDispatchTrigger()
	var patches atomic.Int32
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).WithInterceptorFuncs(interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			patches.Add(1)
			return c.Patch(ctx, obj, patch, opts...)
		},
	}).Build()
	sessionLease := newTriggerSessionLease("pitrigger", trigger, drainTestRef, 3*time.Second)
	sessionLease.expiresAt = time.Now().Add(-time.Second)

	lost := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go runSessionLeaseRenewer(ctx, cl, logr.Discard(), sessionLease, func() { close(lost) })
	select {
	case <-lost:
	case <-ctx.Done():
		t.Fatal("renewer must declare loss for a lapsed window")
	}
	if patches.Load() != 0 {
		t.Fatalf("a lapsed window must not be renewed (would re-steal), got %d patches", patches.Load())
	}
}

// --- Busy enqueue wake-up ----------------------------------------------------

// TestBusyObjectEnqueueAlwaysRequestsDrain: queuing behind an in-flight Job
// must stamp a drain request even though a completion is "expected" — that
// completion may already have been consumed before the enqueue committed.
func TestBusyObjectEnqueueAlwaysRequestsDrain(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}

	e1, o1 := dispatchEvent(trigger, "10")
	if _, _, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e1, o1); err != nil {
		t.Fatalf("first dispatch: %v", err)
	}
	// Simulate the reconcile having consumed any previous stamp.
	latest := &triggersv1.PiTrigger{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(trigger), latest); err != nil {
		t.Fatal(err)
	}
	if latest.Annotations != nil {
		delete(latest.Annotations, piTriggerWorkerFinishedRequeueAnnotation)
		if err := cl.Update(ctx, latest); err != nil {
			t.Fatal(err)
		}
	}

	e2, o2 := dispatchEvent(trigger, "11")
	if _, rv, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e2, o2); !errors.Is(err, errPiTriggerObjectBusy) || rv != "11" {
		t.Fatalf("expected busy enqueue, got rv=%q err=%v", rv, err)
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(trigger), latest); err != nil {
		t.Fatal(err)
	}
	if latest.Annotations[piTriggerWorkerFinishedRequeueAnnotation] == "" {
		t.Fatal("a busy-object enqueue must leave a drain request on the trigger")
	}
}

// --- Drain bound to the session incarnation ---------------------------------

// TestDrainStopsWhenSessionIsLost: a drain in progress must stop dispatching
// as soon as the session that authorised it loses ownership.
func TestDrainStopsWhenSessionIsLost(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	trigger.Spec.MaxJobs = 10
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).WithStatusSubresource(trigger).Build()
	for _, name := range []string{"obj-a", "obj-b", "obj-c"} {
		obj := mailboxTestObject("1")
		obj["metadata"].(map[string]interface{})["name"] = name
		if err := enqueueMailboxEvent(ctx, cl, trigger, piTriggerMailboxEntry{EventType: "ADDED", ResourceVersion: "1", Object: obj}); err != nil {
			t.Fatal(err)
		}
	}
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}
	r.init()
	r.ensureSessionRegistry("pitrigger", piTriggerRecoveryObject)
	// The maxJobs counter registry is process-global; start from a clean slot
	// count so repeated runs (-count=N) do not inherit reservations.
	sharedPiTriggerJobCounterRegistry.remove(drainTestRef)
	defer sharedPiTriggerJobCounterRegistry.remove(drainTestRef)

	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()
	sessionLease := newTriggerSessionLease("pitrigger", trigger, drainTestRef, 30*time.Second)
	session := r.startSession(sessionCtx, cl, logr.Discard(), drainTestRef, sessionLease, sessionCancel)
	defer session.stop()

	drainCtx, drainCancel, ok := r.localSessionContext(ctx, drainTestRef)
	if !ok {
		t.Fatal("expected a local session")
	}
	defer drainCancel()

	// Lose the session after the first Job is created.
	var created atomic.Int32
	r.Client = &jobCreateHook{Client: cl, onCreate: func() {
		if created.Add(1) == 1 {
			r.onSessionLost(logr.Discard(), drainTestRef, session)
		}
	}}

	_, err := r.drainAllObjectMailboxes(drainCtx, logr.Discard(), drainTestRef, trigger)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("drain must stop with context cancellation after the session is lost, got %v", err)
	}
	if got := countPiJobs(t, cl); got != 1 {
		t.Fatalf("no Job may be created after ownership is lost, got %d", got)
	}
	if _, _, ok := r.localSessionContext(ctx, drainTestRef); ok {
		t.Fatal("a lost session must not be offered as a local session")
	}
}

type jobCreateHook struct {
	client.Client
	onCreate func()
}

func (h *jobCreateHook) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	err := h.Client.Create(ctx, obj, opts...)
	if _, ok := obj.(*batchv1.Job); ok && err == nil {
		h.onCreate()
	}
	return err
}

// --- Delete/recreate isolation ----------------------------------------------

// TestReplacementTriggerIgnoresPreviousIncarnation: a same-name replacement
// trigger must neither drain the old incarnation's mailbox nor treat the old
// Job's completion as its own.
func TestReplacementTriggerIgnoresPreviousIncarnation(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	oldTrigger := newDispatchTrigger()
	oldTrigger.UID = types.UID("uid-old")
	newTrigger := newDispatchTrigger()
	newTrigger.UID = types.UID("uid-new")
	newTrigger.Status.Phase = triggersv1.TriggerPhaseRunning
	newTrigger.Status.LastGeneration = newTrigger.Generation

	// Old incarnation left a mailbox (owned by uid-old) and a running Job.
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(newTrigger).WithStatusSubresource(newTrigger).Build()
	if err := enqueueMailboxEvent(ctx, cl, oldTrigger, piTriggerMailboxEntry{EventType: "ADDED", ResourceVersion: "1", Object: mailboxTestObject("1")}); err != nil {
		t.Fatal(err)
	}
	if mailboxName(oldTrigger, "default", "my-config") == mailboxName(newTrigger, "default", "my-config") {
		t.Fatal("incarnations must not share a mailbox name")
	}
	oldJob := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{
		Name: "old-job", Namespace: newTrigger.Namespace,
		Labels:      map[string]string{piTriggerManagedLabel: trueString, piTriggerTriggerNameLabel: newTrigger.Name},
		Annotations: map[string]string{piTriggerObjectKeyAnnotation: mailboxObjectKey("default", "my-config"), piTriggerUIDAnnotation: "uid-old"},
	}}
	if err := cl.Create(ctx, oldJob); err != nil {
		t.Fatal(err)
	}
	// Belt and braces: a stale CM under the *new* name but foreign owner.
	foreign := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name: mailboxName(newTrigger, "default", "other"), Namespace: newTrigger.Namespace,
		Labels:      map[string]string{piTriggerMailboxLabel: trueString, piTriggerTriggerNameLabel: newTrigger.Name},
		Annotations: map[string]string{piTriggerMailboxObjectKeyAnnotation: mailboxObjectKey("default", "other")},
	}, Data: map[string]string{mailboxEntryKey("1"): `{"eventType":"ADDED","resourceVersion":"1","object":{}}`}}
	if err := controllerutil.SetControllerReference(oldTrigger, foreign, scheme); err != nil {
		t.Fatal(err)
	}
	if err := cl.Create(ctx, foreign); err != nil {
		t.Fatal(err)
	}

	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}
	r.init()
	outcome, err := r.drainAllObjectMailboxes(ctx, logr.Discard(), drainTestRef, newTrigger)
	if err != nil || outcome.dispatched != 0 || outcome.pending {
		t.Fatalf("new incarnation must ignore old mailboxes, got %+v %v", outcome, err)
	}
	if got := countPiJobs(t, cl); got != 1 {
		t.Fatalf("no Job may be created from an old mailbox, got %d (incl. old-job)", got)
	}
	if _, found, _ := peekMailboxHead(ctx, cl, newTrigger, "default", "other"); found {
		t.Fatal("peek must not expose a foreign incarnation's entries")
	}
	// Enqueueing into the foreign-owned ConfigMap (same name as the new
	// incarnation's mailbox for "other") must be refused, not appended.
	otherObj := mailboxTestObject("2")
	otherObj["metadata"].(map[string]interface{})["name"] = "other"
	if err := enqueueMailboxEvent(ctx, cl, newTrigger, piTriggerMailboxEntry{EventType: "ADDED", ResourceVersion: "2", Object: otherObj}); !errors.Is(err, errForeignMailbox) {
		t.Fatalf("enqueue into a foreign-owned mailbox must fail with errForeignMailbox, got %v", err)
	}
	foreignAfter := &corev1.ConfigMap{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(foreign), foreignAfter); err != nil {
		t.Fatal(err)
	}
	if len(foreignAfter.Data) != 1 {
		t.Fatalf("foreign mailbox must be left untouched, got %d entries", len(foreignAfter.Data))
	}

	// The old Job is not "in flight" for the new incarnation …
	busy, err := r.hasInFlightObjectJob(ctx, newTrigger, "default", "my-config")
	if err != nil || busy {
		t.Fatalf("old incarnation's Job must not block the new trigger: busy=%v err=%v", busy, err)
	}
	// … and its completion neither stamps nor fails the new trigger.
	oldJob.Status.Conditions = []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue, Reason: "BackoffLimitExceeded"}}
	if err := cl.Status().Update(ctx, oldJob); err != nil {
		if err := cl.Update(ctx, oldJob); err != nil {
			t.Fatal(err)
		}
	}
	jr := &PiTriggerJobReconciler{Client: cl, Scheme: scheme}
	if _, err := jr.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(oldJob)}); err != nil {
		t.Fatalf("job reconcile: %v", err)
	}
	latest := &triggersv1.PiTrigger{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(newTrigger), latest); err != nil {
		t.Fatal(err)
	}
	if latest.Annotations[piTriggerWorkerFinishedRequeueAnnotation] != "" {
		t.Fatal("old Job completion must not stamp the replacement trigger")
	}
	if latest.Status.ErrorReason != "" {
		t.Fatalf("old Job failure must not mark the replacement trigger: %q", latest.Status.ErrorReason)
	}
}
