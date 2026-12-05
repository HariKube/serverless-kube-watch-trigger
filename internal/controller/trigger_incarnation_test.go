package controller

// Trigger incarnation isolation: a trigger deleted and recreated under the
// same name must never inherit the previous incarnation's state. Covers
// UID-fenced deletion, incarnation-scoped Job identity and capacity
// accounting, synchronous drain cancellation, stale-status protection on the
// HTTP path, and mailbox backlog recovery when the durable enqueue and its
// wake-up stamp are split by a crash.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlclientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
)

// --- UID-preconditioned deletion --------------------------------------------

func TestDeleteTriggerIncarnationSendsUIDPrecondition(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	trigger.UID = types.UID("uid-checked")

	var seen *metav1.Preconditions
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).
		WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				do := &client.DeleteOptions{}
				do.ApplyOptions(opts)
				seen = do.Preconditions
				return c.Delete(ctx, obj, opts...)
			},
		}).Build()

	deleted, err := deleteTriggerIncarnation(ctx, cl, trigger)
	if err != nil || !deleted {
		t.Fatalf("expected deletion, got deleted=%v err=%v", deleted, err)
	}
	if seen == nil || seen.UID == nil || *seen.UID != trigger.UID {
		t.Fatalf("delete must carry a UID precondition for the checked incarnation, got %+v", seen)
	}
}

func TestDeleteTriggerIncarnationTreatsPreconditionFailureAsAlreadyGone(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	trigger.UID = types.UID("uid-old")
	gr := schema.GroupResource{Group: triggersv1.GroupVersion.Group, Resource: "pitriggers"}

	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).
		WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
				// What the API server returns when metadata.uid != precondition.
				return apierrors.NewConflict(gr, trigger.Name, errors.New("the UID in the precondition does not match"))
			},
		}).Build()

	deleted, err := deleteTriggerIncarnation(ctx, cl, trigger)
	if err != nil || deleted {
		t.Fatalf("a failed UID precondition means the replacement must survive: deleted=%v err=%v", deleted, err)
	}
	// The (replacement) object is still there.
	if err := cl.Get(ctx, client.ObjectKeyFromObject(trigger), &triggersv1.PiTrigger{}); err != nil {
		t.Fatalf("replacement trigger must not be deleted: %v", err)
	}
}

// --- Job identity is incarnation-scoped -------------------------------------

func TestWorkerJobNamesDifferAcrossIncarnations(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	oldTrigger := newDispatchTrigger()
	oldTrigger.UID = types.UID("uid-old")
	newTrigger := newDispatchTrigger()
	newTrigger.UID = types.UID("uid-new")

	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(oldTrigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}
	r.init()

	// Old incarnation dispatches RV 7 for my-config.
	ev, obj := dispatchEvent(oldTrigger, "7")
	oldJob, _, err := r.dispatchPiJob(ctx, drainTestRef, oldTrigger, ev, obj)
	if err != nil || oldJob == "" {
		t.Fatalf("old dispatch: job=%q err=%v", oldJob, err)
	}

	// The replacement sees the very same object/event/RV. Under the old
	// naming it would generate oldJob's name, hit AlreadyExists and treat the
	// foreign Job as its own delivery.
	if err := cl.Delete(ctx, oldTrigger); err != nil {
		t.Fatal(err)
	}
	if err := cl.Create(ctx, newTrigger); err != nil {
		t.Fatal(err)
	}
	ev, obj = dispatchEvent(newTrigger, "7")
	newJob, _, err := r.dispatchPiJob(ctx, "default/trig", newTrigger, ev, obj)
	if err != nil {
		t.Fatalf("new dispatch: %v", err)
	}
	if newJob == oldJob {
		t.Fatalf("replacement must not reuse the previous incarnation's Job name %q", oldJob)
	}
	if got := countPiJobs(t, cl); got != 2 {
		t.Fatalf("expected one Job per incarnation, got %d", got)
	}
}

func TestAlreadyExistsIsRejectedWhenExistingJobIsForeign(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	trigger.UID = types.UID("uid-new")
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}
	r.init()

	// Pre-create a Job with exactly the name this incarnation will generate,
	// but tagged with another incarnation's UID (simulates a residual name
	// collision). The duplicate path must refuse to treat it as delivered.
	ev, obj := dispatchEvent(trigger, "7")
	probe := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger.DeepCopy()).Build()
	pr := &PiTriggerReconciler{Client: probe, Scheme: scheme}
	pr.init()
	expectedName, _, err := pr.dispatchPiJob(ctx, drainTestRef, trigger, ev, obj)
	if err != nil {
		t.Fatal(err)
	}
	foreign := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{
		Name: expectedName, Namespace: trigger.Namespace,
		Labels:      map[string]string{piTriggerManagedLabel: trueString, piTriggerTriggerNameLabel: trigger.Name},
		Annotations: map[string]string{piTriggerUIDAnnotation: "uid-old"},
	}}
	if err := cl.Create(ctx, foreign); err != nil {
		t.Fatal(err)
	}

	_, _, err = r.dispatchPiJob(ctx, drainTestRef, trigger, ev, obj)
	if !errors.Is(err, errForeignWorkerJob) {
		t.Fatalf("expected errForeignWorkerJob, got %v", err)
	}
}

func TestJobBelongsToTriggerIncarnationRules(t *testing.T) {
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	trigger.UID = types.UID("uid-new")
	other := newDispatchTrigger()
	other.UID = types.UID("uid-old")

	annotated := func(uid string) *batchv1.Job {
		return &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{piTriggerUIDAnnotation: uid}}}
	}
	owned := func(owner *triggersv1.PiTrigger) *batchv1.Job {
		job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "j", Namespace: owner.Namespace}}
		if err := controllerutil.SetControllerReference(owner, job, scheme); err != nil {
			t.Fatal(err)
		}
		return job
	}
	cases := []struct {
		name string
		job  *batchv1.Job
		want bool
	}{
		{"annotation matches", annotated("uid-new"), true},
		{"annotation differs", annotated("uid-old"), false},
		{"legacy job owned by this incarnation", owned(trigger), true},
		{"legacy job owned by another incarnation", owned(other), false},
		{"no annotation and no owner", &batchv1.Job{}, false},
	}
	for _, tc := range cases {
		if got := jobBelongsToTrigger(tc.job, trigger); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
	if !jobBelongsToTrigger(&batchv1.Job{}, &triggersv1.PiTrigger{}) {
		t.Error("a trigger without UID (hand-built) must accept any Job")
	}
}

func TestLatestDispatchedResourceVersionIgnoresForeignJobs(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	trigger.UID = types.UID("uid-new")
	mk := func(name, uid, rv string) *batchv1.Job {
		return &batchv1.Job{ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: trigger.Namespace,
			Labels:      map[string]string{piTriggerManagedLabel: trueString, piTriggerTriggerNameLabel: trigger.Name},
			Annotations: map[string]string{piTriggerUIDAnnotation: uid, piTriggerResourceVersionAnnotation: rv},
		}}
	}
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).
		WithObjects(trigger, mk("old-1", "uid-old", "900"), mk("new-1", "uid-new", "12")).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}
	r.init()
	got, err := r.latestDispatchedResourceVersion(ctx, trigger)
	if err != nil || got != "12" {
		t.Fatalf("restart cursor must come from this incarnation only, got %q err=%v", got, err)
	}
}

// --- Capacity accounting per incarnation --------------------------------------

func TestJobCounterResetsForReplacementIncarnation(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	oldTrigger := newDispatchTrigger()
	oldTrigger.Name = "counter-inc"
	oldTrigger.UID = types.UID("uid-old")
	newTrigger := oldTrigger.DeepCopy()
	newTrigger.UID = types.UID("uid-new")
	running := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{
		Name: "old-running", Namespace: oldTrigger.Namespace,
		Labels:      map[string]string{piTriggerManagedLabel: trueString, piTriggerTriggerNameLabel: oldTrigger.Name},
		Annotations: map[string]string{piTriggerUIDAnnotation: "uid-old"},
	}}
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(newTrigger, running).Build()
	ref := "default/counter-inc"
	defer sharedPiTriggerJobCounterRegistry.remove(ref)
	counter := sharedPiTriggerJobCounterRegistry.get(ref)

	// Old incarnation: its own running Job consumes the single slot.
	if reserved, n, err := counter.reserveSlot(ctx, cl, oldTrigger, 1); err != nil || reserved || n != 1 {
		t.Fatalf("old incarnation should be at capacity: reserved=%v n=%d err=%v", reserved, n, err)
	}
	// Replacement: the old Job must not count against it.
	if reserved, _, err := counter.reserveSlot(ctx, cl, newTrigger, 1); err != nil || !reserved {
		t.Fatalf("replacement must start from a clean count: reserved=%v err=%v", reserved, err)
	}
	// The old Job completing must not free the replacement's slot.
	counter.releaseTerminalJob(running, newTrigger)
	if reserved, _, _ := counter.reserveSlot(ctx, cl, newTrigger, 1); reserved {
		t.Fatal("old incarnation's completion must not free the replacement's capacity")
	}
}

// --- Stale-status protection and incarnation-pinned stamps -------------------

func TestRequestMailboxDrainRefusesReplacementIncarnation(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	replacement := newDispatchTrigger()
	replacement.UID = types.UID("uid-new")
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(replacement).Build()

	err := requestMailboxDrain(ctx, cl, piTriggerRecoveryObject(replacement.Namespace, replacement.Name), types.UID("uid-old"))
	if !errors.Is(err, errStaleTriggerIncarnation) {
		t.Fatalf("expected errStaleTriggerIncarnation, got %v", err)
	}
	got := &triggersv1.PiTrigger{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(replacement), got); err != nil {
		t.Fatal(err)
	}
	if got.Annotations[piTriggerWorkerFinishedRequeueAnnotation] != "" {
		t.Fatal("a stamp meant for the old incarnation must not land on the replacement")
	}
	if err := requestMailboxDrain(ctx, cl, piTriggerRecoveryObject(replacement.Namespace, replacement.Name), replacement.UID); err != nil {
		t.Fatalf("matching UID must stamp: %v", err)
	}
}

func TestRequestMailboxDrainRetriesOptimisticLockConflicts(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	trigger.UID = types.UID("uid-1")
	conflicts := 0
	gr := schema.GroupResource{Group: triggersv1.GroupVersion.Group, Resource: "pitriggers"}
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if conflicts < 2 {
					conflicts++
					return apierrors.NewConflict(gr, obj.GetName(), errors.New("stale resourceVersion"))
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
		}).Build()
	if err := requestMailboxDrain(ctx, cl, piTriggerRecoveryObject(trigger.Namespace, trigger.Name), trigger.UID); err != nil {
		t.Fatalf("transient conflicts must be retried: %v", err)
	}
	if conflicts != 2 {
		t.Fatalf("expected 2 retried conflicts, got %d", conflicts)
	}
}

func TestHTTPRecordRuntimeErrorProtocol(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	newHTTP := func(uid string) *triggersv1.HTTPTrigger {
		tr := &triggersv1.HTTPTrigger{ObjectMeta: metav1.ObjectMeta{Name: "ht", Namespace: "default", UID: types.UID(uid), Generation: 1}}
		tr.Status.Phase = triggersv1.TriggerPhaseRunning
		return tr
	}
	phaseOf := func(t *testing.T, cl client.Client) triggersv1.TriggerPhase {
		t.Helper()
		got := &triggersv1.HTTPTrigger{}
		if err := cl.Get(ctx, client.ObjectKey{Namespace: "default", Name: "ht"}, got); err != nil {
			t.Fatal(err)
		}
		return got.Status.Phase
	}
	newSession := func(cl client.Client) (*triggerSession, context.Context, context.CancelFunc) {
		sctx, cancel := context.WithCancel(ctx)
		lease := newTriggerSessionLease("httptrigger", newHTTP("x"), "default/ht", 30*time.Second)
		return newTriggerSession(sctx, cl, logr.Discard(), lease, cancel), sctx, cancel
	}

	t.Run("live session records the failure", func(t *testing.T) {
		tr := newHTTP("uid-1")
		cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(tr).WithStatusSubresource(tr).Build()
		r := &HTTPTriggerReconciler{Client: cl, Scheme: scheme}
		session, sctx, cancel := newSession(cl)
		defer cancel()
		r.recordRuntimeError(sctx, logr.Discard(), session, "default/ht", tr, "boom", "5")
		if got := phaseOf(t, cl); got != triggersv1.TriggerPhaseError {
			t.Fatalf("expected Error phase, got %q", got)
		}
	})

	t.Run("cancelled session never patches", func(t *testing.T) {
		tr := newHTTP("uid-1")
		cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(tr).WithStatusSubresource(tr).Build()
		r := &HTTPTriggerReconciler{Client: cl, Scheme: scheme}
		session, sctx, cancel := newSession(cl)
		cancel()
		r.recordRuntimeError(sctx, logr.Discard(), session, "default/ht", tr, "boom", "5")
		if got := phaseOf(t, cl); got != triggersv1.TriggerPhaseRunning {
			t.Fatalf("cancelled session must not flip status, got %q", got)
		}
	})

	t.Run("lost session never patches", func(t *testing.T) {
		tr := newHTTP("uid-1")
		cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(tr).WithStatusSubresource(tr).Build()
		r := &HTTPTriggerReconciler{Client: cl, Scheme: scheme}
		session, sctx, cancel := newSession(cl)
		defer cancel()
		session.lost.Store(true)
		r.recordRuntimeError(sctx, logr.Discard(), session, "default/ht", tr, "boom", "5")
		if got := phaseOf(t, cl); got != triggersv1.TriggerPhaseRunning {
			t.Fatalf("lost session must not flip status, got %q", got)
		}
	})

	t.Run("replacement incarnation is left alone", func(t *testing.T) {
		stale := newHTTP("uid-old")
		replacement := newHTTP("uid-new")
		cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(replacement).WithStatusSubresource(replacement).Build()
		r := &HTTPTriggerReconciler{Client: cl, Scheme: scheme}
		session, sctx, cancel := newSession(cl)
		defer cancel()
		r.recordRuntimeError(sctx, logr.Discard(), session, "default/ht", stale, "boom", "5")
		if got := phaseOf(t, cl); got != triggersv1.TriggerPhaseRunning {
			t.Fatalf("a stale incarnation must not flip the replacement's status, got %q", got)
		}
	})

	t.Run("loss between read and patch is honoured", func(t *testing.T) {
		tr := newHTTP("uid-1")
		var r *HTTPTriggerReconciler
		var session *triggerSession
		cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(tr).WithStatusSubresource(tr).
			WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					err := c.Get(ctx, key, obj, opts...)
					session.lost.Store(true) // ownership vanishes right after the validating read
					return err
				},
			}).Build()
		r = &HTTPTriggerReconciler{Client: cl, Scheme: scheme}
		var sctx context.Context
		var cancel context.CancelFunc
		session, sctx, cancel = newSession(cl)
		defer cancel()
		r.recordRuntimeError(sctx, logr.Discard(), session, "default/ht", tr, "boom", "5")
		if got := phaseOf(t, cl); got != triggersv1.TriggerPhaseRunning {
			t.Fatalf("loss after the read must still suppress the patch, got %q", got)
		}
	})

	t.Run("concurrent status change rejects the stale patch", func(t *testing.T) {
		tr := newHTTP("uid-1")
		cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(tr).WithStatusSubresource(tr).Build()
		// The validating GET returns the object; before our patch lands a
		// replacement owner rewrites status (bumping resourceVersion).
		racing := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(tr).WithStatusSubresource(tr).
			WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if err := c.Get(ctx, key, obj, opts...); err != nil {
						return err
					}
					fresh := obj.(*triggersv1.HTTPTrigger).DeepCopy()
					fresh.Status.ErrorReason = "owner-rewrote"
					return c.Status().Update(ctx, fresh)
				},
			}).Build()
		_ = cl
		r := &HTTPTriggerReconciler{Client: racing, Scheme: scheme}
		session, sctx, cancel := newSession(racing)
		defer cancel()
		r.recordRuntimeError(sctx, logr.Discard(), session, "default/ht", tr, "boom", "5")
		got := &triggersv1.HTTPTrigger{}
		if err := racing.Get(ctx, client.ObjectKeyFromObject(tr), got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != triggersv1.TriggerPhaseRunning || got.Status.ErrorReason != "owner-rewrote" {
			t.Fatalf("optimistic lock must reject the stale patch, got phase=%q reason=%q", got.Status.Phase, got.Status.ErrorReason)
		}
	})
}

// --- Synchronous drain cancellation ------------------------------------------

func TestLocalSessionContextIsCancelledBeforeStopReturns(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}
	r.init()
	r.ensureSessionRegistry("pitrigger", piTriggerRecoveryObject)

	for i := 0; i < 50; i++ {
		sctx, scancel := context.WithCancel(ctx)
		lease := newTriggerSessionLease("pitrigger", trigger, drainTestRef, 30*time.Second)
		session := r.startSession(sctx, cl, logr.Discard(), drainTestRef, lease, scancel)
		bound, cancel, ok := r.localSessionContext(ctx, drainTestRef)
		if !ok {
			t.Fatal("expected a local session")
		}
		r.onSessionLost(logr.Discard(), drainTestRef, session)
		// No sleeping, no polling: the bound context must already be done.
		if bound.Err() == nil {
			t.Fatalf("iteration %d: drain context still live after session loss returned", i)
		}
		cancel()
	}
}

// --- Backlog recovery on session start --------------------------------------

func TestHasMailboxBacklogDetectsOrphanedEntries(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	trigger.UID = types.UID("uid-1")
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}
	r.init()

	if backlog, err := r.hasMailboxBacklog(ctx, trigger); err != nil || backlog {
		t.Fatalf("no mailboxes → no backlog, got %v %v", backlog, err)
	}
	// Crash between enqueue and stamp: the entry is durable, the stamp is not.
	if err := enqueueMailboxEvent(ctx, cl, trigger, piTriggerMailboxEntry{EventType: "ADDED", ResourceVersion: "1", Object: mailboxTestObject("1")}); err != nil {
		t.Fatal(err)
	}
	if backlog, err := r.hasMailboxBacklog(ctx, trigger); err != nil || !backlog {
		t.Fatalf("queued entry must be detected, got %v %v", backlog, err)
	}
	// A foreign incarnation's mailbox is not our backlog.
	other := newDispatchTrigger()
	other.UID = types.UID("uid-other")
	other.Name = "other-trigger"
	foreign := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name: "foreign-mailbox", Namespace: trigger.Namespace,
		Labels: map[string]string{piTriggerMailboxLabel: trueString, piTriggerTriggerNameLabel: trigger.Name},
	}, Data: map[string]string{mailboxEntryKey("1"): `{}`}}
	if err := controllerutil.SetControllerReference(other, foreign, scheme); err != nil {
		t.Fatal(err)
	}
	if err := cl.Create(ctx, foreign); err != nil {
		t.Fatal(err)
	}
	if err := dequeueMailboxHead(ctx, cl, trigger, "default", "my-config", "1"); err != nil {
		t.Fatal(err)
	}
	if backlog, err := r.hasMailboxBacklog(ctx, trigger); err != nil || backlog {
		t.Fatalf("foreign mailbox must not count as backlog, got %v %v", backlog, err)
	}
}
