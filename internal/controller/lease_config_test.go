// Lease configuration (flag/spec precedence, clamps) and the object-lock
// machinery: holder identities, lock ownership and labelling, keyed mutexes,
// and PiTrigger dispatch behavior around object locks and serialization.

package controller

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/lease"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/partition"

	"github.com/go-logr/logr"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlclientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// withLeaseConfig installs cfg for the duration of the test and restores the
// defaults afterwards. Tests using it must not run in parallel.
func withLeaseConfig(t *testing.T, cfg LeaseConfig) {
	t.Helper()
	ConfigureLeases(cfg)
	t.Cleanup(func() { ConfigureLeases(DefaultLeaseConfig()) })
}

// --- lease_config.go ---------------------------------------------------------

func TestLeaseConfigDefaultsAndOverrides(t *testing.T) {
	withLeaseConfig(t, DefaultLeaseConfig())

	var nilSpec *triggersv1.TriggerSpec
	if !objectSerializationEnabledFor(nilSpec) {
		t.Fatal("nil spec must fall back to enabled defaults")
	}
	if got := leaseDurationFor(nilSpec); got != lease.DefaultLockDuration {
		t.Fatalf("nil spec duration: expected %s, got %s", lease.DefaultLockDuration, got)
	}

	// spec.lockDuration is honoured as a fallback TTL.
	spec := &triggersv1.TriggerSpec{LockDuration: metav1.Duration{Duration: 45 * time.Second}}
	if got := leaseDurationFor(spec); got != 45*time.Second {
		t.Fatalf("lockDuration fallback: expected 45s, got %s", got)
	}

	// spec.lease.duration wins over lockDuration; explicit toggles win over
	// cluster defaults.
	spec.Lease = &triggersv1.LeaseSpec{
		ObjectSerialization: ptr.To(false),
		Duration:            metav1.Duration{Duration: 70 * time.Second},
	}
	if objectSerializationEnabledFor(spec) {
		t.Fatal("explicit false toggle must disable object serialization")
	}
	if got := leaseDurationFor(spec); got != 70*time.Second {
		t.Fatalf("lease.duration override: expected 70s, got %s", got)
	}

	// Cluster default disabled + spec silent => disabled; spec explicit true re-enables.
	withLeaseConfig(t, LeaseConfig{ObjectSerialization: false, Duration: 0})
	silent := &triggersv1.TriggerSpec{}
	if objectSerializationEnabledFor(silent) {
		t.Fatal("cluster default false must apply when the spec is silent")
	}
	if got := leaseDurationFor(silent); got != lease.DefaultLockDuration {
		t.Fatalf("zero cluster duration must normalise to default, got %s", got)
	}
	explicit := &triggersv1.TriggerSpec{Lease: &triggersv1.LeaseSpec{ObjectSerialization: ptr.To(true)}}
	if !objectSerializationEnabledFor(explicit) {
		t.Fatal("explicit true toggle must override a disabled cluster default")
	}
}

func TestObjectLockDurationIsClamped(t *testing.T) {
	withLeaseConfig(t, DefaultLeaseConfig())
	cases := map[time.Duration]time.Duration{
		0:                lease.DefaultLockDuration,
		time.Second:      minObjectLockDuration,
		30 * time.Second: 30 * time.Second,
		time.Hour:        maxObjectLockDuration,
	}
	for in, want := range cases {
		spec := &triggersv1.TriggerSpec{Lease: &triggersv1.LeaseSpec{Duration: metav1.Duration{Duration: in}}}
		if got := objectLockDurationFor(spec); got != want {
			t.Errorf("objectLockDurationFor(%s): expected %s, got %s", in, want, got)
		}
	}
	if minObjectLockDuration <= lease.DefaultOperationTimeout {
		t.Fatal("object lock TTL floor must exceed the lease operation timeout")
	}
}

// --- session_lease.go --------------------------------------------------------

func sessionLeaseTestClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	return ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(objs...).Build()
}

func TestTriggerSessionLeaseDerivedValues(t *testing.T) {
	trigger := newDispatchTrigger()
	l := newTriggerSessionLease("pitrigger", trigger, drainTestRef, 0)
	if l.duration != lease.DefaultLockDuration || l.controller != "pitrigger" {
		t.Fatalf("unexpected lease %#v", l)
	}
	if l.key() != (client.ObjectKey{Namespace: trigger.Namespace, Name: l.name}) {
		t.Fatalf("unexpected key %v", l.key())
	}
	if got := l.renewInterval(); got != lease.DefaultLockDuration/3 {
		t.Fatalf("renewInterval: expected %s, got %s", lease.DefaultLockDuration/3, got)
	}
	l.duration = time.Second
	if got := l.renewInterval(); got != minSessionLeaseRenewInterval {
		t.Fatalf("renewInterval floor: expected %s, got %s", minSessionLeaseRenewInterval, got)
	}

	scheme := dispatchPiJobScheme(t)
	opts := l.options(trigger, scheme)
	if opts.Owner != trigger || opts.Scheme != scheme || opts.Labels[sessionLeaseLabel] != trueString || opts.Labels[sessionLeaseControllerLabel] != "pitrigger" {
		t.Fatalf("unexpected options %#v", opts)
	}
	if opts := l.options(nil, scheme); opts.Owner != nil {
		t.Fatal("nil owner must not be set")
	}
	foreign := newDispatchTrigger()
	foreign.Namespace = "elsewhere"
	if opts := l.options(foreign, scheme); opts.Owner != nil {
		t.Fatal("cross-namespace owner must be dropped")
	}

	// In distributed mode the session lease cannot be switched off per
	// trigger: spec.lease only tunes the TTL.
	spec := &triggersv1.TriggerSpec{Lease: &triggersv1.LeaseSpec{Duration: metav1.Duration{Duration: 12 * time.Second}}}
	registry := &sessionRegistry{}
	registry.initSessionRegistry("httptrigger", httpTriggerRecoveryObject)
	registry.partitionController = partition.NewDistributedControllerWithOptions(nil, "default", "test-pod", partition.Options{})
	cl := sessionLeaseTestClient(t, trigger)
	fromSpec, result, err := registry.acquireSessionLease(context.Background(), cl, cl.Scheme(), logr.Discard(), drainTestRef, trigger, spec)
	if err != nil || result != nil || fromSpec.duration != 12*time.Second || fromSpec.controller != "httptrigger" {
		t.Fatalf("acquireSessionLease: %#v result=%v err=%v", fromSpec, result, err)
	}
	assertLeaseHolder(t, cl, fromSpec.key(), fromSpec.holderIdentity)
}

func TestAcquireTriggerSessionLeasePaths(t *testing.T) {
	ctx := context.Background()
	trigger := newDispatchTrigger()
	scheme := dispatchPiJobScheme(t)
	sessionLease := newTriggerSessionLease("pitrigger", trigger, drainTestRef, 30*time.Second)

	t.Run("acquires and sets owner/labels", func(t *testing.T) {
		cl := sessionLeaseTestClient(t, trigger)
		result, err := acquireTriggerSessionLease(ctx, cl, scheme, logr.Discard(), &sessionLease, trigger)
		if err != nil || result != nil {
			t.Fatalf("expected acquisition, got result=%v err=%v", result, err)
		}
		obj := &coordinationv1.Lease{}
		if err := cl.Get(ctx, sessionLease.key(), obj); err != nil {
			t.Fatal(err)
		}
		if len(obj.OwnerReferences) != 1 || obj.OwnerReferences[0].UID != trigger.UID || obj.Labels[sessionLeaseLabel] != trueString {
			t.Fatalf("expected owner reference and labels, got %#v", obj.ObjectMeta)
		}
		// Renew succeeds for the holder.
		if renewed, err := renewTriggerSessionLeaseUntil(ctx, cl, sessionLease, time.Time{}); err != nil || !renewed {
			t.Fatalf("renew: renewed=%v err=%v", renewed, err)
		}
		// Release clears the holder.
		releaseTriggerSessionLease(cl, logr.Discard(), sessionLease)
		if err := cl.Get(ctx, sessionLease.key(), obj); err != nil || obj.Spec.HolderIdentity != nil {
			t.Fatalf("expected released lease, got holder=%v err=%v", obj.Spec.HolderIdentity, err)
		}
		if renewed, err := renewTriggerSessionLeaseUntil(ctx, cl, sessionLease, time.Time{}); err != nil || renewed {
			t.Fatalf("renew after release must report lost, got renewed=%v err=%v", renewed, err)
		}
	})

	t.Run("held by another replica requeues", func(t *testing.T) {
		other := "other-pod/pitrigger/x"
		held := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Name: sessionLease.name, Namespace: sessionLease.namespace},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       &other,
				LeaseDurationSeconds: ptr.To(int32(30)),
				RenewTime:            &metav1.MicroTime{Time: time.Now()},
			},
		}
		cl := sessionLeaseTestClient(t, trigger, held)
		result, err := acquireTriggerSessionLease(ctx, cl, scheme, logr.Discard(), &sessionLease, trigger)
		if err != nil || result == nil || result.RequeueAfter <= 0 || result.RequeueAfter > 30*time.Second {
			t.Fatalf("expected bounded requeue, got result=%v err=%v", result, err)
		}
	})

	t.Run("persistent conflict requeues with jitter", func(t *testing.T) {
		cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				return apierrors.NewConflict(schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}, obj.GetName(), errors.New("conflict"))
			},
		}).Build()
		result, err := acquireTriggerSessionLease(ctx, cl, scheme, logr.Discard(), &sessionLease, trigger)
		if err != nil || result == nil || result.RequeueAfter < time.Second || result.RequeueAfter >= 2*time.Second {
			t.Fatalf("expected jittered requeue in [1s,2s), got result=%v err=%v", result, err)
		}
	})

	t.Run("api error propagates", func(t *testing.T) {
		boom := errors.New("boom")
		cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				return boom
			},
		}).Build()
		if _, err := acquireTriggerSessionLease(ctx, cl, scheme, logr.Discard(), &sessionLease, trigger); !errors.Is(err, boom) {
			t.Fatalf("expected boom, got %v", err)
		}
		if _, err := renewTriggerSessionLeaseUntil(ctx, cl, sessionLease, time.Time{}); !errors.Is(err, boom) {
			t.Fatalf("renew expected boom, got %v", err)
		}
		// Release logs and swallows errors.
		releaseTriggerSessionLease(cl, logr.Discard(), sessionLease)
	})

	t.Run("renewer exits on context cancellation without firing onLost", func(t *testing.T) {
		cl := sessionLeaseTestClient(t, trigger)
		if result, err := acquireTriggerSessionLease(ctx, cl, scheme, logr.Discard(), &sessionLease, trigger); err != nil || result != nil {
			t.Fatalf("acquire: result=%v err=%v", result, err)
		}
		renewCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			runSessionLeaseRenewer(renewCtx, cl, logr.Discard(), sessionLease, func() { t.Error("onLost must not fire on a clean cancel") })
		}()
		cancel()
		waitForRenewer(done)
		select {
		case <-done:
		default:
			t.Fatal("renewer must exit when the context is cancelled")
		}
	})
}

func TestRunSessionLeaseRenewerStopsSessionWhenLeaseLost(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	trigger := newDispatchTrigger()
	cl := sessionLeaseTestClient(t, trigger)
	sessionLease := newTriggerSessionLease("pitrigger", trigger, drainTestRef, time.Second) // renew every 1s (floor)
	sessionLease.duration = 3 * time.Second

	if result, err := acquireTriggerSessionLease(ctx, cl, cl.Scheme(), logr.Discard(), &sessionLease, trigger); err != nil || result != nil {
		t.Fatalf("acquire: %v %v", result, err)
	}

	var lost atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		runSessionLeaseRenewer(ctx, cl, logr.Discard(), sessionLease, func() { lost.Add(1) })
	}()

	// Steal the lease: a peer took over after our TTL lapsed.
	thief := "thief/pitrigger/x"
	obj := &coordinationv1.Lease{}
	if err := cl.Get(ctx, sessionLease.key(), obj); err != nil {
		t.Fatal(err)
	}
	obj.Spec.HolderIdentity = &thief
	if err := cl.Update(ctx, obj); err != nil {
		t.Fatal(err)
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("renewer did not stop after losing the lease")
	}
	if lost.Load() != 1 {
		t.Fatalf("expected onLost once, got %d", lost.Load())
	}
	if err := cl.Get(ctx, sessionLease.key(), obj); err != nil || *obj.Spec.HolderIdentity != thief {
		t.Fatalf("renewer must never reclaim a stolen lease, holder=%v err=%v", obj.Spec.HolderIdentity, err)
	}
}

func TestRunSessionLeaseRenewerStopsOnRenewError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	trigger := newDispatchTrigger()
	boom := errors.New("boom")
	var fail atomic.Bool
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).WithInterceptorFuncs(interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if fail.Load() {
				return boom
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
	}).Build()
	sessionLease := newTriggerSessionLease("pitrigger", trigger, drainTestRef, 3*time.Second)
	if result, err := acquireTriggerSessionLease(ctx, cl, cl.Scheme(), logr.Discard(), &sessionLease, trigger); err != nil || result != nil {
		t.Fatalf("acquire: %v %v", result, err)
	}
	fail.Store(true)

	lost := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		runSessionLeaseRenewer(ctx, cl, logr.Discard(), sessionLease, func() { close(lost) })
	}()
	select {
	case <-lost:
	case <-time.After(5 * time.Second):
		t.Fatal("expected onLost after renew error")
	}
	<-done
}

func TestWaitForRenewerIsBounded(t *testing.T) {
	waitForRenewer(nil)
	start := time.Now()
	waitForRenewer(make(chan struct{}))
	if elapsed := time.Since(start); elapsed < sessionLeaseRenewerStopTimeout || elapsed > sessionLeaseRenewerStopTimeout+time.Second {
		t.Fatalf("expected ~%s wait, got %s", sessionLeaseRenewerStopTimeout, elapsed)
	}
}

// --- object locks ------------------------------------------------------------

func TestObjectLockHolderIdentityIsUniquePerAcquisition(t *testing.T) {
	a := objectLockHolderIdentity("pod/pitrigger/abc", objectLockPurposeDispatch)
	b := objectLockHolderIdentity("pod/pitrigger/abc", objectLockPurposeDispatch)
	if a == b {
		t.Fatalf("holder identities must differ per acquisition: %q", a)
	}
	if !strings.HasPrefix(a, "pod/pitrigger/abc/dispatch/") {
		t.Fatalf("unexpected holder format %q", a)
	}
}

func TestObjectLockIsOwnedAndLabelled(t *testing.T) {
	ctx := context.Background()
	trigger := newDispatchTrigger()
	cl := sessionLeaseTestClient(t, trigger)
	res, err := tryAcquireObjectLock(ctx, cl, trigger, "default", "cfg", "holder", time.Now(), 30*time.Second)
	if err != nil || !res.Acquired {
		t.Fatalf("acquire: %#v %v", res, err)
	}
	obj := &coordinationv1.Lease{}
	if err := cl.Get(ctx, client.ObjectKey{Namespace: trigger.Namespace, Name: objectLockName(trigger, "default", "cfg")}, obj); err != nil {
		t.Fatal(err)
	}
	if len(obj.OwnerReferences) != 1 || obj.OwnerReferences[0].UID != trigger.UID {
		t.Fatalf("expected trigger owner reference, got %#v", obj.OwnerReferences)
	}
	if obj.Labels[piTriggerObjectLockLabel] != trueString || obj.Labels[piTriggerTriggerNameLabel] != trigger.Name {
		t.Fatalf("expected lock labels, got %#v", obj.Labels)
	}
	if err := releaseObjectLock(cl, trigger, "default", "cfg", "holder"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil || obj.Spec.HolderIdentity != nil {
		t.Fatalf("expected released lock, holder=%v err=%v", obj.Spec.HolderIdentity, err)
	}
}

func TestKeyedMutexSerializesSameKeyOnly(t *testing.T) {
	var km keyedMutex
	unlockA := km.Lock("a")

	// Different key is independent.
	unlockB := km.Lock("b")
	unlockB()

	acquired := make(chan struct{})
	go func() {
		u := km.Lock("a")
		close(acquired)
		u()
	}()
	select {
	case <-acquired:
		t.Fatal("second Lock on the same key must block while held")
	case <-time.After(50 * time.Millisecond):
	}
	unlockA()
	select {
	case <-acquired:
	case <-time.After(time.Second):
		t.Fatal("second Lock must proceed after unlock")
	}

	// Entries are garbage collected once unreferenced.
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); km.Lock("c")() }()
	}
	wg.Wait()
	km.mu.Lock()
	n := len(km.locks)
	km.mu.Unlock()
	if n != 0 {
		t.Fatalf("expected mutex map drained, got %d entries", n)
	}
}

func TestWatchedObjectIdentityClusterScopedFallsBackToTriggerNamespace(t *testing.T) {
	trigger := newDispatchTrigger()
	ns, name := watchedObjectIdentity(trigger, map[string]interface{}{"metadata": map[string]interface{}{"name": "node-1"}})
	if ns != trigger.Namespace || name != "node-1" {
		t.Fatalf("expected (%s,node-1), got (%s,%s)", trigger.Namespace, ns, name)
	}
	ns, name = watchedObjectIdentity(trigger, map[string]interface{}{"metadata": map[string]interface{}{"name": "cm", "namespace": "app"}})
	if ns != "app" || name != "cm" {
		t.Fatalf("expected (app,cm), got (%s,%s)", ns, name)
	}
}

// --- dispatch semantics ------------------------------------------------------

func TestDispatchPiJobClusterScopedObjectUsesConsistentIdentity(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}

	clusterEvent := func(rv string) (watch.Event, *unstructured.Unstructured) {
		_, obj := dispatchEvent(trigger, rv)
		delete(obj.Object["metadata"].(map[string]interface{}), "namespace")
		obj.SetName("node-1")
		return watch.Event{Type: watch.Modified, Object: obj}, obj
	}
	e1, o1 := clusterEvent("1")
	if _, _, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e1, o1); err != nil {
		t.Fatalf("first dispatch: %v", err)
	}
	e2, o2 := clusterEvent("2")
	if _, _, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e2, o2); !errors.Is(err, errPiTriggerObjectBusy) {
		t.Fatalf("expected busy for in-flight cluster-scoped object, got %v", err)
	}
	// The mailbox must live under the same identity the Job annotation uses.
	if depth, _ := mailboxDepthOf(ctx, cl, trigger, trigger.Namespace, "node-1"); depth != 1 {
		t.Fatalf("expected mailbox keyed by trigger namespace, depth=%d", depth)
	}
	markJobTerminal(t, cl, inFlightJobName(t, cl))
	if n, _, err := r.drainObjectMailbox(ctx, drainTestRef, trigger, trigger.Namespace, "node-1"); err != nil || n != 1 {
		t.Fatalf("drain: n=%d err=%v", n, err)
	}
	if got := countPiJobs(t, cl); got != 2 {
		t.Fatalf("expected 2 jobs, got %d", got)
	}
}

func TestDispatchPiJobPreservesFifoWhenBacklogExists(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}

	// RV100 running, RV101 queued behind it.
	e100, o100 := dispatchEvent(trigger, "100")
	if _, _, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e100, o100); err != nil {
		t.Fatal(err)
	}
	e101, o101 := dispatchEvent(trigger, "101")
	if _, _, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e101, o101); !errors.Is(err, errPiTriggerObjectBusy) {
		t.Fatalf("expected busy, got %v", err)
	}
	// RV100 finishes but nobody drained yet; RV102 arrives at the watcher.
	markJobTerminal(t, cl, inFlightJobName(t, cl))
	// RV102 goes behind RV101 and the head (RV101) is dispatched instead; the
	// call reports the head Job so the caller's maxJobs slot is kept (a Job
	// was created on this path, just not for RV102).
	e102, o102 := dispatchEvent(trigger, "102")
	headJob, rv, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e102, o102)
	if err != nil || rv != "102" || headJob == "" {
		t.Fatalf("RV102 must queue behind RV101 and dispatch the head, got job=%q rv=%q err=%v", headJob, rv, err)
	}
	if headJob != inFlightJobName(t, cl) {
		t.Fatalf("expected the reported job %q to be the in-flight head job %q", headJob, inFlightJobName(t, cl))
	}
	// RV101 (the head) must be the Job now in flight, RV102 still queued.
	head, found, err := peekMailboxHead(ctx, cl, trigger, trigger.Namespace, "my-config")
	if err != nil || !found || head.ResourceVersion != "102" {
		t.Fatalf("expected RV102 queued as head, got found=%v head=%v err=%v", found, head.ResourceVersion, err)
	}
	if got := countPiJobs(t, cl); got != 2 {
		t.Fatalf("expected RV100 + RV101 jobs, got %d", got)
	}
	// Completing RV101 drains RV102.
	markJobTerminal(t, cl, inFlightJobName(t, cl))
	if n, _, err := r.drainObjectMailbox(ctx, drainTestRef, trigger, trigger.Namespace, "my-config"); err != nil || n != 1 {
		t.Fatalf("drain RV102: n=%d err=%v", n, err)
	}
	if depth, _ := mailboxDepthOf(ctx, cl, trigger, trigger.Namespace, "my-config"); depth != 0 {
		t.Fatalf("expected empty mailbox, depth=%d", depth)
	}
}

func TestDispatchPiJobQueuesWhenObjectLockHeldElsewhere(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}

	// A failover replica is inside the critical section for this object.
	if res, err := tryAcquireObjectLock(ctx, cl, trigger, trigger.Namespace, "my-config", "other-replica/drain/1", time.Now(), 30*time.Second); err != nil || !res.Acquired {
		t.Fatalf("pre-hold lock: %#v %v", res, err)
	}
	e, o := dispatchEvent(trigger, "7")
	if _, rv, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e, o); !errors.Is(err, errPiTriggerObjectBusy) || rv != "7" {
		t.Fatalf("expected deferred dispatch while lock is held, got rv=%q err=%v", rv, err)
	}
	if got := countPiJobs(t, cl); got != 0 {
		t.Fatalf("no job may be created while another holder owns the lock, got %d", got)
	}
	if depth, _ := mailboxDepthOf(ctx, cl, trigger, trigger.Namespace, "my-config"); depth != 1 {
		t.Fatalf("expected event queued, depth=%d", depth)
	}
	// Drain from this replica is likewise fenced out.
	if n, _, err := r.drainObjectMailbox(ctx, drainTestRef, trigger, trigger.Namespace, "my-config"); err != nil || n != 0 {
		t.Fatalf("drain while fenced: n=%d err=%v", n, err)
	}
	// Once the other holder releases, the drain dispatches the head.
	if err := releaseObjectLock(cl, trigger, trigger.Namespace, "my-config", "other-replica/drain/1"); err != nil {
		t.Fatal(err)
	}
	if n, _, err := r.drainObjectMailbox(ctx, drainTestRef, trigger, trigger.Namespace, "my-config"); err != nil || n != 1 {
		t.Fatalf("drain after release: n=%d err=%v", n, err)
	}
}

func TestDispatchPiJobReleasesObjectLockAfterDispatch(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}

	e, o := dispatchEvent(trigger, "1")
	if _, _, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e, o); err != nil {
		t.Fatal(err)
	}
	obj := &coordinationv1.Lease{}
	if err := cl.Get(ctx, client.ObjectKey{Namespace: trigger.Namespace, Name: objectLockName(trigger, trigger.Namespace, "my-config")}, obj); err != nil {
		t.Fatal(err)
	}
	if obj.Spec.HolderIdentity != nil {
		t.Fatalf("object lock must be released after dispatch, still held by %q", *obj.Spec.HolderIdentity)
	}
}

func TestDispatchPiJobWithObjectSerializationDisabled(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	trigger.Spec.Lease = &triggersv1.LeaseSpec{ObjectSerialization: ptr.To(false)}
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}

	for _, rv := range []string{"1", "2"} {
		e, o := dispatchEvent(trigger, rv)
		if _, _, err := r.dispatchPiJob(ctx, drainTestRef, trigger, e, o); err != nil {
			t.Fatalf("dispatch rv=%s: %v", rv, err)
		}
	}
	if got := countPiJobs(t, cl); got != 2 {
		t.Fatalf("expected concurrent jobs when serialization is disabled, got %d", got)
	}
	leases := &coordinationv1.LeaseList{}
	if err := cl.List(ctx, leases); err != nil || len(leases.Items) != 0 {
		t.Fatalf("no object lock may be created when serialization is disabled, got %d err=%v", len(leases.Items), err)
	}
	if depth, _ := mailboxDepthOf(ctx, cl, trigger, trigger.Namespace, "my-config"); depth != 0 {
		t.Fatalf("no mailbox may be used, depth=%d", depth)
	}
	// Drain is a no-op and must not error.
	_, _ = r.drainAllObjectMailboxes(ctx, logr.Discard(), drainTestRef, trigger)
}

func TestIsControllerInternalObjectSkipsBookkeeping(t *testing.T) {
	if isControllerInternalObject(nil) {
		t.Fatal("nil object must not be internal")
	}
	plain := &unstructured.Unstructured{Object: map[string]interface{}{"metadata": map[string]interface{}{"name": "cm"}}}
	if isControllerInternalObject(plain) {
		t.Fatal("plain object must not be internal")
	}
	for _, label := range []string{piTriggerMailboxLabel, piTriggerObjectLockLabel, sessionLeaseLabel} {
		internal := &unstructured.Unstructured{Object: map[string]interface{}{"metadata": map[string]interface{}{
			"name":   "internal",
			"labels": map[string]interface{}{label: trueString},
		}}}
		if !isControllerInternalObject(internal) {
			t.Fatalf("object labelled %s must be recognised as internal", label)
		}
	}
}
