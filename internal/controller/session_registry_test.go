package controller

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/partition"

	"github.com/go-logr/logr"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlclientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// The session registry is the single implementation of the lease-fenced
// session lifecycle for both controllers. These tests run every path once per
// controller name so a regression cannot hide behind the other controller.

func registryControllers() []struct {
	name     string
	recovery func(namespace, name string) client.Object
} {
	return []struct {
		name     string
		recovery func(namespace, name string) client.Object
	}{
		{metricControllerPiTrigger, piTriggerRecoveryObject},
		{metricControllerHTTPTrigger, httpTriggerRecoveryObject},
	}
}

func newTestRegistry(controllerName string, recovery func(namespace, name string) client.Object) *sessionRegistry {
	reg := &sessionRegistry{}
	reg.initSessionRegistry(controllerName, recovery)
	return reg
}

// newLeasedTestRegistry builds a registry in distributed-partition mode so
// sessions are fenced by a coordination Lease. newTestRegistry leaves
// partitionController nil, which is treated as single-worker (leaseless).
func newLeasedTestRegistry(controllerName string, recovery func(namespace, name string) client.Object) *sessionRegistry {
	reg := newTestRegistry(controllerName, recovery)
	reg.partitionController = partition.NewDistributedControllerWithOptions(nil, "default", "test-pod", partition.Options{})
	return reg
}

// TestSessionRegistryAcquireIsMandatory verifies both controllers always claim
// a Lease before a session may start, honour the per-trigger TTL and requeue
// when a peer holds it.
// runningCountOf mirrors the removed sessionRegistry.runningCount helper for
// tests: number of locally running sessions under the registry lock.
func runningCountOf(s *sessionRegistry) int {
	s.runningTriggersLock.Lock()
	defer s.runningTriggersLock.Unlock()
	return len(s.runningTriggers)
}

func TestSessionRegistryAcquireIsMandatory(t *testing.T) {
	for _, tc := range registryControllers() {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			trigger := newDispatchTrigger()
			cl := sessionLeaseTestClient(t, trigger)
			reg := newLeasedTestRegistry(tc.name, tc.recovery)

			spec := &triggersv1.TriggerSpec{Lease: &triggersv1.LeaseSpec{Duration: metav1Duration(20 * time.Second)}}
			sessionLease, result, err := reg.acquireSessionLease(ctx, cl, cl.Scheme(), logr.Discard(), drainTestRef, trigger, spec)
			if err != nil || result != nil {
				t.Fatalf("acquire: result=%v err=%v", result, err)
			}
			if sessionLease.controller != tc.name || sessionLease.duration != 20*time.Second {
				t.Fatalf("unexpected lease %#v", sessionLease)
			}
			stored := &coordinationv1.Lease{}
			if err := cl.Get(ctx, sessionLease.key(), stored); err != nil {
				t.Fatalf("lease must exist after acquire: %v", err)
			}
			if stored.Labels[sessionLeaseControllerLabel] != tc.name || stored.Labels[sessionLeaseLabel] != trueString {
				t.Fatalf("lease labels: %v", stored.Labels)
			}
			if len(stored.OwnerReferences) != 1 || stored.OwnerReferences[0].UID != trigger.UID {
				t.Fatalf("lease must be owned by the trigger, got %v", stored.OwnerReferences)
			}

			// A second incarnation (same pod, same trigger) is a different
			// holder and must be told to requeue while the first is live.
			_, result, err = reg.acquireSessionLease(ctx, cl, cl.Scheme(), logr.Discard(), drainTestRef, trigger, spec)
			if err != nil || result == nil || result.RequeueAfter <= 0 {
				t.Fatalf("competing acquire must requeue, got result=%v err=%v", result, err)
			}
		})
	}
}

// TestSessionRegistrySingleWorkerSkipsLease verifies the leader-elected
// deployment does not spend API calls on redundant fencing: session start is
// leaseless (no coordination Lease is created, no requeue is requested) while
// registration and teardown still work.
func TestSessionRegistrySingleWorkerSkipsLease(t *testing.T) {
	for _, tc := range registryControllers() {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancelAll := context.WithCancel(context.Background())
			defer cancelAll()
			trigger := newDispatchTrigger()
			cl := sessionLeaseTestClient(t, trigger)
			reg := newTestRegistry(tc.name, tc.recovery) // nil partition controller = single-worker

			sessionLease, result, err := reg.acquireSessionLease(ctx, cl, cl.Scheme(), logr.Discard(), drainTestRef, trigger, &trigger.Spec.TriggerSpec)
			if err != nil || result != nil {
				t.Fatalf("single-worker acquire must start immediately, got result=%v err=%v", result, err)
			}
			if sessionLease.leased() {
				t.Fatalf("single-worker session must be leaseless, got %#v", sessionLease)
			}
			leaseList := &coordinationv1.LeaseList{}
			if err := cl.List(ctx, leaseList); err != nil {
				t.Fatal(err)
			}
			if len(leaseList.Items) != 0 {
				t.Fatalf("single-worker mode must not create session Leases, got %v", leaseList.Items)
			}

			sessionCtx, sessionCancel := context.WithCancel(ctx)
			var cancelled atomic.Bool
			session := reg.startSession(sessionCtx, cl, logr.Discard(), drainTestRef, sessionLease, func() {
				cancelled.Store(true)
				sessionCancel()
			})
			if session.leased {
				t.Fatal("session must record that it is leaseless")
			}
			reg.stopRunningTrigger(drainTestRef)
			if !cancelled.Load() || reg.hasLocalSession(drainTestRef) {
				t.Fatal("leaseless stop must cancel and detach")
			}
			select {
			case <-session.leaseRenewerDone:
			case <-time.After(3 * time.Second):
				t.Fatal("leaseRenewerDone must be closed for leaseless sessions")
			}
		})
	}
}

// TestSessionRegistryStartAndStopLifecycle covers register → metrics →
// deletion-watcher task → stop → Lease release for both controllers.
func TestSessionRegistryStartAndStopLifecycle(t *testing.T) {
	for _, tc := range registryControllers() {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancelAll := context.WithCancel(context.Background())
			defer cancelAll()
			trigger := newDispatchTrigger()
			cl := sessionLeaseTestClient(t, trigger)
			reg := newLeasedTestRegistry(tc.name, tc.recovery)

			sessionLease, result, err := reg.acquireSessionLease(ctx, cl, cl.Scheme(), logr.Discard(), drainTestRef, trigger, &trigger.Spec.TriggerSpec)
			if err != nil || result != nil {
				t.Fatalf("acquire: %v %v", result, err)
			}
			sessionCtx, sessionCancel := context.WithCancel(ctx)
			var cancelled atomic.Bool
			session := reg.startSession(sessionCtx, cl, logr.Discard(), drainTestRef, sessionLease, func() {
				cancelled.Store(true)
				sessionCancel()
			})
			if !reg.hasLocalSession(drainTestRef) || runningCountOf(reg) != 1 {
				t.Fatal("session must be registered")
			}
			if reg.runningTriggerSessions[drainTestRef] != session {
				t.Fatal("registry must track the session handle")
			}

			reg.stopRunningTrigger(drainTestRef)
			if !cancelled.Load() {
				t.Fatal("stop must cancel the watcher")
			}
			if reg.hasLocalSession(drainTestRef) {
				t.Fatal("session must be detached after stop")
			}
			select {
			case <-session.leaseRenewerDone:
			case <-time.After(3 * time.Second):
				t.Fatal("renewer must exit after stop")
			}
			stored := &coordinationv1.Lease{}
			if err := cl.Get(ctx, sessionLease.key(), stored); err != nil {
				t.Fatal(err)
			}
			if stored.Spec.HolderIdentity != nil && *stored.Spec.HolderIdentity != "" {
				t.Fatalf("clean stop must release the Lease, holder=%q", *stored.Spec.HolderIdentity)
			}
			// Stopping again is harmless.
			reg.stopRunningTrigger(drainTestRef)
		})
	}
}

// TestSessionRegistryLossProtocol forces a renewal failure and checks the
// shared loss protocol: session marked lost, detached, not released, metric
// recorded and a typed recovery object queued for the right controller.
func TestSessionRegistryLossProtocol(t *testing.T) {
	for _, tc := range registryControllers() {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancelAll := context.WithCancel(context.Background())
			defer cancelAll()
			trigger := newDispatchTrigger()
			var failRenew atomic.Bool
			cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).WithInterceptorFuncs(interceptor.Funcs{
				Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
					if _, ok := obj.(*coordinationv1.Lease); ok && failRenew.Load() {
						return apierrors.NewInternalError(context.DeadlineExceeded)
					}
					return c.Patch(ctx, obj, patch, opts...)
				},
			}).Build()
			reg := newLeasedTestRegistry(tc.name, tc.recovery)

			sessionLease, result, err := reg.acquireSessionLease(ctx, cl, cl.Scheme(), logr.Discard(), drainTestRef, trigger, &trigger.Spec.TriggerSpec)
			if err != nil || result != nil {
				t.Fatalf("acquire: %v %v", result, err)
			}
			// Short TTL so the renewer ticks quickly (floor is 1s).
			sessionLease.duration = 2 * time.Second
			var cancelled atomic.Bool
			session := reg.startSession(ctx, cl, logr.Discard(), drainTestRef, sessionLease, func() { cancelled.Store(true) })
			failRenew.Store(true)

			select {
			case <-session.leaseRenewerDone:
			case <-time.After(10 * time.Second):
				t.Fatal("renewer must give up when renewal fails")
			}
			if !session.lost.Load() || !cancelled.Load() {
				t.Fatalf("lost session must be marked and cancelled (lost=%v cancelled=%v)", session.lost.Load(), cancelled.Load())
			}
			if reg.hasLocalSession(drainTestRef) {
				t.Fatal("lost session must be detached")
			}
			// Never released: the holder is still us on the server.
			assertLeaseHolder(t, cl, sessionLease.key(), sessionLease.holderIdentity)

			select {
			case ev := <-reg.recovery.events:
				switch tc.name {
				case metricControllerPiTrigger:
					if _, ok := ev.Object.(*triggersv1.PiTrigger); !ok {
						t.Fatalf("expected PiTrigger recovery object, got %T", ev.Object)
					}
				default:
					if _, ok := ev.Object.(*triggersv1.HTTPTrigger); !ok {
						t.Fatalf("expected HTTPTrigger recovery object, got %T", ev.Object)
					}
				}
				if ev.Object.GetNamespace() != trigger.Namespace || ev.Object.GetName() != trigger.Name {
					t.Fatalf("recovery object key mismatch: %s/%s", ev.Object.GetNamespace(), ev.Object.GetName())
				}
			default:
				t.Fatal("loss must queue a recovery notification")
			}
		})
	}
}

// TestSessionRegistryStopSessionIfCurrentIgnoresStaleHandles ensures a stale
// incarnation cannot detach its replacement.
func TestSessionRegistryStopSessionIfCurrentIgnoresStaleHandles(t *testing.T) {
	reg := newTestRegistry(metricControllerPiTrigger, piTriggerRecoveryObject)
	var currentStopped, staleStopped atomic.Bool
	current := &triggerSession{stop: func() { currentStopped.Store(true) }}
	stale := &triggerSession{stop: func() { staleStopped.Store(true) }}
	reg.runningTriggers[drainTestRef] = current.stop
	reg.runningTriggerSessions[drainTestRef] = current

	reg.stopSessionIfCurrent(drainTestRef, stale)
	if currentStopped.Load() || staleStopped.Load() || !reg.hasLocalSession(drainTestRef) {
		t.Fatal("stale handle must not stop the current session")
	}
	reg.stopSessionIfCurrent(drainTestRef, current)
	if !currentStopped.Load() || reg.hasLocalSession(drainTestRef) {
		t.Fatal("current handle must stop and detach the session")
	}
}

// TestSessionRegistryShutdownStopsEverything checks stopAll/shutdown stop and
// forget every session, including entries without a cancel func.
func TestSessionRegistryShutdownStopsEverything(t *testing.T) {
	reg := newTestRegistry(metricControllerHTTPTrigger, httpTriggerRecoveryObject)
	var stopped atomic.Int32
	reg.runningTriggers["a/a"] = func() { stopped.Add(1) }
	reg.runningTriggers["b/b"] = nil
	reg.runningTriggerSessions["b/b"] = &triggerSession{stop: func() { stopped.Add(1) }}
	reg.shutdown()
	if stopped.Load() != 2 || runningCountOf(reg) != 0 {
		t.Fatalf("expected both sessions stopped and forgotten, stopped=%d running=%d", stopped.Load(), runningCountOf(reg))
	}
	// Idempotent on an empty registry; nil recovery object builder is tolerated.
	reg.shutdown()
	reg.newRecoveryObject = nil
	reg.onSessionLost(logr.Discard(), drainTestRef, &triggerSession{stop: func() {}})
}

// TestSessionRegistryShutdownStopsSessionsInParallel proves one stuck stop
// function cannot delay the others: the fast sessions must have stopped by
// the time the slow one has barely started, and shutdown must return within
// the overall stop-all budget even though one stop never returns.
func TestSessionRegistryShutdownStopsSessionsInParallel(t *testing.T) {
	reg := newTestRegistry(metricControllerHTTPTrigger, httpTriggerRecoveryObject)

	var fastStopped atomic.Int32
	fastDone := make(chan struct{})
	const fastSessions = 5
	for i := 0; i < fastSessions; i++ {
		name := strings.Repeat("a", i+1) + "/x"
		reg.runningTriggers[name] = func() {
			if fastStopped.Add(1) == fastSessions {
				close(fastDone)
			}
		}
	}
	stuckStarted := make(chan struct{})
	reg.runningTriggers["stuck/x"] = func() {
		close(stuckStarted)
		select {} // never returns
	}

	start := time.Now()
	done := make(chan struct{})
	go func() { defer close(done); reg.shutdown() }()

	// The stuck stop must have been entered and every fast stop must have
	// completed — with sequential stopping the fast stops queued behind the
	// stuck one would never run.
	select {
	case <-stuckStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("stuck stop function was never invoked — stopAll is not parallel")
	}
	select {
	case <-fastDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("fast sessions stopped = %d, want %d (stopAll must not serialize behind a stuck session)", fastStopped.Load(), fastSessions)
	}

	select {
	case <-done:
	case <-time.After(sessionStopAllTimeout + 5*time.Second):
		t.Fatal("shutdown did not return within the stop-all budget with a stuck session")
	}
	if elapsed := time.Since(start); elapsed >= sessionStopAllTimeout+5*time.Second {
		t.Fatalf("shutdown took %v, expected <= %v", elapsed, sessionStopAllTimeout)
	}
	if runningCountOf(reg) != 0 {
		t.Fatalf("registry must be empty after shutdown, running=%d", runningCountOf(reg))
	}
}

func metav1Duration(d time.Duration) metav1.Duration { return metav1.Duration{Duration: d} }

// TestSessionRecoveryNotifyRequeuesSkippedSessionStart guards the handoff
// fix: when WatchInit skips a trigger because session acquisition returned a
// requeue (e.g. the coordination Lease is held by a peer), it must re-notify
// the trigger through the recovery source so the reconcile work queue retries
// promptly instead of waiting for the next partition refresh. This test
// exercises the notify mechanism that both WatchInit loops use.
func TestSessionRecoveryNotifyRequeuesSkippedSessionStart(t *testing.T) {
	rec := newSessionRecovery()

	// notify is non-blocking and delivers the trigger identity as a generic
	// event that EnqueueRequestForObject maps back to a reconcile request.
	rec.notify(logr.Discard(), httpTriggerRecoveryObject("ops", "quiet-trigger"))

	select {
	case evt := <-rec.events:
		httpTrigger, ok := evt.Object.(*triggersv1.HTTPTrigger)
		if !ok {
			t.Fatalf("expected *HTTPTrigger, got %T", evt.Object)
		}
		if httpTrigger.Namespace != "ops" || httpTrigger.Name != "quiet-trigger" {
			t.Fatalf("unexpected trigger identity: %s/%s", httpTrigger.Namespace, httpTrigger.Name)
		}
	case <-time.After(time.Second):
		t.Fatal("recovery source did not receive the requeued trigger")
	}

	// notify must never block when the queue is full: a storm of skipped
	// starts cannot stall the partition-change listener.
	full := newSessionRecovery()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < sessionRecoveryQueueDepth+10; i++ {
			full.notify(logr.Discard(), httpTriggerRecoveryObject("ops", "t"))
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("notify blocked on a full recovery queue")
	}
	if got := len(full.events); got != sessionRecoveryQueueDepth {
		t.Fatalf("expected queue capped at %d, got %d", sessionRecoveryQueueDepth, got)
	}
}
