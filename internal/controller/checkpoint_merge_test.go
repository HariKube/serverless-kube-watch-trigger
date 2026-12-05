package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlclientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
)

// Checkpoint merge semantics (per-stream monotonicity), terminal mailbox
// rejection surfacing, and watched-object identity consistency between the
// enqueue and drain-hint paths.

func TestMergeCheckpointsIsMonotonicPerStream(t *testing.T) {
	stored := map[string]string{"a": "100", "b": "50", "gone": "7"}
	desired := map[string]string{"a": "90", "b": "60", "c": "5"}
	got := mergeCheckpoints(stored, desired)
	want := map[string]string{"a": "100", "b": "60", "c": "5"}
	if len(got) != len(want) {
		t.Fatalf("merge = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("merge[%q] = %q, want %q (full %v)", k, got[k], v, got)
		}
	}
	// Natural ordering, not lexical: "9" < "10".
	if m := mergeCheckpoints(map[string]string{"a": "10"}, map[string]string{"a": "9"}); m["a"] != "10" {
		t.Fatalf("expected natural ordering to keep 10, got %q", m["a"])
	}
	if m := mergeCheckpoints(nil, map[string]string{"a": "1"}); m["a"] != "1" {
		t.Fatalf("nil stored must accept desired, got %v", m)
	}
}

func TestEnqueueWithBackpressureSurfacesTerminalRejections(t *testing.T) {
	scheme := dispatchPiJobScheme(t)
	trigger := newDurableHTTPTrigger()

	cases := map[string]error{
		"too large": apierrors.NewRequestEntityTooLargeError("etcd limit"),
		"invalid":   apierrors.NewInvalid(schema.GroupKind{Kind: "ConfigMap"}, "x", nil),
		"bad req":   apierrors.NewBadRequest("nope"),
	}
	for name, rejection := range cases {
		t.Run(name, func(t *testing.T) {
			cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).WithInterceptorFuncs(interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					if _, ok := obj.(*corev1.ConfigMap); ok {
						return rejection
					}
					return c.Create(ctx, obj, opts...)
				},
			}).Build()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := enqueueWithBackpressure(ctx, logr.Discard(), cl, trigger, httpMailboxEntry("big", "1"))
			if !errors.Is(err, errMailboxEntryRejected) {
				t.Fatalf("expected errMailboxEntryRejected, got %v", err)
			}
			if ctx.Err() != nil {
				t.Fatalf("terminal rejection must return immediately, not after the context deadline")
			}
		})
	}

	t.Run("transient errors keep retrying until the write lands", func(t *testing.T) {
		attempts := 0
		cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if _, ok := obj.(*corev1.ConfigMap); ok {
					attempts++
					if attempts < 3 {
						return apierrors.NewServiceUnavailable("etcd leader change")
					}
				}
				return c.Create(ctx, obj, opts...)
			},
		}).Build()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := enqueueWithBackpressure(ctx, logr.Discard(), cl, trigger, httpMailboxEntry("ok", "1")); err != nil {
			t.Fatalf("expected eventual success, got %v", err)
		}
		if attempts != 3 {
			t.Fatalf("expected 3 attempts, got %d", attempts)
		}
	})

	t.Run("rejection is reported as a Warning event", func(t *testing.T) {
		rec := record.NewFakeRecorder(4)
		reportRejectedMailboxEntry(logr.Discard(), rec, trigger, httpDrainTestRef, httpMailboxEntry("big", "1"),
			apierrors.NewRequestEntityTooLargeError("etcd limit"))
		select {
		case ev := <-rec.Events:
			if !strings.Contains(ev, triggerEventReasonMailboxRejected) || !strings.Contains(ev, "default/big") {
				t.Fatalf("unexpected event %q", ev)
			}
		default:
			t.Fatal("expected a Warning event")
		}
		reportRejectedMailboxEntry(logr.Discard(), nil, trigger, httpDrainTestRef, httpMailboxEntry("big", "1"), errors.New("x")) // nil recorder is safe
	})
}

func TestHTTPPreflightLeavesLiveSessionAloneAfterRuntimeError(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDurableHTTPTrigger()
	trigger.Generation = 2
	trigger.Status.Phase = triggersv1.TriggerPhaseError
	trigger.Status.LastGeneration = 2
	trigger.Status.ErrorReason = "retry failed: status code is 500"
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).WithStatusSubresource(trigger).Build()

	r := &HTTPTriggerReconciler{Client: cl, Scheme: scheme}
	r.init()
	r.ensureSessionRegistry("httptrigger", httpTriggerRecoveryObject)

	// No local session: the Error phase is a dead session → recovery restart
	// must fall through to createTrigger.
	if done, err := r.preflightReconcile(ctx, logr.Discard(), httpDrainTestRef, trigger); err != nil || done {
		t.Fatalf("expected fall-through without a local session, got done=%v err=%v", done, err)
	}

	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()
	sessionLease := newTriggerSessionLease("httptrigger", trigger, httpDrainTestRef, 30*time.Second)
	r.startSession(sessionCtx, cl, logr.Discard(), httpDrainTestRef, sessionLease, sessionCancel)
	defer r.stopRunningTrigger(httpDrainTestRef)

	// Live session that latched a runtime error: it is still retrying; the
	// reconcile must not tear it down and replay the event.
	done, err := r.preflightReconcile(ctx, logr.Discard(), httpDrainTestRef, trigger)
	if err != nil || !done {
		t.Fatalf("expected settled reconcile with a live session, got done=%v err=%v", done, err)
	}
	if !r.hasLocalSession(httpDrainTestRef) {
		t.Fatal("live session must survive the reconcile")
	}

	// A spec change (new generation) still rebuilds the session.
	trigger.Generation = 3
	if done, err := r.preflightReconcile(ctx, logr.Discard(), httpDrainTestRef, trigger); err != nil || done {
		t.Fatalf("expected fall-through on a new generation, got done=%v err=%v", done, err)
	}
}

func TestWatchedObjectIdentityMatchesBetweenEnqueueAndHint(t *testing.T) {
	trigger := newDurableHTTPTrigger()
	clusterScoped := map[string]interface{}{
		"metadata": map[string]interface{}{"name": "node-a"},
	}
	ns, name := watchedObjectIdentity(trigger, clusterScoped)
	entry := piTriggerMailboxEntry{EventType: "ADDED", ResourceVersion: "1", Object: clusterScoped}
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).Build()
	if err := enqueueMailboxEvent(context.Background(), cl, trigger, entry); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	// The hint key the reader passes to the workers must address the mailbox
	// the enqueue wrote, otherwise the event waits for the periodic scan.
	if _, found, err := peekMailboxHead(context.Background(), cl, trigger, ns, name); err != nil || !found {
		t.Fatalf("hint key (%s/%s) does not address the written mailbox: found=%v err=%v", ns, name, found, err)
	}
	if ns != trigger.Namespace {
		t.Fatalf("cluster-scoped objects must be keyed under the trigger namespace, got %q", ns)
	}
}

// TestRestartCheckpointsForGenerationGuard covers the epoch boundary for
// checkpoint reuse across a restart. Persisted checkpoints are only valid for
// the exact trigger generation that wrote them; a spec change (or a watcher
// source change, which also bumps the generation) must discard them so a new
// session cannot resume from a stale position on a different source.
func TestRestartCheckpointsForGenerationGuard(t *testing.T) {
	status := map[string]string{"default": "1000", "ops": "2000"}

	// Same generation -> trusted, returned as an independent copy.
	got := restartCheckpointsFor(status, 3, 3)
	if len(got) != 2 || got["default"] != "1000" || got["ops"] != "2000" {
		t.Fatalf("same generation: expected both checkpoints, got %#v", got)
	}
	got["default"] = "mutated"
	if status["default"] != "1000" {
		t.Fatal("restartCheckpointsFor must return a copy, not alias status")
	}

	// Generation advanced -> checkpoints discarded (source may have changed).
	if got := restartCheckpointsFor(status, 3, 4); got != nil {
		t.Fatalf("generation bump: expected nil, got %#v", got)
	}

	// Generation moved backwards (stale status) -> discarded.
	if got := restartCheckpointsFor(status, 4, 3); got != nil {
		t.Fatalf("generation regression: expected nil, got %#v", got)
	}

	// Empty status -> nil regardless of generation match.
	if got := restartCheckpointsFor(map[string]string{}, 5, 5); got != nil {
		t.Fatalf("empty status: expected nil, got %#v", got)
	}
}
