package lease

import (
	"context"
	"errors"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

var (
	leaseGR  = schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}
	testKey  = client.ObjectKey{Namespace: "default", Name: "session"}
	testNow  = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	holderA  = "pod-a/httptrigger/abc"
	holderB  = "pod-b/httptrigger/abc"
	errBoom  = errors.New("boom")
	conflict = func(name string) error { return apierrors.NewConflict(leaseGR, name, errors.New("conflict")) }
)

func leaseTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme returned error: %v", err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme returned error: %v", err)
	}
	return scheme
}

func newLeaseTestClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	return fake.NewClientBuilder().WithScheme(leaseTestScheme(t)).WithObjects(objs...).Build()
}

func newInterceptedLeaseClient(t *testing.T, funcs interceptor.Funcs, objs ...client.Object) client.Client {
	t.Helper()
	return fake.NewClientBuilder().
		WithScheme(leaseTestScheme(t)).
		WithObjects(objs...).
		WithInterceptorFuncs(funcs).
		Build()
}

// bg is a shorthand for a background context in table-heavy tests.
var bg = context.Background()

type (
	getFn = func(
		ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption,
	) error
	patchFn = func(
		ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption,
	) error
)

// failGet returns a Get interceptor that always fails with err.
func failGet(err error) getFn {
	return func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
		return err
	}
}

// failPatch returns a Patch interceptor that always fails with err.
func failPatch(err error) patchFn {
	return func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
		return err
	}
}

func heldLease(holder string, renewedAt time.Time) *coordinationv1.Lease {
	const seconds int32 = 30
	return &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: testKey.Name, Namespace: testKey.Namespace},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity:       &holder,
			LeaseDurationSeconds: ptrInt32(seconds),
			AcquireTime:          microTime(renewedAt),
			RenewTime:            microTime(renewedAt),
		},
	}
}

func getLease(t *testing.T, cl client.Client) *coordinationv1.Lease {
	t.Helper()
	obj := &coordinationv1.Lease{}
	if err := cl.Get(bg, testKey, obj); err != nil {
		t.Fatalf("Get lease: %v", err)
	}
	return obj
}

func ptrInt32(v int32) *int32 { return &v }

// --- RenewCoordinationLease --------------------------------------------------

func TestRenewCoordinationLeaseExtendsOwnLease(t *testing.T) {
	t.Parallel()
	existing := heldLease(holderA, testNow.Add(-10*time.Second))
	existing.Spec.AcquireTime = nil
	cl := newLeaseTestClient(t, existing)

	renewed, err := RenewCoordinationLease(bg, cl, testKey, holderA, testNow, 60*time.Second)
	if err != nil || !renewed {
		t.Fatalf("expected renew, got renewed=%v err=%v", renewed, err)
	}
	obj := getLease(t, cl)
	if !obj.Spec.RenewTime.Time.Equal(testNow) || *obj.Spec.LeaseDurationSeconds != 60 || obj.Spec.AcquireTime == nil {
		t.Fatalf("unexpected spec after renew: %#v", obj.Spec)
	}
}

func TestRenewCoordinationLeaseReturnsFalseForDifferentHolder(t *testing.T) {
	t.Parallel()
	cl := newLeaseTestClient(t, heldLease(holderB, testNow))
	renewed, err := RenewCoordinationLease(bg, cl, testKey, holderA, testNow, 30*time.Second)
	if err != nil || renewed {
		t.Fatalf("expected renewed=false for foreign holder, got %v err=%v", renewed, err)
	}
}

func TestRenewCoordinationLeaseReturnsFalseWhenMissing(t *testing.T) {
	t.Parallel()
	cl := newLeaseTestClient(t)
	renewed, err := RenewCoordinationLease(bg, cl, testKey, holderA, testNow, 30*time.Second)
	if err != nil || renewed {
		t.Fatalf("expected renewed=false for missing lease, got %v err=%v", renewed, err)
	}
}

func TestRenewCoordinationLeaseRetriesConflictsThenExhausts(t *testing.T) {
	t.Parallel()
	patches := 0
	cl := newInterceptedLeaseClient(t, interceptor.Funcs{
		Patch: func(
			ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption,
		) error {
			patches++
			if patches < 3 {
				return conflict(obj.GetName())
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
	}, heldLease(holderA, testNow))
	if renewed, err := RenewCoordinationLease(bg, cl, testKey, holderA, testNow, 30*time.Second); err != nil || !renewed {
		t.Fatalf("expected renew after transient conflicts, got %v err=%v", renewed, err)
	}

	always := newInterceptedLeaseClient(t, interceptor.Funcs{
		Patch: func(
			ctx context.Context, c client.WithWatch, obj client.Object, _ client.Patch, _ ...client.PatchOption,
		) error {
			return conflict(obj.GetName())
		},
	}, heldLease(holderA, testNow))
	renewed, err := RenewCoordinationLease(bg, always, testKey, holderA, testNow, 30*time.Second)
	if renewed || !errors.Is(err, ErrRetriesExhausted) {
		t.Fatalf("expected ErrRetriesExhausted, got renewed=%v err=%v", renewed, err)
	}
}

func TestRenewCoordinationLeaseErrorPaths(t *testing.T) {
	t.Parallel()
	t.Run("get error", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Get: failGet(errBoom),
		})
		if _, err := RenewCoordinationLease(bg, cl, testKey, holderA, testNow, time.Second); !errors.Is(err, errBoom) {
			t.Fatalf("expected errBoom, got %v", err)
		}
	})
	t.Run("patch not found", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Patch: func(
				_ context.Context, _ client.WithWatch, obj client.Object, _ client.Patch, _ ...client.PatchOption,
			) error {
				return apierrors.NewNotFound(leaseGR, obj.GetName())
			},
		}, heldLease(holderA, testNow))
		if renewed, err := RenewCoordinationLease(bg, cl, testKey, holderA, testNow, time.Second); err != nil || renewed {
			t.Fatalf("expected lost lease (false,nil), got %v err=%v", renewed, err)
		}
	})
	t.Run("patch error", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Patch: failPatch(errBoom),
		}, heldLease(holderA, testNow))
		if _, err := RenewCoordinationLease(bg, cl, testKey, holderA, testNow, time.Second); !errors.Is(err, errBoom) {
			t.Fatalf("expected errBoom, got %v", err)
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(bg)
		cancel()
		if _, err := RenewCoordinationLease(ctx, newLeaseTestClient(t), testKey, holderA, testNow, time.Second); !errors.Is(
			err,
			context.Canceled,
		) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})
}

// --- ReleaseCoordinationLease ------------------------------------------------

func TestReleaseCoordinationLeaseClearsHolderForCurrentOwner(t *testing.T) {
	t.Parallel()
	cl := newLeaseTestClient(t, heldLease(holderA, testNow))
	if err := ReleaseCoordinationLease(bg, cl, testKey, holderA); err != nil {
		t.Fatalf("ReleaseCoordinationLease returned error: %v", err)
	}
	obj := getLease(t, cl)
	if obj.Spec.HolderIdentity != nil || obj.Spec.AcquireTime != nil || obj.Spec.RenewTime != nil {
		t.Fatalf("expected holder/acquire/renew cleared, got %#v", obj.Spec)
	}
	if CoordinationLeaseRemaining(obj, testNow) != 0 {
		t.Fatal("released lease must report zero remaining")
	}
}

func TestReleaseCoordinationLeaseNeverStealsForeignLease(t *testing.T) {
	t.Parallel()
	cl := newLeaseTestClient(t, heldLease(holderB, testNow))
	if err := ReleaseCoordinationLease(bg, cl, testKey, holderA); err != nil {
		t.Fatal(err)
	}
	if got := *getLease(t, cl).Spec.HolderIdentity; got != holderB {
		t.Fatalf("foreign lease must be untouched, holder now %q", got)
	}
}

func TestReleaseCoordinationLeaseMissingIsNoop(t *testing.T) {
	t.Parallel()
	if err := ReleaseCoordinationLease(bg, newLeaseTestClient(t), testKey, holderA); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseCoordinationLeaseRetriesAndErrorPaths(t *testing.T) {
	t.Parallel()
	t.Run("transient conflict", func(t *testing.T) {
		patches := 0
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Patch: func(
				ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption,
			) error {
				patches++
				if patches == 1 {
					return conflict(obj.GetName())
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
		}, heldLease(holderA, testNow))
		if err := ReleaseCoordinationLease(bg, cl, testKey, holderA); err != nil {
			t.Fatal(err)
		}
		if getLease(t, cl).Spec.HolderIdentity != nil {
			t.Fatal("expected release after retry")
		}
	})
	t.Run("exhausted", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Patch: func(
				ctx context.Context, c client.WithWatch, obj client.Object, _ client.Patch, _ ...client.PatchOption,
			) error {
				return conflict(obj.GetName())
			},
		}, heldLease(holderA, testNow))
		if err := ReleaseCoordinationLease(bg, cl, testKey, holderA); !errors.Is(
			err,
			ErrRetriesExhausted,
		) {
			t.Fatalf("expected ErrRetriesExhausted, got %v", err)
		}
	})
	t.Run("patch not found", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Patch: func(
				_ context.Context, _ client.WithWatch, obj client.Object, _ client.Patch, _ ...client.PatchOption,
			) error {
				return apierrors.NewNotFound(leaseGR, obj.GetName())
			},
		}, heldLease(holderA, testNow))
		if err := ReleaseCoordinationLease(bg, cl, testKey, holderA); err != nil {
			t.Fatalf("not found during release must be nil, got %v", err)
		}
	})
	t.Run("patch error", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Patch: failPatch(errBoom),
		}, heldLease(holderA, testNow))
		if err := ReleaseCoordinationLease(bg, cl, testKey, holderA); !errors.Is(err, errBoom) {
			t.Fatalf("expected errBoom, got %v", err)
		}
	})
	t.Run("get error", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Get: failGet(errBoom),
		})
		if err := ReleaseCoordinationLease(bg, cl, testKey, holderA); !errors.Is(err, errBoom) {
			t.Fatalf("expected errBoom, got %v", err)
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(bg)
		cancel()
		if err := ReleaseCoordinationLease(ctx, newLeaseTestClient(t), testKey, holderA); !errors.Is(
			err,
			context.Canceled,
		) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})
}

// --- CoordinationLeaseRemaining / OwnerLeaseExpired --------------------------

func TestCoordinationLeaseRemaining(t *testing.T) {
	t.Parallel()
	empty := ""
	cases := map[string]struct {
		lease *coordinationv1.Lease
		want  time.Duration
	}{
		"nil": {nil, 0},
		"no holder": {
			&coordinationv1.Lease{
				Spec: coordinationv1.LeaseSpec{LeaseDurationSeconds: ptrInt32(30), RenewTime: microTime(testNow)},
			},
			0,
		},
		"empty holder": {
			&coordinationv1.Lease{
				Spec: coordinationv1.LeaseSpec{
					HolderIdentity:       &empty,
					LeaseDurationSeconds: ptrInt32(30),
					RenewTime:            microTime(testNow),
				},
			},
			0,
		},
		"nil duration": {
			&coordinationv1.Lease{
				Spec: coordinationv1.LeaseSpec{HolderIdentity: &holderA, RenewTime: microTime(testNow)},
			},
			0,
		},
		"zero duration": {
			&coordinationv1.Lease{
				Spec: coordinationv1.LeaseSpec{
					HolderIdentity:       &holderA,
					LeaseDurationSeconds: ptrInt32(0),
					RenewTime:            microTime(testNow),
				},
			},
			0,
		},
		"no timestamps": {
			&coordinationv1.Lease{
				Spec: coordinationv1.LeaseSpec{HolderIdentity: &holderA, LeaseDurationSeconds: ptrInt32(30)},
			},
			0,
		},
		"renew time": {heldLease(holderA, testNow.Add(-10*time.Second)), 20 * time.Second},
		"acquire only": {func() *coordinationv1.Lease {
			l := heldLease(holderA, testNow.Add(-5*time.Second))
			l.Spec.RenewTime = nil
			return l
		}(), 25 * time.Second},
		"exactly expired": {heldLease(holderA, testNow.Add(-30*time.Second)), 0},
		"long expired":    {heldLease(holderA, testNow.Add(-time.Hour)), 0},
	}
	for name, tc := range cases {
		if got := CoordinationLeaseRemaining(tc.lease, testNow); got != tc.want {
			t.Errorf("%s: expected %s, got %s", name, tc.want, got)
		}
	}
}

func TestOwnerLeaseExpired(t *testing.T) {
	t.Parallel()
	created := func(at time.Time, seconds int32) *coordinationv1.Lease {
		return &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{CreationTimestamp: metav1.NewTime(at)},
			Spec:       coordinationv1.LeaseSpec{LeaseDurationSeconds: ptrInt32(seconds)},
		}
	}
	cases := map[string]struct {
		lease *coordinationv1.Lease
		want  bool
	}{
		"nil":           {nil, false},
		"nil duration":  {&coordinationv1.Lease{}, false},
		"zero duration": {created(testNow.Add(-time.Hour), 0), false},
		"no timestamps at all": {
			&coordinationv1.Lease{Spec: coordinationv1.LeaseSpec{LeaseDurationSeconds: ptrInt32(30)}},
			false,
		},
		"renewed recently": {heldLease(holderA, testNow.Add(-10*time.Second)), false},
		"renewed long ago": {heldLease(holderA, testNow.Add(-time.Hour)), true},
		"acquire only alive": {func() *coordinationv1.Lease {
			l := heldLease(holderA, testNow.Add(-10*time.Second))
			l.Spec.RenewTime = nil
			return l
		}(), false},
		"creation fallback alive":   {created(testNow.Add(-10*time.Second), 30), false},
		"creation fallback expired": {created(testNow.Add(-31*time.Second), 30), true},
		"exactly at expiry":         {created(testNow.Add(-30*time.Second), 30), true},
	}
	for name, tc := range cases {
		if got := OwnerLeaseExpired(tc.lease, testNow); got != tc.want {
			t.Errorf("%s: expected %v, got %v", name, tc.want, got)
		}
	}
}

// --- helpers -----------------------------------------------------------------

func TestDurationSeconds(t *testing.T) {
	t.Parallel()
	cases := map[time.Duration]int32{
		0:                       int32(DefaultLockDuration / time.Second),
		-time.Second:            int32(DefaultLockDuration / time.Second),
		time.Second:             1,
		1500 * time.Millisecond: 2,
		30 * time.Second:        30,
		30*time.Second + 1:      31,
	}
	for in, want := range cases {
		if got := durationSeconds(in); got != want {
			t.Errorf("durationSeconds(%s): expected %d, got %d", in, want, got)
		}
	}
}

func TestOperationAndReleaseContextsAreBounded(t *testing.T) {
	t.Parallel()
	opCtx, cancel := OperationContext(bg)
	defer cancel()
	if dl, ok := opCtx.Deadline(); !ok || time.Until(dl) > DefaultOperationTimeout {
		t.Fatalf("expected deadline within %s, got %v ok=%v", DefaultOperationTimeout, dl, ok)
	}
	parent, parentCancel := context.WithCancel(bg)
	parentCancel()
	relCtx, relCancel := ReleaseContext()
	defer relCancel()
	if relCtx.Err() != nil {
		t.Fatal("release context must not inherit a cancelled parent")
	}
	if dl, ok := relCtx.Deadline(); !ok || time.Until(dl) > DefaultReleaseTimeout {
		t.Fatalf("expected release deadline within %s, got %v ok=%v", DefaultReleaseTimeout, dl, ok)
	}
	_ = parent
}

func TestBackoffSkipsLastAttemptAndHonoursContext(t *testing.T) {
	t.Parallel()
	start := time.Now()
	backoff(bg, leasePatchAttempts-1)
	if time.Since(start) >= leasePatchRetryDelay {
		t.Fatal("backoff must not sleep after the final attempt")
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	start = time.Now()
	backoff(ctx, 0)
	if time.Since(start) >= leasePatchRetryDelay {
		t.Fatal("backoff must return immediately on cancelled context")
	}
}

func TestTryAcquireCoordinationLeaseWithOptionsOwnerErrorOnTakeover(t *testing.T) {
	t.Parallel()
	owner := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "trigger", Namespace: testKey.Namespace}}
	cl := newLeaseTestClient(t, heldLease(holderB, testNow.Add(-time.Hour)))
	_, err := TryAcquireCoordinationLeaseWithOptions(
		bg,
		cl,
		testKey,
		holderA,
		testNow,
		time.Second,
		CoordinationLeaseOptions{Owner: owner},
	)
	if err == nil {
		t.Fatal("expected owner-without-scheme error on takeover path")
	}
	if got := *getLease(t, cl).Spec.HolderIdentity; got != holderB {
		t.Fatalf("lease must be untouched on option error, holder now %q", got)
	}
}
