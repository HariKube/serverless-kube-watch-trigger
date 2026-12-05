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
	"k8s.io/apimachinery/pkg/types"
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

// --- TryAcquireCoordinationLease ---------------------------------------------

func TestTryAcquireCoordinationLeaseCreatesLease(t *testing.T) {
	t.Parallel()
	cl := newLeaseTestClient(t)

	result, err := TryAcquireCoordinationLease(bg, cl, testKey, holderA, testNow, 30*time.Second)
	if err != nil {
		t.Fatalf("TryAcquireCoordinationLease returned error: %v", err)
	}
	if !result.Acquired || result.Conflict || result.RequeueAfter != 0 || result.Holder != holderA {
		t.Fatalf("unexpected result %#v", result)
	}

	obj := getLease(t, cl)
	if obj.Spec.HolderIdentity == nil || *obj.Spec.HolderIdentity != holderA {
		t.Fatalf("expected holder %q, got %#v", holderA, obj.Spec.HolderIdentity)
	}
	if obj.Spec.LeaseDurationSeconds == nil || *obj.Spec.LeaseDurationSeconds != 30 {
		t.Fatalf("expected 30s duration, got %#v", obj.Spec.LeaseDurationSeconds)
	}
	if obj.Spec.AcquireTime == nil || obj.Spec.RenewTime == nil || !obj.Spec.RenewTime.Time.Equal(testNow) {
		t.Fatalf("expected acquire/renew time %s, got %#v/%#v", testNow, obj.Spec.AcquireTime, obj.Spec.RenewTime)
	}
}

func TestTryAcquireCoordinationLeaseRejectsEmptyHolder(t *testing.T) {
	t.Parallel()
	cl := newLeaseTestClient(t)
	if _, err := TryAcquireCoordinationLease(bg, cl, testKey, "", testNow, time.Second); err == nil {
		t.Fatal("expected error for empty holder identity")
	}
}

func TestTryAcquireCoordinationLeaseNormalizesZeroDuration(t *testing.T) {
	t.Parallel()
	cl := newLeaseTestClient(t)
	if _, err := TryAcquireCoordinationLease(bg, cl, testKey, holderA, testNow, 0); err != nil {
		t.Fatal(err)
	}
	if got := *getLease(t, cl).Spec.LeaseDurationSeconds; got != int32(DefaultLockDuration/time.Second) {
		t.Fatalf("expected default duration, got %d", got)
	}
}

func TestTryAcquireCoordinationLeaseReturnsRemainingDurationForActiveLease(t *testing.T) {
	t.Parallel()
	cl := newLeaseTestClient(t, heldLease(holderA, testNow.Add(-10*time.Second)))

	result, err := TryAcquireCoordinationLease(bg, cl, testKey, holderB, testNow, 30*time.Second)
	if err != nil {
		t.Fatalf("TryAcquireCoordinationLease returned error: %v", err)
	}
	if result.Acquired || result.Conflict {
		t.Fatalf("expected lease to stay with holder A, got %#v", result)
	}
	if result.RequeueAfter != 20*time.Second {
		t.Fatalf("expected requeue after 20s, got %s", result.RequeueAfter)
	}
	if result.Holder != holderA {
		t.Fatalf("expected foreign holder reported, got %q", result.Holder)
	}
	if got := *getLease(t, cl).Spec.HolderIdentity; got != holderA {
		t.Fatalf("lease must be untouched, holder now %q", got)
	}
}

func TestTryAcquireCoordinationLeaseSameHolderRenews(t *testing.T) {
	t.Parallel()
	existing := heldLease(holderA, testNow.Add(-10*time.Second))
	existing.Spec.AcquireTime = nil // legacy lease without acquireTime
	cl := newLeaseTestClient(t, existing)

	result, err := TryAcquireCoordinationLease(bg, cl, testKey, holderA, testNow, 45*time.Second)
	if err != nil || !result.Acquired {
		t.Fatalf("expected renew, got %#v err=%v", result, err)
	}
	obj := getLease(t, cl)
	if !obj.Spec.RenewTime.Time.Equal(testNow) {
		t.Fatalf("expected renewTime advanced to %s, got %s", testNow, obj.Spec.RenewTime.Time)
	}
	if obj.Spec.AcquireTime == nil {
		t.Fatal("expected acquireTime backfilled")
	}
	if *obj.Spec.LeaseDurationSeconds != 45 {
		t.Fatalf("expected duration updated to 45, got %d", *obj.Spec.LeaseDurationSeconds)
	}
	if obj.Spec.LeaseTransitions != nil {
		t.Fatalf("renew must not bump transitions, got %d", *obj.Spec.LeaseTransitions)
	}
}

func TestTryAcquireCoordinationLeaseTakesOverExpiredLease(t *testing.T) {
	t.Parallel()
	existing := heldLease(holderA, testNow.Add(-2*time.Minute))
	existing.Spec.LeaseTransitions = ptrInt32(4)
	cl := newLeaseTestClient(t, existing)

	result, err := TryAcquireCoordinationLease(bg, cl, testKey, holderB, testNow, 30*time.Second)
	if err != nil || !result.Acquired {
		t.Fatalf("expected takeover, got %#v err=%v", result, err)
	}
	obj := getLease(t, cl)
	if *obj.Spec.HolderIdentity != holderB {
		t.Fatalf("expected holder B, got %q", *obj.Spec.HolderIdentity)
	}
	if obj.Spec.LeaseTransitions == nil || *obj.Spec.LeaseTransitions != 5 {
		t.Fatalf("expected transitions bumped to 5, got %#v", obj.Spec.LeaseTransitions)
	}
	if !obj.Spec.AcquireTime.Time.Equal(testNow) {
		t.Fatalf("expected acquireTime reset to %s, got %s", testNow, obj.Spec.AcquireTime.Time)
	}
}

func TestTryAcquireCoordinationLeaseTakesOverUnheldLeaseWithFirstTransition(t *testing.T) {
	t.Parallel()
	cl := newLeaseTestClient(t, &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name:              testKey.Name,
			Namespace:         testKey.Namespace,
			CreationTimestamp: metav1.NewTime(testNow),
		},
		Spec: coordinationv1.LeaseSpec{LeaseDurationSeconds: ptrInt32(30)},
	})
	result, err := TryAcquireCoordinationLease(bg, cl, testKey, holderA, testNow, 30*time.Second)
	if err != nil || !result.Acquired {
		t.Fatalf("expected unheld lease to be acquirable immediately, got %#v err=%v", result, err)
	}
	if got := *getLease(t, cl).Spec.LeaseTransitions; got != 1 {
		t.Fatalf("expected first transition, got %d", got)
	}
}

func TestTryAcquireCoordinationLeaseSucceedsAfterSameHolderRelease(t *testing.T) {
	t.Parallel()
	ctx := bg
	cl := newLeaseTestClient(t)

	if result, err := TryAcquireCoordinationLease(ctx, cl, testKey, holderA, testNow, 30*time.Second); err != nil ||
		!result.Acquired {
		t.Fatalf("initial acquire: %#v err=%v", result, err)
	}
	if err := ReleaseCoordinationLease(ctx, cl, testKey, holderA); err != nil {
		t.Fatalf("ReleaseCoordinationLease returned error: %v", err)
	}
	result, err := TryAcquireCoordinationLease(ctx, cl, testKey, holderB, testNow.Add(3*time.Second), 30*time.Second)
	if err != nil || !result.Acquired {
		t.Fatalf("expected released lease to be re-acquirable by anyone, got %#v err=%v", result, err)
	}
}

func TestTryAcquireCoordinationLeaseRetriesAlreadyExistsOnCreate(t *testing.T) {
	t.Parallel()
	creates := 0
	cl := newInterceptedLeaseClient(t, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			creates++
			if creates == 1 {
				// Simulate a racing replica creating the lease: materialise it
				// as held by B and report AlreadyExists.
				_ = c.Create(ctx, heldLease(holderB, testNow))
				return apierrors.NewAlreadyExists(leaseGR, obj.GetName())
			}
			return c.Create(ctx, obj, opts...)
		},
	})
	result, err := TryAcquireCoordinationLease(bg, cl, testKey, holderA, testNow, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.Acquired || result.RequeueAfter <= 0 || result.Holder != holderB {
		t.Fatalf("expected second attempt to observe B's live lease, got %#v", result)
	}
	if creates != 1 {
		t.Fatalf("expected exactly one create attempt, got %d", creates)
	}
}

func TestTryAcquireCoordinationLeaseReturnsConflictWhenRetriesExhausted(t *testing.T) {
	t.Parallel()
	patches := 0
	cl := newInterceptedLeaseClient(t, interceptor.Funcs{
		Patch: func(
			ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption,
		) error {
			patches++
			return conflict(obj.GetName())
		},
	}, heldLease(holderA, testNow.Add(-2*time.Minute)))

	result, err := TryAcquireCoordinationLease(bg, cl, testKey, holderB, testNow, 30*time.Second)
	if err != nil {
		t.Fatalf("conflict exhaustion must not be an error, got %v", err)
	}
	if !result.Conflict || result.Acquired {
		t.Fatalf("expected Conflict result, got %#v", result)
	}
	if patches != leasePatchAttempts {
		t.Fatalf("expected %d patch attempts, got %d", leasePatchAttempts, patches)
	}
}

func TestTryAcquireCoordinationLeaseConflictOnCreateExhausts(t *testing.T) {
	t.Parallel()
	cl := newInterceptedLeaseClient(t, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			return conflict(obj.GetName())
		},
	})
	result, err := TryAcquireCoordinationLease(bg, cl, testKey, holderA, testNow, 30*time.Second)
	if err != nil || !result.Conflict {
		t.Fatalf("expected Conflict result, got %#v err=%v", result, err)
	}
}

func TestTryAcquireCoordinationLeasePatchNotFoundRecreates(t *testing.T) {
	t.Parallel()
	deleted := false
	cl := newInterceptedLeaseClient(t, interceptor.Funcs{
		Patch: func(
			ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption,
		) error {
			if !deleted {
				deleted = true
				_ = c.Delete(ctx, obj)
				return apierrors.NewNotFound(leaseGR, obj.GetName())
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
	}, heldLease(holderA, testNow.Add(-2*time.Minute)))

	result, err := TryAcquireCoordinationLease(bg, cl, testKey, holderB, testNow, 30*time.Second)
	if err != nil || !result.Acquired {
		t.Fatalf("expected lease recreated after disappearing mid-patch, got %#v err=%v", result, err)
	}
	if got := *getLease(t, cl).Spec.HolderIdentity; got != holderB {
		t.Fatalf("expected holder B, got %q", got)
	}
}

func TestTryAcquireCoordinationLeasePropagatesErrors(t *testing.T) {
	t.Parallel()
	cases := map[string]interceptor.Funcs{
		"get": {
			Get: failGet(errBoom),
		},
		"create": {
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				return errBoom
			},
		},
	}
	for name, funcs := range cases {
		t.Run(name, func(t *testing.T) {
			cl := newInterceptedLeaseClient(t, funcs)
			if _, err := TryAcquireCoordinationLease(bg, cl, testKey, holderA, testNow, time.Second); !errors.Is(err, errBoom) {
				t.Fatalf("expected errBoom, got %v", err)
			}
		})
	}
	t.Run("patch", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Patch: failPatch(errBoom),
		}, heldLease(holderA, testNow))
		if _, err := TryAcquireCoordinationLease(bg, cl, testKey, holderA, testNow, time.Second); !errors.Is(err, errBoom) {
			t.Fatalf("expected errBoom, got %v", err)
		}
	})
}

func TestTryAcquireCoordinationLeaseHonoursCancelledContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(bg)
	cancel()
	cl := newLeaseTestClient(t)
	if _, err := TryAcquireCoordinationLease(ctx, cl, testKey, holderA, testNow, time.Second); !errors.Is(
		err,
		context.Canceled,
	) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestTryAcquireCoordinationLeaseWithOptionsSetsOwnerLabelsAndAnnotations(t *testing.T) {
	t.Parallel()
	scheme := leaseTestScheme(t)
	owner := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "trigger", Namespace: testKey.Namespace, UID: types.UID("uid-1")},
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(owner).Build()
	opts := CoordinationLeaseOptions{
		Owner:       owner,
		Scheme:      scheme,
		Labels:      map[string]string{"app": "x"},
		Annotations: map[string]string{"note": "y"},
	}

	// Create path.
	res, err := TryAcquireCoordinationLeaseWithOptions(bg, cl, testKey, holderA, testNow, 30*time.Second, opts)
	if err != nil || !res.Acquired {
		t.Fatalf("acquire: %#v err=%v", res, err)
	}
	obj := getLease(t, cl)
	if len(obj.OwnerReferences) != 1 || obj.OwnerReferences[0].UID != owner.UID ||
		obj.OwnerReferences[0].Controller == nil ||
		!*obj.OwnerReferences[0].Controller {
		t.Fatalf("expected controller owner reference, got %#v", obj.OwnerReferences)
	}
	if obj.Labels["app"] != "x" || obj.Annotations["note"] != "y" {
		t.Fatalf("expected labels/annotations applied, got %#v / %#v", obj.Labels, obj.Annotations)
	}

	// Takeover path on a legacy lease without metadata gets it backfilled.
	legacy := heldLease(holderB, testNow.Add(-time.Hour))
	cl2 := fake.NewClientBuilder().WithScheme(scheme).WithObjects(owner, legacy).Build()
	res, err = TryAcquireCoordinationLeaseWithOptions(bg, cl2, testKey, holderA, testNow, 30*time.Second, opts)
	if err != nil || !res.Acquired {
		t.Fatalf("takeover: %#v err=%v", res, err)
	}
	if obj := getLease(t, cl2); len(obj.OwnerReferences) != 1 || obj.Labels["app"] != "x" {
		t.Fatalf("expected metadata backfilled on takeover, got %#v", obj.ObjectMeta)
	}
}

func TestTryAcquireCoordinationLeaseWithOptionsOwnerRequiresScheme(t *testing.T) {
	t.Parallel()
	owner := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "trigger", Namespace: testKey.Namespace}}
	cl := newLeaseTestClient(t)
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
		t.Fatal("expected error when Owner is set without Scheme")
	}
	// Owner in a different namespace is rejected by SetControllerReference.
	foreign := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "trigger", Namespace: "other"}}
	_, err = TryAcquireCoordinationLeaseWithOptions(
		bg,
		cl,
		testKey,
		holderA,
		testNow,
		time.Second,
		CoordinationLeaseOptions{Owner: foreign, Scheme: leaseTestScheme(t)},
	)
	if err == nil {
		t.Fatal("expected error for cross-namespace owner")
	}
}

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

// --- DeleteCoordinationLease -------------------------------------------------

func TestDeleteCoordinationLeaseRemovesOwnOrFreeLease(t *testing.T) {
	t.Parallel()
	for name, obj := range map[string]*coordinationv1.Lease{
		"own":     heldLease(holderA, testNow),
		"expired": heldLease(holderB, testNow.Add(-time.Hour)),
		"unheld": {
			ObjectMeta: metav1.ObjectMeta{Name: testKey.Name, Namespace: testKey.Namespace},
			Spec:       coordinationv1.LeaseSpec{LeaseDurationSeconds: ptrInt32(30)},
		},
	} {
		t.Run(name, func(t *testing.T) {
			cl := newLeaseTestClient(t, obj)
			if err := DeleteCoordinationLease(bg, cl, testKey, holderA, testNow); err != nil {
				t.Fatal(err)
			}
			if err := cl.Get(bg, testKey, &coordinationv1.Lease{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected lease deleted, got %v", err)
			}
		})
	}
}

func TestDeleteCoordinationLeaseKeepsLiveForeignLease(t *testing.T) {
	t.Parallel()
	cl := newLeaseTestClient(t, heldLease(holderB, testNow))
	if err := DeleteCoordinationLease(bg, cl, testKey, holderA, testNow); err != nil {
		t.Fatal(err)
	}
	if got := *getLease(t, cl).Spec.HolderIdentity; got != holderB {
		t.Fatalf("live foreign lease must survive, holder now %q", got)
	}
}

func TestDeleteCoordinationLeaseMissingIsNoop(t *testing.T) {
	t.Parallel()
	if err := DeleteCoordinationLease(bg, newLeaseTestClient(t), testKey, holderA, testNow); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteCoordinationLeaseRetriesAndErrorPaths(t *testing.T) {
	t.Parallel()
	t.Run("transient conflict", func(t *testing.T) {
		deletes := 0
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				deletes++
				if deletes == 1 {
					return conflict(obj.GetName())
				}
				return c.Delete(ctx, obj, opts...)
			},
		}, heldLease(holderA, testNow))
		if err := DeleteCoordinationLease(bg, cl, testKey, holderA, testNow); err != nil {
			t.Fatal(err)
		}
		if deletes != 2 {
			t.Fatalf("expected 2 delete attempts, got %d", deletes)
		}
	})
	t.Run("exhausted", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				return conflict(obj.GetName())
			},
		}, heldLease(holderA, testNow))
		if err := DeleteCoordinationLease(bg, cl, testKey, holderA, testNow); !errors.Is(
			err,
			ErrRetriesExhausted,
		) {
			t.Fatalf("expected ErrRetriesExhausted, got %v", err)
		}
	})
	t.Run("delete not found", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				return apierrors.NewNotFound(leaseGR, obj.GetName())
			},
		}, heldLease(holderA, testNow))
		if err := DeleteCoordinationLease(bg, cl, testKey, holderA, testNow); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("delete error", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				return errBoom
			},
		}, heldLease(holderA, testNow))
		if err := DeleteCoordinationLease(bg, cl, testKey, holderA, testNow); !errors.Is(err, errBoom) {
			t.Fatalf("expected errBoom, got %v", err)
		}
	})
	t.Run("get error", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Get: failGet(errBoom),
		})
		if err := DeleteCoordinationLease(bg, cl, testKey, holderA, testNow); !errors.Is(err, errBoom) {
			t.Fatalf("expected errBoom, got %v", err)
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(bg)
		cancel()
		if err := DeleteCoordinationLease(ctx, newLeaseTestClient(t), testKey, holderA, testNow); !errors.Is(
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
