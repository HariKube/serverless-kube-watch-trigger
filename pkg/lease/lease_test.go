package lease

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

type conflictPatchClient struct {
	client.Client
}

func (c conflictPatchClient) Patch(
	_ context.Context,
	obj client.Object,
	_ client.Patch,
	_ ...client.PatchOption,
) error {
	groupResource := schema.GroupResource{
		Group:    "",
		Resource: "configmaps",
	}

	return apierrors.NewConflict(
		groupResource,
		obj.GetName(),
		errors.New("conflict"),
	)
}

func TestResolveDurationPrefersOverride(t *testing.T) {
	t.Parallel()

	resolved := ResolveDuration(5*time.Second, 30*time.Second)
	if resolved != 5*time.Second {
		t.Fatalf("expected override duration to win, got %s", resolved)
	}
}

func TestResolveDurationFallsBackToDefault(t *testing.T) {
	t.Parallel()

	resolved := ResolveDuration(0, 0)
	if resolved != DefaultLockDuration {
		t.Fatalf("expected default lock duration, got %s", resolved)
	}
}

func TestTryAcquireLeaseAcquiresAndWritesAnnotation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "default"}}
	cl := fake.NewClientBuilder().WithObjects(cm).Build()

	result, err := TryAcquireLease(ctx, cl, cm, now, 30*time.Second)
	if err != nil {
		t.Fatalf("TryAcquireLease returned error: %v", err)
	}
	if !result.Acquired {
		t.Fatalf("expected lease to be acquired, got %#v", result)
	}
	if result.RequeueAfter != 0 {
		t.Fatalf("expected no requeue, got %s", result.RequeueAfter)
	}
	if result.Conflict {
		t.Fatalf("expected no conflict, got %#v", result)
	}

	updated := &corev1.ConfigMap{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(cm), updated); err != nil {
		t.Fatalf("Get returned error: %v", err)
	}
	if got := updated.Annotations[AnnotationKey]; got != now.Format(tokenLayout) {
		t.Fatalf("expected annotation %q, got %q", now.Format(tokenLayout), got)
	}
	if result.Token != now.Format(tokenLayout) {
		t.Fatalf("expected token to equal the written annotation, got %q", result.Token)
	}
}

func TestTryAcquireLeaseReturnsRemainingDurationForActiveLease(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 20, 0, time.UTC)
	lockedAt := now.Add(-10 * time.Second)
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name:      "test",
		Namespace: "default",
		Annotations: map[string]string{
			AnnotationKey: lockedAt.Format(time.RFC3339),
		},
	}}
	cl := fake.NewClientBuilder().WithObjects(cm).Build()

	result, err := TryAcquireLease(ctx, cl, cm, now, 30*time.Second)
	if err != nil {
		t.Fatalf("TryAcquireLease returned error: %v", err)
	}
	if result.Acquired {
		t.Fatalf("expected lease acquisition to be skipped, got %#v", result)
	}
	if result.Conflict {
		t.Fatalf("expected no conflict, got %#v", result)
	}
	if result.RequeueAfter != 20*time.Second {
		t.Fatalf("expected requeue after 20s, got %s", result.RequeueAfter)
	}
}

func TestActiveLeaseRemainingReturnsZeroWhenExpired(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 1, 2, 3, 4, 20, 0, time.UTC)
	lockedAt := now.Add(-10 * time.Second)
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Annotations: map[string]string{
			AnnotationKey: lockedAt.Format(time.RFC3339),
		},
	}}

	if got := ActiveLeaseRemaining(cm, now, 5*time.Second); got != 0 {
		t.Fatalf("expected expired lease to report zero remaining duration, got %s", got)
	}
}

func TestTryAcquireLeaseReportsConflict(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "default"}}
	baseClient := fake.NewClientBuilder().WithObjects(cm).Build()
	cl := conflictPatchClient{Client: baseClient}

	result, err := TryAcquireLease(ctx, cl, cm, now, 30*time.Second)
	if err != nil {
		t.Fatalf("TryAcquireLease returned error: %v", err)
	}
	if result.Acquired {
		t.Fatalf("expected lease acquisition to fail, got %#v", result)
	}
	if !result.Conflict {
		t.Fatalf("expected conflict result, got %#v", result)
	}
	if result.RequeueAfter != 0 {
		t.Fatalf("expected no explicit requeue duration, got %s", result.RequeueAfter)
	}
}

func TestReleaseLeaseRemovesAnnotation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name:      "test",
		Namespace: "default",
		Annotations: map[string]string{
			AnnotationKey:                        time.Now().UTC().Format(time.RFC3339),
			"triggers.harikube.info/other-state": "kept",
		},
	}}
	cl := fake.NewClientBuilder().WithObjects(cm).Build()

	if err := ReleaseLease(ctx, cl, cm, cm.Annotations[AnnotationKey]); err != nil {
		t.Fatalf("ReleaseLease returned error: %v", err)
	}

	updated := &corev1.ConfigMap{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(cm), updated); err != nil {
		t.Fatalf("Get returned error: %v", err)
	}
	if _, ok := updated.Annotations[AnnotationKey]; ok {
		t.Fatalf("expected lock annotation to be removed, got %#v", updated.Annotations)
	}
	if got := updated.Annotations["triggers.harikube.info/other-state"]; got != "kept" {
		t.Fatalf("expected unrelated annotation to remain, got %#v", updated.Annotations)
	}
}

// transientConflictClient conflicts the first failures patches and then
// delegates, standing in for the optimistic-lock collisions a reconcile causes
// when the annotation patch races with its own status write.
type transientConflictClient struct {
	client.Client
	failures int
	calls    int
}

func (c *transientConflictClient) Patch(
	ctx context.Context,
	obj client.Object,
	patch client.Patch,
	opts ...client.PatchOption,
) error {
	c.calls++
	if c.calls <= c.failures {
		return apierrors.NewConflict(
			schema.GroupResource{Group: "", Resource: "configmaps"},
			obj.GetName(),
			errors.New("conflict"),
		)
	}

	return c.Client.Patch(ctx, obj, patch, opts...)
}

func TestReleaseLeaseRetriesTransientConflicts(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name:      "test",
		Namespace: "default",
		Annotations: map[string]string{
			AnnotationKey: time.Now().UTC().Format(time.RFC3339),
		},
	}}
	cl := &transientConflictClient{Client: fake.NewClientBuilder().WithObjects(cm).Build(), failures: 2}

	if err := ReleaseLease(ctx, cl, cm, cm.Annotations[AnnotationKey]); err != nil {
		t.Fatalf("ReleaseLease returned error: %v", err)
	}
	if cl.calls != 3 {
		t.Fatalf("expected 3 patch attempts, got %d", cl.calls)
	}

	updated := &corev1.ConfigMap{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(cm), updated); err != nil {
		t.Fatalf("Get returned error: %v", err)
	}
	if _, ok := updated.Annotations[AnnotationKey]; ok {
		t.Fatalf("expected lock annotation to be removed, got %#v", updated.Annotations)
	}
}

func TestTryAcquireLeaseRetriesTransientConflicts(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "default"}}
	cl := &transientConflictClient{Client: fake.NewClientBuilder().WithObjects(cm).Build(), failures: 2}

	result, err := TryAcquireLease(ctx, cl, cm, now, 30*time.Second)
	if err != nil {
		t.Fatalf("TryAcquireLease returned error: %v", err)
	}
	if !result.Acquired {
		t.Fatalf("expected the lease to be acquired after retrying, got %#v", result)
	}
	if cl.calls != 3 {
		t.Fatalf("expected 3 patch attempts, got %d", cl.calls)
	}
}

// --- additional coverage for annotation leases -------------------------------

func annotationLeaseCM(annotations map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name: "cm", Namespace: "default", Annotations: annotations,
	}}
}

func TestConflictRetryDelayIsJitteredWithinBounds(t *testing.T) {
	t.Parallel()
	for i := 0; i < 50; i++ {
		d := ConflictRetryDelay()
		if d < time.Second || d >= 2*time.Second {
			t.Fatalf("ConflictRetryDelay out of [1s,2s): %s", d)
		}
	}
}

func TestActiveLeaseRemainingEdgeCases(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := map[string]struct {
		annotations map[string]string
		want        time.Duration
	}{
		"missing":     {nil, 0},
		"unparseable": {map[string]string{AnnotationKey: "not-a-time"}, 0},
		"future timestamp": {
			map[string]string{AnnotationKey: now.Add(time.Minute).Format(time.RFC3339)},
			30 * time.Second,
		},
		"active": {
			map[string]string{AnnotationKey: now.Add(-10 * time.Second).Format(time.RFC3339)},
			20 * time.Second,
		},
		"expired": {map[string]string{AnnotationKey: now.Add(-time.Hour).Format(time.RFC3339)}, 0},
	}
	for name, tc := range cases {
		if got := ActiveLeaseRemaining(annotationLeaseCM(tc.annotations), now, 30*time.Second); got != tc.want {
			t.Errorf("%s: expected %s, got %s", name, tc.want, got)
		}
	}
}

func TestTryAcquireLeaseErrorPaths(t *testing.T) {
	t.Parallel()
	now := time.Now()
	t.Run("get error", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Get: func(
				ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption,
			) error {
				return errBoom
			},
		})
		if _, err := TryAcquireLease(context.Background(), cl, annotationLeaseCM(nil), now, time.Second); !errors.Is(
			err,
			errBoom,
		) {
			t.Fatalf("expected errBoom, got %v", err)
		}
	})
	t.Run("patch error", func(t *testing.T) {
		cm := annotationLeaseCM(nil)
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Patch: func(
				ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption,
			) error {
				return errBoom
			},
		}, cm)
		if _, err := TryAcquireLease(context.Background(), cl, cm, now, time.Second); !errors.Is(err, errBoom) {
			t.Fatalf("expected errBoom, got %v", err)
		}
	})
}

func TestReleaseLeaseEdgeCases(t *testing.T) {
	t.Parallel()
	heldToken := time.Now().UTC().Format(tokenLayout)
	held := func() *corev1.ConfigMap {
		return annotationLeaseCM(map[string]string{AnnotationKey: heldToken})
	}
	t.Run("empty token never touches the API", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Get: func(
				ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption,
			) error {
				t.Fatal("Get must not be called for an empty token")
				return nil
			},
		})
		if err := ReleaseLease(context.Background(), cl, held(), ""); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("missing object", func(t *testing.T) {
		if err := ReleaseLease(context.Background(), newLeaseTestClient(t), annotationLeaseCM(nil), heldToken); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("no annotations", func(t *testing.T) {
		cm := annotationLeaseCM(nil)
		if err := ReleaseLease(context.Background(), newLeaseTestClient(t, cm), cm, heldToken); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("other annotations only", func(t *testing.T) {
		cm := annotationLeaseCM(map[string]string{"other": "x"})
		cl := newLeaseTestClient(t, cm)
		if err := ReleaseLease(context.Background(), cl, cm, heldToken); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("keeps other annotations", func(t *testing.T) {
		cm := held()
		cm.Annotations["other"] = "x"
		cl := newLeaseTestClient(t, cm)
		if err := ReleaseLease(context.Background(), cl, cm, heldToken); err != nil {
			t.Fatal(err)
		}
		got := &corev1.ConfigMap{}
		if err := cl.Get(context.Background(), client.ObjectKeyFromObject(cm), got); err != nil {
			t.Fatal(err)
		}
		if _, ok := got.Annotations[AnnotationKey]; ok || got.Annotations["other"] != "x" {
			t.Fatalf("expected only lease annotation removed, got %#v", got.Annotations)
		}
	})
	t.Run("foreign token is left untouched", func(t *testing.T) {
		// Reconcile A outlived its TTL, B acquired: A's release must be a no-op.
		cm := held()
		cl := newLeaseTestClient(t, cm)
		staleToken := time.Now().Add(-time.Hour).UTC().Format(tokenLayout)
		if err := ReleaseLease(context.Background(), cl, cm, staleToken); err != nil {
			t.Fatal(err)
		}
		got := &corev1.ConfigMap{}
		if err := cl.Get(context.Background(), client.ObjectKeyFromObject(cm), got); err != nil {
			t.Fatal(err)
		}
		if got.Annotations[AnnotationKey] != heldToken {
			t.Fatalf("replacement holder's lock must survive, got %#v", got.Annotations)
		}
	})
	t.Run("get error", func(t *testing.T) {
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Get: func(
				ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption,
			) error {
				return errBoom
			},
		})
		if err := ReleaseLease(context.Background(), cl, annotationLeaseCM(nil), heldToken); !errors.Is(err, errBoom) {
			t.Fatalf("expected errBoom, got %v", err)
		}
	})
	t.Run("patch not found", func(t *testing.T) {
		cm := held()
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Patch: func(
				ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption,
			) error {
				return apierrors.NewNotFound(schema.GroupResource{Resource: "configmaps"}, obj.GetName())
			},
		}, cm)
		if err := ReleaseLease(context.Background(), cl, cm, heldToken); err != nil {
			t.Fatalf("not found during clear must be nil, got %v", err)
		}
	})
	t.Run("patch error", func(t *testing.T) {
		cm := held()
		cl := newInterceptedLeaseClient(t, interceptor.Funcs{
			Patch: func(
				ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption,
			) error {
				return errBoom
			},
		}, cm)
		if err := ReleaseLease(context.Background(), cl, cm, heldToken); !errors.Is(err, errBoom) {
			t.Fatalf("expected errBoom, got %v", err)
		}
	})
	t.Run("conflicts exhausted", func(t *testing.T) {
		cm := held()
		cl := conflictPatchClient{Client: newLeaseTestClient(t, cm)}
		if err := ReleaseLease(context.Background(), cl, cm, heldToken); err == nil {
			t.Fatal("expected error after exhausting retries")
		}
	})
}

func TestClearExpiredLease(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	get := func(t *testing.T, cl client.Client, cm *corev1.ConfigMap) map[string]string {
		t.Helper()
		got := &corev1.ConfigMap{}
		if err := cl.Get(context.Background(), client.ObjectKeyFromObject(cm), got); err != nil {
			t.Fatal(err)
		}
		return got.Annotations
	}
	t.Run("expired lock is cleared", func(t *testing.T) {
		cm := annotationLeaseCM(map[string]string{AnnotationKey: now.Add(-time.Minute).Format(tokenLayout)})
		cl := newLeaseTestClient(t, cm)
		if err := ClearExpiredLease(context.Background(), cl, cm, now, 30*time.Second); err != nil {
			t.Fatal(err)
		}
		if _, ok := get(t, cl, cm)[AnnotationKey]; ok {
			t.Fatal("expired lock must be cleared")
		}
	})
	t.Run("live lock is kept", func(t *testing.T) {
		token := now.Add(-5 * time.Second).Format(tokenLayout)
		cm := annotationLeaseCM(map[string]string{AnnotationKey: token})
		cl := newLeaseTestClient(t, cm)
		if err := ClearExpiredLease(context.Background(), cl, cm, now, 30*time.Second); err != nil {
			t.Fatal(err)
		}
		if get(t, cl, cm)[AnnotationKey] != token {
			t.Fatal("live lock must be kept")
		}
	})
	t.Run("lock re-acquired after the caller's stale read is kept", func(t *testing.T) {
		// The caller observed an expired lock, but by the time it clears, a
		// peer has acquired: the fresh read decides, not the stale copy.
		stale := annotationLeaseCM(map[string]string{AnnotationKey: now.Add(-time.Hour).Format(tokenLayout)})
		fresh := now.Add(-time.Second).Format(tokenLayout)
		cl := newLeaseTestClient(t, annotationLeaseCM(map[string]string{AnnotationKey: fresh}))
		if err := ClearExpiredLease(context.Background(), cl, stale, now, 30*time.Second); err != nil {
			t.Fatal(err)
		}
		if get(t, cl, stale)[AnnotationKey] != fresh {
			t.Fatal("re-acquired lock must be kept")
		}
	})
	t.Run("malformed timestamp is cleared", func(t *testing.T) {
		cm := annotationLeaseCM(map[string]string{AnnotationKey: "garbage"})
		cl := newLeaseTestClient(t, cm)
		if err := ClearExpiredLease(context.Background(), cl, cm, now, 30*time.Second); err != nil {
			t.Fatal(err)
		}
		if _, ok := get(t, cl, cm)[AnnotationKey]; ok {
			t.Fatal("malformed lock must be treated as expired and cleared")
		}
	})
	t.Run("zero duration uses the default", func(t *testing.T) {
		cm := annotationLeaseCM(map[string]string{AnnotationKey: now.Add(-DefaultLockDuration).Format(tokenLayout)})
		cl := newLeaseTestClient(t, cm)
		if err := ClearExpiredLease(context.Background(), cl, cm, now, 0); err != nil {
			t.Fatal(err)
		}
		if _, ok := get(t, cl, cm)[AnnotationKey]; ok {
			t.Fatal("lock older than the default duration must be cleared")
		}
	})
}

func TestCurrentHolderNilSafe(t *testing.T) {
	t.Parallel()
	if got := currentHolder(nil); got != "" {
		t.Fatalf("expected empty holder for nil lease, got %q", got)
	}
}
