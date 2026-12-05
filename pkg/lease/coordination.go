package lease

import (
	"context"
	"errors"
	"fmt"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

// Coordination leases are coordination.k8s.io/v1 Lease objects used as
// TTL-based, cross-replica locks. Every mutation goes through an optimistic
// lock so two replicas can never both believe they acquired the same lease.
//
// Semantics:
//   - A lease is HELD when spec.holderIdentity is non-empty and
//     renewTime (or acquireTime) + leaseDurationSeconds is in the future.
//   - A lease whose holder is empty, or whose TTL elapsed, is FREE and may be
//     taken over by anybody. Takeover bumps spec.leaseTransitions.
//   - Re-acquiring with the SAME holder identity renews instead of failing, so
//     a caller that crashed between acquire and release can simply call
//     acquire again. Callers that need mutual exclusion between concurrent
//     goroutines of the same replica must therefore use distinct holder
//     identities (see the controller's per-object lock).
//   - Release never deletes the object; it clears the holder so the lease is
//     immediately re-acquirable. DeleteCoordinationLease removes it entirely.
//   - Leases never expire on their own in the API server; expiry is purely a
//     function of CoordinationLeaseRemaining evaluated by the next acquirer.

const (
	// DefaultOperationTimeout bounds a single lease API operation (acquire,
	// renew, release, delete). A hung API call must never block a reconcile or
	// let a renewer silently miss its window.
	DefaultOperationTimeout = 10 * time.Second
	// DefaultReleaseTimeout bounds best-effort release/delete calls that run on
	// shutdown paths where the parent context is already cancelled.
	DefaultReleaseTimeout = 5 * time.Second
)

// ErrRetriesExhausted is returned when a lease mutation kept colliding with
// concurrent writers for every attempt. Callers should treat it as transient
// and requeue.
var ErrRetriesExhausted = errors.New("lease: optimistic-lock retries exhausted")

// CoordinationAcquireResult reports the outcome of TryAcquireCoordinationLease.
type CoordinationAcquireResult struct {
	// Acquired is true when the caller now holds the lease (fresh, renewed or
	// taken over).
	Acquired bool
	// Conflict is true when every attempt collided with a concurrent writer and
	// the final state is unknown. The caller should requeue after
	// ConflictRetryDelay and try again; it must not assume it holds the lease.
	Conflict bool
	// RequeueAfter is non-zero when a different holder owns an unexpired lease;
	// it is the remaining TTL after which the lease can be taken over.
	RequeueAfter time.Duration
	// Holder is the identity recorded on the lease after the call. On a
	// RequeueAfter result it is the foreign holder, useful for logging.
	Holder string
}

// CoordinationLeaseOptions customizes metadata written when a lease is created
// or first claimed by this caller. All fields are optional.
type CoordinationLeaseOptions struct {
	// Owner, when set together with Scheme, is recorded as the controller owner
	// reference of the Lease so Kubernetes garbage-collects the Lease with it.
	Owner  client.Object
	Scheme *runtime.Scheme
	// Labels and Annotations are merged into the Lease metadata (existing keys
	// are overwritten) so operators can discover leases by selector.
	Labels      map[string]string
	Annotations map[string]string
}

// OperationContext derives a context bounded by DefaultOperationTimeout from
// parent. Use it around every lease API call that runs on a live reconcile.
func OperationContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, DefaultOperationTimeout)
}

// ReleaseContext returns a context for best-effort release/delete calls. It is
// intentionally detached from the caller's context: releases typically run in
// defers after the owning context was cancelled, and a cancelled context would
// otherwise leave the lease held until its TTL lapses.
func ReleaseContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), DefaultReleaseTimeout)
}

// TryAcquireCoordinationLease acquires, renews or takes over the lease at key
// on behalf of holderIdentity. See the package comment for semantics. It never
// blocks waiting for a foreign holder; it reports RequeueAfter instead.
func TryAcquireCoordinationLease(
	ctx context.Context,
	cl client.Client,
	key client.ObjectKey,
	holderIdentity string,
	now time.Time,
	leaseDuration time.Duration,
) (CoordinationAcquireResult, error) {
	return TryAcquireCoordinationLeaseWithOptions(
		ctx, cl, key, holderIdentity, now, leaseDuration, CoordinationLeaseOptions{},
	)
}

// TryAcquireCoordinationLeaseWithOptions is TryAcquireCoordinationLease with
// metadata options applied on create and on takeover.
func TryAcquireCoordinationLeaseWithOptions(
	ctx context.Context,
	cl client.Client,
	key client.ObjectKey,
	holderIdentity string,
	now time.Time,
	leaseDuration time.Duration,
	opts CoordinationLeaseOptions,
) (CoordinationAcquireResult, error) {
	if holderIdentity == "" {
		return CoordinationAcquireResult{}, errors.New("lease: holder identity must not be empty")
	}
	leaseDuration = NormalizeDuration(leaseDuration)
	leaseDurationSeconds := durationSeconds(leaseDuration)

	for attempt := 0; attempt < leasePatchAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return CoordinationAcquireResult{}, err
		}
		current := &coordinationv1.Lease{}
		err := cl.Get(ctx, key, current)
		if err != nil {
			if !apierrors.IsNotFound(err) {
				return CoordinationAcquireResult{}, err
			}

			created := &coordinationv1.Lease{
				ObjectMeta: metav1.ObjectMeta{
					Name:      key.Name,
					Namespace: key.Namespace,
				},
				Spec: coordinationv1.LeaseSpec{
					HolderIdentity:       &holderIdentity,
					LeaseDurationSeconds: &leaseDurationSeconds,
					AcquireTime:          microTime(now),
					RenewTime:            microTime(now),
				},
			}
			if err := applyLeaseOptions(created, opts); err != nil {
				return CoordinationAcquireResult{}, err
			}
			if createErr := cl.Create(ctx, created); createErr != nil {
				if apierrors.IsAlreadyExists(createErr) || apierrors.IsConflict(createErr) {
					backoff(ctx, attempt)
					continue
				}
				return CoordinationAcquireResult{}, createErr
			}
			return CoordinationAcquireResult{Acquired: true, Holder: holderIdentity}, nil
		}

		patched := current.DeepCopy()
		if holderIdentityEqual(current, holderIdentity) {
			// Same holder: renew. Backfill acquireTime for leases that were
			// created by older versions without one.
			patched.Spec.LeaseDurationSeconds = &leaseDurationSeconds
			patched.Spec.RenewTime = microTime(now)
			if patched.Spec.AcquireTime == nil {
				patched.Spec.AcquireTime = microTime(now)
			}
		} else {
			if remaining := CoordinationLeaseRemaining(current, now); remaining > 0 {
				return CoordinationAcquireResult{RequeueAfter: remaining, Holder: currentHolder(current)}, nil
			}
			// Free or expired: take over.
			patched.Spec.HolderIdentity = &holderIdentity
			patched.Spec.LeaseDurationSeconds = &leaseDurationSeconds
			patched.Spec.AcquireTime = microTime(now)
			patched.Spec.RenewTime = microTime(now)
			transitions := int32(1)
			if current.Spec.LeaseTransitions != nil {
				transitions = *current.Spec.LeaseTransitions + 1
			}
			patched.Spec.LeaseTransitions = &transitions
		}
		if err := applyLeaseOptions(patched, opts); err != nil {
			return CoordinationAcquireResult{}, err
		}

		patch := client.MergeFromWithOptions(current, client.MergeFromWithOptimisticLock{})
		if err := cl.Patch(ctx, patched, patch); err != nil {
			if apierrors.IsConflict(err) {
				backoff(ctx, attempt)
				continue
			}
			if apierrors.IsNotFound(err) {
				// Deleted between Get and Patch; retry creates it.
				backoff(ctx, attempt)
				continue
			}
			return CoordinationAcquireResult{}, err
		}
		return CoordinationAcquireResult{Acquired: true, Holder: holderIdentity}, nil
	}

	return CoordinationAcquireResult{Conflict: true}, nil
}

// RenewCoordinationLease extends the TTL of a lease the caller already holds.
// It returns (false, nil) when the lease is gone or held by somebody else —
// the caller has LOST the lease and must stop the work it protects. It returns
// ErrRetriesExhausted (wrapped) when every attempt collided; callers should
// treat that as a failed renewal because the next attempt may be past expiry.
func RenewCoordinationLease(
	ctx context.Context,
	cl client.Client,
	key client.ObjectKey,
	holderIdentity string,
	now time.Time,
	leaseDuration time.Duration,
) (bool, error) {
	leaseDuration = NormalizeDuration(leaseDuration)
	leaseDurationSeconds := durationSeconds(leaseDuration)

	for attempt := 0; attempt < leasePatchAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		current := &coordinationv1.Lease{}
		if err := cl.Get(ctx, key, current); err != nil {
			if apierrors.IsNotFound(err) {
				return false, nil
			}
			return false, err
		}
		if !holderIdentityEqual(current, holderIdentity) {
			return false, nil
		}

		patched := current.DeepCopy()
		patched.Spec.LeaseDurationSeconds = &leaseDurationSeconds
		patched.Spec.RenewTime = microTime(now)
		if patched.Spec.AcquireTime == nil {
			patched.Spec.AcquireTime = microTime(now)
		}
		patch := client.MergeFromWithOptions(current, client.MergeFromWithOptimisticLock{})
		if err := cl.Patch(ctx, patched, patch); err != nil {
			if apierrors.IsConflict(err) {
				backoff(ctx, attempt)
				continue
			}
			if apierrors.IsNotFound(err) {
				return false, nil
			}
			return false, err
		}
		return true, nil
	}

	return false, fmt.Errorf("renew coordination lease %s/%s: %w", key.Namespace, key.Name, ErrRetriesExhausted)
}

// ReleaseCoordinationLease clears the holder of a lease owned by
// holderIdentity so it becomes immediately re-acquirable. It is a no-op when
// the lease does not exist or is held by somebody else (never steal a release).
func ReleaseCoordinationLease(
	ctx context.Context,
	cl client.Client,
	key client.ObjectKey,
	holderIdentity string,
) error {
	for attempt := 0; attempt < leasePatchAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		current := &coordinationv1.Lease{}
		if err := cl.Get(ctx, key, current); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return err
		}
		if !holderIdentityEqual(current, holderIdentity) {
			return nil
		}

		patched := current.DeepCopy()
		patched.Spec.HolderIdentity = nil
		patched.Spec.AcquireTime = nil
		patched.Spec.RenewTime = nil
		patch := client.MergeFromWithOptions(current, client.MergeFromWithOptimisticLock{})
		if err := cl.Patch(ctx, patched, patch); err != nil {
			if apierrors.IsConflict(err) {
				backoff(ctx, attempt)
				continue
			}
			if apierrors.IsNotFound(err) {
				return nil
			}
			return err
		}
		return nil
	}

	return fmt.Errorf("release coordination lease %s/%s: %w", key.Namespace, key.Name, ErrRetriesExhausted)
}

// DeleteCoordinationLease removes the Lease object when it is free or held by
// holderIdentity. A lease held by a live foreign holder is left untouched and
// the function returns nil, so a stale replica can never destroy a lock the
// current owner relies on. Deletion is fenced with the observed
// resourceVersion so a concurrent takeover is not clobbered.
func DeleteCoordinationLease(
	ctx context.Context,
	cl client.Client,
	key client.ObjectKey,
	holderIdentity string,
	now time.Time,
) error {
	for attempt := 0; attempt < leasePatchAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		current := &coordinationv1.Lease{}
		if err := cl.Get(ctx, key, current); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return err
		}
		if !holderIdentityEqual(current, holderIdentity) && CoordinationLeaseRemaining(current, now) > 0 {
			return nil
		}
		err := cl.Delete(ctx, current, client.Preconditions{
			UID:             &current.UID,
			ResourceVersion: &current.ResourceVersion,
		})
		if err == nil || apierrors.IsNotFound(err) {
			return nil
		}
		if apierrors.IsConflict(err) {
			backoff(ctx, attempt)
			continue
		}
		return err
	}

	return fmt.Errorf("delete coordination lease %s/%s: %w", key.Namespace, key.Name, ErrRetriesExhausted)
}

// CoordinationLeaseRemaining reports how long the current holder still owns the
// lease. A lease that nobody holds is never reported as remaining: session
// leases are cleared (holder, acquireTime and renewTime all nil) on release, and
// a freshly created lease is not held until the first acquisition patches it.
// Falling back to creationTimestamp here would make a released or never-acquired
// lease look held for its whole duration, which would make an update reconcile
// tear down the live session and then sit idle until the lease expired.
func CoordinationLeaseRemaining(obj *coordinationv1.Lease, now time.Time) time.Duration {
	if obj == nil || obj.Spec.HolderIdentity == nil || *obj.Spec.HolderIdentity == "" {
		return 0
	}
	if obj.Spec.LeaseDurationSeconds == nil || *obj.Spec.LeaseDurationSeconds <= 0 {
		return 0
	}

	var renewedAt time.Time
	switch {
	case obj.Spec.RenewTime != nil && !obj.Spec.RenewTime.Time.IsZero():
		renewedAt = obj.Spec.RenewTime.Time
	case obj.Spec.AcquireTime != nil && !obj.Spec.AcquireTime.Time.IsZero():
		renewedAt = obj.Spec.AcquireTime.Time
	default:
		// Held but without a timestamp to measure from; do not block the
		// acquisition, the caller patches a fresh acquire/renew time anyway.
		return 0
	}

	expiresAt := renewedAt.UTC().Add(time.Duration(*obj.Spec.LeaseDurationSeconds) * time.Second)
	remaining := expiresAt.Sub(now.UTC())
	if remaining <= 0 {
		return 0
	}
	return remaining
}

// OwnerLeaseExpired reports whether an EXTERNALLY managed Lease (one a trigger
// is owned by, not one this package acquires) has timed out. Unlike
// CoordinationLeaseRemaining it treats a lease with no renew/acquire time as
// alive since its creationTimestamp: the external owner may create the Lease
// with only a duration and never touch it again, and the duration is the
// contract. A lease without a positive duration never expires.
func OwnerLeaseExpired(ownerLease *coordinationv1.Lease, now time.Time) bool {
	if ownerLease == nil || ownerLease.Spec.LeaseDurationSeconds == nil || *ownerLease.Spec.LeaseDurationSeconds <= 0 {
		return false
	}

	var renewedAt time.Time
	switch {
	case ownerLease.Spec.RenewTime != nil && !ownerLease.Spec.RenewTime.Time.IsZero():
		renewedAt = ownerLease.Spec.RenewTime.Time
	case ownerLease.Spec.AcquireTime != nil && !ownerLease.Spec.AcquireTime.Time.IsZero():
		renewedAt = ownerLease.Spec.AcquireTime.Time
	case !ownerLease.CreationTimestamp.IsZero():
		renewedAt = ownerLease.CreationTimestamp.Time
	default:
		return false
	}

	expiresAt := renewedAt.UTC().Add(time.Duration(*ownerLease.Spec.LeaseDurationSeconds) * time.Second)
	return !now.UTC().Before(expiresAt)
}

func holderIdentityEqual(obj *coordinationv1.Lease, holderIdentity string) bool {
	return obj.Spec.HolderIdentity != nil && *obj.Spec.HolderIdentity == holderIdentity
}

func currentHolder(obj *coordinationv1.Lease) string {
	if obj == nil || obj.Spec.HolderIdentity == nil {
		return ""
	}
	return *obj.Spec.HolderIdentity
}

// applyLeaseOptions merges labels/annotations and sets the controller owner
// reference when requested. It is idempotent.
func applyLeaseOptions(obj *coordinationv1.Lease, opts CoordinationLeaseOptions) error {
	if len(opts.Labels) > 0 {
		if obj.Labels == nil {
			obj.Labels = map[string]string{}
		}
		for k, v := range opts.Labels {
			obj.Labels[k] = v
		}
	}
	if len(opts.Annotations) > 0 {
		if obj.Annotations == nil {
			obj.Annotations = map[string]string{}
		}
		for k, v := range opts.Annotations {
			obj.Annotations[k] = v
		}
	}
	if opts.Owner != nil {
		if opts.Scheme == nil {
			return errors.New("lease: Owner requires Scheme")
		}
		if err := controllerutil.SetControllerReference(opts.Owner, obj, opts.Scheme); err != nil {
			return fmt.Errorf("lease: set owner reference: %w", err)
		}
	}
	return nil
}

// backoff sleeps briefly between optimistic-lock retries. It is skipped after
// the last attempt and honours context cancellation.
func backoff(ctx context.Context, attempt int) {
	if attempt+1 >= leasePatchAttempts {
		return
	}
	sleepContext(ctx, leasePatchRetryDelay)
}

// durationSeconds converts a duration to the whole-second granularity the Lease
// API stores, rounding UP so a lease never expires earlier than requested.
func durationSeconds(duration time.Duration) int32 {
	if duration <= 0 {
		return int32(DefaultLockDuration / time.Second)
	}
	seconds := int32(duration / time.Second)
	if duration%time.Second != 0 {
		seconds++
	}
	return seconds
}

func microTime(now time.Time) *metav1.MicroTime {
	mt := metav1.NewMicroTime(now.UTC())
	return &mt
}
