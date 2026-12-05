package controller

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/lease"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/source"
)

// Session leases
//
// Every watcher session (one per trigger, for HTTPTrigger and PiTrigger alike)
// is fenced by a coordination.k8s.io Lease so that in leaderless multi-replica
// deployments exactly one replica streams events for a given trigger at a
// time. The lease is not optional: without it the "at most one live watcher"
// guarantee does not hold. The lifecycle, implemented once here and driven by
// sessionRegistry for both controllers, is:
//
//  1. acquireTriggerSessionLease — claim (or renew) the Lease before starting
//     the watcher. A live foreign holder yields a requeue; a persistent
//     optimistic-lock conflict yields a short jittered requeue.
//  2. runSessionLeaseRenewer — a goroutine renews the Lease every duration/3.
//     If the renew fails or the Lease was taken by someone else, the session
//     is stopped via onLost so two replicas never stream concurrently.
//  3. releaseTriggerSessionLease — clear the holder on every exit path using a
//     context that does not inherit the (already cancelled) session context,
//     so a replica that shuts down hands over immediately instead of making
//     peers wait for TTL expiry.
//
// Leases carry an owner reference to the trigger so Kubernetes garbage
// collection removes them when the trigger is deleted, and a label so they
// can be listed and inspected by operators.

const (
	// sessionLeaseLabel marks coordination Leases that fence watcher sessions.
	sessionLeaseLabel = "triggers.harikube.info/session-lease"
	// sessionLeaseControllerLabel records which controller owns the session lease.
	sessionLeaseControllerLabel = "triggers.harikube.info/controller"
	// sessionLeaseRenewerStopTimeout bounds how long a stopping session waits
	// for its renewer goroutine to observe cancellation before releasing.
	sessionLeaseRenewerStopTimeout = 2 * time.Second
	// minSessionLeaseRenewInterval is the floor for the renew ticker.
	minSessionLeaseRenewInterval = time.Second
)

type triggerSessionLease struct {
	namespace      string
	name           string
	holderIdentity string
	duration       time.Duration
	controller     string
	// expiresAt is the conservative end of the current TTL window: the wall
	// clock captured *before* the acquisition request was sent plus duration.
	// The renewer measures its first window from here, never from the moment
	// the (possibly slow) acquisition returned.
	expiresAt time.Time
}

// leased reports whether this incarnation actually holds a coordination
// Lease. The zero value (single-worker mode) is leaseless.
func (l triggerSessionLease) leased() bool {
	return l.name != ""
}

func newTriggerSessionLease(controllerName string, trigger client.Object, triggerRefName string, duration time.Duration) triggerSessionLease {
	return triggerSessionLease{
		namespace:      trigger.GetNamespace(),
		name:           triggerSessionLeaseName(controllerName, trigger),
		holderIdentity: sessionIncarnationHolderIdentity(triggerSessionHolderIdentity(controllerName, triggerRefName)),
		duration:       lease.NormalizeDuration(duration),
		controller:     controllerName,
	}
}

// key returns the ObjectKey of the backing Lease resource.
func (l triggerSessionLease) key() client.ObjectKey {
	return client.ObjectKey{Namespace: l.namespace, Name: l.name}
}

// renewInterval is how often the renewer refreshes the Lease: a third of the
// duration so two consecutive renew failures still leave headroom before the
// Lease expires and a peer takes over.
func (l triggerSessionLease) renewInterval() time.Duration {
	every := l.duration / 3
	if every < minSessionLeaseRenewInterval {
		every = minSessionLeaseRenewInterval
	}
	return every
}

// options builds the metadata applied to the Lease (owner reference + labels).
// owner may be nil when the caller cannot provide a same-namespace owner.
func (l triggerSessionLease) options(owner client.Object, scheme *runtime.Scheme) lease.CoordinationLeaseOptions {
	opts := lease.CoordinationLeaseOptions{
		Labels: map[string]string{
			sessionLeaseLabel:           "true",
			sessionLeaseControllerLabel: l.controller,
		},
	}
	if owner != nil && scheme != nil && owner.GetNamespace() == l.namespace {
		opts.Owner = owner
		opts.Scheme = scheme
	}
	return opts
}

func triggerSessionLeaseName(controllerName string, trigger client.Object) string {
	material := fmt.Sprintf("%s/%s/%s/%s", controllerName, trigger.GetNamespace(), trigger.GetName(), trigger.GetUID())
	return fmt.Sprintf("%s-watch-%s", controllerName, shortHash(material)[:10])
}

// sessionIncarnationHolderIdentity appends a random nonce to the stable
// pod/controller/trigger identity. Every session incarnation therefore has a
// distinct holder: a torn-down session can never mistake (and release) the
// Lease of its own replacement, and a replacement never "inherits" a Lease
// that a half-stopped predecessor is still renewing.
func sessionIncarnationHolderIdentity(base string) string {
	return base + "/" + randomNonce()
}

// randomNonce returns 12 hex chars of cryptographic randomness (falls back to
// a timestamp if the entropy source fails, which is practically never).
func randomNonce() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// triggerSessionHolderIdentity is the stable part of a session holder identity
// (pod + controller + trigger). Object-lock holders are derived from it.
func triggerSessionHolderIdentity(controllerName, triggerRefName string) string {
	podName := os.Getenv("POD_NAME")
	if podName == "" {
		podName = os.Getenv("HOSTNAME")
	}
	if podName == "" {
		podName = "unknown-pod"
	}
	// Use a deterministic material based on controller and trigger reference only
	// so repeated reconciles from the same pod/controller/trigger reuse the same
	// holder identity (avoid per-call timestamps).
	material := fmt.Sprintf("%s/%s", controllerName, triggerRefName)
	return fmt.Sprintf("%s/%s/%s", podName, controllerName, shortHash(material)[:10])
}

// acquireTriggerSessionLease claims the session Lease for this replica. It
// returns a non-nil ctrl.Result when the caller must requeue instead of
// starting the session (another replica holds the lease, or the API server
// kept reporting optimistic-lock conflicts).
func acquireTriggerSessionLease(
	ctx context.Context,
	cl client.Client,
	scheme *runtime.Scheme,
	logger logr.Logger,
	sessionLease *triggerSessionLease,
	owner client.Object,
) (*ctrl.Result, error) {
	opCtx, cancel := lease.OperationContext(ctx)
	defer cancel()

	// now is both the renewTime written to the Lease and the start of the TTL
	// window the renewer must respect. Capturing it before any I/O makes the
	// window conservative: a slow acquisition shortens the usable TTL instead
	// of letting the watcher outlive its Lease.
	now := time.Now().UTC()
	result, err := lease.TryAcquireCoordinationLeaseWithOptions(
		opCtx,
		cl,
		sessionLease.key(),
		sessionLease.holderIdentity,
		now,
		sessionLease.duration,
		sessionLease.options(owner, scheme),
	)
	if err != nil {
		logger.Error(err, "Trigger session lease acquisition failed", "lease", sessionLease.name)
		return nil, err
	}
	switch {
	case result.Acquired:
		expiresAt := now.Add(sessionLease.duration)
		// A reply that arrives with too little of the TTL left (or after it
		// lapsed) is not a usable ownership window: a peer may legally take
		// over before our first renewal. Give the Lease back and requeue
		// instead of starting a watcher we would have to tear down at once.
		if remaining := time.Until(expiresAt); remaining < sessionLease.renewInterval() {
			logger.Info("Trigger session lease acquired too slowly to be usable, releasing and requeueing",
				"lease", sessionLease.name, "remaining", remaining.String(), "ttl", sessionLease.duration.String())
			releaseTriggerSessionLease(cl, logger, *sessionLease)
			return &ctrl.Result{RequeueAfter: lease.ConflictRetryDelay()}, nil
		}
		sessionLease.expiresAt = expiresAt
		return nil, nil
	case result.Conflict:
		delay := lease.ConflictRetryDelay()
		logger.V(1).Info("Trigger session lease acquisition conflicted, requeueing", "lease", sessionLease.name, "requeueAfter", delay.String())
		return &ctrl.Result{RequeueAfter: delay}, nil
	default:
		requeueAfter := result.RequeueAfter
		if requeueAfter <= 0 {
			requeueAfter = lease.ConflictRetryDelay()
		}
		logger.V(1).Info("Trigger session lease is held by another replica, requeueing", "lease", sessionLease.name, "holder", result.Holder, "requeueAfter", requeueAfter.String())
		return &ctrl.Result{RequeueAfter: requeueAfter}, nil
	}
}

// renewTriggerSessionLease extends the Lease held by this replica. It returns
// false when the Lease is no longer ours (lost to another holder or deleted).
func renewTriggerSessionLease(ctx context.Context, cl client.Client, sessionLease triggerSessionLease) (bool, error) {
	return renewTriggerSessionLeaseUntil(ctx, cl, sessionLease, time.Time{})
}

// renewTriggerSessionLeaseUntil renews like renewTriggerSessionLease but also
// gives up at expiresAt (when non-zero). A renewal that cannot complete before
// the current TTL lapses is reported as an error so the caller tears the
// session down instead of continuing past the point where a peer may legally
// take over.
func renewTriggerSessionLeaseUntil(ctx context.Context, cl client.Client, sessionLease triggerSessionLease, expiresAt time.Time) (bool, error) {
	opCtx, cancel := lease.OperationContext(ctx)
	defer cancel()
	if !expiresAt.IsZero() {
		var expiryCancel context.CancelFunc
		opCtx, expiryCancel = context.WithDeadline(opCtx, expiresAt)
		defer expiryCancel()
	}
	return lease.RenewCoordinationLease(
		opCtx,
		cl,
		sessionLease.key(),
		sessionLease.holderIdentity,
		time.Now().UTC(),
		sessionLease.duration,
	)
}

// releaseTriggerSessionLease clears the holder from the Lease if it is still
// ours. It deliberately uses a fresh bounded context because it runs from
// session teardown where the session context is already cancelled.
func releaseTriggerSessionLease(cl client.Client, logger logr.Logger, sessionLease triggerSessionLease) {
	releaseCtx, cancel := lease.ReleaseContext()
	defer cancel()
	if err := lease.ReleaseCoordinationLease(releaseCtx, cl, sessionLease.key(), sessionLease.holderIdentity); err != nil {
		logger.Error(err, "Trigger session lease release failed", "lease", sessionLease.name)
	}
}

// runSessionLeaseRenewer blocks until ctx is cancelled or the Lease is lost,
// renewing it at the configured interval. onLost is invoked (once) when the
// Lease can no longer be renewed so the owner can stop the watcher session.
// Callers normally run it in a goroutine and close a done channel afterwards.
func runSessionLeaseRenewer(ctx context.Context, cl client.Client, logger logr.Logger, sessionLease triggerSessionLease, onLost func()) {
	// The TTL window starts when the acquisition request was *sent*
	// (sessionLease.expiresAt); fall back to now only for leases constructed
	// without going through acquireTriggerSessionLease.
	expiresAt := sessionLease.expiresAt
	if expiresAt.IsZero() {
		expiresAt = time.Now().Add(sessionLease.duration)
	}
	lost := func(err error) {
		if err != nil {
			logger.Error(err, "Trigger session lease renew failed; stopping watcher session", "lease", sessionLease.name)
		} else {
			logger.Info("Trigger session lease lost; stopping watcher session", "lease", sessionLease.name)
		}
		if onLost != nil {
			onLost()
		}
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		// Schedule the renewal relative to the *remaining* lifetime, not a
		// fixed ticker: a slow acquisition or renewal shortens the next
		// interval instead of letting the watcher outlive its Lease.
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(sessionRenewDelay(expiresAt, sessionLease.duration, sessionLease.renewInterval()))
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return
		}
		// Session expiry is enforced here independently of any renewal I/O:
		// if the window already lapsed we must not even attempt to renew,
		// because a successful late renew would re-steal a Lease a peer may
		// have legitimately acquired meanwhile.
		if !time.Now().Before(expiresAt) {
			lost(nil)
			return
		}

		renewStart := time.Now()
		renewed, err := renewTriggerSessionLeaseUntil(ctx, cl, sessionLease, expiresAt)
		if ctx.Err() != nil {
			return
		}
		if err == nil && renewed {
			// Measure the new window from before the call so clock/latency
			// skew can only make us more conservative, never less.
			expiresAt = renewStart.Add(sessionLease.duration)
			continue
		}
		lost(err)
		return
	}
}

// sessionRenewDelay returns how long the renewer should wait before the next
// renewal. The target is the first third of the lifetime (so two more
// attempts fit before expiry), measured from the current expiry rather than
// from "now", and never below zero. renewInterval caps it so leases
// constructed without an expiry still renew at the configured cadence.
func sessionRenewDelay(expiresAt time.Time, duration, renewInterval time.Duration) time.Duration {
	remaining := time.Until(expiresAt)
	// Renew once a third of the TTL has been consumed: remaining == 2/3 TTL.
	delay := remaining - (duration - duration/3)
	if delay > renewInterval {
		delay = renewInterval
	}
	if delay < 0 {
		delay = 0
	}
	return delay
}

// waitForRenewer waits (bounded) for the renewer goroutine to exit so release
// never races with an in-flight renew that could re-claim the Lease.
func waitForRenewer(done <-chan struct{}) {
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(sessionLeaseRenewerStopTimeout):
	}
}

// triggerSession is the in-memory handle of one running watcher session. It is
// shared by the HTTPTrigger and PiTrigger controllers.
type triggerSession struct {
	// stop tears the session down (idempotent). It cancels the watcher and,
	// on leased sessions, waits for the renewer and releases the Lease unless
	// lost is set. On leaseless sessions it is a pure cancel.
	stop func()
	// sessionLease is the Lease incarnation guarding this session; zero value
	// when the session is leaseless (single-worker mode).
	sessionLease triggerSessionLease
	// leased reports whether this session is fenced by a coordination Lease
	// (distributed-partition mode). Leaseless sessions have no renewer and
	// never run the lease-loss protocol.
	leased bool
	// leaseRenewerDone is closed when the renewer goroutine exits.
	leaseRenewerDone chan struct{}
	// lost is set by the renewer when the Lease is no longer ours. A lost
	// session must not release the Lease (it may belong to a peer or to our
	// own replacement) and must not wait for the renewer (it is the caller).
	lost atomic.Bool
	// ctx is the lifetime of this session incarnation: it is cancelled by
	// stop() and by the lease-loss protocol. Work that must only happen while
	// this incarnation owns the session (mailbox drains, status writes) is
	// bound to it via sessionRegistry.localSessionContext.
	ctx context.Context
	// backlog carries "scan the durable mailboxes" requests to the session's
	// drain loop (HTTPTrigger object serialization). Capacity one: requests
	// coalesce, a scan already pending covers any later request.
	backlog chan struct{}
}

// requestBacklogScan asks the session to re-scan its mailboxes. Non-blocking
// and safe on a nil session.
func (s *triggerSession) requestBacklogScan() {
	if s == nil {
		return
	}
	select {
	case s.backlog <- struct{}{}:
	default:
	}
}

// newTriggerSession wires a session whose stop function implements the
// teardown contract described on triggerSession. cancel stops the watcher.
func newTriggerSession(ctx context.Context, cl client.Client, logger logr.Logger, sessionLease triggerSessionLease, cancel func()) *triggerSession {
	if ctx == nil {
		ctx = context.Background()
	}
	session := &triggerSession{
		sessionLease:     sessionLease,
		leaseRenewerDone: make(chan struct{}),
		ctx:              ctx,
		backlog:          make(chan struct{}, 1),
	}
	session.leased = sessionLease.leased()
	var once atomic.Bool
	session.stop = func() {
		if !once.CompareAndSwap(false, true) {
			return
		}
		cancel()
		if !session.leased || session.lost.Load() {
			return
		}
		waitForRenewer(session.leaseRenewerDone)
		releaseTriggerSessionLease(cl, logger, sessionLease)
	}
	return session
}

// sessionRecovery feeds "session lost" notifications back into the controller
// work queue so a trigger whose watcher died (renewal failure, lease stolen)
// is reconciled again instead of staying Running-but-dark until an unrelated
// spec change or a controller restart.
type sessionRecovery struct {
	events chan event.GenericEvent
}

// sessionRecoveryQueueDepth bounds pending recovery notifications. Reconciles
// drain the queue quickly; the bound only protects against a wedged manager.
const sessionRecoveryQueueDepth = 1024

func newSessionRecovery() *sessionRecovery {
	return &sessionRecovery{events: make(chan event.GenericEvent, sessionRecoveryQueueDepth)}
}

// source returns the controller-runtime source to register with
// WatchesRawSource. It enqueues a reconcile request for the notified object.
func (s *sessionRecovery) source() source.Source {
	return source.Channel(s.events, &handler.EnqueueRequestForObject{})
}

// notify requests a reconcile for obj. It never blocks: if the queue is full
// the notification is dropped with a log line (the periodic resync and the
// next trigger event still recover the session, only later).
func (s *sessionRecovery) notify(logger logr.Logger, obj client.Object) {
	if s == nil || obj == nil {
		return
	}
	select {
	case s.events <- event.GenericEvent{Object: obj}:
	default:
		logger.Error(nil, "Session recovery queue full; dropping recovery request", "object", client.ObjectKeyFromObject(obj))
	}
}
