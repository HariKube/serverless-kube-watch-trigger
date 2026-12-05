package controller

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/harikube/serverless-kube-watch-trigger/pkg/partition"
	triggerwatcher "github.com/harikube/serverless-kube-watch-trigger/pkg/watcher"
)

// sessionRegistry is the shared, lease-fenced bookkeeping of running watcher
// sessions. Both the HTTPTrigger and PiTrigger reconcilers embed it so the
// session lifecycle (acquire Lease → register → renew → detach → release) is
// implemented exactly once.
//
// Field names are kept stable because tests and the controllers address them
// directly; all mutations must go through the methods below so the metrics
// and the deletion-watcher registration stay consistent.
type sessionRegistry struct {
	// controllerName is the controller label used for Lease naming, holder
	// identities and metrics ("pitrigger" or "httptrigger").
	controllerName string
	// newRecoveryObject builds the typed trigger object used to re-enqueue a
	// reconcile after a session loss.
	newRecoveryObject func(namespace, name string) client.Object

	runningTriggersLock    sync.Mutex
	runningTriggers        map[string]func()
	runningTriggerSessions map[string]*triggerSession
	// recovery feeds lost-session notifications back into the work queue.
	recovery *sessionRecovery
	// DeletionWatcher, when set, is kept in sync with the running sessions:
	// every registered session is a task that must stop when the trigger is
	// deleted. It is promoted to the embedding reconciler.
	DeletionWatcher *triggerwatcher.GlobalDeletionWatcher
	// partitionController decides whether sessions are fenced by a
	// coordination Lease: distributed-partition mode leases, single-worker
	// (leader-elected) mode does not. May be nil in unit tests, which is
	// treated as single-worker (leaseless).
	partitionController *partition.Controller
}

// sessionStopAllTimeout bounds the overall wait for all session stop
// functions during shutdown. Individual stop functions are already bounded
// (renewer join ≤ sessionLeaseRenewerStopTimeout, one release call with its
// own timeout); this deadline only protects against a wedged API call. It
// must fit inside the pod's terminationGracePeriodSeconds together with the
// final checkpoint write (watchCheckpointWriteTimeout) so a graceful
// shutdown completes before SIGKILL.
const sessionStopAllTimeout = 10 * time.Second

// ensureSessionRegistry lazily binds the registry to its controller. It is
// idempotent and cheap, and is called on every session start so a reconciler
// constructed without SetupWithManager (tests, embedding) still produces
// correctly named Leases, metrics and recovery objects.
func (s *sessionRegistry) ensureSessionRegistry(controllerName string, newRecoveryObject func(namespace, name string) client.Object) {
	s.runningTriggersLock.Lock()
	defer s.runningTriggersLock.Unlock()
	if s.controllerName == "" {
		s.controllerName = controllerName
	}
	if s.newRecoveryObject == nil {
		s.newRecoveryObject = newRecoveryObject
	}
	if s.runningTriggers == nil {
		s.runningTriggers = map[string]func(){}
	}
	if s.runningTriggerSessions == nil {
		s.runningTriggerSessions = map[string]*triggerSession{}
	}
	if s.recovery == nil {
		s.recovery = newSessionRecovery()
	}
}

// initSessionRegistry (re)initialises the registry for a controller, dropping
// any previous bookkeeping. Called from SetupWithManager.
func (s *sessionRegistry) initSessionRegistry(controllerName string, newRecoveryObject func(namespace, name string) client.Object) {
	s.runningTriggersLock.Lock()
	defer s.runningTriggersLock.Unlock()
	s.controllerName = controllerName
	s.newRecoveryObject = newRecoveryObject
	s.runningTriggers = map[string]func(){}
	s.runningTriggerSessions = map[string]*triggerSession{}
	if s.recovery == nil {
		s.recovery = newSessionRecovery()
	}
}

// acquireSessionLease claims the session Lease for the trigger before a
// watcher session may start — but only in distributed-partition mode, where
// partition ownership routing is not atomic with session startup and a peer
// replica may briefly believe it owns the same trigger. In single-worker
// (leader-elected) mode only one replica ever reconciles a trigger, so the
// fencing Lease would be redundant safety: this returns the zero incarnation
// and the session starts immediately. A non-nil ctrl.Result means the caller
// must requeue instead of starting the session.
func (s *sessionRegistry) acquireSessionLease(
	ctx context.Context,
	cl client.Client,
	scheme *runtime.Scheme,
	logger logr.Logger,
	triggerRefName string,
	trigger client.Object,
	spec *triggersv1.TriggerSpec,
) (triggerSessionLease, *ctrl.Result, error) {
	if s.sessionLeasingDisabled() {
		return triggerSessionLease{}, nil, nil
	}
	sessionLease := newTriggerSessionLease(s.controllerName, trigger, triggerRefName, leaseDurationFor(spec))
	result, err := acquireTriggerSessionLease(ctx, cl, scheme, logger, &sessionLease, trigger)
	if err != nil || result != nil {
		return triggerSessionLease{}, result, err
	}
	return sessionLease, nil, nil
}

// sessionLeasingDisabled reports whether this process runs without the
// cross-replica session Lease: single-worker (leader-elected) mode, or a
// reconciler wired without a partition controller (unit tests).
func (s *sessionRegistry) sessionLeasingDisabled() bool {
	if s.partitionController == nil {
		return true
	}
	return s.partitionController.Mode() == partition.ModeSingleWorker
}

// startSession registers a freshly leased session, starts its Lease renewer
// and records the session-start metric. cancel stops the watcher; the renewer
// invokes the loss protocol (detach + recovery notification) when the Lease
// can no longer be renewed. It returns the session handle; session.stop is
// the idempotent teardown.
func (s *sessionRegistry) startSession(
	ctx context.Context,
	cl client.Client,
	logger logr.Logger,
	triggerRefName string,
	sessionLease triggerSessionLease,
	cancel func(),
) *triggerSession {
	session := newTriggerSession(ctx, cl, logger, sessionLease, cancel)

	s.runningTriggersLock.Lock()
	s.runningTriggers[triggerRefName] = session.stop
	s.runningTriggerSessions[triggerRefName] = session
	s.runningTriggersLock.Unlock()
	recordControllerSessionStart(s.controllerName)

	if session.leased {
		go func() {
			defer close(session.leaseRenewerDone)
			runSessionLeaseRenewer(ctx, cl, logger, sessionLease, func() { s.onSessionLost(logger, triggerRefName, session) })
		}()
	} else {
		close(session.leaseRenewerDone)
	}

	if s.DeletionWatcher != nil {
		s.DeletionWatcher.RegisterTask(triggerRefName, session.stop)
	}
	return session
}

// onSessionLost implements the lease-loss protocol: the Lease is no longer
// ours, so never release it (a peer or our own replacement may hold it) and
// do not wait for the renewer (that is the caller). The watcher is torn down
// synchronously so no event is dispatched after this point, then the trigger
// is re-queued so the reconcile loop rebuilds the session when the Lease
// allows. Only reachable on leased sessions; leaseless sessions (single-worker
// mode) have no renewer and never run this protocol.
func (s *sessionRegistry) onSessionLost(logger logr.Logger, triggerRefName string, session *triggerSession) {
	session.lost.Store(true)
	s.stopSessionIfCurrent(triggerRefName, session)
	recordSessionLost(s.controllerName)
	if s.newRecoveryObject != nil {
		ns, name, _ := strings.Cut(triggerRefName, "/")
		s.recovery.notify(logger, s.newRecoveryObject(ns, name))
	}
}

// stopRunningTrigger cancels and removes the watcher session for a trigger.
// runningTriggersLock must NOT be held by the caller.
func (s *sessionRegistry) stopRunningTrigger(triggerRefName string) {
	s.runningTriggersLock.Lock()
	stopFn := s.detachRunningTriggerLocked(triggerRefName)
	s.runningTriggersLock.Unlock()
	if stopFn != nil {
		stopFn()
	}
}

// stopSessionIfCurrent stops the session only if it is still the registered
// one for the trigger, so a stale incarnation can never tear down its
// replacement.
func (s *sessionRegistry) stopSessionIfCurrent(triggerRefName string, session *triggerSession) {
	s.runningTriggersLock.Lock()
	var stopFn func()
	if current, ok := s.runningTriggerSessions[triggerRefName]; ok && current == session {
		stopFn = s.detachRunningTriggerLocked(triggerRefName)
	}
	s.runningTriggersLock.Unlock()
	if stopFn != nil {
		stopFn()
	}
}

// detachRunningTriggerLocked removes the bookkeeping for a trigger and returns
// the stop function that must be invoked after releasing runningTriggersLock.
func (s *sessionRegistry) detachRunningTriggerLocked(triggerRefName string) func() {
	// Prefer an explicit running trigger cancel function; fall back to any
	// session.stop present for this trigger. A nil stored cancel falls
	// through to the session stop.
	stopFn := s.runningTriggers[triggerRefName]
	if stopFn == nil {
		if session := s.runningTriggerSessions[triggerRefName]; session != nil {
			stopFn = session.stop
		}
	}
	delete(s.runningTriggers, triggerRefName)
	delete(s.runningTriggerSessions, triggerRefName)

	// Only record a session stop metric if we actually have a stop fn to call.
	if stopFn != nil {
		recordControllerSessionStop(s.controllerName)
	}
	if s.DeletionWatcher != nil {
		s.DeletionWatcher.UnregisterTask(triggerRefName)
	}
	return stopFn
}

// hasLocalSession reports whether this process currently runs a watcher
// session for the trigger.
func (s *sessionRegistry) hasLocalSession(triggerRefName string) bool {
	s.runningTriggersLock.Lock()
	defer s.runningTriggersLock.Unlock()
	if _, ok := s.runningTriggers[triggerRefName]; ok {
		return true
	}
	session, ok := s.runningTriggerSessions[triggerRefName]
	return ok && session != nil
}

// localSession returns the live session incarnation for the trigger, or nil
// when this process does not own one (or the one it has is lost/stopped).
func (s *sessionRegistry) localSession(triggerRefName string) *triggerSession {
	s.runningTriggersLock.Lock()
	session := s.runningTriggerSessions[triggerRefName]
	s.runningTriggersLock.Unlock()
	if session == nil || session.lost.Load() || session.ctx.Err() != nil {
		return nil
	}
	return session
}

// localSessionContext returns a context bound to both parent and the current
// local session incarnation for the trigger: it is cancelled as soon as that
// incarnation stops or loses its Lease. ok is false when no local session
// exists. Callers must call cancel when done.
//
// Use it for work that is only legitimate while this replica owns the
// session (for example mailbox drains, which spend the process-local maxJobs
// budget): a plain reconcile context would let such work keep running after
// a peer took the session over.
//
// The returned context is a direct child of the session context, so losing
// or stopping the session cancels it synchronously (before stop/onSessionLost
// return). Cancellation of parent is linked asynchronously via
// context.AfterFunc; that direction only covers reconcile shutdown, where a
// short delay is harmless.
func (s *sessionRegistry) localSessionContext(parent context.Context, triggerRefName string) (ctx context.Context, cancel context.CancelFunc, ok bool) {
	s.runningTriggersLock.Lock()
	session, found := s.runningTriggerSessions[triggerRefName]
	_, running := s.runningTriggers[triggerRefName]
	s.runningTriggersLock.Unlock()
	if !found || session == nil {
		if !running {
			return nil, nil, false
		}
		// Legacy registration without a session handle (tests, custom
		// wiring): nothing to bind to beyond the parent.
		ctx, cancel = context.WithCancel(parent)
		return ctx, cancel, true
	}
	if session.lost.Load() || session.ctx.Err() != nil {
		return nil, nil, false
	}
	boundCtx, boundCancel := context.WithCancel(session.ctx)
	stop := context.AfterFunc(parent, boundCancel)
	if parent.Err() != nil {
		boundCancel()
	}
	return boundCtx, func() { stop(); boundCancel() }, true
}

// stopAll detaches every running session and invokes the stop functions
// outside the lock, in parallel, so one slow teardown (a wedged renewer, an
// unresponsive API call) cannot eat the shutdown budget of every session
// queued behind it. A single overall deadline applies: stop functions that
// have not returned by then are abandoned (their goroutines are bounded by
// the in-flight API call and exit on their own).
func (s *sessionRegistry) stopAll() {
	s.runningTriggersLock.Lock()
	stopFns := make([]func(), 0, len(s.runningTriggers))
	for refName := range s.runningTriggers {
		if stopFn := s.detachRunningTriggerLocked(refName); stopFn != nil {
			stopFns = append(stopFns, stopFn)
		}
	}
	s.runningTriggersLock.Unlock()

	done := make(chan struct{})
	var remaining atomic.Int64
	remaining.Store(int64(len(stopFns)))
	for _, stopFn := range stopFns {
		go func(stopFn func()) {
			defer func() {
				if remaining.Add(-1) == 0 {
					close(done)
				}
			}()
			stopFn()
		}(stopFn)
	}
	if len(stopFns) == 0 {
		return
	}
	select {
	case <-done:
	case <-time.After(sessionStopAllTimeout):
		// Give up waiting: the registry is already detached, so no new work
		// can start, and every session context has been cancelled (cancel is
		// the first thing each stop function does). Whatever is still blocked
		// is an in-flight API call that resolves on its own.
	}
}

// runningCount returns the number of registered sessions.
func (s *sessionRegistry) runningCount() int {
	s.runningTriggersLock.Lock()
	defer s.runningTriggersLock.Unlock()
	return len(s.runningTriggers)
}

// shutdown stops every session and returns once the stop functions have
// settled (bounded by sessionStopAllTimeout). stopAll detaches all registry
// entries before invoking any stop function, so after it returns no new
// session work can start and every session context is cancelled; the watch
// readers, dispatch workers and the final checkpoint write all unwind from
// that cancellation on their own, bounded by their in-flight API call. There
// is deliberately no wait for the registry to empty here: stopAll already
// emptied it before stopping anything, so polling runningCount afterwards
// could only ever observe a stale registration racing the detach, not live
// work — the real guarantee is the cancellation itself.
func (s *sessionRegistry) shutdown() {
	s.stopAll()
}

// piTriggerRecoveryObject / httpTriggerRecoveryObject build the typed objects
// used to re-enqueue a trigger after its session was lost.
func piTriggerRecoveryObject(namespace, name string) client.Object {
	return &triggersv1.PiTrigger{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
}

func httpTriggerRecoveryObject(namespace, name string) client.Object {
	return &triggersv1.HTTPTrigger{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
}
