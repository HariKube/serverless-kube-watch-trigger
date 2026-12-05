package controller

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/lease"
)

const (
	// piTriggerMailboxLabel marks ConfigMaps that hold a per-object pending-event
	// mailbox for a trigger.
	piTriggerMailboxLabel = "triggers.harikube.info/pitrigger-mailbox"
	// piTriggerMailboxObjectKeyAnnotation records the watched object's
	// namespace/name the mailbox serializes, for observability and debugging.
	piTriggerMailboxObjectKeyAnnotation = "triggers.harikube.info/mailbox-object"
	// piTriggerObjectLockLabel marks coordination Leases that serialize dispatch
	// for one watched object of a trigger.
	piTriggerObjectLockLabel = "triggers.harikube.info/pitrigger-object-lock"

	// mailboxEntryKeyPrefix prefixes each pending entry key inside the mailbox
	// ConfigMap. The remainder of the key is the zero-padded resourceVersion so
	// that lexical ordering of keys matches FIFO arrival order.
	mailboxEntryKeyPrefix = "rv"
	// mailboxRVPadWidth zero-pads resourceVersions so lexical sort == numeric
	// sort. 20 digits comfortably exceeds any observed Kubernetes RV.
	mailboxRVPadWidth = 20
)

// piTriggerMailboxEntry is a single pending event stored in the per-object
// mailbox. The full object snapshot is retained so the drained Job sees exactly
// the state that produced the event, even if the live object has since changed.
type piTriggerMailboxEntry struct {
	EventType       string                 `json:"eventType"`
	ResourceVersion string                 `json:"resourceVersion"`
	Object          map[string]interface{} `json:"object"`
}

// objectKey returns a stable "namespace/name" identity for the watched object.
// triggerKindLabel records which trigger kind owns a mailbox or object lock,
// so operators (and List filters) can tell PiTrigger and HTTPTrigger
// bookkeeping apart when both kinds share a namespace.
const triggerKindLabel = "triggers.harikube.info/trigger-kind"

// triggerKindOf returns the API kind of a trigger object for labelling.
func triggerKindOf(trigger client.Object) string {
	switch trigger.(type) {
	case *triggersv1.PiTrigger:
		return "PiTrigger"
	case *triggersv1.HTTPTrigger:
		return "HTTPTrigger"
	default:
		return trigger.GetObjectKind().GroupVersionKind().Kind
	}
}

// triggerRefNameOf returns the metric label value for a trigger:
// "namespace/name", matching the reconcile request key used by the
// controllers.
func triggerRefNameOf(trigger client.Object) string {
	return trigger.GetNamespace() + "/" + trigger.GetName()
}

// listOwnedMailboxes returns the mailbox ConfigMaps owned by this trigger
// incarnation, read through reader (callers pass the uncached API reader so a
// freshly written entry is never missed). Mailboxes of a same-name trigger of
// another incarnation or kind are filtered out by the controller ownerRef.
func listOwnedMailboxes(ctx context.Context, reader client.Reader, trigger client.Object) ([]corev1.ConfigMap, error) {
	mailboxes := &corev1.ConfigMapList{}
	if err := reader.List(ctx, mailboxes,
		client.InNamespace(trigger.GetNamespace()),
		client.MatchingLabels{
			piTriggerMailboxLabel:     "true",
			piTriggerTriggerNameLabel: trigger.GetName(),
		},
	); err != nil {
		return nil, fmt.Errorf("list object mailboxes: %w", err)
	}
	owned := mailboxes.Items[:0]
	for i := range mailboxes.Items {
		if mailboxOwnedBy(&mailboxes.Items[i], trigger) {
			owned = append(owned, mailboxes.Items[i])
		}
	}
	return owned, nil
}

func mailboxObjectKey(objectNamespace, objectName string) string {
	return objectNamespace + "/" + objectName
}

// watchedObjectIdentity returns the (namespace, name) identity used for the
// mailbox, the object lock and the Job annotation. Cluster-scoped objects have
// no namespace of their own, so the trigger's namespace is substituted — every
// caller MUST go through this helper so the three artefacts agree.
func watchedObjectIdentity(trigger client.Object, obj map[string]interface{}) (string, string) {
	ns := objectNamespaceOf(obj)
	if ns == "" && trigger != nil {
		ns = trigger.GetNamespace()
	}
	return ns, objectNameOf(obj)
}

// objectBookkeepingHash derives the per-(trigger incarnation, object) hash
// used for mailbox and lock names. The trigger UID is part of the material so
// a trigger deleted and recreated under the same name gets fresh mailboxes
// and locks instead of inheriting (or being garbage-collected together with)
// the old incarnation's queue.
func objectBookkeepingHash(trigger client.Object, objectNamespace, objectName string) string {
	return shortHash(strings.Join([]string{trigger.GetName(), string(trigger.GetUID()), objectNamespace, objectName}, "|"))
}

// mailboxName is the deterministic ConfigMap name for the per-object mailbox.
func mailboxName(trigger client.Object, objectNamespace, objectName string) string {
	return buildPiTriggerResourceName(trigger.GetName(), objectBookkeepingHash(trigger, objectNamespace, objectName), "mailbox")
}

// objectLockName is the deterministic coordination Lease name that serializes
// dispatch for one watched object. It must differ from the mailbox name.
func objectLockName(trigger client.Object, objectNamespace, objectName string) string {
	return buildPiTriggerResourceName(trigger.GetName(), objectBookkeepingHash(trigger, objectNamespace, objectName), "lock")
}

// mailboxOwnedBy reports whether cm belongs to this trigger incarnation. The
// name already embeds the UID, so a mismatch means a hash collision or an
// object created by something else; either way it must not be read or
// written as this trigger's queue. Triggers without a UID (unit tests, dry
// construction) cannot be validated and are accepted.
func mailboxOwnedBy(cm *corev1.ConfigMap, trigger client.Object) bool {
	if trigger.GetUID() == "" {
		return true
	}
	return metav1.IsControlledBy(cm, trigger)
}

// errForeignMailbox is returned when a mailbox ConfigMap with the expected
// name exists but is not owned by the trigger incarnation.
var errForeignMailbox = errors.New("mailbox ConfigMap is not owned by this trigger incarnation")

// mailboxEntryKey builds the ConfigMap data key for an entry. ConfigMap keys
// must match [-._a-zA-Z0-9]+; the prefix plus zero-padded numeric RV satisfies
// this and yields FIFO lexical ordering.
func mailboxEntryKey(resourceVersion string) string {
	return mailboxEntryKeyPrefix + padResourceVersion(resourceVersion)
}

// padResourceVersion left-pads a numeric RV so lexical order equals numeric
// order. Non-numeric RVs are left as-is (still stable, just not numeric-sorted).
func padResourceVersion(rv string) string {
	if _, err := strconv.ParseUint(rv, 10, 64); err != nil {
		return rv
	}
	if len(rv) >= mailboxRVPadWidth {
		return rv
	}
	return strings.Repeat("0", mailboxRVPadWidth-len(rv)) + rv
}

// mailboxRVLess reports whether RV a sorts before RV b. Ordering is numeric for
// numeric RVs (so "9" < "10"), falling back to lexical for anything else.
func mailboxRVLess(a, b string) bool {
	ai, aerr := strconv.ParseUint(a, 10, 64)
	bi, berr := strconv.ParseUint(b, 10, 64)
	if aerr == nil && berr == nil {
		return ai < bi
	}
	return a < b
}

// enqueueMailboxEvent durably appends an event to the per-object mailbox. It is
// idempotent per resourceVersion: re-enqueueing an RV that is already queued
// overwrites that entry in place rather than duplicating it, so watch replays
// cannot inflate the queue. The mailbox ConfigMap is created on first use and
// owned by the trigger so it is garbage-collected with it.
func enqueueMailboxEvent(ctx context.Context, cl client.Client, trigger client.Object, entry piTriggerMailboxEntry) error {
	if entry.ResourceVersion == "" {
		return fmt.Errorf("mailbox entry has no resourceVersion")
	}
	objectNamespace, objectName := watchedObjectIdentity(trigger, entry.Object)
	if objectName == "" {
		return fmt.Errorf("mailbox entry has no object name")
	}
	name := mailboxName(trigger, objectNamespace, objectName)
	key := client.ObjectKey{Namespace: trigger.GetNamespace(), Name: name}

	payload, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal mailbox entry: %w", err)
	}

	for attempt := 0; attempt < 3; attempt++ {
		current := &corev1.ConfigMap{}
		err := cl.Get(ctx, key, current)
		if apierrors.IsNotFound(err) {
			created := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      name,
					Namespace: trigger.GetNamespace(),
					Labels: map[string]string{
						piTriggerMailboxLabel:     "true",
						piTriggerTriggerNameLabel: trigger.GetName(),
						triggerKindLabel:          triggerKindOf(trigger),
					},
					Annotations: map[string]string{
						piTriggerMailboxObjectKeyAnnotation: mailboxObjectKey(objectNamespace, objectName),
					},
				},
				Data: map[string]string{
					mailboxEntryKey(entry.ResourceVersion): string(payload),
				},
			}
			if err := controllerutil.SetControllerReference(trigger, created, cl.Scheme()); err != nil {
				return err
			}
			if createErr := cl.Create(ctx, created); createErr != nil {
				if apierrors.IsAlreadyExists(createErr) || apierrors.IsConflict(createErr) {
					continue
				}
				return createErr
			}
			return nil
		}
		if err != nil {
			return err
		}
		if !mailboxOwnedBy(current, trigger) {
			return fmt.Errorf("%w: %s/%s", errForeignMailbox, key.Namespace, key.Name)
		}

		patched := current.DeepCopy()
		if patched.Data == nil {
			patched.Data = map[string]string{}
		}
		patched.Data[mailboxEntryKey(entry.ResourceVersion)] = string(payload)
		if err := cl.Patch(ctx, patched, client.MergeFromWithOptions(current, client.MergeFromWithOptimisticLock{})); err != nil {
			if apierrors.IsConflict(err) {
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("failed to enqueue mailbox event for %s/%s after retries", key.Namespace, key.Name)
}

// peekMailboxHead returns the lowest-resourceVersion (oldest) pending entry.
// found is false when the mailbox does not exist or has no entries.
func peekMailboxHead(ctx context.Context, cl client.Client, trigger client.Object, objectNamespace, objectName string) (piTriggerMailboxEntry, bool, error) {
	cm := &corev1.ConfigMap{}
	key := client.ObjectKey{Namespace: trigger.GetNamespace(), Name: mailboxName(trigger, objectNamespace, objectName)}
	if err := cl.Get(ctx, key, cm); err != nil {
		if apierrors.IsNotFound(err) {
			return piTriggerMailboxEntry{}, false, nil
		}
		return piTriggerMailboxEntry{}, false, err
	}
	if !mailboxOwnedBy(cm, trigger) {
		return piTriggerMailboxEntry{}, false, nil
	}
	keys := sortedMailboxKeys(cm.Data)
	if len(keys) == 0 {
		return piTriggerMailboxEntry{}, false, nil
	}
	entry := piTriggerMailboxEntry{}
	if err := json.Unmarshal([]byte(cm.Data[keys[0]]), &entry); err != nil {
		return piTriggerMailboxEntry{}, false, fmt.Errorf("decode mailbox head %s: %w", keys[0], err)
	}
	return entry, true, nil
}

// dequeueMailboxHead removes the head entry, but only when the head's
// resourceVersion matches expectRV. A mismatch is a no-op (not an error): it
// fences a stale drain against a head that has already advanced, so two drains
// can never pop the same event twice. The empty mailbox ConfigMap is deleted.
func dequeueMailboxHead(ctx context.Context, cl client.Client, trigger client.Object, objectNamespace, objectName, expectRV string) error {
	key := client.ObjectKey{Namespace: trigger.GetNamespace(), Name: mailboxName(trigger, objectNamespace, objectName)}
	for attempt := 0; attempt < 3; attempt++ {
		current := &corev1.ConfigMap{}
		err := cl.Get(ctx, key, current)
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if !mailboxOwnedBy(current, trigger) {
			// Never pop from (or delete) a queue that belongs to another
			// incarnation; its owner's garbage collection handles it.
			return nil
		}
		keys := sortedMailboxKeys(current.Data)
		if len(keys) == 0 {
			return deleteMailboxIfEmpty(ctx, cl, current)
		}
		head := piTriggerMailboxEntry{}
		if err := json.Unmarshal([]byte(current.Data[keys[0]]), &head); err != nil {
			return fmt.Errorf("decode mailbox head %s: %w", keys[0], err)
		}
		if head.ResourceVersion != expectRV {
			// Head already advanced past expectRV; nothing to do.
			return nil
		}

		patched := current.DeepCopy()
		delete(patched.Data, keys[0])
		if len(patched.Data) == 0 {
			// Removing the last entry: delete the whole mailbox, but only the
			// exact revision we inspected. A concurrent enqueue bumps the
			// resourceVersion, the precondition fails with Conflict and we
			// re-read instead of destroying the freshly accepted event.
			if err := deleteMailboxRevision(ctx, cl, current); err != nil {
				if apierrors.IsConflict(err) {
					continue
				}
				return err
			}
			return nil
		}
		if err := cl.Patch(ctx, patched, client.MergeFromWithOptions(current, client.MergeFromWithOptimisticLock{})); err != nil {
			if apierrors.IsConflict(err) {
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("failed to dequeue mailbox head for %s/%s after retries", key.Namespace, key.Name)
}

// mailboxDepth reports how many events are pending for the object.
func mailboxDepth(ctx context.Context, cl client.Client, trigger client.Object, objectNamespace, objectName string) (int, error) {
	cm := &corev1.ConfigMap{}
	key := client.ObjectKey{Namespace: trigger.GetNamespace(), Name: mailboxName(trigger, objectNamespace, objectName)}
	if err := cl.Get(ctx, key, cm); err != nil {
		if apierrors.IsNotFound(err) {
			return 0, nil
		}
		return 0, err
	}
	return len(cm.Data), nil
}

// sortedMailboxKeys returns entry keys ordered by their resourceVersion.
func sortedMailboxKeys(data map[string]string) []string {
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return mailboxRVLess(unpadResourceVersion(keys[i]), unpadResourceVersion(keys[j]))
	})
	return keys
}

// unpadResourceVersion strips the mailbox prefix and zero-padding back to the
// raw resourceVersion for ordering comparisons.
func unpadResourceVersion(key string) string {
	return strings.TrimLeft(strings.TrimPrefix(key, mailboxEntryKeyPrefix), "0")
}

// deleteMailboxIfEmpty removes an empty mailbox revision. Conflicts (someone
// enqueued meanwhile) and NotFound are not errors: the mailbox is simply live.
func deleteMailboxIfEmpty(ctx context.Context, cl client.Client, cm *corev1.ConfigMap) error {
	if len(cm.Data) != 0 {
		return nil
	}
	if err := deleteMailboxRevision(ctx, cl, cm); err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
		return err
	}
	return nil
}

// deleteMailboxRevision deletes cm only if the server still holds exactly the
// UID and resourceVersion we observed. NotFound is treated as success because
// the goal (no stale mailbox) is met either way.
func deleteMailboxRevision(ctx context.Context, cl client.Client, cm *corev1.ConfigMap) error {
	uid := cm.UID
	rv := cm.ResourceVersion
	err := cl.Delete(ctx, cm, &client.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &rv}})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// objectNamespaceOf extracts metadata.namespace from an unstructured payload.
func objectNamespaceOf(obj map[string]interface{}) string {
	if metadata, ok := obj["metadata"].(map[string]interface{}); ok {
		if ns, ok := metadata["namespace"].(string); ok {
			return ns
		}
	}
	return ""
}

// objectNameOf extracts metadata.name from an unstructured payload.
func objectNameOf(obj map[string]interface{}) string {
	if metadata, ok := obj["metadata"].(map[string]interface{}); ok {
		if name, ok := metadata["name"].(string); ok {
			return name
		}
	}
	return ""
}

// Object locks
//
// A per-object coordination Lease fences the *dispatch critical section*
// (in-flight check + Job create + mailbox pop). It is intentionally short
// lived: it is acquired, held for roughly one API round-trip and released in a
// defer. The running Job itself is the durable "in flight" marker, so nothing
// needs to hold the Lease while the Job runs and a crashed holder only blocks
// its object until the TTL elapses.
//
// Because several callers on the same pod (the watcher goroutine and the
// reconcile-driven drain) compete for the same object, the holder identity is
// unique per acquisition rather than per session — otherwise both would
// "re-acquire" the same Lease and the fence would be void. Same-pod callers are
// additionally serialized by an in-process mutex to avoid API churn.

// objectLockHolderIdentity derives a per-acquisition holder identity of the
// form <sessionHolder>/<purpose>/<nonce>. Including the session holder keeps
// the Lease attributable to a pod for debugging.
func objectLockHolderIdentity(sessionHolder, purpose string) string {
	var nonce [6]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		// Fall back to a time-based nonce; uniqueness only needs to hold among
		// concurrent callers on the same object.
		return fmt.Sprintf("%s/%s/%d", sessionHolder, purpose, time.Now().UnixNano())
	}
	return fmt.Sprintf("%s/%s/%s", sessionHolder, purpose, hex.EncodeToString(nonce[:]))
}

// tryAcquireObjectLock acquires the per-object coordination Lease on behalf of
// holderIdentity with a bounded operation context. The Lease is owned by the
// trigger and labelled with piTriggerObjectLockLabel.
func tryAcquireObjectLock(
	ctx context.Context,
	cl client.Client,
	trigger client.Object,
	objectNamespace, objectName string,
	holderIdentity string,
	now time.Time,
	leaseDuration time.Duration,
) (lease.CoordinationAcquireResult, error) {
	opCtx, cancel := lease.OperationContext(ctx)
	defer cancel()
	key := client.ObjectKey{Namespace: trigger.GetNamespace(), Name: objectLockName(trigger, objectNamespace, objectName)}
	opts := lease.CoordinationLeaseOptions{
		Labels: map[string]string{
			piTriggerObjectLockLabel:  "true",
			piTriggerTriggerNameLabel: trigger.GetName(),
			triggerKindLabel:          triggerKindOf(trigger),
		},
	}
	if cl.Scheme() != nil {
		opts.Owner = trigger
		opts.Scheme = cl.Scheme()
	}
	return lease.TryAcquireCoordinationLeaseWithOptions(opCtx, cl, key, holderIdentity, now, leaseDuration, opts)
}

// releaseObjectLock releases the per-object Lease held by holderIdentity. It
// uses a fresh bounded context so a release still succeeds from a defer whose
// parent context has already been cancelled.
func releaseObjectLock(
	cl client.Client,
	trigger client.Object,
	objectNamespace, objectName string,
	holderIdentity string,
) error {
	releaseCtx, cancel := lease.ReleaseContext()
	defer cancel()
	key := client.ObjectKey{Namespace: trigger.GetNamespace(), Name: objectLockName(trigger, objectNamespace, objectName)}
	return lease.ReleaseCoordinationLease(releaseCtx, cl, key, holderIdentity)
}

// objectLockSafetyMargin is subtracted from the object lock TTL to bound the
// critical section: work must finish this long before the Lease can legally
// be taken over by a peer, so a stale holder never commits a side effect
// (Job create, mailbox dequeue) after losing exclusivity.
const objectLockSafetyMargin = 2 * time.Second

// objectLockScope is the result of a successful object lock acquisition.
type objectLockScope struct {
	// ctx is cancelled when the lock's safe window ends. All side effects of
	// the critical section must run under it.
	ctx context.Context
	// release ends the scope and releases the Lease (idempotent).
	release func()

	cl             client.Client
	trigger        client.Object
	objectNS       string
	objectName     string
	holderIdentity string
	leaseDuration  time.Duration

	mu       sync.Mutex
	deadline time.Time
	watchdog *time.Timer
	cancel   context.CancelFunc
}

// safeDeadline returns the instant until which work under the lock is safe:
// objectLockSafetyMargin before the Lease can legally be taken over.
func safeDeadline(renewedAt time.Time, leaseDuration time.Duration) time.Time {
	if leaseDuration <= objectLockSafetyMargin {
		return renewedAt.Add(leaseDuration / 2)
	}
	return renewedAt.Add(leaseDuration - objectLockSafetyMargin)
}

// safeUntil returns the current end of the safe window.
func (s *objectLockScope) safeUntil() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deadline
}

// extend moves the safe window after a successful renewal.
func (s *objectLockScope) extend(renewedAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deadline = safeDeadline(renewedAt, s.leaseDuration)
	if s.watchdog != nil {
		s.watchdog.Reset(time.Until(s.deadline))
	}
}

// objectLockRenewInterval is the keepAlive cadence: a third of the TTL, but
// never more than half the safe window so at least one renewal attempt is
// made (and can be retried once) before the watchdog fires.
func objectLockRenewInterval(leaseDuration time.Duration) time.Duration {
	interval := leaseDuration / 3
	if safe := safeDeadline(time.Time{}, leaseDuration).Sub(time.Time{}); interval > safe/2 {
		interval = safe / 2
	}
	if interval < 200*time.Millisecond {
		interval = 200 * time.Millisecond
	}
	return interval
}

// keepAlive renews the object Lease every third of its TTL for as long as the
// scope is alive, extending the safe window each time. It is meant for
// critical sections whose length is not under the holder's control (an HTTP
// delivery with retries); short sections (create a Job, dequeue) do not need
// it. A failed or late renewal is treated as loss: the scope context is
// cancelled so the holder stops before a peer can legally take over.
func (s *objectLockScope) keepAlive(logger logr.Logger) {
	interval := objectLockRenewInterval(s.leaseDuration)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
			}
			renewStart := time.Now().UTC()
			s.mu.Lock()
			deadline := s.deadline
			s.mu.Unlock()
			renewCtx, cancel := context.WithDeadline(s.ctx, deadline)
			key := client.ObjectKey{Namespace: s.trigger.GetNamespace(), Name: objectLockName(s.trigger, s.objectNS, s.objectName)}
			renewed, err := lease.RenewCoordinationLease(renewCtx, s.cl, key, s.holderIdentity, renewStart, s.leaseDuration)
			cancel()
			if err != nil || !renewed {
				if s.ctx.Err() == nil {
					logger.Info("Object lock renewal failed; abandoning critical section", "object", mailboxObjectKey(s.objectNS, s.objectName), "error", fmt.Sprint(err))
				}
				s.cancel()
				return
			}
			s.extend(renewStart)
		}
	}()
}

// acquireObjectLockScope acquires the per-object Lease and, when successful,
// returns a context bounded by the lock's remaining safe lifetime. The caller
// must defer scope.release(). acquired=false means another holder is inside
// the critical section (no scope is returned, nothing to release).
func acquireObjectLockScope(
	ctx context.Context,
	cl client.Client,
	trigger client.Object,
	objectNamespace, objectName string,
	holderIdentity string,
	leaseDuration time.Duration,
) (*objectLockScope, bool, error) {
	acquiredAt := time.Now().UTC()
	lock, err := tryAcquireObjectLock(ctx, cl, trigger, objectNamespace, objectName, holderIdentity, acquiredAt, leaseDuration)
	if err != nil {
		return nil, false, err
	}
	if !lock.Acquired {
		return nil, false, nil
	}
	scopeCtx, cancel := context.WithCancel(ctx)
	scope := &objectLockScope{
		ctx:            scopeCtx,
		cl:             cl,
		trigger:        trigger,
		objectNS:       objectNamespace,
		objectName:     objectName,
		holderIdentity: holderIdentity,
		leaseDuration:  leaseDuration,
		deadline:       safeDeadline(acquiredAt, leaseDuration),
		cancel:         cancel,
	}
	// The watchdog enforces the safe window; keepAlive may push it forward.
	scope.watchdog = time.AfterFunc(time.Until(scope.deadline), cancel)
	var once sync.Once
	scope.release = func() {
		once.Do(func() {
			scope.mu.Lock()
			scope.watchdog.Stop()
			scope.mu.Unlock()
			cancel()
			if err := releaseObjectLock(cl, trigger, objectNamespace, objectName, holderIdentity); err != nil {
				logf.FromContext(ctx).Error(err, "Object lock release failed", "object", mailboxObjectKey(objectNamespace, objectName))
			}
		})
	}
	return scope, true, nil
}

// keyedMutex provides one mutex per string key. It serializes same-process
// callers (watcher goroutine vs. reconcile drain) on an object before they
// contend for the durable Lease, which keeps API conflicts rare.
type keyedMutex struct {
	mu    sync.Mutex
	locks map[string]*keyedMutexEntry
}

type keyedMutexEntry struct {
	mu   sync.Mutex
	refs int
}

// Lock acquires the mutex for key and returns its unlock function.
func (k *keyedMutex) Lock(key string) func() {
	k.mu.Lock()
	if k.locks == nil {
		k.locks = map[string]*keyedMutexEntry{}
	}
	entry, ok := k.locks[key]
	if !ok {
		entry = &keyedMutexEntry{}
		k.locks[key] = entry
	}
	entry.refs++
	k.mu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		k.mu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(k.locks, key)
		}
		k.mu.Unlock()
	}
}

// errStaleTriggerIncarnation is returned when a trigger looked up by name is a
// different incarnation (UID) than the one the caller was working on.
var errStaleTriggerIncarnation = errors.New("trigger was replaced by another incarnation")

// requestMailboxDrainAttempts bounds the optimistic-lock retries of
// requestMailboxDrain; the stamp is a hint, so persistent contention is
// returned to the caller instead of spinning.
const requestMailboxDrainAttempts = 5

// requestMailboxDrain stamps the drain-request annotation on the PiTrigger so
// its reconcile drains every per-object mailbox. It always rewrites the value
// (a timestamp) so successive requests each produce a fresh reconcile event
// even if a previous stamp lingers. Callers: the Job controller on every
// terminal worker Job, and the watcher whenever it durably queues an event
// without a guaranteed future wake-up.
//
// trigger is an (otherwise empty) typed object carrying namespace and name;
// it is read into a copy so any trigger kind can be stamped.
//
// expectedUID pins the stamp to the trigger incarnation the caller observed:
// when the name now resolves to a replacement trigger the stamp is NOT
// written and errStaleTriggerIncarnation is returned (an empty expectedUID
// skips the check). The patch carries an optimistic-lock precondition and is
// retried on Conflict. NotFound (trigger gone) is returned to the caller.
func requestMailboxDrain(ctx context.Context, cl client.Client, trigger client.Object, expectedUID types.UID) error {
	key := client.ObjectKeyFromObject(trigger)
	var lastErr error
	for attempt := 0; attempt < requestMailboxDrainAttempts; attempt++ {
		current, ok := trigger.DeepCopyObject().(client.Object)
		if !ok {
			return fmt.Errorf("trigger %T does not implement client.Object", trigger)
		}
		if err := cl.Get(ctx, key, current); err != nil {
			return err
		}
		if expectedUID != "" && current.GetUID() != expectedUID {
			return fmt.Errorf("%w: %s has uid %q, want %q", errStaleTriggerIncarnation, key, current.GetUID(), expectedUID)
		}
		updated, _ := current.DeepCopyObject().(client.Object)
		annotations := updated.GetAnnotations()
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[piTriggerWorkerFinishedRequeueAnnotation] = time.Now().UTC().Format(time.RFC3339Nano)
		updated.SetAnnotations(annotations)
		err := cl.Patch(ctx, updated, client.MergeFromWithOptions(current, client.MergeFromWithOptimisticLock{}))
		if err == nil || !apierrors.IsConflict(err) {
			return err
		}
		lastErr = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return lastErr
}

// isControllerInternalObject reports whether obj is bookkeeping created by the
// trigger controllers themselves: mailbox ConfigMaps, per-object lock Leases
// and session Leases. Such objects must never be treated as watch events, or a
// trigger watching ConfigMaps/Leases would recursively dispatch work for its
// own queues and locks (every dispatch creates a lock, which is an event, …).
func isControllerInternalObject(obj *unstructured.Unstructured) bool {
	if obj == nil {
		return false
	}
	labels := obj.GetLabels()
	for _, l := range []string{piTriggerMailboxLabel, piTriggerObjectLockLabel, sessionLeaseLabel} {
		if _, ok := labels[l]; ok {
			return true
		}
	}
	return false
}
