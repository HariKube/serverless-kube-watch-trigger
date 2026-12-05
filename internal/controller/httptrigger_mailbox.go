package controller

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"text/template"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/lease"
)

// HTTPTrigger durable delivery (object serialization).
//
// With spec.lease.objectSerialization enabled an HTTPTrigger reuses the
// PiTrigger mailbox: the reader persists every accepted watch event into the
// per-object mailbox ConfigMap before acknowledging it, and delivery workers
// drain mailboxes under the per-object Lease, one event at a time, in
// resourceVersion order. The mailbox is the source of truth for "not yet
// delivered": a restart or failover simply re-scans the owned mailboxes.
//
// Guarantees within this mode: no accepted event is lost on restart or
// failover; deliveries for the same object are serialized and ordered;
// duplicates are confined to the boundary where a delivery completed but the
// dequeue did not land (lock lost in between), which yields at-least-once.

const (
	// mailboxBacklogScanInterval is the anti-entropy period of a durable session
	// of either controller (see startMailboxBacklogScanner).
	mailboxBacklogScanInterval = time.Minute
	// httpEnqueueRetryDelay paces reader retries when a mailbox write fails.
	// The reader blocks (back-pressure on the watch stream) rather than drop.
	httpEnqueueRetryDelay = time.Second
	// httpObjectBusyRetryBudget caps how long a worker keeps retrying an
	// object whose lock is held elsewhere before leaving it to the scanner.
	httpObjectBusyRetryBudget = 2 * time.Minute
	// httpLockPurposeDeliver tags object Lease holders of HTTP deliveries.
	httpLockPurposeDeliver = "deliver"
)

// defaultContentType is used when spec.body.contentType is empty.
const defaultContentType = "application/json"

var errHTTPObjectBusy = errors.New("object lock is held by another holder")

// httpTaskRenderer turns a watched object into a fully rendered delivery
// task. It is the single rendering path for both the in-memory queue and the
// durable mailbox, so a mailbox entry replays exactly what a live event would
// have delivered.
type httpTaskRenderer struct {
	spec              *triggersv1.HTTPTriggerSpec
	compiledTemplates map[string]*template.Template
	headerSecrets     map[string]string
	signature         []byte
	serviceScheme     string
	servicePort       int32
}

// render builds the task for object. The returned error is a rendering error
// (URL, body or header template); callers skip such events.
func (h *httpTaskRenderer) render(eventType string, object map[string]interface{}) (httpDeliveryTask, error) {
	metadata, ok := object["metadata"].(map[string]interface{})
	if !ok {
		return httpDeliveryTask{}, errors.New("object metadata is missing or invalid")
	}

	url, err := buildTriggerURL(h.spec.URL, h.compiledTemplates, object, h.serviceScheme, h.servicePort)
	if err != nil {
		return httpDeliveryTask{}, fmt.Errorf("URL build failed: %w", err)
	}

	body := ""
	if h.spec.Body.Template != "" {
		body, err = renderTemplateToString(h.compiledTemplates, "body_template", object)
		if err != nil {
			return httpDeliveryTask{}, fmt.Errorf("body template rendering failed: %w", err)
		}
	}

	contentType := defaultContentType
	if h.spec.Body.ContentType != "" {
		contentType = h.spec.Body.ContentType
	}
	headers, err := buildTriggerHeaders(contentType, h.spec.Headers, h.headerSecrets, h.compiledTemplates, object)
	if err != nil {
		return httpDeliveryTask{}, fmt.Errorf("header rendering failed: %w", err)
	}

	if h.spec.Body.Signature.HMAC != nil {
		var hashFn func() hash.Hash
		switch h.spec.Body.Signature.HMAC.HashType {
		case triggersv1.SignatureHashTypeSHA256:
			hashFn = sha256.New
		case triggersv1.SignatureHashTypeSHA512:
			hashFn = sha512.New
		}
		hasher := hmac.New(hashFn, h.signature)
		_, _ = hasher.Write([]byte(body))
		headers[h.spec.Body.Signature.Header] = hex.EncodeToString(hasher.Sum(nil))
	}

	rv, _ := metadata["resourceVersion"].(string)
	return httpDeliveryTask{
		eventType: eventType,
		metadata:  metadata,
		method:    methodOrDefault(h.spec.Method),
		url:       url,
		body:      body,
		headers:   headers,
		rv:        rv,
	}, nil
}

// httpMailboxDrainer delivers the mailbox of one object at a time under its
// Lease. deliver performs one delivery attempt cycle (sustained-failure gate,
// HTTP retries, failure bookkeeping, failure back-off sleep) and reports
// whether the delivery succeeded; it must return promptly once ctx is done.
type httpMailboxDrainer struct {
	logger         logr.Logger
	cl             client.Client
	trigger        *triggersv1.HTTPTrigger
	holderIdentity string
	lockDuration   time.Duration
	render         func(eventType string, object map[string]interface{}) (httpDeliveryTask, error)
	deliver        func(ctx context.Context, task httpDeliveryTask) bool
}

// drainObject delivers every queued event of the object in order and returns
// once the mailbox is empty. It re-acquires the lock when the critical section
// expires mid-backlog, returns errHTTPObjectBusy when another holder owns the
// object, and ctx.Err() when the session ends.
func (d *httpMailboxDrainer) drainObject(ctx context.Context, objectNamespace, objectName string) error {
	for ctx.Err() == nil {
		scope, acquired, err := acquireObjectLockScope(ctx, d.cl, d.trigger, objectNamespace, objectName, d.holderIdentity, d.lockDuration)
		if err != nil {
			return err
		}
		if !acquired {
			recordMailboxLockConflict(triggerKindOf(d.trigger), triggerRefNameOf(d.trigger))
			return errHTTPObjectBusy
		}
		scope.keepAlive(d.logger)
		empty, err := d.drainLocked(scope, objectNamespace, objectName)
		scope.release()
		if err != nil || empty {
			return err
		}
		// The lock expired (or renewal failed) with work left: take it again.
	}
	return ctx.Err()
}

// drainLocked runs the critical section. empty reports whether the mailbox was
// drained to completion; (false, nil) means the lock scope ended first.
func (d *httpMailboxDrainer) drainLocked(scope *objectLockScope, objectNamespace, objectName string) (bool, error) {
	ctx := scope.ctx
	key := mailboxObjectKey(objectNamespace, objectName)
	lostOr := func(err error) (bool, error) {
		if ctx.Err() != nil {
			return false, nil
		}
		return false, err
	}
	for {
		entry, found, err := peekMailboxHead(ctx, d.cl, d.trigger, objectNamespace, objectName)
		if err != nil {
			return lostOr(err)
		}
		if !found {
			return true, nil
		}

		task, err := d.render(entry.EventType, entry.Object)
		if err != nil {
			// Same outcome the live path has for unrenderable events: skip.
			// The entry is removed so it cannot wedge the queue.
			d.logger.Error(err, "Skipping queued event because rendering failed", "object", key, "eventType", entry.EventType, "resourceVersion", entry.ResourceVersion)
		} else {
			task.rv = entry.ResourceVersion
			for !d.deliver(ctx, task) {
				if ctx.Err() != nil {
					return false, nil
				}
			}
		}

		if err := dequeueMailboxHead(ctx, d.cl, d.trigger, objectNamespace, objectName, entry.ResourceVersion); err != nil {
			return lostOr(err)
		}
		recordMailboxDequeue(triggerKindOf(d.trigger), triggerRefNameOf(d.trigger))
	}
}

// drainWithRetry is the worker entry point for one object hint: it retries
// a busy object with jitter for a bounded budget and otherwise leaves the
// backlog to the periodic scan.
func (d *httpMailboxDrainer) drainWithRetry(ctx context.Context, objectKey string) {
	objectNamespace, objectName := splitMailboxObjectKey(objectKey)
	kind := triggerKindOf(d.trigger)
	triggerRefName := triggerRefNameOf(d.trigger)
	deadline := time.Now().Add(httpObjectBusyRetryBudget)
	for {
		err := d.drainObject(ctx, objectNamespace, objectName)
		switch {
		case err == nil, ctx.Err() != nil:
			recordMailboxDrain(kind, triggerRefName, metricMailboxDrainDispatched)
			return
		case errors.Is(err, errHTTPObjectBusy):
			recordMailboxDrain(kind, triggerRefName, metricMailboxDrainBusy)
			if time.Now().After(deadline) {
				d.logger.V(1).Info("Object stays locked elsewhere; leaving it to the backlog scan", "object", objectKey)
				return
			}
			if !sleepContext(ctx, lease.ConflictRetryDelay()) {
				return
			}
		default:
			recordMailboxDrain(kind, triggerRefName, metricResultError)
			d.logger.Error(err, "Mailbox drain failed; the backlog scan will retry", "object", objectKey)
			return
		}
	}
}

// errMailboxEntryRejected wraps an API error that no amount of retrying will
// fix for this particular event (the entry does not fit the ConfigMap size
// limit, or the API server rejects the document as invalid). The caller must
// decide what to do with the event; retrying would wedge the reader forever.
var errMailboxEntryRejected = errors.New("mailbox entry rejected by the API server")

// isTerminalMailboxError reports whether err is a client-side rejection of
// the write itself, as opposed to a transient server/network condition.
func isTerminalMailboxError(err error) bool {
	return apierrors.IsRequestEntityTooLargeError(err) || apierrors.IsInvalid(err) || apierrors.IsBadRequest(err)
}

// enqueueWithBackpressure persists one accepted event, blocking the caller
// until the write lands or ctx ends. It returns nil when the write landed, the
// context error when ctx ended, and an error wrapping errMailboxEntryRejected
// when the API server permanently rejected this entry (see
// isTerminalMailboxError); only the last case leaves the event unpersisted
// while the session continues.
func enqueueWithBackpressure(ctx context.Context, logger logr.Logger, cl client.Client, trigger client.Object, entry piTriggerMailboxEntry) error {
	for {
		err := enqueueMailboxEvent(ctx, cl, trigger, entry)
		if err == nil {
			recordMailboxEnqueue(triggerKindOf(trigger), triggerRefNameOf(trigger))
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		objectKey := mailboxObjectKey(objectNamespaceOf(entry.Object), objectNameOf(entry.Object))
		if isTerminalMailboxError(err) {
			return fmt.Errorf("%w: object %s resourceVersion %s: %w", errMailboxEntryRejected, objectKey, entry.ResourceVersion, err)
		}
		logger.Error(err, "Mailbox write failed; retrying before reading further events", "object", objectKey, "resourceVersion", entry.ResourceVersion)
		if !sleepContext(ctx, httpEnqueueRetryDelay) {
			return ctx.Err()
		}
	}
}

// reportRejectedMailboxEntry records a permanently rejected mailbox write:
// a Warning event on the trigger and an error log. The event is dropped from
// the durable path (its resourceVersion is still checkpointed by the caller
// so the stream does not replay it on restart and hit the same rejection).
func reportRejectedMailboxEntry(logger logr.Logger, recorder record.EventRecorder, trigger client.Object, triggerRefName string, entry piTriggerMailboxEntry, err error) {
	objectKey := mailboxObjectKey(objectNamespaceOf(entry.Object), objectNameOf(entry.Object))
	recordMailboxDrop(triggerKindOf(trigger), triggerRefName)
	logger.Error(err, "Mailbox write permanently rejected; dropping event from the durable queue", "object", objectKey, "resourceVersion", entry.ResourceVersion)
	if recorder == nil {
		return
	}
	recorder.Eventf(trigger, corev1.EventTypeWarning, triggerEventReasonMailboxRejected,
		"Durable queue write rejected for %s: object=%s resourceVersion=%s eventType=%s error=%q (event dropped; usually the watched object exceeds the ConfigMap size limit)",
		triggerRefName, objectKey, entry.ResourceVersion, entry.EventType, err.Error())
}

// ackDrainRequestAnnotation removes the drain-request stamp from obj when it
// still carries exactly stamp (optimistic lock; a newer stamp survives).
func ackDrainRequestAnnotation(ctx context.Context, cl client.Client, obj client.Object, stamp string) error {
	if obj.GetAnnotations()[piTriggerWorkerFinishedRequeueAnnotation] != stamp {
		return nil
	}
	latest := obj.DeepCopyObject().(client.Object)
	updated := latest.DeepCopyObject().(client.Object)
	annotations := updated.GetAnnotations()
	delete(annotations, piTriggerWorkerFinishedRequeueAnnotation)
	if annotations == nil {
		annotations = map[string]string{}
	}
	updated.SetAnnotations(annotations)
	return cl.Patch(ctx, updated, client.MergeFromWithOptions(latest, client.MergeFromWithOptimisticLock{}))
}

// startMailboxBacklogScanner runs the durable-mode recovery loop for a
// session of either controller: it lists the trigger's mailboxes (uncached) at
// start, on request (session.requestBacklogScan from the preflight stamp or
// lost hints) and periodically, and hints every non-empty one to the workers.
// This is what turns "persisted" into "eventually dispatched" after crashes,
// failovers, lock contention and maxJobs waits, and it runs for every session
// regardless of how it was started (reconcile or WatchInit).
func startMailboxBacklogScanner(ctx context.Context, logger logr.Logger, controller string, reader client.Reader, session *triggerSession, trigger client.Object, hint func(objectKey string) bool) {
	scan := func() bool {
		mailboxes, err := listOwnedMailboxes(ctx, reader, trigger)
		if err != nil {
			if ctx.Err() == nil {
				logger.Error(err, "Mailbox backlog scan failed")
			}
			return ctx.Err() == nil
		}
		for i := range mailboxes {
			if len(mailboxes[i].Data) == 0 {
				continue
			}
			if !hint(mailboxes[i].Annotations[piTriggerMailboxObjectKeyAnnotation]) {
				return false
			}
		}
		return true
	}
	var backlog <-chan struct{}
	if session != nil {
		backlog = session.backlog
	}
	recordWatcherGoroutineStart(controller)
	go func() {
		defer recordWatcherGoroutineDone(controller)
		ticker := time.NewTicker(mailboxBacklogScanInterval)
		defer ticker.Stop()
		if !scan() {
			return
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-backlog:
			case <-ticker.C:
			}
			if !scan() {
				return
			}
		}
	}()
}
