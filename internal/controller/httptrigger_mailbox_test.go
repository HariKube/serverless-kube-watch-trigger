package controller

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"text/template"
	"time"

	"github.com/go-logr/logr"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlclientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
)

// Durable HTTPTrigger delivery: the mailbox + object Lease path shared with
// PiTrigger, exercised through the HTTP drainer.

const httpDrainTestRef = "default/http-durable"

func newDurableHTTPTrigger() *triggersv1.HTTPTrigger {
	return &triggersv1.HTTPTrigger{
		ObjectMeta: metav1.ObjectMeta{Name: "http-durable", Namespace: "default", UID: types.UID("uid-http-durable")},
		Spec: triggersv1.HTTPTriggerSpec{
			TriggerSpec: triggersv1.TriggerSpec{
				Resource:   metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
				Namespaces: []string{"default"},
			},
			HTTP: triggersv1.HTTP{URL: triggersv1.URL{Static: ptr.To("http://example.invalid/hook")}},
		},
	}
}

func httpMailboxEntry(name, rv string) piTriggerMailboxEntry {
	return piTriggerMailboxEntry{
		EventType:       "MODIFIED",
		ResourceVersion: rv,
		Object: map[string]interface{}{
			"apiVersion": "v1", "kind": "ConfigMap",
			"metadata": map[string]interface{}{"name": name, "namespace": "default", "resourceVersion": rv},
		},
	}
}

// recordingDeliverer is a deliver func that records resourceVersions and can
// be told to fail the first n attempts.
type recordingDeliverer struct {
	mu        sync.Mutex
	delivered []string
	failFirst int
	attempts  int
	onAttempt func(ctx context.Context, attempt int)
}

func (d *recordingDeliverer) deliver(ctx context.Context, task httpDeliveryTask) bool {
	d.mu.Lock()
	d.attempts++
	attempt := d.attempts
	d.mu.Unlock()
	if d.onAttempt != nil {
		d.onAttempt(ctx, attempt)
	}
	if ctx.Err() != nil {
		return false
	}
	if attempt <= d.failFirst {
		return false
	}
	d.mu.Lock()
	d.delivered = append(d.delivered, task.rv)
	d.mu.Unlock()
	return true
}

func (d *recordingDeliverer) rvs() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.delivered...)
}

// assertObjectLockFree checks the per-object Lease was released (holder
// cleared) so a peer can take the object over immediately.
func assertObjectLockFree(t *testing.T, cl client.Client, trigger client.Object, objectName string) {
	t.Helper()
	var l coordinationv1.Lease
	if err := cl.Get(context.Background(), client.ObjectKey{Namespace: trigger.GetNamespace(), Name: objectLockName(trigger, "default", objectName)}, &l); err != nil {
		t.Fatal(err)
	}
	if l.Spec.HolderIdentity != nil && *l.Spec.HolderIdentity != "" {
		t.Fatalf("expected the object lock to be released, still held by %q", *l.Spec.HolderIdentity)
	}
}

func newHTTPDrainer(cl client.Client, trigger *triggersv1.HTTPTrigger, deliver func(context.Context, httpDeliveryTask) bool) *httpMailboxDrainer {
	return &httpMailboxDrainer{
		logger:         logr.Discard(),
		cl:             cl,
		trigger:        trigger,
		holderIdentity: objectLockHolderIdentity(triggerSessionHolderIdentity("httptrigger", httpDrainTestRef), httpLockPurposeDeliver),
		lockDuration:   30 * time.Second,
		render: func(eventType string, object map[string]interface{}) (httpDeliveryTask, error) {
			md, _ := object["metadata"].(map[string]interface{})
			rv, _ := md["resourceVersion"].(string)
			return httpDeliveryTask{eventType: eventType, metadata: md, rv: rv}, nil
		},
		deliver: deliver,
	}
}

func TestHTTPTaskRendererRendersURLBodyHeadersAndSignature(t *testing.T) {
	trigger := newDurableHTTPTrigger()
	trigger.Spec.URL = triggersv1.URL{Template: ptr.To("http://example.invalid/{{ .metadata.name }}")}
	trigger.Spec.Body = triggersv1.Body{
		Template:  `{"name":"{{ .metadata.name }}"}`,
		Signature: triggersv1.Signature{Header: "X-Sig", HMAC: &triggersv1.HMAC{HashType: triggersv1.SignatureHashTypeSHA256}},
	}
	trigger.Spec.Headers = triggersv1.Headers{Static: map[string]string{"X-Static": "yes"}}
	compiled := map[string]*template.Template{}
	if err := compileSharedTemplates(compiled, trigger.Spec.EventFilter, trigger.Spec.URL, trigger.Spec.Headers); err != nil {
		t.Fatalf("compile templates: %v", err)
	}
	if err := addCompiledTemplate(compiled, "body_template", trigger.Spec.Body.Template, template.FuncMap{"toJson": toJson}); err != nil {
		t.Fatalf("compile body: %v", err)
	}
	renderer := &httpTaskRenderer{spec: &trigger.Spec, compiledTemplates: compiled, signature: []byte("k")}
	task, err := renderer.render("ADDED", httpMailboxEntry("cm-a", "7").Object)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if task.url != "http://example.invalid/cm-a" || task.body != `{"name":"cm-a"}` || task.rv != "7" || task.method != "POST" {
		t.Fatalf("unexpected task: %+v", task)
	}
	if task.headers["X-Static"] != "yes" || task.headers["X-Sig"] == "" || task.headers["Content-Type"] != defaultContentType {
		t.Fatalf("unexpected headers: %+v", task.headers)
	}
	if _, err := renderer.render("ADDED", map[string]interface{}{}); err == nil {
		t.Fatal("expected error for object without metadata")
	}
}

// TestHTTPMailboxDrainerDeliversInOrderAndEmptiesMailbox: three queued events
// are delivered in resourceVersion order, each dequeued after success, and
// the mailbox ConfigMap is gone at the end.
func TestHTTPMailboxDrainerDeliversInOrderAndEmptiesMailbox(t *testing.T) {
	ctx := context.Background()
	trigger := newDurableHTTPTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).Build()
	for _, rv := range []string{"10", "2", "33"} { // enqueue out of order
		if err := enqueueMailboxEvent(ctx, cl, trigger, httpMailboxEntry("cm-a", rv)); err != nil {
			t.Fatalf("enqueue %s: %v", rv, err)
		}
	}
	rec := &recordingDeliverer{}
	d := newHTTPDrainer(cl, trigger, rec.deliver)
	if err := d.drainObject(ctx, "default", "cm-a"); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if got := rec.rvs(); len(got) != 3 || got[0] != "2" || got[1] != "10" || got[2] != "33" {
		t.Fatalf("expected ordered delivery [2 10 33], got %v", got)
	}
	err := cl.Get(ctx, client.ObjectKey{Namespace: "default", Name: mailboxName(trigger, "default", "cm-a")}, &corev1.ConfigMap{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected mailbox to be deleted after drain, got %v", err)
	}
	assertObjectLockFree(t, cl, trigger, "cm-a")
}

// TestHTTPMailboxDrainerKeepsEntryUntilDelivered: a failing delivery leaves
// the head in place (nothing lost); once it succeeds the entry is removed.
func TestHTTPMailboxDrainerKeepsEntryUntilDelivered(t *testing.T) {
	ctx := context.Background()
	trigger := newDurableHTTPTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).Build()
	if err := enqueueMailboxEvent(ctx, cl, trigger, httpMailboxEntry("cm-a", "5")); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	var sawHeadDuringFailure atomic.Bool
	rec := &recordingDeliverer{failFirst: 2}
	rec.onAttempt = func(context.Context, int) {
		if _, found, _ := peekMailboxHead(ctx, cl, trigger, "default", "cm-a"); found {
			sawHeadDuringFailure.Store(true)
		}
	}
	d := newHTTPDrainer(cl, trigger, rec.deliver)
	if err := d.drainObject(ctx, "default", "cm-a"); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if rec.attempts != 3 || len(rec.rvs()) != 1 || !sawHeadDuringFailure.Load() {
		t.Fatalf("expected 3 attempts with the entry retained until success, attempts=%d delivered=%v", rec.attempts, rec.rvs())
	}
}

// TestHTTPMailboxDrainerStopsOnSessionEndWithoutLosingEntry: cancelling the
// session mid-delivery returns promptly and leaves the entry queued and the
// lock released for the next owner.
func TestHTTPMailboxDrainerStopsOnSessionEndWithoutLosingEntry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	trigger := newDurableHTTPTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).Build()
	if err := enqueueMailboxEvent(ctx, cl, trigger, httpMailboxEntry("cm-a", "5")); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	rec := &recordingDeliverer{}
	rec.onAttempt = func(context.Context, int) { cancel() }
	d := newHTTPDrainer(cl, trigger, rec.deliver)
	if err := d.drainObject(ctx, "default", "cm-a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, found, err := peekMailboxHead(context.Background(), cl, trigger, "default", "cm-a"); err != nil || !found {
		t.Fatalf("expected the undelivered entry to survive, found=%v err=%v", found, err)
	}
	assertObjectLockFree(t, cl, trigger, "cm-a")
}

// TestHTTPMailboxDrainerReportsBusyWhenLockHeldElsewhere: a live foreign
// holder makes drainObject return errHTTPObjectBusy without touching the
// mailbox.
func TestHTTPMailboxDrainerReportsBusyWhenLockHeldElsewhere(t *testing.T) {
	ctx := context.Background()
	trigger := newDurableHTTPTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).Build()
	if err := enqueueMailboxEvent(ctx, cl, trigger, httpMailboxEntry("cm-a", "5")); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if res, err := tryAcquireObjectLock(ctx, cl, trigger, "default", "cm-a", "peer/deliver/x", time.Now(), 30*time.Second); err != nil || !res.Acquired {
		t.Fatalf("peer acquire: %+v %v", res, err)
	}
	rec := &recordingDeliverer{}
	d := newHTTPDrainer(cl, trigger, rec.deliver)
	if err := d.drainObject(ctx, "default", "cm-a"); !errors.Is(err, errHTTPObjectBusy) {
		t.Fatalf("expected errHTTPObjectBusy, got %v", err)
	}
	if rec.attempts != 0 {
		t.Fatalf("expected no delivery attempt while busy, got %d", rec.attempts)
	}
}

// TestHTTPMailboxDrainerSkipsUnrenderableEntry: an entry that cannot be
// rendered is dropped (as the live path drops it) and does not wedge the
// queue behind it.
func TestHTTPMailboxDrainerSkipsUnrenderableEntry(t *testing.T) {
	ctx := context.Background()
	trigger := newDurableHTTPTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).Build()
	for _, rv := range []string{"1", "2"} {
		if err := enqueueMailboxEvent(ctx, cl, trigger, httpMailboxEntry("cm-a", rv)); err != nil {
			t.Fatalf("enqueue: %v", err)
		}
	}
	rec := &recordingDeliverer{}
	d := newHTTPDrainer(cl, trigger, rec.deliver)
	inner := d.render
	d.render = func(eventType string, object map[string]interface{}) (httpDeliveryTask, error) {
		task, err := inner(eventType, object)
		if task.rv == "1" {
			return httpDeliveryTask{}, errors.New("boom")
		}
		return task, err
	}
	if err := d.drainObject(ctx, "default", "cm-a"); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if got := rec.rvs(); len(got) != 1 || got[0] != "2" {
		t.Fatalf("expected only rv 2 delivered, got %v", got)
	}
}

// TestHTTPDrainWithRetryRecoversAfterLockLoss: the lock is stolen during the
// first delivery. The scope must be cancelled (renewal fails), the in-flight
// delivery abandoned, and once the thief's TTL lapses the worker re-acquires
// and delivers. The event is delivered at least once and the mailbox ends
// empty. Uses a short TTL so the test stays fast.
func TestHTTPDrainWithRetryRecoversAfterLockLoss(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	trigger := newDurableHTTPTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).Build()
	if err := enqueueMailboxEvent(ctx, cl, trigger, httpMailboxEntry("cm-a", "5")); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	lockKey := client.ObjectKey{Namespace: "default", Name: objectLockName(trigger, "default", "cm-a")}
	rec := &recordingDeliverer{}
	rec.onAttempt = func(scopeCtx context.Context, attempt int) {
		if attempt != 1 {
			return
		}
		// Steal the Lease (what an expired-and-taken-over lock looks like).
		var l coordinationv1.Lease
		if err := cl.Get(ctx, lockKey, &l); err != nil {
			t.Errorf("get lease: %v", err)
			return
		}
		thief := "thief"
		now := metav1.NewMicroTime(time.Now())
		l.Spec.HolderIdentity = &thief
		l.Spec.RenewTime = &now
		if err := cl.Update(ctx, &l); err != nil {
			t.Errorf("steal lease: %v", err)
			return
		}
		<-scopeCtx.Done() // keepAlive must notice and cancel the scope
	}
	d := newHTTPDrainer(cl, trigger, rec.deliver)
	d.lockDuration = 3 * time.Second
	start := time.Now()
	d.drainWithRetry(ctx, mailboxObjectKey("default", "cm-a"))
	if got := rec.rvs(); len(got) != 1 || got[0] != "5" {
		t.Fatalf("expected rv 5 delivered after re-acquisition, got %v (attempts=%d, took %s)", got, rec.attempts, time.Since(start))
	}
	if rec.attempts < 2 {
		t.Fatalf("expected the first attempt to be abandoned and retried, attempts=%d", rec.attempts)
	}
	if _, found, _ := peekMailboxHead(ctx, cl, trigger, "default", "cm-a"); found {
		t.Fatal("expected mailbox to be empty")
	}
}

// TestEnqueueWithBackpressureRetriesUntilTheWriteLands: transient API errors
// block the reader instead of dropping the event.
func TestEnqueueWithBackpressureRetriesUntilTheWriteLands(t *testing.T) {
	ctx := context.Background()
	trigger := newDurableHTTPTrigger()
	var failures atomic.Int32
	failures.Store(2)
	cl := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok && failures.Add(-1) >= 0 {
				return apierrors.NewServiceUnavailable("etcd hiccup")
			}
			return c.Create(ctx, obj, opts...)
		},
	}).Build()
	if err := enqueueWithBackpressure(ctx, logr.Discard(), cl, trigger, httpMailboxEntry("cm-a", "1")); err != nil {
		t.Fatal("expected the enqueue to eventually succeed")
	}
	if _, found, err := peekMailboxHead(ctx, cl, trigger, "default", "cm-a"); err != nil || !found {
		t.Fatalf("expected the entry to be persisted, found=%v err=%v", found, err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	failures.Store(1 << 30)
	if err := enqueueWithBackpressure(cancelled, logr.Discard(), cl, trigger, httpMailboxEntry("cm-b", "1")); err == nil {
		t.Fatal("expected false once the session context is cancelled")
	}
}

// TestHTTPPreflightRequestsBacklogScanOnStamp: a drain-request stamp on a
// Running HTTPTrigger with a local session triggers a mailbox scan and is
// acknowledged; without a local session preflight falls through instead.
func TestHTTPPreflightRequestsBacklogScanOnStamp(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDurableHTTPTrigger()
	trigger.Generation = 2
	trigger.Status.Phase = triggersv1.TriggerPhaseRunning
	trigger.Status.LastGeneration = 2
	trigger.Annotations = map[string]string{piTriggerWorkerFinishedRequeueAnnotation: "stamp-1"}
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).WithStatusSubresource(trigger).Build()

	r := &HTTPTriggerReconciler{Client: cl, Scheme: scheme}
	r.init()
	r.ensureSessionRegistry("httptrigger", httpTriggerRecoveryObject)
	if done, err := r.preflightReconcile(ctx, logr.Discard(), httpDrainTestRef, trigger); err != nil || done {
		t.Fatalf("expected fall-through without a local session, got done=%v err=%v", done, err)
	}

	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()
	sessionLease := newTriggerSessionLease("httptrigger", trigger, httpDrainTestRef, 30*time.Second)
	session := r.startSession(sessionCtx, cl, logr.Discard(), httpDrainTestRef, sessionLease, sessionCancel)
	defer r.stopRunningTrigger(httpDrainTestRef)

	if done, err := r.preflightReconcile(ctx, logr.Discard(), httpDrainTestRef, trigger); err != nil || !done {
		t.Fatalf("expected settled with a local session, got done=%v err=%v", done, err)
	}
	select {
	case <-session.backlog:
	default:
		t.Fatal("expected a backlog scan request")
	}
	latest := &triggersv1.HTTPTrigger{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(trigger), latest); err != nil {
		t.Fatal(err)
	}
	if _, still := latest.Annotations[piTriggerWorkerFinishedRequeueAnnotation]; still {
		t.Fatal("expected the stamp to be acknowledged")
	}
}

// TestRequestBacklogScanCoalescesAndIsNilSafe: repeated requests never block
// and a nil session is a no-op.
func TestRequestBacklogScanCoalescesAndIsNilSafe(t *testing.T) {
	var none *triggerSession
	none.requestBacklogScan()
	session := newTriggerSession(context.Background(), nil, logr.Discard(), triggerSessionLease{}, func() {})
	for i := 0; i < 10; i++ {
		session.requestBacklogScan()
	}
	if len(session.backlog) != 1 {
		t.Fatalf("expected one coalesced request, got %d", len(session.backlog))
	}
}
