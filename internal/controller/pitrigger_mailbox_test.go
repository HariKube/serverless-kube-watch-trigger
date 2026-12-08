package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"

	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlclientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// mailboxDepthOf reports how many events are pending for the object. It replaces
// the removed production mailboxDepth helper for test assertions.
func mailboxDepthOf(ctx context.Context, cl client.Client, trigger client.Object, objectNamespace, objectName string) (int, error) {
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

// drainTestRef is the shared triggerRef used by the drain integration tests.
const drainTestRef = "default/trig"

// mailboxTestScheme builds a scheme with every type the mailbox touches.
func mailboxTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("add corev1: %v", err)
	}
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		t.Fatalf("add coordinationv1: %v", err)
	}
	if err := triggersv1.AddToScheme(scheme); err != nil {
		t.Fatalf("add triggersv1: %v", err)
	}
	return scheme
}

func newMailboxTrigger() *triggersv1.PiTrigger {
	return &triggersv1.PiTrigger{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "trig",
			Namespace: "trigns",
			UID:       "trigger-uid-123",
		},
	}
}

func mailboxEntry(eventType, rv string) piTriggerMailboxEntry {
	return piTriggerMailboxEntry{
		EventType:       eventType,
		ResourceVersion: rv,
		Object: map[string]interface{}{
			"metadata": map[string]interface{}{
				"name":      "cfg",
				"namespace": "appns",
			},
		},
	}
}

// --- Name derivation -------------------------------------------------------

func namedTrigger(name, uid string) *triggersv1.PiTrigger {
	return &triggersv1.PiTrigger{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "trigns", UID: types.UID(uid)}}
}

func TestMailboxNameDeterministicAndDistinct(t *testing.T) {
	trig := namedTrigger("trig", "uid-1")
	a := mailboxName(trig, "ns1", "obj")
	b := mailboxName(trig, "ns1", "obj")
	if a != b {
		t.Fatalf("mailboxName not deterministic: %q vs %q", a, b)
	}
	if !strings.Contains(a, "trig") {
		t.Fatalf("mailboxName should embed the trigger name, got %q", a)
	}
	// Different object -> different mailbox.
	if mailboxName(trig, "ns1", "obj") == mailboxName(trig, "ns1", "obj2") {
		t.Fatal("mailboxName collided across different objects")
	}
	// Different trigger -> different mailbox even for the same object.
	if mailboxName(trig, "ns1", "obj") == mailboxName(namedTrigger("trig2", "uid-1"), "ns1", "obj") {
		t.Fatal("mailboxName collided across different triggers")
	}
	// Same name, different incarnation (delete/recreate) -> different mailbox.
	if mailboxName(trig, "ns1", "obj") == mailboxName(namedTrigger("trig", "uid-2"), "ns1", "obj") {
		t.Fatal("mailboxName collided across trigger incarnations")
	}
	// Different namespace -> different mailbox.
	if mailboxName(trig, "ns1", "obj") == mailboxName(trig, "ns2", "obj") {
		t.Fatal("mailboxName collided across different object namespaces")
	}
	// Must be a valid DNS-1123 name (<=253, lowercase, etc.).
	if len(a) > 253 {
		t.Fatalf("mailboxName too long: %d", len(a))
	}
}

func TestObjectLockNameDistinctFromMailboxName(t *testing.T) {
	trig := namedTrigger("trig", "uid-1")
	// Lock and mailbox for the same object must never collide.
	if objectLockName(trig, "ns1", "obj") == mailboxName(trig, "ns1", "obj") {
		t.Fatal("object lock name must differ from mailbox name")
	}
	if !strings.Contains(objectLockName(trig, "ns1", "obj"), "lock") {
		t.Fatalf("object lock name should carry a lock marker, got %q", objectLockName(trig, "ns1", "obj"))
	}
	if objectLockName(trig, "ns1", "obj") == objectLockName(namedTrigger("trig", "uid-2"), "ns1", "obj") {
		t.Fatal("object lock name collided across trigger incarnations")
	}
}

// --- Enqueue / peek / dequeue ----------------------------------------------

func TestEnqueueCreatesMailboxAndIsIdempotentPerResourceVersion(t *testing.T) {
	scheme := mailboxTestScheme(t)
	trigger := newMailboxTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	ctx := context.Background()

	// First enqueue creates the mailbox.
	if err := enqueueMailboxEvent(ctx, cl, trigger, mailboxEntry("MODIFIED", "101")); err != nil {
		t.Fatalf("enqueue #1: %v", err)
	}
	// A second event (higher RV) is appended.
	if err := enqueueMailboxEvent(ctx, cl, trigger, mailboxEntry("MODIFIED", "102")); err != nil {
		t.Fatalf("enqueue #2: %v", err)
	}
	// Replay of the same RV must NOT duplicate the entry.
	if err := enqueueMailboxEvent(ctx, cl, trigger, mailboxEntry("MODIFIED", "101")); err != nil {
		t.Fatalf("enqueue replay: %v", err)
	}

	depth, err := mailboxDepthOf(ctx, cl, trigger, "appns", "cfg")
	if err != nil {
		t.Fatalf("depth: %v", err)
	}
	if depth != 2 {
		t.Fatalf("expected depth 2 after dedup, got %d", depth)
	}
}

func TestEnqueueSetsTriggerLabelsAndOwnerReference(t *testing.T) {
	scheme := mailboxTestScheme(t)
	trigger := newMailboxTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	ctx := context.Background()

	if err := enqueueMailboxEvent(ctx, cl, trigger, mailboxEntry("ADDED", "55")); err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	cm := &corev1.ConfigMap{}
	if err := cl.Get(ctx, client.ObjectKey{Namespace: "trigns", Name: mailboxName(trigger, "appns", "cfg")}, cm); err != nil {
		t.Fatalf("get mailbox: %v", err)
	}
	if cm.Labels[piTriggerMailboxLabel] != trueString {
		t.Fatalf("mailbox missing managed label: %v", cm.Labels)
	}
	if cm.Labels[piTriggerTriggerNameLabel] != "trig" {
		t.Fatalf("mailbox missing trigger-name label: %v", cm.Labels)
	}
	if len(cm.OwnerReferences) != 1 || cm.OwnerReferences[0].Name != "trig" {
		t.Fatalf("mailbox missing trigger owner reference: %v", cm.OwnerReferences)
	}
}

func TestPeekReturnsFifoHead(t *testing.T) {
	scheme := mailboxTestScheme(t)
	trigger := newMailboxTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	ctx := context.Background()

	// Enqueue out of order to prove peek sorts by RV.
	for _, rv := range []string{"105", "103", "104"} {
		if err := enqueueMailboxEvent(ctx, cl, trigger, mailboxEntry("MODIFIED", rv)); err != nil {
			t.Fatalf("enqueue %s: %v", rv, err)
		}
	}

	head, found, err := peekMailboxHead(ctx, cl, trigger, "appns", "cfg")
	if err != nil {
		t.Fatalf("peek: %v", err)
	}
	if !found {
		t.Fatal("peek reported empty mailbox")
	}
	if head.ResourceVersion != "103" {
		t.Fatalf("expected FIFO head RV 103, got %s", head.ResourceVersion)
	}

	// Empty mailbox -> found=false, no error.
	_, found, err = peekMailboxHead(ctx, cl, trigger, "appns", "other")
	if err != nil {
		t.Fatalf("peek empty: %v", err)
	}
	if found {
		t.Fatal("peek reported head for nonexistent mailbox")
	}
}

func TestDequeueRemovesOnlyMatchingHead(t *testing.T) {
	scheme := mailboxTestScheme(t)
	trigger := newMailboxTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	ctx := context.Background()

	for _, rv := range []string{"200", "201"} {
		if err := enqueueMailboxEvent(ctx, cl, trigger, mailboxEntry("MODIFIED", rv)); err != nil {
			t.Fatalf("enqueue %s: %v", rv, err)
		}
	}

	// Fencing: attempting to dequeue a stale RV must be a no-op (not remove head).
	if err := dequeueMailboxHead(ctx, cl, trigger, "appns", "cfg", "199"); err != nil {
		t.Fatalf("stale dequeue should be a no-op, got %v", err)
	}
	if depth, _ := mailboxDepthOf(ctx, cl, trigger, "appns", "cfg"); depth != 2 {
		t.Fatalf("stale dequeue mutated mailbox, depth=%d", depth)
	}

	// Dequeue the real head.
	if err := dequeueMailboxHead(ctx, cl, trigger, "appns", "cfg", "200"); err != nil {
		t.Fatalf("dequeue head: %v", err)
	}
	head, found, err := peekMailboxHead(ctx, cl, trigger, "appns", "cfg")
	if err != nil || !found {
		t.Fatalf("peek after dequeue: found=%v err=%v", found, err)
	}
	if head.ResourceVersion != "201" {
		t.Fatalf("expected new head 201, got %s", head.ResourceVersion)
	}
}

func TestEnqueuePreservesFifoAcrossManyEvents(t *testing.T) {
	scheme := mailboxTestScheme(t)
	trigger := newMailboxTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	ctx := context.Background()

	const n = 20
	for i := 1; i <= n; i++ {
		rv := fmt.Sprintf("%d", 1000+i)
		if err := enqueueMailboxEvent(ctx, cl, trigger, mailboxEntry("MODIFIED", rv)); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}
	// Drain strictly in FIFO order.
	for i := 1; i <= n; i++ {
		want := fmt.Sprintf("%d", 1000+i)
		head, found, err := peekMailboxHead(ctx, cl, trigger, "appns", "cfg")
		if err != nil || !found {
			t.Fatalf("peek %d: found=%v err=%v", i, found, err)
		}
		if head.ResourceVersion != want {
			t.Fatalf("FIFO violation at %d: want %s got %s", i, want, head.ResourceVersion)
		}
		if err := dequeueMailboxHead(ctx, cl, trigger, "appns", "cfg", want); err != nil {
			t.Fatalf("dequeue %d: %v", i, err)
		}
	}
	if depth, _ := mailboxDepthOf(ctx, cl, trigger, "appns", "cfg"); depth != 0 {
		t.Fatalf("mailbox not empty after full drain, depth=%d", depth)
	}
}

// --- Per-object lock --------------------------------------------------------

func TestObjectLockMutualExclusionAndFailover(t *testing.T) {
	scheme := mailboxTestScheme(t)
	trigger := newMailboxTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	ctx := context.Background()
	now := time.Now().UTC()
	leaseDur := 30 * time.Second

	// Owner A acquires.
	resA, err := tryAcquireObjectLock(ctx, cl, trigger, "appns", "cfg", "owner-a", now, leaseDur)
	if err != nil {
		t.Fatalf("owner A acquire: %v", err)
	}
	if !resA.Acquired {
		t.Fatal("owner A should acquire free lock")
	}

	// Owner B (live A) is fenced out.
	resB, err := tryAcquireObjectLock(ctx, cl, trigger, "appns", "cfg", "owner-b", now.Add(time.Second), leaseDur)
	if err != nil {
		t.Fatalf("owner B acquire: %v", err)
	}
	if resB.Acquired {
		t.Fatal("owner B must be fenced out while A holds a live lock")
	}

	// Same owner re-acquiring renews rather than failing (idempotent).
	resA2, err := tryAcquireObjectLock(ctx, cl, trigger, "appns", "cfg", "owner-a", now.Add(time.Second), leaseDur)
	if err != nil || !resA2.Acquired {
		t.Fatalf("same-owner renew should succeed, acquired=%v err=%v", resA2.Acquired, err)
	}

	// Failover: after the lease TTL lapses, owner B takes over.
	expired := now.Add(2 * time.Minute)
	resB2, err := tryAcquireObjectLock(ctx, cl, trigger, "appns", "cfg", "owner-b", expired, leaseDur)
	if err != nil {
		t.Fatalf("owner B failover acquire: %v", err)
	}
	if !resB2.Acquired {
		t.Fatal("owner B should acquire the lock after the previous holder's TTL expired")
	}
}

func TestObjectLockIndependentAcrossObjects(t *testing.T) {
	scheme := mailboxTestScheme(t)
	trigger := newMailboxTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	ctx := context.Background()
	now := time.Now().UTC()
	leaseDur := 30 * time.Second

	// A holds obj1; the same owner must still be able to lock obj2 independently.
	if res, err := tryAcquireObjectLock(ctx, cl, trigger, "appns", "obj1", "owner-a", now, leaseDur); err != nil || !res.Acquired {
		t.Fatalf("lock obj1: acquired=%v err=%v", res.Acquired, err)
	}
	if res, err := tryAcquireObjectLock(ctx, cl, trigger, "appns", "obj2", "owner-a", now, leaseDur); err != nil || !res.Acquired {
		t.Fatalf("lock obj2 (independent): acquired=%v err=%v", res.Acquired, err)
	}
}

// --- ResourceVersion ordering helper ----------------------------------------

func TestMailboxResourceVersionOrderingIsNumeric(t *testing.T) {
	// RVs are numeric strings of varying length; ordering must be numeric, so
	// "9" sorts before "10" (lexical would be wrong: "10" < "9").
	if !mailboxRVLess("9", "10") {
		t.Fatal("numeric RV ordering: 9 must sort before 10")
	}
	if mailboxRVLess("10", "9") {
		t.Fatal("numeric RV ordering: 10 must not sort before 9")
	}
	if mailboxRVLess("100", "100") {
		t.Fatal("equal RVs must not be less-than")
	}
	if !mailboxRVLess("2", "1000000") {
		t.Fatal("numeric RV ordering: 2 must sort before 1000000")
	}
}

func TestSplitMailboxObjectKey(t *testing.T) {
	ns, name := splitMailboxObjectKey("appns/mycfg")
	if ns != "appns" || name != "mycfg" {
		t.Fatalf("split namespaced key: got ns=%q name=%q", ns, name)
	}
	// Cluster-scoped object (no namespace).
	ns, name = splitMailboxObjectKey("clusterrole-x")
	if ns != "" || name != "clusterrole-x" {
		t.Fatalf("split cluster-scoped key: got ns=%q name=%q", ns, name)
	}
	// Name containing a slash is split at the LAST separator.
	ns, name = splitMailboxObjectKey("a/b/c")
	if ns != "a/b" || name != "c" {
		t.Fatalf("split multi-slash key: got ns=%q name=%q", ns, name)
	}
}

// --- Dispatch-level serialization (dispatchPiJob + drain) -------------------

func dispatchPiJobScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, coordinationv1.AddToScheme, batchv1.AddToScheme, triggersv1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatalf("add scheme: %v", err)
		}
	}
	return scheme
}

func newDispatchTrigger() *triggersv1.PiTrigger {
	const name = "trig"
	return &triggersv1.PiTrigger{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", UID: types.UID("uid-" + name)},
		Spec: triggersv1.PiTriggerSpec{
			TriggerSpec: triggersv1.TriggerSpec{
				Resource:   metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
				Namespaces: []string{"default"},
			},
			Agent: triggersv1.PiAgentSpec{
				Image:           "docker.io/test/pi-agent:latest",
				ConfigSecretRef: corev1.LocalObjectReference{Name: "agent-config"},
			},
		},
	}
}

func dispatchEvent(trigger *triggersv1.PiTrigger, rv string) (watch.Event, *unstructured.Unstructured) {
	obj := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]interface{}{
			"name":            "my-config",
			"namespace":       trigger.Namespace,
			"resourceVersion": rv,
		},
	}}
	return watch.Event{Type: watch.Modified, Object: obj}, obj
}

func countPiJobs(t *testing.T, cl client.Client) int {
	t.Helper()
	jobList := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobList, client.InNamespace("default")); err != nil {
		t.Fatalf("list jobs: %v", err)
	}
	return len(jobList.Items)
}

func TestDispatchPiJobSerializesPerObject(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}
	ref := drainTestRef

	// First event on the object -> creates a Job and holds the object lock.
	event1, obj1 := dispatchEvent(trigger, "100")
	job1, rv1, err := r.dispatchPiJob(ctx, ref, trigger, event1, obj1)
	if err != nil {
		t.Fatalf("first dispatch: %v", err)
	}
	if job1 == "" || rv1 != "100" {
		t.Fatalf("first dispatch returned job=%q rv=%q", job1, rv1)
	}
	if got := countPiJobs(t, cl); got != 1 {
		t.Fatalf("expected 1 job after first dispatch, got %d", got)
	}

	// Second event on the SAME object while the first Job is in flight ->
	// errPiTriggerObjectBusy, no new Job, event durably queued.
	event2, obj2 := dispatchEvent(trigger, "101")
	job2, rv2, err := r.dispatchPiJob(ctx, ref, trigger, event2, obj2)
	if !errors.Is(err, errPiTriggerObjectBusy) {
		t.Fatalf("expected errPiTriggerObjectBusy for in-flight object, got job=%q err=%v", job2, err)
	}
	if rv2 != "101" {
		t.Fatalf("busy dispatch should still return the event RV, got %q", rv2)
	}
	if got := countPiJobs(t, cl); got != 1 {
		t.Fatalf("busy dispatch must not create a job, got %d jobs", got)
	}
	if depth, _ := mailboxDepthOf(ctx, cl, trigger, "default", "my-config"); depth != 1 {
		t.Fatalf("expected 1 queued event, got depth=%d", depth)
	}

	// A replay of the same RV is deduped in the mailbox (no double-queue).
	event2r, obj2r := dispatchEvent(trigger, "101")
	if _, _, err := r.dispatchPiJob(ctx, ref, trigger, event2r, obj2r); !errors.Is(err, errPiTriggerObjectBusy) {
		t.Fatalf("replay while busy: expected errPiTriggerObjectBusy, got %v", err)
	}
	if depth, _ := mailboxDepthOf(ctx, cl, trigger, "default", "my-config"); depth != 1 {
		t.Fatalf("replay must not double-queue, depth=%d", depth)
	}
}

// markJobTerminal sets a Job's status to Complete so it no longer counts as
// in-flight, mimicking what happens when the real Job finishes.
func markJobTerminal(t *testing.T, cl client.Client, name string) {
	t.Helper()
	job := &batchv1.Job{}
	if err := cl.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: name}, job); err != nil {
		t.Fatalf("get job %s: %v", name, err)
	}
	job.Status.Conditions = append(job.Status.Conditions, batchv1.JobCondition{
		Type:   batchv1.JobComplete,
		Status: corev1.ConditionTrue,
	})
	if err := cl.Status().Update(context.Background(), job); err != nil {
		t.Fatalf("mark terminal %s: %v", name, err)
	}
}

// inFlightJobName returns the name of the single non-terminal job, failing if
// there is not exactly one.
func inFlightJobName(t *testing.T, cl client.Client) string {
	t.Helper()
	jobList := &batchv1.JobList{}
	if err := cl.List(context.Background(), jobList, client.InNamespace("default")); err != nil {
		t.Fatalf("list jobs: %v", err)
	}
	var name string
	count := 0
	for i := range jobList.Items {
		if _, terminal, _ := derivePiJobResult(&jobList.Items[i]); !terminal {
			name = jobList.Items[i].Name
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 in-flight job, got %d", count)
	}
	return name
}

func TestDrainObjectMailboxDispatchesOneAtATime(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}
	ref := drainTestRef

	// In-flight job for RV 100.
	event1, obj1 := dispatchEvent(trigger, "100")
	if _, _, err := r.dispatchPiJob(ctx, ref, trigger, event1, obj1); err != nil {
		t.Fatalf("first dispatch: %v", err)
	}
	// Queue RV 101 and 102 while busy.
	for _, rv := range []string{"101", "102"} {
		ev, o := dispatchEvent(trigger, rv)
		if _, _, err := r.dispatchPiJob(ctx, ref, trigger, ev, o); !errors.Is(err, errPiTriggerObjectBusy) {
			t.Fatalf("queue %s: expected busy, got %v", rv, err)
		}
	}
	if got := countPiJobs(t, cl); got != 1 {
		t.Fatalf("expected only the in-flight job before drain, got %d", got)
	}

	// Drain while a Job is STILL in flight -> dispatches nothing.
	if n, _, err := r.drainObjectMailbox(ctx, ref, trigger, "default", "my-config"); err != nil || n != 0 {
		t.Fatalf("drain while in-flight must be a no-op, dispatched=%d err=%v", n, err)
	}

	// RV 100's Job completes -> drain dispatches exactly one (RV 101).
	markJobTerminal(t, cl, inFlightJobName(t, cl))
	if n, _, err := r.drainObjectMailbox(ctx, ref, trigger, "default", "my-config"); err != nil || n != 1 {
		t.Fatalf("first drain should dispatch one event, dispatched=%d err=%v", n, err)
	}
	if got := countPiJobs(t, cl); got != 2 {
		t.Fatalf("expected 2 jobs after first drain, got %d", got)
	}
	// RV 102 still queued; a second drain now is a no-op (101 in flight).
	if n, _, err := r.drainObjectMailbox(ctx, ref, trigger, "default", "my-config"); err != nil || n != 0 {
		t.Fatalf("drain while 101 in-flight must be a no-op, dispatched=%d err=%v", n, err)
	}

	// FIFO: the next queued head must be RV 102.
	head, found, err := peekMailboxHead(ctx, cl, trigger, "default", "my-config")
	if err != nil || !found || head.ResourceVersion != "102" {
		t.Fatalf("expected FIFO head 102, got %+v found=%v err=%v", head, found, err)
	}
}

func TestDrainObjectMailboxCompletesBacklogAcrossCompletions(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}
	ref := drainTestRef

	// One in-flight + two queued.
	event1, obj1 := dispatchEvent(trigger, "100")
	if _, _, err := r.dispatchPiJob(ctx, ref, trigger, event1, obj1); err != nil {
		t.Fatalf("first dispatch: %v", err)
	}
	for _, rv := range []string{"101", "102"} {
		ev, o := dispatchEvent(trigger, rv)
		if _, _, err := r.dispatchPiJob(ctx, ref, trigger, ev, o); !errors.Is(err, errPiTriggerObjectBusy) {
			t.Fatalf("queue %s: expected busy, got %v", rv, err)
		}
	}

	// Each completion drains exactly the next event, in order, until empty.
	for want := 1; want <= 2; want++ {
		markJobTerminal(t, cl, inFlightJobName(t, cl))
		n, _, err := r.drainObjectMailbox(ctx, ref, trigger, "default", "my-config")
		if err != nil || n != 1 {
			t.Fatalf("drain #%d: dispatched=%d err=%v", want, n, err)
		}
	}
	// Final completion leaves the mailbox empty.
	markJobTerminal(t, cl, inFlightJobName(t, cl))
	if n, _, err := r.drainObjectMailbox(ctx, ref, trigger, "default", "my-config"); err != nil || n != 0 {
		t.Fatalf("final drain should be empty, dispatched=%d err=%v", n, err)
	}
	if depth, _ := mailboxDepthOf(ctx, cl, trigger, "default", "my-config"); depth != 0 {
		t.Fatalf("mailbox not empty after full drain, depth=%d", depth)
	}
	if got := countPiJobs(t, cl); got != 3 {
		t.Fatalf("expected 3 jobs total (100,101,102), got %d", got)
	}
}

func TestDrainObjectMailboxFailsOverAcrossOwners(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := newDispatchTrigger()
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).Build()
	r := &PiTriggerReconciler{Client: cl, Scheme: scheme}
	ref := drainTestRef

	// Owner A dispatches (RV 100) and queues RV 101, then 'crashes'. Its in-
	// flight Job and the queued mailbox entry are durable and visible to the new
	// owner.
	event1, obj1 := dispatchEvent(trigger, "100")
	if _, _, err := r.dispatchPiJob(ctx, ref, trigger, event1, obj1); err != nil {
		t.Fatalf("owner A dispatch: %v", err)
	}
	ev, o := dispatchEvent(trigger, "101")
	if _, _, err := r.dispatchPiJob(ctx, ref, trigger, ev, o); !errors.Is(err, errPiTriggerObjectBusy) {
		t.Fatalf("owner A queue: expected busy, got %v", err)
	}

	// The new owner first sees the orphaned in-flight Job and must NOT dispatch
	// a second concurrent Job for the same object.
	if n, _, err := r.drainObjectMailbox(ctx, ref, trigger, "default", "my-config"); err != nil || n != 0 {
		t.Fatalf("failover drain must not double-dispatch while orphan runs, dispatched=%d err=%v", n, err)
	}
	if got := countPiJobs(t, cl); got != 1 {
		t.Fatalf("expected still 1 job (the orphan), got %d", got)
	}

	// When the orphaned Job terminates, the new owner drains the backlog.
	markJobTerminal(t, cl, inFlightJobName(t, cl))
	n, _, err := r.drainObjectMailbox(ctx, ref, trigger, "default", "my-config")
	if err != nil || n != 1 {
		t.Fatalf("failover drain should dispatch the 1 queued event, dispatched=%d err=%v", n, err)
	}
	if got := countPiJobs(t, cl); got != 2 {
		t.Fatalf("expected 2 jobs after failover drain, got %d", got)
	}
}
