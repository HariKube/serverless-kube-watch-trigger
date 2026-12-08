package controller

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	ctrlclientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
)

// fakeStreamClient is a scripted dynamic.ResourceInterface for one namespace.
// Every Watch call records the resourceVersion it was opened at and returns a
// fresh fake watcher the test drives; List returns listRV (used by the
// expired-history recovery).
type fakeStreamClient struct {
	dynamic.ResourceInterface

	mu       sync.Mutex
	watchRVs []string
	watchers []*watch.FakeWatcher
	watchErr func(rv string) error
	listRV   string
	listErr  error
	opened   chan struct{}
}

func newFakeStreamClient(listRV string) *fakeStreamClient {
	return &fakeStreamClient{listRV: listRV, opened: make(chan struct{}, 64)}
}

func (f *fakeStreamClient) Watch(_ context.Context, opts metav1.ListOptions) (watch.Interface, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.watchErr != nil {
		if err := f.watchErr(opts.ResourceVersion); err != nil {
			return nil, err
		}
	}
	f.watchRVs = append(f.watchRVs, opts.ResourceVersion)
	w := watch.NewFake()
	f.watchers = append(f.watchers, w)
	select {
	case f.opened <- struct{}{}:
	default:
	}
	return w, nil
}

func (f *fakeStreamClient) List(_ context.Context, _ metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	list := &unstructured.UnstructuredList{}
	list.SetResourceVersion(f.listRV)
	return list, nil
}

func (f *fakeStreamClient) current() *watch.FakeWatcher {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.watchers[len(f.watchers)-1]
}

func (f *fakeStreamClient) openedRVs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.watchRVs...)
}

func (f *fakeStreamClient) waitOpened(t *testing.T, n int) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		f.mu.Lock()
		count := len(f.watchRVs)
		f.mu.Unlock()
		if count >= n {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("expected %d watch opens, got %d", n, count)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// send feeds an event into the unbuffered fake watcher without blocking the
// test goroutine (the stream set reads it in next).
func send(w *watch.FakeWatcher, event watch.Event) {
	go func() {
		defer func() { _ = recover() }() // watcher stopped underneath
		w.Action(event.Type, event.Object)
	}()
}

func sendError(w *watch.FakeWatcher, status *metav1.Status) {
	go func() {
		defer func() { _ = recover() }()
		w.Error(status)
	}()
}

func streamEvent(ns, name, rv string) watch.Event {
	obj := &unstructured.Unstructured{}
	obj.SetAPIVersion("v1")
	obj.SetKind("ConfigMap")
	obj.SetNamespace(ns)
	obj.SetName(name)
	obj.SetResourceVersion(rv)
	return watch.Event{Type: watch.Modified, Object: obj}
}

func expiredStatus() *metav1.Status {
	return &metav1.Status{
		Status:  metav1.StatusFailure,
		Code:    http.StatusGone,
		Reason:  metav1.StatusReasonExpired,
		Message: "too old resource version: 90 (120)",
	}
}

func mustNext(t *testing.T, set *watchStreamSet, ctx context.Context) (*watchStream, watch.Event) {
	t.Helper()
	type result struct {
		s  *watchStream
		e  watch.Event
		ok bool
	}
	ch := make(chan result, 1)
	go func() {
		s, e, ok := set.next(ctx)
		ch <- result{s, e, ok}
	}()
	select {
	case r := <-ch:
		if !r.ok {
			t.Fatal("next returned !ok")
		}
		return r.s, r.e
	case <-time.After(5 * time.Second):
		t.Fatal("next did not return")
	}
	return nil, watch.Event{}
}

func testStreamStarts(clients map[string]*fakeStreamClient, rvs map[string]string) []watchStreamStart {
	starts := make([]watchStreamStart, 0, len(clients))
	for _, key := range []string{"a", "b", clusterStreamKey} {
		if c, ok := clients[key]; ok {
			starts = append(starts, watchStreamStart{key: key, client: c, resourceVersion: rvs[key]})
		}
	}
	return starts
}

// Every namespace stream resumes from its own cursor.
// Namespace A advancing to 100 must not move namespace B past its unread 90.
// pendingOf mirrors the removed acceptanceTracker.pending helper for tests:
// number of registered-but-not-yet-accepted entries.
func pendingOf(t *acceptanceTracker) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

func TestWatchStreamsReconnectFromTheirOwnCursor(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clients := map[string]*fakeStreamClient{"a": newFakeStreamClient("1"), "b": newFakeStreamClient("1")}
	set, err := openWatchStreams(ctx, logr.Discard(), "test", testStreamStarts(clients, map[string]string{"a": "50", "b": "50"}), false, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer set.stop()

	send(clients["a"].current(), streamEvent("a", "x", "100"))
	stream, event := mustNext(t, set, ctx)
	if stream.key != "a" || event.Object.(*unstructured.Unstructured).GetResourceVersion() != "100" {
		t.Fatalf("unexpected event %v on %s", event, stream.key)
	}
	stream.advanceCursor("100")

	// B's server closes its stream without ever having delivered 90. The
	// reader (next) is what performs the reconnect, so keep one running.
	clients["b"].current().Stop()
	nextDone := make(chan *watchStream, 1)
	go func() {
		s, _, _ := set.next(ctx)
		nextDone <- s
	}()
	clients["b"].waitOpened(t, 2)
	if got := clients["b"].openedRVs(); got[1] != "50" {
		t.Fatalf("namespace b must reconnect from its own cursor 50, got %v", got)
	}
	if got := clients["a"].openedRVs(); len(got) != 1 {
		t.Fatalf("namespace a must not be reopened, got %v", got)
	}
	// The late event on B is still delivered.
	send(clients["b"].current(), streamEvent("b", "y", "90"))
	select {
	case stream = <-nextDone:
	case <-time.After(5 * time.Second):
		t.Fatal("b's event was not delivered")
	}
	if stream == nil || stream.key != "b" {
		t.Fatalf("expected b's event, got %v", stream)
	}
}

// A 410 must not be retried against the same cursor. The
// stream re-lists, resumes from the fresh RV, resets its checkpoint and the
// gap is reported.
func TestWatchStreamsRecoverFromExpiredHistory(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var (
		gapMu sync.Mutex
		gaps  [][3]string
	)
	report := func(key, from, to string) {
		gapMu.Lock()
		defer gapMu.Unlock()
		gaps = append(gaps, [3]string{key, from, to})
	}

	t.Run("error event on an open stream", func(t *testing.T) {
		clients := map[string]*fakeStreamClient{"a": newFakeStreamClient("120")}
		set, err := openWatchStreams(ctx, logr.Discard(), "test", testStreamStarts(clients, map[string]string{"a": "90"}), false, nil, nil, report)
		if err != nil {
			t.Fatal(err)
		}
		defer set.stop()
		nextDone := make(chan struct{})
		go func() { set.next(ctx); close(nextDone) }()
		sendError(clients["a"].current(), expiredStatus())
		clients["a"].waitOpened(t, 2)
		if got := clients["a"].openedRVs(); got[1] != "120" {
			t.Fatalf("expected resume from relisted RV 120, got %v", got)
		}
		if set.streams[0].accept.value() != "120" {
			t.Fatalf("checkpoint must be reset to 120, got %q", set.streams[0].accept.value())
		}
		send(clients["a"].current(), streamEvent("a", "x", "121"))
		select {
		case <-nextDone:
		case <-time.After(5 * time.Second):
			t.Fatal("event after recovery was not delivered")
		}
	})

	t.Run("410 on open with a stale persisted checkpoint", func(t *testing.T) {
		c := newFakeStreamClient("200")
		c.watchErr = func(rv string) error {
			if rv == "10" {
				return apierrors.NewResourceExpired("too old")
			}
			return nil
		}
		set, err := openWatchStreams(ctx, logr.Discard(), "test", []watchStreamStart{{key: "a", client: c, resourceVersion: "10"}}, false, nil, nil, report)
		if err != nil {
			t.Fatal(err)
		}
		defer set.stop()
		if got := c.openedRVs(); len(got) != 1 || got[0] != "200" {
			t.Fatalf("expected a single open at the relisted RV, got %v", got)
		}
	})

	t.Run("410 on reconnect", func(t *testing.T) {
		c := newFakeStreamClient("300")
		var calls int
		c.watchErr = func(rv string) error {
			calls++
			if calls == 2 { // the first reconnect
				return apierrors.NewGone("gone")
			}
			return nil
		}
		set, err := openWatchStreams(ctx, logr.Discard(), "test", []watchStreamStart{{key: "a", client: c, resourceVersion: "250"}}, false, nil, nil, report)
		if err != nil {
			t.Fatal(err)
		}
		defer set.stop()
		c.current().Stop()
		go func() { set.next(ctx) }()
		c.waitOpened(t, 2)
		if got := c.openedRVs(); got[1] != "300" {
			t.Fatalf("expected the reconnect to recover to 300, got %v", got)
		}
	})

	gapMu.Lock()
	defer gapMu.Unlock()
	if len(gaps) != 3 || gaps[0] != [3]string{"a", "90", "120"} || gaps[1] != [3]string{"a", "10", "200"} || gaps[2] != [3]string{"a", "250", "300"} {
		t.Fatalf("unexpected gap reports %v", gaps)
	}
}

// The checkpoint is the contiguous accepted prefix, so
// a newer event accepted first never moves the restart position past an
// older one still in flight.
func TestAcceptanceTrackerIsContiguous(t *testing.T) {
	var tr acceptanceTracker
	tr.reset("5")
	tr.begin("10")
	tr.begin("11")
	tr.begin("12")
	tr.done("12")
	tr.done("11")
	if got := tr.value(); got != "5" {
		t.Fatalf("checkpoint must stay at 5 while 10 is pending, got %s", got)
	}
	if pendingOf(&tr) != 3 {
		t.Fatalf("expected 3 pending, got %d", pendingOf(&tr))
	}
	tr.done("10")
	if got := tr.value(); got != "12" {
		t.Fatalf("checkpoint must jump to 12 once the prefix is complete, got %s", got)
	}
	if pendingOf(&tr) != 0 {
		t.Fatalf("expected nothing pending, got %d", pendingOf(&tr))
	}
	tr.mark("13")
	tr.begin("14")
	tr.mark("15")
	if got := tr.value(); got != "13" {
		t.Fatalf("a synchronously accepted 15 must not pass the pending 14, got %s", got)
	}
	tr.done("14")
	if got := tr.value(); got != "15" {
		t.Fatalf("expected 15, got %s", got)
	}
	// Natural ordering: "100" is newer than "99".
	tr.mark("99")
	tr.mark("100")
	if got := tr.value(); got != "100" {
		t.Fatalf("expected natural-order max 100, got %s", got)
	}
	// Unknown/empty RVs are ignored.
	tr.done("does-not-exist")
	tr.begin("")
	if pendingOf(&tr) != 0 {
		t.Fatal("empty RV must not register")
	}
}

// Checkpoints are persisted per stream with an
// optimistic lock and fenced to the session's incarnation; the next session
// resumes each stream from its own checkpoint, not from a shared maximum.
func TestWatchCheckpointsPersistPerStreamAndFenceIncarnation(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := triggersv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	trigger := &triggersv1.PiTrigger{ObjectMeta: metav1.ObjectMeta{Name: "t", Namespace: "default", UID: types.UID("u1"), Generation: 2}}
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&triggersv1.PiTrigger{}).WithObjects(trigger).Build()
	key := types.NamespacedName{Namespace: "default", Name: "t"}
	newTarget := func() checkpointTarget { return piTriggerCheckpointTarget{&triggersv1.PiTrigger{}} }

	if err := persistWatchCheckpoints(ctx, cl, newTarget(), key, "u1", 2, map[string]string{"a": "100", "b": "90"}); err != nil {
		t.Fatal(err)
	}
	got := &triggersv1.PiTrigger{}
	if err := cl.Get(ctx, key, got); err != nil {
		t.Fatal(err)
	}
	if got.Status.WatchCheckpoints["a"] != "100" || got.Status.WatchCheckpoints["b"] != "90" {
		t.Fatalf("unexpected checkpoints %v", got.Status.WatchCheckpoints)
	}

	// Wrong incarnation: refused, status untouched.
	if err := persistWatchCheckpoints(ctx, cl, newTarget(), key, "other-uid", 2, map[string]string{"a": "999"}); !errors.Is(err, errCheckpointOwnerChanged) {
		t.Fatalf("expected owner-changed error, got %v", err)
	}
	if err := persistWatchCheckpoints(ctx, cl, newTarget(), key, "u1", 3, map[string]string{"a": "999"}); !errors.Is(err, errCheckpointOwnerChanged) {
		t.Fatalf("expected owner-changed error for generation mismatch, got %v", err)
	}
	if err := cl.Get(ctx, key, got); err != nil {
		t.Fatal(err)
	}
	if got.Status.WatchCheckpoints["a"] != "100" {
		t.Fatalf("foreign write must not land, got %v", got.Status.WatchCheckpoints)
	}

	// A removed stream key is dropped, not resurrected.
	if err := persistWatchCheckpoints(ctx, cl, newTarget(), key, "u1", 2, map[string]string{"a": "110"}); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, key, got); err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Status.WatchCheckpoints["b"]; ok || got.Status.WatchCheckpoints["a"] != "110" {
		t.Fatalf("expected only a=110, got %v", got.Status.WatchCheckpoints)
	}

	// Restart resolution: same generation → per-stream checkpoints; otherwise
	// the legacy single cursor seeds every stream.
	got.Status.LastGeneration = 2
	starts := buildWatchStreamStarts(fakeNamespaceable{}, []string{"a", "b"}, restartCheckpointsFor(got.Status.WatchCheckpoints, got.Status.LastGeneration, got.Generation), "7")
	if starts[0].resourceVersion != "110" || starts[1].resourceVersion != "7" {
		t.Fatalf("expected a=110 (checkpoint) and b=7 (fallback), got %+v", starts)
	}
	starts = buildWatchStreamStarts(fakeNamespaceable{}, nil, restartCheckpointsFor(got.Status.WatchCheckpoints, 1, got.Generation), "7")
	if len(starts) != 1 || starts[0].key != clusterStreamKey || starts[0].resourceVersion != "7" {
		t.Fatalf("expected a single cluster stream seeded from the fallback, got %+v", starts)
	}
}

// fakeNamespaceable satisfies dynamic.NamespaceableResourceInterface for
// start-position resolution; no calls reach the embedded nil interface.
type fakeNamespaceable struct {
	dynamic.NamespaceableResourceInterface
}

func (fakeNamespaceable) Namespace(string) dynamic.ResourceInterface { return nil }

// awaitCondition polls cond until it holds or the deadline expires, so a
// test never has to guess how long an asynchronous stream reader takes.
func awaitCondition(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Watch bookmarks must advance the stream cursor and the acceptance prefix
// for every client encoding. Typed clients decode bookmarks as
// *metav1.PartialObjectMetadata, but every stream uses the dynamic client,
// which decodes them as *unstructured.Unstructured — the previous type
// assertion dropped those, leaving the cursor stale between events.
func TestWatchBookmarkAdvancesCursorForUnstructuredAndTypedObjects(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cases := []struct {
		name     string
		bookmark *unstructured.Unstructured
	}{
		{name: "unstructured"},
		{name: "partial-object-metadata"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clients := map[string]*fakeStreamClient{"a": newFakeStreamClient("1")}
			set, err := openWatchStreams(ctx, logr.Discard(), "test", testStreamStarts(clients, map[string]string{"a": "50"}), false, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer set.stop()

			var obj runtime.Object
			if tc.name == "unstructured" {
				u := &unstructured.Unstructured{}
				u.SetResourceVersion("150")
				obj = u
			} else {
				pom := &metav1.PartialObjectMetadata{}
				pom.SetResourceVersion("140")
				obj = pom
			}
			want := "150"
			if tc.name == "partial-object-metadata" {
				want = "140"
			}
			// The bookmark must be consumed before the event is sent: the
			// bookmark advances the cursor past the event's RV, and a lagging
			// cursor would make the reader reopen the stream instead of
			// delivering the event. The stream reader is driven by next(), so
			// park one call in the background to consume the bookmark while we
			// wait for its effects, then feed the event through the same call.
			nextResult := make(chan watch.Event, 1)
			go func() {
				_, ev, _ := set.next(ctx)
				nextResult <- ev
			}()
			send(clients["a"].current(), watch.Event{Type: watch.Bookmark, Object: obj})
			awaitCondition(t, "bookmark to advance the cursor", func() bool {
				return set.streams[0].cursorValue() == want
			})
			send(clients["a"].current(), streamEvent("a", "x", "160"))

			// The event after the bookmark is still delivered.
			select {
			case ev := <-nextResult:
				if ev.Object.(*unstructured.Unstructured).GetResourceVersion() != "160" {
					t.Fatalf("unexpected event %v", ev)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("next did not return the event after the bookmark")
			}
			awaitCondition(t, "bookmark to advance the acceptance prefix", func() bool {
				return set.checkpoints()["a"] == want
			})
		})
	}
}
