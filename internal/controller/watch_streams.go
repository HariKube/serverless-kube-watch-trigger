package controller

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/facette/natsort"
	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/utils/ptr"
)

// Watch streams, cursors and checkpoints.
//
// A trigger that watches several namespaces owns one watch stream per
// namespace (or a single cluster-wide stream). ResourceVersions are only
// meaningful per stream: an event with RV 90 in namespace B can be delivered
// after an event with RV 100 in namespace A, so resuming every stream from a
// shared maximum would silently skip B's event. Each stream therefore tracks
// two values of its own:
//
//   - cursor: the newest resourceVersion the reader has received on this
//     stream (events and bookmarks). It is the in-session resume position
//     used when the server closes the stream or an error event arrives.
//   - checkpoint: the newest resourceVersion up to which every event on this
//     stream has been durably accepted (persisted to a mailbox, turned into a
//     Job, or delivered). It is persisted to the trigger status and is the
//     restart position. Acceptance can complete out of order across workers,
//     so the checkpoint is the contiguous accepted prefix, never the maximum.
//
// Expired history (HTTP 410 / ResourceExpired) is handled explicitly: the
// stream re-lists to learn the current resourceVersion, reports the gap
// through onHistoryExpired (metric + Kubernetes Event + log) and resumes from
// there. Events between the old cursor and the new one are lost by the API
// server, not by this controller; the gap is made observable rather than
// retried forever against an unusable cursor.

// clusterStreamKey is the status key of the single cluster-wide stream used
// when spec.namespaces is empty.
const clusterStreamKey = "*"

const (
	minWatchReconnectBackoff = time.Second
	maxWatchReconnectBackoff = 30 * time.Second
)

// acceptanceTracker computes the contiguous accepted prefix of a stream.
// Entries are registered in watch order (begin) and completed in any order
// (done); the checkpoint advances past every leading completed entry.
type acceptanceTracker struct {
	mu         sync.Mutex
	entries    []acceptEntry
	checkpoint string
}

type acceptEntry struct {
	rv   string
	done bool
}

// begin registers an event that has been received but not yet accepted.
func (t *acceptanceTracker) begin(rv string) {
	if rv == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entries = append(t.entries, acceptEntry{rv: rv})
}

// done marks an event accepted and advances the checkpoint over the leading
// accepted entries.
func (t *acceptanceTracker) done(rv string) {
	if rv == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.entries {
		if t.entries[i].rv == rv {
			t.entries[i].done = true
			break
		}
	}
	t.collapseLocked()
}

// mark registers and immediately accepts rv (bookmarks, events accepted
// synchronously by the reader).
func (t *acceptanceTracker) mark(rv string) {
	if rv == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entries = append(t.entries, acceptEntry{rv: rv, done: true})
	t.collapseLocked()
}

// reset forgets all pending work and sets the checkpoint; used after an
// expired-history recovery where the old positions are no longer valid.
func (t *acceptanceTracker) reset(rv string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entries = nil
	t.checkpoint = rv
}

func (t *acceptanceTracker) collapseLocked() {
	n := 0
	for n < len(t.entries) && t.entries[n].done {
		if t.checkpoint == "" || natsort.Compare(t.checkpoint, t.entries[n].rv) {
			t.checkpoint = t.entries[n].rv
		}
		n++
	}
	t.entries = t.entries[n:]
}

// value returns the current checkpoint ("" when nothing was accepted yet).
func (t *acceptanceTracker) value() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.checkpoint
}

// pending reports how many received events are not yet accepted.
func (t *acceptanceTracker) pending() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

// watchStream is one namespace (or cluster-wide) watch of a trigger.
type watchStream struct {
	key    string
	client dynamic.ResourceInterface
	cursor atomic.Pointer[string]
	accept acceptanceTracker

	// watcher is owned by the reader goroutine (next/reopen); stop() may be
	// called from another goroutine, hence the mutex.
	mu      sync.Mutex
	watcher watch.Interface
}

func (s *watchStream) setWatcher(w watch.Interface) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.watcher != nil {
		s.watcher.Stop()
	}
	s.watcher = w
}

func (s *watchStream) resultChan() <-chan watch.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.watcher == nil {
		return nil
	}
	return s.watcher.ResultChan()
}

// advanceCursor moves the in-session resume position forward.
func (s *watchStream) advanceCursor(rv string) {
	advanceMaxResourceVersion(&s.cursor, rv)
}

func (s *watchStream) cursorValue() string {
	if v := s.cursor.Load(); v != nil {
		return *v
	}
	return ""
}

// watchStreamSet owns every stream of one trigger session.
type watchStreamSet struct {
	logger           logr.Logger
	controller       string
	streams          []*watchStream
	labelSelector    []string
	fieldSelector    []string
	onHistoryExpired func(key, from, to string)
	backoff          time.Duration
}

// watchStreamStart describes where one stream starts.
type watchStreamStart struct {
	key             string
	client          dynamic.ResourceInterface
	resourceVersion string
}

// openWatchStreams opens one watch per start entry. sendInitialEvents only
// applies to the initial open; reconnects never replay initial events.
// controller is the metrics label identifying the owning controller
// (e.g. metricControllerPiTrigger); it labels watch reconnect metrics.
func openWatchStreams(ctx context.Context, logger logr.Logger, controller string, starts []watchStreamStart, sendInitialEvents bool, labelSelector, fieldSelector []string, onHistoryExpired func(key, from, to string)) (*watchStreamSet, error) {
	set := &watchStreamSet{
		logger:           logger,
		controller:       controller,
		labelSelector:    labelSelector,
		fieldSelector:    fieldSelector,
		onHistoryExpired: onHistoryExpired,
		backoff:          minWatchReconnectBackoff,
	}
	for _, start := range starts {
		stream := &watchStream{key: start.key, client: start.client}
		resourceVersion := start.resourceVersion
		if resourceVersion == "" && sendInitialEvents {
			// "Start at the current revision" plus an explicit server-side
			// replay of the matching current objects: the trigger asks for the
			// present state, and anything missed while no session ran is folded
			// into it by design.
			resourceVersion = "0"
		}
		if resourceVersion == "" {
			// A fresh stream (first session, spec change) has no cursor yet.
			// Watching from "" means "start at the current revision": every
			// event between this moment and the next restart would be folded
			// into the current state and silently skipped, because a restart
			// would resume from the floor persisted below — already ahead of
			// those events. List first and start the watch at the list's RV so
			// the floor is a real, replayable position in the history. The list
			// reuses the caller's context: it must complete quickly even for an
			// unresponsive endpoint, or session creation hangs — a bounded
			// timeout would not help, the reconcile context itself is the budget.
			list, err := start.client.List(ctx, metav1.ListOptions{LabelSelector: strings.Join(labelSelector, ","), FieldSelector: strings.Join(fieldSelector, ",")})
			if err != nil {
				set.stop()
				return nil, fmt.Errorf("list initial stream position for %s: %w", start.key, err)
			}
			resourceVersion = list.GetResourceVersion()
			if resourceVersion == "" {
				set.stop()
				return nil, fmt.Errorf("list initial stream position for %s: empty resourceVersion", start.key)
			}
		}
		stream.cursor.Store(ptr.To(resourceVersion))
		stream.accept.reset(resourceVersion)
		watcher, err := stream.client.Watch(ctx, buildWatcherListOptions(resourceVersion, sendInitialEvents, labelSelector, fieldSelector))
		if err != nil {
			if isExpiredHistory(err) {
				// The persisted checkpoint is older than the server's history:
				// recover immediately instead of failing the session start.
				if err := set.recoverExpired(ctx, stream); err != nil {
					set.stop()
					return nil, err
				}
				set.streams = append(set.streams, stream)
				continue
			}
			set.stop()
			return nil, err
		}
		stream.setWatcher(watcher)
		set.streams = append(set.streams, stream)
	}
	return set, nil
}

// stop closes every stream.
func (set *watchStreamSet) stop() {
	for _, stream := range set.streams {
		stream.setWatcher(nil)
	}
}

// checkpoints returns the per-stream accepted prefixes keyed for the status.
func (set *watchStreamSet) checkpoints() map[string]string {
	out := make(map[string]string, len(set.streams))
	for _, stream := range set.streams {
		if v := stream.accept.value(); v != "" {
			out[stream.key] = v
		}
	}
	return out
}

// next blocks for the next event from any stream. It transparently reopens
// closed or errored streams (only the affected one) and recovers expired
// history. ok is false only when ctx ends.
func (set *watchStreamSet) next(ctx context.Context) (*watchStream, watch.Event, bool) {
	for {
		cases := make([]reflect.SelectCase, 0, len(set.streams)+1)
		for _, stream := range set.streams {
			cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(stream.resultChan())})
		}
		cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(ctx.Done())})
		chosen, data, ok := reflect.Select(cases)
		if chosen == len(set.streams) {
			return nil, watch.Event{}, false
		}
		stream := set.streams[chosen]
		if !ok {
			if !set.reopen(ctx, stream, "closed") {
				return nil, watch.Event{}, false
			}
			continue
		}
		event := data.Interface().(watch.Event)
		if event.Type == watch.Error {
			reason := "error event"
			if isExpiredHistoryEvent(event) {
				if !set.reopenAfterExpiry(ctx, stream) {
					return nil, watch.Event{}, false
				}
				continue
			}
			if status, ok := event.Object.(*metav1.Status); ok && status != nil {
				reason = fmt.Sprintf("error event: %s", status.Message)
			}
			if !set.reopen(ctx, stream, reason) {
				return nil, watch.Event{}, false
			}
			continue
		}
		if event.Object == nil {
			continue
		}
		set.backoff = minWatchReconnectBackoff
		if event.Type == watch.Bookmark {
			// Bookmark objects arrive as whatever the stream client decodes:
			// *metav1.PartialObjectMetadata for typed clients, but every stream
			// here uses the dynamic client, which decodes them as
			// *unstructured.Unstructured. Assert the metav1.Object interface so
			// both forms advance the cursor and the acceptance prefix.
			if bookmark, ok := event.Object.(metav1.Object); ok && bookmark != nil && bookmark.GetResourceVersion() != "" {
				stream.advanceCursor(bookmark.GetResourceVersion())
				stream.accept.mark(bookmark.GetResourceVersion())
			}
			continue
		}
		return stream, event, true
	}
}

// reopen re-establishes one stream from its cursor with backoff. It returns
// false when ctx ended.
func (set *watchStreamSet) reopen(ctx context.Context, stream *watchStream, reason string) bool {
	stream.setWatcher(nil)
	for {
		if ctx.Err() != nil {
			recordWatchReconnect(set.controller, watchReconnectReason(reason), metricWatchResultStopped)
			return false
		}
		cursor := stream.cursorValue()
		set.logger.V(1).Info("Watch stream reconnecting", "stream", stream.key, "reason", reason, "cursor", cursor)
		watcher, err := stream.client.Watch(ctx, buildWatcherListOptions(cursor, false, set.labelSelector, set.fieldSelector))
		if err == nil {
			stream.setWatcher(watcher)
			set.backoff = minWatchReconnectBackoff
			set.logger.V(1).Info("Watch stream reconnected", "stream", stream.key, "reason", reason)
			recordWatchReconnect(set.controller, watchReconnectReason(reason), metricWatchResultReopened)
			return true
		}
		if isExpiredHistory(err) {
			if rerr := set.recoverExpired(ctx, stream); rerr == nil {
				recordWatchReconnect(set.controller, watchReconnectReason(reason), metricWatchResultReopened)
				return true
			} else {
				err = rerr
			}
		}
		recordWatchReconnect(set.controller, watchReconnectReason(reason), metricWatchResultFailed)
		set.logger.Error(err, "Reconnect failed", "stream", stream.key, "reason", reason, "retryAfter", set.backoff.String())
		if !sleepContext(ctx, set.backoff) {
			recordWatchReconnect(set.controller, watchReconnectReason(reason), metricWatchResultStopped)
			return false
		}
		set.backoff = min(set.backoff*2, maxWatchReconnectBackoff)
	}
}

// reopenAfterExpiry handles a 410 error event delivered on an open stream.
func (set *watchStreamSet) reopenAfterExpiry(ctx context.Context, stream *watchStream) bool {
	stream.setWatcher(nil)
	for {
		if ctx.Err() != nil {
			recordWatchReconnect(set.controller, metricWatchReasonExpired, metricWatchResultStopped)
			return false
		}
		err := set.recoverExpired(ctx, stream)
		if err == nil {
			recordWatchReconnect(set.controller, metricWatchReasonExpired, metricWatchResultReopened)
			return true
		}
		recordWatchReconnect(set.controller, metricWatchReasonExpired, metricWatchResultFailed)
		set.logger.Error(err, "Expired-history recovery failed", "stream", stream.key, "retryAfter", set.backoff.String())
		if !sleepContext(ctx, set.backoff) {
			recordWatchReconnect(set.controller, metricWatchReasonExpired, metricWatchResultStopped)
			return false
		}
		set.backoff = min(set.backoff*2, maxWatchReconnectBackoff)
	}
}

// watchReconnectReason collapses free-form reconnect reasons into a stable,
// small-cardinality label for the watch_reconnects_total metric.
func watchReconnectReason(reason string) string {
	switch {
	case reason == "closed":
		return metricWatchReasonClosed
	case strings.Contains(reason, "expired"):
		return metricWatchReasonExpired
	default:
		return metricWatchReasonError
	}
}

// recoverExpired re-lists to learn the current resourceVersion, reports the
// gap and reopens the stream from the fresh position. Pending acceptance for
// the stream is reset: those events were received before the gap and are
// either already durable or lost with the in-memory window, so they cannot
// hold the checkpoint behind a cursor the server no longer serves.
func (set *watchStreamSet) recoverExpired(ctx context.Context, stream *watchStream) error {
	from := stream.cursorValue()
	list, err := stream.client.List(ctx, metav1.ListOptions{
		Limit:         1,
		LabelSelector: strings.Join(set.labelSelector, ","),
		FieldSelector: strings.Join(set.fieldSelector, ","),
	})
	if err != nil {
		return fmt.Errorf("relist after expired history: %w", err)
	}
	to := list.GetResourceVersion()
	if to == "" {
		return fmt.Errorf("relist after expired history returned no resourceVersion")
	}
	watcher, err := stream.client.Watch(ctx, buildWatcherListOptions(to, false, set.labelSelector, set.fieldSelector))
	if err != nil {
		return fmt.Errorf("reopen after expired history: %w", err)
	}
	stream.cursor.Store(ptr.To(to))
	stream.accept.reset(to)
	stream.setWatcher(watcher)
	set.backoff = minWatchReconnectBackoff
	set.logger.Info("Watch history expired; resumed from current resourceVersion, events in the gap were not delivered", "stream", stream.key, "from", from, "to", to)
	if set.onHistoryExpired != nil {
		set.onHistoryExpired(stream.key, from, to)
	}
	return nil
}

func isExpiredHistory(err error) bool {
	return apierrors.IsResourceExpired(err) || apierrors.IsGone(err)
}

func isExpiredHistoryEvent(event watch.Event) bool {
	status, ok := event.Object.(*metav1.Status)
	if !ok || status == nil {
		return false
	}
	return status.Code == 410 || status.Reason == metav1.StatusReasonExpired || status.Reason == metav1.StatusReasonGone
}

// streamKeyFor maps a watched namespace to its status key.
func streamKeyFor(namespace string) string {
	if namespace == "" {
		return clusterStreamKey
	}
	return namespace
}

// buildWatchStreamStarts pairs each namespace client with its start position:
// the persisted checkpoint for that stream when present, else fallback.
func buildWatchStreamStarts(resourceClient dynamic.NamespaceableResourceInterface, namespaces []string, checkpoints map[string]string, fallback string) []watchStreamStart {
	startFor := func(key string, client dynamic.ResourceInterface) watchStreamStart {
		rv := fallback
		if cp, ok := checkpoints[key]; ok && cp != "" {
			rv = cp
		}
		return watchStreamStart{key: key, client: client, resourceVersion: rv}
	}
	if len(namespaces) == 0 {
		return []watchStreamStart{startFor(clusterStreamKey, resourceClient)}
	}
	starts := make([]watchStreamStart, 0, len(namespaces))
	for _, namespace := range namespaces {
		starts = append(starts, startFor(streamKeyFor(namespace), resourceClient.Namespace(namespace)))
	}
	return starts
}

// checkpointsChanged reports whether two checkpoint maps differ.
func checkpointsChanged(a, b map[string]string) bool {
	if len(a) != len(b) {
		return true
	}
	for k, v := range a {
		if b[k] != v {
			return true
		}
	}
	return false
}
