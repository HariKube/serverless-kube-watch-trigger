/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"fmt"
	"net"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	crmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

const (
	metricsNamespace = "serverless_kube_watch_trigger"

	metricResultSuccess = "success"
	metricResultError   = "error"

	metricFailureReasonRequest = "request"
	metricFailureReasonStatus  = "status"

	metricControllerHTTPTrigger  = "httptrigger"
	metricControllerPiTrigger    = "pitrigger"
	metricControllerPiTriggerJob = "pitrigger-job"

	// Per-object mailbox drain outcomes.
	metricMailboxDrainDispatched = "dispatched"
	metricMailboxDrainBusy       = "busy"
	metricMailboxDrainFull       = "full"
	metricMailboxDrainEmpty      = "empty"

	// Watch reconnection outcomes and stable reasons.
	metricWatchReasonClosed   = "closed"
	metricWatchReasonError    = "error"
	metricWatchReasonExpired  = "history_expired"
	metricWatchResultReopened = "reopened"
	metricWatchResultFailed   = "failed"
	metricWatchResultStopped  = "stopped"
)

// Per-trigger delivery metrics. They are registered on the controller-runtime
// registry so they are served on the manager's metrics endpoint alongside the
// standard controller metrics. The `trigger` label identifies a single
// trigger as "namespace/name", which makes the delivery outcome observable
// per trigger in addition to the Kubernetes Events emitted for each failure.
var (
	deliveryCallsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "delivery",
		Name:      "calls_total",
		Help:      "Total number of endpoint calls made by the operator, per trigger and outcome.",
	}, []string{"kind", "trigger", "method", "result", "status_code"})

	deliveryCallsFailedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "delivery",
		Name:      "calls_failed_total",
		Help:      "Total number of failed endpoint calls made by the operator, per trigger and failure reason.",
	}, []string{"kind", "trigger", "method", "reason"})

	// A stable, small-cardinality classification of HTTP/transport failures used
	// for richer observability without exposing raw error strings.
	deliveryCallsFailedClassTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "delivery",
		Name:      "calls_failed_class_total",
		Help:      "Total number of failed endpoint calls classified by stable error class (network, timeout, client_error, server_error, unknown).",
	}, []string{"kind", "trigger", "method", "class"})

	deliveryCallDurationSeconds = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: metricsNamespace,
		Subsystem: "delivery",
		Name:      "call_duration_seconds",
		Help:      "Duration of endpoint calls in seconds, per trigger and outcome.",
		Buckets:   prometheus.DefBuckets,
	}, []string{"kind", "trigger", "method", "result"})

	deliveryRetriesTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "delivery",
		Name:      "retries_total",
		Help:      "Total number of retry attempts performed before a call succeeded or was dropped.",
	}, []string{"kind", "trigger", "method", "result"})

	deliveryBackoffsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "delivery",
		Name:      "backoffs_total",
		Help:      "Total number of times a delivery was delayed because the endpoint was under sustained failure.",
	}, []string{"kind", "trigger"})

	controllersRunning = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Subsystem: "runtime",
		Name:      "controllers_running",
		Help:      "Number of active controller sessions or controller workers currently running, by controller.",
	}, []string{"controller"})

	sessionsLostTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "runtime",
		Name:      "sessions_lost_total",
		Help:      "Number of watcher sessions torn down because their session Lease could not be renewed or was taken over, by controller.",
	}, []string{"controller"})

	watchHistoryExpiredTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "runtime",
		Name:      "watch_history_expired_total",
		Help:      "Number of times a watch stream had to resume from the current resourceVersion because the API server no longer served the stored cursor (HTTP 410). Events in the gap were not delivered.",
	}, []string{"controller"})

	reconcilesRunning = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Subsystem: "runtime",
		Name:      "reconciles_running",
		Help:      "Number of in-flight reconcile calls currently running, by controller.",
	}, []string{"controller"})

	watcherGoroutinesRunning = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Subsystem: "runtime",
		Name:      "watcher_goroutines_running",
		Help:      "Number of watcher goroutines currently running, by controller.",
	}, []string{"controller"})

	piTriggerRunningJobs = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Subsystem: "runtime",
		Name:      "pitrigger_jobs_running",
		Help:      "Number of Pi worker Jobs currently running or reserved for dispatch, per trigger.",
	}, []string{"trigger"})

	// Mailbox (durable per-object queue) metrics. The mailbox is the backbone
	// of the effectively-once guarantee: every accepted event must land here
	// before the stream cursor advances, and exactly one Job/HTTP delivery may
	// drain each entry. These counters make drops and lock contention visible;
	// events_dropped_total must stay at zero in a healthy deployment.
	mailboxEventsEnqueuedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "mailbox",
		Name:      "events_enqueued_total",
		Help:      "Total number of events durably written to the per-object mailbox.",
	}, []string{"kind", "trigger"})

	mailboxEventsDroppedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "mailbox",
		Name:      "events_dropped_total",
		Help:      "Total number of accepted events permanently rejected by the API server (usually the watched object exceeds the ConfigMap size limit) and dropped from the durable queue. MUST stay at zero; every drop is also reported via a MailboxWriteRejected warning event.",
	}, []string{"kind", "trigger"})

	mailboxDequeuesTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "mailbox",
		Name:      "dequeues_total",
		Help:      "Total number of mailbox head entries successfully dequeued after their Job/HTTP delivery completed.",
	}, []string{"kind", "trigger"})

	mailboxDrainsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "mailbox",
		Name:      "object_drains_total",
		Help:      "Total number of per-object mailbox drain cycles by outcome: dispatched (work created), busy (Job/lock held elsewhere), full (maxJobs reached), empty (nothing queued), error.",
	}, []string{"kind", "trigger", "result"})

	mailboxLockConflictsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "mailbox",
		Name:      "object_lock_conflicts_total",
		Help:      "Total number of times a per-object drain could not acquire the object lock because another holder was inside the critical section.",
	}, []string{"kind", "trigger"})

	// Watch stream lifecycle metrics. Reconnects are expected occasionally
	// (server-side timeouts, network blips); a sustained rate of failed
	// reopens means the trigger cannot keep up with its watched resources.
	watchReconnectsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "runtime",
		Name:      "watch_reconnects_total",
		Help:      "Number of watch stream reconnection attempts by controller, stable reason and result.",
	}, []string{"controller", "reason", "result"})

	// PiTrigger job lifecycle metrics: durations, terminal outcomes and requeues.
	pitriggerJobDurationSeconds = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: metricsNamespace,
		Subsystem: "pitrigger",
		Name:      "job_duration_seconds",
		Help:      "Duration of PiTrigger worker Jobs from dispatch to terminal state, in seconds.",
		Buckets:   prometheus.DefBuckets,
	}, []string{"trigger", "outcome"})

	pitriggerJobTerminalsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "pitrigger",
		Name:      "job_terminals_total",
		Help:      "Counts of PiTrigger job terminal outcomes (success, error) and stable reason classifications.",
	}, []string{"trigger", "outcome", "reason"})

	pitriggerJobRequeuesTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: "pitrigger",
		Name:      "job_requeues_total",
		Help:      "Number of times PiTrigger jobs were requeued for processing, by stable reason.",
	}, []string{"trigger", "reason"})
)

func init() {
	crmetrics.Registry.MustRegister(
		deliveryCallsTotal,
		deliveryCallsFailedTotal,
		deliveryCallsFailedClassTotal,
		deliveryCallDurationSeconds,
		deliveryRetriesTotal,
		deliveryBackoffsTotal,
		controllersRunning,
		sessionsLostTotal,
		watchHistoryExpiredTotal,
		reconcilesRunning,
		watcherGoroutinesRunning,
		piTriggerRunningJobs,
		pitriggerJobDurationSeconds,
		pitriggerJobTerminalsTotal,
		pitriggerJobRequeuesTotal,
		mailboxEventsEnqueuedTotal,
		mailboxEventsDroppedTotal,
		mailboxDequeuesTotal,
		mailboxDrainsTotal,
		mailboxLockConflictsTotal,
		watchReconnectsTotal,
	)
}

// recordDeliveryCall records a single endpoint call: its outcome, status code
// and latency. Both the counter and the latency histogram are updated so a
// delivery outcome is fully observable per trigger.
func recordDeliveryCall(result string, statusCode int, latency time.Duration, kind, trigger, method string) {
	deliveryCallsTotal.WithLabelValues(kind, trigger, method, result, fmt.Sprint(statusCode)).Inc()
	deliveryCallDurationSeconds.WithLabelValues(kind, trigger, method, result).Observe(latency.Seconds())
}

// recordDeliveryFailure records a failed endpoint call together with the
// classifying failure reason.
func recordDeliveryFailure(kind, trigger, method, reason string) {
	deliveryCallsFailedTotal.WithLabelValues(kind, trigger, method, reason).Inc()
}

// recordDeliveryRetry records a single retry attempt.
func recordDeliveryRetry(kind, trigger, method, result string) {
	deliveryRetriesTotal.WithLabelValues(kind, trigger, method, result).Inc()
}

// recordDeliveryBackoff records a delivery that was delayed by the
// sustained-failure backoff strategy.
func recordDeliveryBackoff(kind, trigger string) {
	deliveryBackoffsTotal.WithLabelValues(kind, trigger).Inc()
}

func recordControllerRegistered(controller string) {
	controllersRunning.WithLabelValues(controller).Set(1)
}

func recordControllerStopped(controller string) {
	controllersRunning.WithLabelValues(controller).Set(0)
	reconcilesRunning.WithLabelValues(controller).Set(0)
	watcherGoroutinesRunning.WithLabelValues(controller).Set(0)
}

func recordControllerSessionStart(controller string) {
	controllersRunning.WithLabelValues(controller).Inc()
}

// recordSessionLost counts a session torn down due to lease loss; the session
// stop itself is accounted through recordControllerSessionStop as usual.
func recordSessionLost(controller string) {
	sessionsLostTotal.WithLabelValues(controller).Inc()
}

// recordWatchHistoryExpired counts an expired-history recovery (event gap).
func recordWatchHistoryExpired(controller string) {
	watchHistoryExpiredTotal.WithLabelValues(controller).Inc()
}

func recordControllerSessionStop(controller string) {
	controllersRunning.WithLabelValues(controller).Dec()
}

func recordReconcileStart(controller string) {
	reconcilesRunning.WithLabelValues(controller).Inc()
}

func recordReconcileDone(controller string) {
	reconcilesRunning.WithLabelValues(controller).Dec()
}

func recordWatcherGoroutineStart(controller string) {
	watcherGoroutinesRunning.WithLabelValues(controller).Inc()
}

func recordWatcherGoroutineDone(controller string) {
	watcherGoroutinesRunning.WithLabelValues(controller).Dec()
}

func setPiTriggerRunningJobs(trigger string, running int) {
	piTriggerRunningJobs.WithLabelValues(trigger).Set(float64(running))
}

func deletePiTriggerRunningJobs(trigger string) {
	piTriggerRunningJobs.DeleteLabelValues(trigger)
}

// classifyHTTPError produces a small-cardinality, stable label describing the
// observable class of an HTTP/transport failure. Callers should pass the
// transport error (if any) and the HTTP status code when available. The
// function intentionally returns readable labels rather than raw error text to
// avoid label cardinality explosions.
func classifyHTTPError(err error, statusCode int) string {
	if err != nil {
		// network/timeout vs other request errors
		if ne, ok := err.(net.Error); ok {
			if ne.Timeout() {
				return "timeout"
			}
			return "network"
		}
		return "request_error"
	}
	// No transport error - classify by status code range.
	if statusCode >= 200 && statusCode < 300 {
		return metricResultSuccess
	} else if statusCode >= 400 && statusCode < 500 {
		return "client_error"
	} else if statusCode >= 500 && statusCode < 600 {
		return "server_error"
	}
	return "status_unknown"
}

// recordDeliveryHTTPClass increments the failure-class counter used for
// richer HTTP error observability.
func recordDeliveryHTTPClass(kind, trigger, method, class string) {
	deliveryCallsFailedClassTotal.WithLabelValues(kind, trigger, method, class).Inc()
}

// recordPiTriggerJobTerminal records a terminal outcome and duration when the
// caller already has a measured duration.
func recordPiTriggerJobTerminal(trigger, outcome, reason string, duration time.Duration) {
	pitriggerJobDurationSeconds.WithLabelValues(trigger, outcome).Observe(duration.Seconds())
	pitriggerJobTerminalsTotal.WithLabelValues(trigger, outcome, reason).Inc()
}

// recordPiTriggerJobRequeue records that a PiTrigger job was requeued with a
// small-cardinality reason label.
func recordPiTriggerJobRequeue(trigger, reason string) {
	pitriggerJobRequeuesTotal.WithLabelValues(trigger, reason).Inc()
}

// recordMailboxEnqueue records one event durably written to the per-object
// mailbox.
func recordMailboxEnqueue(kind, trigger string) {
	mailboxEventsEnqueuedTotal.WithLabelValues(kind, trigger).Inc()
}

// recordMailboxDrop records one accepted event that was permanently rejected
// by the API server and dropped from the durable queue. Every drop breaks the
// at-least-once delivery guarantee for that single event; the caller must also
// emit a MailboxWriteRejected warning event.
func recordMailboxDrop(kind, trigger string) {
	mailboxEventsDroppedTotal.WithLabelValues(kind, trigger).Inc()
}

// recordMailboxDequeue records one mailbox head entry popped after its work
// (Job or HTTP delivery) completed.
func recordMailboxDequeue(kind, trigger string) {
	mailboxDequeuesTotal.WithLabelValues(kind, trigger).Inc()
}

// recordMailboxDrain records the outcome of one per-object drain cycle.
func recordMailboxDrain(kind, trigger, result string) {
	mailboxDrainsTotal.WithLabelValues(kind, trigger, result).Inc()
}

// recordMailboxLockConflict records a drain that could not acquire the object
// lock because another holder was inside the critical section.
func recordMailboxLockConflict(kind, trigger string) {
	mailboxLockConflictsTotal.WithLabelValues(kind, trigger).Inc()
}

// recordWatchReconnect records one watch stream reconnection attempt.
func recordWatchReconnect(controller, reason, result string) {
	watchReconnectsTotal.WithLabelValues(controller, reason, result).Inc()
}
