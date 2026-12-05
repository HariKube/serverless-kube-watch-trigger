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
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"sync"
	"text/template"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/lease"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/partition"
	triggerwatcher "github.com/harikube/serverless-kube-watch-trigger/pkg/watcher"
)

var ErrInvalidTriggerContent = errors.New("invalid trigger content")

type watchInitializer interface {
	WatchInit(ctx context.Context) error
}

type Watcher struct {
	Initializer watchInitializer
}

func (w *Watcher) Start(ctx context.Context) error {
	return w.Initializer.WatchInit(ctx)
}

// HTTPTriggerReconciler reconciles a HTTPTrigger object
type HTTPTriggerReconciler struct {
	client.Client
	// APIReader, when set, is an uncached reader (manager.GetAPIReader()) used
	// for annotation and session Lease ownership reads; see leaseClient.
	APIReader     client.Reader
	Scheme        *runtime.Scheme
	DynamicClient *dynamic.DynamicClient
	Recorder      record.EventRecorder

	PartitionController *partition.Controller

	deliveryGateRegistry

	// sessionRegistry holds the lease-fenced watcher sessions (shared code).
	sessionRegistry

	ctx context.Context

	triggerLocksLock sync.Mutex
	triggerLocks     map[string]*sync.Mutex
}

// httpTriggerSession is the per-controller name of the shared triggerSession handle.
type httpTriggerSession = triggerSession

// httpDeliveryTask is a fully self-contained unit of work describing one HTTP
// delivery: every template has already been rendered and every secret resolved
// by the watch-loop reader before the task is enqueued, so a delivery worker
// only has to perform the (potentially slow) HTTP call. Decoupling rendering
// from delivery lets the reader keep consuming watch events while earlier
// deliveries are still in flight, which is what prevents a slow endpoint from
// blocking the processing of subsequent changes to the same (or any) resource.
type httpDeliveryTask struct {
	eventType string
	metadata  map[string]interface{}
	method    string
	url       string
	body      string
	headers   map[string]string
	rv        string
	// stream is the watch stream the event arrived on; its acceptance
	// tracker is advanced once the delivery succeeded (in-memory mode).
	stream *watchStream
}

// httpDeliveryQueueCapacity sizes the bounded delivery-task buffer. It scales
// with the worker count so that, even when every worker is busy on a slow
// call, the reader can still accept a burst of further events before applying
// back-pressure. A generous per-worker buffer keeps bursty change storms from
// stalling the reader while still bounding in-flight memory.
func httpDeliveryQueueCapacity(concurrency uint8) int {
	const perWorker = 64
	workers := int(normalizeConcurrency(concurrency))
	return workers * perWorker
}

// triggerLock returns the mutex that serializes reconcile work (session
// creation, update and deletion) for a single trigger so a trigger can never
// end up with more than one live watcher session. Reconciles for different
// triggers hold different locks and therefore run in parallel instead of
// serializing on the shared runningTriggersLock.
func (r *HTTPTriggerReconciler) triggerLock(triggerRefName string) *sync.Mutex {
	r.triggerLocksLock.Lock()
	defer r.triggerLocksLock.Unlock()

	if mu, ok := r.triggerLocks[triggerRefName]; ok {
		return mu
	}

	mu := &sync.Mutex{}
	r.triggerLocks[triggerRefName] = mu

	return mu
}

// +kubebuilder:rbac:groups=triggers.harikube.info,resources=httptriggers,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=triggers.harikube.info,resources=httptriggers/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=triggers.harikube.info,resources=httptriggers/finalizers,verbs=update
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=create;delete;get;list;watch;patch;update

// +kubebuilder:rbac:groups="",resources=secrets,verbs=create;delete;get;list;watch;patch;update
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;delete;get;list;patch;update

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
// TODO(user): Modify the Reconcile function to compare the state specified by
// the HTTPTrigger object against the actual cluster state, and then
// perform operations to make the cluster state reflect the state specified by
// the user.
//
// For more details, check Reconcile and its Result here:
// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/reconcile
func (r *HTTPTriggerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	recordReconcileStart(metricControllerHTTPTrigger)
	defer recordReconcileDone(metricControllerHTTPTrigger)

	logger := logf.FromContext(ctx).WithValues("controller", "httptrigger", "name", req.NamespacedName)
	triggerRefName := req.String()

	// Serialize reconcile work per trigger (never globally) so a trigger's
	// watcher session is created/updated/deleted atomically while triggers
	// reconcile against each other in parallel.
	triggerMu := r.triggerLock(triggerRefName)
	triggerMu.Lock()
	defer triggerMu.Unlock()

	trigger := triggersv1.HTTPTrigger{}
	if err := r.Get(ctx, req.NamespacedName, &trigger); err != nil {
		if apierrors.IsNotFound(err) {
			// The trigger was deleted without a finalizer and is already gone.
			// Make sure its watcher session is cancelled and the map entry is
			// removed so it cannot keep delivering events as a zombie.
			r.stopRunningTrigger(triggerRefName)
			r.remove(triggerRefName)
			return ctrl.Result{}, nil
		}

		logger.Error(err, "Trigger fetch failed")
		return ctrl.Result{}, err
	}

	if done, err := r.preflightReconcile(ctx, logger, triggerRefName, &trigger); done || err != nil {
		return ctrl.Result{}, err
	}

	// Opt-in per-trigger reconcile lease (spec.lockDuration). It is claimed
	// before the running session is torn down so a trigger whose lease is held
	// by another replica keeps its current watcher instead of going dark until
	// the requeue fires.
	annotationLeaseToken, annotationLeaseRequeue, err := acquireAnnotationLease(
		ctx,
		logger,
		r.leaseClient(),
		&trigger,
		trigger.Spec.LockDuration.Duration,
	)
	if err != nil {
		return ctrl.Result{}, err
	}
	if annotationLeaseRequeue != nil {
		return *annotationLeaseRequeue, nil
	}
	triggerSettled := false
	if annotationLeaseToken != "" {
		defer func() {
			// A failed reconcile keeps the lease so the next attempt (or the
			// requeue that follows) still observes an exclusive claim.
			if !triggerSettled {
				return
			}
			_ = releaseAnnotationLease(ctx, logger, r.leaseClient(), &trigger, annotationLeaseToken)
		}()
	}

	r.stopRunningTrigger(triggerRefName)

	recoveryRestart := !trigger.Status.ErrorTime.IsZero() &&
		trigger.Status.LastGeneration == trigger.Generation

	patchedTrigger := trigger.DeepCopy()
	patchedTrigger.Status.LastGeneration = trigger.Generation

	createResult, err := r.createTrigger(ctx, logger, triggerRefName, &trigger)
	if err != nil {
		permanent := errors.Is(err, ErrInvalidTriggerContent)
		if !permanent {
			logger.Error(err, "Trigger initialization failed")
		}

		patchedTrigger.Status.Phase = triggersv1.TriggerPhaseError
		patchedTrigger.Status.ErrorTime = metav1.Now()
		patchedTrigger.Status.ErrorReason = err.Error()
		patchedTrigger.Status.ErrorResourceVersion = "0"

		if err := r.Status().Patch(ctx, patchedTrigger, client.MergeFrom(&trigger)); err != nil {
			if apierrors.IsNotFound(err) {
				return ctrl.Result{}, nil
			}

			logger.Error(err, "Trigger status update failed")
			return ctrl.Result{}, err
		}

		if permanent {
			return ctrl.Result{}, nil
		}

		return ctrl.Result{}, err
	}
	if createResult != nil {
		// Waiting for another replica's session is not a failed reconcile.
		// Release our short-lived annotation claim so a standby does not
		// continually hold it while the active watcher owns the session Lease.
		triggerSettled = true
		return *createResult, nil
	}

	patchedTrigger.Status.Phase = triggersv1.TriggerPhaseRunning
	if !recoveryRestart {
		patchedTrigger.Status.ErrorTime = metav1.Time{}
		patchedTrigger.Status.ErrorReason = ""
		patchedTrigger.Status.ErrorResourceVersion = "0"
	}

	if err := r.Status().Patch(ctx, patchedTrigger, client.MergeFrom(&trigger)); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}

		logger.Error(err, "Trigger status update failed")
		return ctrl.Result{}, err
	}
	triggerSettled = true

	return ctrl.Result{}, nil
}

func (r *HTTPTriggerReconciler) preflightReconcile(ctx context.Context, logger logr.Logger, triggerRefName string, trigger *triggersv1.HTTPTrigger) (bool, error) {
	if trigger.DeletionTimestamp != nil || !trigger.DeletionTimestamp.IsZero() {
		logger.Info("Trigger deleted")
		if err := r.deliverOwnerLeaseTimeoutCallback(ctx, logger, triggerRefName, trigger); err != nil {
			logger.Error(err, "Trigger deletion timeout callback failed")
		}
		r.stopRunningTrigger(triggerRefName)
		r.remove(triggerRefName)
		return true, nil
	}
	// spec.timeout is measured from creation, not from session start. A
	// trigger whose lifetime already elapsed (controller downtime, failover,
	// or a timeout shorter than the API server's timestamp granularity) is
	// deleted here instead of starting a session that would expire at once;
	// the deletion reconcile then delivers the timeout callback as usual.
	if sessionTimeout := trigger.Spec.Timeout.Duration; sessionTimeout > 0 &&
		time.Now().After(trigger.CreationTimestamp.Add(sessionTimeout)) {
		logger.Info("Trigger already timed out before reconcile; requesting deletion", "timeout", sessionTimeout.String())
		deleteCtx, deleteCancel := context.WithTimeout(ctx, 10*time.Second)
		defer deleteCancel()
		if deleted, err := deleteTriggerIncarnation(deleteCtx, r.Client, trigger); err != nil {
			return true, err
		} else if !deleted {
			logger.V(1).Info("Timed out trigger was replaced or removed before deletion; skipping", "uid", trigger.UID)
		}
		r.stopRunningTrigger(triggerRefName)
		return true, nil
	}
	if r.PartitionController != nil && !r.PartitionController.OwnsObject(trigger) {
		r.stopRunningTrigger(triggerRefName)
		r.remove(triggerRefName)
		return true, nil
	}
	if trigger.Status.Phase == triggersv1.TriggerPhaseError &&
		trigger.Status.LastGeneration == trigger.Generation && r.hasLocalSession(triggerRefName) {
		// A runtime delivery failure latched the phase to Error while the
		// session is alive and still retrying (durable mode retries the
		// mailbox head forever). Rebuilding the session here would cancel
		// that retry, replay the event and fail again — a restart storm
		// that also never lets spec.timeout fire. The session owns the retry;
		// the status latch is cleared by the next successful delivery or by
		// the recovery restart once the session really is gone.
		logger.V(1).Info("Trigger reports a runtime error but its session is live; leaving the session to retry")
		return true, nil
	}
	if trigger.Status.Phase == triggersv1.TriggerPhaseRunning {
		if err := r.clearExpiredAnnotationLease(ctx, logger, trigger); err != nil {
			return true, err
		}
		if trigger.Status.LastGeneration == trigger.Generation {
			if !r.hasLocalSession(triggerRefName) {
				// Running without a local watcher session: the previous session
				// was torn down after a lost session Lease (or the Lease was
				// held elsewhere when we last tried). Rebuild it; the session
				// Lease decides whether this replica may do so now.
				logger.Info("Trigger is Running without a local watcher session; rebuilding session")
				return false, nil
			}
			if stamp, ok := trigger.Annotations[piTriggerWorkerFinishedRequeueAnnotation]; ok {
				// Operator (or peer) asked for a mailbox re-scan: hand it to the
				// local session and acknowledge the stamp.
				r.localSession(triggerRefName).requestBacklogScan()
				if err := ackDrainRequestAnnotation(ctx, r.Client, trigger, stamp); err != nil && !apierrors.IsConflict(err) {
					return true, err
				}
			}
			return true, nil
		}
	}
	if trigger.Generation == 1 && trigger.Status.LastGeneration == 0 {
		logger.Info("Trigger created")
		return false, nil
	}

	logger.Info("Trigger updated")
	return false, nil
}

// clearExpiredAnnotationLease removes an annotation lease that a previous
// reconcile left behind. A lease that is still valid is left in place so a
// replica that is mid-reconcile keeps its claim, and the current reconcile
// requeues on it instead of racing ahead.
func (r *HTTPTriggerReconciler) clearExpiredAnnotationLease(ctx context.Context, logger logr.Logger, trigger *triggersv1.HTTPTrigger) error {
	return clearExpiredAnnotationLease(ctx, logger, r.leaseClient(), trigger, trigger.Spec.LockDuration.Duration)
}

func (r *HTTPTriggerReconciler) deliverOwnerLeaseTimeoutCallback(ctx context.Context, logger logr.Logger, triggerRefName string, trigger *triggersv1.HTTPTrigger) error {
	leaseName, ok, err := r.expiredOwnerLeaseName(ctx, trigger, time.Now().UTC())
	if err != nil {
		return err
	}

	timeoutMessage := "trigger session timed out"
	if ok {
		timeoutMessage = fmt.Sprintf("owner lease %s timed out", leaseName)
	}
	payload, err := runtime.DefaultUnstructuredConverter.ToUnstructured(trigger.DeepCopy())
	if err != nil {
		return err
	}
	payload["message"] = timeoutMessage
	payload["eventType"] = string(triggersv1.EventTypeDeleted)
	if ok {
		payload["timedOutLease"] = map[string]interface{}{"name": leaseName}
	}

	compiledTemplates := map[string]*template.Template{}
	if err := compileSharedTemplates(compiledTemplates, "", trigger.Spec.URL, trigger.Spec.Headers); err != nil {
		return err
	}
	if trigger.Spec.Body.Template != "" {
		if err := addCompiledTemplate(compiledTemplates, "body_template", trigger.Spec.Body.Template, template.FuncMap{"toJson": toJson}); err != nil {
			return errors.Join(err, ErrInvalidTriggerContent, errors.New("failed to parse body template"))
		}
	}

	depFetchCtx, depFetchCancel := context.WithTimeout(ctx, time.Minute)
	defer depFetchCancel()

	serviceScheme, servicePort, err := resolveServiceEndpoint(depFetchCtx, r, trigger.Spec.URL.Service)
	if err != nil {
		return err
	}

	var userAuthPassword string
	if trigger.Spec.Auth.BasicAuth != nil {
		userAuthPassword, err = loadSecretString(depFetchCtx, r, trigger.Namespace, trigger.Spec.Auth.BasicAuth.PasswordRef)
		if err != nil {
			return err
		}
	}

	headerSecrets, err := loadHeaderSecrets(depFetchCtx, r, trigger.Namespace, trigger.Spec.Headers.FromSecretRef)
	if err != nil {
		return err
	}

	var signature []byte
	if trigger.Spec.Body.Signature.KeySecretRef.Name != "" {
		signature, err = loadSecretBytes(depFetchCtx, r, trigger.Namespace, trigger.Spec.Body.Signature.KeySecretRef)
		if err != nil {
			return err
		}
	}

	httpClient, err := newTriggerHTTPClient(depFetchCtx, r, trigger.Namespace, trigger.Spec.Auth.TLS, trigger.Spec.Delivery.Timeout.Duration, normalizeConcurrency(trigger.Spec.Concurrency))
	if err != nil {
		return err
	}

	url, err := buildTriggerURL(trigger.Spec.URL, compiledTemplates, payload, serviceScheme, servicePort)
	if err != nil {
		return err
	}

	body := toJson(map[string]string{"message": timeoutMessage})
	if trigger.Spec.Body.Template != "" {
		body, err = renderTemplateToString(compiledTemplates, "body_template", payload)
		if err != nil {
			return err
		}
	}

	contentType := trigger.Spec.Body.ContentType
	if contentType == "" {
		contentType = defaultContentType
	}
	headers, err := buildTriggerHeaders(contentType, trigger.Spec.Headers, headerSecrets, compiledTemplates, payload)
	if err != nil {
		return err
	}
	if trigger.Spec.Body.Signature.HMAC != nil {
		var hashFunc func() hash.Hash
		switch trigger.Spec.Body.Signature.HMAC.HashType {
		case triggersv1.SignatureHashTypeSHA256:
			hashFunc = sha256.New
		case triggersv1.SignatureHashTypeSHA512:
			hashFunc = sha512.New
		}

		hasher := hmac.New(hashFunc, signature)
		_, _ = hasher.Write([]byte(body))
		headers[trigger.Spec.Body.Signature.Header] = hex.EncodeToString(hasher.Sum(nil))
	}

	metadata, _ := payload["metadata"].(map[string]interface{})
	if metadata == nil {
		metadata = map[string]interface{}{
			"name":            trigger.Name,
			"namespace":       trigger.Namespace,
			"resourceVersion": trigger.ResourceVersion,
		}
	}

	_, err = deliverPayload(
		ctx,
		logger,
		httpClient,
		triggerRefName,
		methodOrDefault(trigger.Spec.Method),
		url,
		body,
		headers,
		trigger.Spec.Auth.BasicAuth,
		userAuthPassword,
		trigger.Spec.Delivery.Retries,
		trigger.Spec.Delivery.Timeout.Duration,
		retryBackoff{min: defaultRetryBackoffMin, max: defaultRetryBackoffMax},
		string(triggersv1.EventTypeDeleted),
		metadata,
	)
	return err
}

func (r *HTTPTriggerReconciler) expiredOwnerLeaseName(ctx context.Context, trigger *triggersv1.HTTPTrigger, now time.Time) (string, bool, error) {
	if trigger == nil {
		return "", false, nil
	}

	for _, owner := range trigger.GetOwnerReferences() {
		if owner.APIVersion != coordinationv1.SchemeGroupVersion.String() || owner.Kind != "Lease" || owner.Name == "" {
			continue
		}

		ownerLease := &coordinationv1.Lease{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: trigger.Namespace, Name: owner.Name}, ownerLease); err != nil {
			if apierrors.IsNotFound(err) {
				return owner.Name, true, nil
			}
			return "", false, err
		}
		if lease.OwnerLeaseExpired(ownerLease, now) {
			return owner.Name, true, nil
		}
	}

	return "", false, nil
}

// leaseClient is the client used for session Lease operations: writes go to
// the API server, reads bypass the informer cache (see authoritativeClient).
func (r *HTTPTriggerReconciler) leaseClient() client.Client {
	return newAuthoritativeClient(r.Client, r.APIReader)
}

//nolint:gocyclo
func (r *HTTPTriggerReconciler) createTrigger(reconcileCtx context.Context, reconcileLogger logr.Logger, triggerRefName string, trigger *triggersv1.HTTPTrigger) (*ctrl.Result, error) {
	// Per-stream restart positions: the persisted checkpoints when they belong
	// to this generation, else the legacy single cursor as fallback. The
	// informer cache can lag the checkpoint flusher (10s tick), so resume
	// positions are re-read through the uncached reader: restarting from a
	// stale, older checkpoint replays already-accepted events (at-least-once),
	// while restarting from a heuristic cursor that ran ahead can skip them.
	// The trigger's own resourceVersion only seeds the legacy cursor when this
	// incarnation already ran once (i.e. some checkpoint state exists): for a
	// fresh first session the trigger RV can be ahead of the watched source,
	// and using it would skip everything below it.
	var resourceVersion string
	if len(trigger.Status.WatchCheckpoints) > 0 || trigger.Status.ErrorResourceVersion != "" {
		resourceVersion = triggerResourceVersion(trigger.Status.ErrorResourceVersion)
	}
	lastGeneration := trigger.Status.LastGeneration
	watchCheckpoints := trigger.Status.WatchCheckpoints
	latest := &triggersv1.HTTPTrigger{}
	if err := r.authoritativeReader().Get(reconcileCtx, client.ObjectKeyFromObject(trigger), latest); err == nil {
		if latest.UID == trigger.UID {
			if latest.Status.LastGeneration > lastGeneration {
				lastGeneration = latest.Status.LastGeneration
			}
			watchCheckpoints = latest.Status.WatchCheckpoints
		}
	} else if !apierrors.IsNotFound(err) {
		return nil, err
	}
	restartCheckpoints := restartCheckpointsFor(watchCheckpoints, lastGeneration, trigger.Generation)
	gvr, gvk := buildTriggerResourceInfo(trigger.Spec.Resource)
	eventTypes := buildTriggerEventTypes(trigger.Spec.EventType)

	compiledTemplates := map[string]*template.Template{}
	if err := compileSharedTemplates(compiledTemplates, trigger.Spec.EventFilter, trigger.Spec.URL, trigger.Spec.Headers); err != nil {
		return nil, err
	}
	if trigger.Spec.Body.Template != "" {
		if err := addCompiledTemplate(compiledTemplates, "body_template", trigger.Spec.Body.Template, template.FuncMap{"toJson": toJson}); err != nil {
			return nil, errors.Join(err, ErrInvalidTriggerContent, errors.New("failed to parse body template"))
		}
	}

	depFetchCtx, depFetchCancel := context.WithTimeout(r.ctx, time.Minute)
	defer depFetchCancel()

	serviceScheme, servicePort, err := resolveServiceEndpoint(depFetchCtx, r, trigger.Spec.URL.Service)
	if err != nil {
		return nil, err
	}

	var userAuthPassword string
	if trigger.Spec.Auth.BasicAuth != nil {
		userAuthPassword, err = loadSecretString(depFetchCtx, r, trigger.Namespace, trigger.Spec.Auth.BasicAuth.PasswordRef)
		if err != nil {
			return nil, err
		}
	}

	headerSecrets, err := loadHeaderSecrets(depFetchCtx, r, trigger.Namespace, trigger.Spec.Headers.FromSecretRef)
	if err != nil {
		return nil, err
	}

	var signature []byte
	if trigger.Spec.Body.Signature.KeySecretRef.Name != "" {
		signature, err = loadSecretBytes(depFetchCtx, r, trigger.Namespace, trigger.Spec.Body.Signature.KeySecretRef)
		if err != nil {
			return nil, err
		}
	}

	concurrency := normalizeConcurrency(trigger.Spec.Concurrency)
	httpClient, err := newTriggerHTTPClient(depFetchCtx, r, trigger.Namespace, trigger.Spec.Auth.TLS, trigger.Spec.Delivery.Timeout.Duration, concurrency)
	if err != nil {
		return nil, err
	}

	resourceClient, err := getWatcherResourceClient(depFetchCtx, r, trigger.Namespace, r.DynamicClient.Resource(gvr), trigger.Spec.WatcherKubeconfigSecret, gvr)
	if err != nil {
		return nil, err
	}
	streamStarts := buildWatchStreamStarts(resourceClient, trigger.Spec.Namespaces, restartCheckpoints, resourceVersion)

	r.ensureSessionRegistry(metricControllerHTTPTrigger, httpTriggerRecoveryObject)
	sessionLease, result, err := r.acquireSessionLease(reconcileCtx, r.leaseClient(), r.Scheme, reconcileLogger, triggerRefName, trigger, &trigger.Spec.TriggerSpec)
	if err != nil || result != nil {
		return result, err
	}

	sessionTimeout := trigger.Spec.Timeout.Duration
	sessionCtx, sessionCancel := context.WithCancel(r.ctx)
	ctx := sessionCtx
	var timeoutCancel context.CancelFunc
	if sessionTimeout > 0 {
		// Measured from creation, not from session start: a session rebuilt
		// after a runtime error or failover must not restart the clock.
		remainingTimeout := time.Until(trigger.CreationTimestamp.Add(sessionTimeout))
		ctx, timeoutCancel = context.WithTimeout(sessionCtx, remainingTimeout)
	}

	session := r.startSession(ctx, r.leaseClient(), reconcileLogger, triggerRefName, sessionLease, func() {
		if timeoutCancel != nil {
			timeoutCancel()
		}
		sessionCancel()
	})

	triggerKey := client.ObjectKeyFromObject(trigger)
	triggerUID := trigger.UID
	triggerGeneration := trigger.Generation

	streamLogger := reconcileLogger.WithValues("trigger", triggerRefName, "grv", gvr.String())
	streams, err := openWatchStreams(ctx, streamLogger, metricControllerHTTPTrigger, streamStarts, trigger.Spec.SendInitialEvents, trigger.Spec.LabelSelector, trigger.Spec.FieldSelector,
		historyExpiredReporter(metricControllerHTTPTrigger, r.Recorder, trigger, triggerRefName))
	if err != nil {
		r.stopRunningTrigger(triggerRefName)

		return nil, err
	}
	streamLogger.V(1).Info("Watch streams opened", "checkpoints", describeCheckpoints(streams.checkpoints()))

	// Record the recovery floor before the session accepts its first event:
	// a crash ahead of the first periodic flush must resume from here, not
	// from a heuristic cursor that can skip accepted-but-unpersisted events.
	if err := persistInitialWatchCheckpoints(ctx, r.Client, func() checkpointTarget { return httpTriggerCheckpointTarget{&triggersv1.HTTPTrigger{}} }, triggerKey, triggerUID, triggerGeneration, streams); err != nil {
		streams.stop()
		r.stopRunningTrigger(triggerRefName)
		return nil, fmt.Errorf("persist initial watch checkpoints: %w", err)
	}

	// Persist the accepted prefix of every stream while the session lives and
	// once more on a clean stop; the next session resumes from there.
	go runCheckpointFlusher(ctx, r.Client, streamLogger, session, func() checkpointTarget { return httpTriggerCheckpointTarget{&triggersv1.HTTPTrigger{}} }, triggerKey, triggerUID, triggerGeneration, streams)

	recordRuntimeError := func(errorReason, errorResourceVersion string) {
		r.recordRuntimeError(ctx, reconcileLogger, session, triggerRefName, trigger, errorReason, errorResourceVersion)
	}

	logger := reconcileLogger.WithValues("trigger", triggerRefName, "grv", gvr.String())
	if sessionTimeout > 0 {
		go func(session *httpTriggerSession) {
			<-ctx.Done()
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return
			}

			logger.Info("Trigger session timed out", "timeout", sessionTimeout.String())

			deleteCtx, deleteCancel := context.WithTimeout(r.ctx, 10*time.Second)
			defer deleteCancel()

			latest := &triggersv1.HTTPTrigger{}
			if err := r.Get(deleteCtx, triggerKey, latest); err != nil {
				if !apierrors.IsNotFound(err) {
					logger.Error(err, "Timed out trigger fetch failed")
				}
			} else if latest.UID != triggerUID || latest.Generation != triggerGeneration {
				logger.V(1).Info("Skipping timed out trigger deletion for stale session", "uid", latest.UID, "generation", latest.Generation)
			} else if latest.GetDeletionTimestamp() == nil || latest.GetDeletionTimestamp().IsZero() {
				if deleted, err := deleteTriggerIncarnation(deleteCtx, r.Client, latest); err != nil {
					logger.Error(err, "Timed out trigger deletion failed")
				} else if !deleted {
					logger.V(1).Info("Timed out trigger was replaced or removed before deletion; skipping", "uid", latest.UID)
				}
			}

			r.stopSessionIfCurrent(triggerRefName, session)
		}(session)
	}

	logger.Info("Watcher started")

	deliveryGate := r.get(triggerRefName)

	// checkpointRV marks rv accepted on its stream once the delivery
	// succeeded. Workers complete out of order; the tracker only advances the
	// persisted checkpoint over the contiguous accepted prefix, so a success
	// for a newer rv never moves the restart position past an older one that
	// is still in flight.
	checkpointRV := func(task httpDeliveryTask) {
		if task.rv == "" {
			logger.Error(errors.New("object metadata.resourceVersion is missing or invalid"), "Skipping resourceVersion checkpoint update after successful delivery", "eventType", task.eventType, "name", task.metadata["name"], "namespace", task.metadata["namespace"])
			return
		}
		if task.stream != nil {
			task.stream.accept.done(task.rv)
		}
	}

	// deliverOnce performs one delivery cycle: the sustained-failure gate, the
	// HTTP call with its retries and, on failure, the bookkeeping plus the
	// back-off sleep. It reports whether the delivery succeeded. Shared by the
	// in-memory queue and the durable mailbox path.
	deliverOnce := func(ctx context.Context, task httpDeliveryTask) bool {
		if delay := deliveryGate.delay(); delay > 0 {
			recordDeliveryBackoff(kindHTTPTrigger, triggerRefName)
			logger.V(1).Info("Delaying delivery due to sustained endpoint failure", "name", task.metadata["name"], "namespace", task.metadata["namespace"], "delay", delay.String(), "consecutiveFailures", deliveryGate.consecutiveFailures())
			if !sleepContext(ctx, delay) {
				return false
			}
		}

		ok, retryErr := deliverPayload(
			ctx,
			logger,
			httpClient,
			triggerRefName,
			task.method,
			task.url,
			task.body,
			task.headers,
			trigger.Spec.Auth.BasicAuth,
			userAuthPassword,
			trigger.Spec.Delivery.Retries,
			trigger.Spec.Delivery.Timeout.Duration,
			retryBackoff{min: defaultRetryBackoffMin, max: defaultRetryBackoffMax},
			task.eventType,
			task.metadata,
		)
		if ok {
			deliveryGate.recordSuccess()
			checkpointRV(task)
			return true
		}

		if ctx.Err() != nil {
			// Cancelled mid-delivery: session shutdown (or a lost object lock),
			// not an endpoint failure. Do not record it against the trigger.
			return false
		}
		deliveryGate.recordFailure()
		emitTriggerCallFailureEvent(r.Recorder, trigger, triggerRefName, task.method, task.url, watch.EventType(task.eventType), task.metadata, retryErr)
		recordRuntimeError(fmt.Sprintf("retry failed: %v", retryErr), task.rv)
		retryDelay := deliveryGate.delay()
		if retryDelay <= 0 {
			retryDelay = time.Second
		}
		logger.Error(retryErr, "HTTP trigger delivery failed, retrying", "name", task.metadata["name"], "namespace", task.metadata["namespace"], "resourceVersion", task.rv, "retryAfter", retryDelay.String())
		sleepContext(ctx, retryDelay)
		return false
	}

	// deliverTask retries deliverOnce until it succeeds or the session ends.
	deliverTask := func(task httpDeliveryTask) {
		for !deliverOnce(ctx, task) {
			if ctx.Err() != nil {
				return
			}
		}
	}

	renderer := &httpTaskRenderer{
		spec:              &trigger.Spec,
		compiledTemplates: compiledTemplates,
		headerSecrets:     headerSecrets,
		signature:         signature,
		serviceScheme:     serviceScheme,
		servicePort:       servicePort,
	}

	// Durable mode (spec.lease.objectSerialization): events are persisted to
	// per-object mailboxes before being acknowledged and delivered by workers
	// under the per-object Lease. See httptrigger_mailbox.go.
	durable := objectSerializationEnabledFor(&trigger.Spec.TriggerSpec)
	var objectHints []chan string
	if durable {
		drainer := &httpMailboxDrainer{
			logger:         logger,
			cl:             r.leaseClient(),
			trigger:        trigger,
			holderIdentity: objectLockHolderIdentity(triggerSessionHolderIdentity(metricControllerHTTPTrigger, triggerRefName), httpLockPurposeDeliver),
			lockDuration:   objectLockDurationFor(&trigger.Spec.TriggerSpec),
			render:         renderer.render,
			deliver:        deliverOnce,
		}
		objectHints = make([]chan string, concurrency)
		for i := range objectHints {
			objectHints[i] = make(chan string, httpDeliveryQueueCapacity(concurrency))
			recordWatcherGoroutineStart(metricControllerHTTPTrigger)
			go func(hints <-chan string) {
				defer recordWatcherGoroutineDone(metricControllerHTTPTrigger)
				for {
					select {
					case <-ctx.Done():
						return
					case objectKey := <-hints:
						drainer.drainWithRetry(ctx, objectKey)
					}
				}
			}(objectHints[i])
		}
	}

	// hintObject routes a mailbox key to the worker owning that object so
	// deliveries for one object never run concurrently in this process.
	hintObject := func(objectKey string) bool {
		objectNamespace, objectName := splitMailboxObjectKey(objectKey)
		queue := objectHints[dispatchWorkerIndex(objectNamespace, objectName, len(objectHints))]
		select {
		case queue <- objectKey:
			return true
		case <-ctx.Done():
			return false
		}
	}
	if durable {
		r.startBacklogScanner(ctx, logger, session, trigger, hintObject)
	}

	// deliveryQueue is a bounded buffer of fully-rendered delivery tasks. The
	// reader enqueues a task per watch event and moves on immediately, so a slow
	// endpoint can never block the consumption of subsequent events. The buffer
	// bounds in-flight memory; when full, the reader applies back-pressure (and
	// the watcher's own resync/list semantics prevent event loss).
	deliveryQueue := make(chan httpDeliveryTask, httpDeliveryQueueCapacity(trigger.Spec.Concurrency))

	// Start the delivery worker pool. Concurrency controls how many HTTP calls
	// run in parallel; each worker pulls tasks and delivers them independently.
	for i := 1; !durable && i <= int(trigger.Spec.Concurrency); i++ {
		recordWatcherGoroutineStart(metricControllerHTTPTrigger)
		go func() {
			defer recordWatcherGoroutineDone(metricControllerHTTPTrigger)
			for {
				select {
				case <-ctx.Done():
					return
				case task := <-deliveryQueue:
					deliverTask(task)
				}
			}
		}()
	}

	// A single reader goroutine consumes watch events and enqueues a delivery
	// task per event. It never performs HTTP calls, so it keeps up with the
	// watch stream regardless of how slow the endpoint is. Stream reconnects
	// and expired-history recovery are handled per stream by watchStreamSet.
	{
		recordWatcherGoroutineStart(metricControllerHTTPTrigger)
		go func() {
			defer recordWatcherGoroutineDone(metricControllerHTTPTrigger)
			defer streams.stop()

			for {
				stream, event, ok := streams.next(ctx)
				if !ok {
					return
				}

				event.Object.GetObjectKind().SetGroupVersionKind(gvk)
				unstructuredObj, ok := event.Object.(*unstructured.Unstructured)
				if !ok {
					logger.Error(fmt.Errorf("event conversion to unstructured failed"), "Skipping malformed watch event", "eventType", event.Type)
					continue
				}
				rv := unstructuredObj.GetResourceVersion()
				stream.advanceCursor(rv)

				if _, ok := eventTypes[string(event.Type)]; !ok {
					stream.accept.mark(rv)
					continue
				}

				if isControllerInternalObject(unstructuredObj) {
					// Session/lock Leases and mailboxes are controller bookkeeping;
					// a trigger watching Leases must not deliver its own renewals.
					stream.accept.mark(rv)
					continue
				}

				if trigger.Spec.EventFilter != "" {
					renderedMatch, err := renderTemplateToString(compiledTemplates, filterTemplateName, unstructuredObj.Object)
					if err != nil {
						logger.Error(err, "Skipping watch event because event filter evaluation failed", "eventType", event.Type, "resourceVersion", rv, "name", unstructuredObj.GetName(), "namespace", unstructuredObj.GetNamespace())
						stream.accept.mark(rv)
						continue
					}
					if renderedMatch != trueString {
						stream.accept.mark(rv)
						continue
					}
				}

				if rv == "" {
					logger.Error(errors.New("object metadata.resourceVersion is missing"), "Skipping malformed watch event", "eventType", event.Type, "name", unstructuredObj.GetName(), "namespace", unstructuredObj.GetNamespace())
					continue
				}

				if durable {
					// Persist first, acknowledge second: the mailbox write is
					// the acceptance point. Rendering happens at drain time from
					// the stored object so a restart replays the same payload.
					entry := piTriggerMailboxEntry{EventType: string(event.Type), ResourceVersion: rv, Object: unstructuredObj.Object}
					if err := enqueueWithBackpressure(ctx, logger, r.leaseClient(), trigger, entry); err != nil {
						if !errors.Is(err, errMailboxEntryRejected) {
							return
						}
						// Permanent rejection: surface it, checkpoint past
						// the event and keep the stream alive.
						reportRejectedMailboxEntry(logger, r.Recorder, trigger, triggerRefName, entry, err)
						recordRuntimeError(fmt.Sprintf("durable queue write rejected: %v", err), rv)
						stream.accept.mark(rv)
						continue
					}
					stream.accept.mark(rv)
					objNS, objName := watchedObjectIdentity(trigger, unstructuredObj.Object)
					if !hintObject(mailboxObjectKey(objNS, objName)) {
						return
					}
					continue
				}

				task, err := renderer.render(string(event.Type), unstructuredObj.Object)
				if err != nil {
					logger.Error(err, "Skipping watch event", "eventType", event.Type, "resourceVersion", rv, "name", unstructuredObj.GetName(), "namespace", unstructuredObj.GetNamespace())
					stream.accept.mark(rv)
					continue
				}
				task.stream = stream

				// Enqueue the fully-rendered task and immediately continue reading. A
				// delivery worker performs the (potentially slow) HTTP call, so a slow
				// endpoint never blocks the consumption of subsequent watch events.
				// The event is registered as pending before it is handed over so the
				// checkpoint cannot pass it until the delivery succeeded.
				stream.accept.begin(rv)
				select {
				case deliveryQueue <- task:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	return nil, nil
}

// extractBookmarkResourceVersion attempts to extract a resourceVersion from
// a bookmark event object. It conservatively returns ("", false) when the
// object has no accessible metadata or resourceVersion.

// startBacklogScanner runs the durable-mode recovery loop for an HTTP session
// (see startMailboxBacklogScanner).
func (r *HTTPTriggerReconciler) startBacklogScanner(ctx context.Context, logger logr.Logger, session *triggerSession, trigger *triggersv1.HTTPTrigger, hint func(objectKey string) bool) {
	startMailboxBacklogScanner(ctx, logger, metricControllerHTTPTrigger, r.authoritativeReader(), session, trigger, hint)
}

// authoritativeReader returns the uncached reader when wired, else the client.
func (r *HTTPTriggerReconciler) authoritativeReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

// recordRuntimeError records a delivery failure of the given session
// incarnation on the trigger status.
//
// Session cancellation is a shutdown, not a delivery failure: a delivery
// aborted because the Lease was lost (or the trigger was updated/deleted)
// must not flip the status of a healthy replacement session to Error. The
// protocol is therefore: skip when the session is cancelled or lost; re-read
// the trigger and skip when it is a different incarnation (UID) or
// generation; re-check cancellation; patch under the session context with an
// optimistic lock on the revision that was validated, dropping Conflicts.
func (r *HTTPTriggerReconciler) recordRuntimeError(
	ctx context.Context,
	logger logr.Logger,
	session *triggerSession,
	triggerRefName string,
	trigger *triggersv1.HTTPTrigger,
	errorReason, errorResourceVersion string,
) {
	if ctx.Err() != nil || (session != nil && session.leased && session.lost.Load()) {
		return
	}
	// The patch runs under the session context: once this incarnation is
	// cancelled the request is aborted instead of landing late on a trigger
	// that a replacement session now owns.
	patchCtx, patchCancel := context.WithTimeout(ctx, time.Minute)
	defer patchCancel()

	latest := &triggersv1.HTTPTrigger{}
	if err := r.Get(patchCtx, client.ObjectKeyFromObject(trigger), latest); err != nil {
		return
	}
	// A delete/recreate under the same name is a different trigger.
	if latest.UID != trigger.UID || latest.Generation != trigger.Generation {
		return
	}
	if ctx.Err() != nil || (session != nil && session.leased && session.lost.Load()) {
		return
	}

	// Always refresh ErrorTime so repeated identical runtime delivery
	// failures still advance status.errorTime; only update reason/resourceVersion
	// and phase when they have changed so the recovery semantics remain intact.
	patched := latest.DeepCopy()
	patched.Status.ErrorTime = metav1.Now()
	if latest.Status.Phase != triggersv1.TriggerPhaseError || latest.Status.ErrorReason != errorReason || latest.Status.ErrorResourceVersion != errorResourceVersion {
		patched.Status.ErrorReason = errorReason
		patched.Status.ErrorResourceVersion = errorResourceVersion
		patched.Status.Phase = triggersv1.TriggerPhaseError
	}
	// Optimistic lock on the revision we validated: a trigger that was
	// replaced, re-generated or re-marked Running by a new owner in the
	// meantime rejects the stale patch with a Conflict, which is simply
	// dropped (the failure belonged to a session that no longer exists).
	err := r.Status().Patch(patchCtx, patched, client.MergeFromWithOptions(latest, client.MergeFromWithOptimisticLock{}))
	if err != nil && !apierrors.IsConflict(err) && !apierrors.IsNotFound(err) && ctx.Err() == nil {
		logger.V(1).Info("Runtime error status patch failed", "trigger", triggerRefName, "error", err.Error())
	}
}

func extractBookmarkResourceVersion(obj runtime.Object) (string, bool) {
	if obj == nil {
		return "", false
	}

	// Fast-path for the expected PartialObjectMetadata type.
	if pom, ok := obj.(*metav1.PartialObjectMetadata); ok && pom != nil {
		rv := pom.GetResourceVersion()
		if rv == "" {
			return "", false
		}
		return rv, true
	}

	// Generic accessor for objects that expose metav1.Object metadata
	acc, err := meta.Accessor(obj)
	if err != nil || acc == nil {
		return "", false
	}
	rv := acc.GetResourceVersion()
	if rv == "" {
		return "", false
	}
	return rv, true
}

func (r *HTTPTriggerReconciler) WatchInit(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	existingTriggers := triggersv1.HTTPTriggerList{}
	if err := r.List(ctx, &existingTriggers); err != nil {
		return err
	}

	for _, trigger := range existingTriggers.Items {
		refName := trigger.Namespace + "/" + trigger.Name
		if r.PartitionController != nil && !r.PartitionController.OwnsObject(&trigger) {
			r.stopRunningTrigger(refName)
			r.remove(refName)
			continue
		}

		if r.hasLocalSession(refName) {
			continue
		}

		triggerMu := r.triggerLock(refName)
		triggerMu.Lock()
		initResult, initErr := r.createTrigger(ctx, logf.FromContext(ctx).WithValues("controller", "httptrigger", "name", refName), refName, &trigger)
		triggerMu.Unlock()

		if initErr != nil {
			// Cancel every session started so far: a partially-initialized
			// operator must not leave zombie watchers behind.
			r.stopAll()

			return initErr
		}
		if initResult != nil {
			// The session did not start (e.g. the coordination Lease is held by
			// a peer or acquisition conflicted). Do not rely solely on
			// RequeueAfter: this resync bypasses the reconcile work queue, so a
			// dropped requeue here would leave a quiet trigger unwatched until
			// the next partition refresh. Re-notify through the recovery source
			// so the trigger is reconciled (and retried) promptly.
			if r.newRecoveryObject != nil {
				r.recovery.notify(logf.FromContext(ctx), r.newRecoveryObject(trigger.Namespace, trigger.Name))
			}
			continue
		}
	}

	return nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *HTTPTriggerReconciler) SetupWithManager(ctx context.Context, mgr ctrl.Manager, maxConcurrentReconciles int, wg *sync.WaitGroup) error {
	r.ctx = ctx
	r.Recorder = mgr.GetEventRecorderFor("httptrigger-controller")
	r.initSessionRegistry(metricControllerHTTPTrigger, httpTriggerRecoveryObject)
	r.init()
	r.triggerLocksLock = sync.Mutex{}
	r.triggerLocks = map[string]*sync.Mutex{}
	if r.DeletionWatcher == nil {
		r.DeletionWatcher = triggerwatcher.NewGlobalDeletionWatcher()
	}
	if r.PartitionController == nil {
		r.PartitionController = partition.NewSingleWorkerController()
	}
	r.partitionController = r.PartitionController
	if informer, err := mgr.GetCache().GetInformer(ctx, &triggersv1.HTTPTrigger{}); err != nil {
		return err
	} else if err := r.DeletionWatcher.Start(ctx, informer); err != nil {
		return err
	}
	if r.PartitionController.Mode() == partition.ModeDistributedPartition {
		r.PartitionController.AddChangeListener(func(listenerCtx context.Context) {
			if err := r.WatchInit(listenerCtx); err != nil {
				logf.FromContext(listenerCtx).Error(err, "distributed HTTPTrigger resync failed")
			}
		})
	}

	recordControllerRegistered(metricControllerHTTPTrigger)

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer recordControllerStopped(metricControllerHTTPTrigger)

		<-ctx.Done()

		r.clear()

		// Cancel every running watcher session and remove its map entry so the
		// goroutines watching it can terminate promptly.
		r.shutdown()
	}()

	return ctrl.NewControllerManagedBy(mgr).
		For(&triggersv1.HTTPTrigger{}).
		WatchesRawSource(r.recovery.source()).
		Named("httptrigger").
		WithOptions(controller.Options{
			NeedLeaderElection:      ptr.To(true),
			MaxConcurrentReconciles: maxConcurrentReconciles,
			RecoverPanic:            ptr.To(true),
			Logger:                  mgr.GetLogger(),
		}).
		Complete(r)
}
