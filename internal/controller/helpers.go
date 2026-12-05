package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"text/template"
	"time"

	"github.com/facette/natsort"
	"github.com/go-logr/logr"
	"github.com/go-openapi/inflect"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/lease"
)

const trueString = "true"

const kubeconfigKey = "kubeconfig"

const (
	filterTemplateName = "filter_template"
	urlTemplateName    = "url_template"
	uriTemplateName    = "uri_template"

	triggerEventReasonWatcherClosed = "WatcherClosed"
	triggerEventReasonCallFailed    = "TriggerCallFailed"
	// triggerEventReasonMailboxRejected is emitted when a durable-mode mailbox
	// write is permanently rejected by the API server (entry too large or
	// invalid) and the event is dropped instead of wedging the reader.
	triggerEventReasonMailboxRejected = "MailboxWriteRejected"
	triggerEventTypeCallFailed        = corev1.EventTypeWarning
	triggerEventTypeWatcherClosed     = corev1.EventTypeWarning
)

type kubeGetter interface {
	Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error
}

// acquireAnnotationLease claims the opt-in per-trigger reconcile lease that is
// stored on the trigger itself as triggers.harikube.info/lock-timestamp. It is
// only used when spec.lockDuration is set; a zero duration disables annotation
// locking entirely and the reconcile is not serialized across replicas.
//
// The returned result is non-nil when the lease is currently held by somebody
// else and the reconcile has to be requeued. On success the returned token is
// non-empty and must be handed to releaseAnnotationLease once the trigger
// reached its target state, otherwise the lease is left to expire on its own.
func acquireAnnotationLease(
	ctx context.Context,
	logger logr.Logger,
	cl client.Client,
	obj client.Object,
	lockDuration time.Duration,
) (string, *ctrl.Result, error) {
	if lockDuration <= 0 {
		return "", nil, nil
	}

	leaseResult, err := lease.TryAcquireLease(ctx, cl, obj, time.Now().UTC(), lockDuration)
	if err != nil {
		logger.Error(err, "Trigger annotation lease acquisition failed", "annotation", lease.AnnotationKey)

		return "", nil, err
	}
	if leaseResult.RequeueAfter > 0 {
		logger.V(1).Info("Trigger annotation lease still active, requeueing", "annotation", lease.AnnotationKey, "requeueAfter", leaseResult.RequeueAfter.String())

		return "", &ctrl.Result{RequeueAfter: leaseResult.RequeueAfter}, nil
	}
	if leaseResult.Conflict {
		retryAfter := lease.ConflictRetryDelay()
		logger.V(1).Info("Trigger annotation lease was won by another replica, requeueing", "annotation", lease.AnnotationKey, "requeueAfter", retryAfter.String())

		return "", &ctrl.Result{RequeueAfter: retryAfter}, nil
	}

	return leaseResult.Token, nil, nil
}

// releaseAnnotationLease hands back the acquisition identified by token. A
// reconcile that outlived its TTL finds a different token (or none) and leaves
// the replacement holder's lock untouched.
func releaseAnnotationLease(ctx context.Context, logger logr.Logger, cl client.Client, obj client.Object, token string) error {
	if err := lease.ReleaseLease(ctx, cl, obj, token); err != nil {
		logger.Error(err, "Trigger annotation lease release failed", "annotation", lease.AnnotationKey)

		return err
	}

	return nil
}

// clearExpiredAnnotationLease drops an annotation lease that was left behind by
// a reconcile which never released it. The expiry check is repeated on the
// freshly read object inside lease.ClearExpiredLease, so a lock that was
// re-acquired meanwhile is kept and a replica mid-reconcile never loses it.
func clearExpiredAnnotationLease(ctx context.Context, logger logr.Logger, cl client.Client, obj client.Object, lockDuration time.Duration) error {
	if _, ok := obj.GetAnnotations()[lease.AnnotationKey]; !ok {
		return nil
	}
	if remaining := lease.ActiveLeaseRemaining(obj, time.Now().UTC(), lockDuration); remaining > 0 {
		return nil
	}
	if err := lease.ClearExpiredLease(ctx, cl, obj, time.Now().UTC(), lockDuration); err != nil {
		logger.Error(err, "Expired trigger annotation lease cleanup failed", "annotation", lease.AnnotationKey)

		return err
	}

	return nil
}

// authoritativeClient routes reads (Get/List) to an uncached reader while
// writes keep going through the regular client. Lease ownership and mailbox
// decisions must never be made on informer data: a stale Lease can falsely
// report ownership lost, a cache selector that excludes bookkeeping objects
// turns acquisition into a Get→NotFound / Create→AlreadyExists loop, and a
// stale mailbox can hide an older queued event and break FIFO.
type authoritativeClient struct {
	client.Client
	reader client.Reader
}

// newAuthoritativeClient wraps cl so reads go through reader. A nil reader
// returns cl unchanged (tests and single-process setups).
func newAuthoritativeClient(cl client.Client, reader client.Reader) client.Client {
	if reader == nil {
		return cl
	}
	return authoritativeClient{Client: cl, reader: reader}
}

func (c authoritativeClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return c.reader.Get(ctx, key, obj, opts...)
}

func (c authoritativeClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return c.reader.List(ctx, list, opts...)
}

func toJson(v any) string {
	a, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("Error marshaling to JSON: %v", err)
	}
	return string(a)
}

func triggerResourceVersion(errorResourceVersion string) string {
	if errorResourceVersion == "" {
		return "0"
	}
	return errorResourceVersion
}

// advanceMaxResourceVersion moves the shared lastResourceVersion pointer
// forward to rv when rv is strictly newer than the current value, using a
// compare-and-swap loop. It is monotonic: a stale rv (one that sorts at or
// below the current value) is ignored, so concurrent callers completing out
// of order can never move the checkpoint backwards. It returns true when the
// checkpoint was advanced. Both the HTTP and Pi trigger watch loops share this
// so the resume-from-resourceVersion bookkeeping stays identical.
func advanceMaxResourceVersion(lastResourceVersion *atomic.Pointer[string], rv string) bool {
	for {
		lrv := lastResourceVersion.Load()
		if natsort.Compare(rv, *lrv) {
			return false
		} else if lastResourceVersion.CompareAndSwap(lrv, &rv) {
			return true
		}
	}
}

func buildTriggerResourceInfo(resource metav1.TypeMeta) (schema.GroupVersionResource, schema.GroupVersionKind) {
	apiParts := strings.Split(resource.APIVersion, "/")
	if len(apiParts) == 1 {
		apiParts = []string{"", apiParts[0]}
	}

	return schema.GroupVersionResource{
			Group:    apiParts[0],
			Version:  apiParts[1],
			Resource: inflect.Pluralize(strings.ToLower(resource.Kind)),
		}, schema.GroupVersionKind{
			Group:   apiParts[0],
			Version: apiParts[1],
			Kind:    resource.Kind,
		}
}

func buildTriggerEventTypes(triggerEventTypes []triggersv1.EventType) map[string]bool {
	eventTypes := slices.Clone(triggerEventTypes)
	if len(eventTypes) == 0 {
		eventTypes = []triggersv1.EventType{
			triggersv1.EventTypeAdded,
			triggersv1.EventTypeModified,
			triggersv1.EventTypeDeleted,
		}
	}

	allowed := make(map[string]bool, len(eventTypes))
	for _, eventType := range eventTypes {
		allowed[string(eventType)] = true
	}
	return allowed
}

func addCompiledTemplate(compiledTemplates map[string]*template.Template, name string, raw string, funcs template.FuncMap) error {
	renderer := template.New(name)
	if len(funcs) != 0 {
		renderer = renderer.Funcs(funcs)
	}

	parsed, err := renderer.Parse(raw)
	if err != nil {
		return err
	}

	compiledTemplates[name] = parsed
	return nil
}

func compileSharedTemplates(compiledTemplates map[string]*template.Template, eventFilter string, urlSpec triggersv1.URL, headers triggersv1.Headers) error {
	if eventFilter != "" {
		if err := addCompiledTemplate(compiledTemplates, filterTemplateName, fmt.Sprintf("{{if %s}}true{{end}}", eventFilter), nil); err != nil {
			return errors.Join(err, ErrInvalidTriggerContent, errors.New("failed to parse filter template"))
		}
	}
	if urlSpec.Template != nil {
		if err := addCompiledTemplate(compiledTemplates, urlTemplateName, *urlSpec.Template, nil); err != nil {
			return errors.Join(err, ErrInvalidTriggerContent, errors.New("failed to parse url template"))
		}
	}
	if urlSpec.Service != nil && urlSpec.Service.URI.Template != nil {
		if err := addCompiledTemplate(compiledTemplates, uriTemplateName, *urlSpec.Service.URI.Template, nil); err != nil {
			return errors.Join(err, ErrInvalidTriggerContent, errors.New("failed to parse uri template"))
		}
	}
	for key, value := range headers.Template {
		if err := addCompiledTemplate(compiledTemplates, "header_template_"+key, value, nil); err != nil {
			return errors.Join(err, ErrInvalidTriggerContent, fmt.Errorf("failed to parse header template: %s", key))
		}
	}

	return nil
}

func loadSecretBytes(ctx context.Context, getter kubeGetter, namespace string, selector corev1.SecretKeySelector) ([]byte, error) {
	secret := corev1.Secret{}
	if err := getter.Get(ctx, client.ObjectKey{Namespace: namespace, Name: selector.Name}, &secret); err != nil {
		return nil, err
	}
	return secret.Data[selector.Key], nil
}

func loadSecretString(ctx context.Context, getter kubeGetter, namespace string, selector corev1.SecretKeySelector) (string, error) {
	value, err := loadSecretBytes(ctx, getter, namespace, selector)
	if err != nil {
		return "", err
	}
	return string(value), nil
}

// getWatcherResourceClient returns a NamespaceableResourceInterface to be used by
// watcher loops for the requested resource GVR. If watcherSecret.Name is empty
// the provided localClient is returned; otherwise the function loads the
// kubeconfig bytes from the named Secret (data key "kubeconfig"), builds a
// dynamic client using that kubeconfig, and returns the resource client for gvr.
func getWatcherResourceClient(ctx context.Context, getter kubeGetter, namespace string, localClient dynamic.NamespaceableResourceInterface, watcherSecret corev1.LocalObjectReference, gvr schema.GroupVersionResource) (dynamic.NamespaceableResourceInterface, error) {
	if watcherSecret.Name == "" {
		return localClient, nil
	}

	kubeconfig, err := loadSecretBytes(ctx, getter, namespace, corev1.SecretKeySelector{LocalObjectReference: watcherSecret, Key: kubeconfigKey})
	if err != nil {
		return nil, err
	}
	if len(kubeconfig) == 0 {
		return nil, fmt.Errorf("secret %s missing %q data", watcherSecret.Name, kubeconfigKey)
	}

	cfg, err := clientcmd.RESTConfigFromKubeConfig(kubeconfig)
	if err != nil {
		return nil, err
	}
	normalizeLoopbackRESTConfigForInCluster(cfg)
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}

	return dyn.Resource(gvr), nil
}
func normalizeLoopbackRESTConfigForInCluster(cfg *rest.Config) {
	if cfg == nil || cfg.Host == "" {
		return
	}

	hostURL, err := url.Parse(cfg.Host)
	if err != nil {
		return
	}

	hostname := hostURL.Hostname()
	if hostname == "" {
		return
	}
	if hostname != "localhost" {
		ip := net.ParseIP(hostname)
		if ip == nil || !ip.IsLoopback() {
			return
		}
	}

	serviceHost := os.Getenv("KUBERNETES_SERVICE_HOST")
	if serviceHost == "" {
		return
	}
	servicePort := os.Getenv("KUBERNETES_SERVICE_PORT")
	if servicePort == "" {
		servicePort = "443"
	}

	hostURL.Host = net.JoinHostPort(serviceHost, servicePort)
	cfg.Host = hostURL.String()
	if cfg.ServerName == "" {
		cfg.ServerName = "kubernetes.default.svc"
	}
}

func loadHeaderSecrets(ctx context.Context, getter kubeGetter, namespace string, refs map[string]corev1.SecretKeySelector) (map[string]string, error) {
	headerSecrets := make(map[string]string, len(refs))
	for key, selector := range refs {
		value, err := loadSecretString(ctx, getter, namespace, selector)
		if err != nil {
			return nil, err
		}
		headerSecrets[key] = value
	}
	return headerSecrets, nil
}

func resolveServiceEndpoint(ctx context.Context, getter kubeGetter, service *triggersv1.Service) (string, int32, error) {
	if service == nil {
		return "", 0, nil
	}

	endpointService := corev1.Service{}
	if err := getter.Get(ctx, client.ObjectKey{Namespace: service.Namespace, Name: service.Name}, &endpointService); err != nil {
		return "", 0, err
	}

	scheme := service.Scheme
	if scheme == "" {
		scheme = "http"
	}

	var portNumber int32
	for _, port := range endpointService.Spec.Ports {
		if port.Name == service.PortName {
			portNumber = port.Port
			break
		}
	}
	if portNumber == 0 && len(endpointService.Spec.Ports) != 0 {
		portNumber = endpointService.Spec.Ports[0].Port
	}

	return scheme, portNumber, nil
}

func normalizeConcurrency(concurrency uint8) uint8 {
	if concurrency == 0 {
		return 1
	}
	return concurrency
}

func normalizeHTTPTimeout(timeout time.Duration) time.Duration {
	if timeout == 0 {
		return 10 * time.Second
	}
	return timeout
}

func methodOrDefault(method triggersv1.Method) string {
	if method == "" {
		return http.MethodPost
	}
	return string(method)
}

func newTriggerHTTPTransport(ctx context.Context, getter kubeGetter, namespace string, tlsConfig *triggersv1.TLS, concurrency uint8) (*http.Transport, error) {
	normalizedConcurrency := normalizeConcurrency(concurrency)
	httpTransport := &http.Transport{
		MaxIdleConns:          int(normalizedConcurrency * 2),
		MaxIdleConnsPerHost:   int(normalizedConcurrency),
		MaxConnsPerHost:       int(normalizedConcurrency * 2),
		IdleConnTimeout:       time.Minute,
		ExpectContinueTimeout: time.Second,
	}
	if tlsConfig == nil {
		return httpTransport, nil
	}

	httpTransport.TLSHandshakeTimeout = 10 * time.Second

	caPEM, err := loadSecretBytes(ctx, getter, namespace, tlsConfig.CARef)
	if err != nil {
		return nil, err
	}

	caCertPool := x509.NewCertPool()
	if ok := caCertPool.AppendCertsFromPEM(caPEM); !ok {
		return nil, fmt.Errorf("error appending CA cert to pool")
	}

	certPEM, err := loadSecretBytes(ctx, getter, namespace, tlsConfig.CertRef)
	if err != nil {
		return nil, err
	}
	keyPEM, err := loadSecretBytes(ctx, getter, namespace, tlsConfig.KeyRef)
	if err != nil {
		return nil, err
	}

	clientCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}

	httpTransport.TLSClientConfig = &tls.Config{
		InsecureSkipVerify: tlsConfig.InsecureSkipVerify,
		RootCAs:            caCertPool,
		Certificates:       []tls.Certificate{clientCert},
	}

	return httpTransport, nil
}

func newTriggerHTTPClient(ctx context.Context, getter kubeGetter, namespace string, tlsConfig *triggersv1.TLS, timeout time.Duration, concurrency uint8) (*http.Client, error) {
	httpTransport, err := newTriggerHTTPTransport(ctx, getter, namespace, tlsConfig, concurrency)
	if err != nil {
		return nil, err
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: httpTransport,
	}, nil
}

func buildWatcherListOptions(resourceVersion string, sendInitialEvents bool, labelSelector []string, fieldSelector []string) metav1.ListOptions {
	return metav1.ListOptions{
		ResourceVersion:      resourceVersion,
		TimeoutSeconds:       ptr.To(int64(60)),
		Watch:                true,
		AllowWatchBookmarks:  true,
		SendInitialEvents:    ptr.To(sendInitialEvents),
		ResourceVersionMatch: metav1.ResourceVersionMatchNotOlderThan,
		LabelSelector:        strings.Join(labelSelector, ","),
		FieldSelector:        strings.Join(fieldSelector, ","),
	}
}

func renderTemplateToString(compiledTemplates map[string]*template.Template, name string, data any) (string, error) {
	var rendered bytes.Buffer
	if err := compiledTemplates[name].Execute(&rendered, data); err != nil {
		return "", err
	}
	return rendered.String(), nil
}

func buildTriggerURL(urlSpec triggersv1.URL, compiledTemplates map[string]*template.Template, object map[string]any, serviceScheme string, servicePort int32) (string, error) {
	switch {
	case urlSpec.Static != nil:
		return *urlSpec.Static, nil
	case urlSpec.Template != nil:
		return renderTemplateToString(compiledTemplates, urlTemplateName, object)
	case urlSpec.Service != nil:
		var uri string
		switch {
		case urlSpec.Service.URI.Static != nil:
			uri = *urlSpec.Service.URI.Static
		case urlSpec.Service.URI.Template != nil:
			renderedURI, err := renderTemplateToString(compiledTemplates, uriTemplateName, object)
			if err != nil {
				return "", err
			}
			uri = renderedURI
		default:
			return "", fmt.Errorf("missing URI generation strategy")
		}

		return fmt.Sprintf("%s://%s.%s:%d/%s",
			serviceScheme,
			urlSpec.Service.Name,
			urlSpec.Service.Namespace,
			servicePort,
			strings.TrimPrefix(uri, "/"),
		), nil
	default:
		return "", fmt.Errorf("missing URL generation strategy")
	}
}

func buildTriggerHeaders(contentType string, headers triggersv1.Headers, headerSecrets map[string]string, compiledTemplates map[string]*template.Template, object map[string]any) (map[string]string, error) {
	renderedHeaders := map[string]string{
		"Content-Type": contentType,
	}
	maps.Copy(renderedHeaders, headers.Static)

	for key := range headers.Template {
		renderedHeader, err := renderTemplateToString(compiledTemplates, "header_template_"+key, object)
		if err != nil {
			return nil, err
		}
		renderedHeaders[key] = renderedHeader
	}
	for key := range headers.FromSecretRef {
		renderedHeaders[key] = headerSecrets[key]
	}

	return renderedHeaders, nil
}

func emitTriggerCallFailureEvent(recorder record.EventRecorder, trigger client.Object, triggerRefName, method, callURL string, eventType watch.EventType, metadata map[string]interface{}, err error) {
	if recorder == nil {
		return
	}

	recorder.Eventf(
		trigger,
		triggerEventTypeCallFailed,
		triggerEventReasonCallFailed,
		"Trigger call failed for %s: method=%s url=%s eventType=%s object=%s/%s resourceVersion=%s error=%q",
		triggerRefName,
		method,
		callURL,
		eventType,
		fmt.Sprint(metadata["namespace"]),
		fmt.Sprint(metadata["name"]),
		fmt.Sprint(metadata["resourceVersion"]),
		err,
	)
}

func handleTriggerWatcherError(
	controllerCtx context.Context,
	err error,
	logger logr.Logger,
	recorder record.EventRecorder,
	trigger client.Object,
	triggerRefName string,
	errorResourceVersion string,
	runningTriggersLock *sync.Mutex,
	runningTriggers map[string]func(),
	sessionStale <-chan struct{},
	stopWatchers func(),
	patchStatus func(context.Context, metav1.Time, string, string) (bool, error),
) {
	runningTriggersLock.Lock()
	defer runningTriggersLock.Unlock()

	cancel, ok := runningTriggers[triggerRefName]
	if !ok {
		return
	}

	select {
	case <-sessionStale:
		// The session was cancelled and possibly replaced by a newer one
		// (trigger update, deletion or shutdown); drop out without touching
		// shared state.
		return
	default:
	}

	// Suppress benign closed-channel watcher errors when the session is still
	// active: these typically stem from watcher goroutine shutdown and are not
	// actionable (should not log, patch status, or emit an event) — but still
	// perform local teardown so the trigger session shuts down cleanly.
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "closed channel") {
		cancel()
		delete(runningTriggers, triggerRefName)
		stopWatchers()
		return
	}

	logger.Error(err, "Watcher closed")

	errorTime := metav1.Now()
	errorReason := err.Error()

	go func() {
		for attempt := 0; ; attempt++ {
			// The controller context is cancelled on manager shutdown; a
			// worker must never keep retrying against a cancelled context.
			if controllerCtx.Err() != nil {
				return
			}

			if attempt > 0 {
				select {
				case <-sessionStale:
					// The session was cancelled (trigger update, deletion or
					// shutdown) while this worker was retrying; once cancelled
					// the recovery reconcile owns the trigger status and this
					// worker must stop patching.
					return
				default:
				}
			}

			patchCtx, patchCancel := context.WithTimeout(controllerCtx, time.Minute)
			applied, patchErr := patchStatus(patchCtx, errorTime, errorReason, errorResourceVersion)
			patchCancel()
			if patchErr != nil && !apierrors.IsNotFound(patchErr) {
				logger.Error(patchErr, "Trigger status update failed")

				<-time.After(time.Second)

				continue
			}

			if patchErr == nil && applied && recorder != nil {
				recorder.Eventf(
					trigger,
					triggerEventTypeWatcherClosed,
					triggerEventReasonWatcherClosed,
					"Watcher closed for %s: error=%q resourceVersion=%s errorTime=%s",
					triggerRefName,
					errorReason,
					errorResourceVersion,
					errorTime.UTC().Format(time.RFC3339),
				)
			}

			if applied {
				logger.Info("Trigger status successfully updated", "errorReason", errorReason, "errorResourceVersion", errorResourceVersion)
			}

			break
		}
	}()

	cancel()
	delete(runningTriggers, triggerRefName)
	stopWatchers()
}

// deleteTriggerIncarnation deletes obj only while the API server still holds
// the exact incarnation (UID) the caller inspected. A check-then-delete without
// this precondition could remove a same-name replacement that was created
// between the check and the DELETE reaching the server (for example a stale
// session-timeout handler firing after the user re-applied the trigger).
//
// NotFound and a failed precondition (Conflict) are both reported as
// "nothing deleted" without error: in either case the incarnation the caller
// meant to delete is already gone.
func deleteTriggerIncarnation(ctx context.Context, cl client.Client, obj client.Object) (bool, error) {
	var opts []client.DeleteOption
	if uid := obj.GetUID(); uid != "" {
		opts = append(opts, client.Preconditions{UID: &uid})
	}
	err := cl.Delete(ctx, obj, opts...)
	switch {
	case err == nil:
		return true, nil
	case apierrors.IsNotFound(err), apierrors.IsConflict(err):
		return false, nil
	default:
		return false, err
	}
}
