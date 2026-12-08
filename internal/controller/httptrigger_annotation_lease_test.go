package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/lease"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/partition"
	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlclientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestHTTPAnnotationLeaseLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name             string
		peerSession      bool
		lagRelease       bool
		activeAnnotation bool
		invalidTemplate  bool
	}{
		{name: "session contention releases annotation", peerSession: true},
		{name: "release ignores stale cache", lagRelease: true},
		{name: "acquisition sees authoritative active annotation", activeAnnotation: true},
		{name: "failed initialization retains annotation", invalidTemplate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			scheme := dispatchPiJobScheme(t)
			trigger := &triggersv1.HTTPTrigger{
				ObjectMeta: metav1.ObjectMeta{Name: "annotation-test", Namespace: "default", UID: "annotation-uid", ResourceVersion: "1", Generation: 2, Labels: map[string]string{partition.DistributionLabelKey: "item-1"}, Annotations: map[string]string{"keep": "value"}},
				Spec: triggersv1.HTTPTriggerSpec{
					TriggerSpec: triggersv1.TriggerSpec{Resource: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"}, Namespaces: []string{"default"}, LockDuration: metav1.Duration{Duration: time.Minute}},
					HTTP:        triggersv1.HTTP{URL: triggersv1.URL{Static: ptr.To("http://example.invalid")}, Method: "POST"},
				},
			}
			if tc.invalidTemplate {
				trigger.Spec.Body.Template = "{{"
			}
			stale := trigger.DeepCopy()
			if tc.activeAnnotation {
				trigger.Annotations[lease.AnnotationKey] = time.Now().UTC().Format(time.RFC3339Nano)
			}
			api := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger).WithStatusSubresource(trigger).Build()
			cached := interceptor.NewClient(api, interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if out, ok := obj.(*triggersv1.HTTPTrigger); ok && (tc.lagRelease || tc.activeAnnotation) {
						*out = *stale.DeepCopy()
						return nil
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if req.Method == http.MethodGet && req.URL.Query().Get("watch") != "true" {
					// openWatchStreams lists first to seed a replayable floor; an
					// empty list answer is enough for this session-lifecycle test.
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"ConfigMapList","metadata":{"resourceVersion":"1"},"items":[]}`))
					return
				}
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				<-req.Context().Done()
			}))
			defer server.Close()
			dc, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
			if err != nil {
				t.Fatal(err)
			}
			r := &HTTPTriggerReconciler{Client: cached, APIReader: api, Scheme: scheme, DynamicClient: dc, ctx: ctx, triggerLocks: map[string]*sync.Mutex{}}
			if tc.peerSession {
				// Peer-session contention only exists where sessions are fenced:
				// run this case in distributed-partition mode with a live (fake)
				// partition map so the controller owns partitions.
				pc := partition.NewDistributedControllerWithOptions(k8sfake.NewSimpleClientset(), trigger.Namespace, "test-pod", partition.Options{})
				if err := pc.Refresh(ctx); err != nil {
					t.Fatal(err)
				}
				r.PartitionController = pc
				r.partitionController = pc
			}
			r.initSessionRegistry(metricControllerHTTPTrigger, httpTriggerRecoveryObject)
			r.init()
			ref := client.ObjectKeyFromObject(trigger).String()
			defer func() { cancel(); r.stopRunningTrigger(ref) }()
			if tc.peerSession {
				sessionLease := newTriggerSessionLease("httptrigger", trigger, ref, time.Minute)
				peer := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: sessionLease.name, Namespace: trigger.Namespace}, Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("peer"), LeaseDurationSeconds: ptr.To(int32(60)), RenewTime: ptr.To(metav1.NewMicroTime(time.Now().UTC()))}}
				if err := api.Create(ctx, peer); err != nil {
					t.Fatal(err)
				}
			}
			result, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(trigger)})
			if err != nil {
				t.Fatal(err)
			}
			latest := &triggersv1.HTTPTrigger{}
			if err := api.Get(ctx, client.ObjectKeyFromObject(trigger), latest); err != nil {
				t.Fatal(err)
			}
			_, locked := latest.Annotations[lease.AnnotationKey]
			if want := tc.activeAnnotation || tc.invalidTemplate; locked != want {
				t.Errorf("annotation present = %v, want %v; status = %+v", locked, want, latest.Status)
			}
			if latest.Annotations["keep"] != "value" {
				t.Error("unrelated annotation lost")
			}
			if tc.peerSession || tc.activeAnnotation {
				if result.RequeueAfter <= 0 {
					t.Errorf("expected contention requeue, got %+v", result)
				}
				if r.hasLocalSession(ref) {
					t.Error("contention must not start a watcher")
				}
				if latest.Status.LastGeneration == latest.Generation {
					t.Error("contention must not advance status")
				}
			} else if !tc.invalidTemplate && latest.Status.Phase != triggersv1.TriggerPhaseRunning {
				t.Errorf("expected Running, got %+v", latest.Status)
			}
		})
	}
}

func TestHTTPAnnotationLeaseCleanupUsesAuthoritativeReader(t *testing.T) {
	ctx := context.Background()
	trigger := &triggersv1.HTTPTrigger{ObjectMeta: metav1.ObjectMeta{Name: "cleanup", Namespace: "default", Annotations: map[string]string{lease.AnnotationKey: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)}}}
	api := ctrlclientfake.NewClientBuilder().WithScheme(dispatchPiJobScheme(t)).WithObjects(trigger).Build()
	cached := interceptor.NewClient(api, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if out, ok := obj.(*triggersv1.HTTPTrigger); ok {
			*out = *trigger.DeepCopy()
			delete(out.Annotations, lease.AnnotationKey)
			return nil
		}
		return c.Get(ctx, key, obj, opts...)
	}})
	r := &HTTPTriggerReconciler{Client: cached, APIReader: api}
	if err := r.clearExpiredAnnotationLease(ctx, logr.Discard(), trigger.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	latest := &triggersv1.HTTPTrigger{}
	if err := api.Get(ctx, client.ObjectKeyFromObject(trigger), latest); err != nil {
		t.Fatal(err)
	}
	if _, ok := latest.Annotations[lease.AnnotationKey]; ok {
		t.Fatal("expired annotation remains after authoritative cleanup")
	}
}
