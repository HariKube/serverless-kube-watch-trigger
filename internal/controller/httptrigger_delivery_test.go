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
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
)

// Unit: the delivery queue must scale with the worker pool so the reader can
// keep accepting events while every worker is busy on a slow endpoint.
func TestHTTPDeliveryQueueCapacityScalesWithConcurrency(t *testing.T) {
	cases := []struct {
		concurrency uint8
		wantMin     int
	}{
		{0, 64},     // normalizeConcurrency(0) == 1 worker
		{1, 64},     // one worker, one burst buffer
		{4, 256},    // four workers, four burst buffers
		{100, 6400}, // upper bound of the API range
	}
	for _, c := range cases {
		if got := httpDeliveryQueueCapacity(c.concurrency); got != c.wantMin {
			t.Fatalf("httpDeliveryQueueCapacity(%d) = %d, want %d", c.concurrency, got, c.wantMin)
		}
	}
	if httpDeliveryQueueCapacity(1) <= 0 {
		t.Fatalf("queue capacity must be positive so the reader never blocks on an empty pool")
	}
}

var _ = Describe("HTTPTrigger non-blocking delivery", func() {
	const ns = "default"
	bgCtx := context.Background()

	// Regression: with the default Concurrency=1, a slow endpoint must NOT block
	// the processing of subsequent changes to the same resource. Before the
	// reader/worker decoupling, the single reader goroutine performed the HTTP
	// call synchronously, so events arriving while one delivery was in flight
	// were not processed until it returned ("if a job is running other triggers
	// on the same resource are not triggering; after it finishes it works").
	Context("when the endpoint is slow and changes arrive rapidly", func() {
		const name = "trigger-nonblocking"

		AfterEach(func() {
			cleanupTrigger(bgCtx, name)
		})

		It("delivers every rapid change even while the first call is still in flight", func() {
			// Slow endpoint holds the first call, so under the old
			// synchronous design a single reader would be stuck on the first
			// call and the later events would queue behind it.
			releaseFirst := make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
			// Never leave the handler parked if an assertion fails, otherwise
			// srv.Close hangs the whole suite.
			DeferCleanup(release)
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if n == 1 {
					// Hold the first delivery so that, without decoupling, the
					// reader would be blocked when the remaining events arrive.
					<-releaseFirst
				}
				w.WriteHeader(http.StatusOK)
			}))
			DeferCleanup(srv.Close)

			cm := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      name + "-cm",
					Namespace: ns,
					Labels:    map[string]string{"watch-nonblocking": trueString},
				},
				Data: map[string]string{"rev": "0"},
			}
			Expect(k8sClient.Create(bgCtx, cm)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(bgCtx, cm) })

			trigger := &triggersv1.HTTPTrigger{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
				Spec: triggersv1.HTTPTriggerSpec{
					TriggerSpec: triggersv1.TriggerSpec{
						Resource:      metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
						Namespaces:    []string{ns},
						LabelSelector: []string{"watch-nonblocking=true"},
						EventType:     []triggersv1.EventType{triggersv1.EventTypeModified},
						// Default Concurrency (1): the single worker must not
						// block the reader.
					},
					HTTP: triggersv1.HTTP{
						URL:    triggersv1.URL{Static: ptr.To(srv.URL + "/hook")},
						Method: "POST",
						Delivery: triggersv1.Delivery{
							Timeout: metav1.Duration{Duration: 30 * time.Second},
							Retries: 0,
						},
					},
				},
			}
			Expect(k8sClient.Create(bgCtx, trigger)).To(Succeed())

			r := newReconciler()
			nsn := types.NamespacedName{Name: name, Namespace: ns}
			_, err := r.Reconcile(bgCtx, reconcile.Request{NamespacedName: nsn})
			Expect(err).NotTo(HaveOccurred())

			// Fire several rapid, distinct MODIFIED events on the same object.
			const updates = 4
			for i := 1; i <= updates; i++ {
				latest := &corev1.ConfigMap{}
				Expect(k8sClient.Get(bgCtx, types.NamespacedName{Name: name + "-cm", Namespace: ns}, latest)).To(Succeed())
				patched := latest.DeepCopy()
				patched.Data["rev"] = string(rune('0' + i))
				Expect(k8sClient.Update(bgCtx, patched)).To(Succeed())
			}

			// The first call is held open. With decoupled delivery, the reader
			// has already consumed every event and the worker is processing
			// them; without it, only the first would have been read. Wait for
			// the first call to land (durable delivery persists the event and
			// takes the object lock before calling out), confirm nothing else
			// is delivered while it is held, then release it.
			Eventually(func() int32 { return calls.Load() }, 10*time.Second, 100*time.Millisecond).Should(Equal(int32(1)))
			Consistently(func() int32 { return calls.Load() }, 2*time.Second, 100*time.Millisecond).Should(Equal(int32(1)))
			release()

			// All events must eventually be delivered (none dropped).
			Eventually(func() int32 { return calls.Load() }, 20*time.Second, 200*time.Millisecond).Should(BeNumerically(">=", updates))
		})
	})
})
