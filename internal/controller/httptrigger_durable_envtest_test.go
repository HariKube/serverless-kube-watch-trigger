package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
)

// End-to-end durable HTTP delivery against envtest: watch events are persisted
// to the per-object mailbox before delivery, delivered one at a time per object
// in order, and a backlog left behind by a dead session is delivered by the
// next session without any new watch event.
var _ = Describe("HTTPTrigger durable delivery", func() {
	const ns = "default"
	bgCtx := context.Background()

	newTrigger := func(name, url string, serialize bool) *triggersv1.HTTPTrigger {
		return &triggersv1.HTTPTrigger{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: triggersv1.HTTPTriggerSpec{
				TriggerSpec: triggersv1.TriggerSpec{
					Resource:      metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
					Namespaces:    []string{ns},
					LabelSelector: []string{"watch-durable=" + name},
					EventType:     []triggersv1.EventType{triggersv1.EventTypeModified},
					Lease:         &triggersv1.LeaseSpec{ObjectSerialization: ptr.To(serialize)},
				},
				HTTP: triggersv1.HTTP{
					URL:    triggersv1.URL{Static: ptr.To(url)},
					Method: "POST",
					Body:   triggersv1.Body{Template: `{{ .data.rev }}`},
					Delivery: triggersv1.Delivery{
						Timeout: metav1.Duration{Duration: 10 * time.Second},
						Retries: 0,
					},
				},
			},
		}
	}

	update := func(cmName string, rev string) {
		latest := &corev1.ConfigMap{}
		Expect(k8sClient.Get(bgCtx, types.NamespacedName{Name: cmName, Namespace: ns}, latest)).To(Succeed())
		patched := latest.DeepCopy()
		patched.Data["rev"] = rev
		Expect(k8sClient.Update(bgCtx, patched)).To(Succeed())
	}

	Context("with object serialization enabled", func() {
		const name = "trigger-durable"

		AfterEach(func() {
			cleanupTrigger(bgCtx, name)
		})

		It("persists events, delivers them in order per object and drains the backlog of a dead session", func() {
			var mu sync.Mutex
			var bodies []string
			hold := make(chan struct{})
			holding := true
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				buf := make([]byte, 64)
				n, _ := r.Body.Read(buf)
				mu.Lock()
				bodies = append(bodies, string(buf[:n]))
				wait := holding
				mu.Unlock()
				if wait {
					<-hold
				}
				w.WriteHeader(http.StatusOK)
			}))
			DeferCleanup(srv.Close)
			delivered := func() []string {
				mu.Lock()
				defer mu.Unlock()
				return append([]string(nil), bodies...)
			}

			cm := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: name + "-cm", Namespace: ns, Labels: map[string]string{"watch-durable": name}},
				Data:       map[string]string{"rev": "0"},
			}
			Expect(k8sClient.Create(bgCtx, cm)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(bgCtx, cm) })

			trigger := newTrigger(name, srv.URL+"/hook", true)
			Expect(k8sClient.Create(bgCtx, trigger)).To(Succeed())
			nsn := types.NamespacedName{Name: name, Namespace: ns}

			r := newReconciler()
			_, err := r.Reconcile(bgCtx, reconcile.Request{NamespacedName: nsn})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(bgCtx, nsn, trigger)).To(Succeed())

			// Three changes while the endpoint holds the first delivery: the
			// first is in flight, the other two must be parked in the mailbox.
			for _, rev := range []string{"1", "2", "3"} {
				update(cm.Name, rev)
			}
			Eventually(delivered, 10*time.Second, 100*time.Millisecond).Should(Equal([]string{"1"}))
			mailboxKey := client.ObjectKey{Namespace: ns, Name: mailboxName(trigger, ns, cm.Name)}
			Eventually(func() int {
				var mb corev1.ConfigMap
				if err := k8sClient.Get(bgCtx, mailboxKey, &mb); err != nil {
					return -1
				}
				return len(mb.Data)
			}, 10*time.Second, 100*time.Millisecond).Should(Equal(3), "all three events are persisted, head included, until delivered")

			// Simulate a crash of the owning session: stop it without draining.
			// The in-flight delivery is abandoned (its entry stays queued).
			r.stopRunningTrigger(ns + "/" + name)
			mu.Lock()
			holding = false
			mu.Unlock()
			close(hold)
			Consistently(delivered, time.Second, 100*time.Millisecond).Should(Equal([]string{"1"}))

			// A new session (same or other replica) starts: no new watch event
			// occurs, yet the backlog is delivered in order. Entry "1" was never
			// dequeued, so it is redelivered (at-least-once at the boundary).
			r2 := newReconciler()
			_, err = r2.Reconcile(bgCtx, reconcile.Request{NamespacedName: nsn})
			Expect(err).NotTo(HaveOccurred())
			Eventually(delivered, 30*time.Second, 200*time.Millisecond).Should(Equal([]string{"1", "1", "2", "3"}))
			Eventually(func() bool {
				return apierrors.IsNotFound(k8sClient.Get(bgCtx, mailboxKey, &corev1.ConfigMap{}))
			}, 10*time.Second, 200*time.Millisecond).Should(BeTrue(), "mailbox is removed once empty")
		})
	})

	Context("with object serialization disabled", func() {
		const name = "trigger-volatile"

		AfterEach(func() {
			cleanupTrigger(bgCtx, name)
		})

		It("never creates a mailbox", func() {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
			DeferCleanup(srv.Close)
			cm := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: name + "-cm", Namespace: ns, Labels: map[string]string{"watch-durable": name}},
				Data:       map[string]string{"rev": "0"},
			}
			Expect(k8sClient.Create(bgCtx, cm)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(bgCtx, cm) })

			trigger := newTrigger(name, srv.URL+"/hook", false)
			Expect(k8sClient.Create(bgCtx, trigger)).To(Succeed())
			r := newReconciler()
			_, err := r.Reconcile(bgCtx, reconcile.Request{NamespacedName: types.NamespacedName{Name: name, Namespace: ns}})
			Expect(err).NotTo(HaveOccurred())
			update(cm.Name, "1")
			Consistently(func() int {
				var list corev1.ConfigMapList
				_ = k8sClient.List(bgCtx, &list, client.InNamespace(ns), client.MatchingLabels{piTriggerMailboxLabel: "true", piTriggerTriggerNameLabel: name})
				return len(list.Items)
			}, 2*time.Second, 200*time.Millisecond).Should(BeZero())
		})
	})
})
