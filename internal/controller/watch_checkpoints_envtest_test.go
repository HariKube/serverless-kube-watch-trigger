package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
)

// Checkpoint behavior against envtest (real API server):
//   - a session persists per-stream checkpoints that are tied to durable
//     acceptance, and a restarted session resumes from them (an event that
//     happened while no session was running is still delivered, instead of
//     being skipped because the trigger's own resourceVersion moved on);
//   - a mailbox entry left behind by a dead session is dispatched by the next
//     session's backlog scanner, with no drain stamp and no new watch event.
var _ = Describe("Watch checkpoints and backlog recovery", func() {
	const ns = "default"
	bgCtx := context.Background()

	Context("HTTPTrigger in-memory mode", func() {
		const name = "trigger-checkpoint"

		AfterEach(func() {
			cleanupTrigger(bgCtx, name)
		})

		It("resumes each stream from its persisted checkpoint after a restart", func() {
			var mu sync.Mutex
			var bodies []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				buf := make([]byte, 64)
				n, _ := r.Body.Read(buf)
				mu.Lock()
				bodies = append(bodies, string(buf[:n]))
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			}))
			DeferCleanup(srv.Close)
			delivered := func() []string {
				mu.Lock()
				defer mu.Unlock()
				return append([]string(nil), bodies...)
			}

			cm := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: name + "-cm", Namespace: ns, Labels: map[string]string{"watch-checkpoint": name}},
				Data:       map[string]string{"rev": "0"},
			}
			Expect(k8sClient.Create(bgCtx, cm)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(bgCtx, cm) })

			trigger := &triggersv1.HTTPTrigger{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
				Spec: triggersv1.HTTPTriggerSpec{
					TriggerSpec: triggersv1.TriggerSpec{
						Resource:      metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
						Namespaces:    []string{ns},
						LabelSelector: []string{"watch-checkpoint=" + name},
						EventType:     []triggersv1.EventType{triggersv1.EventTypeModified},
						Lease:         &triggersv1.LeaseSpec{ObjectSerialization: ptr.To(false)},
					},
					HTTP: triggersv1.HTTP{
						URL:      triggersv1.URL{Static: ptr.To(srv.URL + "/hook")},
						Method:   "POST",
						Body:     triggersv1.Body{Template: `{{ .data.rev }}`},
						Delivery: triggersv1.Delivery{Timeout: metav1.Duration{Duration: 10 * time.Second}},
					},
				},
			}
			Expect(k8sClient.Create(bgCtx, trigger)).To(Succeed())
			nsn := types.NamespacedName{Name: name, Namespace: ns}

			r := newReconciler()
			_, err := r.Reconcile(bgCtx, reconcile.Request{NamespacedName: nsn})
			Expect(err).NotTo(HaveOccurred())

			update := func(rev string) {
				latest := &corev1.ConfigMap{}
				Expect(k8sClient.Get(bgCtx, client.ObjectKeyFromObject(cm), latest)).To(Succeed())
				latest.Data["rev"] = rev
				Expect(k8sClient.Update(bgCtx, latest)).To(Succeed())
			}
			update("1")
			Eventually(delivered, 10*time.Second, 100*time.Millisecond).Should(Equal([]string{"1"}))

			// Stop the session cleanly: the final flush persists the checkpoint
			// of the only stream (namespace "default").
			r.stopRunningTrigger(ns + "/" + name)
			Eventually(func() string {
				latest := &triggersv1.HTTPTrigger{}
				if err := k8sClient.Get(bgCtx, nsn, latest); err != nil {
					return ""
				}
				return latest.Status.WatchCheckpoints[ns]
			}, 10*time.Second, 100*time.Millisecond).ShouldNot(BeEmpty())

			// An event happens while nobody is watching, and the trigger's own
			// resourceVersion moves past it (an unrelated metadata update).
			update("2")
			latest := &triggersv1.HTTPTrigger{}
			Expect(k8sClient.Get(bgCtx, nsn, latest)).To(Succeed())
			patched := latest.DeepCopy()
			if patched.Annotations == nil {
				patched.Annotations = map[string]string{}
			}
			patched.Annotations["example.com/bump"] = "1"
			Expect(k8sClient.Patch(bgCtx, patched, client.MergeFrom(latest))).To(Succeed())

			// The next session must resume the stream from the checkpoint, so
			// the missed event is delivered. Depending on which cursor the
			// restarted session seeds from, the already-delivered revision may
			// replay first — that is the documented at-least-once tradeoff; the
			// guarantee under test is that no event is lost.
			r2 := newReconciler()
			_, err = r2.Reconcile(bgCtx, reconcile.Request{NamespacedName: nsn})
			Expect(err).NotTo(HaveOccurred())
			Eventually(func() bool {
				got := delivered()
				if len(got) == 0 || got[len(got)-1] != "2" {
					return false
				}
				seen := map[string]bool{}
				for _, rev := range got {
					seen[rev] = true
				}
				return seen["1"] && seen["2"]
			}, 15*time.Second, 100*time.Millisecond).Should(BeTrue())
		})

		It("persists the initial recovery floor before the session accepts events", func() {
			var mu sync.Mutex
			var bodies []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				buf := make([]byte, 64)
				n, _ := r.Body.Read(buf)
				mu.Lock()
				bodies = append(bodies, string(buf[:n]))
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			}))
			DeferCleanup(srv.Close)
			delivered := func() []string {
				mu.Lock()
				defer mu.Unlock()
				return append([]string(nil), bodies...)
			}

			const floorName = "trigger-checkpoint-floor"
			trigger := &triggersv1.HTTPTrigger{
				ObjectMeta: metav1.ObjectMeta{Name: floorName, Namespace: ns},
				Spec: triggersv1.HTTPTriggerSpec{
					TriggerSpec: triggersv1.TriggerSpec{
						Resource:      metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
						Namespaces:    []string{ns},
						LabelSelector: []string{"watch-checkpoint=" + floorName},
						EventType:     []triggersv1.EventType{triggersv1.EventTypeModified},
						Lease:         &triggersv1.LeaseSpec{ObjectSerialization: ptr.To(false)},
					},
					HTTP: triggersv1.HTTP{
						URL:      triggersv1.URL{Static: ptr.To(srv.URL + "/hook")},
						Method:   "POST",
						Body:     triggersv1.Body{Template: `{{ .data.rev }}`},
						Delivery: triggersv1.Delivery{Timeout: metav1.Duration{Duration: 10 * time.Second}},
					},
				},
			}
			Expect(k8sClient.Create(bgCtx, trigger)).To(Succeed())
			DeferCleanup(func() { cleanupTrigger(bgCtx, floorName) })
			nsn := types.NamespacedName{Name: floorName, Namespace: ns}

			r := newReconciler()
			_, err := r.Reconcile(bgCtx, reconcile.Request{NamespacedName: nsn})
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() { r.stopRunningTrigger(ns + "/" + floorName) })

			// Long before the first periodic flush (10s tick), the recovery
			// floor of the only stream must already be persisted — and it must
			// not be the lossy "0" (watch-from-latest) position: a restart has
			// to replay from where the session actually began, otherwise events
			// missed while nobody was watching are folded into the current state
			// and never delivered.
			var floor string
			Eventually(func() string {
				latest := &triggersv1.HTTPTrigger{}
				if err := k8sClient.Get(bgCtx, nsn, latest); err != nil {
					return ""
				}
				floor = latest.Status.WatchCheckpoints[ns]
				return floor
			}, 5*time.Second, 50*time.Millisecond).ShouldNot(BeEmpty())
			Expect(floor).NotTo(Equal("0"), "recovery floor must be the stream start position, not watch-from-latest")

			// A crash before the first accepted event loses nothing: the
			// restarted session resumes from the floor and still delivers an
			// event that arrived while nobody was watching.
			r.stopRunningTrigger(ns + "/" + floorName)

			cm := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: floorName + "-cm", Namespace: ns, Labels: map[string]string{"watch-checkpoint": floorName}},
				Data:       map[string]string{"rev": "0"},
			}
			Expect(k8sClient.Create(bgCtx, cm)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(bgCtx, cm) })
			latest := &corev1.ConfigMap{}
			Expect(k8sClient.Get(bgCtx, client.ObjectKeyFromObject(cm), latest)).To(Succeed())
			latest.Data["rev"] = "1"
			Expect(k8sClient.Update(bgCtx, latest)).To(Succeed())

			// Make sure the missed update is persisted before the restart: the
			// watch must be able to reach it from the recorded floor.
			Consistently(func() error {
				probe := &corev1.ConfigMap{}
				return k8sClient.Get(bgCtx, client.ObjectKeyFromObject(cm), probe)
			}, 500*time.Millisecond, 50*time.Millisecond).Should(Succeed())

			r2 := newReconciler()
			_, err = r2.Reconcile(bgCtx, reconcile.Request{NamespacedName: nsn})
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() { r2.stopRunningTrigger(ns + "/" + floorName) })

			Eventually(delivered, 15*time.Second, 100*time.Millisecond).Should(Equal([]string{"1"}))
		})
	})

	Context("PiTrigger serialized mode", func() {
		const (
			name          = "pitrigger-stranded"
			secretName    = "pitrigger-stranded-agent-config"
			promptsCMName = "pitrigger-stranded-prompts"
			skillsCMName  = "pitrigger-stranded-skills"
		)

		AfterEach(func() {
			cleanupConfigMap(bgCtx, promptsCMName)
			cleanupConfigMap(bgCtx, skillsCMName)
			cleanupPiTrigger(bgCtx, name)
			cleanupSecret(bgCtx, secretName)
			var jobs batchv1.JobList
			_ = k8sClient.List(bgCtx, &jobs, client.InNamespace(ns), client.MatchingLabels{piTriggerTriggerNameLabel: name})
			for i := range jobs.Items {
				_ = k8sClient.Delete(bgCtx, &jobs.Items[i])
			}
		})

		It("dispatches a stranded mailbox entry from the session's backlog scan without a stamp", func() {
			createPiAgentConfigSecret(bgCtx, secretName)
			createPiAgentConfigMaps(bgCtx, promptsCMName, skillsCMName)

			trigger := &triggersv1.PiTrigger{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
				Spec: triggersv1.PiTriggerSpec{
					TriggerSpec: triggersv1.TriggerSpec{
						Resource:      metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
						Namespaces:    []string{ns},
						LabelSelector: []string{"watch-stranded=" + name},
						EventType:     []triggersv1.EventType{triggersv1.EventTypeAdded},
					},
					Agent: triggersv1.PiAgentSpec{
						Image:               "docker.io/mhmxs/pi-agent-empty:latest",
						ConfigSecretRef:     corev1.LocalObjectReference{Name: secretName},
						PromptsConfigMapRef: ptr.To(corev1.LocalObjectReference{Name: promptsCMName}),
						SkillsConfigMapRef:  ptr.To(corev1.LocalObjectReference{Name: skillsCMName}),
					},
				},
			}
			Expect(k8sClient.Create(bgCtx, trigger)).To(Succeed())
			nsn := types.NamespacedName{Name: name, Namespace: ns}
			Expect(k8sClient.Get(bgCtx, nsn, trigger)).To(Succeed())

			// A previous incarnation of the session persisted an event into the
			// mailbox and died before dispatching it and before stamping a drain
			// request (crash between the two writes).
			watched := map[string]interface{}{
				"apiVersion": "v1", "kind": "ConfigMap",
				"metadata": map[string]interface{}{"name": "stranded-object", "namespace": ns, "resourceVersion": "7", "uid": "stranded-uid"},
			}
			Expect(enqueueMailboxEvent(bgCtx, k8sClient, trigger, piTriggerMailboxEntry{EventType: "ADDED", ResourceVersion: "7", Object: watched})).To(Succeed())
			DeferCleanup(func() {
				_ = k8sClient.Delete(bgCtx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: mailboxName(trigger, ns, "stranded-object"), Namespace: ns}})
			})

			// Starting a session (as WatchInit or a reconcile would) is enough:
			// the session's backlog scanner finds the mailbox and dispatches it.
			r := newPiReconciler()
			_, err := r.Reconcile(bgCtx, reconcile.Request{NamespacedName: nsn})
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() { r.stopRunningTrigger(ns + "/" + name) })

			Eventually(func(g Gomega) {
				var jobs batchv1.JobList
				g.Expect(k8sClient.List(bgCtx, &jobs, client.InNamespace(ns), client.MatchingLabels{piTriggerTriggerNameLabel: name})).To(Succeed())
				g.Expect(jobs.Items).To(HaveLen(1))
				g.Expect(jobs.Items[0].Annotations[piTriggerObjectKeyAnnotation]).To(Equal(mailboxObjectKey(ns, "stranded-object")))
			}, 15*time.Second, 200*time.Millisecond).Should(Succeed())
		})
	})
})
