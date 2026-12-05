package controller

import (
	"context"
	"errors"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlclientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
)

// Worker Job failure reporting and admission-policy enforcement.
//
// A failed worker Job must record its error on the owning trigger in a
// single pass. Previously the drain stamp was written first, which bumped
// the trigger's resourceVersion and made the optimistic status patch that
// followed conflict forever (requeue → stamp → conflict).
func TestFailedJobRecordsErrorWithoutSelfConflict(t *testing.T) {
	ctx := context.Background()
	scheme := dispatchPiJobScheme(t)
	trigger := &triggersv1.PiTrigger{ObjectMeta: metav1.ObjectMeta{Name: "trig", Namespace: "default", UID: types.UID("uid-trig")}}
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name: "pi-job-1", Namespace: "default",
			Labels:      map[string]string{piTriggerManagedLabel: "true", piTriggerTriggerNameLabel: trigger.Name},
			Annotations: map[string]string{piTriggerUIDAnnotation: string(trigger.UID), piTriggerResourceVersionAnnotation: "42"},
		},
		Status: batchv1.JobStatus{Conditions: []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue, Message: "BackoffLimitExceeded"}}},
	}
	cl := ctrlclientfake.NewClientBuilder().WithScheme(scheme).WithObjects(trigger, job).WithStatusSubresource(trigger).Build()
	r := &PiTriggerJobReconciler{Client: cl, Scheme: scheme}

	for pass := 1; pass <= 3; pass++ {
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(job)})
		if err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		if res.RequeueAfter > 0 || res.Requeue { //nolint:staticcheck // Requeue is what the controller sets on Conflict
			t.Fatalf("pass %d: expected no requeue, got %+v", pass, res)
		}
	}
	latest := &triggersv1.PiTrigger{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(trigger), latest); err != nil {
		t.Fatal(err)
	}
	if latest.Status.ErrorReason == "" || latest.Status.ErrorResourceVersion != "42" {
		t.Fatalf("expected the failure to be recorded, got reason=%q rv=%q", latest.Status.ErrorReason, latest.Status.ErrorResourceVersion)
	}
	if latest.Annotations[piTriggerWorkerFinishedRequeueAnnotation] == "" {
		t.Fatal("expected the drain request to be stamped after the status write")
	}
}

// A worker must not be able to request a Job under the controller's
// ServiceAccount (or outside the configured allowlists).
func TestWorkerPolicyBlocksEscalation(t *testing.T) {
	trig := func(ns, sa, image string) *triggersv1.PiTrigger {
		return &triggersv1.PiTrigger{
			ObjectMeta: metav1.ObjectMeta{Name: "t", Namespace: ns},
			Spec:       triggersv1.PiTriggerSpec{Agent: triggersv1.PiAgentSpec{ServiceAccountName: sa, Image: image}},
		}
	}
	base := WorkerPolicy{ControllerNamespace: "system", ControllerServiceAccount: "controller-manager"}
	cases := []struct {
		name    string
		policy  WorkerPolicy
		trigger *triggersv1.PiTrigger
		denied  bool
	}{
		{"controller SA in controller namespace", base, trig("system", "controller-manager", "img"), true},
		{"controller SA name elsewhere is a different identity", base, trig("team", "controller-manager", "img"), false},
		{"worker SA in controller namespace", base, trig("system", "pi-agent-worker", "img"), false},
		{"empty SA means default", WorkerPolicy{ServiceAccountAllowlist: []string{"default"}}, trig("team", "", "img"), false},
		{"SA allowlist by name", WorkerPolicy{ServiceAccountAllowlist: []string{"pi-agent-worker"}}, trig("team", "other", "img"), true},
		{"SA allowlist qualified", WorkerPolicy{ServiceAccountAllowlist: []string{"team/pi-agent-worker"}}, trig("team", "pi-agent-worker", "img"), false},
		{"SA allowlist qualified wrong ns", WorkerPolicy{ServiceAccountAllowlist: []string{"team/pi-agent-worker"}}, trig("other", "pi-agent-worker", "img"), true},
		{"image allowlist", WorkerPolicy{ImageAllowlist: []string{"ghcr.io/acme/"}}, trig("team", "sa", "docker.io/evil:1"), true},
		{"image allowlist match", WorkerPolicy{ImageAllowlist: []string{"ghcr.io/acme/"}}, trig("team", "sa", "ghcr.io/acme/pi:1"), false},
		{"no controller identity configured", WorkerPolicy{}, trig("system", "controller-manager", "img"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.policy.Validate(tc.trigger)
			if tc.denied && !errors.Is(err, ErrWorkerPolicyDenied) {
				t.Fatalf("expected denial, got %v", err)
			}
			if !tc.denied && err != nil {
				t.Fatalf("expected allow, got %v", err)
			}
		})
	}

	// Process-wide wiring: denial is permanent (invalid content) and
	// comma-separated flags are split.
	ConfigureWorkerPolicy(WorkerPolicy{ControllerNamespace: "system", ControllerServiceAccount: "controller-manager", ImageAllowlist: []string{"a/, b/"}})
	t.Cleanup(func() { ConfigureWorkerPolicy(WorkerPolicy{}) })
	if err := validateWorkerPolicy(trig("system", "controller-manager", "a/x")); !errors.Is(err, ErrInvalidTriggerContent) || !errors.Is(err, ErrWorkerPolicyDenied) {
		t.Fatalf("expected permanent denial, got %v", err)
	}
	if err := validateWorkerPolicy(trig("team", "sa", "b/x")); err != nil {
		t.Fatalf("expected comma-split allowlist to admit b/x, got %v", err)
	}
	if err := validateWorkerPolicy(trig("team", "sa", "c/x")); err == nil {
		t.Fatal("expected c/x to be denied")
	}
}
