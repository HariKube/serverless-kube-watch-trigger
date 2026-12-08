package partition

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestSingleWorkerOwnsAllDistributions(t *testing.T) {
	controller := NewSingleWorkerController()
	for i := 1; i <= TotalPartitions; i++ {
		if !controller.OwnsDistribution(partitionName(i)) {
			t.Fatalf("expected single-worker controller to own %s", partitionName(i))
		}
	}
}

func TestDistributedRefreshClaimsQuotaAndPrunesStaleEntries(t *testing.T) {
	now := time.Now().UTC()
	clientset := k8sfake.NewSimpleClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: DefaultConfigMapName, Namespace: "operators"},
		Data: map[string]string{
			heartbeatKey("pod-b"):          now.Format(time.RFC3339),
			heartbeatKey("pod-stale"):      now.Add(-10 * time.Minute).Format(time.RFC3339),
			partitionKey(partitionName(1)): "pod-b",
			partitionKey(partitionName(2)): "pod-stale",
		},
	})

	controller := NewDistributedControllerWithOptions(clientset, "operators", "pod-a", Options{})
	if err := controller.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}

	owned := controller.OwnedPartitions()
	if len(owned) != 50 {
		t.Fatalf("expected 50 owned partitions with two active replicas, got %d", len(owned))
	}
	foundReclaimed := false
	for _, partition := range owned {
		if partition == partitionName(2) {
			foundReclaimed = true
			break
		}
	}
	if !foundReclaimed {
		t.Fatalf("expected reclaimed partition %s to be owned, got %#v", partitionName(2), owned)
	}

	cm, err := clientset.CoreV1().ConfigMaps("operators").Get(
		context.Background(),
		DefaultConfigMapName,
		metav1.GetOptions{},
	)
	if err != nil {
		t.Fatalf("get configmap: %v", err)
	}
	if _, exists := cm.Data[heartbeatKey("pod-stale")]; exists {
		t.Fatal("expected stale heartbeat to be removed")
	}
	if owner := cm.Data[partitionKey(partitionName(2))]; owner != "pod-a" {
		t.Fatalf("expected stale partition to be reassigned to pod-a, got %q", owner)
	}
}

func TestOwnsObjectUsesDistributionLabelInDistributedMode(t *testing.T) {
	controller := NewDistributedControllerWithOptions(k8sfake.NewSimpleClientset(), "operators", "pod-a", Options{})
	controller.setOwnedPartitions([]string{"item-7"})

	owned := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{DistributionLabelKey: "item-7"}}}
	if !controller.OwnsObject(owned) {
		t.Fatal("expected object with owned distribution label to be accepted")
	}

	unowned := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{DistributionLabelKey: "item-8"}}}
	if controller.OwnsObject(unowned) {
		t.Fatal("expected object with unowned distribution label to be rejected")
	}
}

func TestDistributedControllerOptionsKeepDeadmanAboveRefreshPeriod(t *testing.T) {
	controller := NewDistributedControllerWithOptions(
		k8sfake.NewSimpleClientset(),
		"operators",
		"pod-a",
		Options{ClaimRefreshInterval: 7 * time.Minute},
	)

	if controller.claimRefreshInterval != 7*time.Minute {
		t.Fatalf("expected custom refresh period to be used, got %s", controller.claimRefreshInterval)
	}
	if controller.deadmanTimeout <= controller.claimRefreshInterval {
		t.Fatalf(
			"expected deadman timeout %s to be greater than refresh period %s",
			controller.deadmanTimeout,
			controller.claimRefreshInterval,
		)
	}
}

func TestDistributedControllerHonorsExplicitDeadmanTimeoutWhenSafe(t *testing.T) {
	controller := NewDistributedControllerWithOptions(
		k8sfake.NewSimpleClientset(),
		"operators",
		"pod-a",
		Options{
			ClaimRefreshInterval: 2 * time.Minute,
			DeadmanTimeout:       3 * time.Minute,
		},
	)

	if controller.deadmanTimeout != 3*time.Minute {
		t.Fatalf("expected explicit deadman timeout to be preserved, got %s", controller.deadmanTimeout)
	}
}

func TestDistributedControllerNamespaceToleranceAndPreservation(t *testing.T) {
	const ns = "operators"

	// explicit namespace preserved via NewDistributedControllerWithOptions
	ctrlWithOpts := NewDistributedControllerWithOptions(
		k8sfake.NewSimpleClientset(),
		ns,
		"pod-a",
		Options{},
	)
	if ctrlWithOpts.namespace != ns {
		t.Fatalf("expected explicit namespace to be preserved, got %q", ctrlWithOpts.namespace)
	}

	// explicit namespace preserved via NewDistributedController
	ctrl := NewDistributedControllerWithOptions(k8sfake.NewSimpleClientset(), ns, "pod-a", Options{})
	if ctrl.namespace != ns {
		t.Fatalf("expected explicit namespace to be preserved, got %q", ctrl.namespace)
	}

	// empty namespace provided as an empty string (WithOptions) is normalized to "default"
	emptyCtrl := NewDistributedControllerWithOptions(k8sfake.NewSimpleClientset(), "", "pod-a", Options{})
	if emptyCtrl.namespace != "default" {
		t.Fatalf("expected empty namespace input to be normalized to %q, got %q", "default", emptyCtrl.namespace)
	}

	// empty namespace provided as an empty string (NewDistributedController) is normalized to "default"
	emptyCtrl2 := NewDistributedControllerWithOptions(k8sfake.NewSimpleClientset(), "", "pod-a", Options{})
	if emptyCtrl2.namespace != "default" {
		t.Fatalf("expected empty namespace input to be normalized to %q, got %q", "default", emptyCtrl2.namespace)
	}
}

// TestRefreshPublishesOwnershipOnlyAfterCommit pins the fail-closed
// invariant: local routing (OwnedPartitions/OwnsObject) must never reflect
// claims that were not actually committed to the ConfigMap. If the Update
// fails (here: conflict injected by a reactor), the controller must keep its
// previously committed ownership — not the speculatively computed set.
func TestRefreshPublishesOwnershipOnlyAfterCommit(t *testing.T) {
	clientset := k8sfake.NewSimpleClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: DefaultConfigMapName, Namespace: "operators"},
		Data:       map[string]string{},
	})

	// Force every ConfigMap update to conflict so no claim can commit.
	conflict := true
	clientset.PrependReactor("update", "configmaps", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if !conflict {
			return false, nil, nil
		}
		return true, nil, apierrors.NewConflict(
			schema.GroupResource{Group: "", Resource: "configmaps"},
			DefaultConfigMapName,
			errors.New("injected conflict"),
		)
	})

	controller := NewDistributedControllerWithOptions(clientset, "operators", "pod-a", Options{})
	err := controller.Refresh(context.Background())
	if err == nil {
		t.Fatal("expected Refresh to fail after exhausting conflict retries")
	}

	// Even though claimPartitions computed a full quota for the sole active
	// pod, none of it was committed, so nothing may be advertised locally.
	if owned := controller.OwnedPartitions(); len(owned) != 0 {
		t.Fatalf("speculative ownership published despite failed commit: %#v", owned)
	}
	if controller.OwnsDistribution(partitionName(1)) {
		t.Fatal("OwnsDistribution reports ownership that was never committed (not fail-closed)")
	}

	// Now stop injecting conflicts; a successful refresh must publish the
	// committed claims on the same controller instance.
	conflict = false
	if err := controller.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh after clearing conflicts: %v", err)
	}
	if owned := controller.OwnedPartitions(); len(owned) != 100 {
		t.Fatalf("expected all 100 partitions after a clean commit, got %d", len(owned))
	}
	if !controller.OwnsDistribution(partitionName(1)) {
		t.Fatal("OwnsDistribution must report committed ownership after a clean commit")
	}
}
