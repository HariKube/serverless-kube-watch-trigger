package partition

import (
	"testing"
	"time"
)

const (
	podA = "pod-a"
	podB = "pod-b"
)

// Edge cases for the pure partition-arithmetic helpers. The happy paths are
// covered by the chainsaw integration suites; these lock in boundary
// behaviour that is awkward to drive through a real cluster.

func TestCalculateQuotaBoundaries(t *testing.T) {
	cases := []struct {
		active int
		want   int
	}{
		{active: 0, want: TotalPartitions},  // no peers -> own everything
		{active: 1, want: TotalPartitions},  // single replica -> own everything
		{active: 2, want: 50},               // even split
		{active: 3, want: 34},               // ceil(100/3)
		{active: 100, want: 1},              // one partition each
		{active: 150, want: 1},              // more replicas than partitions -> still 1 (never 0)
		{active: -5, want: TotalPartitions}, // defensive: negative treated like single
	}
	for _, tc := range cases {
		if got := calculateQuota(tc.active); got != tc.want {
			t.Errorf("calculateQuota(%d) = %d, want %d", tc.active, got, tc.want)
		}
	}
}

func TestClaimPartitionsReleasesExcess(t *testing.T) {
	// A replica that previously owned many partitions must release down to its
	// (shrunken) quota, deleting the surplus claims from the shared map.
	data := map[string]string{}
	for i := 1; i <= 60; i++ {
		data[partitionKey(partitionName(i))] = podA
	}
	owned := claimPartitions(data, podA, 25)
	if len(owned) != 25 {
		t.Fatalf("expected 25 owned after release, got %d", len(owned))
	}
	claimed := 0
	for k, v := range data {
		if v == podA && len(k) > 0 && k[:len(partitionKeyPrefix)] == partitionKeyPrefix {
			claimed++
		}
	}
	if claimed != 25 {
		t.Fatalf("expected 25 committed claims after release, got %d", claimed)
	}
}

func TestClaimPartitionsSkipsForeignOwned(t *testing.T) {
	// Claims already held by another live pod must not be taken even when this
	// pod is under its quota.
	data := map[string]string{}
	for i := 1; i <= TotalPartitions; i++ {
		data[partitionKey(partitionName(i))] = podB
	}
	owned := claimPartitions(data, podA, 50)
	if len(owned) != 0 {
		t.Fatalf("expected no partitions stolen from pod-b, got %d", len(owned))
	}
}

func TestClaimPartitionsFillsToQuotaFromUnclaimed(t *testing.T) {
	// With a mix of own + free + foreign partitions, claim only enough free
	// ones to reach quota and leave the rest unclaimed.
	data := map[string]string{}
	for i := 1; i <= 10; i++ {
		data[partitionKey(partitionName(i))] = podA // already ours
	}
	for i := 11; i <= 60; i++ {
		data[partitionKey(partitionName(i))] = podB // foreign
	}
	// 61..100 are unclaimed.
	owned := claimPartitions(data, podA, 30)
	if len(owned) != 30 {
		t.Fatalf("expected 30 owned, got %d", len(owned))
	}
	// Must not have touched any of pod-b's claims.
	for i := 11; i <= 60; i++ {
		if data[partitionKey(partitionName(i))] != podB {
			t.Fatalf("foreign partition %d was modified", i)
		}
	}
}

func TestPruneStaleEntries(t *testing.T) {
	now := time.Now().UTC()
	stale := now.Add(-10 * time.Minute).Format(time.RFC3339)
	fresh := now.Add(-5 * time.Second).Format(time.RFC3339)

	data := map[string]string{
		heartbeatKey("live-pod"):       fresh,
		heartbeatKey("dead-pod"):       stale,
		partitionKey(partitionName(1)): "live-pod",
		partitionKey(partitionName(2)): "dead-pod",
		partitionKey(partitionName(3)): "dead-pod",
		heartbeatKeyPrefix + "garbage": "not-a-timestamp", // unparsable -> stale
		partitionKey(partitionName(4)): "garbage",         // owned by unparsable pod
	}

	active := pruneStaleEntries(data, now, 5*time.Minute)

	if _, ok := active["live-pod"]; !ok {
		t.Error("live-pod should be active")
	}
	if _, ok := active["dead-pod"]; ok {
		t.Error("dead-pod should not be active")
	}
	// Stale heartbeat removed.
	if _, ok := data[heartbeatKey("dead-pod")]; ok {
		t.Error("stale heartbeat not removed")
	}
	// Partitions owned by stale pods released.
	if _, ok := data[partitionKey(partitionName(2))]; ok {
		t.Error("partition 2 (dead-pod) not released")
	}
	if _, ok := data[partitionKey(partitionName(3))]; ok {
		t.Error("partition 3 (dead-pod) not released")
	}
	// Partition owned by the unparsable-heartbeat pod released.
	if _, ok := data[partitionKey(partitionName(4))]; ok {
		t.Error("partition 4 (garbage heartbeat) not released")
	}
	// Live pod's partition and heartbeat preserved.
	if data[partitionKey(partitionName(1))] != "live-pod" {
		t.Error("live-pod partition was wrongly pruned")
	}
	if _, ok := data[heartbeatKey("live-pod")]; !ok {
		t.Error("live-pod heartbeat was wrongly pruned")
	}
}
