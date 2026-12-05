package controller

import (
	"context"
	"sync"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	"k8s.io/apimachinery/pkg/labels"
	ktypes "k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
)

const (
	piTriggerJobCountRefreshInterval = time.Minute
	piTriggerJobSlotRetryDelay       = 2 * time.Second
)

var sharedPiTriggerJobCounterRegistry = &piTriggerJobCounterRegistry{}

type piTriggerJobCounterRegistry struct {
	mu       sync.Mutex
	counters map[string]*piTriggerJobCounter
}

type piTriggerJobCounter struct {
	key string
	mu  sync.Mutex
	// uid is the trigger incarnation the counter currently accounts for. A
	// same-name replacement trigger starts from a clean count instead of
	// inheriting (or being charged for) the previous incarnation's Jobs.
	uid               ktypes.UID
	running           int
	lastSync          time.Time
	completedTerminal map[ktypes.UID]struct{}
}

func (r *piTriggerJobCounterRegistry) init() {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.counters == nil {
		r.counters = map[string]*piTriggerJobCounter{}
	}
}

func (r *piTriggerJobCounterRegistry) get(key string) *piTriggerJobCounter {
	r.init()

	r.mu.Lock()
	defer r.mu.Unlock()

	if counter, ok := r.counters[key]; ok {
		return counter
	}

	counter := &piTriggerJobCounter{key: key, completedTerminal: map[ktypes.UID]struct{}{}}
	r.counters[key] = counter

	return counter
}

func (r *piTriggerJobCounterRegistry) remove(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	delete(r.counters, key)
	deletePiTriggerRunningJobs(key)
}

func (r *piTriggerJobCounterRegistry) clear() {
	r.mu.Lock()
	defer r.mu.Unlock()

	for key := range r.counters {
		deletePiTriggerRunningJobs(key)
	}
	r.counters = map[string]*piTriggerJobCounter{}
}

func (c *piTriggerJobCounter) reserveSlot(ctx context.Context, lister client.Client, trigger *triggersv1.PiTrigger, maxJobs int) (bool, int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.completedTerminal == nil {
		c.completedTerminal = map[ktypes.UID]struct{}{}
	}
	c.bindIncarnationLocked(trigger.UID)

	if c.lastSync.IsZero() || time.Since(c.lastSync) >= piTriggerJobCountRefreshInterval {
		running, currentJobs, err := countActivePiTriggerJobs(ctx, lister, trigger)
		if err != nil {
			return false, c.running, err
		}

		c.running = running
		c.lastSync = time.Now()
		for uid := range c.completedTerminal {
			if _, ok := currentJobs[uid]; !ok {
				delete(c.completedTerminal, uid)
			}
		}
	}
	setPiTriggerRunningJobs(c.key, c.running)

	if maxJobs > 0 && c.running >= maxJobs {
		return false, c.running, nil
	}

	c.running++
	setPiTriggerRunningJobs(c.key, c.running)

	return true, c.running, nil
}

// bindIncarnationLocked resets the counter when it is first used by (or
// switches to) a different trigger incarnation. Must be called with c.mu held.
func (c *piTriggerJobCounter) bindIncarnationLocked(uid ktypes.UID) {
	if c.uid == uid {
		return
	}
	c.uid = uid
	c.running = 0
	c.lastSync = time.Time{}
	c.completedTerminal = map[ktypes.UID]struct{}{}
}

// releaseTerminalJob returns the slot held by a terminal worker Job of the
// given trigger incarnation. Jobs of another incarnation (same trigger name,
// different UID) are ignored so an old Job finishing cannot free capacity the
// replacement never reserved.
func (c *piTriggerJobCounter) releaseTerminalJob(job *batchv1.Job, trigger *triggersv1.PiTrigger) {
	if !jobBelongsToTrigger(job, trigger) {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.completedTerminal == nil {
		c.completedTerminal = map[ktypes.UID]struct{}{}
	}
	if c.uid != trigger.UID {
		// Counter still belongs to a previous incarnation (or was never used
		// by this one): nothing was reserved for this Job here. Rebinding is
		// left to the next reserveSlot so a fresh List seeds the count.
		return
	}
	if _, ok := c.completedTerminal[job.UID]; ok {
		return
	}

	c.completedTerminal[job.UID] = struct{}{}
	if c.running > 0 {
		c.running--
	}
	setPiTriggerRunningJobs(c.key, c.running)
}

func (c *piTriggerJobCounter) releaseReservedSlot() {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.running > 0 {
		c.running--
	}
	setPiTriggerRunningJobs(c.key, c.running)
}

func countActivePiTriggerJobs(ctx context.Context, lister client.Client, trigger *triggersv1.PiTrigger) (int, map[ktypes.UID]struct{}, error) {
	jobList := &batchv1.JobList{}
	if err := lister.List(ctx, jobList, &client.ListOptions{
		Namespace:     trigger.Namespace,
		LabelSelector: piTriggerJobLabelSelector(trigger.Name),
	}); err != nil {
		return 0, nil, err
	}

	currentJobs := make(map[ktypes.UID]struct{}, len(jobList.Items))
	running := 0
	for i := range jobList.Items {
		job := &jobList.Items[i]
		if !jobBelongsToTrigger(job, trigger) {
			continue
		}
		currentJobs[job.UID] = struct{}{}
		_, terminal, _ := derivePiJobResult(job)
		if !terminal {
			running++
		}
	}

	return running, currentJobs, nil
}

func piTriggerJobLabelSelector(triggerName string) labels.Selector {
	return labels.SelectorFromSet(labels.Set{
		piTriggerManagedLabel:     "true",
		piTriggerTriggerNameLabel: triggerName,
	})
}
