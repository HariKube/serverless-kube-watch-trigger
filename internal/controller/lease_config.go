package controller

import (
	"sync"
	"time"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/lease"
)

// Lease configuration
//
// The watcher session lease is always on for both HTTPTrigger and PiTrigger:
// it is the mechanism that guarantees a single live watcher per trigger and
// cannot be disabled. Per-object serialization (PiTrigger only) and the lease
// TTL are tunable per trigger via spec.lease; when a field is omitted the
// cluster-wide default configured through controller flags (see cmd/main.go
// and ConfigureLeases) applies.

const (
	// minSessionLeaseDuration is the lower clamp for session lease TTLs: three
	// renew ticks at the 1s floor (see triggerSessionLease.renewInterval).
	minSessionLeaseDuration = 3 * minSessionLeaseRenewInterval
	// minObjectLockDuration is the lower clamp for per-object lock TTLs. The
	// lock is held only around one API round-trip, but it must comfortably
	// outlive lease.DefaultOperationTimeout so a live holder is never
	// pre-empted mid-dispatch.
	minObjectLockDuration = 2 * lease.DefaultOperationTimeout
	// maxObjectLockDuration bounds how long a crashed holder can block an
	// object; failover on an object lock is TTL-bound.
	maxObjectLockDuration = 2 * time.Minute
)

// LeaseConfig is the cluster-wide default lease behaviour. Per-trigger
// spec.lease settings override individual fields.
type LeaseConfig struct {
	// ObjectSerialization enables per-object serialization by default
	// (PiTrigger Job dispatch, HTTPTrigger durable delivery).
	ObjectSerialization bool
	// Duration is the default TTL for session leases and object locks.
	Duration time.Duration
}

// DefaultLeaseConfig returns the production defaults: object serialization
// enabled with a 30s TTL (the session lease is unconditional).
func DefaultLeaseConfig() LeaseConfig {
	return LeaseConfig{ObjectSerialization: true, Duration: lease.DefaultLockDuration}
}

var (
	leaseConfigMu sync.RWMutex
	leaseConfig   = DefaultLeaseConfig()
)

// ConfigureLeases installs the cluster-wide lease defaults. It is intended to
// be called once at startup from flag parsing; it is safe for tests to call it
// repeatedly.
func ConfigureLeases(cfg LeaseConfig) {
	if cfg.Duration <= 0 {
		cfg.Duration = lease.DefaultLockDuration
	}
	leaseConfigMu.Lock()
	leaseConfig = cfg
	leaseConfigMu.Unlock()
}

// currentLeaseConfig returns a snapshot of the configured defaults.
func currentLeaseConfig() LeaseConfig {
	leaseConfigMu.RLock()
	defer leaseConfigMu.RUnlock()
	return leaseConfig
}

// objectSerializationEnabledFor resolves whether side effects are
// serialized per object (PiTrigger Jobs, HTTPTrigger durable delivery): spec.lease.objectSerialization when set, otherwise
// the cluster default.
func objectSerializationEnabledFor(spec *triggersv1.TriggerSpec) bool {
	if spec != nil && spec.Lease != nil && spec.Lease.ObjectSerialization != nil {
		return *spec.Lease.ObjectSerialization
	}
	return currentLeaseConfig().ObjectSerialization
}

// leaseDurationFor resolves the session lease TTL: spec.lease.duration, then
// spec.lockDuration, then the cluster default. The result is never below
// minSessionLeaseDuration: the renewer ticks at most once per second and needs
// room for one bounded renew before the window closes, so shorter TTLs could
// not be kept alive and would only produce flapping sessions.
func leaseDurationFor(spec *triggersv1.TriggerSpec) time.Duration {
	d := lease.ResolveDuration(spec.LeaseDuration(), currentLeaseConfig().Duration)
	if d < minSessionLeaseDuration {
		return minSessionLeaseDuration
	}
	return d
}

// objectLockDurationFor resolves the per-object lock TTL, clamped so it always
// outlives a single bounded lease operation yet never blocks failover for
// more than maxObjectLockDuration.
func objectLockDurationFor(spec *triggersv1.TriggerSpec) time.Duration {
	d := leaseDurationFor(spec)
	if d < minObjectLockDuration {
		return minObjectLockDuration
	}
	if d > maxObjectLockDuration {
		return maxObjectLockDuration
	}
	return d
}
