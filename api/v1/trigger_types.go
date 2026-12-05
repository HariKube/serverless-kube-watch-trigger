package v1

import (
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// +kubebuilder:validation:Enum=ADDED;MODIFIED;DELETED
type EventType string

// +kubebuilder:validation:Enum=GET;POST;PUT;PATCH
type Method string

// +kubebuilder:validation:Enum=SHA256;SHA512
type SignatureHashType string

const (
	EventTypeAdded    EventType = "ADDED"
	EventTypeModified EventType = "MODIFIED"
	EventTypeDeleted  EventType = "DELETED"

	MethodGet   Method = "GET"
	MethodPost  Method = "POST"
	MethodPut   Method = "PUT"
	MethodPatch Method = "PATCH" // RFC 5789

	SignatureHashTypeSHA256 SignatureHashType = "SHA256"
	SignatureHashTypeSHA512 SignatureHashType = "SHA512"
)

// TriggerSpec defines the desired state of Trigger.
type TriggerSpec struct {
	// +kubebuilder:validation:Required
	// Resource represents the object kind.
	Resource metav1.TypeMeta `json:"resource"`

	// +kubebuilder:validation:Optional
	// Namespaces represents the namespaces to watch.
	Namespaces []string `json:"namespaces,omitempty"`

	// +kubebuilder:validation:Optional
	// LabelSelector represents list of label selectors.
	LabelSelector []string `json:"labelSelectors,omitempty"`

	// +kubebuilder:validation:Optional
	// FieldSelector represents list of field selectors.
	FieldSelector []string `json:"fieldSelectors,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:default:={"ADDED","MODIFIED","DELETED"}
	// EventType represents the type of events to trigger.
	EventType []EventType `json:"eventTypes,omitempty"`

	// +kubebuilder:validation:Optional
	// EventFilter represents a filter expression, follows Go template syntax. Example: ne .status.availableReplicas 0.
	EventFilter string `json:"eventFilter,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:default:=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	// Concurency represent the number of parallel triggers.
	Concurrency uint8 `json:"concurrency,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:default:=false
	// SendInitialEvents represents initial object state triggers.
	SendInitialEvents bool `json:"sendInitialEvents,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Format=duration
	// Timeout limits the trigger watcher/session lifetime, after which the controller may cancel watchers and delete the trigger.
	Timeout metav1.Duration `json:"timeout,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Format=duration
	// LockDuration enables annotation-based reconcile leasing for this trigger when set to a non-zero duration.
	LockDuration metav1.Duration `json:"lockDuration,omitempty"`

	// +kubebuilder:validation:Optional
	// Lease tunes the coordination.k8s.io Lease based fencing used by the
	// controller. When omitted, the session lease is enabled, per-object
	// serialization (PiTrigger) is enabled and the lease TTL falls back to
	// lockDuration or the controller default.
	Lease *LeaseSpec `json:"lease,omitempty"`

	// +kubebuilder:validation:Optional
	// WatcherKubeconfigSecret references a Secret containing kubeconfig data used by watcher loops to connect to an alternate Kubernetes cluster when present.
	WatcherKubeconfigSecret corev1.LocalObjectReference `json:"watcherKubeconfigSecret,omitempty"`
}

// HTTP represents HTTP based trigger details.
type HTTP struct {
	// +kubebuilder:validation:Required
	// URL Represents the URL generator strategy.
	URL URL `json:"url"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:default:=POST
	Method Method `json:"method,omitempty"`

	// +kubebuilder:validation:Optional
	// Auth represents different authentication methods.
	Auth Auth `json:"auth,omitempty"`

	// +kubebuilder:validation:Optional
	// Headers represends extra headers of the request.
	Headers Headers `json:"headers,omitempty"`

	// +kubebuilder:validation:Optional
	// Body represents the body of the request.
	Body Body `json:"body,omitempty"`

	// +kubebuilder:validation:Optional
	// Delivery represents the delivery details.
	Delivery Delivery `json:"delivery,omitempty"`
}

// URL Represents the URL generator strategy.
type URL struct {
	// +kubebuilder:validation:Optional
	// Static represents a static endpoint.
	Static *string `json:"static,omitempty"`

	// +kubebuilder:validation:Optional
	// Template represents the URL template of the endpoint, follows Go template syntax. Example: https://gateway.example.com/function/foo/{{ .metadata.name }}.
	Template *string `json:"template,omitempty"`

	// +kubebuilder:validation:Optional
	// Service represents a service based endpoint.
	Service *Service `json:"service,omitempty"`
}

// Service represents a service based endpoint.
type Service struct {
	corev1.LocalObjectReference `json:",inline"`

	// +kubebuilder:validation:Optional
	// Namespace represents the namespace of service.
	Namespace string `json:"namespace,omitempty"`

	// +kubebuilder:validation:Optional
	// PortName represents the name of port. If missing first port of the service will be selected.
	PortName string `json:"portName,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:default:=http
	// Scheme represents the scheme protocol, http and https are supported.
	Scheme string `json:"scheme,omitempty"`

	// +kubebuilder:validation:Required
	// URI Represents the URI generator strategy.
	URI URI `json:"uri"`
}

// URL Represents the URL generator strategy.
type URI struct {
	// +kubebuilder:validation:Optional
	// Static represents a static endpoint.
	Static *string `json:"static,omitempty"`

	// +kubebuilder:validation:Optional
	// Template represents the URI template of the endpoint, follows Go template syntax. Example: /function/foo/{{ .metadata.name }}.
	Template *string `json:"template,omitempty"`
}

// Auth represents different authentication methods.
type Auth struct {
	// +kubebuilder:validation:Optional
	// BasicAuth represents the basic authentication details.
	BasicAuth *BasicAuth `json:"basicAuth,omitempty"`

	// +kubebuilder:validation:Optional
	// TLS represents TLS authentication details.
	TLS *TLS `json:"tls,omitempty"`
}

// BasicAuth represents the basic authentication details.
type BasicAuth struct {
	// +kubebuilder:validation:Required
	// User represents the name of the user.
	User string `json:"user"`

	// +kubebuilder:validation:Required
	// SecretKeyRef represents the password secret reference.
	PasswordRef corev1.SecretKeySelector `json:"secretKeyRef"`
}

// TLS represents TLS authentication details.
type TLS struct {
	// +kubebuilder:validation:Required
	// CARef represents the CA secret reference.
	CARef corev1.SecretKeySelector `json:"caRef"`

	// +kubebuilder:validation:Required
	// CertRef represents the certification secret reference.
	CertRef corev1.SecretKeySelector `json:"certRef"`

	// +kubebuilder:validation:Required
	// KeyRef represents the key secret reference.
	KeyRef corev1.SecretKeySelector `json:"keyRef"`

	// +kubebuilder:validation:Optional
	// InsecureSkipVerify represents verification of insecure TLS certs.
	InsecureSkipVerify bool `json:"insecureSkipVerify,omitempty"`
}

// Headers represends extra headers of the request.
type Headers struct {
	// +kubebuilder:validation:Optional
	// Static represents static header.
	Static map[string]string `json:"static,omitempty"`

	// +kubebuilder:validation:Optional
	// Template represents dynamic header, follows Go template syntax. Example: X-Resource-Name: "{{ .metadata.name }}"
	Template map[string]string `json:"template,omitempty"`

	// +kubebuilder:validation:Optional
	// FromSecret represents header from secret.
	FromSecretRef map[string]corev1.SecretKeySelector `json:"fromSecretRef,omitempty"`
}

// Body represents the body of the request.
type Body struct {
	// +kubebuilder:validation:Optional
	// +kubebuilder:default:=application/json
	// ContentType represents the content type of the body.
	ContentType string `json:"contentType,omitempty"`

	// +kubebuilder:validation:Optional
	// Template represents the template to generate body.
	Template string `json:"template,omitempty"`

	// +kubebuilder:validation:Optional
	// Signature represents message signature generator.
	Signature Signature `json:"signature,omitempty"`
}

// Signature represents message signature generator.
type Signature struct {
	// +kubebuilder:validation:Required
	// Header represents the header key of the signature.
	Header string `json:"header"`

	// +kubebuilder:validation:Required
	// KeySecretRef represents signature key secret.
	KeySecretRef corev1.SecretKeySelector `json:"keySecretRef,omitempty"`

	// +kubebuilder:validation:Optional
	// HMAC represents HMAC message signature generator.
	HMAC *HMAC `json:"hmac,omitempty"`
}

type HMAC struct {
	// +kubebuilder:validation:Optional
	// +kubebuilder:default:=SHA256
	// HashType represents the hash type.
	HashType SignatureHashType `json:"hashType,omitempty"`
}

// Delivery represents the delivery details.
type Delivery struct {
	// +kubebuilder:validation:Optional
	// +kubebuilder:default:="10s"
	// +kubebuilder:validation:Format=duration
	// Timeout represents the timeout of the request.
	Timeout metav1.Duration `json:"timeout,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:default:=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	// Retries represents the retries of the request on failure.
	Retries uint8 `json:"retries,omitempty"`
}

// TriggerPhase describes the observed operational state of a Trigger.
// +kubebuilder:validation:Enum=Running;Error
type TriggerPhase string

const (
	// TriggerPhaseRunning indicates the trigger's watcher is established and
	// the trigger is processing events.
	TriggerPhaseRunning TriggerPhase = "Running"

	// TriggerPhaseError indicates the trigger last failed to run; errorReason
	// and errorTime describe the failure.
	TriggerPhaseError TriggerPhase = "Error"
)

// TriggerStatus defines the observed state of Trigger.
type TriggerStatus struct {
	// Phase is the observed operational state of the trigger. It is reported as
	// Running whenever a watcher is established and set to Error whenever the
	// watcher collapses or the trigger cannot be initialized. errorReason and
	// errorTime retain the last recorded failure across an automatic recovery
	// restart, so a trigger that recovered reports Running again while keeping
	// the failure detail for diagnostics.
	// +kubebuilder:validation:Optional
	Phase TriggerPhase `json:"phase,omitempty"`

	ErrorTime            metav1.Time `json:"errorTime,omitempty"`
	ErrorReason          string      `json:"errorReason,omitempty"`
	ErrorResourceVersion string      `json:"errorResourceVersion,omitempty"`
	LastGeneration       int64       `json:"lastGeneration,omitempty"`

	// WatchCheckpoints records, per watch stream, the newest resourceVersion up
	// to which every event has been durably accepted (persisted to a mailbox,
	// turned into a worker Job or delivered). Keys are the watched namespace,
	// or "*" for a cluster-wide watch. The controller resumes each stream from
	// its own checkpoint after a restart or failover, so a stream with a lower
	// resourceVersion is never skipped because another stream advanced further.
	// Checkpoints are the contiguous accepted prefix, not the newest event seen.
	// +kubebuilder:validation:Optional
	WatchCheckpoints map[string]string `json:"watchCheckpoints,omitempty"`
}

// LeaseSpec controls the coordination.k8s.io Lease based fencing of a trigger.
//
// Two kinds of leases exist:
//
//   - The session lease fences the watcher session: in leaderless multi-replica
//     deployments exactly one replica streams events for the trigger at a time.
//     It is always on for both HTTPTrigger and PiTrigger; only its TTL is
//     tunable.
//   - The object lock serializes side effects per watched object. PiTrigger:
//     at most one worker Job per object is in flight and events are dispatched
//     in resourceVersion order. HTTPTrigger: events are persisted to a mailbox
//     before being acknowledged and delivered one at a time per object in
//     resourceVersion order (durable, at-least-once). Disabling it allows
//     concurrent Jobs/calls for the same object and makes HTTP delivery
//     in-memory only.
type LeaseSpec struct {
	// +kubebuilder:validation:Optional
	// ObjectSerialization enables per-object serialization: one worker Job
	// (PiTrigger) or one HTTP call (HTTPTrigger) per watched object at a time,
	// queued events persisted in a mailbox and processed in resourceVersion
	// order. When omitted the controller default applies
	// (--object-serialization, true unless changed).
	ObjectSerialization *bool `json:"objectSerialization,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Format=duration
	// Duration is the TTL of the session lease and object locks. It bounds how
	// long a crashed replica blocks failover. Falls back to spec.lockDuration,
	// then to the controller default (30s).
	Duration metav1.Duration `json:"duration,omitempty"`
}

// ObjectSerializationEnabled reports whether per-object dispatch serialization
// is enabled.
func (s *TriggerSpec) ObjectSerializationEnabled() bool {
	if s == nil || s.Lease == nil || s.Lease.ObjectSerialization == nil {
		return true
	}
	return *s.Lease.ObjectSerialization
}

// LeaseDuration returns the configured lease TTL: spec.lease.duration, else
// spec.lockDuration, else zero (callers substitute their default).
func (s *TriggerSpec) LeaseDuration() time.Duration {
	if s == nil {
		return 0
	}
	if s.Lease != nil && s.Lease.Duration.Duration > 0 {
		return s.Lease.Duration.Duration
	}
	return s.LockDuration.Duration
}
