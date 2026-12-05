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

package main

import (
	"context"
	"crypto/tls"
	"flag"
	"os"
	"path/filepath"
	"sync"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	"k8s.io/client-go/kubernetes"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.

	"k8s.io/client-go/dynamic"
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	triggersv1 "github.com/harikube/serverless-kube-watch-trigger/api/v1"
	"github.com/harikube/serverless-kube-watch-trigger/internal/controller"
	"github.com/harikube/serverless-kube-watch-trigger/pkg/partition"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(triggersv1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

// nolint:gocyclo
func main() {
	var namespace string
	var labelSelectors string
	var fieldSelectors string
	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var enableLeaderElection bool
	var maxConcurrentReconciles int
	var httpTriggerMaxConcurrentReconciles int
	var piTriggerMaxConcurrentReconciles int
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var partitionRefreshPeriod time.Duration
	var tlsOpts []func(*tls.Config)
	leaseCfg := controller.DefaultLeaseConfig()
	flag.StringVar(&namespace, "namespace", "", "The namespace the operator reacts on trigger events.")
	flag.StringVar(&labelSelectors, "label-selectors", "", "The label selectors the operator reacts on trigger events.")
	flag.StringVar(&fieldSelectors, "field-selectors", "", "The field selectors the operator reacts on trigger events.")
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(
		&enableLeaderElection,
		"enable-leader-election",
		true,
		"Enable leader election for controller manager. "+
			"When true (the default), the elected leader runs single-worker mode; when false, "+
			"all replicas participate in distributed partition mode.",
	)
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Deprecated alias for --enable-leader-election.")
	flag.IntVar(&maxConcurrentReconciles, "max-concurrent-reconciles", 1,
		"The default maximum number of concurrent Reconciles which can be run by each controller. "+
			"Defaults to 1 to preserve ordering of events. Increase this value to improve throughput if needed.")
	flag.IntVar(&httpTriggerMaxConcurrentReconciles, "httptrigger-max-concurrent-reconciles", -1,
		"The maximum number of concurrent Reconciles which can be run by the HTTPTrigger controller. "+
			"Defaults to --max-concurrent-reconciles when unset.")
	flag.IntVar(&piTriggerMaxConcurrentReconciles, "pitrigger-max-concurrent-reconciles", -1,
		"The maximum number of concurrent Reconciles which can be run by the PiTrigger controller. "+
			"Defaults to --max-concurrent-reconciles when unset.")
	flag.DurationVar(&partitionRefreshPeriod, "partition-refresh-period", 4*time.Minute,
		"How often distributed-mode replicas refresh and wipe/reclaim their ConfigMap partition state. "+
			"The missing-event panic timeout is always kept greater than this period.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	flag.BoolVar(&leaseCfg.ObjectSerialization, "object-serialization", leaseCfg.ObjectSerialization,
		"Default for spec.lease.objectSerialization: serialize side effects per watched object (PiTrigger: one in-flight "+
			"Job per object; HTTPTrigger: durable mailbox delivery, one call per object at a time; resourceVersion order). "+
			"Disabling allows concurrent Jobs/calls for the same object and makes HTTP delivery in-memory only.")
	flag.DurationVar(&leaseCfg.Duration, "lease-duration", leaseCfg.Duration,
		"Default TTL for session leases and per-object locks when a trigger sets neither spec.lease.duration nor "+
			"spec.lockDuration. Bounds how long a crashed replica blocks failover.")
	workerPolicy := controller.WorkerPolicy{
		ControllerNamespace:      os.Getenv("POD_NAMESPACE"),
		ControllerServiceAccount: os.Getenv("POD_SERVICE_ACCOUNT"),
	}
	var workerSAAllowlist, workerImageAllowlist string
	flag.StringVar(&workerPolicy.ControllerServiceAccount, "controller-service-account",
		workerPolicy.ControllerServiceAccount,
		"The controller's own ServiceAccount (default: $POD_SERVICE_ACCOUNT). "+
			"PiTrigger worker Jobs are never allowed to run as it.")
	flag.StringVar(&workerSAAllowlist, "worker-service-account-allowlist", "",
		"Comma-separated ServiceAccounts PiTrigger worker Jobs may run as (\"name\" or \"namespace/name\"). "+
			"Empty allows any ServiceAccount except the controller's.")
	flag.StringVar(&workerImageAllowlist, "worker-image-allowlist", "",
		"Comma-separated image prefixes PiTrigger worker Jobs may use. Empty allows any image.")
	opts := zap.Options{
		Development: true,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()
	workerPolicy.ServiceAccountAllowlist = []string{workerSAAllowlist}
	workerPolicy.ImageAllowlist = []string{workerImageAllowlist}
	controller.ConfigureWorkerPolicy(workerPolicy)
	controller.ConfigureLeases(leaseCfg)

	if httpTriggerMaxConcurrentReconciles < 0 {
		httpTriggerMaxConcurrentReconciles = maxConcurrentReconciles
	}
	if piTriggerMaxConcurrentReconciles < 0 {
		piTriggerMaxConcurrentReconciles = maxConcurrentReconciles
	}

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("disabling http/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// Create watchers for metrics and webhooks certificates
	var metricsCertWatcher, webhookCertWatcher *certwatcher.CertWatcher

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts

	if len(webhookCertPath) > 0 {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName, "webhook-cert-key", webhookCertKey)

		var err error
		webhookCertWatcher, err = certwatcher.New(
			filepath.Join(webhookCertPath, webhookCertName),
			filepath.Join(webhookCertPath, webhookCertKey),
		)
		if err != nil {
			setupLog.Error(err, "Failed to initialize webhook certificate watcher")
			os.Exit(1)
		}

		webhookTLSOpts = append(webhookTLSOpts, func(config *tls.Config) {
			config.GetCertificate = webhookCertWatcher.GetCertificate
		})
	}

	webhookServer := webhook.NewServer(webhook.Options{
		TLSOpts: webhookTLSOpts,
	})

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// If the certificate is not specified, controller-runtime will automatically
	// generate self-signed certificates for the metrics server. While convenient for development and testing,
	// this setup is not recommended for production.
	//
	// TODO(user): If you enable certManager, uncomment the following lines:
	// - [METRICS-WITH-CERTS] at config/default/kustomization.yaml to generate and use certificates
	// managed by cert-manager for the metrics server.
	// - [PROMETHEUS-WITH-CERTS] at config/prometheus/kustomization.yaml for TLS certification.
	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		var err error
		metricsCertWatcher, err = certwatcher.New(
			filepath.Join(metricsCertPath, metricsCertName),
			filepath.Join(metricsCertPath, metricsCertKey),
		)
		if err != nil {
			setupLog.Error(err, "to initialize metrics certificate watcher", "error", err)
			os.Exit(1)
		}

		metricsServerOptions.TLSOpts = append(metricsServerOptions.TLSOpts, func(config *tls.Config) {
			config.GetCertificate = metricsCertWatcher.GetCertificate
		})
	}

	options := ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "a90c3060.serverless-kube-watch-trigger",
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// In the default scaffold provided, the program ends immediately after
		// the manager stops, so would be fine to enable this option. However,
		// if you are doing or is intended to do any operation such as perform cleanups
		// after the manager stops then its usage might be unsafe.
		// LeaderElectionReleaseOnCancel: true,
		Cache: cache.Options{
			ByObject: map[client.Object]cache.ByObject{
				&batchv1.Job{}: {
					Label: labels.SelectorFromSet(labels.Set{
						"triggers.harikube.info/pitrigger-job": "true",
					}),
				},
			},
		},
	}
	if namespace != "" {
		options.Cache.DefaultNamespaces = map[string]cache.Config{
			namespace: {},
		}
	}
	if labelSelectors != "" {
		selector, err := labels.Parse(labelSelectors)
		if err != nil {
			setupLog.Error(err, "unable to parse label selectors")
			os.Exit(1)
		}
		options.Cache.DefaultLabelSelector = selector
	}
	if fieldSelectors != "" {
		selector, err := fields.ParseSelector(fieldSelectors)
		if err != nil {
			setupLog.Error(err, "unable to parse field selectors")
			os.Exit(1)
		}
		options.Cache.DefaultFieldSelector = selector
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), options)
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	dynamicKubeClient, err := dynamic.NewForConfig(ctrl.GetConfigOrDie())
	if err != nil {
		setupLog.Error(err, "unable to create dynamic kube client")
		os.Exit(1)
	}
	kubeClientset, err := kubernetes.NewForConfig(ctrl.GetConfigOrDie())
	if err != nil {
		setupLog.Error(err, "unable to create kube clientset")
		os.Exit(1)
	}

	ctx := ctrl.SetupSignalHandler()
	wg := sync.WaitGroup{}
	managerCtx, cancel := context.WithCancel(context.Background())

	go func() {
		<-ctx.Done()
		wg.Wait()
		cancel()
	}()

	partitionController := partition.NewSingleWorkerController()
	if !enableLeaderElection {
		partitionController = partition.NewDistributedControllerWithOptions(
			kubeClientset,
			os.Getenv("POD_NAMESPACE"),
			os.Getenv("POD_NAME"),
			partition.Options{ClaimRefreshInterval: partitionRefreshPeriod},
		)
	}
	if err := mgr.Add(partitionController); err != nil {
		setupLog.Error(err, "unable to add partition controller")
		os.Exit(1)
	}

	httpReconciler := &controller.HTTPTriggerReconciler{
		Client:              mgr.GetClient(),
		APIReader:           mgr.GetAPIReader(),
		Scheme:              mgr.GetScheme(),
		DynamicClient:       dynamicKubeClient,
		PartitionController: partitionController,
	}
	if err := httpReconciler.SetupWithManager(ctx, mgr, httpTriggerMaxConcurrentReconciles, &wg); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "HTTPTrigger")
		os.Exit(1)
	}
	if err := mgr.Add(&controller.Watcher{Initializer: httpReconciler}); err != nil {
		setupLog.Error(err, "unable to create watcher", "controller", "Watcher")
		os.Exit(1)
	}

	piReconciler := &controller.PiTriggerReconciler{
		Client:              mgr.GetClient(),
		APIReader:           mgr.GetAPIReader(),
		Scheme:              mgr.GetScheme(),
		DynamicClient:       dynamicKubeClient,
		PartitionController: partitionController,
	}
	if err := piReconciler.SetupWithManager(ctx, mgr, piTriggerMaxConcurrentReconciles, &wg); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "PiTrigger")
		os.Exit(1)
	}
	if err := mgr.Add(&controller.Watcher{Initializer: piReconciler}); err != nil {
		setupLog.Error(err, "unable to create watcher", "controller", "Watcher")
		os.Exit(1)
	}

	piJobReconciler := &controller.PiTriggerJobReconciler{
		Client: mgr.GetClient(),
		Scheme: mgr.GetScheme(),
	}
	if err := piJobReconciler.SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "PiTriggerJob")
		os.Exit(1)
	}
	// +kubebuilder:scaffold:builder

	if metricsCertWatcher != nil {
		setupLog.Info("Adding metrics certificate watcher to manager")
		if err := mgr.Add(metricsCertWatcher); err != nil {
			setupLog.Error(err, "unable to add metrics certificate watcher to manager")
			os.Exit(1)
		}
	}

	if webhookCertWatcher != nil {
		setupLog.Info("Adding webhook certificate watcher to manager")
		if err := mgr.Add(webhookCertWatcher); err != nil {
			setupLog.Error(err, "unable to add webhook certificate watcher to manager")
			os.Exit(1)
		}
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("starting manager")
	if err := mgr.Start(managerCtx); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}
