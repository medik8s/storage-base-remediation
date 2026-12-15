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
	"time"

	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	_ "k8s.io/client-go/plugin/pkg/client/auth"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	configv1 "github.com/openshift/api/config/v1"
	openshifttls "github.com/openshift/controller-runtime-common/pkg/tls"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
	"github.com/medik8s/storage-based-remediation/v5/internal/version"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(storagev1.AddToScheme(scheme))
	utilruntime.Must(configv1.Install(scheme))

	utilruntime.Must(medik8sv1alpha1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

// +kubebuilder:rbac:groups=config.openshift.io,resources=apiservers,verbs=get;list;watch

// nolint:gocyclo
func main() {
	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var enableWebhooks bool
	var tlsOpts []func(*tls.Config)

	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	// Leader election is ENABLED BY DEFAULT for SBR operator since fencing operations
	// must be performed by exactly one instance to avoid conflicts and ensure safety
	flag.BoolVar(&enableLeaderElection, "leader-elect", true,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager. "+
			"CRITICAL for SBR fencing operations - disabling this can cause data corruption or split-brain scenarios!")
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
	flag.BoolVar(&enableWebhooks, "enable-webhooks", true,
		"If set, admission webhooks will be enabled for StorageBasedRemediationConfig validation")
	opts := zap.Options{
		Development: true,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	// Log build information at startup
	setupLog.Info("SBR Operator starting", "buildInfo", version.GetFormattedBuildInfo())

	/*
	 * LEADER ELECTION IS CRITICAL FOR SBR FENCING OPERATIONS
	 *
	 * The SBR (Storage-Based Remediation) operator performs fencing operations by writing
	 * fence messages to shared storage devices. These operations are inherently
	 * destructive and must be performed by exactly one operator instance to prevent:
	 *
	 * 1. Race conditions: Multiple operators writing fence messages simultaneously
	 * 2. Split-brain scenarios: Conflicting fencing decisions
	 * 3. Data corruption: Overlapping writes to SBR device slots
	 * 4. Operational chaos: Multiple agents attempting to fence the same node
	 *
	 * Leader election ensures that only the elected leader can:
	 * - Write fence messages to the shared SBR storage device
	 * - Make fencing decisions for unhealthy nodes
	 * - Coordinate with SBR agents across the cluster
	 *
	 * When leadership changes, the old leader immediately stops all fencing
	 * operations, and the new leader takes over responsibility for cluster health.
	 */

	// Log leadership configuration prominently
	if enableLeaderElection {
		setupLog.Info("Leader election ENABLED - this operator instance will participate in " +
			"leader election for SBR fencing operations")
	} else {
		setupLog.Error(nil, "WARNING: Leader election DISABLED - this is unsafe for production "+
			"SBR deployments and may cause data corruption!")
	}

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

	// Create k8s client to fetch TLS profile from API server
	cfg := ctrl.GetConfigOrDie()
	setupClient, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		setupLog.Error(err, "unable to create setup client")
		os.Exit(1)
	}

	// Fetch the TLS profile from the APIServer resource
	isOpenShift := true
	fetchCtx, fetchCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer fetchCancel()
	tlsProfile, err := openshifttls.FetchAPIServerTLSProfile(fetchCtx, setupClient)
	if err != nil {
		if meta.IsNoMatchError(err) || apierrors.IsNotFound(err) {
			setupLog.Info("Not on OpenShift, using default TLS settings")
			isOpenShift = false
		} else {
			setupLog.Error(err, "failed to fetch TLS profile")
			os.Exit(1)
		}
	}

	// Create the TLS configuration function for the server endpoints
	if isOpenShift {
		tlsConfig, unsupported := openshifttls.NewTLSConfigFromProfile(tlsProfile)
		if len(unsupported) > 0 {
			setupLog.Info("Unsupported TLS ciphers ignored", "ciphers", unsupported)
		}
		tlsOpts = append(tlsOpts, tlsConfig)
	}

	// Create watchers for metrics and webhooks certificates
	var metricsCertWatcher, webhookCertWatcher *certwatcher.CertWatcher

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts
	var webhookServer webhook.Server

	if enableWebhooks {
		if len(webhookCertPath) > 0 {
			setupLog.Info(
				"Initializing webhook certificate watcher using provided certificates",
				"webhook-cert-path", webhookCertPath,
				"webhook-cert-name", webhookCertName,
				"webhook-cert-key", webhookCertKey)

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

		webhookServer = webhook.NewServer(webhook.Options{
			TLSOpts: webhookTLSOpts,
		})
		setupLog.Info("Webhook server enabled")
	} else {
		setupLog.Info("Webhook server disabled")
	}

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

	mgrCtx, mgrCtxCancel := context.WithCancel(ctrl.SetupSignalHandler())
	defer mgrCtxCancel()

	managerOptions := ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "sbr-operator-leader-election",
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// For SBR operator, we enable this to ensure fast failover between operator instances
		// when performing critical fencing operations.
		LeaderElectionReleaseOnCancel: true,
	}
	controller.ConfigureOperatorCache(&managerOptions)
	mgr, err := ctrl.NewManager(cfg, managerOptions)
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	// Create controllers with EventRecorder
	// Note: SBR fencing is now handled by agents directly via integrated SBRRemediationReconciler

	// Set up leadership tracking
	if enableLeaderElection {
		setupLog.Info("Leader election ENABLED - SBR config controller will be performed by the elected leader")
	} else {
		setupLog.Info("Leader election DISABLED - this instance will handle SBR config controller")
	}

	configGate, err := setupBoundary(mgr)
	if err != nil {
		setupLog.Error(err, "unable to configure namespace boundary")
		os.Exit(1)
	}
	runBoundaryPreflight(mgr, configGate.Trust())

	if err := (&controller.StorageBasedRemediationConfigReconciler{
		Gate:     configGate,
		Client:   mgr.GetClient(),
		Scheme:   mgr.GetScheme(),
		Recorder: mgr.GetEventRecorderFor("sbr-config-controller"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "StorageBasedRemediationConfig")
		os.Exit(1)
	}

	// Note: SBRRemediationReconciler is now run as part of the SBR agent, not the main operator

	// Set up admission webhooks (only if enabled)
	if enableWebhooks {
		sbrConfigValidator := &medik8sv1alpha1.StorageBasedRemediationConfigValidator{}
		if err := sbrConfigValidator.SetupWithManager(mgr, configGate.Trust()); err != nil {
			setupLog.Error(err, "unable to create webhook", "webhook", "StorageBasedRemediationConfig")
			os.Exit(1)
		}
		if err := (&medik8sv1alpha1.StorageBasedRemediationValidator{}).SetupWithManager(mgr, configGate.Trust()); err != nil {
			setupLog.Error(err, "unable to create webhook", "webhook", "StorageBasedRemediation")
			os.Exit(1)
		}
		setupLog.Info("Admission webhooks enabled for StorageBasedRemediationConfig validation")
	} else {
		setupLog.Info("Admission webhooks disabled - validation will be skipped")
	}

	// Set up the TLS security profile watcher controller.
	// This will trigger a graceful shutdown when the TLS profile changes
	if isOpenShift {
		watcher := &openshifttls.SecurityProfileWatcher{
			Client:                mgr.GetClient(),
			InitialTLSProfileSpec: tlsProfile,
			OnProfileChange: func(_ context.Context, _, _ configv1.TLSProfileSpec) {
				setupLog.Info("TLS profile changed, restarting")
				mgrCtxCancel()
			},
		}
		if err := watcher.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to set up TLS profile watcher")
			os.Exit(1)
		}
	}

	// +kubebuilder:scaffold:builder

	if metricsCertWatcher != nil {
		setupLog.Info("Adding metrics certificate watcher to manager")
		if err := mgr.Add(metricsCertWatcher); err != nil {
			setupLog.Error(err, "unable to add metrics certificate watcher to manager")
			os.Exit(1)
		}
	}

	if enableWebhooks && webhookCertWatcher != nil {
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
	if err := mgr.Start(mgrCtx); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}
