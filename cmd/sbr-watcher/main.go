package main

import (
	"encoding/json"
	"fmt"
	"os"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/utils"
	"github.com/medik8s/storage-based-remediation/v5/internal/watcher"
)

// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=nodes/status,verbs=patch

func run() error {
	if _, err := utils.NewBoundaryTrustFromEnv(); err != nil {
		return fmt.Errorf("deployment trust: %w", err)
	}
	var assignment blockpernode.WatcherTargets
	if err := json.Unmarshal([]byte(os.Getenv(blockpernode.TargetsEnv)), &assignment); err != nil {
		return err
	}
	podUID := types.UID(os.Getenv(blockpernode.PodUIDEnv))
	if podUID == "" {
		return fmt.Errorf("%s is missing", blockpernode.PodUIDEnv)
	}
	host := os.Getenv(blockpernode.NodeNameEnv)
	if host == "" {
		return fmt.Errorf("%s is missing", blockpernode.NodeNameEnv)
	}
	if err := assignment.Validate(host); err != nil {
		return err
	}
	config, err := ctrl.GetConfig()
	if err != nil {
		return err
	}
	kube, err := kubernetes.NewForConfig(config)
	if err != nil {
		return err
	}
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		return err
	}
	c, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		return err
	}
	ctx := ctrl.SetupSignalHandler()
	nodes := watcher.NewNodeState()
	go nodes.Synchronize(ctx, kube)
	r := watcher.Runtime{
		PodKey:     client.ObjectKey{Namespace: os.Getenv(blockpernode.PodNamespaceEnv), Name: os.Getenv(blockpernode.PodNameEnv)},
		PodUID:     podUID,
		Assignment: assignment,
		Nodes:      nodes,
		Client:     c,
		Log:        ctrl.Log.WithName("watcher"),
	}
	r.Run(ctx)
	<-ctx.Done()
	return nil
}

func main() {
	ctrl.SetLogger(zap.New(zap.WriteTo(os.Stdout)))
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
