/*
Copyright 2026.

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

package controller

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/agent"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
)

func TestSharedDaemonSetKeepsStorageAttachments(t *testing.T) {
	filesystem, block := api.SharedStorageVolumeModeFilesystem, api.SharedStorageVolumeModeBlock
	for name, mode := range map[string]*api.SharedStorageVolumeModeType{"default filesystem": nil, "filesystem": &filesystem, "block": &block} {
		t.Run(name, func(t *testing.T) {
			config := watcherConfig()
			config.Spec.SharedStorageVolumeMode = mode
			config.Spec.WatchdogPath = "/custom/dev/watchdog4"
			config.Spec.IOTimeout = &metav1.Duration{Duration: 45 * time.Second}
			daemon := (&StorageBasedRemediationConfigReconciler{Gate: testBoundaryGate(t, "sbr-operator-system", nil, StorageBasedRemediationConfigFinalizerName)}).buildDaemonSet(config, "example.test/sbr:shared")
			container := daemon.Spec.Template.Spec.Containers[0]
			volumes := map[string]corev1.Volume{}
			for _, volume := range daemon.Spec.Template.Spec.Volumes {
				volumes[volume.Name] = volume
			}
			shared := volumes["shared-storage"]
			if shared.PersistentVolumeClaim == nil || shared.PersistentVolumeClaim.ClaimName != "config-shared-storage" {
				t.Errorf("shared storage volume = %+v", shared)
			}
			for _, name := range []string{"host-state", "host-systemd", "host-usr-local", "host-etc-kubernetes", blockpernode.ProbeVolume} {
				if _, exists := volumes[name]; exists {
					t.Errorf("shared agent received per-node volume %q", name)
				}
			}
			if !slices.Contains(container.Args, "--io-timeout=2s") || slices.Contains(container.Args, "--block-per-node=true") {
				t.Errorf("shared agent arguments = %v", container.Args)
			}
			if !daemon.Spec.Template.Spec.HostPID || container.ReadinessProbe == nil {
				t.Error("shared agent lost watchdog process settings")
			}
			if mode != nil && *mode == block {
				if !reflect.DeepEqual(container.VolumeDevices, []corev1.VolumeDevice{{Name: "shared-storage", DevicePath: agent.SharedStorageBlockDevicePath}}) ||
					!slices.Contains(container.VolumeMounts, corev1.VolumeMount{Name: "host-dev", MountPath: BlockModeHostDevMountPath}) {
					t.Errorf("shared Block attachments = %+v, mounts = %+v", container.VolumeDevices, container.VolumeMounts)
				}
				host := volumes["host-dev"].HostPath
				if host == nil || host.Path != "/custom/dev" {
					t.Errorf("shared Block watchdog directory = %+v", host)
				}
				for _, mount := range container.VolumeMounts {
					if mount.Name == "shared-storage" || mount.MountPath == "/dev" {
						t.Errorf("shared Block received incompatible mount %+v", mount)
					}
				}
			} else if len(container.VolumeDevices) != 0 ||
				!slices.Contains(container.VolumeMounts, corev1.VolumeMount{Name: "dev", MountPath: "/dev"}) ||
				!slices.Contains(container.VolumeMounts, corev1.VolumeMount{Name: "shared-storage", MountPath: agent.SharedStorageSBRDeviceDirectory}) {
				t.Errorf("shared Filesystem attachments = %+v, mounts = %+v", container.VolumeDevices, container.VolumeMounts)
			}
		})
	}
}

func blockPerNodeDaemonSetConfig() *api.StorageBasedRemediationConfig {
	mode := api.SharedStorageVolumeModeBlockPerNode
	failures := int32(9)
	ioTimeout := metav1.Duration{Duration: 20 * time.Second}
	return &api.StorageBasedRemediationConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "bpn", Namespace: "ns", UID: "config-uid"},
		Spec: api.StorageBasedRemediationConfigSpec{
			SharedStorageClass:      "probe-sc",
			SharedStorageVolumeMode: &mode,
			IOTimeout:               &ioTimeout,
			MaxConsecutiveFailures:  &failures,
		},
	}
}

func findVolume(ds *appsv1.DaemonSet, name string) *corev1.Volume {
	for i := range ds.Spec.Template.Spec.Volumes {
		if ds.Spec.Template.Spec.Volumes[i].Name == name {
			return &ds.Spec.Template.Spec.Volumes[i]
		}
	}
	return nil
}

func findMount(ds *appsv1.DaemonSet, name string) *corev1.VolumeMount {
	for i := range ds.Spec.Template.Spec.Containers[0].VolumeMounts {
		if ds.Spec.Template.Spec.Containers[0].VolumeMounts[i].Name == name {
			return &ds.Spec.Template.Spec.Containers[0].VolumeMounts[i]
		}
	}
	return nil
}

func findToleration(ds *appsv1.DaemonSet, key string) *corev1.Toleration {
	for i := range ds.Spec.Template.Spec.Tolerations {
		if ds.Spec.Template.Spec.Tolerations[i].Key == key {
			return &ds.Spec.Template.Spec.Tolerations[i]
		}
	}
	return nil
}

func envValue(ds *appsv1.DaemonSet, name string) string {
	for _, env := range ds.Spec.Template.Spec.Containers[0].Env {
		if env.Name == name {
			return env.Value
		}
	}
	return ""
}

func TestBlockPerNodeDaemonSetManifest(t *testing.T) {
	r := &StorageBasedRemediationConfigReconciler{Gate: testBoundaryGate(t, "sbr-operator-system", nil, StorageBasedRemediationConfigFinalizerName)}
	config := blockPerNodeDaemonSetConfig()
	ds := r.buildDaemonSet(config, "agent:test")

	if ds.Name != "sbr-agent-bpn" {
		t.Fatalf("DaemonSet name = %q", ds.Name)
	}
	if got := ds.Labels[blockpernode.ConfigurationUIDLabel]; got != "config-uid" {
		t.Fatalf("DaemonSet configuration UID label = %q", got)
	}
	if got := ds.Spec.Template.Labels[blockpernode.ConfigurationUIDLabel]; got != "config-uid" {
		t.Fatalf("Pod template configuration UID label = %q", got)
	}

	if ds.Spec.UpdateStrategy.Type != appsv1.RollingUpdateDaemonSetStrategyType {
		t.Fatalf("update strategy = %q", ds.Spec.UpdateStrategy.Type)
	}
	if ds.Spec.UpdateStrategy.RollingUpdate == nil ||
		ds.Spec.UpdateStrategy.RollingUpdate.MaxSurge == nil ||
		ds.Spec.UpdateStrategy.RollingUpdate.MaxSurge.IntVal != 0 ||
		ds.Spec.UpdateStrategy.RollingUpdate.MaxUnavailable == nil ||
		ds.Spec.UpdateStrategy.RollingUpdate.MaxUnavailable.IntVal != 1 {
		t.Fatalf("rolling update = %+v", ds.Spec.UpdateStrategy.RollingUpdate)
	}

	if len(ds.Spec.Template.Spec.Tolerations) != 6 {
		t.Fatalf("expected the five shipped tolerations plus OutOfService, got %d",
			len(ds.Spec.Template.Spec.Tolerations))
	}
	oos := findToleration(ds, corev1.TaintNodeOutOfService)
	if oos == nil || oos.Operator != corev1.TolerationOpExists || oos.Effect != corev1.TaintEffectNoExecute {
		t.Fatalf("OutOfService toleration = %+v", oos)
	}
	if oos.TolerationSeconds != nil {
		t.Fatalf("OutOfService toleration must not set tolerationSeconds")
	}

	if v := findVolume(ds, "shared-storage"); v != nil {
		t.Fatalf("BlockPerNode must not create the shared-storage volume")
	}
	probe := findVolume(ds, blockpernode.ProbeVolume)
	if probe == nil || probe.Ephemeral == nil || probe.Ephemeral.VolumeClaimTemplate == nil {
		t.Fatalf("storage-probe ephemeral volume missing: %+v", probe)
	}
	spec := probe.Ephemeral.VolumeClaimTemplate.Spec
	if len(spec.AccessModes) != 1 || spec.AccessModes[0] != corev1.ReadWriteMany {
		t.Fatalf("probe access modes = %v", spec.AccessModes)
	}
	if spec.VolumeMode == nil || *spec.VolumeMode != corev1.PersistentVolumeBlock {
		t.Fatalf("probe volume mode = %v", spec.VolumeMode)
	}
	if spec.StorageClassName == nil || *spec.StorageClassName != "probe-sc" {
		t.Fatalf("probe storage class = %v", spec.StorageClassName)
	}
	if got := spec.Resources.Requests[corev1.ResourceStorage]; got.String() != blockPerNodeProbeRequestSize {
		t.Fatalf("probe request = %q, want %q", got.String(), blockPerNodeProbeRequestSize)
	}

	devices := ds.Spec.Template.Spec.Containers[0].VolumeDevices
	if len(devices) != 1 || devices[0].Name != blockpernode.ProbeVolume ||
		devices[0].DevicePath != blockpernode.ProbeDevice {
		t.Fatalf("volume devices = %+v", devices)
	}
	if m := findMount(ds, "shared-storage"); m != nil {
		t.Fatalf("BlockPerNode must not mount shared storage: %+v", m)
	}
	if m := findMount(ds, "dev"); m != nil {
		t.Fatalf("host /dev must not be mounted over /dev in BlockPerNode: %+v", m)
	}
	if m := findMount(ds, "host-dev"); m == nil || m.MountPath != BlockModeHostDevMountPath {
		t.Fatalf("host-dev mount = %+v", m)
	}
	if m := findMount(ds, "host-state"); m == nil || m.MountPath != bootunit.HostStateRoot {
		t.Fatalf("host-state mount = %+v", m)
	}

	wantWatchdog := BlockModeHostDevMountPath + "/watchdog"
	if got := getEffectiveWatchdogPath(config); got != wantWatchdog {
		t.Fatalf("watchdog path = %q, want %q", got, wantWatchdog)
	}
	readiness := strings.Join(ds.Spec.Template.Spec.Containers[0].ReadinessProbe.Exec.Command, " ")
	if !strings.Contains(readiness, "test -c "+wantWatchdog) {
		t.Fatalf("readiness probe %q does not use %q", readiness, wantWatchdog)
	}
}

func TestBlockPerNodeAgentArgsAndEnv(t *testing.T) {
	r := &StorageBasedRemediationConfigReconciler{Gate: testBoundaryGate(t, "sbr-operator-system", nil, StorageBasedRemediationConfigFinalizerName)}
	config := blockPerNodeDaemonSetConfig()
	ds := r.buildDaemonSet(config, "agent:test")
	container := ds.Spec.Template.Spec.Containers[0]

	want := map[string]bool{
		fmt.Sprintf("--%s=true", agent.FlagBlockPerNode):                      false,
		fmt.Sprintf("--%s=%s", agent.FlagSBRDevice, blockpernode.ProbeDevice): false,
		fmt.Sprintf("--%s=false", agent.FlagSBRFileLocking):                   false,
		"--io-timeout=20s": false,
	}
	for _, arg := range container.Args {
		if strings.Contains(arg, agent.FlagWatchdogTestOnly) {
			t.Fatalf("production DaemonSet must not set %s: %q", agent.FlagWatchdogTestOnly, arg)
		}
		if _, ok := want[arg]; ok {
			want[arg] = true
		}
		if strings.Contains(arg, config.Spec.GetSharedStorageMountPath()+"/") {
			t.Fatalf("BlockPerNode args must not use the shared filesystem path: %q", arg)
		}
	}
	for arg, found := range want {
		if !found {
			t.Fatalf("missing arg %q in %v", arg, container.Args)
		}
	}

	if got := envValue(ds, blockpernode.ProbeIntervalEnv); got != config.Spec.GetSBRUpdateInterval().String() {
		t.Fatalf("%s = %q", blockpernode.ProbeIntervalEnv, got)
	}
	if got := envValue(ds, blockpernode.IOTimeoutEnv); got != "20s" {
		t.Fatalf("%s = %q", blockpernode.IOTimeoutEnv, got)
	}
	if got := envValue(ds, blockpernode.FailuresEnv); got != "9" {
		t.Fatalf("%s = %q", blockpernode.FailuresEnv, got)
	}
}

func TestOtherModesUnchangedByBlockPerNodeDaemonSet(t *testing.T) {
	modeTests := []struct {
		name string
		mode api.SharedStorageVolumeModeType
	}{
		{"filesystem", api.SharedStorageVolumeModeFilesystem},
		{"shared-block", api.SharedStorageVolumeModeBlock},
	}
	for _, tc := range modeTests {
		t.Run(tc.name, func(t *testing.T) {
			mode := tc.mode
			config := &api.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: "ns", UID: "config-uid"},
				Spec: api.StorageBasedRemediationConfigSpec{
					SharedStorageClass:      "shared-sc",
					SharedStorageVolumeMode: &mode,
				},
			}
			r := &StorageBasedRemediationConfigReconciler{Gate: testBoundaryGate(t, "sbr-operator-system", nil, StorageBasedRemediationConfigFinalizerName)}
			ds := r.buildDaemonSet(config, "agent:test")

			if _, ok := ds.Labels[blockpernode.ConfigurationUIDLabel]; ok {
				t.Fatalf("%s must not carry the BlockPerNode configuration UID label", tc.name)
			}
			if ds.Spec.UpdateStrategy.Type != "" || ds.Spec.UpdateStrategy.RollingUpdate != nil {
				t.Fatalf("%s update strategy changed: %+v", tc.name, ds.Spec.UpdateStrategy)
			}
			if tol := findToleration(ds, corev1.TaintNodeOutOfService); tol != nil {
				t.Fatalf("%s gained an OutOfService toleration: %+v", tc.name, tol)
			}
			if v := findVolume(ds, blockpernode.ProbeVolume); v != nil {
				t.Fatalf("%s gained a storage-probe volume", tc.name)
			}
			if devices := ds.Spec.Template.Spec.Containers[0].VolumeDevices; len(devices) != 0 &&
				tc.mode == api.SharedStorageVolumeModeFilesystem {
				t.Fatalf("%s gained volume devices: %+v", tc.name, devices)
			}
			if v := findVolume(ds, "shared-storage"); v == nil {
				t.Fatalf("%s lost the shared-storage volume", tc.name)
			}
			if tc.mode == api.SharedStorageVolumeModeBlock {
				if m := findMount(ds, "host-dev"); m == nil || m.MountPath != BlockModeHostDevMountPath {
					t.Fatalf("shared Block lost the host-dev side mount: %+v", m)
				}
				if devices := ds.Spec.Template.Spec.Containers[0].VolumeDevices; len(devices) != 1 ||
					devices[0].DevicePath != agent.SharedStorageBlockDevicePath {
					t.Fatalf("shared Block devices = %+v", devices)
				}
			} else {
				if m := findMount(ds, "dev"); m == nil || m.MountPath != "/dev" {
					t.Fatalf("filesystem mode lost the /dev mount: %+v", m)
				}
			}
			for _, env := range []string{blockpernode.ProbeIntervalEnv, blockpernode.IOTimeoutEnv, blockpernode.FailuresEnv} {
				if got := envValue(ds, env); got != "" {
					t.Fatalf("%s gained %s=%q", tc.name, env, got)
				}
			}
			ioArg := "--io-timeout=" + agent.IoTimeout.String()
			found := false
			for _, arg := range ds.Spec.Template.Spec.Containers[0].Args {
				if arg == ioArg {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s lost its historical %s arg", tc.name, ioArg)
			}
		})
	}
}

func TestBlockPerNodeProbeSizeIsNamed(t *testing.T) {
	if blockPerNodeProbeRequestSize != "10Mi" {
		t.Fatalf("probe request size = %q", blockPerNodeProbeRequestSize)
	}
	if _, err := resource.ParseQuantity(blockPerNodeProbeRequestSize); err != nil {
		t.Fatalf("probe request size is not a quantity: %v", err)
	}
}

func TestBlockPerNodeDetectOnlyDoesNotArmWatchdog(t *testing.T) {
	r := &StorageBasedRemediationConfigReconciler{Gate: testBoundaryGate(t, "sbr-operator-system", nil, StorageBasedRemediationConfigFinalizerName)}
	config := blockPerNodeDaemonSetConfig()
	detectOnly := api.DetectOnlyModeEnabled
	config.Spec.DetectOnlyMode = &detectOnly

	ds := r.buildDaemonSet(config, "agent:test")
	readiness := strings.Join(ds.Spec.Template.Spec.Containers[0].ReadinessProbe.Exec.Command, " ")
	if !strings.Contains(readiness, "test -f "+agent.PreflightSentinelPath) {
		t.Fatalf("detect-only readiness lost the sentinel check: %q", readiness)
	}
	if strings.Contains(readiness, "test -c") {
		t.Fatalf("detect-only readiness must not arm the watchdog: %q", readiness)
	}
	if m := findMount(ds, "host-systemd"); m != nil {
		t.Fatalf("boot-unit host mount present while boot unit is disabled: %+v", m)
	}
}
