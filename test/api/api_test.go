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

package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/medik8s/common/pkg/boundary"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/yaml"

	sbr "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

const (
	testStorageClass    = "test-sc"
	ioTimeoutField      = "ioTimeout"
	outageGraceField    = "totalOutageGracePeriod"
	recoveryPeriodField = "autonomousRebootRecoveryPeriod"
	peerCordonField     = "peerCordonDelay"
	peerOOSField        = "peerOOSDelay"
	storageClassField   = "sharedStorageClass"
	volumeModeField     = "sharedStorageVolumeMode"
	blockMode           = string(sbr.SharedStorageVolumeModeBlock)
	filesystemMode      = string(sbr.SharedStorageVolumeModeFilesystem)
	blockPerNodeMode    = string(sbr.SharedStorageVolumeModeBlockPerNode)
	unknownValue        = "Unknown"
)

func TestBundleSchemas(t *testing.T) {
	for _, resource := range []string{"storagebasedremediationconfigs", "storagebasedremediations"} {
		filename := "storage-based-remediation.medik8s.io_" + resource + ".yaml"
		var schemas [2][]apiextensionsv1.CustomResourceDefinitionVersion
		for i, dir := range []string{"config/crd/bases", "bundle/manifests"} {
			data, err := os.ReadFile(filepath.Join("../..", dir, filename))
			if err != nil {
				t.Fatal(err)
			}
			var crd apiextensionsv1.CustomResourceDefinition
			if err := yaml.Unmarshal(data, &crd); err != nil {
				t.Fatal(err)
			}
			schemas[i] = crd.Spec.Versions
		}
		if len(schemas[0]) == 0 || len(schemas[0]) != len(schemas[1]) {
			t.Fatalf("%s has inconsistent versions", resource)
		}
		for i, version := range schemas[0] {
			if version.Schema == nil || !reflect.DeepEqual(version.Schema, schemas[1][i].Schema) {
				t.Errorf("%s %s has a stale bundle schema", resource, version.Name)
			}
		}
	}
}

func TestAPI(t *testing.T) {
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("../..", "config/crd/bases")},
		ErrorIfCRDPathMissing: true,
		WebhookInstallOptions: envtest.WebhookInstallOptions{
			Paths: []string{filepath.Join("../..", "config/webhook/manifests.yaml")},
		},
	}
	config, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest (KUBEBUILDER_ASSETS must contain the required binaries): %v", err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stop envtest: %v", err)
		}
	})
	scheme := runtime.NewScheme()
	if err := sbr.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	opts := env.WebhookInstallOptions
	mgr, err := ctrl.NewManager(config, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		WebhookServer: webhook.NewServer(webhook.Options{
			Host: opts.LocalServingHost, Port: opts.LocalServingPort, CertDir: opts.LocalServingCertDir,
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	validator := &sbr.StorageBasedRemediationConfigValidator{}
	trust, err := boundary.NewTrust(metav1.NamespaceDefault)
	if err != nil {
		t.Fatal(err)
	}
	if err := validator.SetupWithManager(mgr, trust); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("webhook manager: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("webhook manager did not stop")
		}
	})
	check := mgr.GetWebhookServer().StartedChecker()
	if err := wait.PollUntilContextTimeout(ctx, 10*time.Millisecond, 10*time.Second, true,
		func(context.Context) (bool, error) { return check(&http.Request{}) == nil, nil }); err != nil {
		t.Fatalf("webhook did not start: %v", err)
	}
	kubeClient, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("config schema", func(t *testing.T) { testConfigSchema(t, kubeClient) })
	t.Run("config webhook", func(t *testing.T) { testConfigWebhook(t, kubeClient) })
	t.Run("status identities", func(t *testing.T) { testStatusIdentities(t, kubeClient) })
	t.Run("OOS confirmation", func(t *testing.T) { testOOSConfirmation(t, kubeClient) })
	t.Run("status conditions", func(t *testing.T) { testStatusConditions(t, kubeClient) })
	t.Run("obsolete fields", func(t *testing.T) { testObsoleteFields(t, kubeClient) })
}

func newConfig() *sbr.StorageBasedRemediationConfig {
	return &sbr.StorageBasedRemediationConfig{ObjectMeta: metav1.ObjectMeta{
		GenerateName: "api-", Namespace: metav1.NamespaceDefault,
	}}
}

func createConfig(t *testing.T, c client.Client, obj *sbr.StorageBasedRemediationConfig) {
	t.Helper()
	if err := c.Create(t.Context(), obj); err != nil {
		t.Fatal(err)
	}
}

func testConfigSchema(t *testing.T, c client.Client) {
	for _, mode := range []string{"", filesystemMode, blockMode, blockPerNodeMode} {
		t.Run("mode "+mode, func(t *testing.T) {
			obj := newConfig()
			if mode != "" {
				value := sbr.SharedStorageVolumeModeType(mode)
				obj.Spec.SharedStorageVolumeMode = &value
			}
			if mode == blockMode || mode == blockPerNodeMode {
				obj.Spec.SharedStorageClass = testStorageClass
			}
			createConfig(t, c, obj)
			stored := &sbr.StorageBasedRemediationConfig{}
			if err := c.Get(t.Context(), client.ObjectKeyFromObject(obj), stored); err != nil {
				t.Fatal(err)
			}
			if stored.Spec.IOTimeout != nil || stored.Spec.TotalOutageGracePeriod != nil ||
				stored.Spec.AutonomousRebootRecoveryPeriod != nil || stored.Spec.PeerCordonDelay != nil ||
				stored.Spec.PeerOOSDelay != nil || stored.Spec.BootUnitEnabled != nil || stored.Spec.BootUnitTimeout != nil ||
				stored.Spec.WatcherGroupSize != nil || stored.Spec.WatcherGroupLabels != nil ||
				(mode == "" && stored.Spec.SharedStorageVolumeMode != nil) {
				t.Fatal("the API server persisted effective defaults")
			}
		})
	}
	for _, tc := range []struct {
		name, field string
		spec        map[string]interface{}
	}{
		{"unknown mode", volumeModeField, map[string]interface{}{volumeModeField: unknownValue}},
		{"empty mode", volumeModeField, map[string]interface{}{volumeModeField: ""}},
		{"Block without class", storageClassField, map[string]interface{}{volumeModeField: blockMode}},
		{
			"BlockPerNode without class", storageClassField,
			map[string]interface{}{volumeModeField: blockPerNodeMode},
		},
		{
			"BlockPerNode empty class", storageClassField,
			map[string]interface{}{volumeModeField: blockPerNodeMode, storageClassField: ""},
		},
	} {
		t.Run(tc.name, func(t *testing.T) { rejectConfigSchema(t, c, tc.spec, tc.field) })
	}
	testDurationSchema(t, c)
	testBootAndWatcherSchema(t, c)
}

func rejectConfigSchema(t *testing.T, c client.Client, spec map[string]interface{}, field string) {
	t.Helper()
	obj := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": sbr.GroupVersion.String(), "kind": "StorageBasedRemediationConfig",
		"metadata": map[string]interface{}{"generateName": "invalid-", "namespace": metav1.NamespaceDefault}, "spec": spec,
	}}
	err := c.Create(t.Context(), obj)
	if !apierrors.IsInvalid(err) || !strings.Contains(err.Error(), field) {
		t.Fatalf("expected schema error for %s, got %v", field, err)
	}
}

func testDurationSchema(t *testing.T, c client.Client) {
	for _, field := range []string{ioTimeoutField, outageGraceField, recoveryPeriodField, peerCordonField, peerOOSField, "bootUnitTimeout"} {
		for _, value := range []string{
			"-1ns", "0s", "1ns", "999999999ns", "1s", "15s", "10m", "600000000001ns", "1h", "3600000000001ns", "24h", "invalid",
		} {
			t.Run(field+"/"+value, func(t *testing.T) {
				duration, parseErr := time.ParseDuration(value)
				valid := parseErr == nil
				switch field {
				case ioTimeoutField:
					valid = valid && duration >= time.Second && duration <= 10*time.Minute
				case outageGraceField:
					valid = valid && duration >= 0 && duration <= time.Hour
				case recoveryPeriodField, peerCordonField, peerOOSField, "bootUnitTimeout":
					valid = valid && duration > 0
				}
				if !valid {
					rejectConfigSchema(t, c, map[string]interface{}{
						volumeModeField: blockPerNodeMode, storageClassField: testStorageClass, field: value,
					}, field)
					return
				}
				obj := newConfig()
				mode := sbr.SharedStorageVolumeModeBlockPerNode
				obj.Spec.SharedStorageVolumeMode, obj.Spec.SharedStorageClass = &mode, testStorageClass
				if err := json.Unmarshal([]byte(fmt.Sprintf(`{"%s":%q}`, field, value)), &obj.Spec); err != nil {
					t.Fatal(err)
				}
				createConfig(t, c, obj)
				stored := &unstructured.Unstructured{}
				stored.SetGroupVersionKind(sbr.GroupVersion.WithKind("StorageBasedRemediationConfig"))
				if err := c.Get(t.Context(), client.ObjectKeyFromObject(obj), stored); err != nil {
					t.Fatal(err)
				}
				actual, found, err := unstructured.NestedString(stored.Object, "spec", field)
				if err != nil || !found || actual != duration.String() {
					t.Fatalf("stored duration = %q, found %v, error %v", actual, found, err)
				}
			})
		}
		if field == ioTimeoutField {
			continue
		}
		for _, mode := range []string{"", filesystemMode, blockMode} {
			spec := map[string]interface{}{storageClassField: testStorageClass, field: "1m"}
			if mode != "" {
				spec[volumeModeField] = mode
			}
			rejectConfigSchema(t, c, spec, field)
		}
	}
}

func testBootAndWatcherSchema(t *testing.T, c client.Client) {
	for _, tc := range []struct {
		field string
		value interface{}
	}{
		{"bootUnitEnabled", false},
		{"bootUnitTimeout", "1m"},
		{"watcherGroupSize", int64(1)},
		{"watcherGroupLabels", []interface{}{}},
	} {
		for _, mode := range []string{"", filesystemMode, blockMode} {
			spec := map[string]interface{}{storageClassField: testStorageClass, tc.field: tc.value}
			if mode != "" {
				spec[volumeModeField] = mode
			}
			rejectConfigSchema(t, c, spec, tc.field)
		}
	}
	for _, tc := range []struct {
		name, field string
		values      map[string]interface{}
	}{
		{"enabled without timeout", "bootUnitTimeout", map[string]interface{}{"bootUnitEnabled": true}},
		{"zero group", "watcherGroupSize", map[string]interface{}{"watcherGroupSize": int64(0)}},
		{"negative group", "watcherGroupSize", map[string]interface{}{"watcherGroupSize": int64(-1)}},
		{"duplicate labels", "watcherGroupLabels", map[string]interface{}{"watcherGroupLabels": []interface{}{"example.com/rack", "example.com/rack"}}},
		{"invalid label", "watcherGroupLabels", map[string]interface{}{"watcherGroupLabels": []interface{}{"invalid key"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.values[volumeModeField], tc.values[storageClassField] = blockPerNodeMode, testStorageClass
			rejectConfigSchema(t, c, tc.values, tc.field)
		})
	}
	for _, enabled := range []bool{false, true} {
		obj := newConfig()
		mode := sbr.SharedStorageVolumeModeBlockPerNode
		obj.Spec = sbr.StorageBasedRemediationConfigSpec{
			SharedStorageVolumeMode: &mode, SharedStorageClass: testStorageClass,
			BootUnitEnabled: &enabled, BootUnitTimeout: &metav1.Duration{Duration: time.Minute},
		}
		createConfig(t, c, obj)
	}
	for _, labels := range []interface{}{[]interface{}{}, []interface{}{"example.com/rack", "hostname"}} {
		obj := &unstructured.Unstructured{Object: map[string]interface{}{
			"apiVersion": sbr.GroupVersion.String(), "kind": "StorageBasedRemediationConfig",
			"metadata": map[string]interface{}{"generateName": "watcher-", "namespace": metav1.NamespaceDefault},
			"spec": map[string]interface{}{
				volumeModeField: blockPerNodeMode, storageClassField: testStorageClass,
				"watcherGroupLabels": labels, "watcherGroupSize": int64(2147483647),
			},
		}}
		if err := c.Create(t.Context(), obj); err != nil {
			t.Fatal(err)
		}
	}
	for _, mode := range []string{filesystemMode, blockPerNodeMode} {
		spec := map[string]interface{}{volumeModeField: mode, storageClassField: testStorageClass}
		fields := []string{ioTimeoutField, outageGraceField, recoveryPeriodField, peerCordonField, peerOOSField,
			"bootUnitEnabled", "bootUnitTimeout", "watcherGroupSize", "watcherGroupLabels"}
		for _, field := range fields {
			spec[field] = nil
		}
		obj := &unstructured.Unstructured{Object: map[string]interface{}{
			"apiVersion": sbr.GroupVersion.String(), "kind": "StorageBasedRemediationConfig",
			"metadata": map[string]interface{}{"generateName": "null-", "namespace": metav1.NamespaceDefault}, "spec": spec,
		}}
		if err := c.Create(t.Context(), obj); err != nil {
			t.Fatal(err)
		}
		if err := c.Get(t.Context(), client.ObjectKeyFromObject(obj), obj); err != nil {
			t.Fatal(err)
		}
		for _, field := range fields {
			if _, found, err := unstructured.NestedFieldNoCopy(obj.Object, "spec", field); err != nil || found {
				t.Errorf("the API server retained or defaulted null spec.%s: %v", field, err)
			}
		}
	}
}

func testConfigWebhook(t *testing.T, c client.Client) {
	for _, mode := range []string{"", filesystemMode, blockMode, blockPerNodeMode} {
		obj := newConfig()
		obj.Spec.SharedStorageClass = testStorageClass
		if mode != "" {
			value := sbr.SharedStorageVolumeModeType(mode)
			obj.Spec.SharedStorageVolumeMode = &value
		}
		createConfig(t, c, obj)
		for _, next := range []sbr.SharedStorageVolumeModeType{
			sbr.SharedStorageVolumeModeFilesystem, sbr.SharedStorageVolumeModeBlock, sbr.SharedStorageVolumeModeBlockPerNode,
		} {
			updated := obj.DeepCopy()
			updated.Spec.SharedStorageVolumeMode = &next
			err := c.Update(t.Context(), updated)
			if next == obj.Spec.GetSharedStorageVolumeMode() {
				if err != nil {
					t.Fatal(err)
				}
				obj = updated
			} else {
				requireWebhookRejection(t, err, volumeModeField)
			}
		}
		obj.Spec.IOTimeout = &metav1.Duration{Duration: 22 * time.Second}
		if err := c.Update(t.Context(), obj); err != nil {
			t.Fatal(err)
		}
		if mode == "" || mode == filesystemMode {
			obj.Spec.SharedStorageVolumeMode = nil
			if err := c.Update(t.Context(), obj); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, field := range []string{outageGraceField, recoveryPeriodField, peerCordonField, peerOOSField} {
		for _, initial := range []string{"", "30s"} {
			obj := newConfig()
			mode := sbr.SharedStorageVolumeModeBlockPerNode
			obj.Spec.SharedStorageVolumeMode, obj.Spec.SharedStorageClass = &mode, testStorageClass
			if initial != "" {
				setConfigDuration(t, obj, field, initial)
			}
			createConfig(t, c, obj)
			equivalent := "30s"
			if initial == "" {
				equivalent = map[string]string{outageGraceField: "60s", recoveryPeriodField: "300s", peerCordonField: "3s", peerOOSField: "60s"}[field]
			}
			setConfigDuration(t, obj, field, equivalent)
			if err := c.Update(t.Context(), obj); err != nil {
				t.Fatal(err)
			}
			if field != peerCordonField && initial == "" {
				equivalent = map[string]string{outageGraceField: "1m", recoveryPeriodField: "5m", peerOOSField: "1m"}[field]
				patch := client.RawPatch(types.MergePatchType, []byte(fmt.Sprintf(`{"spec":{"%s":%q}}`, field, equivalent)))
				if err := c.Patch(t.Context(), obj, patch); err != nil {
					t.Fatal(err)
				}
			}
			changed := obj.DeepCopy()
			setConfigDuration(t, changed, field, "31s")
			requireWebhookRejection(t, c.Update(t.Context(), changed), field)
			patch := client.RawPatch(types.MergePatchType, []byte(fmt.Sprintf(`{"spec":{"%s":null}}`, field)))
			err := c.Patch(t.Context(), obj, patch)
			if initial == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				requireWebhookRejection(t, err, field)
			}
		}
	}
}

func setConfigDuration(t *testing.T, obj *sbr.StorageBasedRemediationConfig, field, value string) {
	t.Helper()
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"%s":%q}`, field, value)), &obj.Spec); err != nil {
		t.Fatal(err)
	}
}

func requireWebhookRejection(t *testing.T, err error, field string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "denied the request") || !strings.Contains(err.Error(), field) {
		t.Fatalf("expected webhook rejection for %s, got %v", field, err)
	}
}

func newRemediation(t *testing.T, c client.Client) *sbr.StorageBasedRemediation {
	t.Helper()
	obj := &sbr.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{
		GenerateName: "api-", Namespace: metav1.NamespaceDefault,
	}}
	if err := c.Create(t.Context(), obj); err != nil {
		t.Fatal(err)
	}
	stored := &sbr.StorageBasedRemediation{}
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(obj), stored); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(stored.Status, sbr.StorageBasedRemediationStatus{}) {
		t.Fatal("legacy remediation status changed")
	}
	return stored
}

func requireStatusRejection(t *testing.T, err error, field string) {
	t.Helper()
	if !apierrors.IsInvalid(err) || !strings.Contains(err.Error(), field) {
		t.Fatalf("expected status schema error for %s, got %v", field, err)
	}
}

func testStatusIdentities(t *testing.T, c client.Client) {
	for _, tc := range []struct {
		field string
		set   func(*sbr.StorageBasedRemediationStatus, string)
	}{
		{"nodeUID", func(s *sbr.StorageBasedRemediationStatus, v string) { s.NodeUID = types.UID(v) }},
		{"configUID", func(s *sbr.StorageBasedRemediationStatus, v string) { s.ConfigUID = types.UID(v) }},
		{"beforeBootID", func(s *sbr.StorageBasedRemediationStatus, v string) { s.BeforeBootID = v }},
	} {
		t.Run(tc.field, func(t *testing.T) {
			obj := newRemediation(t, c)
			patch := client.RawPatch(types.MergePatchType, []byte(fmt.Sprintf(`{"status":{"%s":""}}`, tc.field)))
			requireStatusRejection(t, c.Status().Patch(t.Context(), obj, patch), tc.field)
			tc.set(&obj.Status, "initial")
			if err := c.Status().Update(t.Context(), obj); err != nil {
				t.Fatal(err)
			}
			for _, value := range []string{"changed", ""} {
				changed := obj.DeepCopy()
				tc.set(&changed.Status, value)
				requireStatusRejection(t, c.Status().Update(t.Context(), changed), tc.field)
			}
			for _, path := range []string{"/status/" + tc.field, "/status"} {
				patch := client.RawPatch(types.JSONPatchType, []byte(fmt.Sprintf(`[{"op":"remove","path":%q}]`, path)))
				requireStatusRejection(t, c.Status().Patch(t.Context(), obj, patch), tc.field)
			}
			for _, body := range []string{
				fmt.Sprintf(`{"status":{"%s":null}}`, tc.field), `{"status":null}`,
				fmt.Sprintf(`{"status":{"%s":"changed"}}`, tc.field),
			} {
				patch := client.RawPatch(types.MergePatchType, []byte(body))
				requireStatusRejection(t, c.Status().Patch(t.Context(), obj, patch), tc.field)
			}
			allowOtherUpdates(t, c, obj)
		})
	}
}

func allowOtherUpdates(t *testing.T, c client.Client, obj *sbr.StorageBasedRemediation) {
	t.Helper()
	obj.SetCondition(sbr.SBRRemediationConditionLeadershipAcquired, metav1.ConditionTrue, "Test", "Test")
	if err := c.Status().Update(t.Context(), obj); err != nil {
		t.Fatal(err)
	}
	obj.Labels = map[string]string{"test": "updated"}
	if err := c.Update(t.Context(), obj); err != nil {
		t.Fatal(err)
	}
	stored := &sbr.StorageBasedRemediation{}
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(obj), stored); err != nil {
		t.Fatal(err)
	}
	if !stored.HasLeadership() || !equality.Semantic.DeepEqual(obj.Status, stored.Status) ||
		stored.Labels["test"] != "updated" {
		t.Fatal("unrelated updates changed status")
	}
}

func testOOSConfirmation(t *testing.T, c client.Client) {
	obj := newRemediation(t, c)
	patch := client.RawPatch(types.MergePatchType, []byte(`{"status":{"oosConfirmedAt":null}}`))
	if err := c.Status().Patch(t.Context(), obj, patch); err != nil || obj.Status.OOSConfirmedAt != nil {
		t.Fatalf("null confirmation time: %#v, %v", obj.Status.OOSConfirmedAt, err)
	}
	confirmedAt := metav1.NewTime(time.Now().UTC().Truncate(time.Second))
	obj.Status.OOSConfirmedAt = &confirmedAt
	if err := c.Status().Update(t.Context(), obj); err != nil {
		t.Fatal(err)
	}
	if err := c.Status().Update(t.Context(), obj); err != nil {
		t.Fatalf("unchanged confirmation time: %v", err)
	}
	for _, mutate := range []func(*sbr.StorageBasedRemediation){
		func(o *sbr.StorageBasedRemediation) { o.Status.OOSConfirmedAt.Time = confirmedAt.Add(time.Second) },
		func(o *sbr.StorageBasedRemediation) { o.Status.OOSConfirmedAt = nil },
		func(o *sbr.StorageBasedRemediation) { o.Status = sbr.StorageBasedRemediationStatus{} },
	} {
		changed := obj.DeepCopy()
		mutate(changed)
		requireStatusRejection(t, c.Status().Update(t.Context(), changed), "oosConfirmedAt")
	}
	for _, path := range []string{"/status/oosConfirmedAt", "/status"} {
		patch := client.RawPatch(types.JSONPatchType, []byte(fmt.Sprintf(`[{"op":"remove","path":%q}]`, path)))
		requireStatusRejection(t, c.Status().Patch(t.Context(), obj, patch), "oosConfirmedAt")
	}
	for _, body := range []string{
		`{"status":{"oosConfirmedAt":null}}`, `{"status":null}`,
		`{"status":{"oosConfirmedAt":"2030-01-01T00:00:00Z"}}`,
	} {
		patch := client.RawPatch(types.MergePatchType, []byte(body))
		requireStatusRejection(t, c.Status().Patch(t.Context(), obj, patch), "oosConfirmedAt")
	}
	allowOtherUpdates(t, c, obj)
}

func testStatusConditions(t *testing.T, c client.Client) {
	for _, reason := range []string{"TargetConfirmedCordon", "PeerConfirmedCordon"} {
		obj := newRemediation(t, c)
		obj.SetCondition(sbr.SBRRemediationConditionAccepted, metav1.ConditionTrue, reason, "Cordon confirmed")
		if err := c.Status().Update(t.Context(), obj); err != nil {
			t.Fatal(err)
		}
		accepted := *obj.GetCondition(sbr.SBRRemediationConditionAccepted)
		for _, condition := range []struct {
			kind   sbr.SBRRemediationConditionType
			status metav1.ConditionStatus
		}{
			{sbr.SBRRemediationConditionFencingSucceeded, metav1.ConditionTrue},
			{sbr.SBRRemediationConditionSucceeded, metav1.ConditionTrue},
			{sbr.SBRRemediationConditionReady, metav1.ConditionTrue},
			{sbr.SBRRemediationConditionProcessing, metav1.ConditionFalse},
			{sbr.SBRRemediationConditionFencingInProgress, metav1.ConditionFalse},
		} {
			obj.SetCondition(condition.kind, condition.status, "OutOfServiceWaitCompleted", "OutOfService wait completed")
		}
		if err := c.Status().Update(t.Context(), obj); err != nil {
			t.Fatal(err)
		}
		stored := &sbr.StorageBasedRemediation{}
		if err := c.Get(t.Context(), client.ObjectKeyFromObject(obj), stored); err != nil {
			t.Fatal(err)
		}
		if !equality.Semantic.DeepEqual(obj.Status, stored.Status) ||
			!equality.Semantic.DeepEqual(accepted, *stored.GetCondition(sbr.SBRRemediationConditionAccepted)) {
			t.Fatal("the API server changed the condition contract")
		}
	}
}

func testObsoleteFields(t *testing.T, c client.Client) {
	obj := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": sbr.GroupVersion.String(), "kind": "StorageBasedRemediationConfig",
		"metadata": map[string]interface{}{"generateName": "obsolete-", "namespace": metav1.NamespaceDefault},
		"spec": map[string]interface{}{
			volumeModeField: blockPerNodeMode, storageClassField: testStorageClass,
			"oosTaintPolicy": "OnTimeout", "rebootGracePeriod": "60s",
		},
	}}
	strict := obj.DeepCopy()
	if err := c.Create(t.Context(), strict, client.FieldValidation("Strict")); err == nil ||
		!strings.Contains(err.Error(), "oosTaintPolicy") || !strings.Contains(err.Error(), "rebootGracePeriod") {
		t.Fatalf("strict admission accepted removed configuration fields: %v", err)
	}
	if err := c.Create(t.Context(), obj, client.FieldValidation("Ignore")); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(obj), obj); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"oosTaintPolicy", "rebootGracePeriod"} {
		if _, found, err := unstructured.NestedFieldNoCopy(obj.Object, "spec", field); err != nil || found {
			t.Fatalf("the API server retained removed field %s: %v", field, err)
		}
	}
	request := newRemediation(t, c)
	status := map[string]interface{}{
		"nodeUID": "node", "configUID": "config", "beforeBootID": "boot",
		"volumeMode": blockPerNodeMode, "executionPhase": "Accepted", "observedBootID": "other-boot",
		"bootObservation": "AcceptedBootEnded", "policy": "OnTimeout",
		"offeredAt": "2026-01-01T00:00:00Z", "rebootDeadline": "2026-01-01T00:01:00Z",
		"cleanup":              map[string]interface{}{"phase": "Completed", "deadline": "2026-01-01T00:06:00Z"},
		"restrictionsReleased": true,
	}
	body, err := json.Marshal(map[string]interface{}{"status": status})
	if err != nil {
		t.Fatal(err)
	}
	patch := client.RawPatch(types.MergePatchType, body)
	if err := c.Status().Patch(t.Context(), request, patch, client.FieldValidation("Strict")); err == nil ||
		!strings.Contains(err.Error(), "executionPhase") {
		t.Fatalf("strict admission accepted removed status fields: %v", err)
	}
	if err := c.Status().Patch(t.Context(), request, patch, client.FieldValidation("Ignore")); err != nil {
		t.Fatal(err)
	}
	stored := &unstructured.Unstructured{}
	stored.SetGroupVersionKind(sbr.GroupVersion.WithKind("StorageBasedRemediation"))
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(request), stored); err != nil {
		t.Fatal(err)
	}
	for field := range status {
		_, found, err := unstructured.NestedFieldNoCopy(stored.Object, "status", field)
		wantFound := field == "nodeUID" || field == "configUID" || field == "beforeBootID"
		if err != nil || found != wantFound {
			t.Errorf("status.%s present = %v, want %v, error %v", field, found, wantFound, err)
		}
	}
}
