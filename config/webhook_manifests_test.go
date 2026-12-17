package config_test

import (
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/yaml"
)

const (
	webhookService = "sbr-operator-webhook-service"
	webhookSecret  = "webhook-server-certs"
	certificateDir = "/tmp/k8s-webhook-server/serving-certs"
	remediationArg = "--enable-remediation-webhook=true"
	configArg      = "--enable-config-webhook=true"
	remediationURL = "/validate-storage-based-remediation-medik8s-io-v1alpha1-storagebasedremediation"
	productionMode = "manifests"
)

func readManifests(t *testing.T, paths []string) map[string][]unstructured.Unstructured {
	t.Helper()
	objects := map[string][]unstructured.Unstructured{}
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		decoder := yaml.NewYAMLOrJSONDecoder(file, 4096)
		for {
			var obj unstructured.Unstructured
			err := decoder.Decode(&obj)
			if err == io.EOF {
				break
			}
			if err != nil {
				_ = file.Close()
				t.Fatalf("%s: %v", path, err)
			}
			if obj.GetKind() != "" {
				objects[obj.GetKind()] = append(objects[obj.GetKind()], obj)
			}
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return objects
}

func TestWebhookBundle(t *testing.T) {
	paths, err := filepath.Glob("../bundle/manifests/*.yaml")
	if err != nil || len(paths) == 0 {
		t.Fatalf("bundle manifests: paths=%v, error=%v", paths, err)
	}
	objects := readManifests(t, paths)
	if len(objects["ValidatingWebhookConfiguration"])+len(objects["MutatingWebhookConfiguration"]) != 0 {
		t.Fatal("OLM must create admission resources from the CSV webhook definitions")
	}
	for _, service := range objects["Service"] {
		if service.GetName() == webhookService {
			t.Fatal("OLM must create the production webhook Service")
		}
	}
	csvs := objects["ClusterServiceVersion"]
	if len(csvs) != 1 {
		t.Fatalf("expected one CSV, got %d", len(csvs))
	}
	definitions, _, err := unstructured.NestedSlice(csvs[0].Object, "spec", "webhookdefinitions")
	if err != nil || len(definitions) != 1 {
		t.Fatalf("expected one CSV webhook definition: definitions=%v, error=%v", definitions, err)
	}
	checkWebhookDefinition(t, definitions[0])
	deployments, _, err := unstructured.NestedSlice(csvs[0].Object, "spec", "install", "spec", "deployments")
	if err != nil || len(deployments) != 1 {
		t.Fatalf("CSV deployments=%v, error=%v", deployments, err)
	}
	checkPod(t, deployments[0].(map[string]interface{}), true, false)
}

func TestWebhookDeploymentModes(t *testing.T) {
	dir := os.Getenv("WEBHOOK_RENDER_DIR")
	if dir == "" {
		t.Skip("run make test-webhook-manifests to check kustomize output")
	}
	for _, mode := range []struct {
		name        string
		remediation bool
		config      bool
	}{
		{name: "default"},
		{name: "dev-webhook", remediation: true, config: true},
		{name: productionMode, remediation: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			objects := readManifests(t, []string{filepath.Join(dir, mode.name+".yaml")})
			switch mode.name {
			case "default":
				if len(objects["ValidatingWebhookConfiguration"])+len(objects["MutatingWebhookConfiguration"]) != 0 {
					t.Fatal("the default deployment must not install admission resources")
				}
			case productionMode:
				checkAdmissionEntries(t, objects, 1)
			case "dev-webhook":
				checkAdmissionEntries(t, objects, 2)
			}
			deployments := objects["Deployment"]
			if len(deployments) != 1 {
				t.Fatalf("expected one Deployment, got %d", len(deployments))
			}
			checkPod(t, deployments[0].Object, mode.remediation, mode.config)
		})
	}
}

func checkAdmissionEntries(t *testing.T, objects map[string][]unstructured.Unstructured, count int) {
	t.Helper()
	configurations := objects["ValidatingWebhookConfiguration"]
	if len(configurations) != 1 || len(objects["MutatingWebhookConfiguration"]) != 0 {
		t.Fatalf("expected exactly one validating configuration, got %v", configurations)
	}
	var configuration admissionv1.ValidatingWebhookConfiguration
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(configurations[0].Object, &configuration); err != nil {
		t.Fatal(err)
	}
	if len(configuration.Webhooks) != count {
		t.Fatalf("expected %d admission entries, got %d", count, len(configuration.Webhooks))
	}
	names := make(map[string]bool)
	for _, entry := range configuration.Webhooks {
		if names[entry.Name] {
			t.Fatalf("duplicate admission entry: %s", entry.Name)
		}
		names[entry.Name] = true
		path := remediationURL
		policy := admissionv1.Ignore
		resource := "storagebasedremediations"
		switch entry.Name {
		case "vstoragebasedremediationconfig.kb.io":
			if count == 1 {
				t.Fatal("the production bundle must not serve config admission")
			}
			path += "config"
			policy = admissionv1.Fail
			resource = "storagebasedremediationconfigs"
		case "vstoragebasedremediation.kb.io":
		default:
			t.Fatalf("unexpected admission entry: %s", entry.Name)
		}
		service := entry.ClientConfig.Service
		if service == nil || service.Name != webhookService || service.Namespace != "sbr-operator-system" ||
			service.Path == nil || *service.Path != path || service.Port == nil || *service.Port != 443 {
			t.Fatalf("unexpected admission endpoint: %+v", service)
		}
		if entry.FailurePolicy == nil || *entry.FailurePolicy != policy || len(entry.Rules) != 1 ||
			!slices.Equal(entry.Rules[0].Resources, []string{resource}) {
			t.Fatalf("unexpected admission policy or resources: %+v", entry)
		}
	}
}

func checkWebhookDefinition(t *testing.T, definition interface{}) {
	t.Helper()
	expected := map[string]interface{}{
		"admissionReviewVersions": []interface{}{"v1"},
		"containerPort":           int64(443),
		"deploymentName":          "sbr-operator-controller-manager",
		"failurePolicy":           "Ignore",
		"generateName":            "vstoragebasedremediation.kb.io",
		"rules": []interface{}{map[string]interface{}{
			"apiGroups":   []interface{}{"storage-based-remediation.medik8s.io"},
			"apiVersions": []interface{}{"v1alpha1"},
			"operations":  []interface{}{"CREATE", "UPDATE"},
			"resources":   []interface{}{"storagebasedremediations"},
		}},
		"sideEffects": "None",
		"targetPort":  int64(9443),
		"type":        "ValidatingAdmissionWebhook",
		"webhookPath": remediationURL,
	}
	if !reflect.DeepEqual(definition, expected) {
		t.Fatalf("unexpected CSV webhook definition:\nactual: %#v\nexpected: %#v", definition, expected)
	}
}

func checkPod(t *testing.T, deployment map[string]interface{}, remediation, config bool) {
	t.Helper()
	raw, _, err := unstructured.NestedMap(deployment, "spec", "template", "spec")
	if err != nil {
		t.Fatal(err)
	}
	var pod corev1.PodSpec
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &pod); err != nil {
		t.Fatal(err)
	}
	if len(pod.Containers) != 1 {
		t.Fatalf("expected one manager container, got %d", len(pod.Containers))
	}
	container := pod.Containers[0]
	if slices.Contains(container.Args, remediationArg) != remediation ||
		slices.Contains(container.Args, configArg) != config {
		t.Fatalf("unexpected webhook flags: %v", container.Args)
	}
	for _, arg := range container.Args {
		if strings.HasPrefix(arg, "--enable-") && strings.Contains(arg, "webhook") &&
			arg != remediationArg && arg != configArg {
			t.Fatalf("unexpected webhook flag: %s", arg)
		}
	}
	if !config {
		if len(pod.Volumes)+len(container.VolumeMounts) != 0 {
			t.Fatal("only the development overlay can mount webhook certificates in its source Deployment")
		}
		return
	}
	if len(pod.Volumes) != 1 || pod.Volumes[0].Secret == nil ||
		pod.Volumes[0].Secret.SecretName != webhookSecret ||
		(pod.Volumes[0].Secret.Optional != nil && *pod.Volumes[0].Secret.Optional) {
		t.Fatalf("unexpected webhook volume: %+v", pod.Volumes)
	}
	if len(container.VolumeMounts) != 1 || container.VolumeMounts[0].Name != pod.Volumes[0].Name ||
		container.VolumeMounts[0].MountPath != certificateDir || !container.VolumeMounts[0].ReadOnly {
		t.Fatalf("unexpected webhook certificate mount: %+v", container.VolumeMounts)
	}
}
