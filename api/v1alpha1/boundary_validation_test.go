package v1alpha1

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/medik8s/common/pkg/boundary"

	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

func admissionTestTrust(t *testing.T) *boundary.Trust {
	t.Helper()
	trust, err := boundary.NewTrust("sbr-operator-system")
	if err != nil {
		t.Fatal(err)
	}
	return trust
}

func testBoundaryAdmission[T client.Object](t *testing.T, prototype T, validator admission.Validator[T]) {
	t.Helper()
	for namespace, trusted := range map[string]bool{
		"sbr-operator-system": true, "openshift-workload-availability": true,
		"openshift-workload-availability-eu": true, "sbr-tenant": false,
		"openshift-workload-availabilityevil": false,
	} {
		t.Run(namespace, func(t *testing.T) {
			obj := prototype.DeepCopyObject().(T)
			obj.SetNamespace(namespace)
			for _, update := range []bool{false, true} {
				var err error
				if update {
					_, err = validator.ValidateUpdate(t.Context(), obj.DeepCopyObject().(T), obj)
				} else {
					_, err = validator.ValidateCreate(t.Context(), obj)
				}
				if (err == nil) != trusted || (!trusted && !strings.Contains(err.Error(), "trusted namespaces")) {
					t.Fatalf("update=%v, err=%v, trusted=%v", update, err, trusted)
				}
			}
			if _, err := validator.ValidateDelete(t.Context(), obj); err != nil {
				t.Fatal(err)
			}
			if trusted {
				return
			}
			old := obj.DeepCopyObject().(T)
			now := metav1.Now()
			obj.SetDeletionTimestamp(&now)
			if _, err := validator.ValidateUpdate(t.Context(), old, obj); err == nil {
				t.Fatal("a new deletion timestamp must not exempt a foreign request")
			}
			if _, err := validator.ValidateCreate(t.Context(), obj); err == nil {
				t.Fatal("a create cannot claim the terminating exemption")
			}
			old.SetDeletionTimestamp(&now)
			old.SetFinalizers([]string{"example.com/cleanup"})
			obj.SetFinalizers(nil)
			if _, err := validator.ValidateUpdate(t.Context(), old, obj); err != nil {
				t.Fatalf("an unchanged terminating object must permit finalizer removal: %v", err)
			}
		})
	}
}

func testServedBoundaryAdmission[T client.Object](t *testing.T, path string, prototype T, validator admission.Validator[T]) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(path, admission.WithValidator(scheme, validator))
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	for _, namespace := range []string{"sbr-operator-system", "openshift-workload-availability",
		"openshift-workload-availability-eu", "sbr-tenant", "openshift-workload-availabilityevil"} {
		obj := prototype.DeepCopyObject().(T)
		obj.SetNamespace(namespace)
		raw, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		review := admissionv1.AdmissionReview{
			TypeMeta: metav1.TypeMeta{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview"},
			Request: &admissionv1.AdmissionRequest{
				UID: types.UID("boundary-test"), Operation: admissionv1.Create, Namespace: namespace,
				Object: runtime.RawExtension{Raw: raw},
			},
		}
		payload, err := json.Marshal(review)
		if err != nil {
			t.Fatal(err)
		}
		response := postAdmission(t, server, path, payload)
		if response.Response == nil || response.Response.Allowed != admissionTestTrust(t).IsTrusted(namespace) {
			t.Fatalf("unexpected served admission response for %s: %+v", namespace, response)
		}
	}
	for _, malformed := range [][]byte{[]byte("{"), []byte(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview"}`),
		[]byte(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"bad","operation":"CREATE","object":{"spec":"bad"}}}`)} {
		response := postAdmission(t, server, path, malformed)
		if response.Response != nil && response.Response.Allowed {
			t.Fatal("malformed payload received an allowed response")
		}
	}
}

func postAdmission(t *testing.T, server *httptest.Server, path string, payload []byte) admissionv1.AdmissionReview {
	t.Helper()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server.URL+path, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Error(err)
		}
	}()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	var review admissionv1.AdmissionReview
	if response.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, &review); err != nil {
			t.Fatal(err)
		}
	}
	return review
}

func TestConfigBoundaryAdmission(t *testing.T) {
	obj := &StorageBasedRemediationConfig{
		TypeMeta:   metav1.TypeMeta{APIVersion: GroupVersion.String(), Kind: "StorageBasedRemediationConfig"},
		ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: "sbr-operator-system"},
		Spec:       StorageBasedRemediationConfigSpec{SharedStorageClass: "test-sc"},
	}
	validator := &StorageBasedRemediationConfigValidator{trust: admissionTestTrust(t)}
	testBoundaryAdmission(t, obj, validator)
	testServedBoundaryAdmission(t,
		"/validate-storage-based-remediation-medik8s-io-v1alpha1-storagebasedremediationconfig", obj, validator)
	missing := &StorageBasedRemediationConfigValidator{}
	if _, err := missing.ValidateCreate(t.Context(), obj); err == nil {
		t.Fatal("nil trust must reject create")
	}
	if _, err := missing.ValidateUpdate(t.Context(), obj, obj); err == nil {
		t.Fatal("nil trust must reject update")
	}
	if err := missing.SetupWithManager(nil, nil); err == nil {
		t.Fatal("nil trust must reject registration")
	}
	invalid := obj.DeepCopy()
	invalid.Spec.SharedStorageClass = "INVALID_CLASS"
	if _, err := validator.ValidateCreate(t.Context(), invalid); err == nil {
		t.Fatal("trusted invalid specs must remain invalid")
	}
	old := obj.DeepCopy()
	old.Namespace = "sbr-tenant"
	now := metav1.Now()
	old.DeletionTimestamp = &now
	invalid.Namespace = old.Namespace
	if _, err := validator.ValidateUpdate(t.Context(), old, invalid); err == nil {
		t.Fatal("termination must not exempt spec validation")
	}
	changed := old.DeepCopy()
	changed.Spec.SharedStorageVolumeMode = new(SharedStorageVolumeModeBlock)
	if _, err := validator.ValidateUpdate(t.Context(), old, changed); err == nil {
		t.Fatal("termination must not exempt mode immutability")
	}
}
