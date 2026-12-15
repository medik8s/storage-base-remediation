package v1alpha1

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

func TestRemediationAdmissionBoundary(t *testing.T) {
	v := &StorageBasedRemediationValidator{trust: admissionTestTrust(t)}
	for _, namespace := range []string{
		"sbr-operator-system", "openshift-workload-availability", "openshift-workload-availability-eu",
		"tenant", "openshift-workload-availabilityevil",
	} {
		obj := &StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{Name: "worker", Namespace: namespace}}
		trusted := v.trust.IsTrusted(namespace)
		if _, err := v.ValidateCreate(t.Context(), obj); (err == nil) != trusted {
			t.Fatalf("create namespace=%s: %v", namespace, err)
		}
		if _, err := v.ValidateUpdate(t.Context(), obj.DeepCopy(), obj); (err == nil) != trusted {
			t.Fatalf("update namespace=%s: %v", namespace, err)
		}
		now := metav1.Now()
		old := obj.DeepCopy()
		old.DeletionTimestamp = &now
		if _, err := v.ValidateUpdate(t.Context(), old, obj); err != nil {
			t.Fatalf("terminating old request could not release its finalizer: %v", err)
		}
		newOnly := obj.DeepCopy()
		newOnly.DeletionTimestamp = &now
		if _, err := v.ValidateUpdate(t.Context(), obj, newOnly); (err == nil) != trusted {
			t.Fatalf("new termination timestamp changed authorization: %v", err)
		}
		if _, err := v.ValidateDelete(t.Context(), obj); err != nil {
			t.Fatal(err)
		}
	}
	obj := &StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{Name: "worker", Namespace: "sbr-operator-system"}}
	v.trust = nil
	if _, err := v.ValidateCreate(t.Context(), obj); err == nil {
		t.Fatal("nil trust allowed create")
	}
	if _, err := v.ValidateUpdate(t.Context(), obj, obj); err == nil {
		t.Fatal("nil trust allowed update")
	}
	if err := v.SetupWithManager(nil, nil); err == nil {
		t.Fatal("nil trust allowed registration")
	}
}

func TestServedAdmissionRejectsMalformedObject(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	for _, handler := range []http.Handler{
		admission.WithValidator[*StorageBasedRemediation](scheme, &StorageBasedRemediationValidator{trust: admissionTestTrust(t)}),
		admission.WithValidator[*StorageBasedRemediationConfig](scheme, &StorageBasedRemediationConfigValidator{trust: admissionTestTrust(t)}),
	} {
		server := httptest.NewTLSServer(handler)
		review := admissionv1.AdmissionReview{TypeMeta: metav1.TypeMeta{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview"},
			Request: &admissionv1.AdmissionRequest{
				UID: "malformed", Operation: admissionv1.Create,
				Object: runtime.RawExtension{Raw: []byte(`{"metadata":{"name":[],"namespace":"sbr-operator-system"}}`)},
			}}
		body, err := json.Marshal(review)
		if err != nil {
			t.Fatal(err)
		}
		response, err := server.Client().Post(server.URL, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		var result admissionv1.AdmissionReview
		err = json.NewDecoder(response.Body).Decode(&result)
		_ = response.Body.Close()
		server.Close()
		if err != nil || result.Response == nil || result.Response.Allowed {
			t.Fatalf("malformed object did not receive denial: %+v, %v", result, err)
		}
	}
}
