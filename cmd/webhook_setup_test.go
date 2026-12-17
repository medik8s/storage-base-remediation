package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/medik8s/common/pkg/boundary"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
)

const remediationWebhookPath = "/validate-storage-based-remediation-medik8s-io-v1alpha1-storagebasedremediation"

type webhookTestManager struct {
	ctrl.Manager
	server webhook.Server
}

func (m *webhookTestManager) GetConfig() *rest.Config {
	return &rest.Config{}
}

func (m *webhookTestManager) GetScheme() *runtime.Scheme {
	return scheme
}

func (m *webhookTestManager) GetWebhookServer() webhook.Server {
	return m.server
}

func TestWebhookRegistration(t *testing.T) {
	trust, err := boundary.NewTrust("sbr-operator-system")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []struct {
		name        string
		remediation bool
		config      bool
	}{
		{name: "neither"},
		{name: "remediation-only", remediation: true},
		{name: "config-only", config: true},
		{name: "both", remediation: true, config: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			for _, missingTrust := range []bool{false, true} {
				mux := http.NewServeMux()
				server := webhook.NewServer(webhook.Options{WebhookMux: mux})
				manager := &webhookTestManager{server: server}
				selectedTrust := trust
				if missingTrust {
					selectedTrust = nil
				}
				err := setupWebhooks(manager, selectedTrust, mode.remediation, mode.config)
				if (err != nil) != missingTrust {
					t.Fatalf("missingTrust=%v, registration error=%v", missingTrust, err)
				}
				for path, enabled := range map[string]bool{
					remediationWebhookPath:            mode.remediation,
					remediationWebhookPath + "config": mode.config,
				} {
					_, pattern := mux.Handler(httptest.NewRequest(http.MethodPost, path, nil))
					if registered := pattern == path; registered != (enabled && !missingTrust) {
						t.Errorf("path=%s, enabled=%v, missingTrust=%v, registered=%v",
							path, enabled, missingTrust, registered)
					}
				}
			}
		})
	}
}
