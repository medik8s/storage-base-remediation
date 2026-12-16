package main

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/medik8s/common/pkg/boundary"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

type registrationServer struct {
	webhook.Server
	paths []string
}

func (s *registrationServer) Register(path string, handler http.Handler) {
	s.paths = append(s.paths, path)
	s.Server.Register(path, handler)
}

type registrationManager struct {
	ctrl.Manager
	scheme *runtime.Scheme
	server webhook.Server
}

func (m registrationManager) GetScheme() *runtime.Scheme       { return m.scheme }
func (m registrationManager) GetWebhookServer() webhook.Server { return m.server }
func (m registrationManager) GetConfig() *rest.Config          { return &rest.Config{} }

func TestAdmissionRegistrationMatrix(t *testing.T) {
	const remediationPath = "/validate-storage-based-remediation-medik8s-io-v1alpha1-storagebasedremediation"
	const configPath = remediationPath + "config"
	trust, err := boundary.NewTrust("sbr-operator-system")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		remediation bool
		config      bool
		want        []string
	}{
		{name: "neither"},
		{name: "remediation-only", remediation: true, want: []string{remediationPath}},
		{name: "config-only", config: true, want: []string{configPath}},
		{name: "both", remediation: true, config: true, want: []string{remediationPath, configPath}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, missingTrust := range []bool{false, true} {
				testScheme := runtime.NewScheme()
				if err := api.AddToScheme(testScheme); err != nil {
					t.Fatal(err)
				}
				server := &registrationServer{Server: webhook.NewServer(webhook.Options{WebhookMux: http.NewServeMux()})}
				mgr := registrationManager{scheme: testScheme, server: server}
				testTrust := trust
				if missingTrust {
					testTrust = nil
				}
				err := setupAdmissionWebhooks(mgr, testTrust, tc.remediation, tc.config)
				if missingTrust {
					if err == nil || len(server.paths) != 0 {
						t.Fatalf("nil trust registered admission: paths=%v, error=%v", server.paths, err)
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(server.paths, tc.want) {
					t.Fatalf("registered paths=%v, want %v", server.paths, tc.want)
				}
			}
		})
	}
}
