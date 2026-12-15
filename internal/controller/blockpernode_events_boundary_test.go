package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/medik8s/common/pkg/boundary"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

func TestTrustedSingletonPages(t *testing.T) {
	for _, mode := range []string{"one trusted", "two trusted", "late error"} {
		t.Run(mode, func(t *testing.T) {
			scheme := runtime.NewScheme()
			if err := api.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			injected := errors.New("last page failed")
			trust, err := boundary.NewTrust("operator")
			if err != nil {
				t.Fatal(err)
			}
			c := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
				List: func(_ context.Context, _ client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					options := (&client.ListOptions{}).ApplyOptions(opts)
					if options.Namespace != "" {
						t.Fatal("singleton list restricted the namespace")
					}
					page := list.(*api.StorageBasedRemediationConfigList)
					switch options.Continue {
					case "":
						page.Items = []api.StorageBasedRemediationConfig{
							{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "tenant-a"}},
							{ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "tenant-b"}},
						}
						page.Continue = "trusted"
					case "trusted":
						config := watcherConfig()
						config.Namespace = "openshift-workload-availability-eu"
						page.Items = []api.StorageBasedRemediationConfig{*config}
						if mode == "two trusted" {
							page.Items = append(page.Items, api.StorageBasedRemediationConfig{
								ObjectMeta: metav1.ObjectMeta{Name: "shared-mode", Namespace: "operator"},
							})
						}
						if mode == "late error" {
							page.Continue = "error"
						}
					case "error":
						return injected
					default:
						t.Fatal("unexpected continuation token")
					}
					return nil
				},
			}).Build()
			config, err := soleBlockPerNodeConfig(context.Background(), c, trust)
			switch mode {
			case "one trusted":
				if err != nil || config == nil || config.Namespace != "openshift-workload-availability-eu" {
					t.Fatalf("late trusted config not selected: %v, %v", config, err)
				}
			case "two trusted":
				if config != nil || err != nil {
					t.Fatalf("two trusted configs authorized a singleton: %v, %v", config, err)
				}
			case "late error":
				if config != nil || !errors.Is(err, injected) {
					t.Fatalf("incomplete list authorized a singleton: %v, %v", config, err)
				}
			}
			if config, err := soleBlockPerNodeConfig(context.Background(), c, nil); config != nil || err == nil {
				t.Fatal("missing trust authorized a singleton")
			}
		})
	}
}
