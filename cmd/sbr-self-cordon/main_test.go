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

package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/medik8s/common/pkg/nodeidentity"
	"github.com/medik8s/common/pkg/nodestate/nodestatetest"

	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
)

// runWithArgs runs the boot unit binary's main with the given command line.
func runWithArgs(t *testing.T, args ...string) int {
	t.Helper()
	orig := os.Args
	os.Args = append([]string{"sbr-self-cordon"}, args...)
	t.Cleanup(func() { os.Args = orig })
	return run()
}

// captureStdout runs fn with os.Stdout redirected to a pipe and returns its
// exit code together with everything it printed. The redirect is restored on
// every path, including a panic, so a failing test cannot leave the rest of
// the package writing into a closed pipe.
func captureStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()

	os.Stdout = w
	defer func() { os.Stdout = orig }()

	code := fn()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return code, string(out)
}

func TestRunNotArmedExitsZero(t *testing.T) {
	// A journal whose last recorded state is an orderly stop, with no reboot
	// decision and no failed I/O: the boot is not armed, and the unit must
	// exit 0 without ever building an API client.
	dir := nodestatetest.TempStateDir(t)
	j, err := bootunit.NewJournal(dir)
	if err != nil {
		t.Fatalf("NewJournal: %v", err)
	}
	if err := j.RecordCleanShutdown(context.Background()); err != nil {
		t.Fatalf("RecordCleanShutdown: %v", err)
	}

	code, out := captureStdout(t, func() int {
		return runWithArgs(t, "-state-dir", dir,
			"-node-name", "worker-0", "-uid", "uid-1", "-api-server", "https://api.example:6443")
	})
	if code != 0 {
		t.Errorf("exit code = %d, want 0 for an unarmed boot", code)
	}
	if !strings.Contains(out, string(bootunit.BootStateNotArmed)) {
		t.Errorf("output %q does not report the %q state", out, bootunit.BootStateNotArmed)
	}
}

func TestRunArmedWithInvalidIdentityFails(t *testing.T) {
	// An armed decision puts the unit on the cordon path; an identity the
	// node identity client rejects (a non-https endpoint) fails it before
	// any network I/O, which is what makes this testable without a cluster.
	dir := nodestatetest.TempStateDir(t)
	j, err := bootunit.NewJournal(dir)
	if err != nil {
		t.Fatalf("NewJournal: %v", err)
	}
	if err := j.WriteArmingState(context.Background(), &bootunit.ArmingState{
		Version:      1,
		Phase:        bootunit.PhaseArmed,
		NodeUID:      "uid-1",
		IncidentID:   "incident-1",
		BeforeBootID: "an-earlier-boot",
	}); err != nil {
		t.Fatalf("WriteArmingState: %v", err)
	}

	code, out := captureStdout(t, func() int {
		return runWithArgs(t, "-state-dir", dir,
			"-node-name", "worker-0", "-uid", "uid-1", "-api-server", "http://not-https")
	})
	if code != 1 {
		t.Errorf("exit code = %d, want 1 for an armed boot that cannot cordon", code)
	}
	// An armed boot that never cordons must still report a state: this is the
	// path where the identity client cannot even be built, and leaving it
	// silent made the "every outcome is greppable" contract untrue.
	if !strings.Contains(out, string(bootunit.BootStateCordonFailed)) {
		t.Errorf("output %q does not report the %q state", out, bootunit.BootStateCordonFailed)
	}
}

func TestRunFailsClosedOnMissingJournal(t *testing.T) {
	// No journal at all: the zero snapshot is unusable and the decision
	// arms. The same invalid endpoint keeps the failure offline.
	dir := nodestatetest.TempStateDir(t)

	code, _ := captureStdout(t, func() int {
		return runWithArgs(t, "-state-dir", dir,
			"-node-name", "worker-0", "-uid", "uid-1", "-api-server", "http://not-https")
	})
	if code != 1 {
		t.Errorf("exit code = %d, want 1: a missing journal must fail closed into the armed path", code)
	}
}

func TestRunRejectsUnknownFlags(t *testing.T) {
	if code := runWithArgs(t, "-bogus"); code != 1 {
		t.Errorf("exit code = %d, want 1 for a flag parse failure", code)
	}
}

func TestRunRejectsNonpositiveBootTimeout(t *testing.T) {
	for _, timeout := range []string{"0s", "-1s"} {
		if code := runWithArgs(t, "-boot-unit-timeout="+timeout); code != 1 {
			t.Errorf("exit code = %d for timeout %s, want 1", code, timeout)
		}
	}
}

// TestSBR0042HostRunUsesKubeletClientCertificate proves the host command's
// credential selection: armed and pointed at a controlled TLS endpoint that
// represents the API server, its Node requests carry the kubelet client
// certificate, no service-account bearer credential replaces it, and the
// cordon and condition requests reach the API before the command reports
// completion through its exit status.
func TestSBR0042HostRunUsesKubeletClientCertificate(t *testing.T) {
	dir := nodestatetest.TempStateDir(t)
	j, err := bootunit.NewJournal(dir)
	if err != nil {
		t.Fatalf("NewJournal: %v", err)
	}
	if err := j.WriteArmingState(context.Background(), &bootunit.ArmingState{
		Version:      1,
		Phase:        bootunit.PhaseArmed,
		NodeUID:      "node-uid-sbr0042",
		IncidentID:   "incident-sbr0042",
		BeforeBootID: "an-earlier-boot",
	}); err != nil {
		t.Fatalf("WriteArmingState: %v", err)
	}

	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sbr0042-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	// The certificate the kubelet identity holds: the CommonName and the
	// organization mark the Node identity, exactly as a real kubelet client
	// certificate does.
	kubeletKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	kubeletCSR := &x509.CertificateRequest{
		Subject: pkix.Name{
			Organization: []string{"system:nodes"},
			CommonName:   "system:node:worker-sbr0042",
		},
	}
	kubeletCSRDER, err := x509.CreateCertificateRequest(rand.Reader, kubeletCSR, kubeletKey)
	if err != nil {
		t.Fatal(err)
	}
	kubeletREQ, err := x509.ParseCertificateRequest(kubeletCSRDER)
	if err != nil {
		t.Fatal(err)
	}
	kubeletDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      kubeletREQ.Subject,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, caCert, &kubeletKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	// The server certificate the endpoint presents: a SAN certificate for
	// the loopback names httptest serves under, signed by the same CA the
	// host command trusts.
	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "sbr0042-test-api"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.crt")
	certFile := filepath.Join(dir, "kubelet.crt")
	keyFile := filepath.Join(dir, "kubelet.key")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kubeletDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(kubeletKey)})
	for name, data := range map[string][]byte{caFile: caPEM, certFile: certPEM, keyFile: keyPEM} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	nodeJSON := func(unschedulable bool, annotations map[string]string) []byte {
		encoded, err := json.Marshal(&nodeidentity.Node{
			Metadata: nodeidentity.NodeMeta{
				Name: "worker-sbr0042", UID: "node-uid-sbr0042",
				ResourceVersion: "10", Annotations: annotations,
			},
			Spec: nodeidentity.NodeSpec{Unschedulable: unschedulable},
		})
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}

	var mu sync.Mutex
	requests := []struct {
		method   string
		path     string
		identity string
		bearer   bool
	}{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity := ""
		for _, certificate := range r.TLS.PeerCertificates {
			identity = certificate.Subject.CommonName
		}
		mu.Lock()
		requests = append(requests, struct {
			method   string
			path     string
			identity string
			bearer   bool
		}{r.Method, r.URL.Path, identity, strings.HasPrefix(r.Header.Get("Authorization"), "Bearer")})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes/worker-sbr0042":
			_, _ = w.Write(nodeJSON(false, nil))
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/nodes/worker-sbr0042":
			_, _ = w.Write(nodeJSON(true, map[string]string{bootunit.RejoinCordonAnnotation: "incident-sbr0042"}))
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/nodes/worker-sbr0042/status":
			_, _ = w.Write(nodeJSON(true, map[string]string{bootunit.RejoinCordonAnnotation: "incident-sbr0042"}))
		default:
			http.NotFound(w, r)
		}
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{serverDER},
			PrivateKey:  serverKey,
		}},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  x509.NewCertPool(),
	}
	server.TLS.ClientCAs.AddCert(caCert)
	server.StartTLS()
	defer server.Close()

	code, _ := captureStdout(t, func() int {
		return runWithArgs(t,
			"-state-dir", dir,
			"-node-name", "worker-sbr0042",
			"-uid", "node-uid-sbr0042",
			"-api-server", server.URL,
			"-ca", caFile,
			"-cert", certFile,
			"-key", keyFile,
			"-boot-unit-timeout", "20s",
		)
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 for the armed boot that cordoned and announced", code)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 3 {
		t.Fatalf("requests = %d, want the Node read, the cordon, and the announcement", len(requests))
	}
	for _, request := range requests {
		if request.identity != "system:node:worker-sbr0042" {
			t.Fatalf("%s %s arrived with the identity %q, want the kubelet client certificate",
				request.method, request.path, request.identity)
		}
		if request.bearer {
			t.Fatalf("%s %s carried a service-account bearer credential",
				request.method, request.path)
		}
	}
	if requests[0].method != http.MethodGet {
		t.Fatalf("first request = %s, want the Node read", requests[0].method)
	}
	if requests[1].method != http.MethodPatch || requests[1].path != "/api/v1/nodes/worker-sbr0042" {
		t.Fatalf("cordon request = %s %s", requests[1].method, requests[1].path)
	}
	if requests[2].method != http.MethodPatch || requests[2].path != "/api/v1/nodes/worker-sbr0042/status" {
		t.Fatalf("announcement request = %s %s", requests[2].method, requests[2].path)
	}
}
