/*
Copyright 2025.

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
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	configv1 "github.com/openshift/api/config/v1"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/agent"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockdevice"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
	mocks "github.com/medik8s/storage-based-remediation/v5/internal/mocks"
	"github.com/medik8s/storage-based-remediation/v5/internal/sbdprotocol"
	"github.com/medik8s/storage-based-remediation/v5/internal/tlspolicy"
	testutils "github.com/medik8s/storage-based-remediation/v5/test/utils"
)

// sbrAgentTestOpener opens block devices without O_DIRECT for unit tests.
type sbrAgentTestOpener struct{}

func (sbrAgentTestOpener) Open(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_SYNC, 0)
}

func init() {
	// Same reason as internal/blockdevice/blockdevice_test.go: temp files used in
	// preflight and fence-flow tests cannot use O_DIRECT with unaligned I/O on CI.
	blockdevice.DeviceOpener = sbrAgentTestOpener{}
}

const (
	// Test constants
	nonExistentWatchdogPath = "/non/existent/watchdog"
)

// failingRemediationGetClient wraps a client.Client and returns a fixed error for Get
// when the object is StorageBasedRemediation and the key matches the given namespace/name.
// Used to simulate API unreachable in tests.
type failingRemediationGetClient struct {
	delegate      client.Client
	failNamespace string
	failName      string
	err           error
}

func (c *failingRemediationGetClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*medik8sv1alpha1.StorageBasedRemediation); ok && key.Namespace == c.failNamespace && key.Name == c.failName {
		return c.err
	}
	return c.delegate.Get(ctx, key, obj, opts...)
}

func (c *failingRemediationGetClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return c.delegate.List(ctx, list, opts...)
}

func (c *failingRemediationGetClient) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	return c.delegate.Create(ctx, obj, opts...)
}

func (c *failingRemediationGetClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	return c.delegate.Delete(ctx, obj, opts...)
}

func (c *failingRemediationGetClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	return c.delegate.Update(ctx, obj, opts...)
}

func (c *failingRemediationGetClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	return c.delegate.Patch(ctx, obj, patch, opts...)
}

func (c *failingRemediationGetClient) DeleteAllOf(ctx context.Context, obj client.Object, opts ...client.DeleteAllOfOption) error {
	return c.delegate.DeleteAllOf(ctx, obj, opts...)
}

func (c *failingRemediationGetClient) Status() client.SubResourceWriter {
	return c.delegate.Status()
}

func (c *failingRemediationGetClient) SubResource(subResource string) client.SubResourceClient {
	return c.delegate.SubResource(subResource)
}

func (c *failingRemediationGetClient) Scheme() *runtime.Scheme {
	return c.delegate.Scheme()
}

func (c *failingRemediationGetClient) RESTMapper() meta.RESTMapper {
	return c.delegate.RESTMapper()
}

func (c *failingRemediationGetClient) GroupVersionKindFor(obj runtime.Object) (schema.GroupVersionKind, error) {
	return c.delegate.GroupVersionKindFor(obj)
}

func (c *failingRemediationGetClient) IsObjectNamespaced(obj runtime.Object) (bool, error) {
	return c.delegate.IsObjectNamespaced(obj)
}

func (c *failingRemediationGetClient) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
	return c.delegate.Apply(ctx, obj, opts...)
}

var _ client.Client = &failingRemediationGetClient{}

// createTestSBRAgent creates a test SBR agent with mock devices and temporary SBR files
func createTestSBRAgent(t *testing.T, metricsPort int) (
	*SBRAgent, *mocks.MockWatchdog, *mocks.MockBlockDevice, func()) {
	return createTestSBRAgentWithFileLocking(t, "test-node", metricsPort, true)
}

func createManagerPrefix() string {
	return strconv.Itoa(time.Now().Nanosecond())
}

// createTestSBRAgentWithFileLocking creates a test SBR agent with configurable file locking
func createTestSBRAgentWithFileLocking(t *testing.T, nodeName string, metricsPort int, fileLockingEnabled bool) (
	*SBRAgent, *mocks.MockWatchdog, *mocks.MockBlockDevice, func()) {

	// Create temporary SBR device files (both heartbeat and fence)
	tmpDir := t.TempDir()
	sbrPath := tmpDir + "/test-sbr"
	fencePath := sbrPath + "-fence"

	mockWatchdog := mocks.NewMockWatchdog(tmpDir + "/watchdog")
	mockHeartbeatDevice := mocks.NewMockBlockDevice(sbrPath, 1024*1024)
	mockFenceDevice := mocks.NewMockBlockDevice(fencePath, 1024*1024)

	// Create both heartbeat and fence device files
	if err := os.WriteFile(sbrPath, make([]byte, 1024*1024), 0644); err != nil {
		t.Fatalf("Failed to create test SBR heartbeat device: %v", err)
	}
	if err := os.WriteFile(fencePath, make([]byte, 1024*1024), 0644); err != nil {
		t.Fatalf("Failed to create test SBR fence device: %v", err)
	}

	agent, err := NewSBRAgentWithWatchdog(mockWatchdog, sbrPath, nodeName, "test-cluster", 1,
		1*time.Second, 1*time.Second, 1*time.Second, 1*time.Second, 30, "panic", metricsPort,
		10*time.Minute, fileLockingEnabled, 2*time.Second,
		testutils.NewFakeClient(t), &rest.Config{}, createManagerPrefix(), false, nil)
	if err != nil {
		t.Fatalf("Failed to create SBR agent: %v", err)
	}

	// Set mock devices to override the real file-based devices
	agent.setSBRDevices(mockHeartbeatDevice, mockFenceDevice)

	var once sync.Once
	cleanup := func() { once.Do(func() { _ = agent.Stop() }) }
	t.Cleanup(cleanup)

	return agent, mockWatchdog, mockHeartbeatDevice, cleanup
}

// TestWatchdogClosedWhenShutdownSignalReceived verifies that when a shutdown signal
// (SIGTERM) is received, the agent closes the watchdog so the node does not reboot
// on uninstall. See docs/RCA-watchdog-reboot-on-uninstall.md.
func TestWatchdogClosedWhenShutdownSignalReceived(t *testing.T) {
	// Inline agent creation for this test only: same as createTestSBRAgentWithFileLocking
	// but without t.Cleanup(cleanup), so we do not call Stop() on test exit.
	tmpDir := t.TempDir()
	sbrPath := tmpDir + "/test-sbr"
	fencePath := sbrPath + "-fence"
	mockWatchdog := mocks.NewMockWatchdog(tmpDir + "/watchdog")
	mockHeartbeatDevice := mocks.NewMockBlockDevice(sbrPath, 1024*1024)
	mockFenceDevice := mocks.NewMockBlockDevice(fencePath, 1024*1024)
	if err := os.WriteFile(sbrPath, make([]byte, 1024*1024), 0644); err != nil {
		t.Fatalf("Failed to create test SBR heartbeat device: %v", err)
	}
	if err := os.WriteFile(fencePath, make([]byte, 1024*1024), 0644); err != nil {
		t.Fatalf("Failed to create test SBR fence device: %v", err)
	}
	agent, err := NewSBRAgentWithWatchdog(mockWatchdog, sbrPath, "test-node", "test-cluster", 1,
		1*time.Second, 1*time.Second, 1*time.Second, 1*time.Second, 30, "panic", 555,
		10*time.Minute, true, 2*time.Second,
		testutils.NewFakeClient(t), &rest.Config{}, createManagerPrefix(), false, nil)
	if err != nil {
		t.Fatalf("Failed to create SBR agent: %v", err)
	}
	agent.setSBRDevices(mockHeartbeatDevice, mockFenceDevice)

	sigChan := make(chan os.Signal, 1)
	runLoopStarted := make(chan struct{})
	// Same run loop as main(): Start() then <-sigChan then Stop().
	// With current code, Start() blocks forever (context not cancelled on signal),
	// so the signal is never read and Stop() is never called.
	go func() {
		close(runLoopStarted)
		_ = agent.RunUntilShutdown(sigChan)
		<-sigChan
		_ = agent.Stop()
	}()

	<-runLoopStarted
	time.Sleep(500 * time.Millisecond)

	sigChan <- syscall.SIGTERM
	time.Sleep(2 * time.Second)

	if !mockWatchdog.IsClosed() {
		t.Error("watchdog was not closed after shutdown signal; node would reboot on uninstall (see docs/RCA-watchdog-reboot-on-uninstall.md)")
	}
}

// TestPeerMonitor tests the peer monitoring functionality
func TestPeerMonitor(t *testing.T) {
	logger := logr.Discard()
	monitor := newPeerMonitor(30, 1, nil, logger)

	// Initially no peers
	if count := monitor.getHealthyPeerCount(); count != 0 {
		t.Errorf("Expected 0 healthy peers initially, got %d", count)
	}

	// Update a peer
	monitor.updatePeer(2, 1000, 1)

	// Should have one healthy peer
	if count := monitor.getHealthyPeerCount(); count != 1 {
		t.Errorf("Expected 1 healthy peer, got %d", count)
	}

	// Get peer status
	peers := monitor.getPeerStatus()
	if len(peers) != 1 {
		t.Errorf("Expected 1 peer in status map, got %d", len(peers))
	}

	peer, exists := peers[2]
	if !exists {
		t.Error("Expected peer 2 to exist in status map")
	}

	if peer.NodeID != 2 {
		t.Errorf("Expected peer NodeID 2, got %d", peer.NodeID)
	}

	if peer.LastTimestamp != 1000 {
		t.Errorf("Expected peer timestamp 1000, got %d", peer.LastTimestamp)
	}

	if peer.LastSequence != 1 {
		t.Errorf("Expected peer sequence 1, got %d", peer.LastSequence)
	}

	if !peer.IsHealthy {
		t.Error("Expected peer to be healthy")
	}
}

func TestPeerMonitor_Liveness(t *testing.T) {
	logger := logr.Discard()
	monitor := newPeerMonitor(1, 1, nil, logger) // 1 second timeout

	// Update a peer
	monitor.updatePeer(2, 1000, 1)

	// Should be healthy initially
	if count := monitor.getHealthyPeerCount(); count != 1 {
		t.Errorf("Expected 1 healthy peer initially, got %d", count)
	}

	// Wait for timeout
	time.Sleep(1100 * time.Millisecond)

	// Check liveness
	monitor.checkPeerLiveness()

	// Should now be unhealthy
	if count := monitor.getHealthyPeerCount(); count != 0 {
		t.Errorf("Expected 0 healthy peers after timeout, got %d", count)
	}

	// Update peer again
	monitor.updatePeer(2, 2000, 2)

	// Should be healthy again
	if count := monitor.getHealthyPeerCount(); count != 1 {
		t.Errorf("Expected 1 healthy peer after update, got %d", count)
	}
}

func TestPeerMonitor_SequenceValidation(t *testing.T) {
	logger := logr.Discard()
	monitor := newPeerMonitor(30, 1, nil, logger)

	// Update a peer with sequence 5
	monitor.updatePeer(2, 1000, 5)

	peers := monitor.getPeerStatus()
	peer := peers[2]
	if peer.LastSequence != 5 {
		t.Errorf("Expected sequence 5, got %d", peer.LastSequence)
	}

	// Update with older sequence (should be ignored)
	monitor.updatePeer(2, 1000, 3)

	peers = monitor.getPeerStatus()
	peer = peers[2]
	if peer.LastSequence != 5 {
		t.Errorf("Expected sequence to remain 5, got %d", peer.LastSequence)
	}

	// Update with newer sequence (should be accepted)
	monitor.updatePeer(2, 1000, 7)

	peers = monitor.getPeerStatus()
	peer = peers[2]
	if peer.LastSequence != 7 {
		t.Errorf("Expected sequence 7, got %d", peer.LastSequence)
	}
}

func TestSBRAgent_ReadPeerHeartbeat(t *testing.T) {

	agent, _, mockDevice, cleanup := createTestSBRAgent(t, 8081)
	defer cleanup()

	// Initially, should return no error for empty slot
	err := agent.readPeerHeartbeat(2)
	if err != nil {
		t.Errorf("Expected no error for empty slot, got: %v", err)
	}

	// Write a heartbeat message from peer node 2
	timestamp := uint64(time.Now().UnixNano())
	sequence := uint64(100)
	err = mockDevice.WritePeerHeartbeat(2, timestamp, sequence)
	if err != nil {
		t.Fatalf("Failed to write peer heartbeat: %v", err)
	}

	// Now reading should succeed and update peer status
	err = agent.readPeerHeartbeat(2)
	if err != nil {
		t.Errorf("Failed to read peer heartbeat: %v", err)
	}

	// Check that peer was updated
	peers := agent.peerMonitor.getPeerStatus()
	if len(peers) != 1 {
		t.Errorf("Expected 1 peer, got %d", len(peers))
	}

	peer, exists := peers[2]
	if !exists {
		t.Error("Expected peer 2 to exist")
	} else {
		if peer.LastTimestamp != timestamp {
			t.Errorf("Expected timestamp %d, got %d", timestamp, peer.LastTimestamp)
		}
		if peer.LastSequence != sequence {
			t.Errorf("Expected sequence %d, got %d", sequence, peer.LastSequence)
		}
	}
}

func TestSBRAgent_ReadPeerHeartbeat_InvalidMessage(t *testing.T) {
	agent, _, mockDevice, cleanup := createTestSBRAgent(t, 8081)
	defer cleanup()

	// Write invalid data to peer slot
	invalidData := []byte("invalid message data")
	slotOffset := int64(2) * sbdprotocol.SBD_SLOT_SIZE
	_, err := mockDevice.WriteAt(invalidData, slotOffset)
	if err != nil {
		t.Fatalf("Failed to write invalid data: %v", err)
	}

	// Should handle invalid data gracefully
	err = agent.readPeerHeartbeat(2)
	if err != nil {
		t.Errorf("Expected no error for invalid data, got: %v", err)
	}

	// Should not have created a peer entry
	peers := agent.peerMonitor.getPeerStatus()
	if len(peers) != 0 {
		t.Errorf("Expected 0 peers, got %d", len(peers))
	}
}

func TestSBRAgent_ReadPeerHeartbeat_DeviceError(t *testing.T) {
	agent, _, mockDevice, cleanup := createTestSBRAgent(t, 8081)
	defer cleanup()

	// Configure device to fail reads
	mockDevice.SetFailRead(true)

	// Should return error when device read fails
	err := agent.readPeerHeartbeat(2)
	if err == nil {
		t.Error("Expected error when device read fails")
	}
}

func TestSBRAgent_ReadPeerHeartbeat_NodeIDMismatch(t *testing.T) {
	agent, _, mockDevice, cleanup := createTestSBRAgent(t, 8081)
	defer cleanup()

	// Write a heartbeat message from node 5 in node 2's slot (mismatch)
	timestamp := uint64(time.Now().UnixNano())
	sequence := uint64(100)

	// Create heartbeat with wrong node ID
	header := sbdprotocol.NewHeartbeat(5, sequence) // Node 5's message
	header.Timestamp = timestamp
	heartbeatMsg := sbdprotocol.SBDHeartbeatMessage{Header: header}
	msgBytes, err := sbdprotocol.MarshalHeartbeat(heartbeatMsg)
	if err != nil {
		t.Fatalf("Failed to marshal heartbeat: %v", err)
	}

	// Write to node 2's slot
	slotOffset := int64(2) * sbdprotocol.SBD_SLOT_SIZE
	_, err = mockDevice.WriteAt(msgBytes, slotOffset)
	if err != nil {
		t.Fatalf("Failed to write heartbeat: %v", err)
	}

	// Should handle node ID mismatch gracefully
	err = agent.readPeerHeartbeat(2)
	if err != nil {
		t.Errorf("Expected no error for node ID mismatch, got: %v", err)
	}

	// Should not have created a peer entry due to mismatch
	peers := agent.peerMonitor.getPeerStatus()
	if len(peers) != 0 {
		t.Errorf("Expected 0 peers due to node ID mismatch, got %d", len(peers))
	}
}

func TestSBRAgent_PeerMonitorLoop_Integration(t *testing.T) {
	agent, _, mockDevice, cleanup := createTestSBRAgent(t, 8081)
	defer cleanup()

	// reduce default setting in order to speed the test
	agent.peerMonitor.sbrTimeoutSeconds = 2

	// Write heartbeats for multiple peers
	err := mockDevice.WritePeerHeartbeat(2, 12345, 1)
	if err != nil {
		t.Fatalf("Failed to write peer 2 heartbeat: %v", err)
	}

	err = mockDevice.WritePeerHeartbeat(3, 12346, 1)
	if err != nil {
		t.Fatalf("Failed to write peer 3 heartbeat: %v", err)
	}

	// Start the peer monitor loop
	go agent.peerMonitorLoop()

	// Wait for a few check cycles
	time.Sleep(agent.peerCheckInterval * 2)

	// Check that peers were discovered
	peers := agent.peerMonitor.getPeerStatus()
	if len(peers) != 2 {
		t.Errorf("Expected 2 peers, got %d", len(peers))
	}

	// Refresh the heartbeats
	err = mockDevice.WritePeerHeartbeat(2, 12345, 1)
	if err != nil {
		t.Fatalf("Failed to write peer 2 heartbeat: %v", err)
	}

	err = mockDevice.WritePeerHeartbeat(3, 12346, 1)
	if err != nil {
		t.Fatalf("Failed to write peer 3 heartbeat: %v", err)
	}

	// Check healthy peer count
	if count := agent.peerMonitor.getHealthyPeerCount(); count != 2 {
		for peerID, peer := range peers {
			t.Errorf("Peer %d: %+v", peerID, peer)
		}
		t.Errorf("Expected 2 healthy peers, got %d", count)
	}

	// Wait for peers to become unhealthy (1 second timeout + check interval)
	heartbeatInterval := time.Duration(agent.peerMonitor.sbrTimeoutSeconds) / 2 * time.Second
	timeout := heartbeatInterval * time.Duration(MaxConsecutiveFailures)
	time.Sleep(timeout + time.Second)

	// Should now have 0 healthy peers
	if count := agent.peerMonitor.getHealthyPeerCount(); count != 0 {
		t.Errorf("Expected 0 healthy peers after %vs timeout, got %d", agent.peerMonitor.sbrTimeoutSeconds, count)
		for peerID, peer := range peers {
			t.Errorf("Peer %d: %+v", peerID, peer)
		}
	}
}

func TestSBRAgent_NewSBRAgent(t *testing.T) {
	agent, _, _, cleanup := createTestSBRAgent(t, 8081)
	defer cleanup()

	// Verify configuration
	if agent.nodeName != "test-node" {
		t.Errorf("Expected node name 'test-node', got '%s'", agent.nodeName)
	}
	// NodeID is now assigned by hash-based NodeManager, so verify it's within valid range
	if agent.nodeID < 1 || agent.nodeID > 255 {
		t.Errorf("Expected node ID in range [1, 255], got %d", agent.nodeID)
	}
	if agent.petInterval != 1*time.Second {
		t.Errorf("Expected pet interval 1s, got %v", agent.petInterval)
	}

	// Test invalid configurations
	invalidWatchdog := mocks.NewMockWatchdog("")
	_, err := NewSBRAgentWithWatchdog(invalidWatchdog, "/dev/invalid-sbr", "", "test-cluster", 0, 0, 0, 0, 0, 0,
		"invalid", 8087, 10*time.Minute, true, 2*time.Second, testutils.NewFakeClient(t),
		&rest.Config{}, createManagerPrefix(), false, nil)
	if err == nil {
		t.Error("Expected error for invalid configuration")
	}
}

func TestSBRAgent_WriteHeartbeatToSBR(t *testing.T) {
	agent, _, mockDevice, cleanup := createTestSBRAgent(t, 8081)
	defer cleanup()
	// Write heartbeat
	err := agent.writeHeartbeatToSBR()
	if err != nil {
		t.Fatalf("Failed to write heartbeat: %v", err)
	}

	// Verify the heartbeat was written to the correct slot
	// Use the actual assigned nodeID from the agent (not hardcoded 5)
	slotOffset := int64(agent.nodeID) * sbdprotocol.SBD_SLOT_SIZE
	slotData := make([]byte, sbdprotocol.SBD_SLOT_SIZE)
	n, err := mockDevice.ReadAt(slotData, slotOffset)
	if err != nil {
		t.Fatalf("Failed to read slot data: %v", err)
	}
	if n != sbdprotocol.SBD_SLOT_SIZE {
		t.Fatalf("Expected to read %d bytes, got %d", sbdprotocol.SBD_SLOT_SIZE, n)
	}

	// Unmarshal and verify the message
	header, err := sbdprotocol.Unmarshal(slotData[:sbdprotocol.SBD_HEADER_SIZE])
	if err != nil {
		t.Fatalf("Failed to unmarshal heartbeat header: %v", err)
	}

	if header.NodeID != agent.nodeID {
		t.Errorf("Expected node ID %d, got %d", agent.nodeID, header.NodeID)
	}
	if header.Type != sbdprotocol.SBD_MSG_TYPE_HEARTBEAT {
		t.Errorf("Expected heartbeat message type, got %d", header.Type)
	}
	if header.Sequence != 1 {
		t.Errorf("Expected sequence 1, got %d", header.Sequence)
	}
}

func TestSBRAgent_WriteHeartbeatToSBR_DeviceError(t *testing.T) {
	agent, _, mockDevice, cleanup := createTestSBRAgent(t, 8089)
	defer cleanup()

	// Configure device to fail writes
	mockDevice.SetFailWrite(true)

	// Should return error when device write fails
	err := agent.writeHeartbeatToSBR()
	if err == nil {
		t.Error("Expected error when device write fails")
	}
}

func TestSBRAgent_WriteHeartbeatToSBR_SyncError(t *testing.T) {
	agent, _, mockDevice, cleanup := createTestSBRAgent(t, 8090)
	defer cleanup()

	// Configure device to fail sync
	mockDevice.SetFailSync(true)

	// Should return error when device sync fails
	err := agent.writeHeartbeatToSBR()
	if err == nil {
		t.Error("Expected error when device sync fails")
	}
}

func TestSBRAgent_SBRHealthStatus(t *testing.T) {
	agent, _, _, cleanup := createTestSBRAgent(t, 8091)
	defer cleanup()

	// Initially should be false
	if agent.isSBRHealthy() {
		t.Error("Expected SBR to be initially unhealthy")
	}

	// Set healthy
	agent.setSBRHealthy(true)
	if !agent.isSBRHealthy() {
		t.Error("Expected SBR to be healthy after setting")
	}

	// Set unhealthy
	agent.setSBRHealthy(false)
	if agent.isSBRHealthy() {
		t.Error("Expected SBR to be unhealthy after setting")
	}
}

func TestSBRAgent_HeartbeatSequence(t *testing.T) {
	agent, _, _, cleanup := createTestSBRAgent(t, 8081)
	defer cleanup()

	// Get initial sequence numbers
	seq1 := agent.getNextHeartbeatSequence()
	seq2 := agent.getNextHeartbeatSequence()
	seq3 := agent.getNextHeartbeatSequence()

	// Should increment
	if seq1 != 1 {
		t.Errorf("Expected first sequence to be 1, got %d", seq1)
	}
	if seq2 != 2 {
		t.Errorf("Expected second sequence to be 2, got %d", seq2)
	}
	if seq3 != 3 {
		t.Errorf("Expected third sequence to be 3, got %d", seq3)
	}
}

func TestEnvironmentVariables(t *testing.T) {
	// Test getNodeNameFromEnv
	t.Run("getNodeNameFromEnv", func(t *testing.T) {
		// Clear environment
		_ = os.Unsetenv("NODE_NAME")
		_ = os.Unsetenv("HOSTNAME")
		_ = os.Unsetenv("NODENAME")

		// Set NODE_NAME
		_ = os.Setenv("NODE_NAME", "test-env-node")
		defer func() { _ = os.Unsetenv("NODE_NAME") }()

		nodeName := getNodeNameFromEnv()
		if nodeName != "test-env-node" {
			t.Errorf("Expected 'test-env-node', got '%s'", nodeName)
		}
	})

	// Test getNodeIDFromEnv
	t.Run("getNodeIDFromEnv", func(t *testing.T) {
		// Clear environment
		_ = os.Unsetenv("SBR_NODE_ID")
		_ = os.Unsetenv("NODE_ID")

		// Set SBR_NODE_ID
		_ = os.Setenv("SBR_NODE_ID", "5")
		defer func() { _ = os.Unsetenv("SBR_NODE_ID") }()

		nodeID := getNodeIDFromEnv()
		if nodeID != 5 {
			t.Errorf("Expected 5, got %d", nodeID)
		}
	})

	// Test getSBRTimeoutFromEnv
	t.Run("getSBRTimeoutFromEnv", func(t *testing.T) {
		// Clear environment
		_ = os.Unsetenv("SBR_TIMEOUT_SECONDS")
		_ = os.Unsetenv("SBR_TIMEOUT")

		// Set SBR_TIMEOUT_SECONDS
		_ = os.Setenv("SBR_TIMEOUT_SECONDS", "60")
		defer func() { _ = os.Unsetenv("SBR_TIMEOUT_SECONDS") }()

		timeout := getSBRTimeoutFromEnv()
		if timeout != 60 {
			t.Errorf("Expected 60, got %d", timeout)
		}
	})
}

// Benchmark tests
func BenchmarkSBRAgent_WriteHeartbeat(b *testing.B) {
	mockWatchdog := mocks.NewMockWatchdog("/dev/watchdog")
	mockDevice := mocks.NewMockBlockDevice("/dev/mock-sbr", int(sbdprotocol.SBD_MAX_NODES*sbdprotocol.SBD_SLOT_SIZE))

	// Create temporary SBR device file
	tmpDir := b.TempDir()
	sbrPath := tmpDir + "/test-sbr"
	if err := os.WriteFile(sbrPath, make([]byte, 1024*1024), 0644); err != nil {
		b.Fatalf("Failed to create test SBR device: %v", err)
	}

	agent, err := NewSBRAgentWithWatchdog(mockWatchdog, sbrPath, "test-node", "test-cluster", 1,
		30*time.Second, 5*time.Second, 15*time.Second, 5*time.Second, 30, "panic", 8080,
		10*time.Minute, true, 2*time.Second, testutils.NewFakeClient(b), &rest.Config{}, createManagerPrefix(), false, nil)
	if err != nil {
		b.Fatalf("Failed to create agent: %v", err)
	}
	defer func() { _ = agent.Stop() }()

	agent.setSBRDevices(mockDevice, mockDevice)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := agent.writeHeartbeatToSBR(); err != nil {
			b.Fatalf("Failed to write heartbeat: %v", err)
		}
	}
}

func BenchmarkSBRAgent_ReadPeerHeartbeat(b *testing.B) {
	mockWatchdog := mocks.NewMockWatchdog("/dev/watchdog")
	mockDevice := mocks.NewMockBlockDevice("/dev/mock-sbr", int(sbdprotocol.SBD_MAX_NODES*sbdprotocol.SBD_SLOT_SIZE))

	// Create temporary SBR device file
	tmpDir := b.TempDir()
	sbrPath := tmpDir + "/test-sbr"
	if err := os.WriteFile(sbrPath, make([]byte, 1024*1024), 0644); err != nil {
		b.Fatalf("Failed to create test SBR device: %v", err)
	}

	agent, err := NewSBRAgentWithWatchdog(mockWatchdog, sbrPath, "test-node", "test-cluster", 1,
		30*time.Second, 5*time.Second, 15*time.Second, 5*time.Second, 30, "panic", 8080,
		10*time.Minute, true, 2*time.Second, testutils.NewFakeClient(b), &rest.Config{}, createManagerPrefix(), false, nil)
	if err != nil {
		b.Fatalf("Failed to create agent: %v", err)
	}
	defer func() { _ = agent.Stop() }()

	agent.setSBRDevices(mockDevice, mockDevice)

	// Write a peer heartbeat
	err = mockDevice.WritePeerHeartbeat(2, 12345, 1)
	if err != nil {
		b.Fatalf("Failed to write peer heartbeat: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := agent.readPeerHeartbeat(2); err != nil {
			b.Fatalf("Failed to read peer heartbeat: %v", err)
		}
	}
}

func BenchmarkPeerMonitor_updatePeer(b *testing.B) {
	logger := logr.Discard()
	monitor := newPeerMonitor(30, 1, nil, logger)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		monitor.updatePeer(2, uint64(i), uint64(i))
	}
}

func TestSBRAgent_ReadOwnSlotForFenceMessage(t *testing.T) {
	agent, _, _, cleanup := createTestSBRAgent(t, 8081)
	defer cleanup()

	// Get the fence device (different from heartbeat device)
	mockFenceDevice := agent.fenceDevice.(*mocks.MockBlockDevice)

	// Initially, no fence message should be found
	err := agent.readOwnSlotForFenceMessage()
	if err != nil {
		t.Errorf("Expected no error for empty slot, got: %v", err)
	}

	// Write a fence message targeting this node to the FENCE device
	// Use the actual assigned nodeID from the agent (not hardcoded 3)
	err = mockFenceDevice.WriteFenceMessage(2, agent.nodeID, 100, sbdprotocol.FENCE_REASON_HEARTBEAT_TIMEOUT)
	if err != nil {
		t.Fatalf("Failed to write fence message: %v", err)
	}

	// Reading own slot should detect fence message and trigger self-fence
	// We expect this to panic, so we'll catch it
	defer func() {
		if r := recover(); r != nil {
			// Expected panic due to self-fencing
			if !strings.Contains(fmt.Sprintf("%v", r), "Self-fencing:") {
				t.Errorf("Expected self-fencing panic, got: %v", r)
			}
		} else {
			t.Error("Expected panic due to self-fencing, but no panic occurred")
		}
	}()

	// This should trigger self-fencing and panic
	_ = agent.readOwnSlotForFenceMessage()
	// Should not reach here due to panic
	t.Error("Expected function to panic due to self-fencing")
}

func TestSBRAgent_ReadOwnSlotForFenceMessage_WrongTarget(t *testing.T) {
	agent, _, _, cleanup := createTestSBRAgent(t, 8081)
	defer cleanup()

	// Get the fence device (different from heartbeat device)
	mockFenceDevice := agent.fenceDevice.(*mocks.MockBlockDevice)

	// Write a fence message targeting a different node to the fence device
	err := mockFenceDevice.WriteFenceMessage(2, 5, 100, sbdprotocol.FENCE_REASON_MANUAL)
	if err != nil {
		t.Fatalf("Failed to write fence message: %v", err)
	}

	// Reading own slot should not trigger self-fence (wrong target)
	err = agent.readOwnSlotForFenceMessage()
	if err != nil {
		t.Errorf("Expected no error for fence message targeting different node, got: %v", err)
	}

	// Verify self-fence was not triggered
	if agent.isSelfFenceDetected() {
		t.Error("Expected self-fence not to be triggered for wrong target")
	}
}

func TestSBRAgent_SelfFenceStatus(t *testing.T) {
	agent, _, _, cleanup := createTestSBRAgent(t, 8095)
	defer cleanup()

	// Initially should not be self-fenced
	if agent.isSelfFenceDetected() {
		t.Error("Expected self-fence to be initially false")
	}

	// Set self-fence detected
	agent.setSelfFenceDetected(true)
	if !agent.isSelfFenceDetected() {
		t.Error("Expected self-fence to be true after setting")
	}

	// Reset self-fence
	agent.setSelfFenceDetected(false)
	if agent.isSelfFenceDetected() {
		t.Error("Expected self-fence to be false after resetting")
	}
}

func TestSBRAgent_WatchdogLoop_WithSelfFence(t *testing.T) {
	// Initialize logger for tests
	if err := initializeLogger("info"); err != nil {
		t.Fatalf("Failed to initialize logger: %v", err)
	}

	// Create mock watchdog and SBR device
	agent, mockWatchdog, _, cleanup := createTestSBRAgent(t, 8081)
	defer cleanup()

	// Set self-fence detected
	agent.setSelfFenceDetected(true)

	// Start the watchdog loop in a goroutine
	go agent.watchdogLoop()

	// Wait a bit to ensure the loop starts
	time.Sleep(100 * time.Millisecond)

	// Stop the agent
	agent.cancel()

	// Wait a bit for the loop to stop
	time.Sleep(100 * time.Millisecond)

	// Verify watchdog was not pet when self-fence is detected
	if mockWatchdog.GetPetCount() > 0 {
		t.Errorf("Expected watchdog not to be pet when self-fence detected, but it was pet %d times",
			mockWatchdog.GetPetCount())
	}
}

func TestSBRAgent_FileLockingConfiguration(t *testing.T) {
	mockWatchdog := mocks.NewMockWatchdog("/dev/watchdog")

	// Test with file locking enabled
	t.Run("FileLockingEnabled", func(t *testing.T) {

		agent, _, _, cleanup := createTestSBRAgent(t, 8081)
		defer cleanup()

		// Verify file locking is enabled via NodeManager
		if agent.nodeManager == nil {
			t.Error("Expected NodeManager to be initialized")
		} else if !agent.nodeManager.IsFileLockingEnabled() {
			t.Error("Expected file locking to be enabled")
		}

		// Verify coordination strategy
		if agent.nodeManager != nil {
			strategy := agent.nodeManager.GetCoordinationStrategy()
			if strategy != "file-locking" && strategy != "jitter-fallback" {
				t.Errorf("Expected file-locking or jitter-fallback strategy, got: %s", strategy)
			}
		}
	})

	// Test with file locking disabled
	t.Run("FileLockingDisabled", func(t *testing.T) {
		agent, _, _, cleanup := createTestSBRAgentWithFileLocking(t, "test-node", 8082, false)
		defer cleanup()

		// Verify file locking is disabled via NodeManager
		if agent.nodeManager == nil {
			t.Error("Expected NodeManager to be initialized")
		} else if agent.nodeManager.IsFileLockingEnabled() {
			t.Error("Expected file locking to be disabled")
		}

		// Verify coordination strategy
		if agent.nodeManager != nil {
			strategy := agent.nodeManager.GetCoordinationStrategy()
			if strategy != "jitter-only" {
				t.Errorf("Expected jitter-only strategy, got: %s", strategy)
			}
		}
	})

	// Test SBR device is always required (no more watchdog-only mode)
	t.Run("SBRDeviceRequired", func(t *testing.T) {
		// Try to create agent with empty SBR device path should fail
		_, err := NewSBRAgentWithWatchdog(mockWatchdog, "", "test-node", "test-cluster", 1,
			1*time.Second, 1*time.Second, 1*time.Second, 1*time.Second, 30, "panic", 8202, 10*time.Minute, false,
			2*time.Second, testutils.NewFakeClient(t), &rest.Config{}, createManagerPrefix(), false, nil)
		if err == nil {
			t.Error("Expected error when creating agent with empty SBR device path")
		}

		if !strings.Contains(err.Error(), "heartbeat device path cannot be empty") {
			t.Errorf("Expected error about empty heartbeat device path, but got: %v", err)
		}
	})
}

// Fence flow with real SBR agent (RunUntilShutdown). Uses the envtest and k8sClient
// from the Agent Suite (suite_test.go). Temp files + blockdevice populate the node table
// so the agent's node manager resolves slot IDs; setSBRDevices then uses mocks for I/O.
var _ = Describe("Fence flow with real SBR agent", func() {
	const (
		fenceFlowTargetNode   = "worker-2"
		fenceFlowSBRTimeout   = uint(2)
		fenceFlowMetricsPort  = 9655
		detectOnlyMetricsPort = 9656
	)

	// setupFenceFlowBase creates worker-2 node, temp dir with sbr/fence files, and node manager;
	// returns tmpDir, sbrPath, fencePath, worker1ID, worker2ID. Registers DeferCleanup for node and dir.
	const fenceFlowBasePrefix = "fence-flow-"
	setupFenceFlowBase := func() (tmpDir, sbrPath, fencePath string, worker1ID, worker2ID uint16) {
		By("Creating target node worker-2")
		workerNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: fenceFlowTargetNode}}
		Expect(k8sClient.Create(ctx, workerNode)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, workerNode) })

		// The remediation reconciler gates fencing on StorageValidation.ConcurrentWriteable being true on the owning
		// StorageBasedRemediationConfig
		By("Creating a StorageBasedRemediationConfig with StorageValidation.ConcurrentWriteable=true for fencing to be gated on")
		sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
			ObjectMeta: metav1.ObjectMeta{
				Name:      fmt.Sprintf("%s%d", fenceFlowBasePrefix, time.Now().UnixNano()),
				Namespace: "default",
			},
		}
		Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())
		sbrConfig.Status.StorageValidation = &medik8sv1alpha1.StorageValidationStatus{ConcurrentWriteable: new(true)}
		Expect(k8sClient.Status().Update(ctx, sbrConfig)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, sbrConfig) })

		By("Creating temp files for agent node manager slot table")
		var err error
		tmpDir, err = os.MkdirTemp("", fenceFlowBasePrefix)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(tmpDir) })

		sbrPath = filepath.Join(tmpDir, "sbr")
		fencePath = filepath.Join(tmpDir, "sbr-fence")
		Expect(os.WriteFile(sbrPath, make([]byte, 1024*1024), 0644)).To(Succeed())
		Expect(os.WriteFile(fencePath, make([]byte, 1024*1024), 0644)).To(Succeed())

		heartbeatDevice, err := blockdevice.OpenWithTimeout(sbrPath, 2*time.Second, logr.Discard())
		Expect(err).NotTo(HaveOccurred())
		nmConfig := sbdprotocol.NodeManagerConfig{
			ClusterName:        "test-cluster",
			SyncInterval:       30 * time.Second,
			StaleNodeTimeout:   10 * time.Minute,
			Logger:             logr.Discard(),
			FileLockingEnabled: true,
		}
		nm, err := sbdprotocol.NewNodeManager(heartbeatDevice, nmConfig)
		Expect(err).NotTo(HaveOccurred())
		worker1ID, err = nm.GetNodeIDForNode("worker-1")
		Expect(err).NotTo(HaveOccurred())
		worker2ID, err = nm.GetNodeIDForNode("worker-2")
		Expect(err).NotTo(HaveOccurred())
		Expect(heartbeatDevice.Close()).To(Succeed())
		return tmpDir, sbrPath, fencePath, worker1ID, worker2ID
	}

	// startFenceFlowAgent starts the agent in a goroutine and registers cleanup to send SIGTERM.
	startFenceFlowAgent := func(agent *SBRAgent) {
		sigChan := make(chan os.Signal, 1)
		agentErr := make(chan error, 1)
		go func() { agentErr <- agent.RunUntilShutdown(sigChan) }()
		DeferCleanup(func() {
			sigChan <- syscall.SIGTERM
			select {
			case <-agentErr:
			case <-time.After(15 * time.Second):
			}
		})
	}

	// deferFenceFlowPeerTestGlobals overrides package globals for the peer fence DescribeTable.
	// DeferCleanup restores them when the table row (spec) finishes, not when this returns.
	deferFenceFlowPeerTestGlobals := func(maxFailures int) (heartbeat, staleAgeForTest time.Duration) {
		oldMax := MaxConsecutiveFailures
		MaxConsecutiveFailures = maxFailures
		DeferCleanup(func() { MaxConsecutiveFailures = oldMax })

		// Match agent peer math: heartbeat = sbrTimeoutSeconds/2 (see peerMonitor.checkPeerLiveness).
		heartbeat = time.Duration(fenceFlowSBRTimeout/2) * time.Second
		staleAgeForTest = heartbeat * time.Duration(maxFailures+1)
		oldStale := sbrUnhealthyConditionStaleAge
		sbrUnhealthyConditionStaleAge = staleAgeForTest
		DeferCleanup(func() { sbrUnhealthyConditionStaleAge = oldStale })
		return heartbeat, staleAgeForTest
	}

	// fenceFlowPeerConditionTiming derives Consistently/Eventually windows from heartbeat and staleAgeForTest
	// returned by deferFenceFlowPeerTestGlobals. peerCheckInterval must match NewSBRAgentWithWatchdog in the peer fence flow.
	fenceFlowPeerConditionTiming := func(maxFailures int, heartbeat, staleAgeForTest time.Duration) (
		notTrueMinDuration, waitConditionTrueMax, waitUnknownMax time.Duration,
	) {
		const peerCheckInterval = 1 * time.Second
		buffer := time.Second
		notTrueMinDuration = heartbeat*time.Duration(maxFailures-1) - buffer
		waitConditionTrueMax = heartbeat*time.Duration(maxFailures+1) + buffer - notTrueMinDuration
		waitUnknownMax = staleAgeForTest + 5*peerCheckInterval + 10*time.Second
		return notTrueMinDuration, waitConditionTrueMax, waitUnknownMax
	}

	Context("when agent sets SBRStorageUnhealthy and controller reconciles", func() {
		DescribeTable("peer heartbeat loss leads to HEARTBEAT_TIMEOUT fence on shared device",
			func(maxFailures int) {
				// Override peer threshold and unhealthy stale-age for this table row; DeferCleanup restores both at spec end.
				heartbeat, staleAgeForTest := deferFenceFlowPeerTestGlobals(maxFailures)
				minDurationBeforePeerDownDetection, maxDurationForPeerDownDetection, maxDurationForStaleCondition :=
					fenceFlowPeerConditionTiming(maxFailures, heartbeat, staleAgeForTest)

				tmpDir, sbrPath, fencePath, worker1ID, worker2ID := setupFenceFlowBase()

				// Scenario: both peers appear healthy on the mock device before worker-1 observes them.
				By("Writing initial heartbeats for worker-1 and worker-2 on mock devices")
				mockHeartbeatDevice := mocks.NewMockBlockDevice("/tmp/fence-test-heartbeat", 1024*1024)
				mockFenceDevice := mocks.NewMockBlockDevice("/tmp/fence-test-fence", 1024*1024)
				ts := uint64(time.Now().UnixNano())
				for round := 0; round < 3; round++ {
					Expect(mockHeartbeatDevice.WritePeerHeartbeat(worker1ID, ts+uint64(round), uint64(round+1))).To(Succeed())
					Expect(mockHeartbeatDevice.WritePeerHeartbeat(worker2ID, ts+uint64(round), uint64(round+1))).To(Succeed())
				}

				// Scenario: worker-1 runs with real peer loop; heartbeat interval matches fenceFlowSBRTimeout/2.
				By("Creating real SBR agent and starting RunUntilShutdown")
				mockWatchdog := mocks.NewMockWatchdog(filepath.Join(tmpDir, "watchdog"))
				agent, err := NewSBRAgentWithWatchdog(mockWatchdog, sbrPath, "worker-1", "test-cluster", worker1ID,
					1*time.Second, 1*time.Second, 1*time.Second, 1*time.Second, fenceFlowSBRTimeout, "panic", fenceFlowMetricsPort,
					10*time.Minute, true, 2*time.Second,
					k8sClient, cfg, createManagerPrefix(), false, nil)
				Expect(err).NotTo(HaveOccurred())
				agent.setSBRDevices(mockHeartbeatDevice, mockFenceDevice)
				startFenceFlowAgent(agent)

				// Scenario: no remediation signal while peer heartbeats are still valid.
				By("Letting agent run a few peer loops so it sees both workers")
				Consistently(func(g Gomega) bool {
					node := &corev1.Node{}
					g.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: fenceFlowTargetNode}, node)).To(Succeed())
					return isConditionExist(node.Status.Conditions, medik8sv1alpha1.NodeConditionSBRStorageUnhealthy, corev1.ConditionTrue)
				}, 3*time.Second, 500*time.Millisecond).Should(BeFalse(), "agent should not set SBRStorageUnhealthy on worker-2")

				// Scenario: worker-2 disappears from the device; worker-1 should not flip True instantly.
				By("Simulating worker-2 agent stopping (zero out its slot)")
				slotOffset := int64(worker2ID) * sbdprotocol.SBD_SLOT_SIZE
				_, err = mockHeartbeatDevice.WriteAt(make([]byte, sbdprotocol.SBD_SLOT_SIZE), slotOffset)
				Expect(err).NotTo(HaveOccurred())

				// Timing: buffer avoids racing checkPeerLiveness (> maxFailures*heartbeat); see fenceFlowPeerConditionTiming.
				By("Peer should not report SBRStorageUnhealthy=True immediately (missed-heartbeat gate)")
				Consistently(func(g Gomega) bool {
					node := &corev1.Node{}
					g.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: fenceFlowTargetNode}, node)).To(Succeed())
					return isConditionExist(node.Status.Conditions, medik8sv1alpha1.NodeConditionSBRStorageUnhealthy, corev1.ConditionTrue)
				}, minDurationBeforePeerDownDetection, 500*time.Millisecond).Should(BeFalse(),
					"condition True should not appear before enough heartbeats have been missed")

				// Scenario: after thresholds, worker-1 sets SBRStorageUnhealthy=True so NHC can create remediation.
				By("Waiting for SBRStorageUnhealthy=True on worker-2 after peer-down thresholds")
				Eventually(func(g Gomega) bool {
					node := &corev1.Node{}
					g.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: fenceFlowTargetNode}, node)).To(Succeed())
					return isConditionExist(node.Status.Conditions, medik8sv1alpha1.NodeConditionSBRStorageUnhealthy, corev1.ConditionTrue)
				}, maxDurationForPeerDownDetection, 500*time.Millisecond).Should(BeTrue(), "agent should set SBRStorageUnhealthy on worker-2")

				// Scenario: NHC creates StorageBasedRemediation named like the node once condition is True.
				By("Simulating NHC creating StorageBasedRemediation after observing the condition")
				sbr := &medik8sv1alpha1.StorageBasedRemediation{
					ObjectMeta: metav1.ObjectMeta{Name: fenceFlowTargetNode, Namespace: "default"},
					Spec:       medik8sv1alpha1.StorageBasedRemediationSpec{},
				}
				Expect(k8sClient.Create(ctx, sbr)).To(Succeed())
				DeferCleanup(func() {
					_ = client.IgnoreNotFound(k8sClient.Delete(ctx, sbr))
				})

				// Scenario: controller writes fence message to device; test reads fencePath (controller uses temp devices).
				By("Verifying controller wrote fence message (controller uses temp devices, so read from fencePath)")
				fenceFile, err := os.Open(fencePath)
				Expect(err).NotTo(HaveOccurred())
				DeferCleanup(func() { _ = fenceFile.Close() })

				Eventually(func() bool {
					for slotID := uint16(1); slotID <= sbdprotocol.SBD_MAX_NODES; slotID++ {
						slotData := make([]byte, sbdprotocol.SBD_SLOT_SIZE)
						n, err := fenceFile.ReadAt(slotData, int64(slotID)*sbdprotocol.SBD_SLOT_SIZE)
						if err != nil || n < sbdprotocol.SBD_HEADER_SIZE+3 {
							continue
						}
						fenceMsg, err := sbdprotocol.UnmarshalFence(slotData[:n])
						if err != nil {
							continue
						}
						if fenceMsg.Reason == sbdprotocol.FENCE_REASON_MANUAL {
							return true
						}
					}
					return false
				}, 15*time.Second, 500*time.Millisecond).Should(BeTrue(), "controller should write fence message with FENCE_REASON_MANUAL")

				// Scenario: stale True becomes Unknown so NHC can drop remediation and agent can recover.
				By("Waiting for SBRStorageUnhealthy=Unknown after stale age")
				Eventually(func(g Gomega) bool {
					node := &corev1.Node{}
					g.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: fenceFlowTargetNode}, node)).To(Succeed())
					return isConditionExist(node.Status.Conditions, medik8sv1alpha1.NodeConditionSBRStorageUnhealthy, corev1.ConditionUnknown)
				}, maxDurationForStaleCondition, 500*time.Millisecond).Should(BeTrue(), "agent should set SBRStorageUnhealthy to Unknown after stale age")

				// Scenario: peer heartbeats return; condition should clear to False.
				By("Simulating worker-2 recovering (write heartbeats again)")
				ts2 := uint64(time.Now().UnixNano())
				for round := 0; round < 3; round++ {
					Expect(mockHeartbeatDevice.WritePeerHeartbeat(worker2ID, ts2+uint64(round), uint64(round+100))).To(Succeed())
				}

				By("Waiting for SBRStorageUnhealthy condition to become False (recovered)")
				Eventually(func(g Gomega) bool {
					node := &corev1.Node{}
					g.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: fenceFlowTargetNode}, node)).To(Succeed())
					return isConditionExist(node.Status.Conditions, medik8sv1alpha1.NodeConditionSBRStorageUnhealthy, corev1.ConditionFalse)
				}, 15*time.Second, 500*time.Millisecond).Should(BeTrue(), "agent should set SBRStorageUnhealthy to False when peer recovers")

				// Scenario: remove CR before next table row reuses the same name.
				By("Deleting StorageBasedRemediation and waiting for removal so the next DescribeTable row can Create the same name")
				Expect(k8sClient.Delete(ctx, sbr)).To(Succeed())
				Eventually(func(g Gomega) {
					err := k8sClient.Get(ctx, types.NamespacedName{Name: fenceFlowTargetNode, Namespace: "default"},
						&medik8sv1alpha1.StorageBasedRemediation{})
					g.Expect(apierrors.IsNotFound(err)).To(BeTrue(), "remediation CR should be gone before the next table entry")
				}, 30*time.Second, 500*time.Millisecond).Should(Succeed())
			},
			Entry("writes FENCE_REASON_HEARTBEAT_TIMEOUT fence when max consecutive failures is 3", 3),
			Entry("writes FENCE_REASON_HEARTBEAT_TIMEOUT fence when max consecutive failures is package default", agent.DefaultMaxConsecutiveFailures),
		)
	})

	Context("detect-only mode", func() {
		It("should emit SBRUnhealthyDetectOnly and not SelfFenceInitiated or SBRUnhealthyWatchdogTimeout when SBR is unhealthy", func() {
			tmpDir, sbrPath, _, worker1ID, _ := setupFenceFlowBase()

			By("Creating mock devices and making heartbeat writes fail so SBR becomes unhealthy")
			mockHeartbeatDevice := mocks.NewMockBlockDevice("/tmp/detect-only-heartbeat", 1024*1024)
			mockFenceDevice := mocks.NewMockBlockDevice("/tmp/detect-only-fence", 1024*1024)
			mockHeartbeatDevice.SetFailWrite(true)

			By("Creating mock event recorder and StorageBasedRemediationConfig object for events")
			mockRecorder := mocks.NewMockEventRecorder()
			recorderObject := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "detect-only-test", Namespace: "default"},
			}

			By("Creating real SBR agent in detect-only mode and overriding recorder")
			mockWatchdog := mocks.NewMockWatchdog(filepath.Join(tmpDir, "watchdog"))
			agent, err := NewSBRAgentWithWatchdog(mockWatchdog, sbrPath, "worker-1", "test-cluster", worker1ID,
				1*time.Second, 1*time.Second, 1*time.Second, 1*time.Second, fenceFlowSBRTimeout, "panic", detectOnlyMetricsPort,
				10*time.Minute, true, 2*time.Second,
				k8sClient, cfg, createManagerPrefix(), true, nil)
			Expect(err).NotTo(HaveOccurred())
			agent.recorder = mockRecorder
			agent.recorderObject = recorderObject
			agent.setSBRDevices(mockHeartbeatDevice, mockFenceDevice)
			startFenceFlowAgent(agent)

			By("Running agent until SBR is marked unhealthy and watchdog loop emits detect-only event (~12s)")
			time.Sleep(12 * time.Second)

			By("Collecting events from mock recorder")
			events := mockRecorder.GetEvents()

			By("Verifying no remediation events: SelfFenceInitiated and SBRUnhealthyWatchdogTimeout must not be emitted")
			Expect(events).NotTo(ContainElement(HaveField(EventFieldReason, Equal(EventReasonSelfFenceInitiated))),
				"detect-only mode must not emit SelfFenceInitiated")
			Expect(events).NotTo(ContainElement(HaveField(EventFieldReason, Equal(EventReasonSBRUnhealthyWatchdogTimeout))),
				"detect-only mode must not emit SBRUnhealthyWatchdogTimeout (watchdog disarmed)")

			By("Verifying SBRUnhealthyDetectOnly was emitted when SBR became unhealthy")
			Expect(events).To(
				ContainElement(HaveField(EventFieldReason, Equal(EventReasonSBRUnhealthyDetectOnly))),
				"expected at least one SBRUnhealthyDetectOnly event when SBR unhealthy in detect-only mode")
		})
	})

	Context("SBR is unhealthy and not in detect-only mode", func() {
		const (
			fenceFlowUnhealthyMetricsPort = 9657
			fenceFlowUnhealthyPrefix      = "fence-flow-unhealthy-"
		)

		var (
			tmpDir                string
			sbrPath               string
			worker1ID, worker2ID  uint16
			mockHeartbeatDevice   *mocks.MockBlockDevice
			mockFenceDevice       *mocks.MockBlockDevice
			mockRecorder          *mocks.MockEventRecorder
			recorderObject        *medik8sv1alpha1.StorageBasedRemediationConfig
			agent                 *SBRAgent
			mockWatchdog          *mocks.MockWatchdog
			petCountWhenUnhealthy int
			controllerNamespace   string
		)

		// setupUnhealthyFenceFlow runs common setup: base env, devices, heartbeats, recorder, agent (with given client and reboot method), start, wait for healthy.
		setupUnhealthyFenceFlow := func(c client.Client, rebootMethod string) {
			tmpDir, sbrPath, _, worker1ID, worker2ID = setupFenceFlowBase()
			By("Writing initial heartbeats for worker-1 and worker-2 on mock devices")
			mockHeartbeatDevice = mocks.NewMockBlockDevice("/tmp/"+fenceFlowUnhealthyPrefix+"heartbeat", 1024*1024)
			mockFenceDevice = mocks.NewMockBlockDevice("/tmp/"+fenceFlowUnhealthyPrefix+"fence", 1024*1024)
			ts := uint64(time.Now().UnixNano())
			for round := 0; round < 3; round++ {
				Expect(mockHeartbeatDevice.WritePeerHeartbeat(worker1ID, ts+uint64(round), uint64(round+1))).To(Succeed())
				Expect(mockHeartbeatDevice.WritePeerHeartbeat(worker2ID, ts+uint64(round), uint64(round+1))).To(Succeed())
			}
			By("Creating mock event recorder and StorageBasedRemediationConfig for event verification")
			mockRecorder = mocks.NewMockEventRecorder()
			recorderObject = &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: fenceFlowUnhealthyPrefix + "config", Namespace: "default"},
			}
			By("Creating real SBR agent (not detect-only) and overriding recorder")
			mockWatchdog = mocks.NewMockWatchdog(filepath.Join(tmpDir, "watchdog"))
			var err error
			agent, err = NewSBRAgentWithWatchdog(mockWatchdog, sbrPath, "worker-1", "test-cluster", worker1ID,
				1*time.Second, 1*time.Second, 1*time.Second, 1*time.Second, fenceFlowSBRTimeout, rebootMethod, fenceFlowUnhealthyMetricsPort,
				10*time.Minute, true, 2*time.Second,
				c, cfg, controllerNamespace, false, nil)
			Expect(err).NotTo(HaveOccurred())
			agent.recorder = mockRecorder
			agent.recorderObject = recorderObject
			agent.setSBRDevices(mockHeartbeatDevice, mockFenceDevice)
			startFenceFlowAgent(agent)
			By("Waiting for agent to pet and SBR to be healthy (writes succeeding)")
			Eventually(func(g Gomega) {
				g.Expect(mockWatchdog.GetPetCount()).To(BeNumerically(">=", 1), "expected at least one pet when SBR healthy")
				g.Expect(agent.isSBRHealthy()).To(BeTrue(), "expected SBR to be healthy after successful writes")
			}, 15*time.Second, 500*time.Millisecond).Should(Succeed())
		}

		makeSBRUnhealthy := func() {
			By("Making heartbeat writes fail so SBR becomes unhealthy after MaxConsecutiveFailures")
			mockHeartbeatDevice.SetFailWrite(true)
			By("Waiting for SBR to become unhealthy (~7s at 1s heartbeat interval)")
			Eventually(func(g Gomega) {
				g.Expect(agent.isSBRHealthy()).To(BeFalse(), "expected SBR to be unhealthy after heartbeat write failures")
				petCountWhenUnhealthy = mockWatchdog.GetPetCount()
			}, 15*time.Second, 500*time.Millisecond).Should(Succeed())
		}

		When("no StorageBasedRemediation CR exists for this node", func() {
			BeforeEach(func() {
				controllerNamespace = createManagerPrefix()
				setupUnhealthyFenceFlow(k8sClient, "panic")
				makeSBRUnhealthy()
			})
			It("should pet watchdog and not trigger self-fence", func() {
				By("Verifying pet continues after SBR is unhealthy (no remediation CR -> agent still pets)")
				Eventually(func(g Gomega) {
					g.Expect(mockWatchdog.GetPetCount()).To(BeNumerically(">", petCountWhenUnhealthy),
						"expected at least one more pet after SBR became unhealthy (no CR path)")
				}, 5*time.Second, 500*time.Millisecond).Should(Succeed())
				By("Verifying fencing did not happen (no SelfFenceInitiated, no SBRUnhealthyWatchdogTimeout)")
				events := mockRecorder.GetEvents()
				Expect(events).NotTo(ContainElement(HaveField(EventFieldReason, Equal(EventReasonSelfFenceInitiated))),
					"fencing must not happen when no CR and agent pets watchdog")
				Expect(events).NotTo(ContainElement(HaveField(EventFieldReason, Equal(EventReasonSBRUnhealthyWatchdogTimeout))),
					"should not emit SBRUnhealthyWatchdogTimeout when we pet to avoid reboot")
			})
		})

		When("StorageBasedRemediation CR exists for this node", func() {
			BeforeEach(func() {
				controllerNamespace = createManagerPrefix()
				By("Creating namespace for remediation CR (CR created before agent, CR created after SBR is healthy)")
				ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: controllerNamespace}}
				Expect(k8sClient.Create(ctx, ns)).To(Succeed())
				DeferCleanup(func() { _ = k8sClient.Delete(ctx, ns) })
				setupUnhealthyFenceFlow(k8sClient, RebootMethodNone)
				By("Creating StorageBasedRemediation CR for this node now that SBR is healthy (so agent will trigger self-fence when unhealthy)")
				sbr := &medik8sv1alpha1.StorageBasedRemediation{
					ObjectMeta: metav1.ObjectMeta{Name: "worker-1", Namespace: controllerNamespace},
					Spec:       medik8sv1alpha1.StorageBasedRemediationSpec{},
				}
				Expect(k8sClient.Create(ctx, sbr)).To(Succeed())
				DeferCleanup(func() { _ = k8sClient.Delete(ctx, sbr) })
				makeSBRUnhealthy()
			})
			It("should trigger self-fence and not pet after unhealthy", func() {
				By("Verifying agent does not pet after SBR unhealthy when remediation CR exists (self-fence path)")
				Consistently(func(g Gomega) {
					g.Expect(mockWatchdog.GetPetCount()).To(Equal(petCountWhenUnhealthy),
						"expected no additional pets when SBR unhealthy and agent triggers self-fence")
				}, 5*time.Second, 500*time.Millisecond).Should(Succeed())
				By("Verifying SelfFenceInitiated was emitted (CR exists, trigger self-fence)")
				Expect(mockRecorder.GetEvents()).To(
					ContainElement(HaveField(EventFieldReason, Equal(EventReasonSelfFenceInitiated))),
					"expected SelfFenceInitiated when remediation CR exists and SBR unhealthy")
				By("Verifying SBRUnhealthyWatchdogTimeout was not emitted (self-fence path, not skip-pet path)")
				Expect(mockRecorder.GetEvents()).NotTo(
					ContainElement(HaveField(EventFieldReason, Equal(EventReasonSBRUnhealthyWatchdogTimeout))),
					"should not emit SBRUnhealthyWatchdogTimeout when triggering self-fence for existing CR")
			})
		})

		When("remediation CR check fails (API error)", func() {
			BeforeEach(func() {
				controllerNamespace = createManagerPrefix()
				By("Wrapping k8s client to fail Get(StorageBasedRemediation) for this node (simulate API unreachable)")
				failingClient := &failingRemediationGetClient{
					delegate:      k8sClient,
					failNamespace: controllerNamespace,
					failName:      "worker-1",
					err:           fmt.Errorf("simulated API unreachable"),
				}
				setupUnhealthyFenceFlow(failingClient, RebootMethodNone)
				makeSBRUnhealthy()
			})
			It("should trigger self-fence and emit SBRUnhealthySkipPetAPIError", func() {
				By("Verifying agent does not pet after SBR unhealthy when API check fails (self-fence path)")
				Consistently(func(g Gomega) {
					g.Expect(mockWatchdog.GetPetCount()).To(Equal(petCountWhenUnhealthy),
						"expected no additional pets when SBR unhealthy and we trigger self-fence")
				}, 5*time.Second, 500*time.Millisecond).Should(Succeed())
				By("Verifying SelfFenceInitiated was emitted (fail-safe: when API check fails we trigger self-fence)")
				Expect(mockRecorder.GetEvents()).To(
					ContainElement(HaveField(EventFieldReason, Equal(EventReasonSelfFenceInitiated))),
					"expected SelfFenceInitiated when remediation CR check fails (fail-safe behavior)")
				By("Verifying SBRUnhealthySkipPetAPIError was emitted (on a tick we hit handleWatchdogTickSBRUnhealthy with API error before self-fence)")
				Expect(mockRecorder.GetEvents()).To(
					ContainElement(HaveField(EventFieldReason, Equal(EventReasonSBRUnhealthySkipPetAPIError))),
					"expected SBRUnhealthySkipPetAPIError when remediation CR check fails")
				By("Verifying SBRUnhealthyWatchdogTimeout was not emitted (we use SBRUnhealthySkipPetAPIError for API failure path)")
				Expect(mockRecorder.GetEvents()).NotTo(
					ContainElement(HaveField(EventFieldReason, Equal(EventReasonSBRUnhealthyWatchdogTimeout))),
					"should not emit SBRUnhealthyWatchdogTimeout when we trigger self-fence on API error")
			})
		})
	})
})

func isConditionExist(conditions []corev1.NodeCondition, condType corev1.NodeConditionType, condStatus corev1.ConditionStatus) bool {
	for _, cond := range conditions {
		if cond.Type == condType {
			return cond.Status == condStatus
		}
	}
	return false
}

// Helper functions for TestSlot1Cleanup_* tests

// setupTestDevices creates temporary test device files and returns their paths
func setupTestDevices(t *testing.T) (tmpDir, heartbeatPath string) {
	tmpDir = t.TempDir()
	heartbeatPath = filepath.Join(tmpDir, "sbr-device")
	fencePath := filepath.Join(tmpDir, "sbr-device-fence")

	deviceSize := int(sbdprotocol.SBD_SLOT_SIZE * 256)
	if err := os.WriteFile(heartbeatPath, make([]byte, deviceSize), 0644); err != nil {
		t.Fatalf("Failed to create heartbeat device: %v", err)
	}
	if err := os.WriteFile(fencePath, make([]byte, deviceSize), 0644); err != nil {
		t.Fatalf("Failed to create fence device: %v", err)
	}
	return
}

// writePreflightDataToSlot1 writes pre-flight heartbeat data to slot 1
func writePreflightDataToSlot1(t *testing.T, heartbeatPath string) {
	preflightMsg := sbdprotocol.SBDHeartbeatMessage{
		Header: sbdprotocol.NewHeartbeat(DefaultNodeID, 1),
	}
	msgBytes, err := sbdprotocol.MarshalHeartbeat(preflightMsg)
	if err != nil {
		t.Fatalf("Failed to marshal pre-flight heartbeat: %v", err)
	}

	heartbeatFile, err := os.OpenFile(heartbeatPath, os.O_RDWR, 0644)
	if err != nil {
		t.Fatalf("Failed to open heartbeat file for writing: %v", err)
	}
	defer func() {
		if cerr := heartbeatFile.Close(); cerr != nil {
			t.Errorf("Failed to close heartbeat file: %v", cerr)
		}
	}()

	slot1Offset := int64(DefaultNodeID) * sbdprotocol.SBD_SLOT_SIZE
	if _, err := heartbeatFile.WriteAt(msgBytes, slot1Offset); err != nil {
		t.Fatalf("Failed to write pre-flight data: %v", err)
	}
}

// readSlot1Data reads and returns the data from slot 1
func readSlot1Data(t *testing.T, heartbeatPath string) []byte {
	slotData := make([]byte, sbdprotocol.SBD_SLOT_SIZE)
	heartbeatFile, err := os.Open(heartbeatPath)
	if err != nil {
		t.Fatalf("Failed to open heartbeat file for reading: %v", err)
	}
	defer func() {
		if cerr := heartbeatFile.Close(); cerr != nil {
			t.Errorf("Failed to close heartbeat file: %v", cerr)
		}
	}()

	slot1Offset := int64(DefaultNodeID) * sbdprotocol.SBD_SLOT_SIZE
	if _, err := heartbeatFile.ReadAt(slotData, slot1Offset); err != nil {
		t.Fatalf("Failed to read slot data: %v", err)
	}
	return slotData
}

// TestSlot1Cleanup_ClearWhenAssignedToDifferentNodeID tests that pre-flight test data
// in slot 1 is cleared after hash-based assignment when agent is assigned to a different nodeID (RHWA-1058)
func TestSlot1Cleanup_ClearWhenAssignedToDifferentNodeID(t *testing.T) {
	tmpDir, heartbeatPath := setupTestDevices(t)

	writePreflightDataToSlot1(t, heartbeatPath)

	// Verify pre-condition
	slotData := readSlot1Data(t, heartbeatPath)
	if sbdprotocol.IsEmptySlot(slotData[:sbdprotocol.SBD_HEADER_SIZE]) {
		t.Fatal("Pre-condition failed: slot 1 should have pre-flight data")
	}

	// Create agent with a node name that won't hash to slot 1
	mockWatchdog := mocks.NewMockWatchdog(tmpDir + "/watchdog")
	k8sClient := testutils.NewFakeClient(t)

	sbrAgent, err := NewSBRAgentWithWatchdog(
		mockWatchdog,
		heartbeatPath,
		"test-node-cleanup", // Won't hash to slot 1
		"test-cluster",
		1, 1*time.Second, 1*time.Second, 1*time.Second, 1*time.Second,
		30, "panic", 8888, 10*time.Minute, true, 2*time.Second,
		k8sClient, &rest.Config{}, createManagerPrefix(), false, nil,
	)
	if err != nil {
		t.Fatalf("Failed to create agent: %v", err)
	}
	t.Cleanup(func() {
		if err := sbrAgent.Stop(); err != nil {
			t.Errorf("Failed to stop agent: %v", err)
		}
	})

	// Verify slot 1 was cleared
	slotData = readSlot1Data(t, heartbeatPath)
	if !sbdprotocol.IsEmptySlot(slotData[:sbdprotocol.SBD_HEADER_SIZE]) {
		t.Errorf("Slot 1 should be cleared (agent got nodeID %d)", sbrAgent.nodeID)
	}

	// Verify entire slot is zeroed
	for i, b := range slotData {
		if b != 0 {
			t.Errorf("Slot 1 byte at offset %d is non-zero: 0x%02x", i, b)
			break
		}
	}
}

// TestSlot1Cleanup_PreserveWhenAssignedToNodeID1 tests that slot 1 is NOT cleared
// when the agent is assigned to nodeID=1 (RHWA-1058)
func TestSlot1Cleanup_PreserveWhenAssignedToNodeID1(t *testing.T) {
	tmpDir, heartbeatPath := setupTestDevices(t)

	writePreflightDataToSlot1(t, heartbeatPath)

	// Create agent with node name that hashes to slot 1
	mockWatchdog := mocks.NewMockWatchdog(tmpDir + "/watchdog")
	k8sClient := testutils.NewFakeClient(t)

	sbrAgent, err := NewSBRAgentWithWatchdog(
		mockWatchdog,
		heartbeatPath,
		"test-node-517", // Known to hash to slot 1 with cluster "test-cluster"
		"test-cluster",
		1, 1*time.Second, 1*time.Second, 1*time.Second, 1*time.Second,
		30, "panic", 8888, 10*time.Minute, true, 2*time.Second,
		k8sClient, &rest.Config{}, createManagerPrefix(), false, nil,
	)
	if err != nil {
		t.Fatalf("Failed to create agent: %v", err)
	}
	t.Cleanup(func() {
		if err := sbrAgent.Stop(); err != nil {
			t.Errorf("Failed to stop agent: %v", err)
		}
	})

	// Verify agent got slot 1
	if sbrAgent.nodeID != DefaultNodeID {
		t.Skipf("Node didn't hash to slot 1, cannot test (got nodeID=%d)", sbrAgent.nodeID)
	}

	// Verify slot 1 still has data (NOT cleared)
	slotData := readSlot1Data(t, heartbeatPath)
	if sbdprotocol.IsEmptySlot(slotData[:sbdprotocol.SBD_HEADER_SIZE]) {
		t.Error("Slot 1 should NOT be cleared when agent is assigned to nodeID=1")
	}

	// Verify it's still a valid heartbeat
	header, err := sbdprotocol.Unmarshal(slotData[:sbdprotocol.SBD_HEADER_SIZE])
	if err != nil {
		t.Fatalf("Failed to unmarshal slot 1 header: %v", err)
	}
	if header.NodeID != 1 {
		t.Errorf("Slot 1 should still have nodeID=1, got %d", header.NodeID)
	}
	if header.Type != sbdprotocol.SBD_MSG_TYPE_HEARTBEAT {
		t.Errorf("Slot 1 should still be a heartbeat, got type %d", header.Type)
	}
}

// TestSlot1Cleanup_UseNodeManagerLocking verifies that slot 1 cleanup uses node manager locking (RHWA-1058)
func TestSlot1Cleanup_UseNodeManagerLocking(t *testing.T) {
	tmpDir, heartbeatPath := setupTestDevices(t)

	mockWatchdog := mocks.NewMockWatchdog(tmpDir + "/watchdog")
	k8sClient := testutils.NewFakeClient(t)

	sbrAgent, err := NewSBRAgentWithWatchdog(
		mockWatchdog, heartbeatPath, "test-node-locking", "test-cluster",
		1, 1*time.Second, 1*time.Second, 1*time.Second, 1*time.Second,
		30, "panic", 8888, 10*time.Minute,
		true, // fileLockingEnabled
		2*time.Second,
		k8sClient, &rest.Config{}, createManagerPrefix(), false, nil,
	)
	if err != nil {
		t.Fatalf("Failed to create agent: %v", err)
	}
	t.Cleanup(func() {
		if err := sbrAgent.Stop(); err != nil {
			t.Errorf("Failed to stop agent: %v", err)
		}
	})

	// Verify node manager exists and has file locking
	if sbrAgent.nodeManager == nil {
		t.Error("Agent should have a node manager")
	}
	if sbrAgent.nodeManager != nil && sbrAgent.nodeManager.GetCoordinationStrategy() != "file-locking" {
		t.Errorf("Expected file-locking coordination, got %s", sbrAgent.nodeManager.GetCoordinationStrategy())
	}
}

func TestSlot1CleanupWithMockDevice(t *testing.T) {
	t.Run("should zero entire slot, not just header", func(t *testing.T) {
		tmpDir := t.TempDir()
		heartbeatPath := filepath.Join(tmpDir, "sbr-device")
		fencePath := filepath.Join(tmpDir, "sbr-device-fence")

		deviceSize := int(sbdprotocol.SBD_SLOT_SIZE * 256)
		deviceData := make([]byte, deviceSize)

		// Fill slot 1 with pattern data (not just zeros)
		slot1Start := int(DefaultNodeID) * int(sbdprotocol.SBD_SLOT_SIZE)
		for i := slot1Start; i < slot1Start+int(sbdprotocol.SBD_SLOT_SIZE); i++ {
			deviceData[i] = 0xAA // Pattern to verify full clear
		}

		if err := os.WriteFile(heartbeatPath, deviceData, 0644); err != nil {
			t.Fatalf("Failed to create heartbeat device: %v", err)
		}
		if err := os.WriteFile(fencePath, make([]byte, deviceSize), 0644); err != nil {
			t.Fatalf("Failed to create fence device: %v", err)
		}

		mockWatchdog := mocks.NewMockWatchdog(tmpDir + "/watchdog")
		k8sClient := testutils.NewFakeClient(t)

		agent, err := NewSBRAgentWithWatchdog(
			mockWatchdog, heartbeatPath, "test-node", "test-cluster",
			1, 1*time.Second, 1*time.Second, 1*time.Second, 1*time.Second,
			30, "panic", 8888, 10*time.Minute, true, 2*time.Second,
			k8sClient, &rest.Config{}, createManagerPrefix(), false, nil,
		)
		if err != nil {
			t.Fatalf("Failed to create agent: %v", err)
		}
		defer func() {
			if err := agent.Stop(); err != nil {
				t.Errorf("Failed to stop agent: %v", err)
			}
		}()

		// Skip if assigned to slot 1
		if agent.nodeID == DefaultNodeID {
			t.Skipf("Agent assigned to slot 1, cannot test cleanup")
		}

		// Verify entire slot 1 is zeroed
		slotData := make([]byte, sbdprotocol.SBD_SLOT_SIZE)
		heartbeatFile, err := os.Open(heartbeatPath)
		if err != nil {
			t.Fatalf("Failed to open heartbeat file for reading: %v", err)
		}
		slot1Offset := int64(DefaultNodeID) * sbdprotocol.SBD_SLOT_SIZE
		if _, err := heartbeatFile.ReadAt(slotData, slot1Offset); err != nil {
			t.Fatalf("Failed to read slot data: %v", err)
		}
		if err := heartbeatFile.Close(); err != nil {
			t.Fatalf("Failed to close heartbeat file: %v", err)
		}

		for i, b := range slotData {
			if b != 0 {
				t.Errorf("Slot 1 not fully zeroed: byte at offset %d is 0x%02x (expected 0x00)", i, b)
				break
			}
		}
	})
}

var _ = Describe("Agent metrics HTTPS", func() {
	It("uses the cluster profile on both metrics ports", func(ctx SpecContext) {
		scheme := runtime.NewScheme()
		Expect(configv1.Install(scheme)).To(Succeed())
		api := &configv1.APIServer{ObjectMeta: metav1.ObjectMeta{Name: "cluster"}}
		api.Spec.TLSAdherence = configv1.TLSAdherencePolicyStrictAllComponents
		api.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{Type: configv1.TLSProfileModernType}
		reader := fake.NewClientBuilder().WithScheme(scheme).WithObjects(api).Build()
		policy, err := tlspolicy.Load(ctx, reader)
		Expect(err).NotTo(HaveOccurred())
		for _, port := range []int{controller.RuntimeMetricsPort, agent.DefaultMetricsPort} {
			opts := agentMetricsOptions(port, policy)
			Expect(opts.SecureServing).To(BeTrue())
			Expect(opts.BindAddress).To(Equal(fmt.Sprintf(":%d", port)))
			Expect(opts.CertDir).To(Equal(agent.MetricsCertDir))
			base := &tls.Config{}
			for _, opt := range opts.TLSOpts {
				opt(base)
			}
			Expect(base.GetConfigForClient).NotTo(BeNil())
			cfg, err := base.GetConfigForClient(&tls.ClientHelloInfo{})
			Expect(err).NotTo(HaveOccurred())
			Expect(cfg.MinVersion).To(Equal(uint16(tls.VersionTLS13)))
			Expect(cfg.NextProtos).To(Equal([]string{"http/1.1"}))
		}
	})
})
