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

package v1alpha1

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/medik8s/common/pkg/boundary"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func admissionTestTrust(t *testing.T) *boundary.Trust {
	t.Helper()
	trust, err := boundary.NewTrust("sbr-operator-system")
	if err != nil {
		t.Fatal(err)
	}
	return trust
}

func TestConfigUpdateEffectiveModes(t *testing.T) {
	filesystem := SharedStorageVolumeModeFilesystem
	block := SharedStorageVolumeModeBlock
	perNode := SharedStorageVolumeModeBlockPerNode
	validator := &StorageBasedRemediationConfigValidator{trust: admissionTestTrust(t)}
	for _, oldMode := range []*SharedStorageVolumeModeType{nil, &filesystem, &block, &perNode} {
		for _, newMode := range []*SharedStorageVolumeModeType{nil, &filesystem, &block, &perNode} {
			oldObj := &StorageBasedRemediationConfig{Spec: StorageBasedRemediationConfigSpec{
				SharedStorageVolumeMode: oldMode, SharedStorageClass: testStorageClass,
			}}
			newObj := &StorageBasedRemediationConfig{Spec: StorageBasedRemediationConfigSpec{
				SharedStorageVolumeMode: newMode, SharedStorageClass: testStorageClass,
			}}
			_, err := validator.ValidateUpdate(t.Context(), oldObj, newObj)
			wantErr := oldObj.Spec.GetSharedStorageVolumeMode() != newObj.Spec.GetSharedStorageVolumeMode()
			if (err != nil) != wantErr {
				t.Errorf("mode update %v to %v: %v", oldMode, newMode, err)
			}
		}
	}
}

func TestConfigDurationAdmission(t *testing.T) {
	validator := &StorageBasedRemediationConfigValidator{trust: admissionTestTrust(t)}
	perNode := SharedStorageVolumeModeBlockPerNode
	defaults := map[string]string{
		ioTimeoutField: "15s", outageGraceField: "60s", recoveryPeriodField: "5m",
		peerCordonField: "3s", peerOOSField: "60s",
	}
	for _, field := range []string{ioTimeoutField, outageGraceField, recoveryPeriodField, peerCordonField, peerOOSField} {
		for _, tc := range []struct {
			old, new string
			wantErr  bool
		}{
			{"", "", false},
			{"", defaults[field], false},
			{defaults[field], "", false},
			{"60s", "1m", false},
			{"30s", "31s", field != ioTimeoutField},
			{"30s", "", field != ioTimeoutField},
			{"", "0s", true},
		} {
			t.Run(field+"/"+tc.old+"-to-"+tc.new, func(t *testing.T) {
				objects := make([]*StorageBasedRemediationConfig, 0, 2)
				for _, value := range []string{tc.old, tc.new} {
					obj := &StorageBasedRemediationConfig{Spec: StorageBasedRemediationConfigSpec{
						SharedStorageVolumeMode: &perNode, SharedStorageClass: testStorageClass,
					}}
					if value != "" {
						if err := json.Unmarshal([]byte(`{"`+field+`":"`+value+`"}`), &obj.Spec); err != nil {
							t.Fatal(err)
						}
					}
					objects = append(objects, obj)
				}
				_, err := validator.ValidateUpdate(t.Context(), objects[0], objects[1])
				if (err != nil) != tc.wantErr || (err != nil && !strings.Contains(err.Error(), field)) {
					t.Errorf("ValidateUpdate() = %v, want error %v", err, tc.wantErr)
				}
			})
		}
	}
	invalid := &StorageBasedRemediationConfig{Spec: StorageBasedRemediationConfigSpec{
		IOTimeout: &metav1.Duration{Duration: -time.Second},
	}}
	if _, err := validator.ValidateCreate(t.Context(), invalid); err == nil {
		t.Fatal("create accepted invalid duration")
	}
	if _, err := validator.ValidateUpdate(t.Context(), invalid, invalid); err == nil {
		t.Fatal("update accepted invalid duration")
	}
}

// nodeSelectorOverlaps checks if two node selectors could select overlapping sets of nodes
func nodeSelectorOverlaps(selector1, selector2 map[string]string) bool {
	// If either selector is empty, it matches all nodes, so there's overlap
	if len(selector1) == 0 || len(selector2) == 0 {
		return true
	}

	// For two selectors to overlap, they must be compatible (not contradictory)
	// Check all keys from both selectors to detect incompatibilities

	// Collect all unique keys from both selectors
	allKeys := make(map[string]bool)
	for key := range selector1 {
		allKeys[key] = true
	}
	for key := range selector2 {
		allKeys[key] = true
	}

	// Check each key for compatibility
	for key := range allKeys {
		value1, exists1 := selector1[key]
		value2, exists2 := selector2[key]

		// If key exists in both selectors
		if exists1 && exists2 {
			// If values are different and both are non-empty, selectors are disjoint
			if value1 != value2 && value1 != "" && value2 != "" {
				return false
			}
		}
		// If key exists in only one selector, we need to check for mutual exclusion
		// Special case: node role labels are mutually exclusive
		if exists1 && !exists2 {
			// Check if this key represents a mutually exclusive role
			if isMutuallyExclusiveRole(key) {
				// Check if the other selector has a conflicting role
				for otherKey := range selector2 {
					if isMutuallyExclusiveRole(otherKey) && key != otherKey {
						return false
					}
				}
			}
		}
		if exists2 && !exists1 {
			// Check if this key represents a mutually exclusive role
			if isMutuallyExclusiveRole(key) {
				// Check if the other selector has a conflicting role
				for otherKey := range selector1 {
					if isMutuallyExclusiveRole(otherKey) && key != otherKey {
						return false
					}
				}
			}
		}
	}

	// If we get here, no incompatibilities were found, so there's potential overlap
	return true
}

// isMutuallyExclusiveRole checks if a label key represents a mutually exclusive node role
func isMutuallyExclusiveRole(key string) bool {
	mutuallyExclusiveRoles := []string{
		"node-role.kubernetes.io/worker",
		"node-role.kubernetes.io/control-plane",
		"node-role.kubernetes.io/master", // Legacy key
	}

	for _, role := range mutuallyExclusiveRoles {
		if key == role {
			return true
		}
	}
	return false
}

func TestStorageBasedRemediationConfigValidator_ValidateUpdate_VolumeModeImmutability(t *testing.T) {
	filesystem := SharedStorageVolumeModeFilesystem
	block := SharedStorageVolumeModeBlock
	validator := &StorageBasedRemediationConfigValidator{trust: admissionTestTrust(t)}

	tests := []struct {
		name    string
		oldMode *SharedStorageVolumeModeType
		newMode *SharedStorageVolumeModeType
		wantErr bool
	}{
		{
			name:    "nil to nil is allowed",
			oldMode: nil,
			newMode: nil,
			wantErr: false,
		},
		{
			name:    "nil to Filesystem is allowed (both resolve to Filesystem)",
			oldMode: nil,
			newMode: &filesystem,
			wantErr: false,
		},
		{
			name:    "Filesystem to nil is allowed (both resolve to Filesystem)",
			oldMode: &filesystem,
			newMode: nil,
			wantErr: false,
		},
		{
			name:    "Filesystem to Filesystem is allowed",
			oldMode: &filesystem,
			newMode: &filesystem,
			wantErr: false,
		},
		{
			name:    "Block to Block is allowed",
			oldMode: &block,
			newMode: &block,
			wantErr: false,
		},
		{
			name:    "nil to Block is rejected",
			oldMode: nil,
			newMode: &block,
			wantErr: true,
		},
		{
			name:    "Filesystem to Block is rejected",
			oldMode: &filesystem,
			newMode: &block,
			wantErr: true,
		},
		{
			name:    "Block to Filesystem is rejected",
			oldMode: &block,
			newMode: &filesystem,
			wantErr: true,
		},
		{
			name:    "Block to nil is rejected",
			oldMode: &block,
			newMode: nil,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldObj := &StorageBasedRemediationConfig{
				Spec: StorageBasedRemediationConfigSpec{
					SharedStorageVolumeMode: tt.oldMode,
					SharedStorageClass:      "test-sc",
				},
			}
			newObj := &StorageBasedRemediationConfig{
				Spec: StorageBasedRemediationConfigSpec{
					SharedStorageVolumeMode: tt.newMode,
					SharedStorageClass:      "test-sc",
				},
			}
			_, err := validator.ValidateUpdate(t.Context(), oldObj, newObj)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateUpdate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_nodeSelectorOverlaps(t *testing.T) {
	tests := []struct {
		name      string
		selector1 map[string]string
		selector2 map[string]string
		expected  bool
	}{
		{
			name:      "both empty - overlaps",
			selector1: map[string]string{},
			selector2: map[string]string{},
			expected:  true,
		},
		{
			name:      "one empty - overlaps",
			selector1: map[string]string{},
			selector2: map[string]string{"role": "worker"},
			expected:  true,
		},
		{
			name:      "identical selectors - overlaps",
			selector1: map[string]string{"role": "worker"},
			selector2: map[string]string{"role": "worker"},
			expected:  true,
		},
		{
			name:      "different values for same key - no overlap",
			selector1: map[string]string{"role": "worker"},
			selector2: map[string]string{"role": "control-plane"},
			expected:  false,
		},
		{
			name:      "different keys - overlaps (could select same nodes)",
			selector1: map[string]string{"role": "worker"},
			selector2: map[string]string{"zone": "us-west-2a"},
			expected:  true,
		},
		{
			name: "compatible selectors - overlaps",
			selector1: map[string]string{
				"role": "worker",
				"zone": "us-west-2a",
			},
			selector2: map[string]string{
				"role": "worker",
				"env":  "production",
			},
			expected: true,
		},
		{
			name: "incompatible selectors - no overlap",
			selector1: map[string]string{
				"role": "worker",
				"zone": "us-west-2a",
			},
			selector2: map[string]string{
				"role": "control-plane",
				"zone": "us-west-2a",
			},
			expected: false,
		},
		{
			name: "complex compatible case - overlaps",
			selector1: map[string]string{
				"node-role.kubernetes.io/worker": "",
				"topology.kubernetes.io/zone":    "us-west-2a",
			},
			selector2: map[string]string{
				"node-role.kubernetes.io/worker": "",
				"app":                            "database",
			},
			expected: true,
		},
		{
			name: "complex incompatible case - no overlap",
			selector1: map[string]string{
				"node-role.kubernetes.io/worker": "",
				"topology.kubernetes.io/zone":    "us-west-2a",
			},
			selector2: map[string]string{
				"node-role.kubernetes.io/control-plane": "",
				"topology.kubernetes.io/zone":           "us-west-2a",
			},
			expected: false,
		},
		{
			name: "empty string values - overlaps",
			selector1: map[string]string{
				"node-role.kubernetes.io/worker": "",
			},
			selector2: map[string]string{
				"node-role.kubernetes.io/worker": "",
			},
			expected: true,
		},
		{
			name: "mix of empty and non-empty values - overlaps",
			selector1: map[string]string{
				"role": "",
			},
			selector2: map[string]string{
				"role": "worker",
			},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := nodeSelectorOverlaps(tt.selector1, tt.selector2)
			if result != tt.expected {
				t.Errorf("nodeSelectorOverlaps() = %v, expected %v", result, tt.expected)
			}
		})
	}
}
