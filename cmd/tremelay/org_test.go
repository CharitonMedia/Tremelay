package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestOrgWireRejectsCallerIdentityFields(t *testing.T) {
	// Any attempt to pass caller-supplied identity or tenant fields in the
	// TREMELAY-HUMAN/1 request envelope or parameter object must fail strict JSON decoding.
	cases := []struct {
		name string
		raw  string
	}{
		{"forged_org_id_top", `{"action":"org_status","org_id":"0123456789abcdef0123456789abcdef"}`},
		{"forged_human_id_top", `{"action":"org_status","human_id":"0123456789abcdef0123456789abcdef"}`},
		{"forged_uid_top", `{"action":"org_status","uid":3001}`},
		{"forged_role_top", `{"action":"org_status","role":"owner"}`},
		{"forged_vault_id_top", `{"action":"org_status","vault_id":"0123456789abcdef0123456789abcdef"}`},
		{"trailing_json", `{"action":"org_status"}{"action":"org_lock"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var req humanRequest
			if err := decodeStrictJSON([]byte(tc.raw), &req); !errors.Is(err, errOrgFrameInvalid) {
				t.Fatalf("decodeStrictJSON(%s) = %v, want errOrgFrameInvalid", tc.raw, err)
			}
		})
	}

	// Parameter structs also reject unknown identity fields.
	var idP wireIDParams
	if err := decodeStrictJSON([]byte(`{"id":"0123456789abcdef0123456789abcdef","role":"owner"}`), &idP); !errors.Is(err, errOrgFrameInvalid) {
		t.Fatalf("wireIDParams with role = %v, want errOrgFrameInvalid", err)
	}

	// Frame size boundaries: 0 bytes and maxHumanFrameBytes+1 fail closed.
	var zeroBuf bytes.Buffer
	_ = binary.Write(&zeroBuf, binary.BigEndian, uint32(0))
	if _, err := readHumanFrame(&zeroBuf); !errors.Is(err, errOrgFrameInvalid) {
		t.Fatalf("zero-length frame = %v, want errOrgFrameInvalid", err)
	}
	var overBuf bytes.Buffer
	_ = binary.Write(&overBuf, binary.BigEndian, uint32(maxHumanFrameBytes+1))
	if _, err := readHumanFrame(&overBuf); !errors.Is(err, errOrgFrameInvalid) {
		t.Fatalf("oversized frame = %v, want errOrgFrameInvalid", err)
	}
	if err := writeHumanFrame(&bytes.Buffer{}, make([]byte, maxHumanFrameBytes+1)); !errors.Is(err, errOrgFrameInvalid) {
		t.Fatalf("writeHumanFrame oversized = %v, want errOrgFrameInvalid", err)
	}
}

func TestOrgIsolatedConfigV2Validation(t *testing.T) {
	orgID := "0123456789abcdef0123456789abcdef"
	vaultID := "fedcba9876543210fedcba9876543210"
	agentID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	valid := isolatedConfigV2{
		Version:       2,
		OrgID:         orgID,
		VaultID:       vaultID,
		ControlSocket: "/run/tremelay/org-a/control/control.sock",
		Humans: []isolatedHumanBinding{
			{UID: 3001, GID: 3001, Socket: "/run/tremelay/org-a/humans/alice/human.sock"},
			{UID: 3002, GID: 3002, Socket: "/run/tremelay/org-a/humans/bob/human.sock"},
		},
		Agents: []isolatedOrgAgentBinding{
			{AgentID: agentID, UID: 2002, GID: 2002, Socket: "/run/tremelay/org-a/agents/ag1/daemon.sock"},
			{UID: 2003, GID: 2003, Socket: "/run/tremelay/org-a/agents/ag2/daemon.sock"},
		},
	}
	raw, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeIsolatedConfigV2(raw); err != nil {
		t.Fatalf("valid config v2 rejected: %v", err)
	}

	rejectCases := []struct {
		name   string
		mutate func(c *isolatedConfigV2)
	}{
		{"wrong_version", func(c *isolatedConfigV2) { c.Version = 1 }},
		{"bad_org_id", func(c *isolatedConfigV2) { c.OrgID = "not-hex" }},
		{"bad_vault_id", func(c *isolatedConfigV2) { c.VaultID = "*" }},
		{"no_humans", func(c *isolatedConfigV2) { c.Humans = nil }},
		{"root_human_uid", func(c *isolatedConfigV2) { c.Humans[0].UID = 0 }},
		{"invalid_human_uid", func(c *isolatedConfigV2) { c.Humans[0].UID = math.MaxUint32 }},
		{"root_agent_uid", func(c *isolatedConfigV2) { c.Agents[0].UID = 0 }},
		{"human_agent_uid_collision", func(c *isolatedConfigV2) { c.Agents[0].UID = c.Humans[0].UID }},
		{"human_agent_gid_collision", func(c *isolatedConfigV2) { c.Agents[0].GID = c.Humans[1].GID }},
		{"shared_human_dir", func(c *isolatedConfigV2) { c.Humans[1].Socket = "/run/tremelay/org-a/humans/alice/bob.sock" }},
		{"shared_control_dir", func(c *isolatedConfigV2) { c.Humans[0].Socket = "/run/tremelay/org-a/control/alice.sock" }},
		{"dup_agent_id", func(c *isolatedConfigV2) { c.Agents[1].AgentID = agentID }},
		{"relative_socket", func(c *isolatedConfigV2) { c.Humans[0].Socket = "relative/human.sock" }},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			cp := valid
			cp.Humans = append([]isolatedHumanBinding(nil), valid.Humans...)
			cp.Agents = append([]isolatedOrgAgentBinding(nil), valid.Agents...)
			tc.mutate(&cp)
			b, _ := json.Marshal(cp)
			if _, err := decodeIsolatedConfigV2(b); !errors.Is(err, errIsolatedConfig) {
				t.Fatalf("case %s = %v, want errIsolatedConfig", tc.name, err)
			}
		})
	}

	// Exact boundary: maxIsolatedHumans passes, maxIsolatedHumans+1 fails closed.
	makeHumans := func(n int) []byte {
		c := isolatedConfigV2{
			Version: 2, OrgID: orgID, VaultID: vaultID,
			ControlSocket: "/run/t/c/c.sock",
		}
		for i := 0; i < n; i++ {
			id := uint32(4000 + i)
			c.Humans = append(c.Humans, isolatedHumanBinding{
				UID: id, GID: id, Socket: fmt.Sprintf("/run/t/h%d/h.sock", i),
			})
		}
		b, _ := json.Marshal(c)
		return b
	}
	if _, err := decodeIsolatedConfigV2(makeHumans(maxIsolatedHumans)); err != nil {
		t.Fatalf("maxIsolatedHumans (%d) rejected: %v", maxIsolatedHumans, err)
	}
	if _, err := decodeIsolatedConfigV2(makeHumans(maxIsolatedHumans + 1)); !errors.Is(err, errIsolatedConfig) {
		t.Fatalf("maxIsolatedHumans+1 = %v, want errIsolatedConfig", err)
	}
	// Exact boundary: maxIsolatedConfigV2Size + 1 fails closed.
	oversized := append(raw, bytes.Repeat([]byte(" "), maxIsolatedConfigV2Size-len(raw)+1)...)
	if _, err := decodeIsolatedConfigV2(oversized); !errors.Is(err, errIsolatedConfig) {
		t.Fatalf("oversized config v2 = %v, want errIsolatedConfig", err)
	}
	// Unknown field fails closed.
	withExtra := strings.Replace(string(raw), `"version":2`, `"version":2,"extra":true`, 1)
	if _, err := decodeIsolatedConfigV2([]byte(withExtra)); !errors.Is(err, errIsolatedConfig) {
		t.Fatalf("unknown field config v2 = %v, want errIsolatedConfig", err)
	}
}
