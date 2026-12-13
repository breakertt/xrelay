package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"testing"
)

func TestExplicitInitialPacketSize(t *testing.T) {
	for _, value := range []string{"", "1200", "1280", "1452", "1199", "1453", "bad"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("XRELAY_TEST_PACKET_SIZE", value)
			config, err := probeConfig()
			if value == "1199" || value == "1453" || value == "bad" {
				if err == nil {
					t.Fatal("invalid Initial size accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			expected := uint16(1280)
			if value == "1200" {
				expected = 1200
			}
			if value == "1452" {
				expected = 1452
			}
			if config.DisablePathMTUDiscovery != (value != "") {
				t.Fatal("explicit application packet size must disable PMTU growth")
			}
			if config.InitialPacketSize != expected {
				t.Fatalf("Initial size = %d, want %d", config.InitialPacketSize, expected)
			}
		})
	}
}

func TestProgressCountsOnlyVerifiedStreamBytes(t *testing.T) {
	var output bytes.Buffer
	v := verifier{expected: 262144, hash: sha256.New(), progress: &output}
	data := make([]byte, 262144)
	reader := payloadReader{}
	_, _ = reader.Read(data)
	if _, err := v.Write(data[:131072]); err != nil {
		t.Fatal(err)
	}
	var progress struct {
		Bytes int64 `json:"verified_bytes"`
	}
	if err := json.Unmarshal(output.Bytes(), &progress); err != nil {
		t.Fatal(err)
	}
	if progress.Bytes != 131072 {
		t.Fatalf("progress = %d", progress.Bytes)
	}
	before := output.String()
	bad := append([]byte(nil), data[131072:]...)
	bad[0] ^= 1
	if _, err := v.Write(bad); err == nil {
		t.Fatal("corrupt stream accepted")
	}
	if v.bytes != 131072 || output.String() != before {
		t.Fatal("corrupt bytes advanced progress")
	}
}
