// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package alertdelivery

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

type recordCase struct {
	Name              string   `json:"name"`
	Record            string   `json:"record"`
	TopicDevice       string   `json:"topic_device"`
	ConfiguredDevices []string `json:"configured_devices"`
	ExpectedGateway   string   `json:"expected_gateway"`
}

type carriageEvent struct {
	TopicDevice string `json:"topic_device"`
	Message     string `json:"message"`
	Expected    string `json:"expected"`
	ExpectedAck *struct {
		DeviceID     string `json:"device_id"`
		Outcome      string `json:"outcome"`
		Reason       string `json:"reason"`
		RecordDigest string `json:"record_digest"`
	} `json:"expected_ack"`
}

type carriageSequence struct {
	Name                string          `json:"name"`
	ConfiguredDevices   []string        `json:"configured_devices"`
	MaxRecordsPerDevice int             `json:"max_records_per_device"`
	Events              []carriageEvent `json:"events"`
}

type corpus struct {
	Records           []recordCase       `json:"records"`
	CarriageSequences []carriageSequence `json:"carriage_sequences"`
}

func loadCorpus(t *testing.T) corpus {
	t.Helper()
	raw, err := specvectors.Read("alert-delivery/vectors/alert-delivery-v1.json")
	if err != nil {
		t.Fatalf("the alert-delivery vectors are required: %v", err)
	}
	var c corpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Records) == 0 || len(c.CarriageSequences) == 0 {
		t.Fatal("the corpus has no record or carriage cases")
	}
	return c
}

// TestJudgeRecordVectors replays every record case's gateway verdict: check
// 1 as Payload Size alone, the topic's 4096 bytes, then Judge's checks 3 to 6.
func TestJudgeRecordVectors(t *testing.T) {
	maximum := contracts.PayloadMaxima[contracts.FamilyRuntimeAlertDelivery]
	for _, tc := range loadCorpus(t).Records {
		t.Run(tc.Name, func(t *testing.T) {
			got := "pass"
			if len(tc.Record) > maximum {
				got = "payload_too_large"
			} else if reason := Judge(func(d string) bool { return slices.Contains(tc.ConfiguredDevices, d) }, tc.TopicDevice, []byte(tc.Record)); reason != "" {
				got = reason
			}
			if got != tc.ExpectedGateway {
				t.Fatalf("verdict %s, want %s", got, tc.ExpectedGateway)
			}
		})
	}
}

// loadAppChannelRecords returns the record cases of alert-delivery/v3's
// corpus, whose configured devices are one list for the whole corpus.
func loadAppChannelRecords(t *testing.T) []recordCase {
	t.Helper()
	raw, err := specvectors.Read("alert-delivery/vectors/app-channel-v3.json")
	if err != nil {
		t.Fatalf("the alert-delivery/v3 vectors are required: %v", err)
	}
	var c struct {
		ConfiguredDevices []string     `json:"configured_devices"`
		Records           []recordCase `json:"records"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Records) == 0 || len(c.ConfiguredDevices) == 0 {
		t.Fatal("the corpus has no record cases or no configured devices")
	}
	for i := range c.Records {
		c.Records[i].ConfiguredDevices = c.ConfiguredDevices
	}
	return c.Records
}

// appChannelRecord returns the corpus's app_row1_accepted record: a v 3
// record on app the gateway takes.
func appChannelRecord(t *testing.T) []byte {
	t.Helper()
	for _, tc := range loadAppChannelRecords(t) {
		if tc.Name == "app_row1_accepted" {
			return []byte(tc.Record)
		}
	}
	t.Fatal("the corpus has no app_row1_accepted record")
	return nil
}

// TestJudgeAppChannelVectors replays every record case of alert-delivery/v3's
// corpus: records at v 1 and v 3, and the versions and forms neither takes.
func TestJudgeAppChannelVectors(t *testing.T) {
	maximum := contracts.PayloadMaxima[contracts.FamilyRuntimeAlertDelivery]
	for _, tc := range loadAppChannelRecords(t) {
		t.Run(tc.Name, func(t *testing.T) {
			if len(tc.Record) > maximum {
				t.Fatalf("%d bytes, over the family's %d", len(tc.Record), maximum)
			}
			got := Judge(func(d string) bool { return slices.Contains(tc.ConfiguredDevices, d) }, tc.TopicDevice, []byte(tc.Record))
			if got == "" {
				got = "pass"
			}
			if got != tc.ExpectedGateway {
				t.Fatalf("verdict %s, want %s", got, tc.ExpectedGateway)
			}
		})
	}
}

// TestNoOtherRecordVersionIsTaken holds the closed version set: any integer
// other than 1 and 3 is unsupported_version, whatever the record holds.
func TestNoOtherRecordVersionIsTaken(t *testing.T) {
	for _, v := range []string{"2", "4", "5", "9007199254740991"} {
		if _, reason := form([]byte(`{"v":` + v + `}`)); reason != ReasonUnsupportedVersion {
			t.Errorf("v %s: %q, want %s", v, reason, ReasonUnsupportedVersion)
		}
	}
	if len(recordChannels) != 2 {
		t.Errorf("%d record versions are taken, want 2", len(recordChannels))
	}
}

// TestIntegerRule holds the integer rule at its edges, past where a uint64
// would wrap included.
func TestIntegerRule(t *testing.T) {
	for raw, want := range map[string]bool{
		"1": true, "9007199254740991": true, "9007199254740992": false, "0": false,
		"01": false, "-1": false, "1.0": false, "1e3": false,
		// 2^64 + 1 wraps to 1 in a uint64.
		"18446744073709551617": false,
	} {
		if _, ok := integer(json.RawMessage(raw)); ok != want {
			t.Errorf("integer(%s) = %v, want %v", raw, ok, want)
		}
	}
}

// TestSignatureFormIsCanonical: a signature is canonical padded Base64 of 64
// bytes; a line break, which Go's strict decoder would skip, is refused.
func TestSignatureFormIsCanonical(t *testing.T) {
	text := base64.StdEncoding.EncodeToString(make([]byte, 64))
	quote := func(s string) json.RawMessage { raw, _ := json.Marshal(s); return raw }
	if !signature(quote(text)) {
		t.Fatal("a canonical signature is refused")
	}
	for _, s := range []string{text[:10] + "\r\n" + text[10:], text + "\n", "\n" + text, text[:len(text)-2]} {
		if signature(quote(s)) {
			t.Errorf("%q admitted", s)
		}
	}
}
