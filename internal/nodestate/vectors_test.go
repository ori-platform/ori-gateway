// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package nodestate

import (
	"encoding/json"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/posture"
	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

type nodeStateCorpus struct {
	Records []struct {
		Name              string            `json:"name"`
		Record            string            `json:"record"`
		TopicDevice       string            `json:"topic_device"`
		ConfiguredDevices []string          `json:"configured_devices"`
		PinnedKeys        map[string]string `json:"pinned_keys"`
		Expected          string            `json:"expected"`
	} `json:"records"`
	GatewaySequences []struct {
		Name              string            `json:"name"`
		TopicDevice       string            `json:"topic_device"`
		ConfiguredDevices []string          `json:"configured_devices"`
		PinnedKeys        map[string]string `json:"pinned_keys"`
		Events            []struct {
			Record   string `json:"record"`
			Expected string `json:"expected"`
			Sent     bool   `json:"sent"`
		} `json:"events"`
	} `json:"gateway_sequences"`
}

func loadCorpus(t *testing.T) nodeStateCorpus {
	t.Helper()
	raw, err := specvectors.Read("node-state/vectors/node-state-v1.json")
	if err != nil {
		t.Fatalf("the node-state vectors are required: %v", err)
	}
	var corpus nodeStateCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Records) == 0 || len(corpus.GatewaySequences) == 0 {
		t.Fatal("the corpus has no records or no gateway sequences")
	}
	return corpus
}

func corpusPins(t *testing.T, devices []string, pinned map[string]string) posture.Pins {
	t.Helper()
	pins := posture.Pins{Devices: devices, Keys: map[string]posture.Key{}}
	for device, value := range pinned {
		key, rule := posture.ParsePin(value)
		if rule != "" {
			t.Fatalf("corpus pin for %s refused: %s", device, rule)
		}
		pins.Keys[device] = key
	}
	return pins
}

type sent struct {
	device string
	record string
}

func newCorpusReceiver(t *testing.T, pins posture.Pins, out *[]sent) *Receiver {
	t.Helper()
	r, err := New(Options{Pins: pins, Send: func(device string, record []byte) {
		*out = append(*out, sent{device, string(record)})
	}})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestNodeStateRecordVectors holds checks 3 to 9 to every record case: each passes or
// is refused for its own reason, and a record that passes is accepted on an
// empty held state and sent as its exact bytes.
func TestNodeStateRecordVectors(t *testing.T) {
	for _, tc := range loadCorpus(t).Records {
		t.Run(tc.Name, func(t *testing.T) {
			var out []sent
			r := newCorpusReceiver(t, corpusPins(t, tc.ConfiguredDevices, tc.PinnedKeys), &out)
			got := r.Receive(tc.TopicDevice, []byte(tc.Record))
			want := tc.Expected
			if want == "pass" {
				want = VerdictAccepted
			}
			if got != want {
				t.Fatalf("verdict %q, want %q", got, want)
			}
			if r.Counts()[got] != 1 {
				t.Fatalf("counts %v, want one %s", r.Counts(), got)
			}
			if want != VerdictAccepted {
				if len(out) != 0 {
					t.Fatalf("a refused record was sent")
				}
				return
			}
			if len(out) != 1 || out[0].device != tc.TopicDevice || out[0].record != tc.Record {
				t.Fatalf("sent %d records, want the record's exact bytes once for %s", len(out), tc.TopicDevice)
			}
		})
	}
}

// TestNodeStateGatewaySequenceVectors holds check 10 to every gateway sequence: each
// event's verdict, and whether it is sent, in arrival order.
func TestNodeStateGatewaySequenceVectors(t *testing.T) {
	for _, seq := range loadCorpus(t).GatewaySequences {
		t.Run(seq.Name, func(t *testing.T) {
			var out []sent
			r := newCorpusReceiver(t, corpusPins(t, seq.ConfiguredDevices, seq.PinnedKeys), &out)
			for i, ev := range seq.Events {
				before := len(out)
				if got := r.Receive(seq.TopicDevice, []byte(ev.Record)); got != ev.Expected {
					t.Fatalf("event %d: verdict %q, want %q", i, got, ev.Expected)
				}
				wasSent := len(out) > before
				if wasSent != ev.Sent {
					t.Fatalf("event %d: sent %v, want %v", i, wasSent, ev.Sent)
				}
				if wasSent && out[len(out)-1].record != ev.Record {
					t.Fatalf("event %d: the bytes sent are not the record's", i)
				}
			}
		})
	}
}

// TestNodeStateHandleReadsTheTopicDevice: a broker message is judged for its topic's
// device, and a topic that is not a node-state topic names no device.
func TestNodeStateHandleReadsTheTopicDevice(t *testing.T) {
	corpus := loadCorpus(t)
	tc := corpus.Records[0]
	var out []sent
	r := newCorpusReceiver(t, corpusPins(t, tc.ConfiguredDevices, tc.PinnedKeys), &out)
	r.Handle("ori/"+tc.TopicDevice+"/runtime/posture", []byte(tc.Record))
	if len(out) != 0 || r.Counts()[ReasonUnknownDevice] != 1 {
		t.Fatalf("a record on another topic was not refused unknown_device: %v", r.Counts())
	}
	r.Handle("ori/"+tc.TopicDevice+"/runtime/node-state", []byte(tc.Record))
	if len(out) != 1 {
		t.Fatalf("a record on its device's node-state topic was not sent")
	}
}

// TestNodeStateReceiverRefusesAPinForAnUnconfiguredDevice holds New's boundary.
func TestNodeStateReceiverRefusesAPinForAnUnconfiguredDevice(t *testing.T) {
	corpus := loadCorpus(t)
	tc := corpus.Records[0]
	pins := corpusPins(t, tc.ConfiguredDevices, tc.PinnedKeys)
	pins.Devices = nil
	if _, err := New(Options{Pins: pins, Send: func(string, []byte) {}}); err == nil {
		t.Fatal("a pin for an unconfigured device was admitted")
	}
	if _, err := New(Options{Pins: posture.Pins{}}); err == nil {
		t.Fatal("a receiver without a sender was built")
	}
}

// TestNodeStateIntegerRefusesATokenThatWrapsIntoRange: a token of more than
// 16 digits is refused on its length, before its digits could wrap past
// 2^64 back into range; 2^64 + 1 would read 1.
func TestNodeStateIntegerRefusesATokenThatWrapsIntoRange(t *testing.T) {
	if v, ok := integer([]byte("18446744073709551617")); ok {
		t.Fatalf("2^64 + 1 read as %d", v)
	}
	if v, ok := integer([]byte("9007199254740991")); !ok || v != maxInteger {
		t.Fatalf("2^53 - 1 read as %d, %v", v, ok)
	}
}

// TestNodeStateAcceptedBytesAreTheReceiversOwn: a payload buffer reused after
// acceptance changes neither the bytes sent nor the held record.
func TestNodeStateAcceptedBytesAreTheReceiversOwn(t *testing.T) {
	tc := loadCorpus(t).Records[0]
	var got []byte
	r, err := New(Options{Pins: corpusPins(t, tc.ConfiguredDevices, tc.PinnedKeys), Send: func(_ string, record []byte) {
		got = record
	}})
	if err != nil {
		t.Fatal(err)
	}
	buf := []byte(tc.Record)
	if v := r.Receive(tc.TopicDevice, buf); v != VerdictAccepted {
		t.Fatalf("verdict %q", v)
	}
	for i := range buf {
		buf[i] = ' '
	}
	if string(got) != tc.Record {
		t.Fatal("the bytes sent changed with the caller's buffer")
	}
	if v := r.Receive(tc.TopicDevice, []byte(tc.Record)); v != VerdictReplayed {
		t.Fatalf("the held record changed with the caller's buffer: %q", v)
	}
}
