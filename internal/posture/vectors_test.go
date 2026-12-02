// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package posture

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

type postureCorpus struct {
	Records []struct {
		Name              string            `json:"name"`
		Record            string            `json:"record"`
		TopicDevice       string            `json:"topic_device"`
		ConfiguredDevices []string          `json:"configured_devices"`
		PinnedKeys        map[string]string `json:"pinned_keys"`
		GatewayWallMS     int64             `json:"gateway_wall_ms"`
		Expected          string            `json:"expected"`
	} `json:"records"`
	Sequences []postureSequence `json:"sequences"`
}

type postureSequence struct {
	Name              string            `json:"name"`
	ConfiguredDevices []string          `json:"configured_devices"`
	PinnedKeys        map[string]string `json:"pinned_keys"`
	StoreReadable     bool              `json:"store_readable"`
	StoreCondition    string            `json:"store_condition"`
	Events            []postureEvent    `json:"events"`
}

type postureEvent struct {
	Event             string            `json:"event"`
	TopicDevice       string            `json:"topic_device"`
	Record            string            `json:"record"`
	StoreWrite        string            `json:"store_write"`
	StoreReadable     *bool             `json:"store_readable"`
	ConfiguredDevices []string          `json:"configured_devices"`
	PinnedKeys        map[string]string `json:"pinned_keys"`
	WallMS            int64             `json:"wall_ms"`
	MonoMS            int64             `json:"mono_ms"`
	Expected          struct {
		Verdict string                     `json:"verdict"`
		States  map[string]json.RawMessage `json:"states"`
	} `json:"expected"`
}

func loadPostureCorpus(t *testing.T) postureCorpus {
	t.Helper()
	raw, err := specvectors.Read("runtime-posture/vectors/posture-v1.json")
	if err != nil {
		t.Fatalf("the runtime-posture vectors are required: %v", err)
	}
	var corpus postureCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Records) == 0 || len(corpus.Sequences) == 0 {
		t.Fatal("the corpus has no records or no sequences")
	}
	return corpus
}

func testPins(t *testing.T, devices []string, pinned map[string]string) Pins {
	t.Helper()
	pins := Pins{Devices: devices, Keys: map[string]Key{}}
	for device, value := range pinned {
		key, rule := ParsePin(value)
		if rule != "" {
			t.Fatalf("corpus pin for %s refused: %s", device, rule)
		}
		pins.Keys[device] = key
	}
	return pins
}

// TestRecordVectors judges every record case at checks 3 to 10.
func TestRecordVectors(t *testing.T) {
	for _, tc := range loadPostureCorpus(t).Records {
		t.Run(tc.Name, func(t *testing.T) {
			pins := testPins(t, tc.ConfiguredDevices, tc.PinnedKeys)
			_, _, reason := Judge(pins, tc.TopicDevice, []byte(tc.Record), tc.GatewayWallMS)
			got := reason
			if got == "" {
				got = "pass"
			}
			if got != tc.Expected {
				t.Fatalf("verdict %q, corpus %q", got, tc.Expected)
			}
		})
	}
}

// sequenceStore stands in for the posture store file: the bytes last
// written, and the outstanding write's bytes.
type sequenceStore struct {
	written []byte
	pending []byte
	gen     uint64
}

// TestReceiverSequences runs every receiver sequence through the receiver,
// driving its writes and reads as the corpus's events describe them.
func TestReceiverSequences(t *testing.T) {
	for _, seq := range loadPostureCorpus(t).Sequences {
		t.Run(seq.Name, func(t *testing.T) {
			devices, pinned := seq.ConfiguredDevices, seq.PinnedKeys
			store := &sequenceStore{}
			start := func(readable bool, condition string) *Receiver {
				r, err := NewReceiver(testPins(t, devices, pinned))
				if err != nil {
					t.Fatal(err)
				}
				switch {
				case readable:
					if err := r.Load(store.written, nil); err != nil {
						t.Fatalf("load: %v", err)
					}
				case condition == "corrupt":
					if err := r.Load([]byte("{not a store"), nil); err == nil {
						t.Fatal("a corrupt store loaded")
					}
				default:
					if err := r.Load(nil, errors.New("unreadable")); err == nil {
						t.Fatal("an unreadable store loaded")
					}
				}
				return r
			}
			r := start(seq.StoreReadable, seq.StoreCondition)
			for i, ev := range seq.Events {
				mono := time.Duration(ev.MonoMS) * time.Millisecond
				verdict := ""
				switch ev.Event {
				case "receive":
					c, reason := r.Check(ev.TopicDevice, []byte(ev.Record), ev.WallMS, mono)
					verdict = reason
					changed := false
					if c != nil {
						verdict, changed = r.Order(c)
					}
					// A message writes only the change it made; a failed write
					// is retried on its own pacing, never once per message.
					if changed && r.WriteDue() {
						data, gen, err := r.StartWrite()
						if err != nil {
							t.Fatalf("event %d: start write: %v", i, err)
						}
						switch ev.StoreWrite {
						case "":
							r.WriteDone(gen, true)
							store.written = data
						case "fails":
							r.WriteDone(gen, false)
						case "stalls":
							store.pending, store.gen = data, gen
							r.WriteBoundPassed(gen)
						default:
							t.Fatalf("event %d: unknown store_write %q", i, ev.StoreWrite)
						}
					}
				case "store_write_completes":
					if r.Writing() {
						r.WriteDone(store.gen, true)
						store.written = store.pending
					} else {
						data, gen, err := r.StartWrite()
						if err != nil {
							t.Fatalf("event %d: retry write: %v", i, err)
						}
						r.WriteDone(gen, true)
						store.written = data
					}
				case "store_read_succeeds":
					if err := r.Load(store.written, nil); err != nil {
						t.Fatalf("event %d: read: %v", i, err)
					}
				case "restart":
					if ev.ConfiguredDevices != nil {
						devices = ev.ConfiguredDevices
					}
					if ev.PinnedKeys != nil {
						pinned = ev.PinnedKeys
					}
					readable := ev.StoreReadable == nil || *ev.StoreReadable
					r = start(readable, "unreadable")
				case "observe":
				default:
					t.Fatalf("event %d: unknown event %q", i, ev.Event)
				}
				if verdict != ev.Expected.Verdict {
					t.Fatalf("event %d (%s): verdict %q, corpus %q", i, ev.Event, verdict, ev.Expected.Verdict)
				}
				got := r.States(ev.WallMS, mono)
				for device, want := range ev.Expected.States {
					encoded, err := json.Marshal(got[device])
					if err != nil {
						t.Fatal(err)
					}
					var gotMap, wantMap map[string]any
					_ = json.Unmarshal(encoded, &gotMap)
					_ = json.Unmarshal(want, &wantMap)
					if !reflect.DeepEqual(gotMap, wantMap) {
						t.Fatalf("event %d (%s): %s state\n got %s\nwant %s", i, ev.Event, device, encoded, want)
					}
				}
				if len(got) != len(ev.Expected.States) {
					t.Fatalf("event %d: %d states, corpus %d", i, len(got), len(ev.Expected.States))
				}
			}
		})
	}
}

// TestKeyAdmissionCorpus holds admitKey to ed25519-key-admission/v1's
// corpus, and the verifier it guards to the corpus's signature cases.
func TestKeyAdmissionCorpus(t *testing.T) {
	raw, err := specvectors.Read("ed25519-key-admission/vectors-v1.json")
	if err != nil {
		t.Fatalf("the key-admission vectors are required: %v", err)
	}
	var corpus struct {
		PublicKeys []struct {
			Key      string `json:"public_key_hex"`
			Expected string `json:"expected"`
			Clause   string `json:"clause"`
		} `json:"public_keys"`
		MixedOrder []struct {
			Key      string `json:"public_key_hex"`
			Expected string `json:"expected"`
			Clause   string `json:"clause"`
		} `json:"mixed_order"`
		Signatures []struct {
			Key       string `json:"public_key_hex"`
			Message   string `json:"message_hex"`
			Signature string `json:"signature_hex"`
			Expected  string `json:"expected"`
		} `json:"keyless_signatures"`
		TorsionShift []struct {
			Key       string `json:"public_key_hex"`
			Message   string `json:"message_hex"`
			Signature string `json:"signature_hex"`
			Expected  string `json:"expected"`
		} `json:"torsion_shift_signatures"`
		Negated []struct {
			Key      string `json:"public_key_hex"`
			Negated  string `json:"negated_public_key_hex"`
			Identity string `json:"identity_hex"`
		} `json:"negated_keys"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	decodeKey := func(s string) Key {
		var k Key
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			t.Fatalf("bad key %q", s)
		}
		copy(k[:], b)
		return k
	}
	cases := append(corpus.PublicKeys, corpus.MixedOrder...)
	if len(cases) < 91 {
		t.Fatalf("expected at least 91 key cases, found %d", len(cases))
	}
	for _, tc := range cases {
		clause := admitKey(decodeKey(tc.Key))
		switch {
		case tc.Expected == "accepted" && clause != "":
			t.Errorf("%s refused as %s, want accepted", tc.Key, clause)
		case tc.Expected == "refused" && clause != tc.Clause:
			t.Errorf("%s refused as %q, want %q", tc.Key, clause, tc.Clause)
		}
	}
	verify := func(key, message, signature string) bool {
		k := decodeKey(key)
		m, _ := hex.DecodeString(message)
		s, _ := hex.DecodeString(signature)
		return admitKey(k) == "" && ed25519.Verify(ed25519.PublicKey(k[:]), m, s)
	}
	for _, tc := range append(corpus.Signatures, corpus.TorsionShift...) {
		if got := verify(tc.Key, tc.Message, tc.Signature); got != (tc.Expected == "accepted") {
			t.Errorf("signature under %s verified %v, corpus %s", tc.Key, got, tc.Expected)
		}
	}
	for _, tc := range corpus.Negated {
		a, b := decodeKey(tc.Key), decodeKey(tc.Negated)
		if admitKey(a) != "" || admitKey(b) != "" {
			t.Errorf("a key or its negation refused")
		}
		id := decodeKey(tc.Identity)
		if a.Recognised() != Recognised(id) || b.Recognised() != Recognised(id) {
			t.Errorf("negated keys do not share their recognised identity")
		}
		if a.Identity() == b.Identity() {
			t.Errorf("a key and its negation share a key_identity")
		}
	}

}
