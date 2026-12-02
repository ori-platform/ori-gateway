// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

type returnPathCorpus struct {
	CanonicalCases []struct {
		Name      string `json:"name"`
		Text      string `json:"text"`
		Canonical bool   `json:"canonical"`
	} `json:"canonical_cases"`
	Sequences []struct {
		Name string `json:"name"`
	} `json:"sequences"`
}

func loadReturnPathCorpus(t *testing.T) returnPathCorpus {
	t.Helper()
	raw, err := specvectors.Read("gateway-evidence-carriage/vectors/return-path.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus returnPathCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.CanonicalCases) == 0 || len(corpus.Sequences) == 0 {
		t.Fatal("the return-path corpus holds no canonical cases or sequences")
	}
	return corpus
}

// TestCanonicalFormVectorCases stages every canonical-form case of the
// return-path corpus through DurableAuthoritySink.Store, routed to its
// device: a case with a canonical form is staged, and one without is refused
// as having none and leaves the sink empty. The case's own text is kept whole;
// only the routing member is added before it.
func TestCanonicalFormVectorCases(t *testing.T) {
	for _, c := range loadReturnPathCorpus(t).CanonicalCases {
		t.Run(c.Name, func(t *testing.T) {
			if !strings.HasPrefix(c.Text, "{") {
				t.Fatalf("case text %q is not an object", c.Text)
			}
			payload := []byte(`{"device_id":"dev-a",` + c.Text[1:])
			sink, err := OpenDurableAuthoritySink(QueueOptions{Directory: filepath.Join(t.TempDir(), "return"), MaxItems: 10, MaxBytes: 1 << 20})
			if err != nil {
				t.Fatal(err)
			}
			err = sink.Store(context.Background(), AuthorityArtifact{Type: AuthorityDeliveryReceipt, DeviceID: "dev-a", Payload: payload})
			switch {
			case c.Canonical && err != nil:
				t.Fatalf("refused: %v", err)
			case c.Canonical && sink.Len() != 1:
				t.Fatal("not staged")
			case !c.Canonical && !errors.Is(err, errNoCanonicalForm):
				t.Fatalf("Store = %v, want refused as having no canonical form", err)
			case !c.Canonical && sink.Len() != 0:
				t.Fatal("an artifact with no canonical form was staged")
			}
		})
	}
}

// TestAResponseCarryingANonCanonicalArtifactIsUnrecognised returns a covering
// receipt and then an epoch confirmation with no canonical form. As for an
// artifact the gateway cannot durably stage (evidence-transport/v2): the
// receipt before it stays staged, the confirmation is not staged, the
// envelope is retained and backs off, and delivery reads degraded.
func TestAResponseCarryingANonCanonicalArtifactIsUnrecognised(t *testing.T) {
	for name, probe := range map[string]string{
		"an integer above the bound":   `9007199254740992`,
		"a non-integer below the zone": `0.00001`,
		"an overflowing exponent":      `1e400`,
		"an unpaired surrogate":        `"\ud800"`,
	} {
		t.Run(name, func(t *testing.T) {
			q, sink, worker, logs := memberWorker(t, func(seq int) []AuthorityArtifact {
				return []AuthorityArtifact{
					{Type: AuthorityDeliveryReceipt, Payload: validReceiptBytes("dev-a", seq, seq)},
					{Type: AuthorityEpochConfirmation, Payload: []byte(`{"v":1,"device_id":"dev-a","anchor_epoch_id":"epoch","signature":"ed25519:authority","probe":` + probe + `}`)},
				}
			})
			waitFor(t, "the lane to back off", func() bool {
				e, ok := laneEntry(worker, LaneKey{Device: "dev-a", Lane: LaneEvidence})
				return ok && e.State == DeviceBackingOff
			})
			if q.Len() != 1 {
				t.Fatal("the envelope whose response carried a non-canonical artifact was not retained")
			}
			if sink.Len() != 1 {
				t.Fatalf("%d artifacts staged, want the receipt alone", sink.Len())
			}
			if head, _ := sink.queue.Peek(); head.Type != artifactDeliveryReceipt {
				t.Fatalf("staged %s, want the receipt", head.Type)
			}
			if status := worker.Status(); !status.Degraded {
				t.Fatalf("status = %+v, want degraded", status)
			}
			if !strings.Contains(logs.String(), `"msg":"evidence authority artifact has no canonical form; not staged","artifact_type":"epoch_confirmation"`) {
				t.Fatalf("the refusal was not logged:\n%s", logs.String())
			}
		})
	}
}

// TestAStagedArtifactWithNoCanonicalFormIsNeverPublished encodes an artifact
// staged before staging tested for a canonical form: the gateway never emits
// the inbound message carrying it.
func TestAStagedArtifactWithNoCanonicalFormIsNeverPublished(t *testing.T) {
	for _, probe := range []string{`9007199254740992`, `1e400`, `0.00001`, `"\ud800"`} {
		legacy := []byte(`{"v":1,"device_id":"dev-a","anchor_epoch_id":"epoch","signature":"ed25519:authority","probe":` + probe + `}`)
		if _, err := encodeInbound("dev-a", AuthorityEpochConfirmation, legacy, 1, "runtime-gateway-envelope-secret"); !errors.Is(err, errQueuedArtifactNotCanonical) {
			t.Fatalf("probe %s: encodeInbound = %v, want held back", probe, err)
		}
	}
}

// TestCanonicalTextReadsStringsWhole puts number-like and surrogate-like
// text inside strings, after escaped quotes and backslashes, where it is text
// and decides nothing; and an unpaired surrogate after an escaped backslash,
// where it does.
func TestCanonicalTextReadsStringsWhole(t *testing.T) {
	for text, canonical := range map[string]bool{
		`{"a":"x\"1e999"}`:          true,
		`{"a":"a\\"}`:               true,
		`{"a":"\\ud800"}`:           true,
		`{"a":"a\\\ud800"}`:         false,
		`{"x\"9007199254740993":1}`: true,
	} {
		err := requireCanonicalText([]byte(text))
		if (err == nil) != canonical {
			t.Errorf("%s: err=%v, want canonical=%v", text, err, canonical)
		}
	}
}

// TestCanonicalNumberJudgesBothReadings refuses a number token whose exact
// decimal value or whose decoded double is outside the zone, so a decode can
// never carry a value across a bound: exactly zero is any spelling of zero,
// not a token that decodes to it.
func TestCanonicalNumberJudgesBothReadings(t *testing.T) {
	for token, canonical := range map[string]bool{
		"0.0": true, "-0.0": true, "0e5": true, "0.000e-999": true, "00.0": true,
		"1e-400": false, "-1e-400": false, "0." + strings.Repeat("0", 400) + "1": false,
		"0.000099999999999999999": false, "0.00009999999999999999": false,
		"9999999999999999.9": false, "9999999999999998.0": true,
		"0.0001": true, "1e-4": true, "10e-5": true, "0.00001": false,
		"1e16": false, "1e15": true, "99999999999999.99e2": false, "99999999999999.98e2": true, "1E2": true,
		"1e99999999999": false, "1e-99999999999": false,
	} {
		if got := canonicalNumber(token); got != canonical {
			t.Errorf("%s: canonical=%v, want %v", token, got, canonical)
		}
	}
}

// returnPathCompatibilityPin is the pin of every unreplayed return-path
// sequence that needs the declared inbound carriage contract
// (gateway-config evidence.device_carriage): the courier does not read it, keep
// an artifact its contract cannot carry outside every lane, raise
// return_path_incompatible, move an entry a changed declaration cannot carry out
// of its lane, or count kept artifacts toward the return store's capacity. The
// sequences replayed in return_path_sequences_test.go need per-device lanes, a
// removed device's paused lane, and the courier's existing response staging
// alone. A sequence the corpus gains fails until it is listed in one place, and
// one it drops fails until it is removed.
var returnPathCompatibilityPin = vectorPin{
	Requirement: "missing_requirement:return-path-compatibility",
	Issue:       "https://github.com/ori-platform/ori-gateway/issues/207",
	Observed:    "not replayed: the courier does not read a device's declared carriage contract, keep an artifact its contract cannot carry outside every lane, raise return_path_incompatible, move an entry a changed declaration cannot carry out of its lane, or count kept artifacts toward the return store's capacity",
}

// returnPathResponseSetSequence is the one sequence that also needs a bound
// on staging an authority response's artifacts, which waits on the refusal
// return set.
const returnPathResponseSetSequence = "a response that cannot be kept leaves its lane entry unadvanced and retried, and another device is unaffected"

// returnPathSequencePin is the pin of an unreplayed sequence.
func returnPathSequencePin(name string) vectorPin {
	pin := returnPathCompatibilityPin
	if name == returnPathResponseSetSequence {
		pin.Observed += "; it also needs response-set staging when the return store cannot keep a response's artifacts, which waits on missing_requirement:refusal-return-set"
	}
	return pin
}

var returnPathSequenceNames = []string{
	"a mixed site: legacy device A never acknowledges and device B still receives its receipt and confirmation",
	"a disposition for a legacy device is kept outside its lane and raises return_path_incompatible",
	"an undeclared device is gateway-api/v1",
	"a declaration changed to gateway-evidence-carriage/v1 stages the kept artifacts in order",
	"kept artifacts are idempotent by digest",
	"kept artifacts keep their arrival order",
	"a removed device's kept artifacts are retained until it is restored under a compatible declaration",
	"a response that cannot be kept leaves its lane entry unadvanced and retried, and another device is unaffected",
	"an artifact staged for a removed device joins its paused lane or is kept, as its declaration at removal says",
	"a declaration changed to gateway-api/v1 moves the entries it cannot carry out of the lane, and the rest continue",
	"an acknowledgement for an entry that left the lane retires nothing, and the entry is redelivered once restaged",
	"a removed device restored under a declaration that cannot carry its lane keeps those entries outside every lane",
	"repeated declaration changes keep each artifact once and in order",
	"a restart keeps each moved artifact exactly once",
	"a lane whose published head moved out continues with the entry behind it",
	"a device downgraded, removed and restored under gateway-evidence-carriage/v1 stages its kept artifacts",
}

// TestReturnPathSequencesArePinned holds the replayed and the unreplayed
// sequences together equal to the corpus's, so none is dropped silently.
func TestReturnPathSequencesArePinned(t *testing.T) {
	if !pinRequirement.MatchString(returnPathCompatibilityPin.Requirement) || !pinIssue.MatchString(returnPathCompatibilityPin.Issue) {
		t.Fatal("the sequence pin needs a missing_requirement:<id> and its tracking issue's full URL")
	}
	listed := map[string]bool{}
	for _, name := range returnPathSequenceNames {
		listed[name] = true
	}
	replayed := map[string]bool{}
	for _, name := range returnPathSequencesReplayed {
		if listed[name] {
			t.Errorf("sequence %q is both replayed and pinned", name)
		}
		replayed[name], listed[name] = true, true
	}
	seen := map[string]bool{}
	for _, s := range loadReturnPathCorpus(t).Sequences {
		seen[s.Name] = true
		if !listed[s.Name] {
			t.Errorf("sequence %q is neither replayed nor pinned", s.Name)
			continue
		}
		if replayed[s.Name] {
			continue
		}
		pin := returnPathSequencePin(s.Name)
		t.Logf("expected failure, %s (%s): %s: %s", pin.Requirement, pin.Issue, s.Name, pin.Observed)
	}
	for name := range listed {
		if !seen[name] {
			t.Errorf("pinned sequence %q is not in the corpus", name)
		}
	}
}
