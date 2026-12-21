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
		if _, err := encodeInbound("dev-a", AuthorityEpochConfirmation, legacy, 1, envCreds(t, "runtime-gateway-envelope-secret", "")); !errors.Is(err, errQueuedArtifactNotCanonical) {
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
