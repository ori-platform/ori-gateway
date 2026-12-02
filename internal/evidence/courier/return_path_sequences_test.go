// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

type returnPathStep struct {
	Event        string `json:"event"`
	DeviceID     string `json:"device_id"`
	ID           string `json:"id"`
	ArtifactType string `json:"artifact_type"`
	Contract     string `json:"contract"`
	Entry        string `json:"entry"`
	Artifacts    []struct {
		ID           string `json:"id"`
		ArtifactType string `json:"artifact_type"`
		Text         string `json:"text"`
	} `json:"artifacts"`
	Expect struct {
		Published *[]string           `json:"published"`
		Lanes     map[string][]string `json:"lanes"`
		Kept      map[string][]string `json:"kept"`
		Faults    []string            `json:"faults"`
		Stored    *[2]int             `json:"stored"`
		Retrying  []string            `json:"retrying"`
		Outbound  map[string][]string `json:"outbound"`
	} `json:"expect"`
}

type returnPathSequence struct {
	Name         string              `json:"name"`
	Devices      []string            `json:"devices"`
	Declared     map[string]string   `json:"declared"`
	Unconfigured []string            `json:"unconfigured"`
	Outbound     map[string][]string `json:"outbound"`
	Steps        []returnPathStep    `json:"steps"`
}

func loadReturnPathSequences(t *testing.T) []returnPathSequence {
	t.Helper()
	raw, err := specvectors.Read("gateway-evidence-carriage/vectors/return-path.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Sequences []returnPathSequence `json:"sequences"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	return corpus.Sequences
}

// returnPathSequencesReplayed are the corpus sequences replayed through the
// real return publisher and durable sink: those that need per-device lanes and
// a removed device's paused lane, and no declared carriage contract.
var returnPathSequencesReplayed = []string{
	"a refused head holds only its own device's lane",
	"a removed device's lane is kept and paused while another device keeps draining",
	"a restored device's lane resumes from its head in order",
	"a device configured under another device_id never inherits a removed device's lane",
	"an entry published before the removal is redelivered after the device is restored",
	"an authority artifact with no canonical form is not staged, and its entry is retried",
}

// TestReturnPathSequencesAreReplayed replays each listed sequence. A gateway
// reads gateway.device_ids at load, so `remove` and a `declare` that restores a
// device are a restart with the changed set, over the same durable sink and
// signing clock. Every id names one staged artifact; a step's expectation is
// checked against the real queue and what the publisher put on the wire.
func TestReturnPathSequencesAreReplayed(t *testing.T) {
	byName := map[string]returnPathSequence{}
	for _, s := range loadReturnPathSequences(t) {
		byName[s.Name] = s
	}
	for _, name := range returnPathSequencesReplayed {
		seq, ok := byName[name]
		if !ok {
			t.Fatalf("replayed sequence %q is not in the corpus", name)
		}
		t.Run(name, func(t *testing.T) {
			if slices.ContainsFunc(seq.Steps, func(step returnPathStep) bool { return step.Event == "response" }) {
				replayReturnPathResponseSequence(t, seq)
				return
			}
			replayReturnPathSequence(t, seq)
		})
	}
}

func replayReturnPathSequence(t *testing.T, seq returnPathSequence) {
	configured := map[string]bool{}
	for _, device := range seq.Devices {
		if !slices.Contains(seq.Unconfigured, device) {
			configured[device] = true
		}
	}
	serve := func() []string {
		var out []string
		for _, device := range seq.Devices {
			if configured[device] {
				out = append(out, device)
			}
		}
		return out
	}
	declared := maps.Clone(seq.Declared)
	if declared == nil {
		declared = map[string]string{}
	}
	r := newLaneRig(t, serve()...)
	artifacts := map[string][]byte{}
	kinds := map[string]AuthorityArtifactType{}
	idOf := func(payload []byte) string {
		for id, artifact := range artifacts {
			if equalArtifact(t, artifact, payload) {
				return id
			}
		}
		t.Fatalf("a queued artifact is not one the sequence staged: %s", payload)
		return ""
	}
	laneIDs := func(device string) []string {
		out := []string{}
		for _, payload := range r.lane(device) {
			out = append(out, idOf(payload))
		}
		return out
	}

	for i, step := range seq.Steps {
		switch step.Event {
		case "stage":
			if declared[step.DeviceID] != "gateway-evidence-carriage/v1" {
				t.Fatalf("step %d needs a declared carriage the courier does not implement", i)
			}
			switch step.ArtifactType {
			case "delivery_receipt":
				artifacts[step.ID] = r.stage(step.DeviceID)
				kinds[step.ID] = AuthorityDeliveryReceipt
			case "epoch_confirmation":
				artifacts[step.ID] = r.stageEpochConfirmation(step.DeviceID)
				kinds[step.ID] = AuthorityEpochConfirmation
			default:
				t.Fatalf("step %d stages %s, which the courier does not carry on a lane", i, step.ArtifactType)
			}
		case "publish":
			got := r.carry()
			published := []string{}
			for _, device := range seq.Devices {
				if artifact, ok := got[device]; ok {
					published = append(published, idOf(artifact))
				}
			}
			if step.Expect.Published != nil && !slices.Equal(published, *step.Expect.Published) {
				t.Errorf("step %d: published %v, want %v", i, published, *step.Expect.Published)
			}
		case "ack":
			err := r.ack(step.DeviceID, kinds[step.ID], artifacts[step.ID], "applied", "")
			if !configured[step.DeviceID] && err == nil {
				t.Errorf("step %d: an acknowledgement for a removed device was processed", i)
			}
			if configured[step.DeviceID] {
				if err != nil {
					t.Fatalf("step %d: %v", i, err)
				}
			}
		case "remove":
			delete(configured, step.DeviceID)
			r.configure(serve()...)
		case "declare":
			if step.Contract != "gateway-evidence-carriage/v1" {
				t.Fatalf("step %d changes a declaration, which the courier does not implement", i)
			}
			configured[step.DeviceID], declared[step.DeviceID] = true, step.Contract
			r.configure(serve()...)
		default:
			t.Fatalf("step %d: event %q is not replayed", i, step.Event)
		}
		if len(step.Expect.Kept) != 0 || len(step.Expect.Faults) != 0 || len(step.Expect.Retrying) != 0 {
			t.Fatalf("step %d expects kept artifacts, faults or a retry the courier does not implement", i)
		}
		for device, want := range step.Expect.Lanes {
			if got := laneIDs(device); !slices.Equal(got, want) {
				t.Errorf("step %d: %s lane %v, want %v", i, device, got, want)
			}
		}
		if step.Expect.Stored != nil && (r.sink.Len() != step.Expect.Stored[0] || r.sink.Len() != step.Expect.Stored[1]) {
			// Every corpus artifact counts one byte by default.
			t.Errorf("step %d: %d stored, want %v", i, r.sink.Len(), *step.Expect.Stored)
		}
	}
}
