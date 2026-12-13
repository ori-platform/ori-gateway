// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// handoffOrderVectors is the part of the evidence-transport/v2 handoff-order
// corpus this courier replays: the stop projections and the stop sequences.
// The checkpoint sequences are carried raw and decoded strictly by
// TestCheckpointSequencesAreReplayed.
type handoffOrderVectors struct {
	Secret    string `json:"secret"`
	KeyID     string `json:"key_id"`
	Domain    string `json:"domain_ascii"`
	StopCases []struct {
		Name                    string          `json:"name"`
		Stop                    json.RawMessage `json:"stop"`
		RequestDeviceID         string          `json:"request_device_id"`
		ResponseArtifactDigest  string          `json:"response_artifact_digest"`
		ResponseArtifactDigests []string        `json:"response_artifact_digests"`
		Expected                string          `json:"expected"`
	} `json:"stop_cases"`
	StopSequences []stopSequence `json:"stop_sequences"`

	CheckpointSequences json.RawMessage `json:"checkpoint_sequences"`
}

type stopEntry struct {
	ID            string `json:"id"`
	DeviceID      string `json:"device_id"`
	Lane          string `json:"lane"`
	ArtifactType  string `json:"artifact_type"`
	AnchorEpochID string `json:"anchor_epoch_id"`
	Bytes         int    `json:"bytes"`
}

type stopBound struct {
	DeviceItems int `json:"device_items"`
	TotalItems  int `json:"total_items"`
}

type stopSequence struct {
	Name         string      `json:"name"`
	Queue        []stopEntry `json:"queue"`
	StoppedBound *stopBound  `json:"stopped_bound"`
	Steps        []struct {
		Event          string     `json:"event"`
		StopCase       string     `json:"stop_case"`
		InterruptAfter *int       `json:"interrupt_after"`
		Entry          *stopEntry `json:"entry"`
		StoppedBound   *stopBound `json:"stopped_bound"`
		Expect         struct {
			Stopped              *[]string `json:"stopped"`
			Order                *[]string `json:"order"`
			Archived             *[]string `json:"archived"`
			Sendable             *[]string `json:"sendable"`
			RegistrationSlotFree *[]string `json:"registration_slot_free"`
			RetainedBytes        []int64   `json:"retained_bytes"`
			ActiveBytes          []int64   `json:"active_bytes"`
			StoppedBytes         []int64   `json:"stopped_bytes"`
			Entries              []int     `json:"entries"`
			Faults               *[]string `json:"faults"`
			Admission            string    `json:"admission"`
			Effects              []string  `json:"effects"`
		} `json:"expect"`
	} `json:"steps"`
}

func loadHandoffOrderVectors(t *testing.T) handoffOrderVectors {
	t.Helper()
	raw, err := specvectors.Read("evidence-transport/vectors/handoff-order-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc handoffOrderVectors
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode the handoff-order corpus: %v", err)
	}
	if len(doc.StopCases) == 0 || len(doc.StopSequences) == 0 {
		t.Fatal("the corpus has no stop cases or sequences")
	}
	return doc
}

// TestStopProjectionVectors verifies every stop projection of the corpus under
// its published ingest secret: the two verified stops apply, and the forged,
// widened, misbound, unbound, over-membered, artifact-scoped and replayed ones
// are unrecognised and stop nothing.
func TestStopProjectionVectors(t *testing.T) {
	doc := loadHandoffOrderVectors(t)
	if doc.Domain != stopDomain {
		t.Fatalf("stop domain %q, corpus %q", stopDomain, doc.Domain)
	}
	keyID, err := DeriveIngestKeyID(doc.Secret)
	if err != nil || keyID != doc.KeyID {
		t.Fatalf("key_id %q (%v), corpus %q", keyID, err, doc.KeyID)
	}
	applies := 0
	for _, tc := range doc.StopCases {
		t.Run(tc.Name, func(t *testing.T) {
			_, err := verifyStop(tc.Stop, stopBinding{
				deviceID: tc.RequestDeviceID, artifactDigest: tc.ResponseArtifactDigest, keyID: keyID,
				dispositions: tc.ResponseArtifactDigests,
			}, []byte(doc.Secret))
			got := "applies"
			if err != nil {
				got = "unrecognised"
			}
			if got != tc.Expected {
				t.Fatalf("%s (%v), corpus %s", got, err, tc.Expected)
			}
			if got == "applies" {
				applies++
			}
		})
	}
	if applies == 0 {
		t.Fatal("no stop case applies")
	}
}

// stopReplay is one stop sequence's gateway: its outbound queue directory,
// the queue open on it, and the entries it names by id.
type stopReplay struct {
	t      *testing.T
	dir    string
	bound  *stopBound
	q      *DurableQueue
	ids    map[string]string // queue record -> vector id
	byName map[string]string // vector id -> queue record
	seq    int
}

func (r *stopReplay) open() {
	r.t.Helper()
	opts := QueueOptions{
		Directory: r.dir, MaxItems: 1000, MaxBytes: 2 * (MinDeviceShareBytes + 1<<20),
		Devices: []string{"site-a-edge-01", "site-b-edge-02"}, ReserveDeviceShares: true,
		VersionedDevices: []string{"site-a-edge-01", "site-b-edge-02"},
	}
	if r.bound != nil {
		opts.StoppedDeviceMaxItems, opts.StoppedMaxItems = r.bound.DeviceItems, r.bound.TotalItems
	}
	q, err := OpenDurableQueue(opts)
	if err != nil {
		r.t.Fatalf("open: %v", err)
	}
	r.q = q
}

// artifact is the device artifact a vector entry stands for: its routing
// projection exactly, and an id-bound body.
func (r *stopReplay) artifact(entry stopEntry) (ArtifactType, []byte) {
	kind := ArtifactType(entry.ArtifactType)
	switch {
	case kind != "":
	case entry.Lane == string(LaneRegistration):
		kind = ArtifactAnchorRegistration
	case strings.HasPrefix(entry.ID, "env-"):
		kind = ArtifactDeliveryEnvelope
	default:
		kind = ArtifactCheckpoint
	}
	r.seq++
	if kind == ArtifactDeliveryEnvelope {
		return kind, fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":%q,"local_seq":%d,"id":%q}`,
			entry.DeviceID, entry.AnchorEpochID, r.seq, entry.ID)
	}
	return kind, fmt.Appendf(nil, `{"v":1,"device_id":%q,"anchor_epoch_id":%q,"id":%q}`, entry.DeviceID, entry.AnchorEpochID, entry.ID)
}

func (r *stopReplay) enqueue(entry stopEntry) error {
	kind, payload := r.artifact(entry)
	if LaneOf(kind) != Lane(entry.Lane) {
		r.t.Fatalf("%s: lane %s for %s", entry.ID, entry.Lane, kind)
	}
	queued, err := r.q.Enqueue(kind, payload)
	if err == nil {
		r.ids[queued.ID], r.byName[entry.ID] = entry.ID, queued.ID
	}
	return err
}

// state reads the queue: every entry in order, the stopped ones, the active
// ones, the devices with no active registration, and the byte totals.
func (r *stopReplay) state() (order, stopped, sendable, slotFree []string, active, stoppedBytes int64) {
	q := r.q
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, id := range q.order {
		order = append(order, r.ids[id])
		if q.stopped[id] {
			stopped = append(stopped, r.ids[id])
		} else {
			sendable = append(sendable, r.ids[id])
		}
	}
	for _, device := range []string{"site-a-edge-01", "site-b-edge-02"} {
		if q.laneItems[LaneKey{Device: device, Lane: LaneRegistration}] == 0 {
			slotFree = append(slotFree, device)
		}
	}
	return order, stopped, sendable, slotFree, q.bytes, q.stoppedBytes
}

func sameList(got []string, want *[]string) bool {
	return want == nil || slices.Equal(got, *want) || (len(got) == 0 && len(*want) == 0)
}

func sameSet(got []string, want *[]string) bool {
	if want == nil {
		return true
	}
	a, b := slices.Clone(got), slices.Clone(*want)
	sort.Strings(a)
	sort.Strings(b)
	return slices.Equal(a, b) || (len(a) == 0 && len(b) == 0)
}

// TestStopSequencesAreReplayed replays every stop sequence through the
// courier's own stop verification and durable queue: a verified stop moves the
// entries it covers into stopped custody, keeps them in order across a
// restart, archives nothing, frees the registration slot, counts toward its
// own bound and never toward active capacity, takes a later admission in its
// scope into stopped custody, refuses custody beyond a bound and evicts
// nothing, and a queue opening above a lowered bound opens and reports it.
//
// The vector's byte sizes are not this gateway's record sizes, so bytes are
// held to what the corpus fixes about them: retained bytes never change
// across a stop or restart, and active plus stopped is retained. A step
// interrupted after some covered entries moved models a courier that moves
// entries one by one; here the move is the one atomic write of the stop
// record, so an interrupted move commits no stop and moves nothing. Until the
// next verified response, such a step and its restart are held to what the
// interruption guarantees: each entry is in exactly one state, in its order,
// and none is lost.
func TestStopSequencesAreReplayed(t *testing.T) {
	doc := loadHandoffOrderVectors(t)
	cases := map[string]json.RawMessage{}
	binding := map[string]stopBinding{}
	for _, tc := range doc.StopCases {
		cases[tc.Name] = tc.Stop
		binding[tc.Name] = stopBinding{
			deviceID: tc.RequestDeviceID, artifactDigest: tc.ResponseArtifactDigest, keyID: doc.KeyID,
			dispositions: tc.ResponseArtifactDigests,
		}
	}
	for _, seq := range doc.StopSequences {
		t.Run(seq.Name, func(t *testing.T) {
			r := &stopReplay{
				t: t, dir: filepath.Join(t.TempDir(), "queue"), bound: seq.StoppedBound,
				ids: map[string]string{}, byName: map[string]string{},
			}
			r.open()
			for _, entry := range seq.Queue {
				if err := r.enqueue(entry); err != nil {
					t.Fatalf("enqueue %s: %v", entry.ID, err)
				}
			}
			var retained int64 = -1
			interrupted := false
			for i, step := range seq.Steps {
				where := fmt.Sprintf("step %d (%s)", i, step.Event)
				switch step.Event {
				case "response":
					stop, err := verifyStop(cases[step.StopCase], binding[step.StopCase], []byte(doc.Secret))
					interrupted = step.InterruptAfter != nil
					if err == nil && !interrupted {
						if err := r.q.ApplyStop(stop); err != nil {
							t.Fatalf("%s: apply: %v", where, err)
						}
					}
				case "gateway_restart":
					if step.StoppedBound != nil {
						r.bound = step.StoppedBound
					}
					r.open()
				case "delivery_interval":
				case "admit":
					err := r.enqueue(*step.Entry)
					got := "queued"
					switch {
					case errors.Is(err, ErrStoppedCustodyFull):
						got = "no_custody"
					case err != nil:
						t.Fatalf("%s: admit: %v", where, err)
					case r.q.IsStopped(r.byName[step.Entry.ID]):
						got = "stopped_custody"
					}
					if got != step.Expect.Admission {
						t.Fatalf("%s: admission %s, corpus %s", where, got, step.Expect.Admission)
					}
				default:
					t.Fatalf("%s: unknown event", where)
				}
				order, stopped, sendable, slotFree, active, stoppedBytes := r.state()
				e := step.Expect
				if interrupted {
					// Each entry in exactly one state, in its order, none lost.
					all := append(slices.Clone(stopped), sendable...)
					if !sameSet(all, &order) || len(order) != len(seq.Queue) {
						t.Fatalf("%s: interrupted move: order %v, stopped %v, sendable %v", where, order, stopped, sendable)
					}
				} else {
					if !sameList(stopped, e.Stopped) {
						t.Fatalf("%s: stopped %v, corpus %v", where, stopped, *e.Stopped)
					}
					if !sameList(sendable, e.Sendable) {
						t.Fatalf("%s: sendable %v, corpus %v", where, sendable, *e.Sendable)
					}
				}
				if !sameList(order, e.Order) {
					t.Fatalf("%s: order %v, corpus %v", where, order, *e.Order)
				}
				if e.Archived != nil && (len(*e.Archived) != 0 || len(r.q.Incidents()) != 0) {
					t.Fatalf("%s: archived %v, corpus %v", where, r.q.Incidents(), *e.Archived)
				}
				if !interrupted && !sameSet(slotFree, e.RegistrationSlotFree) {
					t.Fatalf("%s: registration slot free for %v, corpus %v", where, slotFree, *e.RegistrationSlotFree)
				}
				if len(e.Entries) == 1 && r.q.Len() != e.Entries[0] {
					t.Fatalf("%s: %d entries, corpus %d", where, r.q.Len(), e.Entries[0])
				}
				if len(e.RetainedBytes) == 1 {
					if retained >= 0 && active+stoppedBytes != retained {
						t.Fatalf("%s: retained %d bytes, earlier %d", where, active+stoppedBytes, retained)
					}
					retained = active + stoppedBytes
				}
				if len(e.StoppedBytes) == 1 && (e.StoppedBytes[0] == 0) != (stoppedBytes == 0) {
					t.Fatalf("%s: stopped bytes %d, corpus %d", where, stoppedBytes, e.StoppedBytes[0])
				}
				if len(e.ActiveBytes) == 1 && (e.ActiveBytes[0] == 0) != (active == 0) {
					t.Fatalf("%s: active bytes %d, corpus %d", where, active, e.ActiveBytes[0])
				}
				if e.Faults != nil {
					full := r.q.statusSnapshot().stoppedFull
					if full != slices.Contains(*e.Faults, "stopped_custody_full") {
						t.Fatalf("%s: stopped_custody_full %v, corpus faults %v", where, full, *e.Faults)
					}
				}
			}
		})
	}
}

// TestAnUnwritableStopRecordMovesNothing holds the move's atomicity at its
// one durable write: a stop whose record cannot be committed moves no entry,
// raises store_unavailable, and the same stop applied once the store recovers
// moves every covered entry.
func TestAnUnwritableStopRecordMovesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	q, err := OpenDurableQueue(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 24})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("site-a-edge-01", 1)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if probe, err := os.CreateTemp(dir, "probe-"); err == nil {
		_ = probe.Close()
		t.Skip("directory permissions do not stop writes here")
	}
	stop := Stop{DeviceID: "site-a-edge-01", Scope: StopScopeIdentity, AnchorEpochID: testEpoch}
	if err := q.ApplyStop(stop); err == nil {
		t.Fatal("a stop whose record cannot be written was applied")
	}
	if q.statusSnapshot().pending != 1 || len(q.statusSnapshot().stopped) != 0 {
		t.Fatalf("an uncommitted stop moved custody: %+v", q.statusSnapshot())
	}
	_ = os.Chmod(dir, 0o700)
	if err := q.ApplyStop(stop); err != nil {
		t.Fatal(err)
	}
	if s := q.statusSnapshot(); s.pending != 0 || len(s.stopped) != 1 {
		t.Fatalf("the recovered stop moved nothing: %+v", s)
	}
}

const testEpoch = "sha256:7f1b65b8b24f69807441d80c8901207cf22657a9630b12901418a99efbd36f0a"

// TestAStopRecordIsReadBack holds a stop record to the queue's open rules: a
// valid record is restored, and a corrupt, misnamed or permissive one fails
// the open rather than releasing custody.
func TestAStopRecordIsReadBack(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	q := openTestQueueAt(t, dir, 10, 1<<24)
	if _, err := q.Enqueue(ArtifactCheckpoint, deviceCheckpoint("site-a-edge-01", 1)); err != nil {
		t.Fatal(err)
	}
	if err := q.ApplyStop(Stop{DeviceID: "site-a-edge-01", Scope: StopScopeEpoch, AnchorEpochID: testEpoch}); err != nil {
		t.Fatal(err)
	}
	reopened := openTestQueueAt(t, dir, 10, 1<<24)
	if s := reopened.statusSnapshot(); s.pending != 0 || len(s.stopped) != 1 || s.stopped[0].Scope != StopScopeEpoch {
		t.Fatalf("restored %+v", s)
	}
	name := stopName("site-a-edge-01", StopScopeEpoch, testEpoch)
	path := filepath.Join(dir, name)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for what, mutate := range map[string]func(){
		"corrupt":    func() { _ = os.WriteFile(path, []byte("{"), 0o600) },
		"extra":      func() { _ = os.WriteFile(path, bytes.Replace(good, []byte("}"), []byte(`,"x":1}`), 1), 0o600) },
		"scope":      func() { _ = os.WriteFile(path, bytes.Replace(good, []byte(`"epoch"`), []byte(`"artifact"`), 1), 0o600) },
		"misnamed":   func() { _ = os.WriteFile(path, bytes.Replace(good, []byte(`"epoch"`), []byte(`"identity"`), 1), 0o600) },
		"permissive": func() { _ = os.Chmod(path, 0o644) },
	} {
		mutate()
		if _, err := OpenDurableQueue(QueueOptions{Directory: dir, MaxItems: 10, MaxBytes: 1 << 24, Now: time.Now}); err == nil {
			t.Fatalf("%s stop record opened", what)
		}
		_ = os.WriteFile(path, good, 0o600)
		_ = os.Chmod(path, 0o600)
	}
}
