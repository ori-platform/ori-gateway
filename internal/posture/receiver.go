// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package posture

import (
	"encoding/base64"
	"fmt"
	"maps"
	"time"
)

// Posture states and the unknown reasons, in precedence order.
const (
	StateCurrent = "current"
	StateStale   = "stale"
	StateUnknown = "unknown"

	ReasonNoRecord       = "no_record"
	ReasonLowerTupleSeen = "lower_tuple_seen"
	ReasonConflict       = "conflict"
	// ReasonNoPinnedKey and VerdictStoreUnavailable name the other two.
)

// storeCondition is the posture store's availability: available, or
// unavailable for exactly one of runtime-posture/v1's two causes.
type storeCondition int

const (
	storeAvailable storeCondition = iota
	storeUnreadable
	storeUnwritten
)

type entryKey struct {
	device string
	key    Recognised
}

// held is an accepted record. Its bytes, pair, issued_at_ms and receipt wall
// clock are durable; its monotonic receipt and whether it has read stale live
// for one run only.
type held struct {
	bytes          []byte
	boot, seq      uint64
	issuedAtMS     int64
	receivedWallMS int64

	receivedMono time.Duration
	hasMono      bool
	readStale    bool
}

// entry is the held state of one device and recognised key.
type entry struct {
	record *held
	sticky string
}

// refusal is the latest message for a device refused at checks 3 to 10.
type refusal struct {
	reason string
	atMS   int64
}

// Receiver is runtime-posture/v1's receiver: the checks, the held state in
// memory and the state in force, and the store's condition. It does no I/O
// and reads no clock: the caller supplies each receipt's readings, performs
// the writes it asks for and reports their outcomes. It is not safe for
// concurrent use.
type Receiver struct {
	pins Pins

	memory     map[entryKey]entry
	generation uint64
	// inForce is the state the last completed write or read carried: what
	// the gateway reports while the store is available.
	inForce map[entryKey]entry

	condition storeCondition
	writing   *pendingWrite

	lastRefusal map[string]refusal
	counts      map[string]uint64
}

type pendingWrite struct {
	generation uint64
	snapshot   map[entryKey]entry
	boundPast  bool
}

// NewReceiver returns a receiver for pins whose store has not been read: it
// is unreadable until Load succeeds. Every pin must be admitted under
// ed25519-key-admission/v1.
func NewReceiver(pins Pins) (*Receiver, error) {
	for device, key := range pins.Keys {
		if clause := admitKey(key); clause != "" {
			return nil, fmt.Errorf("posture key for %q is not admitted: %s", device, clause)
		}
		if !pins.configured(device) {
			return nil, fmt.Errorf("posture key pinned for unconfigured device %q", device)
		}
	}
	return &Receiver{
		pins:        pins,
		memory:      map[entryKey]entry{},
		inForce:     map[entryKey]entry{},
		condition:   storeUnreadable,
		lastRefusal: map[string]refusal{},
		counts:      map[string]uint64{},
	}, nil
}

// Load takes the result of a read of the store: its bytes, nil when the
// store does not exist, or the read's error. A read that fails or finds a
// store that does not parse leaves the store unreadable. Load is called only
// while the store is unreadable.
func (r *Receiver) Load(data []byte, readErr error) error {
	if r.condition != storeUnreadable {
		return fmt.Errorf("posture store read while it is not unreadable")
	}
	if readErr != nil {
		return readErr
	}
	state, err := decodeStore(data)
	if err != nil {
		return err
	}
	r.memory = state
	r.inForce = copyState(state)
	r.condition = storeAvailable
	return nil
}

// Unreadable reports whether the store waits for a successful read.
func (r *Receiver) Unreadable() bool { return r.condition == storeUnreadable }

// Unavailable reports whether the store is unavailable for either cause:
// while it is, the gateway reports itself degraded.
func (r *Receiver) Unavailable() bool { return r.condition != storeAvailable }

// Candidate is a message that passed checks 1 to 10, waiting for check 11.
type Candidate struct {
	record         *Record
	key            Key
	receivedWallMS int64
	receivedMono   time.Duration
}

// Check applies checks 3 to 10 to a message received on topicDevice's
// posture topic at one receipt. A refusal is counted, recorded as the
// device's last refusal, and returned; it changes no held state.
func (r *Receiver) Check(topicDevice string, payload []byte, wallMS int64, mono time.Duration) (*Candidate, string) {
	rec, key, reason := Judge(r.pins, topicDevice, payload, wallMS)
	if reason != "" {
		r.counts[reason]++
		r.lastRefusal[topicDevice] = refusal{reason: reason, atMS: wallMS}
		return nil, reason
	}
	return &Candidate{record: rec, key: key, receivedWallMS: wallMS, receivedMono: mono}, ""
}

// Writing reports whether a write of the store is outstanding. A candidate
// waits while one is; Order is called only when none is, or once the
// outstanding write's bound has passed.
func (r *Receiver) Writing() bool { return r.writing != nil }

// Order applies check 11 to a candidate against the state in memory. It
// returns the verdict and whether the state in memory changed, so a write is
// due. While the store is unavailable the candidate is store_unavailable and
// changes nothing.
func (r *Receiver) Order(c *Candidate) (string, bool) {
	if r.condition != storeAvailable {
		r.counts[VerdictStoreUnavailable]++
		return VerdictStoreUnavailable, false
	}
	k := entryKey{device: c.record.DeviceID, key: c.key.Recognised()}
	current := r.memory[k]
	rec := c.record
	verdict := VerdictAccepted
	if h := current.record; h != nil {
		switch comparePair(rec.BootGeneration, rec.PostureSeq, h.boot, h.seq) {
		case 1:
			if h.issuedAtMS-rec.IssuedAtMS > RegressionBound {
				verdict = VerdictConflict
			}
		case 0:
			if string(rec.Bytes) == string(h.bytes) {
				verdict = VerdictReplayed
			} else {
				verdict = VerdictConflict
			}
		default:
			verdict = VerdictLowerTuple
		}
	}
	r.counts[verdict]++
	next := current
	switch verdict {
	case VerdictAccepted:
		next = entry{record: &held{
			bytes: append([]byte(nil), rec.Bytes...), boot: rec.BootGeneration, seq: rec.PostureSeq,
			issuedAtMS: rec.IssuedAtMS, receivedWallMS: c.receivedWallMS,
			receivedMono: c.receivedMono, hasMono: true,
		}}
	case VerdictConflict:
		next.sticky = ReasonConflict
	case VerdictLowerTuple:
		next.sticky = ReasonLowerTupleSeen
	case VerdictReplayed:
		return verdict, false
	}
	if next == current {
		// A sticky reason set again to the one held changes nothing durable.
		return verdict, false
	}
	r.memory[k] = next
	r.generation++
	return verdict, true
}

func comparePair(boot, seq, heldBoot, heldSeq uint64) int {
	switch {
	case boot != heldBoot:
		if boot > heldBoot {
			return 1
		}
		return -1
	case seq > heldSeq:
		return 1
	case seq < heldSeq:
		return -1
	}
	return 0
}

// WriteDue reports whether the state in memory needs a write: it is ahead
// of what the store holds, no write is outstanding, and the store is not
// unreadable.
func (r *Receiver) WriteDue() bool {
	return r.writing == nil && r.condition != storeUnreadable && r.needsWrite()
}

func (r *Receiver) needsWrite() bool {
	return r.condition == storeUnwritten || !sameState(r.memory, r.inForce)
}

// StartWrite returns the store's bytes for a write of the whole state in
// memory and marks it outstanding under the current generation. A state too
// large for the store fails the write at once.
func (r *Receiver) StartWrite() ([]byte, uint64, error) {
	if r.writing != nil {
		return nil, 0, fmt.Errorf("a posture store write is already outstanding")
	}
	data, err := encodeStore(r.memory)
	if err != nil {
		r.condition = storeUnwritten
		return nil, 0, err
	}
	r.writing = &pendingWrite{generation: r.generation, snapshot: copyState(r.memory)}
	return data, r.generation, nil
}

// WriteBoundPassed records that the outstanding write of generation was
// still outstanding at its bound: the store is unwritten until a write of the
// state in memory completes.
func (r *Receiver) WriteBoundPassed(generation uint64) {
	if r.writing != nil && r.writing.generation == generation {
		r.writing.boundPast = true
		r.condition = storeUnwritten
	}
}

// WriteDone records the outcome of the outstanding write of generation. A
// completed write puts its state in force and makes the store available; a
// failed one leaves it unwritten.
func (r *Receiver) WriteDone(generation uint64, ok bool) {
	if r.writing == nil || r.writing.generation != generation {
		return
	}
	w := r.writing
	r.writing = nil
	if !ok {
		r.condition = storeUnwritten
		return
	}
	// The state in memory changes only while the store is available and no
	// write is outstanding (Order, and the caller's waiting), so a
	// completing write always carries the generation in memory: its
	// completion puts the whole state in memory in force.
	r.inForce = w.snapshot
	r.condition = storeAvailable
}

// View is one device's posture as site health carries it.
type View struct {
	State           string `json:"state"`
	Reason          string `json:"reason,omitempty"`
	RecordB64       string `json:"record_b64,omitempty"`
	ReceivedAtMS    *int64 `json:"received_at_ms,omitempty"`
	LastRefusal     string `json:"last_refusal,omitempty"`
	LastRefusalAtMS *int64 `json:"last_refusal_at_ms,omitempty"`
}

// States judges every configured device's posture at one reading of the
// gateway's clocks. A held record that reads stale here reads stale until a
// fresh record is accepted.
func (r *Receiver) States(wallMS int64, mono time.Duration) map[string]View {
	out := make(map[string]View, len(r.pins.Devices))
	for _, device := range r.pins.Devices {
		view := r.state(device, wallMS, mono)
		if last, ok := r.lastRefusal[device]; ok {
			at := last.atMS
			view.LastRefusal, view.LastRefusalAtMS = last.reason, &at
		}
		out[device] = view
	}
	return out
}

func (r *Receiver) state(device string, wallMS int64, mono time.Duration) View {
	key, pinned := r.pins.Keys[device]
	if !pinned {
		return View{State: StateUnknown, Reason: ReasonNoPinnedKey}
	}
	if r.condition != storeAvailable {
		return View{State: StateUnknown, Reason: VerdictStoreUnavailable}
	}
	e := r.inForce[entryKey{device: device, key: key.Recognised()}]
	if e.record == nil {
		return View{State: StateUnknown, Reason: ReasonNoRecord}
	}
	if e.sticky != "" {
		return View{State: StateUnknown, Reason: e.sticky}
	}
	h := e.record
	state := StateCurrent
	if !h.hasMono || h.readStale || age(h, wallMS, mono) > CurrentBound {
		state = StateStale
		h.readStale = true
	}
	received := h.receivedWallMS
	return View{State: state, RecordB64: base64.StdEncoding.EncodeToString(h.bytes), ReceivedAtMS: &received}
}

// age is the record's age at receipt, floored at zero, plus the time since
// receipt: the greater of the elapsed monotonic and wall clock.
func age(h *held, wallMS int64, mono time.Duration) int64 {
	atReceipt := max(0, h.receivedWallMS-h.issuedAtMS)
	elapsed := max((mono - h.receivedMono).Milliseconds(), wallMS-h.receivedWallMS)
	return atReceipt + elapsed
}

// Counts returns the refusals and check 11 verdicts counted since the
// receiver started, by reason: no device and no part of a record.
func (r *Receiver) Counts() map[string]uint64 {
	out := make(map[string]uint64, len(r.counts))
	maps.Copy(out, r.counts)
	return out
}

func copyState(state map[entryKey]entry) map[entryKey]entry {
	out := make(map[entryKey]entry, len(state))
	maps.Copy(out, state)
	return out
}

func sameState(a, b map[entryKey]entry) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}
