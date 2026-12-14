// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package posture

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/ori-platform/ori-gateway/internal/canonb64"
)

// MaxStoreBytes is the longest posture store gateway-config/v2 allows; a
// write that would make it longer fails.
const MaxStoreBytes = 16777216

// errStoreCorrupt is a store that does not parse: it is unavailable.
var errStoreCorrupt = errors.New("posture store does not parse")

// storeFile is the posture store's encoding, the gateway's own: for each
// device and recognised key held, the held record's bytes, pair,
// issued_at_ms and receipt wall clock, and its sticky reason.
type storeFile struct {
	V       int          `json:"v"`
	Entries []storeEntry `json:"entries"`
}

type storeEntry struct {
	DeviceID       string `json:"device_id"`
	Key            string `json:"key"`
	RecordB64      string `json:"record_b64,omitempty"`
	BootGeneration uint64 `json:"boot_generation,omitempty"`
	PostureSeq     uint64 `json:"posture_seq,omitempty"`
	IssuedAtMS     int64  `json:"issued_at_ms,omitempty"`
	ReceivedAtMS   int64  `json:"received_at_ms,omitempty"`
	Sticky         string `json:"sticky,omitempty"`
}

const storeVersion = 1

func encodeStore(state map[entryKey]entry) ([]byte, error) {
	file := storeFile{V: storeVersion, Entries: make([]storeEntry, 0, len(state))}
	for k, e := range state {
		item := storeEntry{DeviceID: k.device, Key: hex.EncodeToString(k.key[:]), Sticky: e.sticky}
		if h := e.record; h != nil {
			item.RecordB64 = base64.StdEncoding.EncodeToString(h.bytes)
			item.BootGeneration, item.PostureSeq = h.boot, h.seq
			item.IssuedAtMS, item.ReceivedAtMS = h.issuedAtMS, h.receivedWallMS
		}
		file.Entries = append(file.Entries, item)
	}
	sort.Slice(file.Entries, func(i, j int) bool {
		a, b := file.Entries[i], file.Entries[j]
		if a.DeviceID != b.DeviceID {
			return a.DeviceID < b.DeviceID
		}
		return a.Key < b.Key
	})
	data, err := json.Marshal(file)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxStoreBytes {
		return nil, fmt.Errorf("posture store would be %d bytes, over %d", len(data), MaxStoreBytes)
	}
	return data, nil
}

// decodeStore reads a store; nil is a store that does not exist, which holds
// no state. Anything that does not parse to a consistent state is corrupt,
// so the store is unavailable rather than read as partly empty.
func decodeStore(data []byte) (map[entryKey]entry, error) {
	state := map[entryKey]entry{}
	if data == nil {
		return state, nil
	}
	if len(data) > MaxStoreBytes {
		return nil, errStoreCorrupt
	}
	var file storeFile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil || decoder.More() || file.V != storeVersion {
		return nil, errStoreCorrupt
	}
	for _, item := range file.Entries {
		raw, err := hex.DecodeString(item.Key)
		if err != nil || len(raw) != len(Recognised{}) || item.DeviceID == "" || raw[31]&0x80 != 0 {
			return nil, errStoreCorrupt
		}
		var k entryKey
		k.device = item.DeviceID
		copy(k.key[:], raw)
		if _, dup := state[k]; dup {
			return nil, errStoreCorrupt
		}
		e := entry{sticky: item.Sticky}
		switch item.Sticky {
		case "", ReasonLowerTupleSeen, ReasonConflict:
		default:
			return nil, errStoreCorrupt
		}
		if item.RecordB64 != "" {
			recordBytes, ok := canonb64.Std(item.RecordB64)
			if !ok {
				return nil, errStoreCorrupt
			}
			rec, reason := Parse(recordBytes)
			if reason != "" || rec.DeviceID != item.DeviceID || rec.BootGeneration != item.BootGeneration ||
				rec.PostureSeq != item.PostureSeq || rec.IssuedAtMS != item.IssuedAtMS {
				return nil, errStoreCorrupt
			}
			e.record = &held{
				bytes: recordBytes, boot: rec.BootGeneration, seq: rec.PostureSeq,
				issuedAtMS: rec.IssuedAtMS, receivedWallMS: item.ReceivedAtMS,
			}
		} else if item.Sticky != "" {
			// A sticky reason is set only against a held record.
			return nil, errStoreCorrupt
		}
		state[k] = e
	}
	return state, nil
}
