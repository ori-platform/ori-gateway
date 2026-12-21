// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package contracts

import (
	"encoding/json"
	"testing"
)

func TestReadReceiptReadsOnlyAnIntegerFromOneToTheBound(t *testing.T) {
	cases := map[string]int64{
		"1":                    1,
		"9007199254740991":     9007199254740991,
		"1717000000480":        1717000000480,
		"9007199254740992":     0,
		"0":                    0,
		"-5":                   0,
		"1717000000003.0":      0,
		"1717000000000.5":      0,
		"1e3":                  0,
		"01":                   0,
		"null":                 0,
		`"5"`:                  0,
		"true":                 0,
		"":                     0,
		"99999999999999999999": 0,
	}
	for text, want := range cases {
		if got := ReadReceipt([]byte(text)); got != want {
			t.Errorf("ReadReceipt(%q) = %d, want %d", text, got, want)
		}
	}
}

func TestProducerTimeReadsUnknownUnlessOneOfTheThree(t *testing.T) {
	cases := map[string]ProducerTime{
		`"reported"`: ProducerTimeReported, `"not_reported"`: ProducerTimeNotReported, `"unknown"`: ProducerTimeUnknown,
		`"Reported"`: ProducerTimeUnknown, `"received"`: ProducerTimeUnknown, `""`: ProducerTimeUnknown,
		`null`: ProducerTimeUnknown, `7`: ProducerTimeUnknown, `true`: ProducerTimeUnknown, `{}`: ProducerTimeUnknown,
	}
	for text, want := range cases {
		var got ProducerTime
		if err := json.Unmarshal([]byte(text), &got); err != nil {
			t.Errorf("%s refused: %v", text, err)
		}
		if got != want {
			t.Errorf("%s read as %q, want %q", text, got, want)
		}
	}
	if (ProducerTime("")).Basis() != ProducerTimeUnknown {
		t.Error("an absent producer_time must read unknown, never reported")
	}
}

func TestHistoryPointReadsANotReportedPointWithoutAReceiptAsUnknown(t *testing.T) {
	cases := map[string]ProducerTime{
		`{"value":1,"timestamp":2,"received_at_ms":3,"producer_time":"not_reported"}`:    ProducerTimeNotReported,
		`{"value":1,"timestamp":2,"producer_time":"not_reported"}`:                       ProducerTimeUnknown,
		`{"value":1,"timestamp":2,"received_at_ms":3.0,"producer_time":"not_reported"}`:  ProducerTimeUnknown,
		`{"value":1,"timestamp":2,"received_at_ms":null,"producer_time":"not_reported"}`: ProducerTimeUnknown,
		`{"value":1,"timestamp":2,"producer_time":"reported"}`:                           ProducerTimeReported,
		`{"value":1,"timestamp":2}`:                                                      ProducerTimeUnknown,
	}
	for text, want := range cases {
		var point HistoryPoint
		if err := json.Unmarshal([]byte(text), &point); err != nil {
			t.Errorf("%s refused: %v", text, err)
			continue
		}
		if got := point.TimeBasis(); got != want {
			t.Errorf("%s read as %q, want %q", text, got, want)
		}
		if point.Timestamp != 2 {
			t.Errorf("%s: the producer's timestamp was altered to %d", text, point.Timestamp)
		}
	}
}
