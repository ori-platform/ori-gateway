package runtimeclient

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
)

// contractMemberTypes is gateway-api/v2's Runtime Export Response Payload type
// table, taken from the contract's text and kept apart from the decoder's own
// table. Each value lists the JSON kinds the contract allows the member.
var contractMemberTypes = map[string][]string{
	"items":           {"array"},
	"next_page_token": {"string"},
	"complete":        {"boolean"},
	"error":           {"null", "string"},
}

func TestTheEnforcedEnvelopeTypesAreTheContractsTypes(t *testing.T) {
	var got, want []string
	for name := range exportMemberTypes {
		got = append(got, name)
	}
	for name := range contractMemberTypes {
		want = append(want, name)
	}
	if !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))) {
		t.Fatalf("decoder types %v, the contract types %v", got, want)
	}
}

// TestAnExportPageWithAMistypedEnvelopeMemberFailsTheExport answers, through
// requestPage, a signed page whose typed member holds each JSON type in turn,
// plus an empty error string and an items element that is not an object: the
// contract's types succeed, every other is refused as malformed at once, and
// the export fails with no rows. "error": null stays "no error". A non-empty
// error string is a valid type and fails the export as an error.
func TestAnExportPageWithAMistypedEnvelopeMemberFailsTheExport(t *testing.T) {
	now := time.UnixMilli(1787000003000)
	values := map[string]any{
		"null": nil, "string": "tok", "number": json.Number("7"), "boolean": true,
		"array": []any{map[string]any{"action_name": "relay_off"}}, "object": map[string]any{},
	}
	for member, allowed := range contractMemberTypes {
		for kind, value := range values {
			succeeds := slices.Contains(allowed, kind) && !(member == "error" && kind == "string")
			t.Run(member+" as "+kind, func(t *testing.T) {
				typedPage(t, now, member, value, succeeds)
			})
		}
	}
	t.Run("error as an empty string", func(t *testing.T) { typedPage(t, now, "error", "", false) })
	t.Run("items holding a null element", func(t *testing.T) { typedPage(t, now, "items", []any{nil}, false) })
	t.Run("items holding a string element", func(t *testing.T) { typedPage(t, now, "items", []any{"x"}, false) })
}

// typedPage sets member to value on a well-formed signed page and requires the
// export to succeed with one row when succeeds, else to fail with no rows.
func typedPage(t *testing.T, now time.Time, member string, value any, succeeds bool) {
	t.Helper()
	b := newFakeBroker()
	c, err := NewMQTTClient(b, WithLogger(slog.New(slog.DiscardHandler)), WithExportWait(200*time.Millisecond), instantPacing(),
		WithMessageAuth("current-secret", "", func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Error(err)
			return
		}
		page := map[string]any{
			"request_id": req.RequestID, "export_type": "action_log", "device_id": req.DeviceID,
			"items": []any{map[string]any{"action_name": "relay_off"}}, "next_page_token": "", "complete": true, "error": nil,
		}
		page[member] = value
		auth, err := mqttauth.Sign(page, contracts.ExportResponseMessageType, req.DeviceID, req.RequestID, now.UnixMilli(), "current-secret")
		if err != nil {
			t.Error(err)
			return
		}
		page["auth"] = auth
		encoded, err := json.Marshal(page)
		if err != nil {
			t.Error(err)
			return
		}
		b.respondRaw(req.DeviceID, req.RequestID, encoded)
	}
	rows, err := c.ActionLog(context.Background(), ActionLogRequest{BoundedWindow: BoundedWindow{DeviceID: "edge-1", SinceMS: 1, Limit: 10}})
	switch {
	case succeeds && (err != nil || len(rows) != 1):
		t.Fatalf("a correctly typed page = %d rows, %v; want the row", len(rows), err)
	case !succeeds && err == nil:
		t.Fatalf("%s mistyped read as %d rows, want the export failed", member, len(rows))
	case !succeeds && errors.Is(err, ErrExportTimeout):
		t.Fatalf("%s mistyped left the export waiting, want it failed as malformed: %v", member, err)
	case !succeeds && len(rows) != 0:
		t.Fatalf("%s mistyped returned %d rows", member, len(rows))
	}
}
