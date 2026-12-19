// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"net/http"
	"strconv"

	"github.com/ori-platform/ori-gateway/internal/appnotice"
)

// NoticeStore is the gateway's app-notice store, as the notices read uses
// it.
type NoticeStore interface {
	// Page returns the device's held notices after a cursor, at most limit
	// of them, or false while the store cannot be read. It serves nothing.
	Page(deviceID string, after int64, limit int) (appnotice.Page, bool)
	// Serve marks served the notices an answered read held.
	Serve(deviceID string, notices []appnotice.Held)
}

// noticesParameters are the notices query's parameters, each exactly once.
var noticesParameters = []string{"device_id", "after"}

// noticesQuery is an admitted notices query.
type noticesQuery struct {
	deviceID string
	after    int64
}

// parseNoticesQuery judges a raw notices query's syntax under lan-app-api/v2
// App notices: device_id and after each once and nothing else, names and
// values compared after percent-decoding, a non-empty device_id, and after a
// decimal integer with no sign or leading zero, at most MaxNoticesAfter.
// Whether device_id is configured is judged after the session.
func parseNoticesQuery(rawQuery string) (noticesQuery, bool) {
	values, ok := exactQuery(rawQuery, noticesParameters)
	if !ok || values["device_id"] == "" || !decimalForm.MatchString(values["after"]) {
		return noticesQuery{}, false
	}
	after, err := strconv.ParseInt(values["after"], 10, 64)
	if err != nil || after > MaxNoticesAfter {
		return noticesQuery{}, false
	}
	return noticesQuery{deviceID: values["device_id"], after: after}, true
}

// noticesRead serves GET /lan/v1/notices: one device's notices after the
// cursor, at most MaxNoticesPage, and the highest seq held. Answering with
// 200 serves every notice the answer holds; nothing else does.
func (s *Server) noticesRead(w http.ResponseWriter, r *http.Request) {
	var q noticesQuery
	judge := func(rawQuery string, hasQuery bool) bool {
		var ok bool
		q, ok = parseNoticesQuery(rawQuery)
		return hasQuery && ok
	}
	if !s.readGate(w, r, judge) {
		return
	}
	if !s.knownDevice(q.deviceID) {
		s.refuse(w, ReasonMalformed)
		return
	}
	if s.opts.Notices == nil || r.Context().Err() != nil {
		s.refuseUnavailable(w)
		return
	}
	page, ok := s.opts.Notices.Page(q.deviceID, q.after, MaxNoticesPage)
	if !ok || r.Context().Err() != nil {
		// A store that cannot be read, or a stop decided during the read: a
		// bare 503, serving nothing.
		s.refuseUnavailable(w)
		return
	}
	notices := make([]map[string]any, 0, len(page.Notices))
	for _, n := range page.Notices {
		var class any
		if n.Class != nil {
			class = *n.Class
		}
		notices = append(notices, map[string]any{
			"seq": n.Seq, "alert_id": n.AlertID, "notice": n.Kind, "class": class, "text": n.Text,
			"created_at_ms": n.CreatedAtMS, "received_at_ms": n.ReceivedAtMS,
		})
	}
	raw, ok := encodeJSON(map[string]any{"v": 1, "device_id": q.deviceID, "highest_seq": page.HighestSeq, "notices": notices})
	if !ok {
		s.refuseUnavailable(w)
		return
	}
	answerThenServe(w, raw, func() { s.opts.Notices.Serve(q.deviceID, page.Notices) })
}

// answerThenServe writes a notices answer, and serves its notices only once
// the whole 200 is written and flushed: never before, and never for an
// answer that failed to go out.
func answerThenServe(w http.ResponseWriter, raw []byte, serve func()) {
	if writeEncoded(w, raw) {
		serve()
	}
}
