// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
)

// discardLogger receives the HTTP server's own error log, which can name a
// peer's address; the surface logs nothing through it.
var discardLogger = log.New(io.Discard, "", 0)

// refusalStatus is each reason's HTTP status.
//
// lan-app-api/v1 names the reasons but not how a refusal reaches the
// application; this rendering is the gateway's proposal to ori-specs, and it
// lives here alone so the contract's answer changes one table. It is not a
// contract claim until the contract states it.
var refusalStatus = map[string]int{
	ReasonMalformed:       http.StatusBadRequest,
	ReasonUnauthenticated: http.StatusUnauthorized,
	ReasonSessionExpired:  http.StatusUnauthorized,
	ReasonBindingMismatch: http.StatusForbidden,
	ReasonNonceReused:     http.StatusConflict,
}

// refuse writes a refusal: exactly v and refusal, nothing else.
func (s *Server) refuse(w http.ResponseWriter, reason string) {
	s.reqRef.Add(1)
	status, ok := refusalStatus[reason]
	if !ok {
		status = http.StatusBadRequest
	}
	raw, _ := json.Marshal(map[string]any{"v": 1, "refusal": reason})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

// refuseBound refuses a request over one of the gateway's own bounds.
func (s *Server) refuseBound(w http.ResponseWriter) {
	s.reqRef.Add(1)
	w.WriteHeader(http.StatusTooManyRequests)
}

// refuseUnavailable refuses a request the gateway cannot serve now.
func (s *Server) refuseUnavailable(w http.ResponseWriter) {
	s.reqRef.Add(1)
	w.WriteHeader(http.StatusServiceUnavailable)
}

// refuseMethod refuses a method the path does not serve.
func (s *Server) refuseMethod(w http.ResponseWriter, allowed string) {
	s.reqRef.Add(1)
	w.Header().Set("Allow", allowed)
	w.WriteHeader(http.StatusMethodNotAllowed)
}
