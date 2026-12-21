// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ori-platform/ori-gateway/internal/specvectors"
)

// tokenAnswer is one answer of a tokens.gateway case: the rows of a page with
// whether a next page follows and the token issued, or an error envelope's
// error.
type tokenAnswer struct {
	Rows  []string `json:"rows"`
	Next  bool     `json:"next"`
	Token string   `json:"token"`
	Error string   `json:"error"`
}

type tokenCase struct {
	Name     string        `json:"name"`
	Answers  []tokenAnswer `json:"answers"`
	Expected struct {
		Outcome  string   `json:"outcome"`
		Restarts int      `json:"restarts"`
		Rows     []string `json:"rows"`
	} `json:"expected"`
}

func loadTokenCases(t *testing.T) []tokenCase {
	t.Helper()
	raw, err := specvectors.Read("gateway-api/vectors/export-rows-v2.json")
	if err != nil {
		t.Fatalf("the export-rows vectors are required: %v", err)
	}
	var corpus struct {
		Tokens struct {
			Gateway []tokenCase `json:"gateway"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Tokens.Gateway) == 0 {
		t.Fatal("the corpus lacks a tokens.gateway section")
	}
	return corpus.Tokens.Gateway
}

// runTokenAnswers drives the client's real export path with a runtime that
// answers the requests in order, and returns the export's rows,
// the page tokens it sent and its error.
func runTokenAnswers(t *testing.T, answers []tokenAnswer) ([]string, []string, error) {
	t.Helper()
	b := newFakeBroker()
	client := newTestMQTTClient(t, b)
	var mu sync.Mutex
	var sent []string
	b.publishHook = func(_ string, payload []byte) {
		var req exportRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		index := len(sent)
		sent = append(sent, req.PageToken)
		mu.Unlock()
		if index >= len(answers) {
			t.Errorf("request %d has no answer in the case", index)
			return
		}
		answer := answers[index]
		page := map[string]any{"export_type": exportTypeTierCDecisionLog, "complete": !answer.Next, "items": []any{}}
		if answer.Error != "" {
			page["error"] = answer.Error
		}
		items := make([]any, 0, len(answer.Rows))
		for _, id := range answer.Rows {
			items = append(items, map[string]any{"id": id})
		}
		page["items"] = items
		if answer.Next {
			token := answer.Token
			if token == "" {
				token = fmt.Sprintf("issued-%d", index)
			}
			page["next_page_token"] = token
		}
		b.respond(req.DeviceID, req.RequestID, page)
	}
	items, err := client.exportAll(context.Background(), exportRequest{DeviceID: "edge-1", ExportType: exportTypeTierCDecisionLog, SinceMS: positiveMS(1), Limit: 10})
	var ids []string
	for _, item := range items {
		ids = append(ids, item["id"].(string))
	}
	mu.Lock()
	defer mu.Unlock()
	return ids, slices.Clone(sent), err
}

func TestExportTraversalFollowsTheTokensGatewayVectors(t *testing.T) {
	for _, tc := range loadTokenCases(t) {
		t.Run(tc.Name, func(t *testing.T) {
			rows, sent, err := runTokenAnswers(t, tc.Answers)
			restarts := 0
			for _, token := range sent[1:] {
				if token == "" {
					restarts++
				}
			}
			if restarts != tc.Expected.Restarts {
				t.Fatalf("restarts = %d, want %d (tokens sent %q)", restarts, tc.Expected.Restarts, sent)
			}
			switch tc.Expected.Outcome {
			case "complete":
				if err != nil {
					t.Fatalf("export failed: %v", err)
				}
				if !slices.Equal(rows, tc.Expected.Rows) {
					t.Fatalf("rows = %q, want %q", rows, tc.Expected.Rows)
				}
			case "failed":
				if err == nil {
					t.Fatalf("export succeeded with rows %q", rows)
				}
				if len(rows) != 0 || len(tc.Expected.Rows) != 0 {
					t.Fatalf("a failed export yielded rows %q", rows)
				}
			default:
				t.Fatalf("unknown outcome %q", tc.Expected.Outcome)
			}
			if len(sent) != len(tc.Answers) {
				t.Fatalf("sent %d requests, the case has %d answers", len(sent), len(tc.Answers))
			}
		})
	}
}

// A runtime that refuses every token holds the export to its page bound: the
// restart spends the bound the export already has.
func TestTheRestartSpendsTheExportsPageBound(t *testing.T) {
	answers := make([]tokenAnswer, 0, maxExportPages+1)
	// Page after page, then one refusal, then pages that never end.
	for range 5 {
		answers = append(answers, tokenAnswer{Rows: []string{"a"}, Next: true})
	}
	answers = append(answers, tokenAnswer{Error: pageTokenInvalid})
	for len(answers) <= maxExportPages+1 {
		answers = append(answers, tokenAnswer{Rows: []string{"a"}, Next: true, Token: fmt.Sprintf("t%d", len(answers))})
	}
	rows, sent, err := runTokenAnswers(t, answers)
	if err == nil || !strings.Contains(err.Error(), "max page limit") || len(rows) != 0 {
		t.Fatalf("export = %q, %v, want refused at the page bound", rows, err)
	}
	if len(sent) != maxExportPages {
		t.Fatalf("sent %d requests, want the bound %d to include the restart", len(sent), maxExportPages)
	}
}
