// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package runtimeclient

import (
	"context"
	"maps"
	"sync"
)

// FakeClient is an in-memory Client implementation for gateway product/report tests.
// It still runs request validation so tests exercise the same bounded-export contract.
type FakeClient struct {
	mu sync.Mutex

	HealthSnapshot      HealthSnapshot
	HealthErr           error
	SensorHistoryErr    error
	TierCDecisionLogErr error
	// TierCDecisionItemRows are the raw items TierCDecisionPages hands out,
	// in pages of the request's limit;
	// TierCDecisionLogErr fails it too.
	TierCDecisionItemRows []map[string]any
	// SensorHistoryItemRows are the raw items SensorHistoryPages hands out,
	// in pages of MaxLimit; SensorHistoryErr fails it too.
	SensorHistoryItemRows []map[string]any

	lastHealthRequest           HealthRequest
	lastTierCDecisionLogRequest TierCDecisionLogRequest
	lastSensorHistoryWindow     SensorHistoryWindow
}

func (f *FakeClient) Health(ctx context.Context, req HealthRequest) (HealthSnapshot, error) {
	normalized, err := NormalizeHealthRequest(req)
	if err != nil {
		return HealthSnapshot{}, err
	}
	if err := ctx.Err(); err != nil {
		return HealthSnapshot{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastHealthRequest = normalized
	if f.HealthErr != nil {
		return HealthSnapshot{}, f.HealthErr
	}
	return f.HealthSnapshot, nil
}

func (f *FakeClient) TierCDecisionPages(ctx context.Context, req TierCDecisionLogRequest, visit PageVisitor) error {
	normalized, err := NormalizeTierCDecisionLogRequest(req)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	f.lastTierCDecisionLogRequest = normalized
	if f.TierCDecisionLogErr != nil {
		f.mu.Unlock()
		return f.TierCDecisionLogErr
	}
	// Pages of normalized.Limit items, in order.
	var pages [][]map[string]any
	for start := 0; start < len(f.TierCDecisionItemRows); start += normalized.Limit {
		end := min(start+normalized.Limit, len(f.TierCDecisionItemRows))
		page := make([]map[string]any, 0, end-start)
		for _, item := range f.TierCDecisionItemRows[start:end] {
			page = append(page, maps.Clone(item))
		}
		pages = append(pages, page)
	}
	f.mu.Unlock()
	if len(pages) == 0 {
		visit(nil, false)
		return nil
	}
	for _, page := range pages {
		if !visit(page, false) {
			return nil
		}
	}
	return nil
}

func (f *FakeClient) SensorHistoryPages(ctx context.Context, req SensorHistoryWindow, visit PageVisitor) error {
	normalized, err := NormalizeSensorHistoryWindow(req)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	f.lastSensorHistoryWindow = normalized
	if f.SensorHistoryErr != nil {
		f.mu.Unlock()
		return f.SensorHistoryErr
	}
	var pages [][]map[string]any
	for start := 0; start < len(f.SensorHistoryItemRows); start += MaxLimit {
		end := min(start+MaxLimit, len(f.SensorHistoryItemRows))
		page := make([]map[string]any, 0, end-start)
		for _, item := range f.SensorHistoryItemRows[start:end] {
			page = append(page, maps.Clone(item))
		}
		pages = append(pages, page)
	}
	f.mu.Unlock()
	if len(pages) == 0 {
		visit(nil, false)
		return nil
	}
	for _, page := range pages {
		if !visit(page, false) {
			return nil
		}
	}
	return nil
}

// LastSensorHistoryWindow is the window SensorHistoryPages last ran.
func (f *FakeClient) LastSensorHistoryWindow() SensorHistoryWindow {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastSensorHistoryWindow
}

func (f *FakeClient) LastHealthRequest() HealthRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastHealthRequest
}

func (f *FakeClient) LastTierCDecisionLogRequest() TierCDecisionLogRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastTierCDecisionLogRequest
}
