// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/cloudhop"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/reporting"
	"github.com/ori-platform/ori-gateway/internal/runtimeclient"
)

// echoLogs is a log destination safe for the gateway's log goroutines.
type echoLogs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *echoLogs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *echoLogs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// TestEchoReportingProviderWarnsAndReachesTheHop: with reporting.provider
// echo and the hop's weekly_report kind, the start builds the echo provider
// from config, with no key and no gemini section, warns that it is not for
// production, and hands the report to the hop.
func TestEchoReportingProviderWarnsAndReachesTheHop(t *testing.T) {
	setHopEnv(t)
	cfg := cloudHopConfig()
	cfg.Reporting.Provider = config.ReportingProviderEcho
	cfg.Reporting.Gemini = config.ReportingGeminiConfig{}
	fb := newFakeBroker()
	deps := baseDeps(t, cfg, fb, &fakeProvider{healthy: true}, newFakeHeartbeat())
	logs := &echoLogs{}
	deps.logger = slog.New(slog.NewTextHandler(logs, nil))
	deps.newRuntimeClient = func(brokerClient, ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
		return &runtimeclient.FakeClient{}, nil
	}
	var built reporting.Provider
	deps.newReportingProvider = func(got config.ReportingConfig) (reporting.Provider, error) {
		p, err := reporting.NewProviderFromConfig(got, reporting.ProviderOptions{})
		built = p
		return p, err
	}
	hop := &fakeCloudHop{started: make(chan struct{})}
	deps.newCloudHop = func(opts cloudhop.Options) (cloudHopSender, error) {
		hop.opts = opts
		return hop, nil
	}
	var deliverers []reporting.Deliverer
	deps.newWeeklyReportRunner = func(_ *reporting.WeeklyReportGenerator, _ reporting.WeeklyReportRequest, _ reporting.Schedule, opts reporting.RunnerOptions) (weeklyReportRunner, error) {
		deliverers = opts.Deliverers
		return newFakeWeeklyReportRunner(), nil
	}
	startUntilSubscribed(t, deps, fb, func() {
		select {
		case <-hop.started:
		case <-time.After(eventBound):
			t.Fatal("the cloud hop did not start")
		}
	})
	if _, ok := built.(reporting.EchoProvider); !ok {
		t.Fatalf("built %T, want the echo provider", built)
	}
	if !strings.Contains(logs.String(), "reporting.provider echo is a test provider, not a model") || !strings.Contains(logs.String(), "never production") {
		t.Fatalf("no non-production warning in %q", logs.String())
	}
	var toHop bool
	for _, d := range deliverers {
		if _, ok := d.(cloudHopReport); ok {
			toHop = true
		}
	}
	if !toHop {
		t.Fatal("the echo provider's report has no path to the hop")
	}
}
