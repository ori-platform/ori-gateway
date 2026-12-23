// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package appnotice

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ori-platform/ori-gateway/internal/appnotice/appnoticetest"
	"github.com/ori-platform/ori-gateway/internal/contracts"
)

// testNotice is an optional notice of alertID, as check 5 admits it.
func testNotice(alertID string) Notice {
	n, ok := parseNoticeRecord(appnoticetest.Record(corpusDevice, 1, appnoticetest.OptionalBody(alertID)), corpusDevice)
	if !ok {
		panic("appnotice: the test record does not parse")
	}
	return n
}

func noticeFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), noticeSuffix) {
			names = append(names, e.Name())
		}
	}
	return names
}

// An accepted notice survives a restart with every member the LAN read
// answers, and the next seq continues from it.
func TestAnAcceptedNoticeSurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	at := time.UnixMilli(1787000000700)
	s := Open(dir, func() time.Time { return at })
	if outcome, _, seq := s.Commit(corpusDevice, testNotice("first-notice-0000001")); outcome != OutcomeAccepted || seq != 1 {
		t.Fatalf("%s seq %d", outcome, seq)
	}
	again := openTestStore(t, dir)
	page, ok := again.Page(corpusDevice, 0, pageBound)
	if !ok || page.HighestSeq != 1 || len(page.Notices) != 1 {
		t.Fatalf("%+v %v", page, ok)
	}
	got := page.Notices[0]
	want := testNotice("first-notice-0000001")
	if got.Seq != 1 || got.ReceivedAtMS != at.UnixMilli() || got.AlertID != want.AlertID || got.Kind != want.Kind ||
		*got.Class != *want.Class || got.Text != want.Text || got.CreatedAtMS != want.CreatedAtMS {
		t.Fatalf("read back %+v", got)
	}
	if _, _, seq := again.Commit(corpusDevice, testNotice("second-notice-000001")); seq != 2 {
		t.Fatalf("next seq %d", seq)
	}
}

// Devices are bounded apart: one device's 500 unserved notices never refuse
// another's.
func TestEachDeviceHasItsOwnBound(t *testing.T) {
	dir := t.TempDir()
	seed(t, dir, []run{{FirstSeq: 1, LastSeq: MaxPerDevice, Notice: KindOptional}})
	s := openTestStore(t, dir)
	if outcome, reason, _ := s.Commit(corpusDevice, testNotice("late-notice-00000001")); reason != ReasonStoreFull {
		t.Fatalf("%s %q", outcome, reason)
	}
	if outcome, _, seq := s.Commit("site-a-edge-02", testNotice("late-notice-00000001")); outcome != OutcomeAccepted || seq != 1 {
		t.Fatalf("other device %s seq %d", outcome, seq)
	}
	if s.State(corpusDevice) != StateFull || s.State("site-a-edge-02") != StateAvailable {
		t.Fatalf("states %s %s", s.State(corpusDevice), s.State("site-a-edge-02"))
	}
}

// An eviction writes the new notice over the evicted one's file: the store
// never holds a 501st file, and the highest seq given is never lost, even
// when the evicted notice held it.
func TestAnEvictionReplacesTheEvictedFile(t *testing.T) {
	dir := t.TempDir()
	s := seed(t, dir, []run{{FirstSeq: 1, LastSeq: MaxPerDevice - 1, Notice: KindOptional}, {FirstSeq: MaxPerDevice, LastSeq: MaxPerDevice, Notice: KindOptional, Served: true}})
	if _, _, seq := s.Commit(corpusDevice, testNotice("late-notice-00000001")); seq != MaxPerDevice+1 {
		t.Fatalf("seq %d", seq)
	}
	if n := len(noticeFiles(t, dir)); n != MaxPerDevice {
		t.Fatalf("%d notice files", n)
	}
	page, _ := openTestStore(t, dir).Page(corpusDevice, MaxPerDevice-1, pageBound)
	if page.HighestSeq != MaxPerDevice+1 || len(page.Notices) != 1 || page.Notices[0].AlertID != "late-notice-00000001" {
		t.Fatalf("%+v", page)
	}
}

// A served mark is held in memory only: after a restart the notice is
// unserved again, so a full store refuses store_full rather than evict it.
func TestALostServedMarkLeavesTheNoticeUnserved(t *testing.T) {
	dir := t.TempDir()
	s := seed(t, dir, []run{{FirstSeq: 1, LastSeq: MaxPerDevice, Notice: KindOptional, Served: true}})
	if s.State(corpusDevice) != StateAvailable {
		t.Fatal(s.State(corpusDevice))
	}
	again := openTestStore(t, dir)
	if _, reason, _ := again.Commit(corpusDevice, testNotice("late-notice-00000001")); reason != ReasonStoreFull {
		t.Fatalf("reason %q", reason)
	}
	if again.State(corpusDevice) != StateFull {
		t.Fatal(again.State(corpusDevice))
	}
}

// Serve marks only the notice still held under the page's seq and
// alert_id.
func TestServeMarksOnlyTheNoticeRead(t *testing.T) {
	s := seed(t, t.TempDir(), []run{{FirstSeq: 1, LastSeq: 2, Notice: KindOptional}})
	s.Serve(corpusDevice, []Held{{Seq: 2, AlertID: seedAlertID(1)}, {Seq: 9, AlertID: "absent-notice-000001"}})
	s.Serve("site-b", []Held{{Seq: 1, AlertID: seedAlertID(1)}})
	for _, h := range holding(s) {
		if h.served {
			t.Fatalf("%+v served by a read that did not hold it", h)
		}
	}
}

// A staged file a crash left is removed when the store is read, and is
// never a notice.
func TestAStagedFileIsRemovedOnRead(t *testing.T) {
	dir := t.TempDir()
	staged := filepath.Join(dir, stagedPrefix+"0.notice-123")
	if err := os.WriteFile(staged, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := openTestStore(t, dir)
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatalf("the staged file is still there: %v", err)
	}
	if page, _ := s.Page(corpusDevice, 0, pageBound); page.HighestSeq != 0 {
		t.Fatalf("%+v", page)
	}
}

// A notice file the store cannot account for opens it unavailable: every
// notice is store_unavailable and every read refused, and nothing changes.
func TestAStoreThatCannotBeReadIsUnavailable(t *testing.T) {
	tierDWithClass := appnoticetest.OptionalBody("first-notice-0000001")
	tierDWithClass["notice"] = KindTierD
	for name, body := range map[string]string{
		"not json":            "{",
		"earlier form":        `{"v":1,"device_id":"` + corpusDevice + `","seq":1,"alert_id":"first-notice-0000001","notice":"optional","class":null,"text":"x","created_at_ms":1,"received_at_ms":1}`,
		"unknown member":      heldFileWith(t, "extra", 1),
		"missing record":      heldFileWith(t, "record_b64", nil),
		"v one":               heldFileWith(t, "v", 1),
		"empty device_id":     heldFileWith(t, "device_id", ""),
		"seq zero":            heldFileWith(t, "seq", 0),
		"seq over the bound":  heldFileWith(t, "seq", json.Number("9007199254740992")),
		"received_at below 0": heldFileWith(t, "received_at_ms", -1),
		"received_at missing": heldFileWith(t, "received_at_ms", nil),
		"received_at null":    heldFileWith(t, "received_at_ms", json.RawMessage("null")),
		"seq null":            heldFileWith(t, "seq", json.RawMessage("null")),
		"case variant":        heldFileWith(t, "Seq", 2),
		"record not base64":   heldFileWith(t, "record_b64", "not base64"),
		"record of another device": heldFileWith(t, "record_b64",
			base64.StdEncoding.EncodeToString(appnoticetest.Record("site-b-edge-09", 1, appnoticetest.OptionalBody("first-notice-0000001")))),
		"class on tier_d": heldFileWith(t, "record_b64",
			base64.StdEncoding.EncodeToString(appnoticetest.Record(corpusDevice, 1, tierDWithClass))),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "0"+noticeSuffix), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			s := Open(dir, time.Now)
			if s.Available() || s.State(corpusDevice) != StateUnavailable {
				t.Fatal("a store holding an unreadable notice opened available")
			}
			if _, reason, _ := s.Commit(corpusDevice, testNotice("first-notice-0000001")); reason != ReasonStoreUnavailable {
				t.Fatalf("reason %q", reason)
			}
			if _, ok := s.Page(corpusDevice, 0, pageBound); ok {
				t.Fatal("a read of an unavailable store was answered")
			}
			if n := len(noticeFiles(t, dir)); n != 1 {
				t.Fatalf("%d notice files", n)
			}
		})
	}
}

// Two files holding one alert_id, or one seq, of a device leave the store
// unavailable; so does a slot name not written as the store writes one.
func TestRepeatsAndStrangeSlotsAreUnavailable(t *testing.T) {
	for name, files := range map[string]map[string]Held{
		"repeated alert_id": {"0.notice": {Seq: 1, Notice: testNotice("first-notice-0000001")}, "1.notice": {Seq: 2, Notice: testNotice("first-notice-0000001")}},
		"repeated seq":      {"0.notice": {Seq: 1, Notice: testNotice("first-notice-0000001")}, "1.notice": {Seq: 1, Notice: testNotice("second-notice-000001")}},
		"leading zero":      {"01.notice": {Seq: 1, Notice: testNotice("first-notice-0000001")}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for file, h := range files {
				writeRecord(t, dir, file, h)
			}
			if Open(dir, time.Now).Available() {
				t.Fatal("opened available")
			}
		})
	}
}

// heldFileWith is a held file the store writes for the corpus device, seq 1,
// with member name set to value, or removed when value is nil.
func heldFileWith(t *testing.T, name string, value any) string {
	t.Helper()
	body, err := recordBody(corpusDevice, Held{Seq: 1, Notice: testNotice("first-notice-0000001"), ReceivedAtMS: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, held, ok := parseRecord(body); !ok || held.Seq != 1 {
		t.Fatal("the unchanged file is not a held notice")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	if value == nil {
		delete(m, name)
	} else {
		m[name] = value
	}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func writeRecord(t *testing.T, dir, name string, h Held) {
	t.Helper()
	body, err := recordBody(corpusDevice, h)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A commit whose directory sync fails after the rename, and whose undo is
// then durable, is refused store_unavailable, leaves the store unavailable,
// and changes nothing: its file is removed again, so the refused notice is
// not held, and a later notice under its alert_id is committed afresh.
func TestAFailedCommitLeavesTheStoreUnavailableAndChangesNothing(t *testing.T) {
	dir := t.TempDir()
	s := openTestStore(t, dir)
	failures := 1
	s.syncDir = func(string) error {
		if failures > 0 {
			failures--
			return errors.New("sync failed")
		}
		return nil
	}
	if outcome, reason, _ := s.Commit(corpusDevice, testNotice("first-notice-0000001")); outcome != OutcomeRefused || reason != ReasonStoreUnavailable {
		t.Fatalf("%s %q", outcome, reason)
	}
	if s.Available() || s.State(corpusDevice) != StateUnavailable {
		t.Fatal("the store is available after a failed write")
	}
	if n := len(noticeFiles(t, dir)); n != 0 {
		t.Fatalf("the refused file is still there: %d files", n)
	}
	page, ok := s.Page(corpusDevice, 0, pageBound)
	if !ok || page.HighestSeq != 0 || len(page.Notices) != 0 {
		t.Fatalf("a refused notice is held: %+v %v", page, ok)
	}
	if outcome, reason, seq := s.Commit(corpusDevice, testNotice("first-notice-0000001")); outcome != OutcomeAccepted || reason != "" || seq != 1 {
		t.Fatalf("%s %q seq %d", outcome, reason, seq)
	}
}

// While the disk keeps failing, the refused commit's undo is not durable, so
// its answer is withheld; a later notice reaches no write and is refused
// store_unavailable, which changes nothing.
func TestARefusalIsWithheldWhileTheDiskStillFails(t *testing.T) {
	dir := t.TempDir()
	s := openTestStore(t, dir)
	s.syncDir = func(string) error { return errors.New("sync failed") }
	if outcome, _, _ := s.Commit(corpusDevice, testNotice("first-notice-0000001")); outcome != OutcomeWithheld {
		t.Fatalf("outcome %s", outcome)
	}
	if outcome, reason, _ := s.Commit(corpusDevice, testNotice("second-notice-000001")); outcome != OutcomeRefused || reason != ReasonStoreUnavailable {
		t.Fatalf("%s %q while the disk still fails", outcome, reason)
	}
	s.syncDir = func(string) error { return nil }
	if page, ok := s.Page(corpusDevice, 0, pageBound); !ok || len(page.Notices) != 0 {
		t.Fatalf("a refused notice is held: %+v %v", page, ok)
	}
}

// A refused commit's file that cannot be removed at once is removed by the
// next read of the store, before anything is read, and a crash-free restart
// of the read never holds it.
func TestARefusedCommitsFileIsRemovedByTheNextRead(t *testing.T) {
	dir := t.TempDir()
	s := openTestStore(t, dir)
	s.syncDir = func(string) error { return errors.New("sync failed") }
	s.remove = func(string) error { return errors.New("remove failed") }
	if outcome, reason, _ := s.Commit(corpusDevice, testNotice("first-notice-0000001")); outcome != OutcomeWithheld || reason != "" {
		t.Fatalf("a refusal not yet undone was answered: %s %q", outcome, reason)
	}
	if n := len(noticeFiles(t, dir)); n != 1 {
		t.Fatalf("the refused file is not left for the next read: %d files", n)
	}
	s.syncDir = func(string) error { return nil }
	if _, ok := s.Page(corpusDevice, 0, pageBound); ok {
		t.Fatal("a read that cannot undo the refused commit read the store")
	}
	s.remove = os.Remove
	page, ok := s.Page(corpusDevice, 0, pageBound)
	if !ok || len(page.Notices) != 0 || len(noticeFiles(t, dir)) != 0 {
		t.Fatalf("a refused notice is held: %+v %v", page, ok)
	}
}

// A refused commit under an eviction puts the evicted notice back, even when
// it held the device's highest seq, so no seq given is given again.
func TestARefusedEvictionPutsTheEvictedNoticeBack(t *testing.T) {
	dir := t.TempDir()
	s := seed(t, dir, []run{{FirstSeq: 1, LastSeq: MaxPerDevice - 1, Notice: KindOptional}, {FirstSeq: MaxPerDevice, LastSeq: MaxPerDevice, Notice: KindOptional, Served: true}})
	failures := 1
	s.syncDir = func(string) error {
		if failures > 0 {
			failures--
			return errors.New("sync failed")
		}
		return nil
	}
	if _, reason, _ := s.Commit(corpusDevice, testNotice("late-notice-00000001")); reason != ReasonStoreUnavailable {
		t.Fatalf("reason %q", reason)
	}
	page, ok := openTestStore(t, dir).Page(corpusDevice, MaxPerDevice-1, pageBound)
	if !ok || page.HighestSeq != MaxPerDevice || len(page.Notices) != 1 || page.Notices[0].AlertID != seedAlertID(MaxPerDevice) {
		t.Fatalf("the evicted notice is not back: %+v %v", page, ok)
	}
	// The store read again keeps the served mark of the notice put back, so
	// the next notice evicts it under the next seq, never a second 500, and
	// the refused notice is nowhere held.
	if _, _, seq := s.Commit(corpusDevice, testNotice("other-notice-0000001")); seq != MaxPerDevice+1 {
		t.Fatalf("seq %d", seq)
	}
	for _, h := range holding(s) {
		if h.alertID == "late-notice-00000001" {
			t.Fatal("the refused notice is held")
		}
	}
}

// A commit whose rename fails changes nothing on disk.
func TestACommitWhoseRenameFailsChangesNothing(t *testing.T) {
	dir := t.TempDir()
	s := openTestStore(t, dir)
	if err := os.MkdirAll(filepath.Join(dir, slotName(0), "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, reason, _ := s.Commit(corpusDevice, testNotice("first-notice-0000001")); reason != ReasonStoreUnavailable {
		t.Fatalf("reason %q", reason)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stagedPrefix) {
			t.Fatalf("staged file %s left behind", e.Name())
		}
	}
}

// Stop refuses every later write: a commit is store_unavailable and an
// unavailable store is not read again; it is idle at once with none
// outstanding.
func TestStopRefusesLaterWrites(t *testing.T) {
	dir := t.TempDir()
	s := openTestStore(t, dir)
	select {
	case <-s.Stop():
	default:
		t.Fatal("a store with no write outstanding is not idle at stop")
	}
	if _, reason, _ := s.Commit(corpusDevice, testNotice("first-notice-0000001")); reason != ReasonStoreUnavailable {
		t.Fatalf("reason %q after stop", reason)
	}
	if n := len(noticeFiles(t, dir)); n != 0 {
		t.Fatalf("%d notice files written after stop", n)
	}
	s.available.Store(false)
	if _, ok := s.Page(corpusDevice, 0, pageBound); ok {
		t.Fatal("a stopped store was read again")
	}
}

// Stop refuses an available store too: a page is refused, and a notice
// whose alert_id the store holds is store_unavailable, never accepted.
func TestStopRefusesAnAvailableStore(t *testing.T) {
	s := openTestStore(t, t.TempDir())
	if outcome, _, _ := s.Commit(corpusDevice, testNotice("first-notice-0000001")); outcome != OutcomeAccepted {
		t.Fatal(outcome)
	}
	<-s.Stop()
	if !s.Available() {
		t.Fatal("the store reads unavailable only because it stopped")
	}
	if _, ok := s.Page(corpusDevice, 0, pageBound); ok {
		t.Fatal("a stopped store answered a page")
	}
	if outcome, reason, _ := s.Commit(corpusDevice, testNotice("first-notice-0000001")); outcome != OutcomeRefused || reason != ReasonStoreUnavailable {
		t.Fatalf("a held alert_id after stop: %s %q", outcome, reason)
	}
}

// A write outstanding at Stop holds its idle channel until it ends.
func TestStopWaitsForTheWriteOutstanding(t *testing.T) {
	s := openTestStore(t, t.TempDir())
	entered, release := make(chan struct{}), make(chan struct{})
	s.syncDir = func(string) error {
		close(entered)
		<-release
		return nil
	}
	done := make(chan string)
	go func() {
		outcome, _, _ := s.Commit(corpusDevice, testNotice("first-notice-0000001"))
		done <- outcome
	}()
	<-entered
	idle := s.Stop()
	select {
	case <-idle:
		t.Fatal("idle while a write is outstanding")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if outcome := <-done; outcome != OutcomeAccepted {
		t.Fatalf("the write outstanding at stop ended %s", outcome)
	}
	<-idle
}

// The store's files are written only through writeFile, so every staged
// file carries the prefix a read removes: nowhere else in the package is
// durable.WriteFile, os.CreateTemp, os.WriteFile or os.Rename referred to.
func TestOnlyWriteFileWrites(t *testing.T) {
	const durablePath = "github.com/ori-platform/ori-gateway/internal/evidence/durable"
	writing := map[string]map[string]bool{
		durablePath: {"WriteFile": true},
		"os":        {"CreateTemp": true, "MkdirTemp": true, "WriteFile": true, "Rename": true, "Create": true, "OpenFile": true},
	}
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		imports := map[string]string{}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			local := path[strings.LastIndex(path, "/")+1:]
			if imp.Name != nil {
				local = imp.Name.Name
			}
			imports[local] = path
		}
		for _, decl := range f.Decls {
			owner := "package level"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				owner = fn.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := sel.X.(*ast.Ident)
				if ok && writing[imports[pkg.Name]][sel.Sel.Name] && owner != "writeFile" {
					t.Errorf("%s: %s.%s in %s; write only through writeFile", fset.Position(sel.Pos()), imports[pkg.Name], sel.Sel.Name, owner)
				}
				return true
			})
		}
	}
}

// A device holding more than MaxPerDevice notices on disk leaves the store
// unavailable: the read never drops a notice it cannot hold.
func TestADeviceOverItsBoundOnDiskIsUnavailable(t *testing.T) {
	dir := t.TempDir()
	for i := range MaxPerDevice + 1 {
		n := testNotice(seedAlertID(int64(i + 1)))
		body, err := recordBody(corpusDevice, Held{Seq: int64(i + 1), Notice: n, ReceivedAtMS: 1787000000700})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, slotName(i)), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if s := Open(dir, time.Now); s.Available() || s.State(corpusDevice) != StateUnavailable {
		t.Fatal("a device over its bound on disk is available")
	}
}

// A device whose highest seq is 2^53 - 1 gives no higher seq: the notice is
// store_unavailable, nothing is written, and the store stays readable.
func TestNoSeqAboveTheBoundIsGiven(t *testing.T) {
	dir := t.TempDir()
	body, err := recordBody(corpusDevice, Held{Seq: MaxSeq, Notice: testNotice("first-notice-0000001"), ReceivedAtMS: 1787000000700})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, slotName(0)), body, 0o600); err != nil {
		t.Fatal(err)
	}
	s := openTestStore(t, dir)
	if outcome, reason, seq := s.Commit(corpusDevice, testNotice("second-notice-000001")); outcome != OutcomeRefused || reason != ReasonStoreUnavailable || seq != 0 {
		t.Fatalf("%s %q seq %d", outcome, reason, seq)
	}
	if n := len(noticeFiles(t, dir)); n != 1 {
		t.Fatalf("%d notice files", n)
	}
	if s.State(corpusDevice) != StateUnavailable {
		t.Fatalf("state %s while every notice is refused store_unavailable", s.State(corpusDevice))
	}
	if again := Open(dir, time.Now); !again.Available() {
		t.Fatal("the store is unreadable after the refusal")
	}
}

// A refused commit whose undo is still pending at a stop is withheld, never
// answered refused; after the restart the notice the disk still holds is
// held, so the runtime's republication is answered accepted, and nothing
// the gateway said was false.
func TestAWithheldRefusalIsAnsweredTruthfullyAfterARestart(t *testing.T) {
	dir := t.TempDir()
	s := openTestStore(t, dir)
	s.syncDir = func(string) error { return errors.New("sync failed") }
	s.remove = func(string) error { return errors.New("remove failed") }
	if outcome, _, _ := s.Commit(corpusDevice, testNotice("first-notice-0000001")); outcome != OutcomeWithheld {
		t.Fatalf("outcome %s", outcome)
	}
	<-s.Stop()
	again := openTestStore(t, dir)
	if outcome, reason, seq := again.Commit(corpusDevice, testNotice("first-notice-0000001")); outcome != OutcomeAccepted || reason != "" || seq != 0 {
		t.Fatalf("republication: %s %q seq %d", outcome, reason, seq)
	}
}

// A record whose signatures member fills the notice topic's maximum is held
// and read back: the file bound follows the topic's, not the record's
// largest well-formed size.
func TestARecordAtTheTopicBoundIsReadBack(t *testing.T) {
	alertID := strings.Repeat("a", 64)
	device := strings.Repeat("d", 128)
	limit := contracts.PayloadMaxima[contracts.FamilyRuntimeAppNotice]
	var record []byte
	for n := 1; ; n++ {
		next := appnoticetest.RecordWithSignatures(device, MaxSeq, appnoticetest.OptionalBody(alertID), n)
		if len(appnoticetest.Notice(device, next, alertID)["record_b64"].(string)) >= limit {
			break
		}
		record = next
	}
	notice, ok := parseNoticeRecord(record, device)
	if !ok {
		t.Fatal("the record does not parse")
	}
	dir := t.TempDir()
	at := time.UnixMilli(MaxSeq)
	s := Open(dir, func() time.Time { return at })
	if outcome, _, _ := s.Commit(device, notice); outcome != OutcomeAccepted {
		t.Fatalf("commit %s", outcome)
	}
	if page, ok := openTestStore(t, dir).Page(device, 0, pageBound); !ok || len(page.Notices) != 1 {
		t.Fatalf("read back %+v %v", page, ok)
	}
}
