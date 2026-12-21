// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package contracts

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// GW-5 guard. The gateway holds no Tier D path, so no topic it publishes or
// subscribes to may reach a firmware node's inbound command or actuation
// topic. These tests foreclose that by topic shape. They do not show that
// Tier D is independent of gateway availability; the runtime owns that proof.
const tierDLimit = "this checks the gateway's topic literals against the firmware command and actuation topics; " +
	"it does not show that Tier D is independent of gateway availability (the runtime owns that proof); " +
	"the source guards read whole string literals and do not trace values, so a topic assembled at run time " +
	"(from a prefix literal, a contracts constant, a %s inside a segment or spanning segments, or pieces none " +
	"of which starts with \"ori\") is not seen"

// firmwareInboundPatterns are the topics a firmware node receives on, from
// firmware-commands/v1 (MQTT Transport Binding: cmd, provision),
// firmware-commands/v2 (runtime liveness: runtime) and device-configuration/v1
// (config). The list must follow those specs: TestFirmwareInboundPatternsArePinned
// holds it at exactly these four. {device_id} is a wildcard: a gateway topic is checked against
// every firmware device, whatever its name.
var firmwareInboundPatterns = []string{
	"ori/fw/{device_id}/cmd",
	"ori/fw/{device_id}/provision",
	"ori/fw/{device_id}/runtime",
	"ori/fw/{device_id}/config",
}

func isWildcardSegment(s string) bool {
	return s == "+" || (strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}"))
}

// topicsOverlap reports whether one topic could match both patterns. A
// {name} segment and "+" match one segment, "#" matches the rest.
func topicsOverlap(a, b string) bool {
	as, bs := strings.Split(a, "/"), strings.Split(b, "/")
	for i := 0; ; i++ {
		if i < len(as) && as[i] == "#" || i < len(bs) && bs[i] == "#" {
			return true
		}
		if i >= len(as) || i >= len(bs) {
			return i >= len(as) && i >= len(bs)
		}
		if isWildcardSegment(as[i]) || isWildcardSegment(bs[i]) {
			continue
		}
		if as[i] != bs[i] {
			return false
		}
	}
}

// contractsFiles parses every non-test Go file of this package.
func contractsFiles(t *testing.T) (*token.FileSet, map[string]*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*ast.File{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = f
	}
	if len(out) == 0 {
		t.Fatal("no non-test contracts source found")
	}
	return fset, out
}

func isTopicLiteral(n ast.Node) (string, bool) {
	lit, ok := n.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	v, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return v, strings.HasPrefix(v, "ori/")
}

// topicConsts lists every string constant of every non-test contracts file
// whose value starts with "ori/", with its value.
func topicConsts(t *testing.T) map[string]string {
	t.Helper()
	_, files := contractsFiles(t)
	out := map[string]string{}
	for _, file := range files {
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, name := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					if v, ok := isTopicLiteral(vs.Values[i]); ok {
						out[name.Name] = v
						continue
					}
					ast.Inspect(vs.Values[i], func(n ast.Node) bool {
						if _, ok := isTopicLiteral(n); ok {
							t.Fatalf("%s holds a topic literal inside an expression, not as a plain constant; %s", name.Name, tierDLimit)
						}
						return true
					})
				}
			}
		}
	}
	return out
}

func TestGatewayTopicsNeverOverlapFirmwareInboundTopics(t *testing.T) {
	var gateway []string
	for family := range PayloadMaxima {
		gateway = append(gateway, family)
	}
	consts := topicConsts(t)
	if len(consts) == 0 {
		t.Fatalf("no topic constant found; %s", tierDLimit)
	}
	for _, v := range consts {
		gateway = append(gateway, v)
	}
	for _, topic := range gateway {
		for _, fw := range firmwareInboundPatterns {
			if topicsOverlap(topic, fw) {
				t.Errorf("gateway topic %q can match firmware inbound topic %q; %s", topic, fw, tierDLimit)
			}
		}
	}
}

func TestTopicOverlapSeesTheClass(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"ori/{device_id}/x/cmd", "ori/fw/{device_id}/cmd", true},
		{"ori/+/x/config", "ori/fw/{device_id}/config", true},
		{"ori/fw/#", "ori/fw/{device_id}/cmd", true},
		{"ori/#", "ori/fw/{device_id}/cmd", true},
		{"ori/{device_id}/runtime/heartbeat", "ori/fw/{device_id}/runtime", false},
		{"ori/{device_id}/x/y/cmd", "ori/fw/{device_id}/cmd", false},
		{"ori/gateway/health", "ori/fw/{device_id}/cmd", false},
		{"ori/fw/{device_id}", "ori/fw/{device_id}/cmd", false},
		{"ori/fw/{device_id}/cmd/x", "ori/fw/{device_id}/cmd", false},
	} {
		if got := topicsOverlap(c.a, c.b); got != c.want {
			t.Errorf("topicsOverlap(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestFirmwareInboundPatternsArePinned(t *testing.T) {
	want := []string{"cmd", "provision", "runtime", "config"}
	if len(firmwareInboundPatterns) != len(want) {
		t.Fatalf("firmwareInboundPatterns holds %d topics, want %d", len(firmwareInboundPatterns), len(want))
	}
	for i, suffix := range want {
		if got := firmwareInboundPatterns[i]; got != "ori/fw/{device_id}/"+suffix {
			t.Errorf("firmwareInboundPatterns[%d] = %q, want the %s topic", i, got, suffix)
		}
	}
}

// topicBuilders calls every exported topic builder with the device "fw", the
// name that lines each family up with a firmware topic, and a valid request id.
var topicBuilders = map[string]func(string) (string, error){
	"RequestTopic":                     RequestTopic,
	"ResponseTopic":                    ResponseTopic,
	"RuntimeNodeHeartbeatTopic":        RuntimeNodeHeartbeatTopic,
	"RuntimePostureTopic":              RuntimePostureTopic,
	"RuntimeNodeStateTopic":            RuntimeNodeStateTopic,
	"RuntimeAlertDeliveryTopic":        RuntimeAlertDeliveryTopic,
	"RuntimeAlertDeliveryAckTopic":     RuntimeAlertDeliveryAckTopic,
	"RuntimeAppNoticeTopic":            RuntimeAppNoticeTopic,
	"RuntimeAppNoticeAckTopic":         RuntimeAppNoticeAckTopic,
	"GatewayHealthTopic":               GatewayHealthTopic,
	"LanProposalTopic":                 LanProposalTopic,
	"LanDisclosureRequestTopic":        LanDisclosureRequestTopic,
	"LanReplyTopic":                    LanReplyTopic,
	"LanDisclosureResponseTopicFilter": LanDisclosureResponseTopicFilter,
	"EvidenceOutboundTopic":            EvidenceOutboundTopic,
	"EvidenceOutboundAckTopic":         EvidenceOutboundAckTopic,
	"EvidenceInboundTopic":             EvidenceInboundTopic,
	"EvidenceInboundAckTopic":          EvidenceInboundAckTopic,
	"TierCEnrichmentRequestTopic":      TierCEnrichmentRequestTopic,
	"TierCEnrichmentResponseTopic":     TierCEnrichmentResponseTopic,
	"ExportRequestTopic":               ExportRequestTopic,
	"ExportResponseTopic": func(d string) (string, error) {
		return ExportResponseTopic(d, "req-1")
	},
	"ExportResponseTopicFilter": ExportResponseTopicFilter,
}

func TestEveryTopicBuilderEmitsAFamilyOfTheTable(t *testing.T) {
	for name, build := range topicBuilders {
		topic, err := build("fw")
		if err != nil {
			t.Errorf("%s(fw): %v", name, err)
			continue
		}
		matched := false
		for family := range PayloadMaxima {
			if topicsOverlap(topic, family) {
				matched = true
			}
		}
		if !matched {
			t.Errorf("%s emits %q, which is in no family of PayloadMaxima; %s", name, topic, tierDLimit)
		}
		for _, fw := range firmwareInboundPatterns {
			if topicsOverlap(topic, fw) {
				t.Errorf("%s emits %q, which can match firmware inbound topic %q; %s", name, topic, fw, tierDLimit)
			}
		}
	}
}

// TestEveryTopicBuilderIsListed fails when a non-test contracts file has a
// func that builds a topic and the call list above omits it, so a new builder
// cannot skip the checks. A builder is any func holding a string literal that
// starts with "ori/", or an exported func named *Topic or *TopicFilter,
// returning (string, error), whose first parameter is deviceID. Funcs that
// parse a topic (DeviceIDFrom...) hold no such literal and build nothing.
func TestEveryTopicBuilderIsListed(t *testing.T) {
	fset, files := contractsFiles(t)
	found := map[string]bool{}
	for _, file := range files {
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			builds := false
			ast.Inspect(fd, func(n ast.Node) bool {
				if _, ok := isTopicLiteral(n); ok {
					builds = true
				}
				return true
			})
			if fd.Recv == nil && fd.Name.IsExported() &&
				(strings.HasSuffix(fd.Name.Name, "Topic") || strings.HasSuffix(fd.Name.Name, "TopicFilter")) {
				res := fd.Type.Results
				params := fd.Type.Params.List
				if res != nil && len(res.List) == 2 && len(params) > 0 && len(params[0].Names) > 0 && params[0].Names[0].Name == "deviceID" {
					builds = true
				}
			}
			if !builds {
				continue
			}
			found[fd.Name.Name] = true
			if topicBuilders[fd.Name.Name] == nil {
				t.Errorf("%s: %s builds a topic and is missing from topicBuilders; %s",
					fset.Position(fd.Pos()), fd.Name.Name, tierDLimit)
			}
		}
	}
	for name := range topicBuilders {
		if !found[name] {
			t.Errorf("topicBuilders lists %s, which contracts no longer declares as a builder", name)
		}
	}
}

// walkSources calls visit for every non-test Go source of the module, with
// its module-relative slash path, and fails if the walk lost the module.
func walkSources(t *testing.T, visit func(rel string, fset *token.FileSet, file *ast.File)) {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	vectors := filepath.Join(root, "internal", "specvectors", "vectors")
	scanned := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch {
			case path == vectors:
				return filepath.SkipDir
			case path != root && (d.Name() == ".git" || d.Name() == ".claude" || d.Name() == "vendor"):
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		scanned++
		rel, _ := filepath.Rel(root, path)
		visit(filepath.ToSlash(rel), fset, file)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 50 {
		t.Fatalf("scanned only %d sources; the walk lost the module", scanned)
	}
}

// TestNoSourceNamesAFirmwareTopic fails on any string literal in a non-test Go
// source of the module that holds "ori/fw/" or ends in "ori/fw". It catches a
// literal naming the firmware topic space, not every hand-written topic;
// TestOnlyContractsWritesATopic closes the wider class.
func TestNoSourceNamesAFirmwareTopic(t *testing.T) {
	walkSources(t, func(rel string, fset *token.FileSet, file *ast.File) {
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			v, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			if strings.Contains(v, "ori/fw/") || strings.HasSuffix(v, "ori/fw") {
				t.Errorf("%s:%d: string literal %q names a firmware topic; %s", rel, fset.Position(lit.Pos()).Line, v, tierDLimit)
			}
			return true
		})
	})
}

// isParseContext reports whether a literal under parent only compares or
// strips a topic, so it produces none: an == or != operand, or the prefix
// argument of strings.CutPrefix, HasPrefix or TrimPrefix. The first argument
// of CutPrefix and TrimPrefix is what they return, so it is never one.
func isParseContext(parent ast.Node, lit ast.Node) bool {
	switch p := parent.(type) {
	case *ast.BinaryExpr:
		return p.Op == token.EQL || p.Op == token.NEQ
	case *ast.CallExpr:
		sel, ok := p.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || pkg.Name != "strings" {
			return false
		}
		switch sel.Sel.Name {
		case "CutPrefix", "HasPrefix", "TrimPrefix":
			return len(p.Args) == 2 && p.Args[1] == lit
		}
	}
	return false
}

// TestParseContextIsNarrow holds isParseContext to the contexts it names.
func TestParseContextIsNarrow(t *testing.T) {
	for _, c := range []struct {
		expr string
		want bool
	}{
		{`topic == "ori/x"`, true},
		{`topic != "ori"`, true},
		{`strings.HasPrefix(topic, "ori/x")`, true},
		{`strings.CutPrefix(topic, "ori/")`, true},
		{`strings.TrimPrefix(topic, "ori/")`, true},
		{`fmt.Sprintf("ori/%s", d)`, false},
		{`"ori/" + d`, false},
		{`strings.Join(p, "ori/")`, false},
		{`other.HasPrefix(topic, "ori/")`, false},
		{`topic < "ori/x"`, false},
		{`strings.TrimPrefix("ori/x", p)`, false},
		{`strings.CutPrefix("ori/x", p)`, false},
		{`strings.HasPrefix("ori/x", p)`, false},
	} {
		e, err := parser.ParseExpr(c.expr)
		if err != nil {
			t.Fatal(err)
		}
		var lit ast.Node
		var parent ast.Node
		var stack []ast.Node
		ast.Inspect(e, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			if b, ok := n.(*ast.BasicLit); ok && b.Kind == token.STRING && strings.HasPrefix(b.Value, `"ori`) {
				lit, parent = n, stack[len(stack)-2]
			}
			return true
		})
		if got := isParseContext(parent, lit); got != c.want {
			t.Errorf("isParseContext for %s = %v, want %v", c.expr, got, c.want)
		}
	}
}

// topLevelNames are the package-scope names file declares: funcs, consts,
// vars and types, never a method, init or _.
func topLevelNames(file *ast.File) []*ast.Ident {
	var out []*ast.Ident
	add := func(id *ast.Ident) {
		if id.Name != "_" && id.Name != "init" {
			out = append(out, id)
		}
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil {
				add(d.Name)
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch sp := spec.(type) {
				case *ast.ValueSpec:
					for _, id := range sp.Names {
						add(id)
					}
				case *ast.TypeSpec:
					add(sp.Name)
				}
			}
		}
	}
	return out
}

// TestTopLevelNamesSeesEveryDeclaration holds topLevelNames to every kind of
// package-scope name, so a duplicate of any kind is seen.
func TestTopLevelNamesSeesEveryDeclaration(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "x.go", `package x
import "fmt"
const A, B = "ori/a", "ori/b"
var C = fmt.Sprint
var _ = C
type D int
func E() {}
func (D) F() {}
func init() {}
`, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, id := range topLevelNames(file) {
		got = append(got, id.Name)
	}
	if strings.Join(got, ",") != "A,B,C,D,E" {
		t.Fatalf("topLevelNames = %v, want A,B,C,D,E", got)
	}
}

// writtenTopicFault judges a topic literal written in internal/contracts,
// as written: it must be a whole topic, never "ori" alone nor a piece of a +
// join, its only verb %s, read as one segment, and it must overlap no
// firmware inbound topic. "" means it passes.
func writtenTopicFault(v string, parent ast.Node) string {
	if v == "ori" {
		return "is a piece of a topic, not a whole one"
	}
	if b, ok := parent.(*ast.BinaryExpr); ok && b.Op == token.ADD {
		return "is joined into a topic with +"
	}
	if strings.Contains(strings.ReplaceAll(v, "%s", ""), "%") {
		return "holds a verb other than %s"
	}
	topic := strings.ReplaceAll(v, "%s", "+")
	for _, fw := range firmwareInboundPatterns {
		if topicsOverlap(topic, fw) {
			return "can match the firmware topic " + fw
		}
	}
	return ""
}

// TestWrittenTopicFaultSeesTheClass holds writtenTopicFault to each fault.
func TestWrittenTopicFaultSeesTheClass(t *testing.T) {
	for _, c := range []struct {
		expr string
		ok   bool
	}{
		{`"ori/gateway/health"`, true},
		{`fmt.Sprintf("ori/%s/reasoning/request", d)`, true},
		{`fmt.Sprintf("ori/%s/export/response/%s", d, r)`, true},
		{`"ori"`, false},
		{`"ori/" + d`, false},
		{`"ori/#"`, false},
		{`fmt.Sprintf("ori/%s/%s/cmd", d, e)`, false},
		{`fmt.Sprintf("ori/%v/x", d)`, false},
		{`"ori/fw/x/config"`, false},
	} {
		e, err := parser.ParseExpr(c.expr)
		if err != nil {
			t.Fatal(err)
		}
		var stack []ast.Node
		seen := false
		ast.Inspect(e, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			if v, _ := strconv.Unquote(lit.Value); strings.HasPrefix(v, "ori") {
				var parent ast.Node
				if len(stack) >= 2 {
					parent = stack[len(stack)-2]
				}
				if got := writtenTopicFault(v, parent) == ""; got != c.ok {
					t.Errorf("writtenTopicFault for %s passes = %v, want %v", c.expr, got, c.ok)
				}
				seen = true
			}
			return true
		})
		if !seen {
			t.Fatalf("no topic literal in %s", c.expr)
		}
	}
}

// TestOnlyContractsWritesATopic fails on any string literal in a non-test Go
// source whose value starts with "ori/" or equals "ori", unless it only
// parses a topic (isParseContext) or sits in internal/contracts and passes
// writtenTopicFault as written, wherever it sits there: a constant, a
// builder, a dead branch or a closure alike. A value assembled from a
// contracts constant, or from pieces none of which starts with "ori", is not
// traced. A top-level name of contracts (func, const, var or type) declared
// twice, possible only under build constraints, fails: a listed builder name
// would otherwise hide a variant the builder test never runs, and a repeated
// constant one value from the overlap test.
func TestOnlyContractsWritesATopic(t *testing.T) {
	names := map[string]string{}
	walkSources(t, func(rel string, fset *token.FileSet, file *ast.File) {
		inContracts := filepath.ToSlash(filepath.Dir(rel)) == "internal/contracts"
		if inContracts {
			for _, id := range topLevelNames(file) {
				at := fmt.Sprintf("%s:%d", rel, fset.Position(id.Pos()).Line)
				if earlier, dup := names[id.Name]; dup {
					t.Errorf("%s: %s is declared again (first at %s); %s", at, id.Name, earlier, tierDLimit)
				}
				names[id.Name] = at
			}
		}
		for _, fault := range topicLiteralFaults(fset, file, inContracts) {
			t.Errorf("%s:%s; %s", rel, fault, tierDLimit)
		}
	})
}

// topicLiteralFaults lists, as "line: fault", each string literal of file
// starting with "ori/" or equal to "ori" that is not a parse context and,
// outside internal/contracts, any at all, inside it one writtenTopicFault
// refuses.
func topicLiteralFaults(fset *token.FileSet, file *ast.File, inContracts bool) []string {
	var faults []string
	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		v, err := strconv.Unquote(lit.Value)
		if err != nil || !(strings.HasPrefix(v, "ori/") || v == "ori") {
			return true
		}
		parent := stack[len(stack)-2]
		if isParseContext(parent, lit) {
			return true
		}
		line := fset.Position(lit.Pos()).Line
		if !inContracts {
			faults = append(faults, fmt.Sprintf("%d: string literal %q writes a topic outside internal/contracts", line, v))
		} else if fault := writtenTopicFault(v, parent); fault != "" {
			faults = append(faults, fmt.Sprintf("%d: topic literal %q %s", line, v, fault))
		}
		return true
	})
	return faults
}

// TestTopicLiteralFaultsJudgesByPlace holds topicLiteralFaults to its rule:
// a parse context passes anywhere, a whole topic that reaches no firmware
// topic only in contracts, and a firmware-reaching one nowhere.
func TestTopicLiteralFaultsJudgesByPlace(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "x.go", `package x
func parse(topic string) bool { return topic == "ori" }
func good(d string) string { return fmt.Sprintf("ori/%s/lan/reply", d) }
func bad() string { return "ori/#" }
var piece = "ori"
`, 0)
	if err != nil {
		t.Fatal(err)
	}
	lines := func(faults []string) string {
		var out []string
		for _, f := range faults {
			out = append(out, strings.SplitN(f, ":", 2)[0])
		}
		return strings.Join(out, ",")
	}
	if got := lines(topicLiteralFaults(fset, file, true)); got != "4,5" {
		t.Errorf("in contracts: faults on lines %s, want 4,5", got)
	}
	if got := lines(topicLiteralFaults(fset, file, false)); got != "3,4,5" {
		t.Errorf("outside contracts: faults on lines %s, want 3,4,5", got)
	}
}
