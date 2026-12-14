// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package contracts

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// GW-5 guard. The gateway holds no Tier D path, so no topic it publishes or
// subscribes to may reach a firmware node's inbound command or actuation
// topic. These tests foreclose that by topic shape. They do not show that
// Tier D is independent of gateway availability; the runtime owns that proof.
const tierDLimit = "this forecloses a gateway publish on a firmware command or actuation topic; " +
	"it does not show that Tier D is independent of gateway availability (the runtime owns that proof)"

// firmwareInboundPatterns are the topics a firmware node receives on, from
// firmware-commands/v1 (MQTT Transport Binding: cmd, provision),
// firmware-commands/v2 (runtime liveness: runtime) and device-configuration/v1
// (config). {device_id} is a wildcard: a gateway topic is checked against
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

// exportedTopicConsts lists the exported string constants of contracts.go
// named *Topic or *TopicFilter, with their values.
func exportedTopicConsts(t *testing.T) map[string]string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "contracts.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, name := range vs.Names {
				if !name.IsExported() || !(strings.HasSuffix(name.Name, "Topic") || strings.HasSuffix(name.Name, "TopicFilter")) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					t.Fatalf("%s is not a string literal constant; %s", name.Name, tierDLimit)
				}
				v, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				out[name.Name] = v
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
	consts := exportedTopicConsts(t)
	if len(consts) == 0 {
		t.Fatalf("no exported topic constant found; %s", tierDLimit)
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
	} {
		if got := topicsOverlap(c.a, c.b); got != c.want {
			t.Errorf("topicsOverlap(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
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
	"RuntimeAlertDeliveryTopic":        RuntimeAlertDeliveryTopic,
	"RuntimeAlertDeliveryAckTopic":     RuntimeAlertDeliveryAckTopic,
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

// TestEveryTopicBuilderIsListed fails when contracts.go has an exported func
// that builds a topic from a device id and the call list above omits it, so a
// new builder cannot skip the checks. A builder is an exported func named
// *Topic or *TopicFilter, returning (string, error), whose first parameter is
// deviceID. Funcs that parse a topic (DeviceIDFrom...) take a topic and build
// nothing.
func TestEveryTopicBuilderIsListed(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "contracts.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, decl := range file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Recv != nil || !fd.Name.IsExported() {
			continue
		}
		if !strings.HasSuffix(fd.Name.Name, "Topic") && !strings.HasSuffix(fd.Name.Name, "TopicFilter") {
			continue
		}
		res := fd.Type.Results
		if res == nil || len(res.List) != 2 {
			continue
		}
		params := fd.Type.Params.List
		if len(params) == 0 || len(params[0].Names) == 0 || params[0].Names[0].Name != "deviceID" {
			continue
		}
		found[fd.Name.Name] = true
		if topicBuilders[fd.Name.Name] == nil {
			t.Errorf("%s builds a topic and is missing from topicBuilders; %s", fd.Name.Name, tierDLimit)
		}
	}
	for name := range topicBuilders {
		if !found[name] {
			t.Errorf("topicBuilders lists %s, which contracts.go no longer declares as a builder", name)
		}
	}
}

// TestNoSourceNamesAFirmwareTopic fails on any string literal in a non-test Go
// source of the module that holds "ori/fw/" or ends in "ori/fw", so a topic
// written by hand outside the builders cannot publish to a firmware node.
func TestNoSourceNamesAFirmwareTopic(t *testing.T) {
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
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s:%d: string literal %q names a firmware topic; %s", rel, fset.Position(lit.Pos()).Line, v, tierDLimit)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 50 {
		t.Fatalf("scanned only %d sources; the walk lost the module", scanned)
	}
}
