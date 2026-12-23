// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package transportsec_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	modulePath = "github.com/ori-platform/ori-gateway"
	helperDir  = "internal/transportsec"
	kitImport  = modulePath + "/internal/transportsec/transportsectest"
	mochiKit   = modulePath + "/internal/mochitest"
)

// The guard's rules. Each finding names the rule it broke.
const (
	ruleTLSName         = "tls-name"         // crypto/tls named other than as *tls.Config
	ruleHTTPName        = "http-name"        // the default client or transport, a request helper, http.Transport, an http.Client value
	ruleTLSServer       = "tls-server"       // ServeTLS or ListenAndServeTLS, called or as a value
	rulePolicyAssign    = "policy-assign"    // an assignment to a field named for the policy, on any type
	ruleImport          = "import"           // a network-capable or external import that is not reviewed
	ruleReflect         = "reflect"          // reflect or unsafe outside the reviewed files
	ruleKit             = "kit"              // a test kit imported by non-test code
	ruleTLSField        = "tls-field"        // a field of tls.Config or http.Transport, or http.Client.Transport, read or written
	ruleConfigOverwrite = "config-overwrite" // *x = … where x is a *tls.Config, *http.Client or *http.Transport
	rulePolicyFlow      = "policy-flow"      // a value carrying a policy type flows into a slot of another type
	rulePolicyInstance  = "policy-instance"  // a generic instantiation whose type arguments carry a policy type
	ruleGODEBUGEnv      = "godebug-env"      // the environment changed where GODEBUG may be the variable
	ruleGODEBUGDirect   = "godebug-directive"
	ruleGODEBUGModule   = "godebug-gomod"
)

// outOfReach is what this guard cannot see, named in every failure.
const outOfReach = `out of reach of this guard: files not built for this platform are checked
syntactically only; a child process's environment; assembly; a modified
toolchain, GOEXPERIMENT at build time, or a patched binary, which are release
questions; a policy pointer held in an unexported field, directly or in a
slice, map or channel there, flows freely, since no decoder reaches that field
and zeroing or copying it leaves a nil or shared pointer, never a new
configuration; a function or interface value is never judged by what it
returns, so a reflection-based reader such as text/template can read a
configuration through a method or closure, though never write it; the
internal/transportsec tree, subpackages included, is held only to the
directive rule; reflect and unsafe, allowlisted per file, can reach anything`

// reviewedImports are the network-capable standard-library packages (net,
// net/..., crypto/tls) and the modules outside the standard library that
// each production package may import, with the reason it may. Outside
// internal/transportsec, any other such import fails until it is reviewed
// here. The module's own packages need no entry.
var reviewedImports = map[string]map[string]string{
	"cmd/ori-gateway": {
		"crypto/tls":                 "names *tls.Config for the broker connection that transportsec builds",
		"golang.org/x/sync/errgroup": "supervises the run's goroutines; no I/O",
	},
	"internal/broker": {
		"crypto/tls":                          "names *tls.Config in the broker options",
		"github.com/eclipse/paho.mqtt.golang": "the MQTT client; every connection is dialled by dialDirect through transportsec.Dial",
		"net":                                 "dialDirect's TCP dialer",
		"net/url":                             "the broker endpoint",
	},
	"internal/config": {
		"gopkg.in/yaml.v3": "parses the configuration file",
		"net":              "parses broker hosts and listen addresses; dials nothing",
		"net/netip":        "parses addresses and prefixes",
		"net/url":          "parses configured URLs",
	},
	"internal/alertdelivery": {
		"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O",
		"net/http": "the alert-delivery forwarder, over transportsec.NewHTTPClient or an injected client",
		"net/url":  "the receiver's origin",
	},
	"internal/cloudhop": {
		"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O",
		"net/http": "the cloud hop sender, over transportsec.NewHTTP1Client or an injected client",
		"net/url":  "the cloud receiver's origin",
	},
	"internal/appnotice":               {"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O"},
	"internal/appnotice/appnoticetest": {"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O"},
	"internal/contracts":               {"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O"},
	"internal/evidence/custody":        {"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O"},
	"internal/evidence/courier": {
		"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O",
		"net/http": "the evidence channel, over transportsec.NewHTTPClient or an injected client",
		"net/url":  "the ingest endpoint",
	},
	"internal/evidence/refusal": {"net/http": "status codes only"},
	"internal/exportseal":       {"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O"},
	"internal/lanpair":          {"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O"},
	"internal/mochitest": {
		"github.com/mochi-mqtt/server/v2":           "an in-process broker that only tests start",
		"github.com/mochi-mqtt/server/v2/listeners": "an in-process broker that only tests start",
	},
	"internal/mqttauth": {"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O"},
	"internal/operatorsocket": {
		"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O",
		"net": "the operator socket: a Unix-domain listener and dialer only, no TCP or TLS",
	},
	"internal/nodestate": {"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O"},
	"internal/posture":   {"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O"},
	"internal/provider": {
		"net/http": "the reasoning providers, over transportsec.NewHTTPClient or an injected client",
		"net/url":  "provider endpoints",
	},
	"internal/runtimeclient": {"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O"},
	"internal/lanapp": {
		"github.com/ori-platform/ori-canonicaljson": "canonical JSON; no I/O",
		"net":       "the LAN application listener, wrapped by transportsec.LanAppListener",
		"net/http":  "the LAN application server, over that listener",
		"net/netip": "source addresses for the surface's bounds",
		"net/url":   "percent-decoding the readings query; no I/O",
	},
	"internal/site": {
		"net":      "the loopback health listener",
		"net/http": "the plain-HTTP health server",
	},
	"internal/webhookbridge": {
		"net":       "the plain-HTTP bridge listener and source addresses",
		"net/http":  "the bridge server, and its forward over transportsec.NewHTTPClient or an injected client",
		"net/netip": "provider source prefixes",
		"net/url":   "the forward target",
	},
}

// reviewedReflect are the production files that may import reflect or
// unsafe, with the reason.
var reviewedReflect = map[string]map[string]string{
	"internal/evidence/courier/routing.go":          {"reflect": "reads the JSON member names of a decode target's type"},
	"internal/evidence/courier/return_publisher.go": {"reflect": "derives the member names of an acknowledgement type"},
	"internal/contracts/membertest/membertest.go":   {"reflect": "walks a payload type's members for tests"},
}

// forbiddenHTTP are the net/http names that reach the library's default
// client or transport, build a transport, or serve TLS.
var forbiddenHTTP = map[string]string{
	"DefaultClient":     "the default client takes the library's default groups",
	"DefaultTransport":  "the default transport takes the library's default groups",
	"Get":               "it uses the default client",
	"Head":              "it uses the default client",
	"Post":              "it uses the default client",
	"PostForm":          "it uses the default client",
	"Transport":         "a transport is built only by transportsec",
	"ListenAndServeTLS": "the gateway terminates no TLS",
	"ServeTLS":          "the gateway terminates no TLS",
}

// policyFields are the field names that carry a TLS client's policy or
// transport. Outside transportsec nothing assigns to a field of these names,
// on any type; the type-aware rule covers every other use.
var policyFields = map[string]bool{
	"CurvePreferences": true,
	"CipherSuites":     true,
	"MinVersion":       true,
	"MaxVersion":       true,
	"TLSClientConfig":  true,
	"Transport":        true,
}

type finding struct {
	rule string
	msg  string
}

func (f finding) String() string { return f.msg + " [" + f.rule + "]" }

// needsReview reports whether importing path needs a reviewed entry.
func needsReview(path string) bool {
	if path == "C" || path == "crypto/tls" || path == "net" || strings.HasPrefix(path, "net/") {
		return true
	}
	first, _, _ := strings.Cut(path, "/")
	return strings.Contains(first, ".") && path != modulePath && !strings.HasPrefix(path, modulePath+"/")
}

// checkSyntax applies the syntactic rules to file, a non-test file of the
// package in dir (module-relative) at rel.
func checkSyntax(fset *token.FileSet, file *ast.File, dir, rel string) []finding {
	var found []finding
	report := func(node ast.Node, rule, format string, args ...any) {
		found = append(found, finding{rule, fset.Position(node.Pos()).String() + ": " + fmt.Sprintf(format, args...)})
	}
	tlsNames, httpNames := map[string]bool{}, map[string]bool{}
	for _, spec := range file.Imports {
		path, _ := strconv.Unquote(spec.Path.Value)
		if path == kitImport || path == mochiKit {
			report(spec, ruleKit, "imports %s, a test kit that only tests import", path)
		}
		if path == "reflect" || path == "unsafe" {
			if reviewedReflect[rel][path] == "" {
				report(spec, ruleReflect, "imports %s, which is not reviewed for this file", path)
			}
		}
		if needsReview(path) && reviewedImports[dir][path] == "" {
			report(spec, ruleImport, "imports %s, which is not reviewed for %s", path, dir)
		}
		name := filepath.Base(path)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if name == "." && (path == "crypto/tls" || path == "net/http") {
			report(spec, ruleImport, "dot-imports %s", path)
		}
		switch path {
		case "crypto/tls":
			tlsNames[name] = true
		case "net/http":
			httpNames[name] = true
		}
	}
	for _, group := range file.Comments {
		for _, comment := range group.List {
			if strings.HasPrefix(comment.Text, "//go:debug") {
				report(comment, ruleGODEBUGDirect, "sets a //go:debug default")
			}
		}
	}
	var stack []ast.Node
	ast.Inspect(file, func(node ast.Node) bool {
		if node == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		var parent ast.Node
		if len(stack) > 0 {
			parent = stack[len(stack)-1]
		}
		stack = append(stack, node)
		switch n := node.(type) {
		case *ast.SelectorExpr:
			if n.Sel.Name == "ListenAndServeTLS" || n.Sel.Name == "ServeTLS" {
				report(n, ruleTLSServer, "names %s: the gateway terminates no TLS", n.Sel.Name)
			}
			pkg, ok := n.X.(*ast.Ident)
			if !ok || pkg.Obj != nil {
				break
			}
			star, underStar := parent.(*ast.StarExpr)
			pointerType := underStar && star.X == n
			switch {
			case tlsNames[pkg.Name]:
				if n.Sel.Name != "Config" || !pointerType {
					report(n, ruleTLSName, "names crypto/tls.%s; only *tls.Config may be named outside transportsec", n.Sel.Name)
				}
			case httpNames[pkg.Name]:
				if why, bad := forbiddenHTTP[n.Sel.Name]; bad {
					report(n, ruleHTTPName, "names net/http.%s: %s", n.Sel.Name, why)
				} else if n.Sel.Name == "Client" && !pointerType {
					report(n, ruleHTTPName, "builds an http.Client; transportsec.NewHTTPClient or NewHTTP1Client builds every client")
				}
			}
		case *ast.AssignStmt:
			for _, lhs := range n.Lhs {
				if field := assignedField(lhs); policyFields[field] {
					report(lhs, rulePolicyAssign, "assigns %s, which only transportsec sets", field)
				}
			}
		case *ast.IncDecStmt:
			if field := assignedField(n.X); policyFields[field] {
				report(n, rulePolicyAssign, "changes %s, which only transportsec sets", field)
			}
		}
		return true
	})
	return found
}

// assignedField returns the field an assignment target writes, through
// indexing, dereference and parentheses.
func assignedField(expr ast.Expr) string {
	for {
		switch e := expr.(type) {
		case *ast.SelectorExpr:
			return e.Sel.Name
		case *ast.IndexExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		case *ast.ParenExpr:
			expr = e.X
		default:
			return ""
		}
	}
}

// typeRules holds the objects the type-aware rules refuse.
type typeRules struct {
	fields   map[*types.Var]string
	policy   []types.Type // tls.Config, http.Client and http.Transport
	envFuncs map[*types.Func]bool
	carried  map[types.Type]bool
}

func newTypeRules(imp types.Importer) (typeRules, error) {
	rules := typeRules{fields: map[*types.Var]string{}, envFuncs: map[*types.Func]bool{}, carried: map[types.Type]bool{}}
	tlsPkg, err := imp.Import("crypto/tls")
	if err != nil {
		return rules, err
	}
	httpPkg, err := imp.Import("net/http")
	if err != nil {
		return rules, err
	}
	config := tlsPkg.Scope().Lookup("Config").Type()
	rules.policy = []types.Type{config, httpPkg.Scope().Lookup("Client").Type(), httpPkg.Scope().Lookup("Transport").Type()}
	addFields := func(named types.Type, prefix string, only string) {
		for f := range named.Underlying().(*types.Struct).Fields() {
			if only == "" || f.Name() == only {
				rules.fields[f] = prefix + "." + f.Name()
			}
		}
	}
	addFields(config, "tls.Config", "")
	addFields(httpPkg.Scope().Lookup("Transport").Type(), "http.Transport", "")
	addFields(httpPkg.Scope().Lookup("Client").Type(), "http.Client", "Transport")
	for _, path := range []string{"os", "syscall"} {
		pkg, err := imp.Import(path)
		if err != nil {
			return rules, err
		}
		for _, name := range []string{"Setenv", "Unsetenv", "Clearenv"} {
			if fn, ok := pkg.Scope().Lookup(name).(*types.Func); ok {
				rules.envFuncs[fn] = true
			}
		}
	}
	return rules, nil
}

// isPolicy reports whether t is tls.Config, http.Client or http.Transport.
func (rules typeRules) isPolicy(t types.Type) bool {
	return slices.ContainsFunc(rules.policy, func(p types.Type) bool { return types.Identical(t, p) })
}

// carries reports whether a value of type t holds policy state that code
// the type checker cannot follow could read, build or change:
//   - a policy type, reached through pointers, slices, arrays, maps,
//     channels and exported or embedded struct fields, as a reflection-based
//     decoder reaches it;
//   - a policy value type held by value in any struct field or array, which
//     generic code that zeroes or copies a whole value reaches.
func (rules typeRules) carries(t types.Type) bool {
	if v, ok := rules.carried[t]; ok {
		return v
	}
	v := rules.walk(t, true, map[visit]bool{})
	rules.carried[t] = v
	return v
}

// visit is one type walked under one reachability: a type first met where no
// decoder reaches it is walked again where one does.
type visit struct {
	t         types.Type
	reachable bool
}

func (rules typeRules) walk(t types.Type, reachable bool, seen map[visit]bool) bool {
	t = types.Unalias(t)
	if rules.isPolicy(t) {
		return true
	}
	if seen[visit{t, reachable}] {
		return false
	}
	seen[visit{t, reachable}] = true
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		return reachable && rules.walk(u.Elem(), true, seen)
	case *types.Slice:
		return reachable && rules.walk(u.Elem(), true, seen)
	case *types.Map:
		return reachable && (rules.walk(u.Key(), true, seen) || rules.walk(u.Elem(), true, seen))
	case *types.Chan:
		return reachable && rules.walk(u.Elem(), true, seen)
	case *types.Array:
		return rules.walk(u.Elem(), reachable, seen)
	case *types.Struct:
		for f := range u.Fields() {
			if rules.walk(f.Type(), reachable && (f.Exported() || f.Embedded()), seen) {
				return true
			}
		}
	}
	return false
}

// checkFlows refuses every place a value whose type carries policy state
// flows into a slot of another type: an interface, a type parameter, or any
// type not identical to its own. The slots are every context in which the Go
// specification asks a value to be assignable to a type, each judged by the
// one helper flow:
//   - assignment (=, op=, and the existing variables of :=), to variables,
//     elements, map entries and dereferences, including tuple assignment from
//     a multi-value call and comma-ok forms;
//   - variable declaration, typed or not, including from a multi-value call;
//   - return, including return f() with several results;
//   - call arguments, including f(g()), variadics and ..., judged against the
//     callee's instantiated signature, a method expression's receiver first;
//   - composite-literal elements and keys, through a type parameter's core
//     type;
//   - channel sends, in a statement or a select case;
//   - range with = and with declared iteration variables, over every range
//     form, iterator functions included;
//   - conversion;
//   - receivers of method calls and method values, judged against the
//     method's generic origin;
//   - the built-ins append, delete and panic; copy, and append with ...,
//     need identical element types, which the type checker holds;
//   - a map index's key;
//   - comparison, in == and != and in a switch case.
//
// A generic instantiation whose type arguments carry policy state is refused
// by checkInstances, whatever the context it is reached from.
func (rules typeRules) checkFlows(fset *token.FileSet, files []*ast.File, info *types.Info) []finding {
	var found []finding
	flow := func(at ast.Node, value, slot types.Type, where string) {
		if value == nil || slot == nil || !rules.carries(value) || types.Identical(value, slot) {
			return
		}
		if b, ok := slot.(*types.Basic); ok && b.Info()&types.IsUntyped != 0 {
			return // an untyped nil or constant takes the value's type, not the reverse
		}
		found = append(found, finding{rulePolicyFlow, fmt.Sprintf("%s: a %s flows into %s of type %s; it may flow only into a slot of its own type",
			fset.Position(at.Pos()), value, where, slot)})
	}
	// values returns the types exprs yield, a single multi-value or comma-ok
	// expression spread into its results.
	values := func(exprs []ast.Expr) []types.Type {
		if len(exprs) == 1 {
			if tuple, ok := info.TypeOf(exprs[0]).(*types.Tuple); ok {
				out := make([]types.Type, tuple.Len())
				for i := range out {
					out[i] = tuple.At(i).Type()
				}
				return out
			}
		}
		out := make([]types.Type, len(exprs))
		for i, e := range exprs {
			out[i] = info.TypeOf(e)
		}
		return out
	}
	// into judges the values exprs yield against slots, pairwise. A count
	// that does not match is a type error the checker has already refused.
	into := func(exprs []ast.Expr, slots []types.Type, where string) {
		vs := values(exprs)
		if len(exprs) == 0 || len(vs) != len(slots) {
			return
		}
		for i := range vs {
			flow(exprs[min(i, len(exprs)-1)], vs[i], slots[i], where)
		}
	}
	for _, file := range files {
		var results []*types.Tuple
		var visit func(ast.Node) bool
		visit = func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.FuncDecl:
				if n.Body == nil {
					return false
				}
				tuple := types.NewTuple()
				if fn, ok := info.Defs[n.Name].(*types.Func); ok {
					tuple = fn.Signature().Results()
				}
				results = append(results, tuple)
				ast.Inspect(n.Body, visit)
				results = results[:len(results)-1]
				return false
			case *ast.FuncLit:
				results = append(results, info.TypeOf(n).(*types.Signature).Results())
				ast.Inspect(n.Body, visit)
				results = results[:len(results)-1]
				return false
			case *ast.ReturnStmt:
				if len(results) > 0 && len(n.Results) > 0 {
					tuple := results[len(results)-1]
					slots := make([]types.Type, tuple.Len())
					for i := range slots {
						slots[i] = tuple.At(i).Type()
					}
					into(n.Results, slots, "a result")
				}
			case *ast.AssignStmt:
				slots := make([]types.Type, len(n.Lhs))
				for i, lhs := range n.Lhs {
					slots[i] = info.TypeOf(lhs)
				}
				into(n.Rhs, slots, "an assignment")
			case *ast.ValueSpec:
				slots := make([]types.Type, len(n.Names))
				for i, name := range n.Names {
					slots[i] = info.TypeOf(name)
				}
				into(n.Values, slots, "a variable")
			case *ast.SendStmt:
				if ch, ok := coreType(info.TypeOf(n.Chan)).(*types.Chan); ok {
					flow(n.Value, info.TypeOf(n.Value), ch.Elem(), "a channel")
				}
			case *ast.RangeStmt:
				yields := rangeValues(info.TypeOf(n.X))
				for i, lhs := range []ast.Expr{n.Key, n.Value} {
					if lhs != nil && i < len(yields) {
						flow(lhs, yields[i], info.TypeOf(lhs), "an iteration variable")
					}
				}
			case *ast.BinaryExpr:
				if n.Op == token.EQL || n.Op == token.NEQ {
					x, y := info.TypeOf(n.X), info.TypeOf(n.Y)
					flow(n.X, x, y, "a comparison")
					flow(n.Y, y, x, "a comparison")
				}
			case *ast.SwitchStmt:
				if n.Tag != nil {
					tag := info.TypeOf(n.Tag)
					for _, clause := range n.Body.List {
						for _, e := range clause.(*ast.CaseClause).List {
							flow(e, info.TypeOf(e), tag, "a comparison")
							flow(n.Tag, tag, info.TypeOf(e), "a comparison")
						}
					}
				}
			case *ast.IndexExpr:
				if m, ok := coreType(info.TypeOf(n.X)).(*types.Map); ok {
					flow(n.Index, info.TypeOf(n.Index), m.Key(), "a map key")
				}
			case *ast.SelectorExpr:
				// A method expression takes its receiver as the call's first
				// argument, which the call rule judges.
				sel := info.Selections[n]
				if sel == nil || sel.Kind() != types.MethodVal {
					break
				}
				fn, ok := sel.Obj().(*types.Func)
				if !ok || fn.Origin().Signature().Recv() == nil {
					break
				}
				slot := fn.Origin().Signature().Recv().Type()
				// The receiver is the value the selection reaches through
				// its embedded fields, addressed or dereferenced as the
				// method needs.
				value := info.TypeOf(n.X)
				for _, index := range sel.Index()[:len(sel.Index())-1] {
					if st, ok := deref(value).Underlying().(*types.Struct); ok {
						value = st.Field(index).Type()
					}
				}
				if !types.Identical(deref(value), deref(slot)) {
					flow(n.X, value, slot, "a receiver")
				}
			case *ast.CompositeLit:
				t := info.TypeOf(n)
				if t == nil {
					break
				}
				for i, elt := range n.Elts {
					key, value := ast.Expr(nil), elt
					if kv, ok := elt.(*ast.KeyValueExpr); ok {
						key, value = kv.Key, kv.Value
					}
					switch u := coreType(t).(type) {
					case *types.Struct:
						if id, ok := key.(*ast.Ident); ok {
							if field, ok := info.Uses[id].(*types.Var); ok {
								flow(value, info.TypeOf(value), field.Type(), "a field")
							}
						} else if key == nil && i < u.NumFields() {
							flow(value, info.TypeOf(value), u.Field(i).Type(), "a field")
						}
					case *types.Slice:
						flow(value, info.TypeOf(value), u.Elem(), "an element")
					case *types.Array:
						flow(value, info.TypeOf(value), u.Elem(), "an element")
					case *types.Map:
						if key != nil {
							flow(key, info.TypeOf(key), u.Key(), "a map key")
						}
						flow(value, info.TypeOf(value), u.Elem(), "a map element")
					}
				}
			case *ast.CallExpr:
				fun := info.Types[n.Fun]
				switch {
				case fun.IsType():
					if len(n.Args) == 1 {
						flow(n.Args[0], info.TypeOf(n.Args[0]), fun.Type, "a conversion")
					}
				case fun.IsBuiltin():
					builtinFlows(n, info, flow)
				default:
					sig, ok := coreType(fun.Type).(*types.Signature)
					if !ok {
						break
					}
					params := sig.Params()
					for i, v := range values(n.Args) {
						var slot types.Type
						switch {
						case sig.Variadic() && i >= params.Len()-1:
							slot = params.At(params.Len() - 1).Type()
							if !n.Ellipsis.IsValid() {
								slot = coreType(slot).(*types.Slice).Elem()
							}
						case i < params.Len():
							slot = params.At(i).Type()
						}
						flow(n.Args[min(i, len(n.Args)-1)], v, slot, "a parameter")
					}
				}
			}
			return true
		}
		ast.Inspect(file, visit)
	}
	return found
}

// builtinFlows judges the built-ins whose arguments the specification asks to
// be assignable to a type: append's elements, delete's key and panic's
// value. copy, and append with ..., ask for identical element types, so no
// value changes type there.
func builtinFlows(n *ast.CallExpr, info *types.Info, flow func(ast.Node, types.Type, types.Type, string)) {
	id, ok := ast.Unparen(n.Fun).(*ast.Ident)
	if !ok || len(n.Args) == 0 {
		return
	}
	first := coreType(info.TypeOf(n.Args[0]))
	switch id.Name {
	case "append":
		sl, ok := first.(*types.Slice)
		if !ok {
			return
		}
		if n.Ellipsis.IsValid() {
			return
		}
		for _, a := range n.Args[1:] {
			flow(a, info.TypeOf(a), sl.Elem(), "an appended element")
		}
	case "delete":
		if m, ok := first.(*types.Map); ok && len(n.Args) == 2 {
			flow(n.Args[1], info.TypeOf(n.Args[1]), m.Key(), "a map key")
		}
	case "panic":
		flow(n.Args[0], info.TypeOf(n.Args[0]), types.Universe.Lookup("any").Type(), "a panic value")
	}
}

// checkInstances refuses every generic instantiation, explicit or inferred,
// of a function, method or type, called or used as a value, whose type
// arguments carry policy state: generic code can zero, copy or decode a
// value of its type parameter.
func (rules typeRules) checkInstances(fset *token.FileSet, info *types.Info) []finding {
	var found []finding
	for id, inst := range info.Instances {
		for t := range inst.TypeArgs.Types() {
			if rules.carries(t) {
				found = append(found, finding{rulePolicyInstance, fmt.Sprintf("%s: instantiates %s with %s, which carries policy state into generic code",
					fset.Position(id.Pos()), id.Name, t)})
				break
			}
		}
	}
	slices.SortFunc(found, func(a, b finding) int { return strings.Compare(a.msg, b.msg) })
	return found
}

// deref returns the element of a pointer type, or t.
func deref(t types.Type) types.Type {
	if p, ok := types.Unalias(t).(*types.Pointer); ok {
		return p.Elem()
	}
	return t
}

// coreType returns t's underlying type or, for a type parameter, the one
// underlying type every type in its type set shares; nil if there is none.
func coreType(t types.Type) types.Type {
	if t == nil {
		return nil
	}
	tp, ok := types.Unalias(t).(*types.TypeParam)
	if !ok {
		return t.Underlying()
	}
	var core types.Type
	add := func(u types.Type) bool {
		if core != nil && !types.Identical(core, u) {
			return false
		}
		core = u
		return true
	}
	var terms func(*types.Interface) bool
	terms = func(iface *types.Interface) bool {
		for embedded := range iface.EmbeddedTypes() {
			switch e := embedded.(type) {
			case *types.Union:
				for term := range e.Terms() {
					if !add(term.Type().Underlying()) {
						return false
					}
				}
			default:
				if inner, ok := e.Underlying().(*types.Interface); ok {
					if !terms(inner) {
						return false
					}
				} else if !add(e.Underlying()) {
					return false
				}
			}
		}
		return true
	}
	if iface, ok := tp.Constraint().Underlying().(*types.Interface); ok && terms(iface) {
		return core
	}
	return nil
}

// rangeValues returns the types a range clause over a value of type t yields,
// in order.
func rangeValues(t types.Type) []types.Type {
	intType := types.Typ[types.Int]
	switch u := coreType(t).(type) {
	case *types.Basic:
		if u.Info()&types.IsString != 0 {
			return []types.Type{intType, types.Universe.Lookup("rune").Type()}
		}
		return []types.Type{t}
	case *types.Slice:
		return []types.Type{intType, u.Elem()}
	case *types.Array:
		return []types.Type{intType, u.Elem()}
	case *types.Pointer:
		if a, ok := u.Elem().Underlying().(*types.Array); ok {
			return []types.Type{intType, a.Elem()}
		}
	case *types.Map:
		return []types.Type{u.Key(), u.Elem()}
	case *types.Chan:
		return []types.Type{u.Elem()}
	case *types.Signature:
		if u.Params().Len() == 1 {
			if yield, ok := coreType(u.Params().At(0).Type()).(*types.Signature); ok {
				out := make([]types.Type, yield.Params().Len())
				for i := range out {
					out[i] = yield.Params().At(i).Type()
				}
				return out
			}
		}
	}
	return nil
}

// checkTyped applies the type-aware rules to one type-checked package.
func (rules typeRules) checkTyped(fset *token.FileSet, files []*ast.File, info *types.Info) []finding {
	var found []finding
	report := func(node ast.Node, rule, format string, args ...any) {
		found = append(found, finding{rule, fset.Position(node.Pos()).String() + ": " + fmt.Sprintf(format, args...)})
	}
	for _, file := range files {
		calls := map[ast.Expr]*ast.CallExpr{}
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.CallExpr:
				calls[ast.Unparen(n.Fun)] = n
			case *ast.AssignStmt:
				for _, lhs := range n.Lhs {
					if star, ok := ast.Unparen(lhs).(*ast.StarExpr); ok {
						if ptr, ok := info.TypeOf(star.X).Underlying().(*types.Pointer); ok && rules.isPolicy(ptr.Elem()) {
							report(lhs, ruleConfigOverwrite, "overwrites a %s, which only transportsec builds", ptr.Elem())
						}
					}
				}
			case *ast.Ident:
				obj := info.Uses[n]
				if v, ok := obj.(*types.Var); ok && v.IsField() {
					if name := rules.fields[v]; name != "" {
						report(n, ruleTLSField, "uses %s, which only transportsec reads or sets", name)
					}
				}
			}
			return true
		})
		ast.Inspect(file, func(node ast.Node) bool {
			var ident *ast.Ident
			var expr ast.Expr
			switch n := node.(type) {
			case *ast.SelectorExpr:
				ident, expr = n.Sel, n
			case *ast.Ident:
				ident, expr = n, n
			default:
				return true
			}
			fn, ok := info.Uses[ident].(*types.Func)
			if !ok || !rules.envFuncs[fn] {
				return true
			}
			call := calls[expr]
			switch {
			case call == nil:
				report(expr, ruleGODEBUGEnv, "uses %s.%s as a value, which could change GODEBUG", fn.Pkg().Path(), fn.Name())
			case fn.Name() == "Clearenv":
				report(expr, ruleGODEBUGEnv, "clears the environment, GODEBUG included")
			default:
				tv := info.Types[call.Args[0]]
				if tv.Value == nil || tv.Value.Kind() != constant.String {
					report(expr, ruleGODEBUGEnv, "calls %s.%s with a variable it may name GODEBUG", fn.Pkg().Path(), fn.Name())
				} else if constant.StringVal(tv.Value) == "GODEBUG" {
					report(expr, ruleGODEBUGEnv, "calls %s.%s on GODEBUG", fn.Pkg().Path(), fn.Name())
				}
			}
			return false
		})
	}
	return found
}

// newInfo returns the type information every rule reads.
func newInfo() *types.Info {
	return &types.Info{
		Uses:       map[*ast.Ident]types.Object{},
		Defs:       map[*ast.Ident]types.Object{},
		Types:      map[ast.Expr]types.TypeAndValue{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
		Instances:  map[*ast.Ident]types.Instance{},
	}
}

// listedPackage is what go list reports of one package.
type listedPackage struct {
	ImportPath string
	Dir        string
	GoFiles    []string
	Export     string
	Standard   bool
	Error      *struct{ Err string }
}

var (
	loadOnce sync.Once
	loaded   struct {
		pkgs    []listedPackage
		fset    *token.FileSet
		imp     types.Importer
		rules   typeRules
		loadErr error
	}
)

// load lists the module's packages and their dependencies with export data,
// once, and builds one importer over it, so every package shares the same
// crypto/tls objects.
func load(t *testing.T, root string) {
	t.Helper()
	loadOnce.Do(func() {
		cmd := exec.Command("go", "list", "-e", "-deps", "-export", "-json=ImportPath,Dir,GoFiles,Export,Standard,Error", "./...")
		cmd.Dir = root
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			loaded.loadErr = fmt.Errorf("go list: %v: %s", err, stderr.String())
			return
		}
		exports := map[string]string{}
		decoder := json.NewDecoder(bytes.NewReader(out))
		for decoder.More() {
			var pkg listedPackage
			if err := decoder.Decode(&pkg); err != nil {
				loaded.loadErr = err
				return
			}
			exports[pkg.ImportPath] = pkg.Export
			loaded.pkgs = append(loaded.pkgs, pkg)
		}
		loaded.fset = token.NewFileSet()
		loaded.imp = importer.ForCompiler(loaded.fset, "gc", func(path string) (io.ReadCloser, error) {
			file := exports[path]
			if file == "" {
				return nil, fmt.Errorf("no export data for %s", path)
			}
			return os.Open(file)
		})
		loaded.rules, loaded.loadErr = newTypeRules(loaded.imp)
	})
	if loaded.loadErr != nil {
		t.Fatal(loaded.loadErr)
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// TestEveryTLSClientTakesThePolicy holds gateway-config/v2's "the gateway
// sets its groups on every connection it makes", and its policy's source,
// over every non-test Go file of the module outside internal/transportsec.
func TestEveryTLSClientTakesThePolicy(t *testing.T) {
	root := moduleRoot(t)
	var found []finding
	files := 0
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if path == root {
				return nil
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" {
				return filepath.SkipDir
			}
			// A nested module is not this module's code.
			if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		files++
		dir := filepath.ToSlash(filepath.Dir(rel))
		for _, f := range checkSyntax(fset, parsed, dir, rel) {
			// The policy's own package sets the policy; it is held to the
			// directive rule alone.
			if dir == helperDir || strings.HasPrefix(dir, helperDir+"/") {
				if f.rule != ruleGODEBUGDirect {
					continue
				}
			}
			found = append(found, f)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 50 {
		t.Fatalf("walked only %d non-test Go files from %s; the module root is wrong", files, root)
	}
	found = append(found, checkGoMod(t, root)...)

	load(t, root)
	typed := 0
	for _, pkg := range loaded.pkgs {
		if pkg.Standard || !(pkg.ImportPath == modulePath || strings.HasPrefix(pkg.ImportPath, modulePath+"/")) {
			continue
		}
		if pkg.ImportPath == modulePath+"/"+helperDir || strings.HasPrefix(pkg.ImportPath, modulePath+"/"+helperDir+"/") {
			continue
		}
		if pkg.Error != nil {
			t.Fatalf("%s: %s", pkg.ImportPath, pkg.Error.Err)
		}
		var parsed []*ast.File
		for _, name := range pkg.GoFiles {
			file, err := parser.ParseFile(loaded.fset, filepath.Join(pkg.Dir, name), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			parsed = append(parsed, file)
		}
		info := newInfo()
		if _, err := (&types.Config{Importer: loaded.imp}).Check(pkg.ImportPath, loaded.fset, parsed, info); err != nil {
			t.Fatalf("type-check %s: %v", pkg.ImportPath, err)
		}
		typed++
		found = append(found, loaded.rules.checkTyped(loaded.fset, parsed, info)...)
		found = append(found, loaded.rules.checkFlows(loaded.fset, parsed, info)...)
		found = append(found, loaded.rules.checkInstances(loaded.fset, info)...)
	}
	if typed < 20 {
		t.Fatalf("type-checked only %d packages", typed)
	}
	if len(found) > 0 {
		for _, f := range found {
			if r, err := filepath.Rel(root, f.msg); err == nil && !strings.HasPrefix(r, "..") {
				f.msg = r
			}
			t.Error(f)
		}
		t.Log(outOfReach)
	}
}

// checkGoMod refuses a godebug line or block in go.mod.
func checkGoMod(t *testing.T, root string) []finding {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	return goModFindings(data)
}

func goModFindings(data []byte) []finding {
	var found []finding
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for line := 1; scanner.Scan(); line++ {
		fields := strings.Fields(scanner.Text())
		if len(fields) > 0 && (fields[0] == "godebug" || strings.HasPrefix(fields[0], "godebug(")) {
			found = append(found, finding{ruleGODEBUGModule, fmt.Sprintf("go.mod:%d: sets godebug defaults", line)})
		}
	}
	return found
}

// TestTheGuardCatchesEveryPhrasing feeds each rule the ways production code
// could build or change TLS outside the policy, including every bypass an
// independent review found, and the ways the gateway legitimately names
// these types.
func TestTheGuardCatchesEveryPhrasing(t *testing.T) {
	load(t, moduleRoot(t))
	const probeDir = "internal/probe"
	for _, tc := range []struct {
		name string
		src  string
		dir  string // the package's module-relative directory; probeDir if empty
		want string // the rule that must fire; empty for none at all
	}{
		// The type-aware rules: the review's bypasses through the policy's
		// fields, the configuration and the environment.
		{"copy into the groups", `import "crypto/tls"; func f(c *tls.Config) { copy(c.CurvePreferences, []tls.CurveID{tls.CurveP521}) }`, "", ruleTLSField},
		{"slices.Delete on the groups", `import ("crypto/tls"; "slices"); func f(c *tls.Config) { c2 := slices.Delete(c.CurvePreferences, 0, 1); _ = c2 }`, "", ruleTLSField},
		{"decrementing the minimum", `import "crypto/tls"; func f(c *tls.Config) { c.MinVersion-- }`, "", ruleTLSField},
		{"incrementing the maximum", `import "crypto/tls"; func f(c *tls.Config) { c.MaxVersion++ }`, "", ruleTLSField},
		{"a pointer to the minimum", `import "crypto/tls"; func f(c *tls.Config) { p := &c.MinVersion; *p = 0x0301 }`, "", ruleTLSField},
		{"a pointer to the groups", `import "crypto/tls"; func f(c *tls.Config) { p := &c.CurvePreferences; *p = nil }`, "", ruleTLSField},
		{"cipher suites", `import "crypto/tls"; func f(c *tls.Config) { c.CipherSuites = []uint16{0x009c} }`, "", ruleTLSField},
		{"reading the groups", `import "crypto/tls"; func f(c *tls.Config) int { return len(c.CurvePreferences) }`, "", ruleTLSField},
		{"a promoted field", `import "crypto/tls"; type w struct{ *tls.Config }; func f(x w) { x.MinVersion = 0 }`, "", ruleTLSField},
		{"a transport's TLS configuration", `import "net/http"; func f(c *http.Client) { _ = c.Transport.(interface{}) }`, "", ruleTLSField},
		{"overwriting a configuration", `import "crypto/tls"; func f(c, d *tls.Config) { *c = *d }`, "", ruleConfigOverwrite},
		{"overwriting a client", `import "net/http"; func f(c, d *http.Client) { *c = *d }`, "internal/provider", ruleConfigOverwrite},
		{"overwriting a transport", `import "net/http"; func f(c, d *http.Transport) { *c = *d }`, "internal/provider", ruleConfigOverwrite},

		// Policy values escaping into interface or generic code: the
		// review's reproductions, then the other slots the rule covers.
		{"json.Unmarshal into a configuration", `import ("crypto/tls"; "encoding/json"); func f(c *tls.Config, d []byte) { json.Unmarshal(d, c) }`, "", rulePolicyFlow},
		{"a configuration held in an any", `import ("crypto/tls"; "encoding/json"); func f(c *tls.Config, d []byte) { var a any = c; json.Unmarshal(d, a) }`, "", rulePolicyFlow},
		{"yaml.Unmarshal into an any holding the configuration", `import ("crypto/tls"; "gopkg.in/yaml.v3"); func f(c *tls.Config, d []byte) { var a any; a = c; yaml.Unmarshal(d, a) }`, "internal/config", rulePolicyFlow},
		{"a generic zero of a configuration", `import "crypto/tls"; func zero[T any](p *T) { var z T; *p = z }; func f(c *tls.Config) { zero(c) }`, "", rulePolicyInstance},
		{"a generic zero of a client", `import "net/http"; func zero[T any](p *T) { var z T; *p = z }; func f(c *http.Client) { zero(c) }`, "internal/provider", rulePolicyInstance},
		{"an explicitly instantiated generic zero", `import "crypto/tls"; func zero[T any](p *T) { var z T; *p = z }; func f(c *tls.Config) { zero[tls.Config](c) }`, "", rulePolicyInstance},
		{"a generic copy", `import "crypto/tls"; func cp[T any](d, s *T) { *d = *s }; func f(c, e *tls.Config) { cp(c, e) }`, "", rulePolicyInstance},
		{"a generic method", `import "crypto/tls"; type box[T any] struct{}; func (box[T]) put(p *T) {}; func f(c *tls.Config) { box[tls.Config]{}.put(c) }`, "", rulePolicyInstance},
		{"json.Unmarshal into a client", `import ("encoding/json"; "net/http"); func f(c *http.Client) { json.Unmarshal([]byte("{\"Transport\":null}"), c) }`, "internal/provider", rulePolicyFlow},
		{"the address of a configuration", `import ("crypto/tls"; "encoding/json"); func f(c *tls.Config, d []byte) { json.Unmarshal(d, &c) }`, "", rulePolicyFlow},
		{"a struct reached unexported by value, then through an exported pointer", `import ("crypto/tls"; "encoding/json"); type in struct{ C *tls.Config }; type out struct{ a in; B *in }; func f(o *out, d []byte) { json.Unmarshal(d, o) }`, "", rulePolicyFlow},
		{"a struct reached in an unexported array, then through an exported map", `import "crypto/tls"; type in struct{ C *tls.Config }; type out struct{ a [1]in; M map[string]*in }; func f(o out) any { return o }`, "", rulePolicyFlow},
		{"the same, into generic code", `import "crypto/tls"; type in struct{ C *tls.Config }; type out struct{ a [1]in; M map[string]*in }; func zero[T any](p *T) { var z T; *p = z }; func f(o *out) { zero(o) }`, "", rulePolicyInstance},
		{"an embedded field of an unexported type", `import "crypto/tls"; type in struct{ C *tls.Config }; type out struct{ in }; func f(o *out) any { return o }`, "", rulePolicyFlow},
		{"a struct that exports a configuration", `import ("crypto/tls"; "encoding/json"); type o struct{ TLS *tls.Config }; func f(v *o, d []byte) { json.Unmarshal(d, v) }`, "", rulePolicyFlow},
		{"a conversion to any", `import "crypto/tls"; func f(c *tls.Config) any { return any(c) }`, "", rulePolicyFlow},
		{"a return as any", `import "crypto/tls"; func f(c *tls.Config) any { return c }`, "", rulePolicyFlow},
		{"a slice element", `import "crypto/tls"; func f(c *tls.Config) []any { return []any{c} }`, "", rulePolicyFlow},
		{"a map element", `import "crypto/tls"; func f(c *tls.Config) map[string]any { return map[string]any{"c": c} }`, "", rulePolicyFlow},
		{"a struct field of interface type", `import "crypto/tls"; type h struct{ v any }; func f(c *tls.Config) h { return h{v: c} }`, "", rulePolicyFlow},
		{"a channel send", `import "crypto/tls"; func f(c *tls.Config, ch chan any) { ch <- c }`, "", rulePolicyFlow},
		{"an append", `import "crypto/tls"; func f(c *tls.Config) []any { return append([]any{}, c) }`, "", rulePolicyFlow},
		{"a variadic any", `import ("crypto/tls"; "fmt"); func f(c *tls.Config) { fmt.Println(c) }`, "", rulePolicyFlow},
		{"a closure's result", `import "crypto/tls"; func f(c *tls.Config) { g := func() any { return c }; _ = g }`, "", rulePolicyFlow},

		// The round-four reproductions: each bypassed the rule as it then
		// stood.
		{"range assigning to an any", `import "crypto/tls"; func f(cs []*tls.Config) { var a any; for _, a = range cs {}; _ = a }`, "", rulePolicyFlow},
		{"tuple assignment from a call", `import "crypto/tls"; func pair(c *tls.Config) (*tls.Config, error) { return c, nil }; func f(c *tls.Config) { var a any; var e error; a, e = pair(c); _, _ = a, e }`, "", rulePolicyFlow},
		{"a typed declaration from a call", `import "crypto/tls"; func pair(c *tls.Config) (*tls.Config, error) { return c, nil }; func f(c *tls.Config) { var a, e any = pair(c); _, _ = a, e }`, "", rulePolicyFlow},
		{"returning a call's results", `import "crypto/tls"; func pair(c *tls.Config) (*tls.Config, error) { return c, nil }; func f(c *tls.Config) (any, error) { return pair(c) }`, "", rulePolicyFlow},
		{"an inferred generic as a function value", `import "crypto/tls"; func zero[T any](p *T) { var z T; *p = z }; func f(c *tls.Config) { var g func(*tls.Config) = zero; g(c) }`, "", rulePolicyInstance},
		{"a generic passed to a generic", `import "crypto/tls"; func zero[T any](p *T) { var z T; *p = z }; func apply[T any](g func(*T), p *T) { g(p) }; func f(c *tls.Config) { apply(zero, c) }`, "", rulePolicyInstance},
		{"a generic passed to a generic, with a client", `import "net/http"; func zero[T any](p *T) { var z T; *p = z }; func apply[T any](g func(*T), p *T) { g(p) }; func f(c *http.Client) { apply(zero, c) }`, "internal/provider", rulePolicyInstance},

		// One case per assignability context the rule holds.
		{"assignment to a slice element", `import "crypto/tls"; func f(c *tls.Config, s []any) { s[0] = c }`, "", rulePolicyFlow},
		{"assignment to a map entry", `import "crypto/tls"; func f(c *tls.Config, m map[string]any) { m["c"] = c }`, "", rulePolicyFlow},
		{"assignment through a pointer", `import "crypto/tls"; func f(c *tls.Config, p *any) { *p = c }`, "", rulePolicyFlow},
		{"a short declaration redeclaring an any", `import "crypto/tls"; func pair(c *tls.Config) (*tls.Config, error) { return c, nil }; func f(c *tls.Config) { var a any; a, e := pair(c); _, _ = a, e }`, "", rulePolicyFlow},
		{"a comma-ok map read into an any", `import "crypto/tls"; func f(m map[string]*tls.Config) { var a any; var ok bool; a, ok = m["c"]; _, _ = a, ok }`, "", rulePolicyFlow},
		{"a comma-ok receive into an any", `import "crypto/tls"; func f(ch chan *tls.Config) { var a any; var ok bool; a, ok = <-ch; _, _ = a, ok }`, "", rulePolicyFlow},
		{"a package-level declaration", `import "crypto/tls"; func g() *tls.Config { return nil }; var a any = g()`, "", rulePolicyFlow},
		{"a call's results as arguments", `import "crypto/tls"; func pair(c *tls.Config) (*tls.Config, error) { return c, nil }; func h(any, error) {}; func f(c *tls.Config) { h(pair(c)) }`, "", rulePolicyFlow},
		{"a call's results as variadic arguments", `import "crypto/tls"; func pair(c *tls.Config) (*tls.Config, error) { return c, nil }; func h(...any) {}; func f(c *tls.Config) { h(pair(c)) }`, "", rulePolicyFlow},
		{"a method expression's argument", `import "crypto/tls"; type s struct{}; func (s) m(any) {}; func f(c *tls.Config) { s.m(s{}, c) }`, "", rulePolicyFlow},
		{"a function value's argument", `import "crypto/tls"; func f(c *tls.Config, g func(any)) { g(c) }`, "", rulePolicyFlow},
		{"an interface method's argument", `import "crypto/tls"; func f(c *tls.Config, w interface{ put(any) }) { w.put(c) }`, "", rulePolicyFlow},
		{"a deferred call", `import "crypto/tls"; func h(any) {}; func f(c *tls.Config) { defer h(c) }`, "", rulePolicyFlow},
		{"a goroutine's argument", `import "crypto/tls"; func h(any) {}; func f(c *tls.Config) { go h(c) }`, "", rulePolicyFlow},
		{"a positional struct field", `import "crypto/tls"; type h struct{ v any }; func f(c *tls.Config) h { return h{c} }`, "", rulePolicyFlow},
		{"an array element", `import "crypto/tls"; func f(c *tls.Config) [1]any { return [1]any{c} }`, "", rulePolicyFlow},
		{"a map key in a literal", `import "crypto/tls"; func f(c *tls.Config) map[any]int { return map[any]int{c: 1} }`, "", rulePolicyFlow},
		{"an elided element", `import "crypto/tls"; type h struct{ v any }; func f(c *tls.Config) []h { return []h{{v: c}} }`, "", rulePolicyFlow},
		{"a literal of a type parameter", `import "crypto/tls"; func f[S ~[]any](c *tls.Config) S { return S{c} }`, "", rulePolicyFlow},
		{"a send in a select", `import "crypto/tls"; func f(c *tls.Config, ch chan any) { select { case ch <- c: } }`, "", rulePolicyFlow},
		{"a send on a type parameter's channel", `import "crypto/tls"; func f[C ~chan any](c *tls.Config, ch C) { ch <- c }`, "", rulePolicyFlow},
		{"range assigning a map key to an any", `import "crypto/tls"; func f(m map[*tls.Config]int) { var a any; for a = range m {}; _ = a }`, "", rulePolicyFlow},
		{"range over a channel into an any", `import "crypto/tls"; func f(ch chan *tls.Config) { var a any; for a = range ch {}; _ = a }`, "", rulePolicyFlow},
		{"range over an iterator into an any", `import "crypto/tls"; func f(seq func(func(*tls.Config) bool)) { var a any; for a = range seq {}; _ = a }`, "", rulePolicyFlow},
		{"a conversion to a type parameter", `import "crypto/tls"; func f[T ~*tls.Config](c *tls.Config) T { return T(c) }`, "", rulePolicyFlow},
		{"a conversion to a named pointer", `import "crypto/tls"; type p *tls.Config; func f(c *tls.Config) p { return p(c) }`, "", rulePolicyFlow},
		{"a receiver of a generic method", `import "crypto/tls"; type box[T any] struct{ V T }; func (box[T]) m() {}; func f(c *tls.Config) { box[*tls.Config]{V: c}.m() }`, "", rulePolicyInstance},
		{"a method value of a generic type", `import "crypto/tls"; type box[T any] struct{ V T }; func (box[T]) m() {}; func f(c *tls.Config) { g := box[*tls.Config]{V: c}.m; g() }`, "", rulePolicyInstance},
		{"a generic type as a type argument", `import ("crypto/tls"; "sync/atomic"); var p atomic.Pointer[tls.Config]`, "", rulePolicyInstance},
		{"a generic library function", `import ("crypto/tls"; "slices"); func f(cs []*tls.Config) []*tls.Config { return slices.Clone(cs) }`, "", rulePolicyInstance},
		{"an append of a spread slice", `import "crypto/tls"; type l []any; func f(cs l, c *tls.Config) l { return append(cs, []any{c}...) }`, "", rulePolicyFlow},
		{"a delete keyed by a configuration", `import "crypto/tls"; func f(c *tls.Config, m map[any]int) { delete(m, c) }`, "", rulePolicyFlow},
		{"a panic with a configuration", `import "crypto/tls"; func f(c *tls.Config) { panic(c) }`, "", rulePolicyFlow},
		{"a map index keyed by a configuration", `import "crypto/tls"; func f(c *tls.Config, m map[any]int) int { return m[c] }`, "", rulePolicyFlow},
		{"a comparison with an any", `import "crypto/tls"; func f(c *tls.Config, a any) bool { return c == a }`, "", rulePolicyFlow},
		{"a comparison of an any with a configuration", `import "crypto/tls"; func f(c *tls.Config, a any) bool { return a != c }`, "", rulePolicyFlow},
		{"a typed declaration of the blank identifier", `import "crypto/tls"; func f(c *tls.Config) { var _ any = c }`, "", rulePolicyFlow},
		{"a switch case comparing with an any", `import "crypto/tls"; func f(c *tls.Config, a any) { switch a { case c: } }`, "", rulePolicyFlow},
		{"a switch tag compared with an any", `import "crypto/tls"; func f(c *tls.Config, a any) { switch c { case a: } }`, "", rulePolicyFlow},
		{"os.Setenv on GODEBUG", `import "os"; func f() { os.Setenv("GODEBUG", "tlsmlkem=0") }`, "", ruleGODEBUGEnv},
		{"os.Setenv on a constant naming GODEBUG", `import "os"; const k = "GODE" + "BUG"; func f() { os.Setenv(k, "tlsmlkem=0") }`, "", ruleGODEBUGEnv},
		{"os.Setenv on a variable", `import "os"; func f(k string) { os.Setenv(k, "tlsmlkem=0") }`, "", ruleGODEBUGEnv},
		{"os.Unsetenv on GODEBUG", `import "os"; func f() { os.Unsetenv("GODEBUG") }`, "", ruleGODEBUGEnv},
		{"os.Setenv as a value", `import "os"; var set = os.Setenv`, "", ruleGODEBUGEnv},
		{"syscall.Setenv on GODEBUG", `import "syscall"; func f() { syscall.Setenv("GODEBUG", "x509sha1=1") }`, "", ruleGODEBUGEnv},
		{"os.Clearenv", `import "os"; func f() { os.Clearenv() }`, "", ruleGODEBUGEnv},
		{"a //go:debug line", "//go:debug tlsmlkem=0\n\n", "", ruleGODEBUGDirect},

		// The closed import set: the review's bypasses through other
		// network-capable packages.
		{"net/smtp.SendMail", `import "net/smtp"; func f() { smtp.SendMail("x:25", nil, "", nil, nil) }`, "", ruleImport},
		{"httputil.NewSingleHostReverseProxy", `import ("net/http/httputil"; "net/url"); var p = httputil.NewSingleHostReverseProxy(&url.URL{})`, "internal/provider", ruleImport},
		{"websocket.DefaultDialer", `import "github.com/gorilla/websocket"; var d = websocket.DefaultDialer`, "", ruleImport},
		{"a websocket.Dialer literal", `import "github.com/gorilla/websocket"; var d = websocket.Dialer{TLSClientConfig: nil}`, "", ruleImport},
		{"an http2.Transport literal", `import "golang.org/x/net/http2"; var t = &http2.Transport{}`, "", ruleImport},
		{"paho's own dial", `import mqtt "github.com/eclipse/paho.mqtt.golang"; var c = mqtt.NewClient(mqtt.NewClientOptions())`, "internal/provider", ruleImport},
		{"a plain net dial", `import "net"; func f() { net.Dial("tcp", "x:443") }`, "", ruleImport},
		{"cgo", `import "C"`, "", ruleImport},
		{"a dot import of tls", `import . "crypto/tls"; var c = &Config{}`, "internal/broker", ruleImport},
		{"a dot import of http", `import . "net/http"; var c = DefaultClient`, "internal/provider", ruleImport},

		// Reflection: the review's zero http.Client through reflect.New.
		{"reflect.New of a client", `import ("net/http"; "reflect"); var c = reflect.New(reflect.TypeFor[http.Client]()).Interface().(*http.Client)`, "internal/provider", ruleReflect},
		{"unsafe", `import "unsafe"; var _ = unsafe.Sizeof(0)`, "", ruleReflect},

		// A TLS server, called or as a value.
		{"a ServeTLS method value", `import "net/http"; func f(s *http.Server) { serve := s.ServeTLS; _ = serve }`, "internal/site", ruleTLSServer},
		{"a TLS server method", `func f(s interface{ ListenAndServeTLS(string, string) error }) { s.ListenAndServeTLS("", "") }`, "", ruleTLSServer},

		// The names: building TLS or a client outside the policy.
		{"a tls.Config literal", `import "crypto/tls"; var c = &tls.Config{}`, "internal/broker", ruleTLSName},
		{"a renamed tls import", `import ctls "crypto/tls"; var c = ctls.Config{}`, "internal/broker", ruleTLSName},
		{"new(tls.Config)", `import "crypto/tls"; var c = new(tls.Config)`, "internal/broker", ruleTLSName},
		{"a tls.Config value", `import "crypto/tls"; var c tls.Config`, "internal/broker", ruleTLSName},
		{"a TLS dial", `import "crypto/tls"; func f() { tls.Dial("tcp", "x:1", nil) }`, "internal/broker", ruleTLSName},
		{"a TLS client over a conn", `import "crypto/tls"; func f() { tls.Client(nil, nil) }`, "internal/broker", ruleTLSName},
		{"a group constant", `import "crypto/tls"; var g = tls.CurveP521`, "internal/broker", ruleTLSName},
		{"http.DefaultClient", `import "net/http"; var c = http.DefaultClient`, "internal/provider", ruleHTTPName},
		{"http.DefaultTransport", `import "net/http"; var c = http.DefaultTransport`, "internal/provider", ruleHTTPName},
		{"http.Get", `import "net/http"; func f() { http.Get("https://x") }`, "internal/provider", ruleHTTPName},
		{"http.Post", `import "net/http"; func f() { http.Post("https://x", "", nil) }`, "internal/provider", ruleHTTPName},
		{"http.PostForm", `import "net/http"; func f() { http.PostForm("https://x", nil) }`, "internal/provider", ruleHTTPName},
		{"http.Head", `import "net/http"; func f() { http.Head("https://x") }`, "internal/provider", ruleHTTPName},
		{"an http.Client literal", `import "net/http"; var c = &http.Client{}`, "internal/provider", ruleHTTPName},
		{"new(http.Client)", `import "net/http"; var c = new(http.Client)`, "internal/provider", ruleHTTPName},
		{"an http.Client value", `import "net/http"; var c http.Client`, "internal/provider", ruleHTTPName},
		{"an http.Transport literal", `import "net/http"; var c = &http.Transport{}`, "internal/provider", ruleHTTPName},
		{"an *http.Transport field", `import "net/http"; type s struct{ t *http.Transport }`, "internal/provider", ruleHTTPName},
		{"assigning a transport on any type", `func f(c *struct{ Transport any }) { c.Transport = nil }`, "", rulePolicyAssign},
		{"lowering a version on any type", `func f(c *struct{ MinVersion uint16 }) { c.MinVersion-- }`, "", rulePolicyAssign},
		{"assigning cipher suites on any type", `func f(c *struct{ CipherSuites []uint16 }) { c.CipherSuites = nil }`, "", rulePolicyAssign},
		{"the probe kit", `import _ "` + kitImport + `"`, "", ruleKit},
		{"the in-process broker kit", `import _ "` + mochiKit + `"`, "internal/broker", ruleKit},

		// What the gateway legitimately does.
		{"a *tls.Config parameter", `import "crypto/tls"; func f(c *tls.Config) {}`, "internal/broker", ""},
		{"a variadic of the configuration's own type", `import "crypto/tls"; func g(...*tls.Config) {}; func f(c *tls.Config, cs []*tls.Config) { g(c, c); g(cs...); _ = append(cs, cs...) }`, "internal/broker", ""},
		{"comparing a client with nil", `import "net/http"; func f(c *http.Client) bool { return c != nil && c == c }`, "internal/provider", ""},
		{"a copy between slices of configurations", `import "crypto/tls"; type l []*tls.Config; func f(d l, s []*tls.Config) { copy(d, s) }`, "internal/broker", ""},
		{"a range over configurations", `import "crypto/tls"; func g(*tls.Config) {}; func f(cs []*tls.Config) { for _, c := range cs { g(c) }; var c *tls.Config; for _, c = range cs {}; _ = c }`, "internal/broker", ""},
		{"a configuration's own method", `import "crypto/tls"; type w struct{ *tls.Config }; func f(c *tls.Config, x w) (*tls.Config, *tls.Config) { return c.Clone(), x.Clone() }`, "internal/broker", ""},
		{"a client's method through a struct", `import "net/http"; type p struct{ c *http.Client }; func (v *p) do(r *http.Request) { v.c.Do(r) }; func f(v p, r *http.Request) { v.do(r) }`, "internal/provider", ""},
		{"tuples of a client's own types", `import "net/http"; func pair(c *http.Client) (*http.Client, error) { return c, nil }; func f(c *http.Client) (*http.Client, error) { d, err := pair(c); if err != nil { return nil, err }; return pair(d) }`, "internal/provider", ""},
		{"a configuration into its own slots", `import "crypto/tls"; type o struct{ TLS *tls.Config }; func g(*tls.Config) {}; func f(c *tls.Config) (o, []*tls.Config, *tls.Config) { g(c); var d *tls.Config = c; return o{TLS: d}, append([]*tls.Config{}, c), c }`, "internal/broker", ""},
		{"a type that holds a client unexported, as an interface", `import "net/http"; type p struct{ client *http.Client }; func f(c *http.Client) any { return &p{client: c} }`, "internal/provider", ""},
		{"passing a configuration on", `import "crypto/tls"; type o struct{ TLS *tls.Config }; func f(c *tls.Config) o { return o{TLS: c} }`, "internal/broker", ""},
		{"a *http.Client field", `import "net/http"; type s struct{ c *http.Client }`, "internal/provider", ""},
		{"a request through a given client", `import "net/http"; func f(c *http.Client) { r, _ := http.NewRequest(http.MethodGet, "https://x", nil); c.Do(r) }`, "internal/provider", ""},
		{"a server on plain HTTP", `import "net/http"; var s = &http.Server{Addr: ":1"}`, "internal/site", ""},
		{"a copy of a given client with its redirects set", `import "net/http"; func f(c *http.Client) { d := *c; d.CheckRedirect = nil; _ = d }`, "internal/provider", ""},
		{"a local variable named tls", `func f() { tls := struct{ Config int }{}; _ = tls.Config }`, "", ""},
		{"setting another variable", `import "os"; func f() { os.Setenv("TZ", "UTC") }`, "", ""},
		{"a reviewed module", `import "gopkg.in/yaml.v3"; var _ = yaml.Marshal`, "internal/config", ""},
		{"the module's own package", `import _ "` + modulePath + `/internal/config"`, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := tc.dir
			if dir == "" {
				dir = probeDir
			}
			src := "package probe; " + tc.src
			if strings.HasPrefix(tc.src, "//go:debug") {
				src = tc.src + "package probe"
			}
			file, err := parser.ParseFile(loaded.fset, dir+"/probe.go", src, parser.ParseComments)
			if err != nil {
				t.Fatal(err)
			}
			found := checkSyntax(loaded.fset, file, dir, dir+"/probe.go")
			// Packages outside this module's dependencies have no export
			// data; their cases are judged on the syntactic rules alone.
			info := newInfo()
			if _, err := (&types.Config{Importer: loaded.imp, Error: func(error) {}}).Check("example.com/probe", loaded.fset, []*ast.File{file}, info); err == nil {
				found = append(found, loaded.rules.checkTyped(loaded.fset, []*ast.File{file}, info)...)
				found = append(found, loaded.rules.checkFlows(loaded.fset, []*ast.File{file}, info)...)
				found = append(found, loaded.rules.checkInstances(loaded.fset, info)...)
			} else if !strings.Contains(err.Error(), "no export data") && !strings.Contains(err.Error(), "could not import") {
				t.Fatalf("type-check: %v", err)
			}
			if tc.want == "" {
				if len(found) != 0 {
					t.Fatalf("the guard refused it: %v", found)
				}
				return
			}
			if !slices.ContainsFunc(found, func(f finding) bool { return f.rule == tc.want }) {
				t.Fatalf("rule %s did not fire; found %v", tc.want, found)
			}
		})
	}
	if got := goModFindings([]byte("module m\n\ngo 1.26.0\n\ngodebug tlsmlkem=0\n")); len(got) != 1 {
		t.Errorf("a godebug line in go.mod: %v", got)
	}
	if got := goModFindings([]byte("module m\n\ngodebug (\n\tx509sha1=1\n)\n")); len(got) != 1 {
		t.Errorf("a godebug block in go.mod: %v", got)
	}
}
