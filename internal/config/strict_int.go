// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// strictInt and strictInt64 are the only integer types a file-config struct
// may use. gateway-config/v2 types every such key as an integer, and yaml.v3
// would otherwise truncate a float (1.5, 30.0, 1e1) or accept a quoted string
// into a Go int, and reads 010 as octal 8, 0x10 as 16 and 1_0 as 10. A value
// is accepted only when it is an unquoted YAML scalar written as a decimal
// integer (an optional sign, then 0 or digits without a leading zero) that
// resolves to !!int and fits the Go type.
type (
	strictInt   int
	strictInt64 int64
)

// notIntegerError reports the position of a refused value; Load names the key.
type notIntegerError struct {
	line, column int
	tag          string
	err          error
}

func (e *notIntegerError) Error() string {
	if e.err != nil {
		return fmt.Sprintf("must be an integer: %v", e.err)
	}
	// The value is never repeated: an alias can place any string here, a
	// credential-bearing broker_url included.
	return fmt.Sprintf("must be an integer written in decimal, got a %s value", e.tag)
}

// decimalInteger is the only spelling an integer key admits.
var decimalInteger = regexp.MustCompile(`^[+-]?(0|[1-9][0-9]*)$`)

func (e *notIntegerError) Unwrap() error { return e.err }

func decodeStrictInt(node *yaml.Node, out any) error {
	if node.Kind != yaml.ScalarNode {
		return &notIntegerError{line: node.Line, column: node.Column, tag: node.ShortTag()}
	}
	// A quoted or block scalar is a string, whatever it holds or is tagged.
	quoted := node.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0
	if quoted || node.ShortTag() != "!!int" || !decimalInteger.MatchString(node.Value) {
		return &notIntegerError{line: node.Line, column: node.Column, tag: node.ShortTag()}
	}
	if err := node.Decode(out); err != nil {
		return &notIntegerError{line: node.Line, column: node.Column, tag: node.ShortTag(), err: err}
	}
	return nil
}

func (v *strictInt) UnmarshalYAML(node *yaml.Node) error {
	var n int
	if err := decodeStrictInt(node, &n); err != nil {
		return err
	}
	*v = strictInt(n)
	return nil
}

func (v *strictInt64) UnmarshalYAML(node *yaml.Node) error {
	var n int64
	if err := decodeStrictInt(node, &n); err != nil {
		return err
	}
	*v = strictInt64(n)
	return nil
}

// nameStrictIntKey turns a notIntegerError into one naming the key's YAML
// path; any other error is returned unchanged.
func nameStrictIntKey(data []byte, err error) error {
	var bad *notIntegerError
	if !errors.As(err, &bad) {
		return err
	}
	var doc yaml.Node
	if yaml.Unmarshal(data, &doc) == nil {
		// The path is shown only when every key on it is a plain key name;
		// otherwise the line is, since a key is text the file supplies.
		if path, ok := yamlPathAt(&doc, nil, bad.line, bad.column); ok && plainKeyPath(path) {
			return fmt.Errorf("%s %w", strings.Join(path, "."), bad)
		}
	}
	return fmt.Errorf("line %d: %w", bad.line, bad)
}

func yamlPathAt(n *yaml.Node, path []string, line, column int) ([]string, bool) {
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			if p, ok := yamlPathAt(c, path, line, column); ok {
				return p, true
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			child := append(append([]string(nil), path...), n.Content[i].Value)
			// A value at the refused node's position is that node: a
			// mapping starts where its first key does, and keys are never
			// refused.
			if v := n.Content[i+1]; v.Line == line && v.Column == column {
				return child, true
			}
			if p, ok := yamlPathAt(n.Content[i+1], child, line, column); ok {
				return p, true
			}
		}
	}
	return nil, false
}

var plainKey = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func plainKeyPath(path []string) bool {
	for _, key := range path {
		if !plainKey.MatchString(key) {
			return false
		}
	}
	return true
}
