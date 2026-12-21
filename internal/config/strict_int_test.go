// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type intKey struct {
	path []string
	kind reflect.Kind
}

func isIntegerKind(k reflect.Kind) bool {
	return k >= reflect.Int && k <= reflect.Uintptr
}

// collectIntegerKeys walks the file-config structs by reflection and returns
// every strict integer field with its YAML path. An integer-kind field of any
// other type, or a collection the walk cannot cover, is reported through bad.
func collectIntegerKeys(t reflect.Type, prefix []string, keys *[]intKey, bad *[]string) {
	for f := range t.Fields() {
		// yaml.v3 skips an unexported field unless it is embedded.
		if !f.IsExported() && !f.Anonymous {
			continue
		}
		tag, opts, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if tag == "-" {
			continue
		}
		if opts == "inline" || strings.HasPrefix(opts, "inline,") || strings.Contains(opts, ",inline") {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() != reflect.Struct {
				*bad = append(*bad, f.Name+" is an inline "+f.Type.String()+", which the guard does not cover")
				continue
			}
			collectIntegerKeys(ft, prefix, keys, bad)
			continue
		}
		if tag == "" {
			// yaml.v3 names an untagged field by its lowercased name.
			tag = strings.ToLower(f.Name)
		}
		path := append(append([]string(nil), prefix...), tag)
		name := strings.Join(path, ".")
		ft := f.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		switch {
		case ft == reflect.TypeFor[strictInt]() || ft == reflect.TypeFor[strictInt64]():
			*keys = append(*keys, intKey{path, ft.Kind()})
		case isIntegerKind(ft.Kind()):
			*bad = append(*bad, name+" is "+f.Type.String())
		case ft.Kind() == reflect.Struct:
			collectIntegerKeys(ft, path, keys, bad)
		case ft.Kind() == reflect.Slice || ft.Kind() == reflect.Array || ft.Kind() == reflect.Map:
			k := ft.Elem().Kind()
			if k == reflect.Struct {
				// A collection of structs holds no integer key when its element
				// holds none, however deep: a map of string-only entries, such
				// as gateway.auth.devices, needs no strict type.
				var inner []intKey
				var innerBad []string
				collectIntegerKeys(ft.Elem(), path, &inner, &innerBad)
				if len(inner) == 0 && len(innerBad) == 0 {
					continue
				}
			}
			if isIntegerKind(k) || k == reflect.Struct || k == reflect.Pointer {
				*bad = append(*bad, name+" is "+f.Type.String()+", a collection the guard does not cover")
			}
		}
	}
}

func fileConfigIntegerKeys(t *testing.T) []intKey {
	t.Helper()
	var keys []intKey
	var bad []string
	collectIntegerKeys(reflect.TypeFor[fileConfig](), nil, &keys, &bad)
	if len(bad) > 0 {
		t.Fatalf("every integer field of the file config must be strictInt or strictInt64: %v", bad)
	}
	if len(keys) == 0 {
		t.Fatal("no integer keys found")
	}
	return keys
}

func yamlAt(path []string, value string) string {
	var b strings.Builder
	for i, p := range path {
		b.WriteString(strings.Repeat("  ", i))
		b.WriteString(p)
		b.WriteString(":")
		if i == len(path)-1 {
			b.WriteString(" ")
			b.WriteString(value)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// TestFileConfigIntegerFieldsUseTheStrictType is the guard: it fails when an
// integer-kind field is added to a file-config struct without the strict type.
func TestFileConfigIntegerFieldsUseTheStrictType(t *testing.T) {
	fileConfigIntegerKeys(t)
}

func TestNonIntegerValuesAreRefusedForEveryIntegerKey(t *testing.T) {
	for _, k := range fileConfigIntegerKeys(t) {
		name := strings.Join(k.path, ".")
		// Floats, strings, and integer spellings yaml.v3 reads other than as
		// written in decimal: 010 would be octal 8, 0x10 16, 1_0 10.
		for _, v := range []string{"1.5", "30.0", "1e1", `"30"`, `!!int "5"`, "010", "08", "0x10", "0o17", "0b101", "1_0", "true", "[1]", "{a: 1}"} {
			t.Run(name+"="+v, func(t *testing.T) {
				file := filepath.Join(t.TempDir(), "gateway.yaml")
				doc := yamlAt(k.path, v)
				if k.path[0] == "evidence" {
					// A disabled courier's keys are not judged; an enabled
					// one's are (gateway-config/v3).
					doc = strings.Replace(doc, "evidence:\n", "evidence:\n  enabled: true\n", 1)
				}
				if err := os.WriteFile(file, []byte(doc), 0o600); err != nil {
					t.Fatal(err)
				}
				_, err := Load(file)
				if err == nil || !strings.Contains(err.Error(), name+" must be an integer") {
					t.Fatalf("Load error = %v, want one naming %s as a non-integer", err, name)
				}
			})
		}
		t.Run(name+"=7", func(t *testing.T) {
			var raw fileConfig
			if err := yaml.Unmarshal([]byte(yamlAt(k.path, "7")), &raw); err != nil {
				t.Fatalf("a valid integer was refused: %v", err)
			}
			rv := reflect.ValueOf(raw)
			for _, p := range k.path {
				for rv.Kind() == reflect.Pointer {
					rv = rv.Elem()
				}
				rt := rv.Type()
				for i := range rt.NumField() {
					if tag, _, _ := strings.Cut(rt.Field(i).Tag.Get("yaml"), ","); tag == p {
						rv = rv.Field(i)
						break
					}
				}
			}
			if rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Int() != 7 {
				t.Fatalf("%s did not decode to 7", name)
			}
		})
	}
}
