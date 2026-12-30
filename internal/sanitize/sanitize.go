// Package sanitize makes text from a scanned project safe to print. Package
// names, versions, paths and code lines are chosen by the project's author:
// terminal escapes in them can rewrite the screen, a line break can forge a
// line of output, and "::" at the start of a line is a GitHub Actions command.
package sanitize

import (
	"reflect"
	"strings"
	"unicode"
)

// Line cleans text that must stay on one line.
func Line(s string) string { return clean(s, false) }

// Text cleans text that may have line breaks and tabs.
func Text(s string) string { return clean(s, true) }

func unsafe(r rune, multiline bool) bool {
	if multiline && (r == '\n' || r == '\t') {
		return false
	}
	// Control characters, and the marks that reorder text on screen.
	return unicode.IsControl(r) || r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069 || r == 0x2028 || r == 0x2029
}

func clean(s string, multiline bool) string {
	return strings.Map(func(r rune) rune {
		if !unsafe(r, multiline) {
			return r
		}
		if r == '\t' {
			return ' '
		}
		return '\uFFFD'
	}, s)
}

// multiline are the fields that depfuse writes, or advisories publish, as
// several lines.
var multiline = map[string]bool{"Briefing": true, "Details": true, "Summary": true}

// Value cleans every string reachable from the value v points to.
func Value(v any) { walk(reflect.ValueOf(v), false) }

func walk(v reflect.Value, text bool) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			walk(v.Elem(), text)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				walk(v.Field(i), multiline[v.Type().Field(i).Name])
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			walk(v.Index(i), text)
		}
	case reflect.Map:
		if v.IsNil() || v.Type().Key().Kind() != reflect.String {
			return
		}
		for _, k := range v.MapKeys() {
			val := reflect.New(v.Type().Elem()).Elem()
			val.Set(v.MapIndex(k))
			walk(val, text)
			key := reflect.ValueOf(Line(k.String())).Convert(k.Type())
			if key.String() != k.String() {
				v.SetMapIndex(k, reflect.Value{})
			}
			v.SetMapIndex(key, val)
		}
	case reflect.String:
		if s := v.String(); v.CanSet() {
			if c := clean(s, text); c != s {
				v.SetString(c)
			}
		}
	}
}
