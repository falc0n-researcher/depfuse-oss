package jsparse

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func refStrings(m *Module) []string {
	var out []string
	for _, r := range m.Refs {
		root := r.Specifier
		if r.Global != "" {
			root = "global:" + r.Global
		}
		out = append(out, root+" "+strings.Join(r.Path, "."))
	}
	return out
}

func TestParseCommonJS(t *testing.T) {
	src := `const _ = require('lodash');
const { merge } = require('lodash');
const tpl = require('lodash').template;
function render(s) {
  return _.template(s)({});
}
merge({}, {});
tpl('x');
_[name]();
helper(_);
`
	m := Parse("app.js", src)
	require.Empty(t, m.Errors)
	require.Equal(t, []Import{{Specifier: "lodash", Kind: ImportRequire, Line: 1}, {Specifier: "lodash", Kind: ImportRequire, Line: 2}, {Specifier: "lodash", Kind: ImportRequire, Line: 3}}, m.Imports)
	refs := refStrings(m)
	require.Contains(t, refs, "lodash template.().()")
	require.Contains(t, refs, "lodash merge.()")
	require.Contains(t, refs, "lodash template.()")
	require.Contains(t, refs, "lodash [?].()")
	require.Contains(t, refs, "lodash ") // escape: helper(_)
	escapes := 0
	for _, r := range refs {
		if r == "lodash " {
			escapes++
		}
	}
	require.Equal(t, 1, escapes, "the require() initializers are bindings, not uses")
	require.Contains(t, refs, "global:helper ()")
}

func TestParseESMAndTS(t *testing.T) {
	src := `import _, { template as t } from 'lodash';
import * as L from 'lodash';
import $ from 'jquery';
export function view(x: string): void {
  _.merge({}, {});
  t(x);
  L.defaultsDeep({}, {});
  $('#a').html(x);
  res.redirect(x);
}
`
	m := Parse("view.ts", src)
	require.Empty(t, m.Errors)
	refs := refStrings(m)
	require.Contains(t, refs, "lodash default.merge.()")
	require.Contains(t, refs, "lodash template.()")
	require.Contains(t, refs, "lodash defaultsDeep.()")
	require.Contains(t, refs, "jquery default.().html.()")
	require.Contains(t, refs, "global:res redirect.()")
	var redirect *MemberCall
	for i := range m.MemberCalls {
		if m.MemberCalls[i].Name == "redirect" {
			redirect = &m.MemberCalls[i]
		}
		if m.MemberCalls[i].Name == "html" {
			require.Equal(t, "jquery", m.MemberCalls[i].ReceiverSpecifier)
		}
	}
	require.NotNil(t, redirect)
	require.Equal(t, 9, redirect.Line)
	require.Equal(t, "res", redirect.ReceiverGlobal)
}

func TestParseJSXInJS(t *testing.T) {
	m := Parse("comp.js", "import React from 'react';\nexport default () => <div>{React.version}</div>;\n")
	require.Empty(t, m.Errors)
	require.Contains(t, refStrings(m), "react default.version")
}

func TestParseErrorReported(t *testing.T) {
	m := Parse("bad.js", "const = ;")
	require.NotEmpty(t, m.Errors)
}

// A name passed on to other modules is a use, whichever way it is written.
func TestParseReexports(t *testing.T) {
	for src, want := range map[string]string{
		"export { template } from 'lodash'":                           "lodash template",
		"export { template as t } from 'lodash'":                      "lodash template",
		"export * from 'lodash'":                                      "lodash ",
		"export * as _ from 'lodash'":                                 "lodash ",
		"import { template as t } from 'lodash'; export { t }":        "lodash template",
		"import * as _ from 'lodash'; export { _ }":                   "lodash ",
		"import _ from 'lodash'; export { _ }":                        "lodash default",
		"const { template } = require('lodash'); export { template }": "lodash template",
	} {
		m := Parse("a.mjs", src)
		require.Empty(t, m.Errors, src)
		require.Contains(t, refStrings(m), want, src)
	}
}

func TestParseMemberReads(t *testing.T) {
	m := Parse("a.js", `
app.use(res.redirect.bind(res));
const { extractAllTo } = zip;
function handler({ location }) {}
({ omit } = tools);
window.top = 1;
res.status(200);
res['send']('x');
const { template } = require('lodash');
`)
	require.Empty(t, m.Errors)
	reads := map[string]bool{}
	for _, r := range m.MemberReads {
		reads[r.Name] = true
	}
	require.Equal(t, map[string]bool{"redirect": true, "extractAllTo": true, "location": true, "omit": true}, reads)
	calls := map[string]bool{}
	for _, c := range m.MemberCalls {
		calls[c.Name] = true
	}
	require.Equal(t, map[string]bool{"use": true, "bind": true, "status": true, "send": true}, calls)
}

func TestParseComputedLoad(t *testing.T) {
	for src, want := range map[string]int{
		"require('a'); import('b')": 0,
		"\nrequire(name)":           2,
		"\n\nimport(name)":          3,
		"import(`./x/${name}.js`)":  0, // a relative path is never a package
	} {
		require.Equal(t, want, Parse("a.js", src).ComputedLoad, src)
	}
}
