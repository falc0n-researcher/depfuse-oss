package models

import "testing"

func TestCallPathCallSiteSkipsImport(t *testing.T) {
	p := CallPath{Steps: []CallStep{
		{File: "lib/a.ts", Line: 11, Symbol: "import jsonwebtoken"},
		{File: "lib/a.ts", Line: 189, Symbol: "jsonwebtoken.verify"},
		{Symbol: "jsonwebtoken@0.4.0 jsonwebtoken.verify (vulnerable)"},
	}}
	st, ok := p.CallSite()
	if !ok || st.Line != 189 {
		t.Fatalf("CallSite = %+v, %v; want line 189", st, ok)
	}
	if _, ok := (CallPath{Steps: []CallStep{{Symbol: "x"}}}).CallSite(); ok {
		t.Fatal("CallSite without file steps should report !ok")
	}
}
