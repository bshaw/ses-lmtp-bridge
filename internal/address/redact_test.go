// SPDX-License-Identifier: MIT

package address

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The canary appears in no output (design §5.2, §10 reflection-leak test).
const (
	canaryLocal  = "canarylocal"
	canaryDetail = "canarydetail"
	canaryDomain = "canarydomain.example"
)

// holder nests the values in unexported fields, where fmt prints by reflection without calling Format.
type holder struct {
	a  Address
	k  Key
	d  Detail
	as []Address
	m  map[Key]Address
	p  *Address
	pd *Detail
}

func TestRedaction(t *testing.T) {
	t.Parallel()
	a := mustParse(t, canaryLocal+"+"+canaryDetail+"@"+canaryDomain)
	k, d := a.Key(defaultOpts)
	if d.IsZero() {
		t.Fatal("no detail cut")
	}
	h := holder{a: a, k: k, d: d, as: []Address{a}, m: map[Key]Address{k: a}, p: &a, pd: &d}
	values := map[string]any{
		"Address": a, "*Address": &a, "Key": k, "Detail": d, "[]Address": []Address{a},
		"holder": h, "*holder": &h, "map": map[string]any{"x": a, "y": k, "z": d},
		"sender": mustReversePath(t, canaryLocal+"..x@["+canaryDomain+"]"),
	}
	for name, v := range values {
		for _, out := range outputs(v) {
			if leaks(out) {
				t.Errorf("%s: output contains the canary: %s", name, out)
			}
		}
	}
}

// outputs renders v every way a log line, error or encoder might.
func outputs(v any) []string {
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T", "%p", "%10.3s", "%-v", "%U", "%c"}
	var outs []string
	for _, verb := range verbs {
		outs = append(outs, fmt.Sprintf(verb, v))
	}
	outs = append(outs, fmt.Sprint(v), fmt.Sprintln(v))
	if j, err := json.Marshal(v); err == nil {
		outs = append(outs, string(j))
	}
	return outs
}

// leaks reports whether out contains the canary, plainly, in hex or in base64.
func leaks(out string) bool {
	out = strings.ToLower(out)
	for _, canary := range []string{"canary", "y2fuyxj5", "63616e617279"} {
		if strings.Contains(out, canary) {
			return true
		}
	}
	return false
}

// ptrAddr and valAddr are the representations the func indirection replaces: the same redacting methods,
// but the value behind a pointer or held directly.
type (
	ptrAddr struct{ v *value }
	valAddr struct{ v value }
)

func (ptrAddr) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }
func (valAddr) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }

// Positive control: the harness catches the reflective leaks those representations have when nested in an
// unexported field, so TestRedaction would catch a regression to either.
func TestRedactionControl(t *testing.T) {
	t.Parallel()
	raw := canaryLocal + "@" + canaryDomain
	v := value{raw: raw, at: len(canaryLocal)}
	controls := map[string]any{
		"pointer": struct{ a ptrAddr }{ptrAddr{&v}},
		"value":   struct{ a valAddr }{valAddr{v}},
	}
	for name, c := range controls {
		if !slices.ContainsFunc(outputs(c), leaks) {
			t.Errorf("%s: harness didn't catch the leak", name)
		}
	}
}

// Positive control: the checker catches the canary plainly, in hex and in base64.
func TestLeaksControl(t *testing.T) {
	t.Parallel()
	type leaky struct{ s string }
	v := leaky{canaryLocal}
	for _, out := range []string{
		fmt.Sprintf("%v", v), fmt.Sprintf("%x", v), fmt.Sprintf("%X", v),
		base64.StdEncoding.EncodeToString([]byte(canaryLocal)),
	} {
		if !leaks(out) {
			t.Errorf("leak not detected: %s", out)
		}
	}
}

func TestRedactedForms(t *testing.T) {
	t.Parallel()
	a := mustParse(t, "alice+x@example.com")
	k, d := a.Key(defaultOpts)
	type redactor interface {
		fmt.Stringer
		fmt.GoStringer
		MarshalText() ([]byte, error)
	}
	for name, r := range map[string]redactor{"Address": a, "Key": k, "Detail": d} {
		text, err := r.MarshalText()
		got := []string{r.String(), r.GoString(), string(text), fmt.Sprintf("%v", r)}
		for _, g := range got {
			if g != Redacted || err != nil {
				t.Errorf("%s: got %q, %v; want %q", name, g, err, Redacted)
			}
		}
	}
	// fmt calls slog.Value's String method; slog itself is reserved to internal/obs.
	if fmt.Sprint(a.LogValue(), k.LogValue(), d.LogValue()) != strings.Repeat(Redacted+" ", 2)+Redacted {
		t.Error("LogValue isn't redacted")
	}
	if j, err := json.Marshal(map[string]Address{"a": a}); err != nil || string(j) != `{"a":"`+Redacted+`"}` {
		t.Errorf("json = %s, %v", j, err)
	}
}
