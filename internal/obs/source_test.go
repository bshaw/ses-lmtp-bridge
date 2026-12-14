// SPDX-License-Identifier: MIT

package obs_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestMsgLiterals checks that, outside tests, obs is imported under its own name; obs.Msg and obs.Key are
// never aliased, redefined, passed as explicit type arguments or pointed to; and every direct conversion to
// either takes a string literal (design §5.2). Go converts only untyped constants implicitly, so a string
// variable needs one of these to become a message or key. Not caught, so reviewers must reject them: a
// generic whose type argument is inferred, decoding or reflection into a Msg or Key, and unsafe.
func TestMsgLiterals(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repository root not found: %v", err)
	}
	fset := token.NewFileSet()
	checked := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == "testdata" || n == "vendor" || strings.HasPrefix(n, ".") && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		checked++
		for _, pos := range violations(f) {
			t.Errorf("%s: obs imported under another name, a non-literal converted to obs.Msg or obs.Key, "+
				"or either type aliased, redefined or used as a type argument", fset.Position(pos))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 20 {
		t.Fatalf("checked only %d files", checked)
	}
}

// violations returns where f imports obs under another name, which the check can't follow; converts a
// non-literal to obs.Msg or obs.Key (parentheses included); or names either type where it could make another
// way to convert: a type declaration (an alias or a defined type) or a type argument.
func violations(f *ast.File) []token.Pos {
	var out []token.Pos
	for _, imp := range f.Imports {
		if imp.Path.Value == `"github.com/bshaw/ses-lmtp-bridge/internal/obs"` && imp.Name != nil {
			out = append(out, imp.Pos())
		}
	}
	inObs := f.Name.Name == "obs"
	ast.Inspect(f, func(n ast.Node) bool {
		if bad(n, inObs) {
			out = append(out, n.Pos())
		}
		return true
	})
	return out
}

// bad reports whether n converts a non-literal to Msg or Key, or names either in a type declaration, as an
// explicit type argument or as a pointer's element type.
func bad(n ast.Node, inObs bool) bool {
	switch n := n.(type) {
	case *ast.CallExpr:
		if len(n.Args) != 1 || !isMsgType(n.Fun, inObs) {
			return false
		}
		lit, ok := n.Args[0].(*ast.BasicLit)
		return !ok || lit.Kind != token.STRING
	case *ast.TypeSpec:
		return isMsgType(n.Type, inObs)
	case *ast.StarExpr:
		return isMsgType(n.X, inObs)
	case *ast.IndexExpr:
		return isMsgType(n.Index, inObs)
	case *ast.IndexListExpr:
		return slices.ContainsFunc(n.Indices, func(x ast.Expr) bool { return isMsgType(x, inObs) })
	default:
		return false
	}
}

// isMsgType reports whether e names obs.Msg or obs.Key (or Msg or Key inside package obs), in any
// parentheses.
func isMsgType(e ast.Expr, inObs bool) bool {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			break
		}
		e = p.X
	}
	switch f := e.(type) {
	case *ast.SelectorExpr:
		x, ok := f.X.(*ast.Ident)
		return ok && x.Name == "obs" && (f.Sel.Name == "Msg" || f.Sel.Name == "Key")
	case *ast.Ident:
		return inObs && (f.Name == "Msg" || f.Name == "Key")
	default:
		return false
	}
}

func TestViolations(t *testing.T) {
	t.Parallel()
	for src, want := range map[string]int{
		`l.Info(ctx, obs.Msg("ok"))`:                  0,
		`l.Info(ctx, "ok", obs.Int(obs.Key("k"), 1))`: 0,
		`l.Info(ctx, obs.Msg(s))`:                     1,
		`l.Info(ctx, (obs.Msg)(s))`:                   1,
		`l.Info(ctx, ((obs.Key))(s))`:                 1,
		`l.Info(ctx, as[obs.Msg](s))`:                 1,
		`l.Info(ctx, as2[int, obs.Key](s))`:           1,
		`var m obs.Msg = "ok"; l.Info(ctx, m)`:        0,
	} {
		f := parseBody(t, "func f() { "+src+" }")
		if got := len(violations(f)); got != want {
			t.Errorf("%s: %d violations, want %d", src, got, want)
		}
	}
	for src, want := range map[string]int{
		`type m = obs.Msg`:                 1,
		`type k obs.Key`:                   1,
		`type p = (obs.Msg)`:               1,
		`type s string`:                    0,
		`var p *obs.Msg`:                   1,
		`func f() { _ = (*obs.Key)(nil) }`: 1,
	} {
		if got := len(violations(parseBody(t, src))); got != want {
			t.Errorf("%s: %d violations, want %d", src, got, want)
		}
	}
	for src, want := range map[string]int{
		"package obs\nfunc f(s string) { _ = Msg(s); _ = Key(\"k\") }": 1,
		"package obs\ntype m = Msg":                                    1,
		"package other\nfunc f(s string) { _ = Msg(s) }":               0, // not obs's Msg
	} {
		f, err := parser.ParseFile(token.NewFileSet(), "x.go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(violations(f)); got != want {
			t.Errorf("%q: %d violations, want %d", src, got, want)
		}
	}
	if got := len(violations(parseBody(t, `import o "github.com/bshaw/ses-lmtp-bridge/internal/obs"`))); got != 1 {
		t.Errorf("renamed import: %d violations", got)
	}
}

func parseBody(t *testing.T, src string) *ast.File {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\n"+src+"\n", parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	return f
}
