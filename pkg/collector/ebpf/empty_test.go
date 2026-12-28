package ebpf

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// XDP skips a table while its empty flag is set, and only insertInto clears
// the flag before the write. A write past it is ignored for up to a minute, so
// look for one in the source: a map write on one of these fields, or on a
// variable assigned from one, outside the arguments of insertInto.
func TestFlaggedTablesAreWrittenThroughInsertInto(t *testing.T) {
	fset := token.NewFileSet()
	seen := map[string]bool{}
	err := filepath.WalkDir("../../..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && strings.HasPrefix(d.Name(), ".") && path != "../../.." {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		for _, w := range flaggedTableWrites(file) {
			seen[w.table] = true
			if !w.guarded {
				t.Errorf("%s: write to %s outside insertInto", fset.Position(w.pos), w.table)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Renaming a field must not turn this test off.
	for _, table := range flaggedTables {
		if !seen[table] {
			t.Errorf("found no write to %s; update flaggedTables", table)
		}
	}
}

func TestFlaggedTableWritesFindsBypass(t *testing.T) {
	const src = `package p
func f() {
	m.PolicyV4.Put(k, v)
	outer := m.RulesV4
	if v6 { outer = m.RulesV6 }
	outer.Update(k, v, 0)
	m.insertInto(b, func() error { return m.BlockedIPs.Put(k, v) })
	m.BlockedIPs.Delete(k)
	m.ConfigMap.Put(k, v)
}
func g() { outer.Put(k, v) }`
	file, err := parser.ParseFile(token.NewFileSet(), "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, w := range flaggedTableWrites(file) {
		if !w.guarded {
			got = append(got, w.table)
		}
	}
	if want := []string{"PolicyV4", "RulesV4", "RulesV6"}; !slices.Equal(got, want) {
		t.Errorf("unguarded writes %v, want %v", got, want)
	}
}

// The Maps fields behind the emptyXxx bits.
var flaggedTables = []string{
	"AllowListV4", "AllowListV6", "PolicyV4", "PolicyV6",
	"BlockedIPs", "BlockedIPsV6", "RulesV4", "RulesV6", "RuleHostsV4", "RuleHostsV6",
}

type tableWrite struct {
	table   string
	pos     token.Pos
	guarded bool
}

func flaggedTableWrites(file *ast.File) []tableWrite {
	var writes []tableWrite
	for _, decl := range file.Decls {
		aliases := map[string][]string{} // variable name to the tables it may hold
		tablesOf := func(e ast.Expr) []string {
			switch e := e.(type) {
			case *ast.SelectorExpr:
				if slices.Contains(flaggedTables, e.Sel.Name) {
					return []string{e.Sel.Name}
				}
			case *ast.Ident:
				return aliases[e.Name]
			}
			return nil
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			if a, ok := n.(*ast.AssignStmt); ok && len(a.Lhs) == len(a.Rhs) {
				for i, lhs := range a.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						aliases[id.Name] = append(aliases[id.Name], tablesOf(a.Rhs[i])...)
					}
				}
			}
			return true
		})
		var visit func(n ast.Node, guarded bool)
		visit = func(n ast.Node, guarded bool) {
			ast.Inspect(n, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch sel.Sel.Name {
				case "insertInto":
					for _, arg := range call.Args {
						visit(arg, true)
					}
					return false
				case "Put", "Update", "BatchUpdate":
					for _, table := range tablesOf(sel.X) {
						writes = append(writes, tableWrite{table, call.Pos(), guarded})
					}
				}
				return true
			})
		}
		visit(decl, false)
	}
	return writes
}
