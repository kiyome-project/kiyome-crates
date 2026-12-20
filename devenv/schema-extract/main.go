// schema-extract reads Go struct declarations from a source directory as data
// (go/ast, nothing is compiled or run) and writes the wire schema facts of the
// types reachable from a set of roots: type names, field names, Go types,
// codec tags (rename, omitempty, skip) and embedding.
//
// It is a protocol-team tool (docs/spec/02-clean-room.md): run it only on
// MPL-2.0 sources (Nomad <= v1.6.5, verified per tag). Its output goes to
// docs/protocol/schema/ with the source cited.
//
//	go run . -src DIR -roots Job,Allocation -source-name "nomad v1.6.5 nomad/structs" > out.toml
package main

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

type field struct {
	Name      string // Go field name ("" for embedded)
	Wire      string // name on the wire
	Type      string // Go type expression
	OmitEmpty bool
	Embedded  bool
	Skip      bool
}

type decl struct {
	Name   string
	File   string
	Struct []field // nil for non-struct types
	Under  string  // underlying type for non-struct named types
}

func exprString(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return "*" + exprString(t.X)
	case *ast.ArrayType:
		if t.Len == nil {
			return "[]" + exprString(t.Elt)
		}
		return "[" + exprString(t.Len) + "]" + exprString(t.Elt)
	case *ast.BasicLit:
		return t.Value
	case *ast.MapType:
		return "map[" + exprString(t.Key) + "]" + exprString(t.Value)
	case *ast.SelectorExpr:
		return exprString(t.X) + "." + t.Sel.Name
	case *ast.InterfaceType:
		return "interface{}"
	case *ast.FuncType:
		return "func"
	case *ast.ChanType:
		return "chan"
	case *ast.StructType:
		return "struct{}"
	case *ast.IndexExpr:
		return exprString(t.X) + "[" + exprString(t.Index) + "]"
	}
	return fmt.Sprintf("<%T>", e)
}

// codecTag parses `codec:"name,omitempty"`.
func codecTag(tag *ast.BasicLit) (name string, omit, skip bool) {
	if tag == nil {
		return "", false, false
	}
	raw, err := strconv.Unquote(tag.Value)
	if err != nil {
		return "", false, false
	}
	v, ok := reflect.StructTag(raw).Lookup("codec")
	if !ok {
		return "", false, false
	}
	if v == "-" {
		return "", false, true
	}
	parts := strings.Split(v, ",")
	for _, p := range parts[1:] {
		if p == "omitempty" {
			omit = true
		}
	}
	return parts[0], omit, false
}

func collect(src string) (map[string]*decl, error) {
	fset := token.NewFileSet()
	decls := map[string]*decl{}
	files, err := filepath.Glob(filepath.Join(src, "*.go"))
	if err != nil {
		return nil, err
	}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, ".generated.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.TYPE {
				continue
			}
			for _, s := range g.Specs {
				ts := s.(*ast.TypeSpec)
				out := &decl{Name: ts.Name.Name, File: filepath.Base(path)}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					out.Under = exprString(ts.Type)
					decls[out.Name] = out
					continue
				}
				out.Struct = []field{}
				for _, fl := range st.Fields.List {
					wire, omit, skip := codecTag(fl.Tag)
					typ := exprString(fl.Type)
					if len(fl.Names) == 0 {
						out.Struct = append(out.Struct, field{Wire: wire, Type: typ, OmitEmpty: omit, Embedded: true, Skip: skip})
						continue
					}
					for _, n := range fl.Names {
						if !n.IsExported() {
							continue
						}
						w := wire
						if w == "" {
							w = n.Name
						}
						out.Struct = append(out.Struct, field{Name: n.Name, Wire: w, Type: typ, OmitEmpty: omit, Skip: skip})
					}
				}
				decls[out.Name] = out
			}
		}
	}
	return decls, nil
}

// referenced returns the local type names used in a Go type expression.
func referenced(typ string, decls map[string]*decl) []string {
	var out []string
	cur := strings.Builder{}
	flush := func() {
		if _, ok := decls[cur.String()]; ok {
			out = append(out, cur.String())
		}
		cur.Reset()
	}
	for i, r := range typ {
		if r == '_' || r == '.' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			cur.WriteRune(r)
			if i == len(typ)-1 {
				flush()
			}
			continue
		}
		flush()
	}
	return out
}

func main() {
	src := flag.String("src", "", "directory of Go sources")
	roots := flag.String("roots", "", "comma-separated root type names")
	sourceName := flag.String("source-name", "", "citation for the output header")
	flag.Parse()

	decls, err := collect(*src)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	seen := map[string]bool{}
	queue := strings.Split(*roots, ",")
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		d, ok := decls[name]
		if !ok {
			fmt.Fprintf(os.Stderr, "unknown root %q\n", name)
			os.Exit(1)
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		var types []string
		if d.Struct == nil {
			types = append(types, d.Under)
		}
		for _, f := range d.Struct {
			if !f.Skip {
				types = append(types, f.Type)
			}
		}
		for _, t := range types {
			queue = append(queue, referenced(t, decls)...)
		}
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)

	fmt.Printf("# Wire schema facts extracted by devenv/schema-extract from %s (MPL-2.0).\n", *sourceName)
	fmt.Println("# Generated; do not edit. Deltas for later versions live in separate overlay files.")
	fmt.Printf("source = %q\n", *sourceName)
	quoted := []string{}
	for _, r := range strings.Split(*roots, ",") {
		quoted = append(quoted, strconv.Quote(r))
	}
	fmt.Printf("roots = [%s]\n", strings.Join(quoted, ", "))
	for _, n := range names {
		d := decls[n]
		fmt.Printf("\n[types.%s]\nfile = %q\n", n, d.File)
		if d.Struct == nil {
			fmt.Printf("underlying = %q\n", d.Under)
			continue
		}
		for _, f := range d.Struct {
			fmt.Printf("[[types.%s.fields]]\n", n)
			if f.Embedded {
				fmt.Printf("embedded = true\n")
			} else {
				fmt.Printf("name = %q\nwire = %q\n", f.Name, f.Wire)
			}
			fmt.Printf("type = %q\n", f.Type)
			if f.OmitEmpty {
				fmt.Printf("omitempty = true\n")
			}
			if f.Skip {
				fmt.Printf("skip = true\n")
			}
		}
	}
}
