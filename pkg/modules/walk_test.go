// Package modules is the node's pluggable surface: every seam the tree
// names, filed as a module — the contract at the module's root,
// the implementations one package each beneath, a shared contract suite
// every implementation runs, and the kind (storage, policy, or source)
// declared in the module's own document. This package is the check that
// asserts it: a walk of the roof and an import rule, both run with the
// tests, so what held by review alone becomes the tree's own assertion.
// The roof's root holds nothing else.
package modules

import (
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fancl20/cion/internal/walktest"
)

// kinds are the seam species a module may declare; the kind fixes the
// selection its implementations stand under.
var kinds = map[string]bool{"storage": true, "policy": true, "source": true}

// roots are the roof's module roots. The roof is frozen at this enumeration:
// a package beneath the roof that is not one of them fails the walk.
var roots = []string{
	"trustdb", "pathdb", "links", "enrollauth", "membership", "beaconing", "congestion", "topology",
}

// implAllowlist is the set of packages that may import an implementation
// package in production: the node's composition root alone. Everything
// else reaches a seam through its module root, and tests import what they
// test.
var implAllowlist = map[string]bool{
	"github.com/fancl20/cion/internal/services": true,
}

// TestWalk asserts the roof's shape: its root holds the check alone, and its
// children are the module roots; every module's root package declares its
// kind; nothing sits beneath a root but implementation packages and the
// module's contract suite; and every implementation runs the suite. The
// checks read the tree at run time, so a change elsewhere in the roof can be
// served from go test's cache; the engineering specification's verification
// pipeline runs the suites with -count, which defeats it.
func TestWalk(t *testing.T) {
	roof := walktest.Dir(t, "pkg/modules")
	listing := walktest.Graph(t)

	var problems []string
	problems = append(problems, walkRoof(t, roof)...)
	for _, m := range walktest.ChildDirs(t, roof) {
		problems = append(problems, walkModule(t, m, listing)...)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// walkRoof reads the roof's shape against the roots, reporting every
// assertion the tree breaks.
func walkRoof(t *testing.T, roof string) []string {
	var problems []string
	for _, f := range walktest.Sources(t, roof) {
		problems = append(problems, "the roof's root holds "+filepath.Base(f)+
			" beside the check; the check is the one package it holds")
	}
	for _, c := range walktest.ChildDirs(t, roof) {
		if name := filepath.Base(c); !slices.Contains(roots, name) {
			problems = append(problems, name+": sits beneath the roof and "+
				"is no module root")
		}
	}
	for _, r := range roots {
		if !walktest.HasPackage(filepath.Join(roof, r)) {
			problems = append(problems, r+": a module root with no "+
				"package beneath the roof")
		}
	}
	return problems
}

// walkModule reads one module's shape and its suite rule, reporting every
// assertion the module breaks.
func walkModule(t *testing.T, mod string, listing map[string]*walktest.Package) []string {
	name := filepath.Base(mod)
	var problems []string

	// The kind, declared in the module's own document.
	kind, ok := declaredKind(mod)
	if !ok {
		problems = append(problems, name+": the root package declares no "+
			"kind (a line \"Kind: storage|policy|source\" in the package document)")
	} else if !kinds[kind] {
		problems = append(problems, name+": declares the unknown kind "+kind)
	}

	// Nothing beneath the root but impl/, the implementations' place.
	for _, c := range walktest.ChildDirs(t, mod) {
		if filepath.Base(c) == "impl" {
			continue
		}
		problems = append(problems, name+": "+c+" sits beneath the module "+
			"root outside impl/, the implementations' place")
	}

	// impl/ holds one package per implementation and the module's contract
	// suite, nothing deeper.
	var impls, suites []string
	for _, c := range walktest.ChildDirs(t, implDir(t, mod)) {
		base := filepath.Base(c)
		if !walktest.HasPackage(c) {
			problems = append(problems, name+": "+c+" is no package")
			continue
		}
		for _, deeper := range walktest.ChildDirs(t, c) {
			problems = append(problems, name+": "+deeper+" nests a package "+
				"beneath "+base+"; one package per implementation")
		}
		if strings.HasSuffix(base, "test") {
			suites = append(suites, walktest.ImportPath(t, c))
			continue
		}
		impls = append(impls, walktest.ImportPath(t, c))
	}

	// Every implementation runs the suite — a check the package graph
	// feeds; the fixture trees carry none.
	if listing == nil {
		return problems
	}
	if len(impls) > 0 && len(suites) == 0 {
		problems = append(problems, name+": holds implementations but no "+
			"contract suite (a package under impl/ whose name ends in test)")
	}
	for _, impl := range impls {
		p := listing[impl]
		if p == nil {
			problems = append(problems, name+": "+impl+" is not in the "+
				"module's package graph")
			continue
		}
		runs := append(append([]string{}, p.TestImports...), p.XTestImports...)
		runsSuite := false
		for _, suite := range suites {
			runsSuite = runsSuite || slices.Contains(runs, suite)
		}
		if !runsSuite {
			problems = append(problems, name+": "+impl+" runs no contract "+
				"suite; its tests must import one of "+strings.Join(suites, ", "))
		}
	}
	return problems
}

// TestImportRule asserts that implementation packages are imported by the
// node's composition root and the tests alone — composition-root exclusivity
// as a mechanical fact — and that no non-test module package, a contract or
// an implementation, imports raw TLS or HTTP/3 in production or reaches
// above the roof to an application, internal/, or cmd/.
func TestImportRule(t *testing.T) {
	roof := walktest.Dir(t, "pkg/modules")
	listing := walktest.Graph(t)

	for _, m := range walktest.ChildDirs(t, roof) {
		for _, c := range walktest.ChildDirs(t, implDir(t, m)) {
			if strings.HasSuffix(filepath.Base(c), "test") {
				continue // the suite, shared test machinery
			}
			for _, p := range importProblems(walktest.ImportPath(t, c), listing) {
				t.Error(p)
			}
		}
	}
	for _, path := range walktest.PackagesUnder(t, roof) {
		for _, p := range transportImportProblems(path, listing) {
			t.Error(p)
		}
		for _, p := range upwardImportProblems(path, listing) {
			t.Error(p)
		}
	}
}

// transportImportProblems reports production imports of raw TLS or HTTP/3 in a
// non-test module package; SCION channels go through pkg/libs/scionrpc.
func transportImportProblems(path string, listing map[string]*walktest.Package) []string {
	if strings.HasSuffix(path, "test") {
		return nil
	}
	p := listing[path]
	if p == nil {
		return []string{path + " is not in the module's package graph"}
	}
	var problems []string
	for _, imp := range p.Imports {
		if imp == "crypto/tls" || imp == "github.com/quic-go/quic-go/http3" {
			problems = append(problems, path+" imports "+imp+" in production: "+
				"a module package speaks TLS and HTTP/3 only through pkg/libs/scionrpc")
		}
	}
	return problems
}

// upwardImportProblems reports every production import of one module package,
// a contract or an implementation, that reaches above the module roof: an
// application, the assembly and the harness beneath internal/, or a command.
func upwardImportProblems(path string, listing map[string]*walktest.Package) []string {
	if strings.HasSuffix(path, "test") {
		return nil
	}
	p := listing[path]
	if p == nil {
		return []string{path + " is not in the module's package graph"}
	}
	var problems []string
	for _, imp := range p.Imports {
		if aboveRoof(imp) {
			problems = append(problems, path+" imports "+imp+" in production: "+
				"a module imports neither an application, internal/, nor cmd/")
		}
	}
	return problems
}

// aboveRoof reports whether the path is an application, a package beneath
// internal/, or a command.
func aboveRoof(imp string) bool {
	rel, ok := strings.CutPrefix(imp, walktest.Module+"/")
	if !ok {
		return false
	}
	parts := strings.Split(rel, "/")
	if parts[0] == "internal" || parts[0] == "cmd" {
		return true
	}
	return len(parts) >= 2 && parts[0] == "pkg" && parts[1] == "apps"
}

// importProblems reports every production importer of one implementation
// package that stands outside the allowlist.
func importProblems(impl string, listing map[string]*walktest.Package) []string {
	var problems []string
	for path, p := range listing {
		if !slices.Contains(p.Imports, impl) {
			continue // tests import through TestImports; production here
		}
		if implAllowlist[path] {
			continue
		}
		problems = append(problems, impl+" is imported in production by "+
			path+"; only the node's composition root and the tests may "+
			"import an implementation")
	}
	return problems
}

// TestWalkFixtures proves the walk's assertions can fail: trees built to
// break each one — a module whose kind line is missing, a stray package
// beneath a root, an implementation outside impl/, an unknown kind, a module
// root the enumeration lacks, a missing module root, a production source at
// the roof's root — are each reported, so the walk cannot silently pass on
// nothing.
func TestWalkFixtures(t *testing.T) {
	write := func(t *testing.T, files map[string]string) string {
		t.Helper()
		root := t.TempDir()
		for name, body := range files {
			path := filepath.Join(root, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	rootPkg := func(kind string) string {
		doc := "// Package m is a module of the fixtures.\npackage m\n"
		if kind != "" {
			doc = "// Package m is a module of the fixtures.\n//\n// Kind: " +
				kind + " — the fixture's.\npackage m\n"
		}
		return doc
	}
	good := map[string]string{
		"m/m.go":                  rootPkg("storage"),
		"m/impl/bbolt/bbolt.go":   "package bbolt",
		"m/impl/dbtest/dbtest.go": "package dbtest",
	}
	cases := []struct {
		name     string
		files    map[string]string
		problems []string
	}{
		{
			name:  "a module in good shape",
			files: good,
		},
		{
			name: "a module whose kind line is missing",
			files: map[string]string{
				"m/m.go":                  rootPkg(""),
				"m/impl/bbolt/bbolt.go":   "package bbolt",
				"m/impl/dbtest/dbtest.go": "package dbtest",
			},
			problems: []string{"m: the root package declares no kind"},
		},
		{
			name: "a module of an unknown kind",
			files: map[string]string{
				"m/m.go":                  rootPkg("magic"),
				"m/impl/bbolt/bbolt.go":   "package bbolt",
				"m/impl/dbtest/dbtest.go": "package dbtest",
			},
			problems: []string{"m: declares the unknown kind magic"},
		},
		{
			name: "a stray package beneath a root",
			files: func() map[string]string {
				f := map[string]string{}
				maps.Copy(f, good)
				f["m/util/util.go"] = "package util"
				return f
			}(),
			problems: []string{"outside impl/"},
		},
		{
			name: "an implementation outside the implementations' place",
			files: func() map[string]string {
				f := map[string]string{}
				maps.Copy(f, good)
				f["m/impl/bbolt/inner/inner.go"] = "package inner"
				return f
			}(),
			problems: []string{"nests a package"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := write(t, tc.files)
			got := walkModule(t, filepath.Join(root, "m"), nil)
			if tc.problems == nil {
				for _, p := range got {
					t.Errorf("unexpected problem: %s", p)
				}
				return
			}
			for _, want := range tc.problems {
				found := false
				for _, p := range got {
					found = found || strings.Contains(p, want)
				}
				if !found {
					t.Errorf("no problem mentions %q; got %v", want, got)
				}
			}
		})
	}

	// The roof's shape against the roots.
	roof := func(extra map[string]string, without string) map[string]string {
		files := map[string]string{"walk_test.go": "package modules"}
		for _, r := range roots {
			if r != without {
				files[r+"/"+r+".go"] = rootPkg("storage")
			}
		}
		maps.Copy(files, extra)
		return files
	}
	for _, tc := range []struct {
		name    string
		files   map[string]string
		problem string
	}{
		{name: "a roof in good shape", files: roof(nil, "")},
		{
			name:    "a module root the enumeration lacks",
			files:   roof(map[string]string{"ninth/ninth.go": rootPkg("policy")}, ""),
			problem: "ninth: sits beneath the roof",
		},
		{
			name:    "a missing module root",
			files:   roof(nil, "topology"),
			problem: "topology: a module root with no package",
		},
		{
			name:    "a production source at the roof's root",
			files:   roof(map[string]string{"modules.go": "package modules"}, ""),
			problem: "the roof's root holds modules.go",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := walkRoof(t, write(t, tc.files))
			if tc.problem == "" {
				for _, p := range got {
					t.Errorf("unexpected problem: %s", p)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0], tc.problem) {
				t.Errorf("problems = %v, want exactly one mentioning %q", got, tc.problem)
			}
		})
	}
}

// TestImportRuleFixtures proves the import rules can fail: a fabricated
// production import from outside the allowlist is reported, the node's
// composition root alone passes; a module package's imports of an
// application, internal/, and cmd/ are each reported, a contract suite's of
// the test harness passes.
func TestImportRuleFixtures(t *testing.T) {
	const impl = "github.com/fancl20/cion/pkg/modules/m/impl/bbolt"
	listing := map[string]*walktest.Package{
		"github.com/fancl20/cion/internal/services":     {Imports: []string{impl}},
		"github.com/fancl20/cion/pkg/core/controlplane": {Imports: []string{impl}},
	}
	problems := importProblems(impl, listing)
	if len(problems) != 1 || !strings.Contains(problems[0],
		"github.com/fancl20/cion/pkg/core/controlplane") {

		t.Errorf("problems = %v, want exactly the control plane's import "+
			"flagged", problems)
	}
	transportListing := map[string]*walktest.Package{
		impl: {Imports: []string{"crypto/tls", "github.com/quic-go/quic-go/http3"}},
		"github.com/fancl20/cion/pkg/modules/m/impl/mtest": {
			Imports: []string{"crypto/tls", "github.com/quic-go/quic-go/http3"},
		},
	}
	if got := transportImportProblems(impl, transportListing); len(got) != 2 {
		t.Errorf("transportImportProblems(%s) = %v, want 2 forbidden imports", impl, got)
	}
	if got := transportImportProblems("github.com/fancl20/cion/pkg/modules/m/impl/mtest", transportListing); len(got) != 0 {
		t.Errorf("transportImportProblems(mtest) = %v, want none", got)
	}
	upwardListing := map[string]*walktest.Package{
		"github.com/fancl20/cion/pkg/modules/m": {
			Imports: []string{
				"github.com/fancl20/cion/pkg/apps",
				"github.com/fancl20/cion/pkg/apps/wireguard",
				"github.com/fancl20/cion/pkg/libs/scion",
				"github.com/fancl20/cion/pkg/modules/n",
				"github.com/fancl20/cion/pkg/core/trust",
				"github.com/fancl20/cion/proto/node/v1",
				impl,
				"github.com/scionproto/scion/pkg/addr",
			},
		},
		impl: {Imports: []string{
			"github.com/fancl20/cion/internal/services",
			"github.com/fancl20/cion/cmd/cion",
		}},
		"github.com/fancl20/cion/pkg/modules/m/impl/mtest": {
			Imports: []string{"github.com/fancl20/cion/internal/dbtest"},
		},
	}
	for _, tc := range []struct {
		path  string
		count int
		named []string
	}{
		{"github.com/fancl20/cion/pkg/modules/m", 2, []string{"/pkg/apps ", "/pkg/apps/wireguard "}},
		{impl, 2, []string{"/internal/services ", "/cmd/cion "}},
		{"github.com/fancl20/cion/pkg/modules/m/impl/mtest", 0, nil},
	} {
		got := upwardImportProblems(tc.path, upwardListing)
		if len(got) != tc.count {
			t.Errorf("upwardImportProblems(%s) = %v, want %d problems", tc.path, got, tc.count)
		}
		for _, want := range tc.named {
			if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, want) }) {
				t.Errorf("no problem of %s names %q; got %v", tc.path, strings.TrimSpace(want), got)
			}
		}
	}
}

// declaredKind reads a module root's package document for its kind line.
func declaredKind(mod string) (string, bool) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(mod)
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") ||
			strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(mod, e.Name()), nil,
			parser.PackageClauseOnly|parser.ParseComments)
		if err != nil || f.Doc == nil {
			continue
		}
		for line := range strings.SplitSeq(f.Doc.Text(), "\n") {
			line = strings.TrimSpace(line)
			if rest, ok := strings.CutPrefix(line, "Kind:"); ok {
				words := strings.Fields(rest)
				if len(words) > 0 {
					return words[0], true
				}
			}
		}
	}
	return "", false
}

// implDir is the module's implementations' place; a module without one
// holds a directory that does not exist, which walktest.ChildDirs reads as
// empty.
func implDir(t *testing.T, mod string) string {
	t.Helper()
	return filepath.Join(mod, "impl")
}
