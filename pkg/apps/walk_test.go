package apps

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fancl20/cion/internal/walktest"
)

// The import graph's bounds: the module's root, and this roof's own
// place in it.
const (
	moduleRoot = walktest.Module
	roofPath   = moduleRoot + "/pkg/apps"
)

// TestWalk asserts the roof's shape: every child of the roof is a resident
// with an entry in the table; every entry has its package beneath the roof.
// The walk reads the tree at run time, so a change elsewhere in the roof
// can be served from go test's cache; the engineering specification's
// verification pipeline runs the suites with -count, which defeats it.
func TestWalk(t *testing.T) {
	names := make(map[string]bool, len(Table))
	for _, e := range Table {
		names[e.Name] = true
	}
	for _, problem := range walkRoof(t, walktest.Dir(t, "pkg/apps"), names) {
		t.Error(problem)
	}
}

// walkRoof reads one roof's shape against the table's names, reporting
// every assertion the tree breaks: a package without an entry, an entry
// without its package.
func walkRoof(t *testing.T, roof string, entries map[string]bool) []string {
	var problems []string
	for _, c := range walktest.ChildDirs(t, roof) {
		name := filepath.Base(c)
		if !walktest.HasPackage(c) {
			continue
		}
		if !entries[name] {
			problems = append(problems, name+": sits beneath the roof "+
				"with no entry in the table")
		}
	}
	for name := range entries {
		if !walktest.HasPackage(filepath.Join(roof, name)) {
			problems = append(problems, name+": holds an entry with no "+
				"package beneath the roof")
		}
	}
	return problems
}

// TestWalkFixtures proves the walk's assertions can fail: trees built to
// break each one — a package without an entry, an entry without its
// package — are each reported, so the walk cannot silently pass on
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
	cases := []struct {
		name     string
		files    map[string]string
		entries  map[string]bool
		problems []string
	}{
		{
			name: "a roof in good shape",
			files: map[string]string{
				"wireguard/app.go":    "package wireguard",
				"coordination/app.go": "package coordination",
			},
			entries: map[string]bool{"wireguard": true, "coordination": true},
		},
		{
			name:  "a package without an entry",
			files: map[string]string{"middlebox/app.go": "package middlebox"},
			entries: map[string]bool{
				"wireguard": true, "coordination": true,
			},
			problems: []string{"middlebox: sits beneath the roof"},
		},
		{
			name: "an entry without its package",
			files: map[string]string{
				"wireguard/app.go": "package wireguard",
			},
			entries: map[string]bool{
				"wireguard": true, "egress": true,
			},
			problems: []string{"egress: holds an entry"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := walkRoof(t, write(t, tc.files), tc.entries)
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
}

// TestImportRule asserts the one-way direction, the borrowing rule, and the
// transport-seam rule: no application package's production sources import
// anything above the roof — not the assembly, not the harness, not the
// commands, not the roof's own root — nor raw TLS or HTTP/3, and an
// application imports a sibling only when its entry requires it, so whatever
// it borrows is loaded beside it.
func TestImportRule(t *testing.T) {
	listing := walktest.Graph(t)
	requires := make(map[string][]string, len(Table))
	for _, e := range Table {
		requires[e.Name] = e.Requires
	}
	paths := append([]string{roofPath}, walktest.PackagesUnder(t, walktest.Dir(t, "pkg/apps"))...)
	for _, path := range paths {
		for _, problem := range importProblems(path, listing, requires) {
			t.Error(problem)
		}
	}
}

// The seam the node shares with the site's helper, and the helper beside it.
const (
	seamPath   = roofPath + "/gateway/intake"
	helperPath = roofPath + "/gateway/helper"
)

// TestHelperImportsNothingOfTheNode holds the site's helper to its trust:
// the helper's package and the seam import nothing of the node — no package
// of the module but each other, and nothing outside the standard library —
// so neither can reach a key, an address, or a certificate of the node's.
// The helper is entered through the node's own binary, every linked package
// of which initializes before the entry dispatches; this rule is what keeps
// the entry's own code from depending on any of them.
func TestHelperImportsNothingOfTheNode(t *testing.T) {
	for _, problem := range helperImportProblems(walktest.Graph(t)) {
		t.Error(problem)
	}
}

// helperImportProblems reports each production import of the seam's or the
// helper's that is neither the standard library's nor, from the helper, the
// seam itself.
func helperImportProblems(listing map[string]*walktest.Package) []string {
	var problems []string
	for _, path := range []string{seamPath, helperPath} {
		p := listing[path]
		if p == nil {
			problems = append(problems, path+" is not in the module's package graph")
			continue
		}
		for _, imp := range p.Imports {
			if path == helperPath && imp == seamPath {
				continue
			}
			// The standard library's paths carry no dot in their first
			// element; every other module's and the node's own do.
			if first, _, _ := strings.Cut(imp, "/"); !strings.Contains(first, ".") {
				continue
			}
			problems = append(problems, path+" imports "+imp+" in production: "+
				"the helper and its seam import nothing of the node, and nothing "+
				"outside the standard library")
		}
	}
	return problems
}

// TestHelperImportsNothingOfTheNodeFixtures proves the rule can fail: a
// helper reaching a package of the node's, or a module outside the standard
// library, is reported, as is a seam doing either, while the helper's import
// of the seam and the standard library pass.
func TestHelperImportsNothingOfTheNodeFixtures(t *testing.T) {
	listing := map[string]*walktest.Package{
		seamPath: {Imports: []string{"net", "syscall", "unsafe"}},
		helperPath: {Imports: []string{
			"os/exec", "os/user", seamPath,
		}},
	}
	if problems := helperImportProblems(listing); len(problems) != 0 {
		t.Errorf("a helper and a seam importing nothing of the node were reported: %v", problems)
	}
	for imp, want := range map[string]string{
		moduleRoot + "/pkg/core/trust":       helperPath,
		moduleRoot + "/pkg/apps/wireguard":   helperPath,
		"golang.zx2c4.com/wireguard/tun":     helperPath,
		"gvisor.dev/gvisor/pkg/tcpip/header": seamPath,
		moduleRoot + "/pkg/libs/loops":       seamPath,
	} {
		listing[want].Imports = append(listing[want].Imports, imp)
		problems := helperImportProblems(listing)
		if len(problems) != 1 || !strings.Contains(problems[0], "imports "+imp+" ") {
			t.Errorf("%s importing %s was reported as %v, want exactly that import flagged", want, imp, problems)
		}
		listing[want].Imports = listing[want].Imports[:len(listing[want].Imports)-1]
	}
}

// importProblems reports every production import of one application package
// (or the pkg/apps table root itself) that stands above the roof, reaches a
// sibling its entry does not require, or imports raw TLS or HTTP/3 outside
// scionrpc.
func importProblems(path string, listing map[string]*walktest.Package,
	requires map[string][]string) []string {

	p := listing[path]
	if p == nil {
		return []string{path + " is not in the module's package graph"}
	}
	app := appOf(path)
	var problems []string
	for _, imp := range p.Imports {
		if aboveRoof(path, imp) {
			problems = append(problems, path+" imports "+imp+" in "+
				"production: an application package imports the core and "+
				"the libraries, never anything above the roof")
			continue
		}
		if path != roofPath {
			if sibling := appOf(imp); sibling != "" && sibling != app &&
				!slices.Contains(requires[app], sibling) {
				problems = append(problems, path+" imports "+imp+" in "+
					"production: an application imports a sibling only when its "+
					"entry requires it")
			}
		}
		if !strings.HasSuffix(path, "test") &&
			(imp == "crypto/tls" || imp == "github.com/quic-go/quic-go/http3") {
			problems = append(problems, path+" imports "+imp+" in "+
				"production: an application speaks TLS and HTTP/3 only "+
				"through pkg/libs/scionrpc")
		}
	}
	return problems
}

// appOf names the application an import path beneath the roof belongs to,
// the roof's child it sits in; a path outside the roof belongs to none.
func appOf(imp string) string {
	rest, ok := strings.CutPrefix(imp, roofPath+"/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "/")
	return name
}

// aboveRoof reports whether an import path stands above the roof for pkg.
func aboveRoof(pkg, imp string) bool {
	if pkg != roofPath && imp == roofPath {
		return true
	}
	return strings.HasPrefix(imp, moduleRoot+"/internal/") ||
		strings.HasPrefix(imp, moduleRoot+"/cmd/")
}

// TestImportRuleFixtures proves the import rule can fail: fabricated
// production imports from above the roof and of a sibling the entry does not
// require are each reported, while a required sibling, its implementation
// package, the application's own packages, and the core pass.
func TestImportRuleFixtures(t *testing.T) {
	requires := map[string][]string{
		"coordination": {"wireguard"},
		"egress":       {"wireguard"},
	}
	listing := map[string]*walktest.Package{
		roofPath + "/wireguard": {Imports: []string{
			roofPath,
			moduleRoot + "/pkg/core/controlplane",
		}},
		roofPath + "/wireguard/impl/bbolt": {Imports: []string{
			roofPath + "/wireguard",
		}},
		roofPath + "/egress": {Imports: []string{
			moduleRoot + "/internal/services",
			roofPath + "/wireguard",
		}},
		roofPath + "/voting": {Imports: []string{
			roofPath + "/coordination",
		}},
		roofPath + "/portal": {Imports: []string{
			"crypto/tls",
		}},
		roofPath + "/ping": {Imports: []string{
			"github.com/quic-go/quic-go/http3",
		}},
		roofPath: {Imports: []string{
			"crypto/tls",
			roofPath + "/wireguard",
		}},
		roofPath + "/coordination": {Imports: []string{
			roofPath + "/wireguard",
			roofPath + "/wireguard/impl/bbolt",
		}},
	}
	want := []struct {
		path string
		imp  string
	}{
		{roofPath + "/wireguard", roofPath},
		{roofPath + "/egress", moduleRoot + "/internal/services"},
		{roofPath + "/voting", roofPath + "/coordination"},
		{roofPath + "/portal", "crypto/tls"},
		{roofPath + "/ping", "github.com/quic-go/quic-go/http3"},
		{roofPath, "crypto/tls"},
	}
	for _, w := range want {
		problems := importProblems(w.path, listing, requires)
		if len(problems) != 1 || !strings.Contains(problems[0], " imports "+w.imp+" ") {
			t.Errorf("importProblems(%s) = %v, want exactly %s flagged",
				w.path, problems, w.imp)
		}
	}
	for _, path := range []string{roofPath + "/coordination", roofPath + "/wireguard/impl/bbolt"} {
		if problems := importProblems(path, listing, requires); len(problems) != 0 {
			t.Errorf("importProblems(%s) = %v, want none", path, problems)
		}
	}
}
