package services

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/fancl20/cion/internal/walktest"
)

// TestTransportSeam walks every production Go source file across pkg/,
// internal/, and cmd/ (excluding shared *test helper packages) and enforces
// that SCION and HTTP server listeners pass exclusively through their audited
// transport seams:
//   - scionrpc.ServeEndpoint is referenced only in internal/services and pkg/libs/scionrpc.
//   - EndpointTLSConfig.WebPKI (field selector, keyed literal, or positional literal)
//     appears only in internal/services and pkg/libs/scionrpc.
//   - http3.Server / http3.Serve / http3.ListenAndServe* appear only in pkg/libs/scionrpc.
//   - http.Server / http.Serve* / http.ListenAndServe* appear only in
//     pkg/core/webpki, pkg/apps/coordination, and pkg/apps/mihomo.
//   - tls.Listen / tls.NewListener / tls.Server appear only in pkg/core/webpki.
//   - quic.Listen* and non-net .ListenEarly / .ListenAddr / .ListenAddrEarly
//     selectors appear only in pkg/libs/scionrpc; .Listen selectors appear
//     only in pkg/libs/scionrpc, on package net in pkg/core/webpki and
//     pkg/libs/underlay, and on egress/mihomo in pkg/apps and pkg/apps/mihomo
//     (where github.com/quic-go/quic-go and net.ListenConfig are also forbidden).
func TestTransportSeam(t *testing.T) {
	root := walktest.Root(t)
	fset := token.NewFileSet()
	for _, top := range []string{"pkg", "internal", "cmd"} {
		dir := filepath.Join(root, top)
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				name := d.Name()
				if name == "testdata" || strings.HasSuffix(name, "test") || path == filepath.Join(root, "internal", "testnetwork") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				t.Fatal(err)
			}
			relSlash := filepath.ToSlash(rel)
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatalf("parsing %s: %v", relSlash, err)
			}
			for _, problem := range inspectTransportSeamFile(relSlash, file) {
				t.Error(problem)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func importDefaultIdent(impPath string) string {
	switch impPath {
	case "github.com/quic-go/quic-go":
		return "quic"
	default:
		return filepath.Base(impPath)
	}
}

func auditedTransportPkg(impPath string) bool {
	switch impPath {
	case "github.com/fancl20/cion/pkg/libs/scionrpc",
		"github.com/quic-go/quic-go",
		"github.com/quic-go/quic-go/http3",
		"net",
		"net/http",
		"crypto/tls":
		return true
	default:
		return false
	}
}

func isListenMethod(sel string) bool {
	switch sel {
	case "Listen", "ListenEarly", "ListenAddr", "ListenAddrEarly":
		return true
	default:
		return false
	}
}

func inspectTransportSeamFile(relSlash string, file *ast.File) []string {
	pkgDir := filepath.ToSlash(filepath.Dir(relSlash))
	imports := make(map[string]string) // local alias -> import path
	var problems []string
	for _, imp := range file.Imports {
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			problems = append(problems, relSlash+": invalid import literal "+imp.Path.Value)
			continue
		}
		if imp.Name != nil && imp.Name.Name == "." && auditedTransportPkg(impPath) {
			problems = append(problems, relSlash+": dot-imports audited transport package "+impPath)
			continue
		}
		if impPath == "github.com/quic-go/quic-go" && (pkgDir == "pkg/apps" || pkgDir == "pkg/apps/mihomo") {
			problems = append(problems, relSlash+": imports github.com/quic-go/quic-go in "+pkgDir)
		}
		local := importDefaultIdent(impPath)
		if imp.Name != nil && imp.Name.Name != "_" {
			local = imp.Name.Name
		}
		imports[local] = impPath
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			sel := node.Sel.Name
			if sel == "WebPKI" && pkgDir != "internal/services" && pkgDir != "pkg/libs/scionrpc" {
				problems = append(problems, relSlash+": references .WebPKI outside internal/services")
			}
			var targetPkg string
			if pkgIdent, ok := node.X.(*ast.Ident); ok {
				targetPkg = imports[pkgIdent.Name]
				switch targetPkg {
				case "github.com/fancl20/cion/pkg/libs/scionrpc":
					if sel == "ServeEndpoint" && pkgDir != "internal/services" && pkgDir != "pkg/libs/scionrpc" {
						problems = append(problems, relSlash+": references scionrpc.ServeEndpoint outside internal/services")
					}
				case "github.com/quic-go/quic-go/http3":
					if (sel == "Server" || sel == "Serve" || strings.HasPrefix(sel, "ListenAndServe")) &&
						pkgDir != "pkg/libs/scionrpc" {
						problems = append(problems, relSlash+": references http3."+sel+" outside pkg/libs/scionrpc")
					}
				case "net/http":
					if (sel == "Server" || sel == "Serve" || sel == "ServeTLS" ||
						sel == "ListenAndServe" || sel == "ListenAndServeTLS") && !allowedHTTPServerPkg(pkgDir) {
						problems = append(problems, relSlash+": references http."+sel+" outside audited HTTP server packages")
					}
				case "crypto/tls":
					if (sel == "Listen" || sel == "NewListener" || sel == "Server") && pkgDir != "pkg/core/webpki" {
						problems = append(problems, relSlash+": references tls."+sel+" outside pkg/core/webpki")
					}
				case "github.com/quic-go/quic-go":
					if isListenMethod(sel) && pkgDir != "pkg/libs/scionrpc" {
						problems = append(problems, relSlash+": references quic."+sel+" outside pkg/libs/scionrpc")
					}
				case "net":
					if sel == "ListenConfig" && pkgDir != "pkg/libs/underlay" && pkgDir != "pkg/core/webpki" {
						problems = append(problems, relSlash+": references net.ListenConfig outside audited listener packages")
					}
				}
			}
			if isListenMethod(sel) && !allowedListenSelector(pkgDir, sel, targetPkg) {
				problems = append(problems, relSlash+": references ."+sel+" outside audited listener packages")
			}
		case *ast.CallExpr:
			if fn, ok := node.Fun.(*ast.Ident); ok {
				if fn.Name == "ServeEndpoint" && pkgDir != "pkg/libs/scionrpc" {
					problems = append(problems, relSlash+": calls ServeEndpoint outside internal/services and pkg/libs/scionrpc")
				}
			}
		case *ast.CompositeLit:
			isEndpointTLS := false
			switch typ := node.Type.(type) {
			case *ast.SelectorExpr:
				if pkgIdent, ok := typ.X.(*ast.Ident); ok &&
					imports[pkgIdent.Name] == "github.com/fancl20/cion/pkg/libs/scionrpc" &&
					typ.Sel.Name == "EndpointTLSConfig" {
					isEndpointTLS = true
				}
			case *ast.Ident:
				if typ.Name == "EndpointTLSConfig" {
					isEndpointTLS = true
				}
			}
			if isEndpointTLS && pkgDir != "internal/services" && pkgDir != "pkg/libs/scionrpc" {
				for _, elt := range node.Elts {
					kv, keyed := elt.(*ast.KeyValueExpr)
					if !keyed {
						problems = append(problems, relSlash+": constructs positional EndpointTLSConfig outside internal/services")
						break
					}
					if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "WebPKI" {
						problems = append(problems, relSlash+": sets EndpointTLSConfig.WebPKI outside internal/services")
					}
				}
			}
		}
		return true
	})
	return problems
}

func allowedHTTPServerPkg(pkgDir string) bool {
	switch pkgDir {
	case "pkg/core/webpki", "pkg/apps/coordination", "pkg/apps/mihomo":
		return true
	default:
		return false
	}
}

func allowedListenSelector(pkgDir, sel, targetPkg string) bool {
	if pkgDir == "pkg/libs/scionrpc" {
		return true
	}
	if sel != "Listen" {
		return false
	}
	switch pkgDir {
	case "pkg/core/webpki", "pkg/libs/underlay":
		return targetPkg == "net"
	case "pkg/apps", "pkg/apps/mihomo":
		return targetPkg == ""
	default:
		return false
	}
}

// TestTransportSeamFixtures verifies that each transport-seam rule rejects a
// synthetic violating file while allowing the audited seam packages.
func TestTransportSeamFixtures(t *testing.T) {
	fset := token.NewFileSet()
	cases := []struct {
		name string
		rel  string
		src  string
		want string
	}{
		{
			name: "ServeEndpoint call outside internal/services",
			rel:  "pkg/apps/voting/bad.go",
			src: `package voting
import "github.com/fancl20/cion/pkg/libs/scionrpc"
func bad() { _ = scionrpc.ServeEndpoint(nil, nil, scionrpc.Endpoint{}, nil) }`,
			want: "scionrpc.ServeEndpoint",
		},
		{
			name: "ServeEndpoint function value outside internal/services",
			rel:  "pkg/apps/voting/bad_fn.go",
			src: `package voting
import "github.com/fancl20/cion/pkg/libs/scionrpc"
var fn = scionrpc.ServeEndpoint`,
			want: "scionrpc.ServeEndpoint",
		},
		{
			name: "EndpointTLSConfig.WebPKI keyed literal outside internal/services",
			rel:  "pkg/apps/wireguard/bad.go",
			src: `package wireguard
import "github.com/fancl20/cion/pkg/libs/scionrpc"
var _ = scionrpc.EndpointTLSConfig{WebPKI: nil}`,
			want: "EndpointTLSConfig.WebPKI",
		},
		{
			name: "EndpointTLSConfig positional literal outside internal/services",
			rel:  "pkg/apps/wireguard/bad_pos.go",
			src: `package wireguard
import "github.com/fancl20/cion/pkg/libs/scionrpc"
var _ = scionrpc.EndpointTLSConfig{nil, nil, "", nil}`,
			want: "positional EndpointTLSConfig",
		},
		{
			name: "EndpointTLSConfig.WebPKI field assignment outside internal/services",
			rel:  "pkg/apps/wireguard/bad_assign.go",
			src: `package wireguard
import "github.com/fancl20/cion/pkg/libs/scionrpc"
func bad(cfg *scionrpc.EndpointTLSConfig) { cfg.WebPKI = nil }`,
			want: "references .WebPKI",
		},
		{
			name: "http3.Server var declaration outside scionrpc",
			rel:  "pkg/core/controlplane/bad.go",
			src: `package controlplane
import "github.com/quic-go/quic-go/http3"
var _ http3.Server`,
			want: "http3.Server",
		},
		{
			name: "http3.Serve outside scionrpc",
			rel:  "pkg/core/webpki/bad_h3.go",
			src: `package webpki
import "github.com/quic-go/quic-go/http3"
var _ = http3.Serve`,
			want: "http3.Serve",
		},
		{
			name: "http.Server via raw-string import outside audited packages",
			rel:  "pkg/modules/topology/impl/measured/bad.go",
			src:  "package measured\nimport `net/http`\nvar _ http.Server",
			want: "http.Server",
		},
		{
			name: "tls.NewListener outside webpki",
			rel:  "pkg/apps/portal/bad.go",
			src: `package portal
import "crypto/tls"
var _ = tls.NewListener`,
			want: "tls.NewListener",
		},
		{
			name: "quic.Listen inside webpki",
			rel:  "pkg/core/webpki/bad.go",
			src: `package webpki
import "github.com/quic-go/quic-go"
func bad() { _, _ = quic.Listen(nil, nil, nil) }`,
			want: "quic.Listen",
		},
		{
			name: "quic.Transport.Listen inside webpki",
			rel:  "pkg/core/webpki/bad_qt.go",
			src: `package webpki
import "github.com/quic-go/quic-go"
func bad(qt *quic.Transport) { _, _ = qt.Listen(nil, nil) }`,
			want: "references .Listen",
		},
		{
			name: "quic import in pkg/apps/mihomo",
			rel:  "pkg/apps/mihomo/bad_quic.go",
			src: `package mihomo
import "github.com/quic-go/quic-go"
func bad(qt *quic.Transport) { _, _ = qt.Listen(nil, nil) }`,
			want: "imports github.com/quic-go/quic-go",
		},
		{
			name: "net.ListenConfig in pkg/apps/mihomo",
			rel:  "pkg/apps/mihomo/bad_lc.go",
			src: `package mihomo
import "net"
func bad() { _, _ = (&net.ListenConfig{}).Listen(nil, "tcp", ":0") }`,
			want: "net.ListenConfig",
		},
		{
			name: "quic.ListenAddr outside scionrpc",
			rel:  "pkg/core/controlplane/bad_addr.go",
			src: `package controlplane
import "github.com/quic-go/quic-go"
func bad() { _, _ = quic.ListenAddr("", nil, nil) }`,
			want: "quic.ListenAddr",
		},
		{
			name: "quic.Transport.Listen method value outside scionrpc",
			rel:  "pkg/core/controlplane/bad2.go",
			src: `package controlplane
import "github.com/quic-go/quic-go"
func bad(qt *quic.Transport) { _ = qt.Listen }`,
			want: "references .Listen",
		},
		{
			name: "dot import of audited transport package via raw-string literal",
			rel:  "pkg/apps/portal/bad_dot.go",
			src:  "package portal\nimport . `net`",
			want: "dot-imports",
		},
		{
			name: "audited internal/services ServeEndpoint and WebPKI allowed",
			rel:  "internal/services/ok.go",
			src: `package services
import "github.com/fancl20/cion/pkg/libs/scionrpc"
func ok() {
	_ = scionrpc.ServeEndpoint(nil, nil, scionrpc.Endpoint{}, scionrpc.EndpointTLS(scionrpc.EndpointTLSConfig{WebPKI: nil}))
}`,
			want: "",
		},
		{
			name: "net.Listen in webpki allowed",
			rel:  "pkg/core/webpki/ok.go",
			src: `package webpki
import "net"
func ok() { _, _ = net.Listen("tcp", ":80") }`,
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file, err := parser.ParseFile(fset, tc.rel, tc.src, 0)
			if err != nil {
				t.Fatal(err)
			}
			got := inspectTransportSeamFile(tc.rel, file)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected problems: %v", got)
				}
				return
			}
			found := false
			for _, p := range got {
				found = found || strings.Contains(p, tc.want)
			}
			if !found {
				t.Fatalf("inspectTransportSeamFile(%s) = %v, want substring %q", tc.rel, got, tc.want)
			}
		})
	}
}
