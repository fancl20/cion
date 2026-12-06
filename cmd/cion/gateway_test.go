package main

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/spf13/cobra"

	"github.com/fancl20/cion/pkg/apps/gateway/helper"
)

// gatewayDouble is the helper's halves as a test doubles them: the making of
// the intake records the interface asked for and hands a pipe's reading end
// over as the intake, and the starting of the node records what it was
// given, ending as the test tells it.
type gatewayDouble struct {
	made []string
	// steps is what the command did, in order: locked, made, started.
	steps      []string
	descriptor *os.File
	started    []helper.Node
	selves     []string
	err        error
}

// runGatewayCommandWith runs `cion gateway` with the arguments given over
// the halves given, and returns the command's result.
func runGatewayCommandWith(t *testing.T, args []string, halves gatewayHalves) error {
	t.Helper()
	root := &cobra.Command{Use: "cion", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(newGatewayCommandWith(halves))
	root.SetArgs(append([]string{"gateway"}, args...))
	return root.ExecuteContext(context.Background())
}

// runGatewayCommand runs `cion gateway` with the arguments given over the
// double, and returns the command's result.
func runGatewayCommand(t *testing.T, args []string, double *gatewayDouble) error {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = reader.Close()
		_ = writer.Close()
	})
	double.descriptor = reader
	return runGatewayCommandWith(t, args, gatewayHalves{
		lock: func() error {
			double.steps = append(double.steps, "locked")
			return nil
		},
		create: func(name string) (*os.File, string, error) {
			double.steps = append(double.steps, "made")
			double.made = append(double.made, name)
			return reader, "made-" + name, nil
		},
		start: func(_ context.Context, self string, intake *os.File, node helper.Node, _, _ io.Writer) error {
			double.steps = append(double.steps, "started")
			double.selves = append(double.selves, self)
			double.started = append(double.started, node)
			if intake != reader {
				t.Errorf("the node was started over another descriptor than the intake's")
			}
			return double.err
		},
	})
}

// TestGatewayCommand checks `cion gateway`: the node's command line follows
// -- and reaches the helper as given, after the interface is made, with the
// node's user read from its name; a name that is no user leaves nothing
// made; a command line without --, or not starting with run, refuses naming
// the fix; and the node's own end is the helper's.
func TestGatewayCommand(t *testing.T) {
	// The node's user is read from its name, by a lookup the test makes
	// too: whoever runs the test is a user the system knows.
	runner, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	double := &gatewayDouble{}
	nodeLine := []string{"run", "local", "--trust.domain", "net.example", "--gateway.exit", "1-ff00:0:110"}
	err = runGatewayCommand(t, append([]string{"--interface", "site0", "--node-user", runner.Username, "--"}, nodeLine...), double)
	if err != nil {
		t.Fatalf("the gateway command returned %v", err)
	}
	if diff := slices.Equal(double.made, []string{"site0"}); !diff {
		t.Errorf("the interfaces made = %v, want site0 alone", double.made)
	}
	if len(double.started) != 1 {
		t.Fatalf("the node was started %d times, want once", len(double.started))
	}
	started := double.started[0]
	if !slices.Equal(started.Args, nodeLine) || started.User == nil || started.User.Username != runner.Username {
		t.Errorf("the node was started with %v as %v, want the command line as given and the user named", started.Args, started.User)
	}
	if got := double.selves; !slices.Equal(got, []string{self}) {
		t.Errorf("the node was started from %v, want the running executable %s", got, self)
	}
	if diff := cmp.Diff([]string{"locked", "made", "started"}, double.steps); diff != "" {
		t.Errorf("what the command did, in order (-want +got):\n%s", diff)
	}

	// No user named: the node's user is the helper's to leave.
	double = &gatewayDouble{}
	if err := runGatewayCommand(t, []string{"--", "run", "local"}, double); err != nil {
		t.Fatalf("the gateway command returned %v", err)
	}
	if len(double.started) != 1 || double.started[0].User != nil {
		t.Errorf("the node was started with %v, want no user named left as none", double.started)
	}

	// A name that is no user leaves nothing made.
	double = &gatewayDouble{}
	if err := runGatewayCommand(t, []string{"--node-user", "no-such-user-for-the-test", "--", "run", "local"}, double); err == nil ||
		!strings.Contains(err.Error(), "the node's user") {
		t.Errorf("a name that is no user returned %v, want the refusal naming it", err)
	}
	if len(double.made) != 0 {
		t.Errorf("a name that is no user made %v, want nothing made", double.made)
	}

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no -- before the node's command line", []string{"run", "local"},
			"command line follows --: cion gateway"},
		{"a stray argument before --", []string{"junk", "--", "run", "local"},
			"nothing stands between"},
		{"nothing after --", []string{"--"}, "starts with run"},
		{"a command line not starting with run", []string{"--", "ping", "net.example"}, "starts with run"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			double := &gatewayDouble{}
			if err := runGatewayCommand(t, tc.args, double); err == nil ||
				!strings.Contains(err.Error(), tc.want) || len(double.made) != 0 {
				t.Errorf("the gateway command returned %v and made %v, want a refusal carrying %q before anything is made",
					err, double.made, tc.want)
			}
		})
	}
}

// TestNodeEnded checks the helper ends as the node did: a node that fails
// hands its exit status back, a node a signal ended ends the helper failing,
// and anything else is no node's end.
func TestNodeEnded(t *testing.T) {
	failing := exec.Command("sh", "-c", "exit 7").Run()
	killed := exec.Command("sh", "-c", "kill -9 $$").Run()
	for _, tc := range []struct {
		name  string
		err   error
		code  int
		ended bool
	}{
		{"a node failing in 7", failing, 7, true},
		{"a node a signal ended", killed, 1, true},
		{"no failure", nil, 0, false},
		{"a failure that is no node's", errors.New("starting the node"), 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ended *exec.ExitError
			if tc.ended && !errors.As(tc.err, &ended) {
				t.Fatalf("the test's own %v is no exit status", tc.err)
			}
			if code, ended := nodeEnded(tc.err); code != tc.code || ended != tc.ended {
				t.Errorf("nodeEnded(%v) = %d, %v; want %d, %v", tc.err, code, ended, tc.code, tc.ended)
			}
		})
	}
}

// helperPath is the helper's package: the one package of the node the
// gateway's entry may import.
const helperPath = "github.com/fancl20/cion/pkg/apps/gateway/helper"

// entryFiles are the gateway entry's own files: the command, and its lock on
// either side of the platform line.
var entryFiles = []string{"gateway.go", "privileges_linux.go", "privileges_other.go"}

// nodeFiles are the package's other files, which import the node whole.
var nodeFiles = []string{"main.go", "ping.go", "run.go", "run_core.go", "run_local.go"}

// TestGatewayEntryImportsNothingOfTheNode holds the helper's entry to the
// helper's trust. `cion gateway` lives in the node's command package, whose
// other files import the node whole, so the package cannot be held; the
// entry's own files can, each by its imports: the standard library, the
// command library, and the helper, nothing else of the node's. Every file
// of the package that is no test is the entry's or the node's own, so a
// file of the entry's cannot stand outside the rule unlisted.
func TestGatewayEntryImportsNothingOfTheNode(t *testing.T) {
	for _, name := range unlistedFiles(packageFiles(t), entryFiles, nodeFiles) {
		t.Errorf("%s is neither the entry's nor among the node's files: name it in the list it belongs to",
			name)
	}
	fset := token.NewFileSet()
	for _, name := range entryFiles {
		file, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, problem := range entryImportProblems(file.Imports) {
			t.Error(name + ": " + problem)
		}
	}
}

// packageFiles lists the package's files that are no tests, by the disk's
// own account.
func packageFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, entry := range entries {
		if name := entry.Name(); !entry.IsDir() && strings.HasSuffix(name, ".go") &&
			!strings.HasSuffix(name, "_test.go") {
			files = append(files, name)
		}
	}
	return files
}

// unlistedFiles reports, of a package's files, those that are neither the
// entry's nor the node's own.
func unlistedFiles(files, entry, node []string) []string {
	var unlisted []string
	for _, name := range files {
		if !slices.Contains(entry, name) && !slices.Contains(node, name) {
			unlisted = append(unlisted, name)
		}
	}
	return unlisted
}

// TestUnlistedFilesFixtures proves the partition can fail: on fabricated
// lists, a file of the entry's or of the node's is not reported, and one
// that is neither is — a file of the entry's left out of its list, or a
// fourth arrived.
func TestUnlistedFilesFixtures(t *testing.T) {
	files := []string{"gateway.go", "privileges_linux.go", "main.go", "run.go"}
	entry := []string{"gateway.go", "privileges_linux.go"}
	for _, tc := range []struct {
		name  string
		files []string
		entry []string
		want  []string
	}{
		{"every file one or the other", files, entry, nil},
		{"a file of the entry's left out of its list", files, []string{"gateway.go"},
			[]string{"privileges_linux.go"}},
		{"a fourth file of the entry's arrived", append(slices.Clone(files), "intake_linux.go"), entry,
			[]string{"intake_linux.go"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if diff := cmp.Diff(tc.want, unlistedFiles(tc.files, tc.entry, []string{"main.go", "run.go"})); diff != "" {
				t.Errorf("the files neither the entry's nor the node's (-want +got):\n%s", diff)
			}
		})
	}
}

// entryImportProblems reports each of an entry file's imports that is
// neither the standard library's, the command library's, nor the helper's.
func entryImportProblems(imports []*ast.ImportSpec) []string {
	var problems []string
	for _, imp := range imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			problems = append(problems, "the entry imports "+imp.Path.Value+": no import path")
			continue
		}
		if first, _, _ := strings.Cut(path, "/"); !strings.Contains(first, ".") {
			continue
		}
		if path == "github.com/spf13/cobra" || path == helperPath {
			continue
		}
		problems = append(problems, "the entry imports "+path+": the helper's "+
			"entry imports nothing of the node but the helper")
	}
	return problems
}

// TestGatewayEntryImportProblemsFixtures proves the rule can fail: on
// fabricated import lists, the standard library, the command library, and
// the helper pass, and a package of the node's and a module outside the
// standard library are each reported.
func TestGatewayEntryImportProblemsFixtures(t *testing.T) {
	spec := func(path string) *ast.ImportSpec {
		return &ast.ImportSpec{Path: &ast.BasicLit{Kind: token.STRING, Value: strconv.Quote(path)}}
	}
	passing := []*ast.ImportSpec{spec("os/user"), spec("github.com/spf13/cobra"), spec(helperPath)}
	if problems := entryImportProblems(passing); len(problems) != 0 {
		t.Errorf("an entry importing only what it may was reported: %v", problems)
	}
	for _, path := range []string{
		"github.com/fancl20/cion/pkg/apps/gateway",
		"github.com/fancl20/cion/internal/services",
		"github.com/fancl20/cion/pkg/apps/gateway/intake",
		"golang.org/x/sys/unix",
	} {
		problems := entryImportProblems(append(slices.Clone(passing), spec(path)))
		if len(problems) != 1 || !strings.Contains(problems[0], "imports "+path+":") {
			t.Errorf("an entry importing %s was reported as %v, want exactly that import", path, problems)
		}
	}
}
