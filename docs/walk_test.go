// Package docs verifies the repository's documentation and governance tree
// against /docs/02-specs/governance.md: the repository path partition and
// numbered /docs/ layout, derived-entrypoint purity and the agent
// entrypoint's routing, /docs/00-intent/ and /docs/02-specs/ modality and
// citation invariants, /proto/ and Layer 3 bridge-citation bans, contiguous
// 0000..N ADR and Change numbering, MADR and Change schemas, non-empty
// required sections, active-ADR hygiene, bidirectional supersession
// integrity, and HEAD root-relative link resolution.
package docs

import (
	"bytes"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/fancl20/cion/internal/walktest"
)

var (
	allowedRootEntries = map[string]bool{
		".devcontainer": true,
		".git":          true,
		".github":       true,
		".gitignore":    true,
		".gitmodules":   true,
		"AGENTS.md":     true,
		"LICENSE":       true,
		"README.md":     true,
		"buf.gen.yaml":  true,
		"cmd":           true,
		"docs":          true,
		"go.mod":        true,
		"go.sum":        true,
		"internal":      true,
		"pkg":           true,
		"proto":         true,
	}
	docsSubdirs = []string{"00-intent", "01-adrs", "02-specs", "03-changes", "99-external"}
	intentH2s   = []string{"Domain model", "Reasoning axioms"}
	adrH2s      = []string{
		"Context and problem statement",
		"Decision drivers",
		"Considered options",
		"Decision outcome",
		"Pros and cons of the options",
	}
	changeH2s = []string{
		"Summary",
		"Motivation",
		"Design",
		"Alternatives",
		"Verification",
	}
	skipLayer3Exact = map[string]bool{
		".gitignore":  true,
		".gitmodules": true,
		"AGENTS.md":   true,
		"LICENSE":     true,
		"README.md":   true,
		"go.sum":      true,
	}

	rfc2119Re            = regexp.MustCompile(`\b(MUST|REQUIRED|SHALL|SHOULD|RECOMMENDED|MAY|OPTIONAL)\b`)
	recordFileRe         = regexp.MustCompile(`^(\d{4})-[a-z0-9-]+\.md$`)
	dateRe               = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	intentLinkItemRe     = regexp.MustCompile(`^\[[A-Za-z0-9 _-]+\]\((/docs/00-intent/([a-z0-9-]+)\.md)\)$`)
	specLinkItemRe       = regexp.MustCompile(`^\[[A-Za-z0-9 _-]+\]\((/docs/02-specs/([a-z0-9-]+)\.md)\)$`)
	adrLinkItemRe        = regexp.MustCompile(`^\[ADR-(\d{4})\]\((/docs/01-adrs/(\d{4})-[a-z0-9-]+\.md)\)$`)
	refLinkDefRe         = regexp.MustCompile(`^\s{0,3}\[[^\]]+\]:\s*(?:<([^>\s]+)>|([^\s"'(]+))(?:\s+(?:"[^"]*"|'[^']*'|\([^)]*\)))?\s*$`)
	placeholderTokenRe   = regexp.MustCompile(`\b(ADRs?[- ]?(NNNN|MMMM)|Changes?[- ]?(NNNN|MMMM)|proposals?[- ]?(NNNN|MMMM))\b|/?docs/(01-adrs|03-changes)/(NNNN|MMMM)(-[a-z0-9-]+)?(\.md)?`)
	specCiteRe           = regexp.MustCompile(`(?i)\b(ADRs?(?:[- \t]+#?|\s*#)?\d{1,4}|Changes?(?:-\d{1,4}|\s+#\d{1,4}|[- \t]+0\d{1,3}|[- \t]+\d{4})|Change\d{4}|proposals?(?:-\d{1,4}|\s+#\d{1,4}|[- \t]+0\d{1,3}|[- \t]+\d{4})|proposals?\d{4})\b`)
	codeBridgePathRe     = regexp.MustCompile(`(^|[\s"'(` + "`" + `<\[])/?docs/(01-adrs|03-changes)\b`)
	specificBridgePathRe = regexp.MustCompile(`/?docs/(01-adrs|03-changes)/\d+\b`)
	intentLeakRe         = regexp.MustCompile(`(\b(docs/)?(01-adrs|02-specs|03-changes|99-external)\b|(/(pkg|internal|cmd|proto)\b|\b(pkg|internal|cmd|proto)/)|[A-Za-z0-9_/-]+\.(go|proto|yaml|yml|html|css|js|sh)\b|\b(go\.mod|go\.sum|buf\.gen\.yaml)\b|\.(github|devcontainer)\b|\b(Test|Benchmark|Fuzz)[A-Z][A-Za-z0-9_]*\b|--[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*)`)
	activeCodeRe         = regexp.MustCompile(`((/(pkg|internal|cmd|proto)\b|\b(pkg|internal|cmd|proto)/)|[A-Za-z0-9_/-]+\.(go|proto|yaml|yml|html|css|js|sh)\b|\b(go\.mod|go\.sum|buf\.gen\.yaml)\b|\.(github|devcontainer)\b|\b(Test|Benchmark|Fuzz)[A-Z][A-Za-z0-9_]*\b|--[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*)`)
	activeChangeCiteRe   = regexp.MustCompile(`(?i)\b(Changes?(?:-\d{1,4}|\s+#\d{1,4}|[- ]+0\d{1,3}|[- ]+\d{4})|Change\d{4}|proposals?(?:-\d{1,4}|\s+#\d{1,4}|[- ]+0\d{1,3}|[- ]+\d{4})|proposals?\d{4})\b|/?docs/03-changes\b`)
)

type adrInfo struct {
	num          int
	id           string
	rel          string
	statusKind   string // proposed, accepted, rejected, superseded, retired
	supersededBy []string
	supersedes   []string
}

type changeInfo struct {
	num    int
	id     string
	rel    string
	status string // proposed, implemented, rejected
	adrs   []string
}

type mdSection struct {
	level   int // 2 or 3
	title   string
	hasBody bool
}

// TestWalk asserts all mechanically decidable HEAD-tree invariants of
// /docs/02-specs/governance.md across the repository.
func TestWalk(t *testing.T) {
	for _, p := range walkRepo(t, walktest.Root(t)) {
		t.Error(p)
	}
}

func walkRepo(t *testing.T, root string) []string {
	t.Helper()
	var problems []string

	// 1. Check top-level repository partition.
	rootEntries, err := os.ReadDir(root)
	if err != nil {
		return []string{fmt.Sprintf("root: %v", err)}
	}
	for _, e := range rootEntries {
		if !allowedRootEntries[e.Name()] {
			problems = append(problems, e.Name()+": unpartitioned top-level path outside /docs/02-specs/governance.md")
		}
	}

	// 2. Check derived root entrypoints (README.md, AGENTS.md) and that the
	// agent entrypoint routes to every intent and specification document.
	for _, name := range []string{"README.md", "AGENTS.md"} {
		full := filepath.Join(root, name)
		lines, ok := readLines(t, full)
		if !ok {
			problems = append(problems, name+": missing required root entrypoint")
			continue
		}
		if len(lines) == 0 || !strings.HasPrefix(lines[0], "# ") {
			problems = append(problems, name+": must start with an H1 title")
		}
		for i, rawLine := range lines {
			lineNo := i + 1
			if m := rfc2119Re.FindString(rawLine); m != "" {
				problems = append(problems, fmt.Sprintf("%s:%d: derived entrypoint contains RFC 2119 keyword %s", name, lineNo, m))
			}
			if m := specCiteRe.FindString(rawLine); m != "" {
				problems = append(problems, fmt.Sprintf("%s:%d: derived entrypoint cites specific record %q", name, lineNo, m))
			} else if i+1 < len(lines) {
				if m := specCiteRe.FindString(rawLine + " " + lines[i+1]); m != "" {
					problems = append(problems, fmt.Sprintf("%s:%d: derived entrypoint cites wrapped record %q", name, lineNo, m))
				}
			}
			if m := codeBridgePathRe.FindString(rawLine); m != "" {
				problems = append(problems, fmt.Sprintf("%s:%d: derived entrypoint references bridge path %q", name, lineNo, strings.TrimSpace(m)))
			}
		}
		for _, link := range extractDocLinks(lines) {
			if strings.HasPrefix(link.text, "/docs/01-adrs") || strings.HasPrefix(link.text, "/docs/03-changes") {
				problems = append(problems, fmt.Sprintf("%s:%d: derived entrypoint links to bridge path %s", name, link.lineNo, link.text))
			}
		}
	}
	problems = append(problems, checkAgentRouting(t, root)...)

	// 3. Check /docs/ top-level layout.
	docsDir := filepath.Join(root, "docs")
	entries, err := os.ReadDir(docsDir)
	if err != nil {
		return append(problems, fmt.Sprintf("docs: %v", err))
	}
	var seenDirs []string
	for _, e := range entries {
		if e.IsDir() {
			seenDirs = append(seenDirs, e.Name())
			if !slices.Contains(docsSubdirs, e.Name()) {
				problems = append(problems, "docs/"+e.Name()+": unexpected directory under /docs/")
			}
			continue
		}
		if e.Name() != "walk_test.go" {
			problems = append(problems, "docs/"+e.Name()+": unexpected file at /docs/ root (only walk_test.go is permitted)")
		}
	}
	for _, want := range docsSubdirs {
		if !slices.Contains(seenDirs, want) {
			problems = append(problems, "docs/"+want+": missing required directory")
		}
	}

	// 4. Check /docs/00-intent/ and /docs/02-specs/.
	problems = append(problems, checkIntentDir(t, root)...)
	problems = append(problems, checkSpecsDir(t, root)...)

	// 5. Check ADR and Change directories plus cross-graph integrity.
	adrs, adrProbs := checkADRsDir(t, root)
	problems = append(problems, adrProbs...)

	changes, chgProbs := checkChangesDir(t, root)
	problems = append(problems, chgProbs...)

	problems = append(problems, checkGraphIntegrity(adrs, changes)...)

	// 6. Check Markdown link hygiene and HEAD resolution across all non-external Markdown files.
	problems = append(problems, checkAllLinks(t, root, adrs)...)

	// 7. Check bridge-citation bans in non-vendored /proto/ and Layer 3 files.
	problems = append(problems, checkCodeAndProtoComments(t, root)...)

	return problems
}

// checkAgentRouting reports each entry under /docs/00-intent/ and
// /docs/02-specs/ — in a conforming tree, each document — that no link in
// AGENTS.md routes to, neither by naming the entry nor by naming its
// directory.
func checkAgentRouting(t *testing.T, root string) []string {
	t.Helper()
	var problems []string
	lines, ok := readLines(t, filepath.Join(root, "AGENTS.md"))
	if !ok {
		return nil
	}
	routed := make(map[string]bool)
	for _, link := range extractDocLinks(lines) {
		target, _, _ := strings.Cut(link.text, "#")
		target = strings.TrimSuffix(target, "/")
		if target != "" {
			routed[target] = true
		}
	}
	for _, dir := range []string{"00-intent", "02-specs"} {
		entries, err := os.ReadDir(filepath.Join(root, "docs", dir))
		if err != nil {
			continue // a missing directory is reported by the layout checks
		}
		for _, e := range entries {
			doc := "/docs/" + dir + "/" + e.Name()
			if !routed["/docs/"+dir] && !routed[doc] {
				problems = append(problems, "AGENTS.md: does not route to "+doc+" by link or by directory")
			}
		}
	}
	return problems
}

func checkIntentDir(t *testing.T, root string) []string {
	t.Helper()
	var problems []string
	dir := filepath.Join(root, "docs", "00-intent")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{fmt.Sprintf("docs/00-intent: %v", err)}
	}
	hasGov := false
	for _, e := range entries {
		rel := "docs/00-intent/" + e.Name()
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") || e.Name() == "README.md" {
			problems = append(problems, rel+": only domain .md files are permitted in docs/00-intent")
			continue
		}
		if e.Name() == "governance.md" {
			hasGov = true
		}
		lines, _ := readLines(t, filepath.Join(dir, e.Name()))
		if len(lines) == 0 || !strings.HasPrefix(lines[0], "# ") {
			problems = append(problems, rel+":1: must start with # H1")
			continue
		}
		tocIdx := indexOfLine(lines, "[TOC]")
		if tocIdx < 0 {
			problems = append(problems, rel+": missing [TOC]")
			continue
		}
		hasIntro := false
		for _, l := range lines[1:tocIdx] {
			if strings.TrimSpace(l) != "" {
				hasIntro = true
			}
		}
		if !hasIntro {
			problems = append(problems, rel+": missing context sentence before [TOC]")
		}
		secs, firstH2 := parseSections(lines)
		if firstH2 >= 0 && tocIdx > firstH2 {
			problems = append(problems, rel+": [TOC] must appear before first H2")
		}
		h2s, emptyH2s := h2Summary(secs)
		if !slices.Equal(h2s, intentH2s) {
			problems = append(problems, fmt.Sprintf("%s: H2 sections = %v, want %v", rel, h2s, intentH2s))
		}
		for _, eh := range emptyH2s {
			problems = append(problems, fmt.Sprintf("%s: empty H2 section %q", rel, eh))
		}
		for i, rawLine := range lines {
			lineNo := i + 1
			if m := rfc2119Re.FindString(rawLine); m != "" {
				problems = append(problems, fmt.Sprintf("%s:%d: uppercase RFC 2119 keyword %s forbidden in 00-intent", rel, lineNo, m))
			}
			if m := intentLeakRe.FindString(rawLine); m != "" {
				problems = append(problems, fmt.Sprintf("%s:%d: downstream path reference %q forbidden in 00-intent", rel, lineNo, strings.TrimSpace(m)))
			}
			if m := specCiteRe.FindString(rawLine); m != "" {
				problems = append(problems, fmt.Sprintf("%s:%d: historical record citation %q forbidden in 00-intent", rel, lineNo, m))
			} else if i+1 < len(lines) {
				if m := specCiteRe.FindString(rawLine + " " + lines[i+1]); m != "" {
					problems = append(problems, fmt.Sprintf("%s:%d: wrapped historical record citation %q forbidden in 00-intent", rel, lineNo, m))
				}
			}
		}
	}
	if !hasGov {
		problems = append(problems, "docs/00-intent: missing required governance.md")
	}
	return problems
}

func checkSpecsDir(t *testing.T, root string) []string {
	t.Helper()
	var problems []string
	dir := filepath.Join(root, "docs", "02-specs")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{fmt.Sprintf("docs/02-specs: %v", err)}
	}
	hasGov := false
	for _, e := range entries {
		rel := "docs/02-specs/" + e.Name()
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") || e.Name() == "README.md" {
			problems = append(problems, rel+": only specification .md files are permitted in docs/02-specs")
			continue
		}
		if e.Name() == "governance.md" {
			hasGov = true
		}
		lines, _ := readLines(t, filepath.Join(dir, e.Name()))
		if len(lines) == 0 || !strings.HasPrefix(lines[0], "# ") {
			problems = append(problems, rel+":1: must start with # H1")
			continue
		}
		tocIdx := indexOfLine(lines, "[TOC]")
		_, firstH2 := parseSections(lines)
		if tocIdx < 0 || (firstH2 >= 0 && tocIdx > firstH2) {
			problems = append(problems, rel+": missing [TOC] before first H2")
			continue
		}
		preTOC := strings.Join(lines[:tocIdx], "\n")
		if !strings.Contains(preTOC, "RFC 2119") || !strings.Contains(preTOC, "RFC 8174") {
			problems = append(problems, rel+": missing RFC 2119 / RFC 8174 boilerplate before [TOC]")
		}
		hasIntentPreambleLink := false
		hasGovIntentLink := false
		for _, link := range extractDocLinks(lines[:tocIdx]) {
			targetPath, _, _ := strings.Cut(link.text, "#")
			if strings.HasPrefix(targetPath, "/docs/00-intent/") && strings.HasSuffix(targetPath, ".md") {
				hasIntentPreambleLink = true
			}
			if targetPath == "/docs/00-intent/governance.md" {
				hasGovIntentLink = true
			}
		}
		if e.Name() == "governance.md" {
			if !hasGovIntentLink {
				problems = append(problems, rel+": missing /docs/00-intent/governance.md link before [TOC]")
			}
		} else if !hasIntentPreambleLink {
			problems = append(problems, rel+": missing upstream /docs/00-intent/ link before [TOC]")
		}
		maskLine := func(s string) string {
			if e.Name() == "governance.md" {
				return placeholderTokenRe.ReplaceAllString(s, "")
			}
			return s
		}
		for i, rawLine := range lines {
			lineNo := i + 1
			unmasked := maskLine(rawLine)
			if m := specCiteRe.FindString(unmasked); m != "" {
				problems = append(problems, fmt.Sprintf("%s:%d: living specification cites historical record %q", rel, lineNo, m))
			} else if i+1 < len(lines) {
				if m := specCiteRe.FindString(unmasked + " " + maskLine(lines[i+1])); m != "" {
					problems = append(problems, fmt.Sprintf("%s:%d: living specification cites wrapped historical record %q", rel, lineNo, m))
				}
			}
			if e.Name() == "governance.md" {
				if m := specificBridgePathRe.FindString(unmasked); m != "" {
					problems = append(problems, fmt.Sprintf("%s:%d: living specification cites specific bridge path %q", rel, lineNo, m))
				}
			} else if m := codeBridgePathRe.FindString(unmasked); m != "" {
				problems = append(problems, fmt.Sprintf("%s:%d: domain specification references bridge path %q", rel, lineNo, strings.TrimSpace(m)))
			}
		}
		for _, link := range extractDocLinks(lines) {
			if strings.HasPrefix(link.text, "/docs/01-adrs") || strings.HasPrefix(link.text, "/docs/03-changes") {
				problems = append(problems, fmt.Sprintf("%s:%d: living specification links to bridge path %s", rel, link.lineNo, link.text))
			}
		}
	}
	if !hasGov {
		problems = append(problems, "docs/02-specs: missing required governance.md")
	}
	return problems
}

func checkADRsDir(t *testing.T, root string) (map[string]*adrInfo, []string) {
	t.Helper()
	adrs := make(map[string]*adrInfo)
	var problems []string
	dir := filepath.Join(root, "docs", "01-adrs")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return adrs, []string{fmt.Sprintf("docs/01-adrs: %v", err)}
	}

	var nums []int
	for _, e := range entries {
		rel := "docs/01-adrs/" + e.Name()
		if e.IsDir() {
			problems = append(problems, rel+": directories forbidden in docs/01-adrs")
			continue
		}
		if e.Name() == "README.md" {
			problems = append(problems, rel+": README.md index files forbidden in docs/01-adrs")
			continue
		}
		m := recordFileRe.FindStringSubmatch(e.Name())
		if m == nil {
			problems = append(problems, rel+": filename must match NNNN-kebab-case-slug.md")
			continue
		}
		id := m[1]
		num, _ := strconv.Atoi(id)
		nums = append(nums, num)

		lines, _ := readLines(t, filepath.Join(dir, e.Name()))
		if len(lines) == 0 || !strings.HasPrefix(lines[0], "# ") {
			problems = append(problems, rel+":1: must start with # H1")
			continue
		}
		tocIdx := indexOfLine(lines, "[TOC]")
		if tocIdx < 0 {
			problems = append(problems, rel+": missing [TOC]")
			continue
		}
		meta, keys, metaProbs := parseBullets(rel, lines[1:tocIdx])
		problems = append(problems, metaProbs...)

		wantOrder := []string{"Status", "Date"}
		if _, hasInt := meta["Intents"]; hasInt {
			wantOrder = append(wantOrder, "Intents")
		}
		if _, hasSpecs := meta["Specs"]; hasSpecs {
			wantOrder = append(wantOrder, "Specs")
		}
		if _, hasSup := meta["Supersedes"]; hasSup {
			wantOrder = append(wantOrder, "Supersedes")
		}
		if !slices.Equal(keys, wantOrder) {
			problems = append(problems, fmt.Sprintf("%s: metadata keys = %v, want %v", rel, keys, wantOrder))
		}

		info := &adrInfo{num: num, id: id, rel: rel}
		if statusRaw, hasStatus := meta["Status"]; hasStatus {
			switch {
			case statusRaw == "proposed", statusRaw == "accepted", statusRaw == "rejected", statusRaw == "retired":
				info.statusKind = statusRaw
			case strings.HasPrefix(statusRaw, "superseded by "):
				info.statusKind = "superseded"
				rest := strings.TrimPrefix(statusRaw, "superseded by ")
				targets, probs := parseADRLinkList(rel, "Status", rest)
				problems = append(problems, probs...)
				info.supersededBy = targets
			default:
				problems = append(problems, rel+": invalid Status value: "+statusRaw)
			}
		}

		if d, ok := meta["Date"]; !ok || !dateRe.MatchString(d) {
			problems = append(problems, rel+": Date metadata must match YYYY-MM-DD")
		}
		var intentTargets []string
		if intentsRaw, ok := meta["Intents"]; ok {
			targets, probs := parseIntentLinkList(root, rel, intentsRaw, info.statusKind == "proposed" || info.statusKind == "accepted")
			problems = append(problems, probs...)
			intentTargets = targets
		}
		if specsRaw, ok := meta["Specs"]; ok {
			_, probs := parseSpecLinkList(root, rel, specsRaw, info.statusKind == "proposed" || info.statusKind == "accepted" || info.statusKind == "rejected")
			problems = append(problems, probs...)
		} else if info.statusKind == "accepted" {
			problems = append(problems, rel+": accepted ADR must include Specs metadata")
		}
		if sup, ok := meta["Supersedes"]; ok {
			targets, probs := parseADRLinkList(rel, "Supersedes", sup)
			problems = append(problems, probs...)
			for _, tid := range targets {
				tnum, _ := strconv.Atoi(tid)
				if tnum >= num {
					problems = append(problems, fmt.Sprintf("%s: Supersedes target ADR-%s must satisfy %s < %s", rel, tid, tid, id))
				}
			}
			info.supersedes = targets
		}

		secs, firstH2 := parseSections(lines)
		if firstH2 >= 0 && tocIdx > firstH2 {
			problems = append(problems, rel+": [TOC] must appear before first H2")
		}
		h2s, emptyH2s := h2Summary(secs)
		if !slices.Equal(h2s, adrH2s) {
			problems = append(problems, fmt.Sprintf("%s: H2 sections = %v, want %v", rel, h2s, adrH2s))
		}
		for _, eh := range emptyH2s {
			problems = append(problems, fmt.Sprintf("%s: empty H2 section %q", rel, eh))
		}
		if !validConsequenceH3s(secs) {
			problems = append(problems, rel+": Decision outcome must contain non-empty ### Positive consequences and ### Negative consequences")
		}

		// Active ADRs: check H1 title and all body lines (including fenced blocks) for Layer 3 / proto / flag / Change leaks.
		if info.statusKind == "proposed" || info.statusKind == "accepted" {
			checkActiveLine := func(lineNo int, rawLine string) {
				if hit := activeCodeRe.FindString(rawLine); hit != "" {
					problems = append(problems, fmt.Sprintf("%s:%d: active ADR references Layer 3/proto/test/flag %q", rel, lineNo, strings.TrimSpace(hit)))
				}
				if hit := activeChangeCiteRe.FindString(rawLine); hit != "" {
					problems = append(problems, fmt.Sprintf("%s:%d: active ADR references Change record %q", rel, lineNo, hit))
				}
			}
			checkActiveLine(1, lines[0])
			bodySlice := lines[tocIdx+1:]
			for idx, rawLine := range bodySlice {
				lineNo := tocIdx + 2 + idx
				checkActiveLine(lineNo, rawLine)
				if idx+1 < len(bodySlice) && activeChangeCiteRe.FindString(rawLine) == "" && activeChangeCiteRe.FindString(bodySlice[idx+1]) == "" {
					if hit := activeChangeCiteRe.FindString(rawLine + " " + bodySlice[idx+1]); hit != "" {
						problems = append(problems, fmt.Sprintf("%s:%d: active ADR references wrapped Change record %q", rel, lineNo, hit))
					}
				}
			}
			bodyLinks := make(map[string]bool)
			for _, link := range extractDocLinks(lines[tocIdx+1:]) {
				targetPath, _, _ := strings.Cut(link.text, "#")
				bodyLinks[targetPath] = true
			}
			for _, it := range intentTargets {
				if !bodyLinks[it] {
					problems = append(problems, fmt.Sprintf("%s: active ADR body omits link to declared intent %s", rel, it))
				}
			}
		}

		adrs[id] = info
	}

	problems = append(problems, checkContiguous("docs/01-adrs", nums)...)
	return adrs, problems
}

func checkChangesDir(t *testing.T, root string) (map[string]*changeInfo, []string) {
	t.Helper()
	changes := make(map[string]*changeInfo)
	var problems []string
	dir := filepath.Join(root, "docs", "03-changes")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return changes, []string{fmt.Sprintf("docs/03-changes: %v", err)}
	}

	var nums []int
	hasGitkeep := false
	for _, e := range entries {
		rel := "docs/03-changes/" + e.Name()
		if e.IsDir() {
			problems = append(problems, rel+": directories forbidden in docs/03-changes")
			continue
		}
		if e.Name() == "README.md" {
			problems = append(problems, rel+": README.md index files forbidden in docs/03-changes")
			continue
		}
		if e.Name() == ".gitkeep" {
			hasGitkeep = true
			if b, readErr := os.ReadFile(filepath.Join(dir, e.Name())); readErr == nil && len(b) > 0 {
				problems = append(problems, rel+": .gitkeep must be empty")
			}
			continue
		}
		m := recordFileRe.FindStringSubmatch(e.Name())
		if m == nil {
			problems = append(problems, rel+": filename must match NNNN-kebab-case-slug.md")
			continue
		}
		id := m[1]
		num, _ := strconv.Atoi(id)
		nums = append(nums, num)

		lines, _ := readLines(t, filepath.Join(dir, e.Name()))
		if len(lines) == 0 || !strings.HasPrefix(lines[0], "# ") {
			problems = append(problems, rel+":1: must start with # H1")
			continue
		}
		tocIdx := indexOfLine(lines, "[TOC]")
		if tocIdx < 0 {
			problems = append(problems, rel+": missing [TOC]")
			continue
		}
		meta, keys, metaProbs := parseBullets(rel, lines[1:tocIdx])
		problems = append(problems, metaProbs...)

		wantOrder := []string{"Status", "Date"}
		if _, hasSpecs := meta["Specs"]; hasSpecs {
			wantOrder = append(wantOrder, "Specs")
		}
		if _, hasADRs := meta["ADRs"]; hasADRs {
			wantOrder = append(wantOrder, "ADRs")
		}
		if !slices.Equal(keys, wantOrder) {
			problems = append(problems, fmt.Sprintf("%s: metadata keys = %v, want %v", rel, keys, wantOrder))
		}

		info := &changeInfo{num: num, id: id, rel: rel}
		st, ok := meta["Status"]
		if !ok || (st != "proposed" && st != "implemented" && st != "rejected") {
			problems = append(problems, rel+": Status must be proposed, implemented, or rejected")
		} else {
			info.status = st
		}
		if d, ok := meta["Date"]; !ok || !dateRe.MatchString(d) {
			problems = append(problems, rel+": Date metadata must match YYYY-MM-DD")
		}
		if specsRaw, ok := meta["Specs"]; ok {
			_, probs := parseSpecLinkList(root, rel, specsRaw, info.status == "proposed" || info.status == "implemented")
			problems = append(problems, probs...)
		}
		if adrsRaw, ok := meta["ADRs"]; ok {
			targets, probs := parseADRLinkList(rel, "ADRs", adrsRaw)
			problems = append(problems, probs...)
			info.adrs = targets
		}

		secs, firstH2 := parseSections(lines)
		if firstH2 >= 0 && tocIdx > firstH2 {
			problems = append(problems, rel+": [TOC] must appear before first H2")
		}
		h2s, emptyH2s := h2Summary(secs)
		if !slices.Equal(h2s, changeH2s) {
			problems = append(problems, fmt.Sprintf("%s: H2 sections = %v, want %v", rel, h2s, changeH2s))
		}
		for _, eh := range emptyH2s {
			problems = append(problems, fmt.Sprintf("%s: empty H2 section %q", rel, eh))
		}
		if !validMotivationH3s(secs) {
			problems = append(problems, rel+": Motivation section must contain non-empty ### Goals (and optional non-empty ### Non-goals)")
		}

		changes[id] = info
	}

	if hasGitkeep && len(nums) > 0 {
		problems = append(problems, "docs/03-changes/.gitkeep: must not remain once Change records exist")
	}
	if len(nums) > 0 {
		problems = append(problems, checkContiguous("docs/03-changes", nums)...)
	} else if !hasGitkeep {
		problems = append(problems, "docs/03-changes: must contain .gitkeep or Change records starting at 0000")
	}
	return changes, problems
}

func checkGraphIntegrity(adrs map[string]*adrInfo, changes map[string]*changeInfo) []string {
	var problems []string

	for _, c := range changes {
		for _, aid := range c.adrs {
			a, ok := adrs[aid]
			if !ok {
				problems = append(problems, fmt.Sprintf("%s: cites missing ADR-%s", c.rel, aid))
				continue
			}
			if c.status == "implemented" && (a.statusKind == "proposed" || a.statusKind == "rejected") {
				problems = append(problems, fmt.Sprintf("%s: implemented Change cites %s ADR-%s", c.rel, a.statusKind, aid))
			}
		}
	}

	for _, a := range adrs {
		for _, supID := range a.supersededBy {
			b, ok := adrs[supID]
			if !ok {
				problems = append(problems, fmt.Sprintf("%s: superseded by missing ADR-%s", a.rel, supID))
				continue
			}
			if b.statusKind == "proposed" || b.statusKind == "rejected" {
				problems = append(problems, fmt.Sprintf("%s: superseded by %s ADR-%s", a.rel, b.statusKind, supID))
			}
			if !slices.Contains(b.supersedes, a.id) {
				problems = append(problems, fmt.Sprintf("%s: superseded by ADR-%s, which omits ADR-%s from Supersedes", a.rel, supID, a.id))
			}
		}
		if a.statusKind == "accepted" || a.statusKind == "superseded" || a.statusKind == "retired" {
			for _, oldID := range a.supersedes {
				old, ok := adrs[oldID]
				if !ok {
					problems = append(problems, fmt.Sprintf("%s: Supersedes missing ADR-%s", a.rel, oldID))
					continue
				}
				if old.statusKind != "superseded" || !slices.Contains(old.supersededBy, a.id) {
					problems = append(problems, fmt.Sprintf("%s: Supersedes ADR-%s, whose Status does not list ADR-%s in superseded by", a.rel, oldID, a.id))
				}
			}
		}
	}

	return problems
}

func checkAllLinks(t *testing.T, root string, adrs map[string]*adrInfo) []string {
	t.Helper()
	var problems []string
	anchorsCache := make(map[string]map[string]bool)
	anchorsFor := func(mdPath string) map[string]bool {
		if m, ok := anchorsCache[mdPath]; ok {
			return m
		}
		mdLines, ok := readLines(t, mdPath)
		if !ok {
			anchorsCache[mdPath] = nil
			return nil
		}
		m := markdownAnchors(mdLines)
		anchorsCache[mdPath] = m
		return m
	}
	err := filepath.WalkDir(root, func(fpath string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, fpath)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == ".git" || rel == "docs/99-external" || strings.HasPrefix(rel, ".git/") || strings.HasPrefix(rel, "docs/99-external/") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".md") {
			return nil
		}

		mustResolveAll := true
		switch {
		case strings.HasPrefix(rel, "docs/03-changes/"):
			mustResolveAll = false
		case strings.HasPrefix(rel, "docs/01-adrs/"):
			bn := filepath.Base(rel)
			if len(bn) >= 4 {
				if info, ok := adrs[bn[:4]]; ok && info.statusKind != "proposed" && info.statusKind != "accepted" {
					mustResolveAll = false
				}
			}
		}

		lines, _ := readLines(t, fpath)
		for _, link := range extractDocLinks(lines) {
			rawTarget := link.text
			if strings.HasPrefix(rawTarget, "http://") || strings.HasPrefix(rawTarget, "https://") || strings.HasPrefix(rawTarget, "mailto:") {
				continue
			}
			if strings.HasPrefix(rawTarget, "#") {
				frag := rawTarget[1:]
				if frag == "" || !anchorsFor(fpath)[frag] {
					problems = append(problems, fmt.Sprintf("%s:%d: broken anchor link %s", rel, link.lineNo, rawTarget))
				}
				continue
			}
			targetPath, frag, hasFrag := strings.Cut(rawTarget, "#")
			if targetPath == "" {
				continue
			}
			trimmed := targetPath
			if len(trimmed) > 1 {
				trimmed = strings.TrimSuffix(trimmed, "/")
			}
			if !strings.HasPrefix(targetPath, "/") || path.Clean(targetPath) != trimmed {
				problems = append(problems, fmt.Sprintf("%s:%d: internal link %q must use a normalized root-relative path", rel, link.lineNo, rawTarget))
				continue
			}
			targetsAppendOnlyBridge := strings.HasPrefix(targetPath, "/docs/01-adrs/") || strings.HasPrefix(targetPath, "/docs/03-changes/") || trimmed == "/docs/01-adrs" || trimmed == "/docs/03-changes"
			if mustResolveAll || targetsAppendOnlyBridge {
				fullTarget := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(trimmed, "/")))
				st, statErr := os.Stat(fullTarget)
				if statErr != nil {
					problems = append(problems, fmt.Sprintf("%s:%d: broken link %s", rel, link.lineNo, rawTarget))
				} else if hasFrag {
					if st.IsDir() || !strings.HasSuffix(trimmed, ".md") || frag == "" || !anchorsFor(fullTarget)[frag] {
						problems = append(problems, fmt.Sprintf("%s:%d: broken anchor link %s", rel, link.lineNo, rawTarget))
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return problems
}

func markdownAnchors(lines []string) map[string]bool {
	anchors := make(map[string]bool)
	counts := make(map[string]int)
	var fence fenceState
	for _, l := range lines {
		if fence.step(l) {
			continue
		}
		s := l
		for range 3 {
			if after, ok := strings.CutPrefix(s, " "); ok {
				s = after
			}
		}
		hashes := 0
		for hashes < len(s) && s[hashes] == '#' {
			hashes++
		}
		if hashes == 0 || hashes > 6 || (hashes < len(s) && s[hashes] != ' ' && s[hashes] != '\t') {
			continue
		}
		title := strings.TrimSpace(s[hashes:])
		if trimmedHash := strings.TrimRight(title, "#"); len(trimmedHash) < len(title) {
			if trimmedHash == "" || trimmedHash[len(trimmedHash)-1] == ' ' || trimmedHash[len(trimmedHash)-1] == '\t' {
				title = strings.TrimSpace(trimmedHash)
			}
		}
		title = stripInlineLinkSyntax(title)
		var b strings.Builder
		for _, r := range strings.ToLower(strings.TrimSpace(title)) {
			switch {
			case unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsNumber(r) || r == '-' || r == '_':
				b.WriteRune(r)
			case unicode.IsSpace(r):
				b.WriteByte('-')
			}
		}
		slug := b.String()
		if slug == "" {
			continue
		}
		n := counts[slug]
		counts[slug] = n + 1
		if n == 0 {
			anchors[slug] = true
		} else {
			anchors[fmt.Sprintf("%s-%d", slug, n)] = true
		}
	}
	return anchors
}

func stripInlineLinkSyntax(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		switch s[i] {
		case '\\':
			if i+1 < len(s) {
				b.WriteByte(s[i+1])
				i += 2
				continue
			}
			i++
		case '`':
			ticks := 1
			for i+ticks < len(s) && s[i+ticks] == '`' {
				ticks++
			}
			delim := s[i : i+ticks]
			if end := strings.Index(s[i+ticks:], delim); end >= 0 {
				b.WriteString(s[i+ticks : i+ticks+end])
				i += ticks + end + ticks
				continue
			}
			b.WriteString(delim)
			i += ticks
		case '[':
			labelEnd := findClosingBracket(s, i+1)
			if labelEnd >= i+1 && labelEnd+1 < len(s) && s[labelEnd+1] == '(' {
				if _, nextIdx, ok := parseLinkDestination(s, labelEnd+2); ok {
					b.WriteString(stripInlineLinkSyntax(s[i+1 : labelEnd]))
					i = nextIdx
					continue
				}
			}
			b.WriteByte(s[i])
			i++
		default:
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String()
}

func checkCodeAndProtoComments(t *testing.T, root string) []string {
	t.Helper()
	var problems []string
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(fpath string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, fpath)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == ".git" || rel == "proto/crypto" ||
				strings.HasPrefix(rel, ".git/") || strings.HasPrefix(rel, "proto/crypto/") ||
				(strings.HasPrefix(rel, "docs/") && slices.Contains(docsSubdirs, strings.TrimPrefix(rel, "docs/"))) {
				return filepath.SkipDir
			}
			return nil
		}
		if skipLayer3Exact[rel] {
			return nil
		}
		if strings.HasSuffix(rel, ".go") {
			if strings.HasPrefix(rel, "proto/") && (strings.HasSuffix(rel, ".pb.go") || strings.HasSuffix(rel, ".connect.go")) {
				return nil
			}
			f, parseErr := parser.ParseFile(fset, fpath, nil, parser.ParseComments)
			if parseErr != nil {
				problems = append(problems, fmt.Sprintf("%s: Go parse error: %v", rel, parseErr))
				return nil
			}
			for _, cg := range f.Comments {
				hitInLine := false
				for _, c := range cg.List {
					if m := findBridgeCitation(c.Text); m != "" {
						pos := fset.Position(c.Slash)
						problems = append(problems, fmt.Sprintf("%s:%d: Go comment cites historical record %q", rel, pos.Line, m))
						hitInLine = true
					}
				}
				if !hitInLine {
					if m := findBridgeCitation(normalizeMultilineComment(cg.Text())); m != "" {
						pos := fset.Position(cg.Pos())
						problems = append(problems, fmt.Sprintf("%s:%d: Go comment cites wrapped historical record %q", rel, pos.Line, m))
					}
				}
			}
			return nil
		}
		if strings.HasSuffix(rel, ".proto") {
			b, readErr := os.ReadFile(fpath)
			if readErr != nil {
				problems = append(problems, fmt.Sprintf("%s: read error: %v", rel, readErr))
				return nil
			}
			comments := extractSlashComments(string(b))
			for idx, c := range comments {
				normText := normalizeMultilineComment(c.text)
				if m := findBridgeCitation(normText); m != "" {
					problems = append(problems, fmt.Sprintf("%s:%d: proto comment cites historical record %q", rel, c.lineNo, m))
				} else if idx+1 < len(comments) && comments[idx+1].lineNo == c.lineNo+1 && findBridgeCitation(normalizeMultilineComment(comments[idx+1].text)) == "" {
					if m := findBridgeCitation(normText + " " + normalizeMultilineComment(comments[idx+1].text)); m != "" {
						problems = append(problems, fmt.Sprintf("%s:%d: proto comment cites wrapped historical record %q", rel, c.lineNo, m))
					}
				}
			}
			return nil
		}
		b, readErr := os.ReadFile(fpath)
		if readErr != nil || bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
			return nil
		}
		s := strings.TrimSuffix(string(b), "\n")
		if s == "" {
			return nil
		}
		l3Lines := strings.Split(s, "\n")
		for i, l := range l3Lines {
			if m := findBridgeCitation(l); m != "" {
				problems = append(problems, fmt.Sprintf("%s:%d: Layer 3 file cites historical record %q", rel, i+1, m))
			} else if i+1 < len(l3Lines) && findBridgeCitation(l3Lines[i+1]) == "" {
				if m := findBridgeCitation(l + " " + l3Lines[i+1]); m != "" {
					problems = append(problems, fmt.Sprintf("%s:%d: Layer 3 file cites wrapped historical record %q", rel, i+1, m))
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return problems
}

func normalizeMultilineComment(s string) string {
	lines := strings.Split(s, "\n")
	for i := 1; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if after, ok := strings.CutPrefix(t, "*"); ok {
			t = strings.TrimSpace(after)
		}
		lines[i] = t
	}
	return strings.Join(lines, " ")
}

func findBridgeCitation(s string) string {
	if m := specCiteRe.FindString(s); m != "" {
		return m
	}
	if m := codeBridgePathRe.FindString(s); m != "" {
		return strings.TrimSpace(m)
	}
	return ""
}

func extractSlashComments(src string) []lineEntry {
	var out []lineEntry
	line := 1
	for i := 0; i < len(src); {
		switch src[i] {
		case '\n':
			line++
			i++
		case '"', '\'':
			quote := src[i]
			i++
			for i < len(src) && src[i] != quote {
				if src[i] == '\\' && i+1 < len(src) {
					if src[i+1] == '\n' {
						line++
					}
					i += 2
					continue
				}
				if src[i] == '\n' {
					line++
				}
				i++
			}
			if i < len(src) {
				i++
			}
		case '/':
			if i+1 < len(src) && src[i+1] == '/' {
				startLine := line
				start := i + 2
				end := strings.IndexByte(src[start:], '\n')
				if end < 0 {
					out = append(out, lineEntry{lineNo: startLine, text: src[start:]})
					return out
				}
				out = append(out, lineEntry{lineNo: startLine, text: src[start : start+end]})
				i = start + end
				continue
			}
			if i+1 < len(src) && src[i+1] == '*' {
				startLine := line
				start := i + 2
				end := strings.Index(src[start:], "*/")
				if end < 0 {
					out = append(out, lineEntry{lineNo: startLine, text: src[start:]})
					return out
				}
				comment := src[start : start+end]
				out = append(out, lineEntry{lineNo: startLine, text: comment})
				line += strings.Count(comment, "\n")
				i = start + end + 2
				continue
			}
			i++
		default:
			i++
		}
	}
	return out
}

type lineEntry struct {
	lineNo int
	text   string
}

// fenceState tracks CommonMark fenced code blocks opened with 3+ backticks or
// 3+ tildes and closed only by a matching fence of at least the opening length.
type fenceState struct {
	ch    byte
	count int
}

func (f *fenceState) step(line string) bool {
	s := strings.TrimLeft(line, " \t")
	if f.count == 0 {
		if len(s) >= 3 && (s[0] == '`' || s[0] == '~') {
			ch := s[0]
			n := 0
			for n < len(s) && s[n] == ch {
				n++
			}
			if n < 3 {
				return false
			}
			rest := s[n:]
			if ch == '`' && strings.ContainsRune(rest, '`') {
				return false
			}
			f.ch = ch
			f.count = n
			return true
		}
		return false
	}
	if len(s) >= f.count && s[0] == f.ch {
		n := 0
		for n < len(s) && s[n] == f.ch {
			n++
		}
		if n >= f.count && strings.TrimSpace(s[n:]) == "" {
			f.ch = 0
			f.count = 0
			return true
		}
	}
	return true
}

// extractDocLinks extracts CommonMark inline links (including links wrapped
// across lines, <angle-bracket> destinations, titled links, and [`code`](/path)
// labels) and reference-style [ref]: url link definitions outside fenced code
// blocks.
func extractDocLinks(lines []string) []lineEntry {
	var out []lineEntry
	var buf strings.Builder
	var lineByOffset []int

	var fence fenceState
	for idx, l := range lines {
		lineNo := idx + 1
		if fence.step(l) {
			buf.WriteByte('\n')
			lineByOffset = append(lineByOffset, lineNo)
			continue
		}
		if m := refLinkDefRe.FindStringSubmatch(l); m != nil {
			target := m[1]
			if target == "" {
				target = m[2]
			}
			if target != "" {
				out = append(out, lineEntry{lineNo: lineNo, text: target})
			}
			buf.WriteByte('\n')
			lineByOffset = append(lineByOffset, lineNo)
			continue
		}
		for range len(l) {
			lineByOffset = append(lineByOffset, lineNo)
		}
		buf.WriteString(l)
		lineByOffset = append(lineByOffset, lineNo)
		buf.WriteByte('\n')
	}

	doc := buf.String()
	for i := 0; i < len(doc); {
		switch doc[i] {
		case '\\':
			i += 2
		case '`':
			ticks := 1
			for i+ticks < len(doc) && doc[i+ticks] == '`' {
				ticks++
			}
			delim := doc[i : i+ticks]
			end := strings.Index(doc[i+ticks:], delim)
			if end < 0 || strings.Contains(doc[i+ticks:i+ticks+end], "\n\n") {
				i += ticks
				continue
			}
			i += ticks + end + ticks
		case '[':
			labelEnd := findClosingBracket(doc, i+1)
			if labelEnd > i+1 && labelEnd+1 < len(doc) && doc[labelEnd+1] == '(' {
				target, nextIdx, ok := parseLinkDestination(doc, labelEnd+2)
				if ok {
					if target != "" {
						out = append(out, lineEntry{lineNo: lineByOffset[i], text: target})
					}
					i = nextIdx
					continue
				}
			}
			i++
		default:
			i++
		}
	}
	return out
}

func findClosingBracket(s string, start int) int {
	depth := 0
	for i := start; i < len(s); {
		if i+1 < len(s) && s[i] == '\n' && s[i+1] == '\n' {
			return -1
		}
		switch s[i] {
		case '\\':
			i += 2
		case '`':
			ticks := 1
			for i+ticks < len(s) && s[i+ticks] == '`' {
				ticks++
			}
			delim := s[i : i+ticks]
			end := strings.Index(s[i+ticks:], delim)
			if end < 0 {
				return -1
			}
			i += ticks + end + ticks
		case '[':
			depth++
			i++
		case ']':
			if depth == 0 {
				return i
			}
			depth--
			i++
		default:
			i++
		}
	}
	return -1
}

func parseLinkDestination(s string, start int) (string, int, bool) {
	i := start
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n') {
		if i+1 < len(s) && s[i] == '\n' && s[i+1] == '\n' {
			return "", 0, false
		}
		i++
	}
	if i >= len(s) {
		return "", 0, false
	}

	var target string
	if s[i] == '<' {
		end := strings.IndexAny(s[i+1:], ">\n")
		if end < 0 || s[i+1+end] != '>' {
			return "", 0, false
		}
		target = s[i+1 : i+1+end]
		i = i + 1 + end + 1
	} else {
		destStart := i
		depth := 0
		for i < len(s) {
			c := s[i]
			if c == ' ' || c == '\t' || c == '\n' {
				break
			}
			if c == '(' {
				depth++
			} else if c == ')' {
				if depth == 0 {
					break
				}
				depth--
			}
			i++
		}
		target = s[destStart:i]
	}

	// Skip optional whitespace and optional title before closing ')'.
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n') {
		if i+1 < len(s) && s[i] == '\n' && s[i+1] == '\n' {
			return "", 0, false
		}
		i++
	}
	if i < len(s) && (s[i] == '"' || s[i] == '\'' || s[i] == '(') {
		closeCh := s[i]
		if closeCh == '(' {
			closeCh = ')'
		}
		i++
		for i < len(s) && s[i] != closeCh {
			if s[i] == '\\' && i+1 < len(s) {
				i += 2
				continue
			}
			if i+1 < len(s) && s[i] == '\n' && s[i+1] == '\n' {
				return "", 0, false
			}
			i++
		}
		if i >= len(s) {
			return "", 0, false
		}
		i++
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n') {
			i++
		}
	}
	if i >= len(s) || s[i] != ')' {
		return "", 0, false
	}
	return strings.TrimSpace(target), i + 1, true
}

func readLines(t *testing.T, fpath string) ([]string, bool) {
	t.Helper()
	b, err := os.ReadFile(fpath)
	if err != nil {
		return nil, false
	}
	s := strings.TrimSuffix(string(b), "\n")
	if s == "" {
		return nil, true
	}
	return strings.Split(s, "\n"), true
}

func indexOfLine(lines []string, target string) int {
	for i, l := range lines {
		if strings.TrimSpace(l) == target {
			return i
		}
	}
	return -1
}

func parseSections(lines []string) ([]mdSection, int) {
	var secs []mdSection
	firstH2 := -1
	curIdx := -1
	var fence fenceState
	for i, l := range lines {
		if fence.step(l) {
			if curIdx >= 0 {
				secs[curIdx].hasBody = true
			}
			continue
		}
		if after, ok := strings.CutPrefix(l, "## "); ok {
			if firstH2 < 0 {
				firstH2 = i
			}
			secs = append(secs, mdSection{level: 2, title: strings.TrimSpace(after)})
			curIdx = len(secs) - 1
			continue
		}
		if after, ok := strings.CutPrefix(l, "### "); ok {
			secs = append(secs, mdSection{level: 3, title: strings.TrimSpace(after)})
			curIdx = len(secs) - 1
			continue
		}
		if curIdx >= 0 && strings.TrimSpace(l) != "" {
			secs[curIdx].hasBody = true
		}
	}
	return secs, firstH2
}

func h2Summary(secs []mdSection) ([]string, []string) {
	var titles, empty []string
	for i := range secs {
		if secs[i].level != 2 {
			continue
		}
		titles = append(titles, secs[i].title)
		hasContent := secs[i].hasBody
		for j := i + 1; j < len(secs) && secs[j].level > 2; j++ {
			if secs[j].hasBody {
				hasContent = true
			}
		}
		if !hasContent {
			empty = append(empty, secs[i].title)
		}
	}
	return titles, empty
}

func validConsequenceH3s(secs []mdSection) bool {
	inOutcome := false
	var h3s []string
	for _, s := range secs {
		if s.level == 2 {
			inOutcome = s.title == "Decision outcome"
			continue
		}
		if inOutcome && s.level == 3 {
			if (s.title == "Positive consequences" || s.title == "Negative consequences") && !s.hasBody {
				return false
			}
			if s.title == "Positive consequences" || s.title == "Negative consequences" {
				h3s = append(h3s, s.title)
			}
		}
	}
	return slices.Equal(h3s, []string{"Positive consequences", "Negative consequences"})
}

func validMotivationH3s(secs []mdSection) bool {
	inMot := false
	var h3s []string
	for _, s := range secs {
		if s.level == 2 {
			inMot = s.title == "Motivation"
			continue
		}
		if inMot && s.level == 3 {
			if !s.hasBody {
				return false
			}
			h3s = append(h3s, s.title)
		}
	}
	return slices.Equal(h3s, []string{"Goals"}) || slices.Equal(h3s, []string{"Goals", "Non-goals"})
}

func parseBullets(rel string, lines []string) (map[string]string, []string, []string) {
	meta := make(map[string]string)
	var keys, problems []string
	var curKey string
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(l, "* ") || strings.HasPrefix(l, "*\t") {
			body := strings.TrimSpace(l[1:])
			k, v, ok := strings.Cut(body, ":")
			if !ok {
				problems = append(problems, rel+": malformed metadata bullet: "+l)
				curKey = ""
				continue
			}
			curKey = strings.TrimSpace(k)
			if _, exists := meta[curKey]; exists {
				problems = append(problems, rel+": duplicate metadata key "+curKey)
			} else {
				keys = append(keys, curKey)
			}
			meta[curKey] = strings.TrimSpace(v)
		} else if curKey != "" && (strings.HasPrefix(l, "  ") || strings.HasPrefix(l, "\t")) {
			if meta[curKey] == "" {
				meta[curKey] = trimmed
			} else {
				meta[curKey] += " " + trimmed
			}
		} else {
			problems = append(problems, rel+": unexpected non-metadata line before [TOC]: "+l)
		}
	}
	return meta, keys, problems
}

func parseIntentLinkList(root, rel, raw string, mustExist bool) ([]string, []string) {
	var paths, problems []string
	seen := make(map[string]bool)
	for part := range strings.SplitSeq(raw, ",") {
		item := strings.TrimSpace(part)
		m := intentLinkItemRe.FindStringSubmatch(item)
		if m == nil {
			problems = append(problems, fmt.Sprintf("%s: malformed Intents link %q", rel, item))
			continue
		}
		target := m[1]
		if seen[target] {
			problems = append(problems, fmt.Sprintf("%s: duplicate %s in Intents", rel, target))
			continue
		}
		seen[target] = true
		if mustExist {
			full := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(target, "/")))
			if _, err := os.Stat(full); err != nil {
				problems = append(problems, fmt.Sprintf("%s: Intents target %s does not exist", rel, target))
				continue
			}
		}
		paths = append(paths, target)
	}
	if len(paths) == 0 {
		problems = append(problems, rel+": empty Intents link list")
	}
	return paths, problems
}

func parseSpecLinkList(root, rel, raw string, mustExist bool) ([]string, []string) {
	var paths, problems []string
	seen := make(map[string]bool)
	for part := range strings.SplitSeq(raw, ",") {
		item := strings.TrimSpace(part)
		m := specLinkItemRe.FindStringSubmatch(item)
		if m == nil {
			problems = append(problems, fmt.Sprintf("%s: malformed Specs link %q", rel, item))
			continue
		}
		target := m[1]
		if seen[target] {
			problems = append(problems, fmt.Sprintf("%s: duplicate %s in Specs", rel, target))
			continue
		}
		seen[target] = true
		if mustExist {
			full := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(target, "/")))
			if _, err := os.Stat(full); err != nil {
				problems = append(problems, fmt.Sprintf("%s: Specs target %s does not exist", rel, target))
				continue
			}
		}
		paths = append(paths, target)
	}
	if len(paths) == 0 {
		problems = append(problems, rel+": empty Specs link list")
	}
	return paths, problems
}

func parseADRLinkList(rel, field, raw string) ([]string, []string) {
	var ids, problems []string
	seen := make(map[string]bool)
	for part := range strings.SplitSeq(raw, ",") {
		item := strings.TrimSpace(part)
		m := adrLinkItemRe.FindStringSubmatch(item)
		if m == nil || m[1] != m[3] {
			problems = append(problems, fmt.Sprintf("%s: malformed ADR link %q in %s", rel, item, field))
			continue
		}
		if seen[m[1]] {
			problems = append(problems, fmt.Sprintf("%s: duplicate ADR-%s in %s", rel, m[1], field))
			continue
		}
		seen[m[1]] = true
		ids = append(ids, m[1])
	}
	if len(ids) == 0 {
		problems = append(problems, fmt.Sprintf("%s: empty ADR link list in %s", rel, field))
	}
	return ids, problems
}

func checkContiguous(dir string, nums []int) []string {
	if len(nums) == 0 {
		return []string{dir + ": must contain at least 0000"}
	}
	slices.Sort(nums)
	var problems []string
	for i, n := range nums {
		if n != i {
			problems = append(problems, fmt.Sprintf("%s: record numbers are not contiguous 0000..N (got %04d at index %04d)", dir, n, i))
			break
		}
	}
	return problems
}

// TestWalkFixtures proves every class of governance assertion fails when broken.
func TestWalkFixtures(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{
			"README.md":                    "# Project\n\nOverview.\n",
			"AGENTS.md":                    "# Agent entrypoint\n\nRead the [governance intent](/docs/00-intent/governance.md) and the [governance specification](/docs/02-specs/governance.md).\n",
			"docs/walk_test.go":            "package docs\n",
			"docs/99-external/x":           "vendored\n",
			"docs/00-intent/governance.md": "# Intent\n\nContext.\n\n[TOC]\n\n## Domain model\n\n*   Actors.\n\n## Reasoning axioms\n\n*   Authority.\n",
			"docs/01-adrs/0000-init.md":    "# Init\n\n*   Status: superseded by [ADR-0001](/docs/01-adrs/0001-next.md)\n*   Date: 2026-01-01\n*   Intents: [governance](/docs/00-intent/governance.md)\n\n[TOC]\n\n## Context and problem statement\n\nUnder [governance](/docs/00-intent/governance.md).\n\n## Decision drivers\n\n*   D.\n\n## Considered options\n\n*   O.\n\n## Decision outcome\n\nChosen.\n\n### Positive consequences\n\n*   P.\n\n### Negative consequences\n\n*   N.\n\n## Pros and cons of the options\n\n### O\n\n*   Good.\n",
			"docs/01-adrs/0001-next.md":    "# Next\n\n*   Status: accepted\n*   Date: 2026-01-02\n*   Intents: [governance](/docs/00-intent/governance.md)\n*   Specs: [governance](/docs/02-specs/governance.md)\n*   Supersedes: [ADR-0000](/docs/01-adrs/0000-init.md)\n\n[TOC]\n\n## Context and problem statement\n\nUnder [governance](/docs/00-intent/governance.md).\n\n## Decision drivers\n\n*   D.\n\n## Considered options\n\n*   O.\n\n## Decision outcome\n\nChosen.\n\n### Positive consequences\n\n*   P.\n\n### Negative consequences\n\n*   N.\n\n## Pros and cons of the options\n\n### O\n\n*   Good.\n",
			"docs/02-specs/governance.md":  "# Spec\n\nGrounded in [governance](/docs/00-intent/governance.md). RFC 2119 and RFC 8174.\n\n[TOC]\n\n## Rules\n\nNodes MUST verify (`ADR-NNNN`).\n",
			"docs/03-changes/0000-boot.md": "# Boot\n\n*   Status: implemented\n*   Date: 2026-01-02\n*   Specs: [governance](/docs/02-specs/governance.md)\n*   ADRs: [ADR-0001](/docs/01-adrs/0001-next.md)\n\n[TOC]\n\n## Summary\n\nS.\n\n## Motivation\n\n### Goals\n\n*   G.\n\n## Design\n\nD.\n\n## Alternatives\n\nNone.\n\n## Verification\n\nV.\n",
		}
	}

	writeTree := func(t *testing.T, files map[string]string) string {
		t.Helper()
		root := t.TempDir()
		for rel, body := range files {
			full := filepath.Join(root, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}

	with := func(overrides map[string]string) map[string]string {
		m := base()
		maps.Copy(m, overrides)
		return m
	}

	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			name:  "valid repository passes",
			files: base(),
			want:  "",
		},
		{
			name:  "unpartitioned top-level file fails",
			files: with(map[string]string{"STRAY.md": "# Stray\n"}),
			want:  "unpartitioned top-level path",
		},
		{
			name:  "RFC 2119 in 00-intent fails",
			files: with(map[string]string{"docs/00-intent/governance.md": "# Intent\n\nContext.\n\n[TOC]\n\n## Domain model\n\nNodes MUST forward.\n\n## Reasoning axioms\n\n*   A.\n"}),
			want:  "uppercase RFC 2119 keyword MUST forbidden in 00-intent",
		},
		{
			name:  "backticked path leak in 00-intent fails",
			files: with(map[string]string{"docs/00-intent/governance.md": "# Intent\n\nContext.\n\n[TOC]\n\n## Domain model\n\nSee `/pkg`.\n\n## Reasoning axioms\n\n*   A.\n"}),
			want:  "downstream path reference",
		},
		{
			name:  "fenced block leak in 00-intent fails",
			files: with(map[string]string{"docs/00-intent/governance.md": "# Intent\n\nContext.\n\n[TOC]\n\n## Domain model\n\n~~~\npkg/core/x.go\n~~~\n\n## Reasoning axioms\n\n*   A.\n"}),
			want:  "downstream path reference",
		},
		{
			name:  "mixed NNNN and real ADR in same code span in 02-specs fails",
			files: with(map[string]string{"docs/02-specs/governance.md": "# Spec\n\nGrounded in [governance](/docs/00-intent/governance.md). RFC 2119 and RFC 8174.\n\n[TOC]\n\n## Rules\n\nSee `ADR-0001 and ADR-NNNN`.\n"}),
			want:  "living specification cites historical record",
		},
		{
			name:  "line-wrapped ADR citation in 02-specs fails",
			files: with(map[string]string{"docs/02-specs/governance.md": "# Spec\n\nGrounded in [governance](/docs/00-intent/governance.md). RFC 2119 and RFC 8174.\n\n[TOC]\n\n## Rules\n\nFollows ADR\n0001.\n"}),
			want:  "living specification cites wrapped historical record",
		},
		{
			name:  "CLI flag in 00-intent fails",
			files: with(map[string]string{"docs/00-intent/governance.md": "# Intent\n\nContext.\n\n[TOC]\n\n## Domain model\n\n*   Actors pass --trust.enroll-auth.\n\n## Reasoning axioms\n\n*   A.\n"}),
			want:  "downstream path reference \"--trust.enroll-auth\" forbidden in 00-intent",
		},
		{
			name:  "governance spec missing preamble 00-intent link fails",
			files: with(map[string]string{"docs/02-specs/governance.md": "# Spec\n\nRFC 2119 and RFC 8174.\n\n[TOC]\n\n## Rules\n\nNodes MUST verify.\n"}),
			want:  "missing /docs/00-intent/governance.md link before [TOC]",
		},
		{
			name:  "domain spec missing preamble 00-intent link fails",
			files: with(map[string]string{"docs/02-specs/domain.md": "# Domain\n\nRFC 2119 and RFC 8174.\n\n[TOC]\n\n## Rules\n\nNodes MUST verify.\n"}),
			want:  "missing upstream /docs/00-intent/ link before [TOC]",
		},
		{
			name:  "unanchored ADR without Intents metadata passes",
			files: with(map[string]string{"docs/01-adrs/0001-next.md": strings.ReplaceAll(strings.ReplaceAll(base()["docs/01-adrs/0001-next.md"], "*   Intents: [governance](/docs/00-intent/governance.md)\n", ""), "Under [governance](/docs/00-intent/governance.md).", "Local context.")}),
			want:  "",
		},
		{
			name:  "ADR with malformed Intents link fails",
			files: with(map[string]string{"docs/01-adrs/0001-next.md": strings.ReplaceAll(base()["docs/01-adrs/0001-next.md"], "[governance](/docs/00-intent/governance.md)", "[bad](/docs/02-specs/governance.md)")}),
			want:  "malformed Intents link",
		},
		{
			name:  "active ADR omitting body link to declared intent fails",
			files: with(map[string]string{"docs/01-adrs/0001-next.md": strings.ReplaceAll(base()["docs/01-adrs/0001-next.md"], "Under [governance](/docs/00-intent/governance.md).", "Context without intent link.")}),
			want:  "active ADR body omits link to declared intent /docs/00-intent/governance.md",
		},
		{
			name:  "reference-style link to bridge in 02-specs fails",
			files: with(map[string]string{"docs/02-specs/governance.md": "# Spec\n\nGrounded in [governance](/docs/00-intent/governance.md). RFC 2119 and RFC 8174.\n\n[TOC]\n\n## Rules\n\nSee [record][r].\n\n[r]: /docs/01-adrs/0001-next.md\n"}),
			want:  "living specification links to bridge path /docs/01-adrs/0001-next.md",
		},
		{
			name:  "multiline angle-bracket link to bridge in 02-specs fails",
			files: with(map[string]string{"docs/02-specs/governance.md": "# Spec\n\nGrounded in [governance](/docs/00-intent/governance.md). RFC 2119 and RFC 8174.\n\n[TOC]\n\n## Rules\n\nSee [wrapped\nlabel](</docs/01-adrs/0001-next.md>).\n"}),
			want:  "living specification links to bridge path /docs/01-adrs/0001-next.md",
		},
		{
			name:  "backtick-label broken link fails",
			files: with(map[string]string{"AGENTS.md": "# Agent entrypoint\n\nRead [`missing`](/docs/02-specs/missing.md).\n"}),
			want:  "broken link /docs/02-specs/missing.md",
		},
		{
			name:  "agent entrypoint not routing to an intent fails",
			files: with(map[string]string{"AGENTS.md": "# Agent entrypoint\n\nRead [governance](/docs/02-specs/governance.md).\n"}),
			want:  "AGENTS.md: does not route to /docs/00-intent/governance.md by link or by directory",
		},
		{
			name: "agent entrypoint not routing to a specification fails",
			files: with(map[string]string{
				"docs/02-specs/domain.md": "# Domain\n\nGrounded in [governance](/docs/00-intent/governance.md). RFC 2119 and RFC 8174.\n\n[TOC]\n\n## Rules\n\nNodes verify.\n",
			}),
			want: "AGENTS.md: does not route to /docs/02-specs/domain.md by link or by directory",
		},
		{
			name: "agent entrypoint routing by directory and through a fragment passes",
			files: with(map[string]string{
				"AGENTS.md":                "# Agent entrypoint\n\nRead [intents](/docs/00-intent/) and [rules](/docs/02-specs/governance.md#rules).\n",
				"docs/00-intent/domain.md": "# Domain\n\nContext.\n\n[TOC]\n\n## Domain model\n\n*   Actors.\n\n## Reasoning axioms\n\n*   Authority.\n",
			}),
			want: "",
		},
		{
			name: "agent entrypoint routing to the specification directory passes",
			files: with(map[string]string{
				"AGENTS.md":               "# Agent entrypoint\n\nRead the [intent](/docs/00-intent/governance.md) and the [specifications](/docs/02-specs).\n",
				"docs/02-specs/domain.md": "# Domain\n\nGrounded in [governance](/docs/00-intent/governance.md). RFC 2119 and RFC 8174.\n\n[TOC]\n\n## Rules\n\nNodes verify.\n",
			}),
			want: "",
		},
		{
			name:  "code leak inside fenced block or H1 in active ADR fails",
			files: with(map[string]string{"docs/01-adrs/0001-next.md": strings.ReplaceAll(base()["docs/01-adrs/0001-next.md"], "# Next", "# Next --flag-leak")}),
			want:  "active ADR references Layer 3/proto/test/flag",
		},
		{
			name:  "tilde-fenced Goals heading in Change fails",
			files: with(map[string]string{"docs/03-changes/0000-boot.md": strings.ReplaceAll(base()["docs/03-changes/0000-boot.md"], "### Goals\n\n*   G.", "Mot.\n\n~~~\n### Goals\n*   G.\n~~~")}),
			want:  "Motivation section must contain non-empty ### Goals",
		},
		{
			name:  "empty H2 section fails",
			files: with(map[string]string{"docs/00-intent/governance.md": "# Intent\n\nContext.\n\n[TOC]\n\n## Domain model\n\n## Reasoning axioms\n\n*   A.\n"}),
			want:  "empty H2 section \"Domain model\"",
		},
		{
			name:  "Go comment citing ADR fails",
			files: with(map[string]string{"pkg/x/x.go": "// Package x implements ADR #1.\npackage x\n"}),
			want:  "Go comment cites historical record",
		},
		{
			name:  "Go multiline comment citing wrapped ADR fails",
			files: with(map[string]string{"pkg/x/x.go": "// See ADR\n// 0001.\npackage x\n"}),
			want:  "Go comment cites wrapped historical record",
		},
		{
			name:  "Layer 3 non-Go file citing ADR fails",
			files: with(map[string]string{"pkg/apps/portal/index.html": "<!-- See ADR-0001 -->\n<html></html>\n"}),
			want:  "Layer 3 file cites historical record",
		},
		{
			name:  "proto block comment citing ADR fails",
			files: with(map[string]string{"proto/x/v1/x.proto": "syntax = \"proto3\";\n/* See ADR\n * 0001 for wire bounds. */\nmessage M {}\n"}),
			want:  "proto comment cites historical record",
		},
		{
			name:  "accepted ADR missing Specs fails",
			files: with(map[string]string{"docs/01-adrs/0001-next.md": strings.ReplaceAll(base()["docs/01-adrs/0001-next.md"], "*   Specs: [governance](/docs/02-specs/governance.md)\n", "")}),
			want:  "accepted ADR must include Specs metadata",
		},
		{
			name:  "ADR with missing Specs target fails",
			files: with(map[string]string{"docs/01-adrs/0001-next.md": strings.ReplaceAll(base()["docs/01-adrs/0001-next.md"], "[governance](/docs/02-specs/governance.md)", "[missing](/docs/02-specs/missing.md)")}),
			want:  "Specs target /docs/02-specs/missing.md does not exist",
		},
		{
			name: "retired ADR status passes without Change coupling",
			files: with(map[string]string{
				"docs/01-adrs/0000-init.md": strings.ReplaceAll(base()["docs/01-adrs/0000-init.md"], "superseded by [ADR-0001](/docs/01-adrs/0001-next.md)", "retired"),
				"docs/01-adrs/0001-next.md": strings.ReplaceAll(base()["docs/01-adrs/0001-next.md"], "*   Supersedes: [ADR-0000](/docs/01-adrs/0000-init.md)\n", ""),
			}),
			want: "",
		},
		{
			name:  "legacy retired by Change status fails",
			files: with(map[string]string{"docs/01-adrs/0000-init.md": strings.ReplaceAll(base()["docs/01-adrs/0000-init.md"], "superseded by [ADR-0001](/docs/01-adrs/0001-next.md)", "retired by [Change 0000](/docs/03-changes/0000-boot.md)")}),
			want:  "invalid Status value",
		},
		{
			name: "gitkeep-only 03-changes passes",
			files: func() map[string]string {
				m := base()
				delete(m, "docs/03-changes/0000-boot.md")
				m["docs/03-changes/.gitkeep"] = ""
				return m
			}(),
			want: "",
		},
		{
			name:  "gitkeep alongside Change records fails",
			files: with(map[string]string{"docs/03-changes/.gitkeep": ""}),
			want:  "must not remain once Change records exist",
		},
		{
			name:  "legacy Layers metadata on Change fails",
			files: with(map[string]string{"docs/03-changes/0000-boot.md": strings.ReplaceAll(base()["docs/03-changes/0000-boot.md"], "*   Date: 2026-01-02\n", "*   Date: 2026-01-02\n*   Layers: imperative\n")}),
			want:  "metadata keys =",
		},
		{
			name:  "implemented Change citing rejected ADR fails",
			files: with(map[string]string{"docs/01-adrs/0002-rej.md": "# Rej\n\n*   Status: rejected\n*   Date: 2026-01-03\n*   Specs: [governance](/docs/02-specs/governance.md)\n\n[TOC]\n\n## Context and problem statement\n\nC.\n\n## Decision drivers\n\n*   D.\n\n## Considered options\n\n*   O.\n\n## Decision outcome\n\nDeclined.\n\n### Positive consequences\n\n*   P.\n\n### Negative consequences\n\n*   N.\n\n## Pros and cons of the options\n\n### O\n\n*   Bad.\n", "docs/03-changes/0000-boot.md": strings.ReplaceAll(base()["docs/03-changes/0000-boot.md"], "[ADR-0001](/docs/01-adrs/0001-next.md)", "[ADR-0002](/docs/01-adrs/0002-rej.md)")}),
			want:  "implemented Change cites rejected ADR-0002",
		},
		{
			name:  "asymmetric supersession fails",
			files: with(map[string]string{"docs/01-adrs/0001-next.md": strings.ReplaceAll(base()["docs/01-adrs/0001-next.md"], "*   Supersedes: [ADR-0000](/docs/01-adrs/0000-init.md)\n", "")}),
			want:  "omits ADR-0000 from Supersedes",
		},
		{
			name:  "subdirectory README index fails",
			files: with(map[string]string{"docs/01-adrs/README.md": "# Index\n"}),
			want:  "README.md index files forbidden",
		},
		{
			name:  "broken cross-file Markdown anchor fails",
			files: with(map[string]string{"AGENTS.md": "# Agents\n\nSee [missing](/docs/02-specs/governance.md#no-such-section).\n"}),
			want:  "broken anchor link /docs/02-specs/governance.md#no-such-section",
		},
		{
			name:  "broken same-document Markdown anchor fails",
			files: with(map[string]string{"AGENTS.md": "# Agents\n\nSee [missing](#no-such-section).\n"}),
			want:  "broken anchor link #no-such-section",
		},
		{
			name:  "broken same-document Markdown anchor in Change fails",
			files: with(map[string]string{"docs/03-changes/0000-boot.md": base()["docs/03-changes/0000-boot.md"] + "\nSee [missing](#no-such-section).\n"}),
			want:  "broken anchor link #no-such-section",
		},
		{
			name: "headings with code spans and titled links slugify accurately",
			files: with(map[string]string{
				"AGENTS.md": "# Agents\n\n## Call `fn[T](x)`\n\n## See [spec](/docs/02-specs/governance.md \"draft (v1)\")\n\nJump to [fn](#call-fntx) and [spec](#see-spec).\n\nRead the [intent](/docs/00-intent/governance.md).\n",
			}),
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := walkRepo(t, writeTree(t, tc.files))
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected problems: %v", got)
				}
				return
			}
			found := false
			for _, p := range got {
				if strings.Contains(p, tc.want) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("problems = %v, want match for %q", got, tc.want)
			}
		})
	}
}
