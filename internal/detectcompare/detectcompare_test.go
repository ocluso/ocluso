package detectcompare

import (
	"bytes"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// The same seed makes the same files: the baseline names keys by ID, and a
// failure seen in CI can be looked at again on a laptop.
func TestSameCorpusEveryTime(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	ca, err := Generate(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(b); err != nil {
		t.Fatal(err)
	}
	if len(ca.Keys()) < 40 || len(ca.Plants)-len(ca.Keys()) < 20 {
		t.Errorf("%d keys and %d decoys: the corpus lost its templates", len(ca.Keys()), len(ca.Plants)-len(ca.Keys()))
	}
	for _, rel := range append(ca.Files, "../manifest.json") {
		x, _ := os.ReadFile(filepath.Join(a, "corpus", rel))
		y, _ := os.ReadFile(filepath.Join(b, "corpus", rel))
		if len(x) == 0 || !bytes.Equal(x, y) {
			t.Errorf("%s differs between two runs", rel)
		}
	}
}

// Each plant's lines hold what was planted, and the manifest holds no value.
func TestPlantsAreWhereTheManifestSays(t *testing.T) {
	dir := t.TempDir()
	c, err := Generate(dir)
	if err != nil {
		t.Fatal(err)
	}
	shapes := map[string]*regexp.Regexp{
		"github-classic":  regexp.MustCompile(`ghp_[A-Za-z0-9]{36}\b`),
		"aws-access-key":  regexp.MustCompile(`AKIA[A-Z2-7]{16}\b`),
		"rsa-private-key": regexp.MustCompile(`-----BEGIN RSA PRIVATE KEY-----`),
		"slack-webhook":   regexp.MustCompile(`hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{24}`),
		"anthropic":       regexp.MustCompile(`sk-ant-api03-[A-Za-z0-9_-]{93}AA`),
		"openai-project":  regexp.MustCompile(`sk-proj-[A-Za-z0-9_-]{74}T3BlbkFJ[A-Za-z0-9_-]{74}`),
	}
	ids := map[string]bool{}
	seen := map[string]int{}
	for _, p := range c.Plants {
		if ids[p.ID] {
			t.Errorf("%s twice", p.ID)
		}
		ids[p.ID] = true
		b, err := os.ReadFile(filepath.Join(c.Root, filepath.FromSlash(p.File)))
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(b), "\n")
		if p.Line < 1 || p.End < p.Line || p.End > len(lines) {
			t.Errorf("%s: lines %d-%d of %d", p.ID, p.Line, p.End, len(lines))
			continue
		}
		if re := shapes[p.Kind]; re != nil {
			seen[p.Kind]++
			if !re.MatchString(lines[p.Line-1]) {
				t.Errorf("%s: line %d is %.40q…", p.ID, p.Line, lines[p.Line-1])
			}
		}
		if p.Kind == "rsa-private-key" && !strings.Contains(lines[p.End-1], "-----END RSA PRIVATE KEY-----") {
			t.Errorf("%s: the key does not end on line %d", p.ID, p.End)
		}
	}
	for k := range shapes {
		if seen[k] == 0 {
			t.Errorf("no %s planted", k)
		}
	}
	m, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
	for _, re := range shapes {
		if re.Match(m) {
			t.Errorf("the manifest holds a value: %s", re)
		}
	}
}

func TestRender(t *testing.T) {
	r := rand.New(rand.NewChaCha8([32]byte{}))
	out, plants, err := render("a.yaml", "one: 1\nkey: |\n    @@rsa-private-key@@\nafter: @@uuid@@\nlast: @@github-classic:second=Second token@@", r)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out, "\n")
	if len(plants) != 3 || plants[0].Line != 3 || plants[0].End != len(lines)-2 || plants[1].Line != len(lines)-1 || plants[2].Line != len(lines) {
		t.Fatalf("plants %+v in %d lines", plants, len(lines))
	}
	for _, l := range lines[2 : len(lines)-2] {
		if !strings.HasPrefix(l, "    ") {
			t.Errorf("the key's indent is lost: %q", l)
		}
	}
	if plants[1].Decoy != true || plants[1].What != "UUID" || plants[2].What != "Second token" || plants[2].ID != "a.yaml#github-classic:second" {
		t.Errorf("plants %+v", plants)
	}
	for src, want := range map[string]string{
		"x: @@nothing@@":                               "no kind",
		"x: @@npm@@\ny: @@npm@@":                       "a second @@npm@@",
		"x: @@npm@@ @@gitlab-pat@@":                    "one key on a line",
		"x: @@npm@@ @@uuid@@":                          "no decoy beside it",
		"x: @@text:a@@":                                "needs =What it is|value",
		"x: @@npm:a=Token|ghp_@@":                      "only @@text@@ takes a value",
		"x: @@text:a=Port|8080@@ @@text:b=Port|80@@ @": "",
	} {
		_, _, err := render("f", src, r)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: error %v, want %q", src, err, want)
		}
	}
}

// A stand-in for gitleaks writes a report in its JSON format, with absolute
// paths as `gitleaks dir` gives them. It reports every line with ghp_ in it,
// which includes the placeholder in .env.example: a false alarm.
const gitleaksStandIn = `#!/bin/sh
if [ "$1" = version ]; then echo 8.30.1; exit 0; fi
[ "$1" = dir ] || exit 126
target=$2
shift 2
report= format=
while [ $# -gt 0 ]; do
	case $1 in
	--report-path) report=$2; shift ;;
	--report-format) format=$2; shift ;;
	--exit-code|--log-level) shift ;;
	--no-banner|--redact=100) ;;
	*) echo "unknown flag: $1" >&2; exit 126 ;;
	esac
	shift
done
[ "$format" = json ] && [ -n "$report" ] || exit 126
[ -z "$GITLEAKS_CONFIG" ] || exit 3
grep -rn 'ghp_' "$target" | awk -F: 'BEGIN { printf "[" } { if (NR > 1) printf ","; printf "{\"RuleID\":\"github-pat\",\"StartLine\":%d,\"EndLine\":%d,\"File\":\"%s\",\"Secret\":\"REDACTED\"}", $2, $2, $1 } END { print "]" }' > "$report"
`

func TestGitleaksReport(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in is a shell script")
	}
	bin := filepath.Join(t.TempDir(), "gitleaks")
	if err := os.WriteFile(bin, []byte(gitleaksStandIn), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITLEAKS_CONFIG", "/somewhere/else.toml") // not passed on
	work := t.TempDir()
	c, err := Generate(work)
	if err != nil {
		t.Fatal(err)
	}
	found, ver, err := Gitleaks(bin, work, c)
	if err != nil {
		t.Fatal(err)
	}
	if ver != "8.30.1" || len(found) == 0 {
		t.Fatalf("version %q, %d found", ver, len(found))
	}
	r := Compare(c, nil, found, ver)
	for _, p := range c.Keys() {
		if got := r.Gitleaks[p.ID] != nil; got != (p.Kind == "github-classic") {
			t.Errorf("%s (%s): found %v", p.ID, p.Kind, got)
		}
	}
	if r.Gitleaks["payments-api/.env.example#text:github"] == nil {
		t.Error("the placeholder in .env.example is not reported as a false alarm")
	}
	md := r.Markdown()
	for _, want := range []string{
		"**Gitleaks** 8.30.1",
		"| `payments-api/.env.example:5` | placeholder from a template | no | **false alarm**: `github-pat` |",
		"| GitHub token (classic) | 4 | 0 | 4 |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the table has no %q:\n%s", want, md)
		}
	}
	// A total over a made-up mix of kinds would read as an accuracy figure.
	if strings.Contains(md, "%") {
		t.Error("the table has a percentage")
	}

	b := []byte(`[{"RuleID":"x","StartLine":3,"EndLine":3,"File":"/elsewhere/a.env"}]`)
	if _, err := parseGitleaks(b, c.Root); err == nil {
		t.Error("a file outside the corpus was taken")
	}
}

func TestBaseline(t *testing.T) {
	c := &Corpus{Plants: []Plant{
		{ID: "a#npm", File: "a", Line: 1, End: 1, What: "npm token"},
		{ID: "a#gitlab-pat", File: "a", Line: 2, End: 2, What: "GitLab token"},
		{ID: "b#npm", File: "b", Line: 7, End: 7, What: "npm token"},
		{ID: "b#uuid", File: "b", Line: 8, End: 8, What: "UUID", Decoy: true},
	}}
	r := Compare(c, []Finding{{File: "a", Line: 1, End: 1, Label: "npm token"}, {File: "b", Line: 6, End: 8, Label: "x"}}, nil, "")
	path := filepath.Join(t.TempDir(), "baseline.txt")
	if err := r.WriteBaseline(path); err != nil {
		t.Fatal(err)
	}
	got, err := ReadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["a#npm"] != "npm token" || got["b#npm"] == "" || got["b#uuid"] != "" {
		t.Fatalf("baseline %v", got)
	}
	got["a#gitlab-pat"] = "GitLab token"
	got["gone#npm"] = "npm token"
	delete(got, "b#npm")
	lost, gained := r.Check(got)
	if len(lost) != 2 || !strings.Contains(lost[0], "a:2 GitLab token (a#gitlab-pat) is no longer found") || !strings.Contains(lost[1], "gone#npm (npm token) is no longer in the corpus") {
		t.Errorf("lost %q", lost)
	}
	if len(gained) != 1 || gained[0] != "b:7 npm token" {
		t.Errorf("gained %q", gained)
	}
	if !strings.Contains(r.Markdown(), "| `b:8` | UUID | **false alarm**: `x` | not run |") {
		t.Error(r.Markdown())
	}
}
