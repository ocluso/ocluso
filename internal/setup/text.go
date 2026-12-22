package setup

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/keyformat"
)

// Marker styles for the blocks ocluso adds to text files.
type markers struct{ begin, end string }

var (
	shMarkers = markers{"# >>> ocluso >>> (added by `ocluso setup`; remove with `ocluso teardown`)", "# <<< ocluso <<<"}
	mdMarkers = markers{"<!-- >>> ocluso >>> (added by `ocluso setup`; remove with `ocluso teardown`) -->", "<!-- <<< ocluso <<< -->"}
)

var projectMarkers = markers{"<!-- >>> ocluso-project >>> (written by `ocluso project init --agents-md`) -->", "<!-- <<< ocluso-project <<< -->"}

// UpsertProjectBlock adds or replaces ocluso's section in a repo's
// AGENTS.md. Damaged markers are an error: replacing between them could
// delete the user's own text.
func UpsertProjectBlock(content, body string) (string, error) {
	crlf := strings.Contains(content, "\r\n") && strings.Count(content, "\n") == strings.Count(content, "\r\n")
	if crlf {
		content = strings.ReplaceAll(content, "\r\n", "\n")
	}
	begin, _, _ := strings.Cut(projectMarkers.begin, " (")
	b, e := strings.Count(content, begin), strings.Count(content, projectMarkers.end)
	if b > 1 || b != e || (b == 1 && strings.Index(content, begin) > strings.Index(content, projectMarkers.end)) {
		return "", fmt.Errorf("the ocluso-project section is damaged; delete its <!-- ... ocluso-project ... --> lines and run this again")
	}
	out, _ := upsertBlock(content, projectMarkers, body)
	if crlf {
		out = strings.ReplaceAll(out, "\n", "\r\n")
	}
	return out, nil
}

// findBlock returns the byte range [s,e) of the block including the end
// marker's trailing newline, or -1.
func findBlock(content string, m markers) (int, int) {
	beginKey := strings.SplitN(m.begin, " (", 2)[0]
	s := strings.Index(content, beginKey)
	if s < 0 {
		return -1, -1
	}
	// start of line
	if ls := strings.LastIndexByte(content[:s], '\n'); ls >= 0 {
		s = ls + 1
	} else {
		s = 0
	}
	rel := strings.Index(content[s:], m.end)
	if rel < 0 {
		return -1, -1
	}
	e := s + rel + len(m.end)
	if e < len(content) && content[e] == '\n' {
		e++
	}
	return s, e
}

// upsertBlock inserts or replaces a marked block. Returns the new content and
// the separator inserted before a newly appended block ("" if replaced).
func upsertBlock(content string, m markers, body string) (string, string) {
	block := m.begin + "\n" + strings.TrimRight(body, "\n") + "\n" + m.end + "\n"
	if s, e := findBlock(content, m); s >= 0 {
		return content[:s] + block + content[e:], ""
	}
	sep := ""
	switch {
	case content == "":
	case strings.HasSuffix(content, "\n"):
		sep = "\n"
	default:
		sep = "\n\n"
	}
	return content + sep + block, sep
}

// removeBlock removes a marked block and the separator recorded at insert time.
func removeBlock(content string, m markers, sep string) (string, bool) {
	s, e := findBlock(content, m)
	if s < 0 {
		return content, false
	}
	if sep == "" && s >= 2 && content[s-2:s] == "\n\n" && e == len(content) {
		sep = "\n" // no manifest: drop the blank line we would have added
	}
	if sep != "" && s >= len(sep) && content[s-len(sep):s] == sep {
		s -= len(sep)
	}
	prefix := content[:s]
	// If the user added lines after our block, keep them on their own line.
	if e < len(content) && prefix != "" && !strings.HasSuffix(prefix, "\n") {
		prefix += "\n"
	}
	return prefix + content[e:], true
}

// unifiedDiff renders a unified diff with 3 lines of context per hunk.
// Context and removed lines that look like they carry a secret are masked,
// so reviewing a diff of e.g. ~/.cursor/mcp.json never prints an API key.
func unifiedDiff(path string, a, b string, existed bool) string {
	if a == b {
		return ""
	}
	al, bl := splitLines(a), splitLines(b)
	pre := 0
	for pre < len(al) && pre < len(bl) && al[pre] == bl[pre] {
		pre++
	}
	suf := 0
	for suf < len(al)-pre && suf < len(bl)-pre && al[len(al)-1-suf] == bl[len(bl)-1-suf] {
		suf++
	}
	var ops []string
	for _, l := range al[:pre] {
		ops = append(ops, " "+l)
	}
	ops = append(ops, lcsOps(al[pre:len(al)-suf], bl[pre:len(bl)-suf])...)
	for _, l := range al[len(al)-suf:] {
		ops = append(ops, " "+l)
	}
	const ctx = 3
	var sb strings.Builder
	from := "a/" + path
	if !existed {
		from = "/dev/null"
	}
	fmt.Fprintf(&sb, "--- %s\n+++ b/%s\n", from, path)
	// line numbers before each op
	aNo, bNo := make([]int, len(ops)+1), make([]int, len(ops)+1)
	for i, op := range ops {
		aNo[i+1], bNo[i+1] = aNo[i], bNo[i]
		if op[0] != '+' {
			aNo[i+1]++
		}
		if op[0] != '-' {
			bNo[i+1]++
		}
	}
	for i := 0; i < len(ops); {
		if ops[i][0] == ' ' {
			i++
			continue
		}
		start := i - ctx
		if start < 0 {
			start = 0
		}
		end := i
		for end < len(ops) {
			if ops[end][0] != ' ' {
				end++
				continue
			}
			// extend through a context run only if another change follows within 2*ctx
			j := end
			for j < len(ops) && ops[j][0] == ' ' && j-end < 2*ctx {
				j++
			}
			if j < len(ops) && ops[j][0] != ' ' {
				end = j
				continue
			}
			break
		}
		stop := end + ctx
		if stop > len(ops) {
			stop = len(ops)
		}
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", aNo[start]+1, aNo[stop]-aNo[start], bNo[start]+1, bNo[stop]-bNo[start])
		for _, op := range ops[start:stop] {
			if op[0] != '+' {
				op = op[:1] + maskSecrets(op[1:])
			}
			sb.WriteString(op + "\n")
		}
		i = stop
	}
	return sb.String()
}

var (
	// key, separator, optional auth scheme, then the value. The scheme
	// ("Bearer", "Basic"…) belongs to the prefix: it is not the secret.
	secretAssign = regexp.MustCompile(`(?i)("?[A-Za-z0-9_.-]*(key|token|secret|password|passwd|pwd|credential|auth|bearer|pat)[A-Za-z0-9_.-]*"?\s*[:=]\s*(?:(?:bearer|basic|token|digest)\s+)?)("[^"]*"|'[^']*'|` + "`[^`]*`" + `|[^\s,;}]+)`)
	secretShape  = regexp.MustCompile(`(ghp_|github_pat_|gho_|glpat-|sk-ant-|sk-proj-|sk-|xox[abpr]-|AKIA|AIza|eyJ)[A-Za-z0-9_.\-]{8,}`)
	envNameOnly  = regexp.MustCompile(`^\$?[A-Z][A-Z0-9_]*$`)
)

const hidden = "•••(hidden by ocluso)"

// maskSecrets hides values that look like credentials in a line of someone's config.
func maskSecrets(line string) string {
	line = secretAssign.ReplaceAllStringFunc(line, func(m string) string {
		sub := secretAssign.FindStringSubmatch(m)
		v := sub[3]
		q := ""
		if strings.HasPrefix(v, `"`) || strings.HasPrefix(v, "'") || strings.HasPrefix(v, "`") {
			q = v[:1]
		}
		inner := strings.Trim(v, "\"'`")
		if len(inner) < 6 || strings.Contains(v, "${") || strings.HasPrefix(inner, "$") {
			return m
		}
		// A Markdown code span after "tokens:" is an example command or a
		// variable name, not a value. A known credential shape inside it is
		// still caught below.
		if q == "`" && (strings.ContainsAny(inner, " \t") || envNameOnly.MatchString(inner)) {
			return m
		}
		return sub[1] + q + hidden + q
	})
	return keyformat.Mask(secretShape.ReplaceAllString(line, hidden), hidden)
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

const maxDiff = 4_000_000

func lcsOps(a, b []string) []string {
	n, m := len(a), len(b)
	if n*m > maxDiff { // pathological: show replace
		var out []string
		for _, l := range a {
			out = append(out, "-"+l)
		}
		for _, l := range b {
			out = append(out, "+"+l)
		}
		return out
	}
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			out = append(out, " "+a[i])
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			out = append(out, "-"+a[i])
			i++
		default:
			out = append(out, "+"+b[j])
			j++
		}
	}
	for ; i < n; i++ {
		out = append(out, "-"+a[i])
	}
	for ; j < m; j++ {
		out = append(out, "+"+b[j])
	}
	return out
}
