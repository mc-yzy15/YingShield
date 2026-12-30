package localmodel

import (
	"context"
	"math"
	"net/url"
	"strings"
	"unicode"
)

// HeuristicProvider is the no-model fallback used while no local
// inference engine is compiled in (or no model is downloaded).
//
// It is NOT an AI model. It is a small, deterministic payload-shape
// scorer: substring/structural features of the request are weighted
// and summed into a score in [0,1]. It exists so the AI-defense
// pipeline has an honest, labelled degradation path instead of a
// silent pass or a fabricated "model" verdict. Every Verdict it
// returns is produced under Name() "localmodel:heuristic (not an
// AI model)" with the matched features in Reason, so operators and
// reports can
// never mistake it for model output.
//
// It overlaps CRS rules by design but at much lower fidelity: treat
// its score as an escalation hint for unknown/API-shaped requests,
// never as a blocking decision on its own.
type HeuristicProvider struct{}

// NewHeuristicProvider returns the fallback provider.
func NewHeuristicProvider() *HeuristicProvider { return &HeuristicProvider{} }

// Name implements the aicheck.Provider contract (mirrored types) and
// labels this provider as what it is: not an AI model.
func (h *HeuristicProvider) Name() string {
	return "localmodel:heuristic (not an AI model)"
}

// feature is one weighted payload-shape signal. needles are matched
// case-insensitively against the decoded payload; any one match
// fires the feature once.
type feature struct {
	category string
	reason   string
	weight   float64
	needles  []string
}

var heuristicFeatures = []feature{
	{"sqli", "sql injection shape", 0.55, []string{
		"union select", "union all select", "' or '1'='1", "' or 1=1",
		"or 1=1--", "sleep(", "benchmark(", "waitfor delay",
		"information_schema", "extractvalue(", "updatexml(",
	}},
	{"xss", "xss shape", 0.45, []string{
		"<script", "javascript:", "onerror=", "onload=", "onfocus=",
		"alert(", "document.cookie", "<svg", "<iframe",
	}},
	{"traversal", "path traversal shape", 0.4, []string{
		"../", "..\\", "/etc/passwd", "/etc/shadow", "boot.ini",
		"win.ini", ".env", ".git/config",
	}},
	{"rce", "command injection shape", 0.45, []string{
		";cat ", "|cat ", "`cat ", "$(cat", ";id", "|id", "`id`",
		"/bin/sh", "/bin/bash", "powershell", "cmd.exe", "wget http",
		"curl http",
	}},
	{"ssrf", "ssrf / metadata shape", 0.5, []string{
		"169.254.169.254", "metadata.google.internal",
		"instance-data", "file://", "gopher://", "dict://",
	}},
	{"ssti", "template / expression injection shape", 0.45, []string{
		"${jndi:", "{{7*7}}", "${7*7}", "#{7*7}", "<%= ", "ognl",
	}},
	{"deserialization", "deserialization / php shape", 0.4, []string{
		"o:8:\"", "aced0005", "<?php", "eval(", "base64_decode(",
		"system(", "passthru(",
	}},
	{"scanner", "scanner / probe path", 0.35, []string{
		"/wp-admin", "/wp-login", "/phpmyadmin", "/.aws/",
		"/actuator", "/swagger", "/.svn/", "/backup", "/dump.sql",
		"/xmlrpc.php", "/vendor/phpunit",
	}},
	{"injection", "null byte / control injection", 0.35, []string{"\x00", "%00"}},
}

// scannerUAs are user-agent substrings of known probing tools.
var scannerUAs = []string{
	"sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei",
	"dirbuster", "gobuster", "hydra", "wpscan", "acunetix",
	"nessus", "openvas", "python-requests", "go-http-client",
	"curl/", "wget/",
}

// Classify scores the input's payload shape. It never errors; the
// context is accepted for contract symmetry with Provider.
func (h *HeuristicProvider) Classify(ctx context.Context, in Input) (Verdict, error) {
	if err := ctx.Err(); err != nil {
		return Verdict{}, err
	}
	raw := in.Text()
	// Decode percent-encoding (twice, to catch double-encoding)
	// before matching so %75nion%20select cannot slip past; the
	// presence of double-encoding is itself a signal.
	decoded, doubleEncoded := decodeTwice(raw)
	hay := strings.ToLower(decoded)

	var score float64
	var reasons []string
	category := ""
	for _, f := range heuristicFeatures {
		for _, n := range f.needles {
			if strings.Contains(hay, n) {
				score += f.weight
				if category == "" {
					category = f.category
				}
				reasons = append(reasons, f.reason+": "+strings.TrimSpace(n))
				break
			}
		}
	}
	ua := strings.ToLower(in.UserAgent)
	for _, s := range scannerUAs {
		if strings.Contains(ua, s) {
			score += 0.3
			reasons = append(reasons, "scanner-like user agent: "+s)
			break
		}
	}
	if in.UserAgent == "" {
		score += 0.05
		reasons = append(reasons, "missing user agent")
	}
	if doubleEncoded {
		score += 0.2
		reasons = append(reasons, "double percent-encoding")
	}
	if n := countEncodedBytes(raw); n >= 8 {
		score += 0.1
		reasons = append(reasons, "heavy percent-encoding")
	}
	if e := shannonEntropy(in.Path + in.Query + string(in.Body)); e > 4.5 && len(in.Path+in.Query)+len(in.Body) >= 64 {
		score += 0.15
		reasons = append(reasons, "high-entropy payload")
	}
	if len(in.Body) > 8192 {
		score += 0.05
		reasons = append(reasons, "large body")
	}
	if ratio := nonPrintableRatio(raw); ratio > 0.05 {
		score += 0.2
		reasons = append(reasons, "non-printable bytes in request")
	}
	// Squash: independent weak signals accumulate but never reach
	// certainty — this is a heuristic, not a judgement.
	score = 1 - math.Exp(-1.5*score)
	if score > 0.99 {
		score = 0.99
	}
	if len(reasons) == 0 {
		reasons = []string{"no heuristic payload-shape signals"}
	}
	return verdictFromAttackProb(score, category,
		"heuristic (not an AI model): "+strings.Join(reasons, "; ")), nil
}

// decodeTwice percent-decodes s up to twice, reporting whether the
// second pass changed anything (double-encoding). Invalid escapes
// are left as-is.
func decodeTwice(s string) (string, bool) {
	once, err := url.PathUnescape(s)
	if err != nil {
		return s, false
	}
	twice, err := url.PathUnescape(once)
	if err != nil || twice == once {
		return once, false
	}
	return twice, true
}

func countEncodedBytes(s string) int {
	n := 0
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '%' && isHex(s[i+1]) && isHex(s[i+2]) {
			n++
			i += 2
		}
	}
	return n
}

func isHex(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	var e float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(len(s))
		e -= p * math.Log2(p)
	}
	return e
}

func nonPrintableRatio(s string) float64 {
	if s == "" {
		return 0
	}
	bad, total := 0, 0
	for _, r := range s {
		total++
		if r == unicode.ReplacementChar || (unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r') {
			bad++
		}
	}
	return float64(bad) / float64(total)
}
