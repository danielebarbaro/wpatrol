// Package dbscan looks in the database of a site for signs of compromise
// that leave no file behind: changed site addresses, code injected into
// options and posts, active plugins pointing outside the plugins
// directory.
package dbscan

import (
	"regexp"
	"strings"

	"github.com/encodia/wpatrol/internal/findings"
)

// Injection is code found in a database value.
type Injection struct {
	Severity findings.Severity
	// What describes it ("obfuscated JavaScript (eval of atob)").
	What string
	// Excerpt is a short piece of the value around it.
	Excerpt string
}

// jsSignatures recognise JavaScript that legitimate content does not need:
// analytics snippets, pixels, chat widgets and embeds are plain code
// loading from known hosts, not obfuscated, conditional or hidden code.
var jsSignatures = []struct {
	sev  findings.Severity
	what string
	re   *regexp.Regexp
}{
	{findings.High, "obfuscated JavaScript (eval of decoded code)",
		regexp.MustCompile(`(?i)\beval\s*\(\s*(?:window\.)?(?:atob|unescape|decodeuricomponent|string\.fromcharcode)\s*\(`)},
	{findings.High, "obfuscated JavaScript (document.write of decoded code)",
		regexp.MustCompile(`(?i)document\.write\s*\(\s*(?:window\.)?(?:atob|unescape|decodeuricomponent)\s*\(`)},
	{findings.High, "packed JavaScript (eval(function(p,a,c,k,e,d)…)",
		regexp.MustCompile(`(?i)eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)`)},
	{findings.High, "JavaScript built from character codes",
		regexp.MustCompile(`(?i)string\.fromcharcode\s*\(\s*\d{1,3}(?:\s*,\s*\d{1,3}){19,}`)},
	{findings.High, "script loaded from an IP address",
		regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']?(?:https?:)?//\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}[:/]`)},
	{findings.Medium, "redirect that depends on the visitor (referrer, user agent or cookies)",
		regexp.MustCompile(`(?is)(?:document\.referrer|navigator\.useragent|document\.cookie).{0,300}(?:window|document|top)\.location(?:\.href)?\s*=`)},
}

// reObfuscatorVar is the variable naming of javascript-obfuscator
// (_0x1a2b3c), found by the dozen in obfuscated code.
var reObfuscatorVar = regexp.MustCompile(`_0x[0-9a-f]{4,6}`)

// minObfuscatorVars is how many such names make code obfuscated.
const minObfuscatorVars = 10

var (
	reHiddenIframe = regexp.MustCompile(`(?is)<iframe\b[^>]*>`)
	reHidden       = regexp.MustCompile(`(?i)(?:display\s*:\s*none|visibility\s*:\s*hidden|width\s*=\s*["']?0["'\s>]|height\s*=\s*["']?0["'\s>]|left\s*:\s*-\d{3,})`)
	// Google Tag Manager's <noscript> iframe is hidden on purpose.
	reTrustedIframe = regexp.MustCompile(`(?i)src\s*=\s*["']?https://(?:www\.)?googletagmanager\.com/ns\.html`)
)

// Scan looks for injected code in a database value. phpSig, when set,
// recognises PHP backdoors (the content-malware signatures), stored in
// options to be run by a loader elsewhere.
func Scan(value string, phpSig func([]byte) string) (Injection, bool) {
	if phpSig != nil {
		if name := phpSig([]byte(value)); name != "" {
			return Injection{findings.Critical, "PHP malware: " + name, excerpt(value, firstIndex(value, "eval", "assert", "base64_decode", "system", "exec"))}, true
		}
	}
	for _, s := range jsSignatures {
		if loc := s.re.FindStringIndex(value); loc != nil {
			return Injection{s.sev, s.what, excerpt(value, loc[0])}, true
		}
	}
	if m := reObfuscatorVar.FindAllStringIndex(value, minObfuscatorVars); len(m) >= minObfuscatorVars {
		return Injection{findings.High, "obfuscated JavaScript (javascript-obfuscator)", excerpt(value, m[0][0])}, true
	}
	for _, loc := range reHiddenIframe.FindAllStringIndex(value, -1) {
		tag := value[loc[0]:loc[1]]
		if reHidden.MatchString(tag) && !reTrustedIframe.MatchString(tag) {
			return Injection{findings.Medium, "hidden iframe", excerpt(value, loc[0])}, true
		}
	}
	return Injection{}, false
}

func firstIndex(s string, words ...string) int {
	lower := strings.ToLower(s)
	best := -1
	for _, w := range words {
		if i := strings.Index(lower, w); i >= 0 && (best < 0 || i < best) {
			best = i
		}
	}
	return max(best, 0)
}

// excerpt returns about 80 characters from i, on one line.
func excerpt(s string, i int) string {
	start := max(i-10, 0)
	end := min(start+80, len(s))
	// Do not cut a UTF-8 sequence.
	for start > 0 && start < len(s) && s[start]&0xC0 == 0x80 {
		start--
	}
	for end < len(s) && s[end]&0xC0 == 0x80 {
		end++
	}
	out := strings.Join(strings.Fields(s[start:end]), " ")
	if start > 0 {
		out = "…" + out
	}
	if end < len(s) {
		out += "…"
	}
	return out
}
