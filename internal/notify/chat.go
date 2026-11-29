package notify

import (
	"fmt"
	"sort"
	"strings"

	"github.com/encodia/wpatrol/internal/findings"
)

// markup formats text for a chat service (Discord, Slack).
type markup struct {
	bold func(string) string
	// code shows text as inline code; s is not escaped yet.
	code func(string) string
	// escape makes text from a site safe: no formatting, links or mentions.
	escape func(string) string
	// length counts characters as the service does for its limits.
	length func(string) int
}

// tone is the color of a message: green, yellow or that of a severity.
type tone struct {
	ok, warning bool
	severity    findings.Severity
}

var (
	toneOK      = tone{ok: true}
	toneWarning = tone{warning: true}
)

func severityTone(s findings.Severity) tone { return tone{severity: s} }

// siteMax caps the text of one site well below the limits of the services,
// so that one large site does not fill a whole message.
const siteMax = 1800

// siteText lists a site's new problems. Whole lines are dropped, not cut,
// when the text would exceed siteMax.
func siteText(g siteGroup, mk markup) string {
	var lines []string
	for _, f := range g.Findings {
		line := fmt.Sprintf("%s %s %s", severityEmoji[f.Severity], mk.bold(strings.ToUpper(f.Severity.String())), mk.escape(f.Message))
		if f.Path != "" {
			line += "\n" + mk.code(f.Path)
		}
		lines = append(lines, line)
	}
	for _, ce := range g.Errors {
		lines = append(lines, fmt.Sprintf("⚠️ %s [%s] %s", mk.bold("NOT CHECKED"), ce.Check, mk.escape(ce.Message)))
	}

	var b strings.Builder
	if g.WebRoot != "" {
		b.WriteString(mk.code(g.WebRoot) + "\n")
	}
	for i, line := range lines {
		more := fmt.Sprintf("\n…and %d more on this site: run `wpatrol scan` for the full list", len(lines)-i)
		if mk.length(b.String())+mk.length(line)+1+mk.length(more) > siteMax {
			b.WriteString(more)
			break
		}
		b.WriteString("\n" + line)
	}
	return b.String()
}

func siteTone(g siteGroup) tone {
	if len(g.Findings) > 0 {
		return severityTone(maxSeverity(g.Findings))
	}
	return toneWarning
}

// summaryText renders the periodic status report: green when everything
// is fine, yellow for an update or an incomplete scan, the color of the most
// severe open problem otherwise.
func summaryText(m Message, sum Summary, mk markup) (status string, t tone, text string) {
	updateText, available := sum.UpdateLine(m.Version)
	status, t = "🟢", toneOK
	if available || sum.Unchecked > 0 {
		status, t = "🟡", toneWarning
	}
	if len(sum.Open) > 0 {
		sev := maxSeverity(sum.Open)
		status, t = severityEmoji[sev], severityTone(sev)
	}

	var b strings.Builder
	if available {
		b.WriteString("⬆️ " + mk.bold(mk.escape(updateText)) + "\n")
	} else {
		b.WriteString(mk.escape(updateText) + "\n")
	}
	scan := fmt.Sprintf("%d site(s) checked · last scan %s", sum.Sites, sum.Scan.Format("2006-01-02 15:04"))
	if sum.Unchecked > 0 {
		scan += fmt.Sprintf(" · ⚠️ %d check(s) could not run", sum.Unchecked)
	} else {
		scan += " · complete"
	}
	if sum.Excluded > 0 {
		scan += fmt.Sprintf(" · %d check(s) excluded by the configuration", sum.Excluded)
	}
	if sum.BelowLevel > 0 {
		scan += fmt.Sprintf(" · %d finding(s) below level %d", sum.BelowLevel, m.Level)
	}
	b.WriteString(scan + "\n")
	if len(sum.Open) == 0 {
		b.WriteString("No open problems")
	} else {
		b.WriteString(mk.bold(fmt.Sprintf("%d open problem(s)", len(sum.Open))) + ": " + countSummary(sum.Open))
		sites := map[string]int{}
		for _, f := range sum.Open {
			sites[f.Site]++
		}
		var lines []string
		for site, n := range sites {
			name := m.Names[site]
			if name == "" {
				name = site
			}
			lines = append(lines, fmt.Sprintf("• %s: %d", mk.escape(name), n))
		}
		sort.Strings(lines)
		if len(lines) > 15 {
			lines = append(lines[:15], fmt.Sprintf("• …and %d more site(s)", len(lines)-15))
		}
		b.WriteString("\n" + strings.Join(lines, "\n"))
	}
	if sum.Skipped > 0 {
		b.WriteString(fmt.Sprintf("\n%d path(s) not scanned (see `wpatrol scan`)", sum.Skipped))
	}
	return status, t, b.String()
}

// headlineIcon is the emoji in front of a report of changes.
func headlineIcon(m Message) string {
	switch {
	case len(m.New) > 0:
		return "🚨"
	case len(m.NewErrors) > 0:
		return "⚠️"
	default:
		return "✅"
	}
}
