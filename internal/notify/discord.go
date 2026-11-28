package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/encodia/wpatrol/internal/findings"
)

// Discord limits (https://discord.com/developers/docs/resources/message).
const (
	discordMaxEmbeds      = 10
	discordMaxTitle       = 256
	discordMaxDescription = 4096
	discordMaxTotal       = 6000 // all embed text in one message
	// discordBudget leaves a safety margin below discordMaxTotal.
	discordBudget = 5500
	// discordMaxMessages caps how many messages one report is split into.
	discordMaxMessages = 5
)

var discordColors = map[findings.Severity]int{
	findings.Critical: 0xE53935,
	findings.High:     0xFB8C00,
	findings.Medium:   0xFDD835,
	findings.Low:      0x1E88E5,
	findings.Info:     0x9E9E9E,
}

const (
	discordColorOK      = 0x43A047
	discordColorWarning = 0xFDD835
)

// Discord posts messages to a Discord webhook.
type Discord struct {
	WebhookURL string
	HTTP       *http.Client
}

func (d Discord) Name() string { return "discord" }

type discordPayload struct {
	Username        string           `json:"username"`
	Content         string           `json:"content"`
	Embeds          []discordEmbed   `json:"embeds,omitempty"`
	AllowedMentions *discordMentions `json:"allowed_mentions"`
}

type discordEmbed struct {
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description,omitempty"`
	Color       int            `json:"color"`
	Footer      *discordFooter `json:"footer,omitempty"`
}

type discordFooter struct {
	Text string `json:"text"`
}

// discordMentions with no parse types stops paths or messages from pinging
// @everyone or roles.
type discordMentions struct {
	Parse []string `json:"parse"`
}

func (d Discord) Send(ctx context.Context, m Message) error {
	for i, p := range d.payloads(m) {
		if i > 0 {
			// Webhooks accept a few messages per second: stay well below.
			select {
			case <-time.After(700 * time.Millisecond):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		body, err := json.Marshal(p)
		if err != nil {
			return err
		}
		if err := d.postWithRetry(ctx, body); err != nil {
			return err
		}
	}
	return nil
}

func (d Discord) postWithRetry(ctx context.Context, body []byte) error {
	for attempt := 0; ; attempt++ {
		retry, err := d.post(ctx, body)
		if err == nil || retry <= 0 || attempt == 1 {
			return err
		}
		select {
		case <-time.After(retry):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// post sends the payload; on HTTP 429 it returns how long to wait.
func (d Discord) post(ctx context.Context, body []byte) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.HTTP.Do(req)
	if err != nil {
		// The URL contains the webhook token: never include it in errors.
		return 0, fmt.Errorf("discord: request failed: %v", redact(err, d.WebhookURL))
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return 0, nil
	case resp.StatusCode == http.StatusTooManyRequests:
		wait := time.Second
		if s, err := strconv.ParseFloat(resp.Header.Get("Retry-After"), 64); err == nil && s > 0 && s <= 30 {
			wait = time.Duration(s * float64(time.Second))
		}
		return wait, fmt.Errorf("discord: rate limited (HTTP 429)")
	default:
		return 0, fmt.Errorf("discord: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
}

func redact(err error, secret string) string {
	return strings.ReplaceAll(err.Error(), secret, "<webhook>")
}

// payloads splits a message into as many Discord messages as needed (at most
// discordMaxMessages), each within Discord's limits. Sizes are counted in
// UTF-16 code units, as Discord does: an emoji counts 2.
func (d Discord) payloads(m Message) []discordPayload {
	newPayload := func() discordPayload {
		return discordPayload{Username: "wpatrol", AllowedMentions: &discordMentions{Parse: []string{}}}
	}
	footer := &discordFooter{Text: m.signature(" · ")}

	if m.Test {
		p := newPayload()
		p.Content = "✅ **wpatrol** · " + escapeMarkdown(m.Headline())
		p.Embeds = []discordEmbed{{
			Title:       "Notifications are working",
			Description: "This channel will receive wpatrol alerts from **" + m.Server + "**.",
			Color:       discordColorOK,
			Footer:      footer,
		}}
		return []discordPayload{p}
	}
	if u := m.Update; u != nil {
		p := newPayload()
		p.Content = "⬆️ **wpatrol** · " + escapeMarkdown(m.Headline())
		p.Embeds = []discordEmbed{{
			Title:       "wpatrol " + u.Latest + " is available",
			Description: "**" + escapeMarkdown(m.Server) + "** runs " + u.Installed + ". Update with:\n`sudo wpatrol self-update`",
			Color:       discordColorWarning,
			Footer:      footer,
		}}
		return []discordPayload{p}
	}
	if sum := m.Summary; sum != nil {
		p := newPayload()
		p.Content = "📊 **wpatrol** · " + escapeMarkdown(m.Headline())
		p.Embeds = []discordEmbed{summaryEmbed(m, *sum, footer)}
		return []discordPayload{p}
	}

	// One embed per site, plus one for the resolved problems.
	var embeds []discordEmbed
	for _, g := range m.bySite() {
		embeds = append(embeds, siteEmbed(g))
	}
	if m.Resolved > 0 {
		embeds = append(embeds, discordEmbed{
			Title:       fmt.Sprintf("✅ %d problem(s) resolved", m.Resolved),
			Description: "Previously reported problems that are no longer found.",
			Color:       discordColorOK,
		})
	}

	icon := "🚨"
	if len(m.New) == 0 {
		icon = "⚠️"
		if len(m.NewErrors) == 0 {
			icon = "✅"
		}
	}

	// Pack the embeds into messages. Room is kept in every message for the
	// footer and, in the last allowed one, for a "more sites" note.
	reserve := embedSize(discordEmbed{Footer: footer}) + embedSize(moreEmbed(999))
	var out []discordPayload
	cur, size := newPayload(), 0
	cur.Content = icon + " **wpatrol** · " + escapeMarkdown(m.Headline())
	for i, e := range embeds {
		es := embedSize(e)
		if len(cur.Embeds) == discordMaxEmbeds-1 || size+es > discordBudget-reserve {
			if len(out) == discordMaxMessages-1 {
				cur.Embeds = append(cur.Embeds, moreEmbed(len(embeds)-i))
				break
			}
			out = append(out, cur)
			cur, size = newPayload(), 0
			cur.Content = fmt.Sprintf("%s **wpatrol** · %s (continued)", icon, escapeMarkdown(m.Server))
		}
		cur.Embeds = append(cur.Embeds, e)
		size += es
	}
	out = append(out, cur)
	for i := range out {
		if n := len(out[i].Embeds); n > 0 {
			out[i].Embeds[n-1].Footer = footer
		}
	}
	return out
}

// siteEmbed lists a site's new problems. Whole lines are dropped, not cut,
// when the description would exceed Discord's limit.
func siteEmbed(g siteGroup) discordEmbed {
	e := discordEmbed{Title: truncateUTF16("📁 "+g.Name, discordMaxTitle), Color: discordColorWarning}
	if len(g.Findings) > 0 {
		e.Color = discordColors[maxSeverity(g.Findings)]
	}
	var lines []string
	for _, f := range g.Findings {
		line := fmt.Sprintf("%s **%s** %s", severityEmoji[f.Severity], strings.ToUpper(f.Severity.String()), escapeMarkdown(f.Message))
		if f.Path != "" {
			line += "\n`" + strings.ReplaceAll(f.Path, "`", "'") + "`"
		}
		lines = append(lines, line)
	}
	for _, ce := range g.Errors {
		lines = append(lines, fmt.Sprintf("⚠️ **NOT CHECKED** [%s] %s", ce.Check, escapeMarkdown(ce.Message)))
	}

	// A site description is also capped well below Discord's 4096 so that
	// one large site does not fill a whole message.
	const siteMax = 1800
	var b strings.Builder
	if g.WebRoot != "" {
		b.WriteString("`" + strings.ReplaceAll(g.WebRoot, "`", "'") + "`\n")
	}
	for i, line := range lines {
		more := fmt.Sprintf("\n…and %d more on this site: run `wpatrol scan` for the full list", len(lines)-i)
		if utf16Len(b.String())+utf16Len(line)+1+utf16Len(more) > siteMax {
			b.WriteString(more)
			break
		}
		b.WriteString("\n" + line)
	}
	e.Description = truncateUTF16(b.String(), discordMaxDescription)
	return e
}

func moreEmbed(n int) discordEmbed {
	return discordEmbed{
		Title:       fmt.Sprintf("…and %d more site(s)", n),
		Description: "Run `wpatrol scan` on the server for the full report.",
		Color:       discordColorWarning,
	}
}

// embedSize is what Discord counts towards the 6000 limit.
func embedSize(e discordEmbed) int {
	n := utf16Len(e.Title) + utf16Len(e.Description)
	if e.Footer != nil {
		n += utf16Len(e.Footer.Text)
	}
	return n
}

func utf16Len(s string) int { return len(utf16.Encode([]rune(s))) }

// truncateUTF16 shortens s to at most max UTF-16 code units, marking the cut.
func truncateUTF16(s string, max int) string {
	if utf16Len(s) <= max {
		return s
	}
	const mark = "…"
	r := []rune(s)
	for len(r) > 0 && utf16Len(string(r))+utf16Len(mark) > max {
		r = r[:len(r)-1]
	}
	return string(r) + mark
}

var markdownEscaper = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "~", `\~`, "`", "'", "|", `\|`, ">", `\>`)

func escapeMarkdown(s string) string { return markdownEscaper.Replace(s) }

// summaryEmbed renders the periodic status report: green when everything
// is fine, yellow for an update or an incomplete scan, the color of the most
// severe open problem otherwise.
func summaryEmbed(m Message, sum Summary, footer *discordFooter) discordEmbed {
	updateText, available := sum.UpdateLine(m.Version)
	status, color := "🟢", discordColorOK
	if available || sum.Unchecked > 0 {
		status, color = "🟡", discordColorWarning
	}
	if len(sum.Open) > 0 {
		sev := maxSeverity(sum.Open)
		status, color = severityEmoji[sev], discordColors[sev]
	}

	var b strings.Builder
	if available {
		b.WriteString("⬆️ **" + escapeMarkdown(updateText) + "**\n")
	} else {
		b.WriteString(escapeMarkdown(updateText) + "\n")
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
		b.WriteString(fmt.Sprintf("**%d open problem(s)**: %s", len(sum.Open), countSummary(sum.Open)))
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
			lines = append(lines, fmt.Sprintf("• %s: %d", escapeMarkdown(name), n))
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
	return discordEmbed{
		Title:       truncateUTF16(status+" "+m.Server, discordMaxTitle),
		Description: truncateUTF16(b.String(), discordMaxDescription),
		Color:       color,
		Footer:      footer,
	}
}
