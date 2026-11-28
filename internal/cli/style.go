package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/encodia/wpatrol/internal/findings"
)

// Color modes accepted by --color.
const (
	colorAuto   = "auto"
	colorAlways = "always"
	colorNever  = "never"
)

// ANSI escape codes.
const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "1"
	ansiDim    = "2"
	ansiRed    = "1;31"
	ansiOrange = "1;38;5;208"
	ansiYellow = "1;33"
	ansiBlue   = "1;34"
	ansiGreen  = "1;32"
	ansiGray   = "37"
)

// style decorates output with colors and emoji. When disabled (output not a
// terminal, NO_COLOR set, --color=never) it prints plain ASCII, which keeps
// logs, emails and piped output clean.
type style struct{ on bool }

func newStyle(w io.Writer, mode string) style {
	switch mode {
	case colorAlways:
		return style{on: true}
	case colorNever:
		return style{on: false}
	}
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return style{on: false}
	}
	f, ok := w.(*os.File)
	if !ok {
		return style{on: false}
	}
	info, err := f.Stat()
	return style{on: err == nil && info.Mode()&os.ModeCharDevice != 0}
}

func validColorMode(mode string) error {
	switch mode {
	case colorAuto, colorAlways, colorNever:
		return nil
	}
	return fmt.Errorf("invalid --color value %q (use auto, always or never)", mode)
}

func (s style) paint(code, text string) string {
	if !s.on || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + ansiReset
}

func (s style) bold(text string) string { return s.paint(ansiBold, text) }
func (s style) dim(text string) string  { return s.paint(ansiDim, text) }

// emoji returns the symbol followed by a space, or nothing when plain.
func (s style) emoji(symbol string) string {
	if !s.on {
		return ""
	}
	return symbol + " "
}

var severityStyle = map[findings.Severity]struct{ emoji, color string }{
	findings.Critical: {"🔴", ansiRed},
	findings.High:     {"🟠", ansiOrange},
	findings.Medium:   {"🟡", ansiYellow},
	findings.Low:      {"🔵", ansiBlue},
	findings.Info:     {"⚪", ansiGray},
}

// severity renders a fixed-width severity label, e.g. "🔴 CRITICAL".
func (s style) severity(sev findings.Severity) string {
	label := fmt.Sprintf("%-8s", strings.ToUpper(sev.String()))
	st := severityStyle[sev]
	return s.emoji(st.emoji) + s.paint(st.color, label)
}

// severityCount renders e.g. "2 critical" in the severity's color.
func (s style) severityCount(sev findings.Severity, n int) string {
	return s.paint(severityStyle[sev].color, fmt.Sprintf("%d %s", n, sev))
}

func (s style) warn(text string) string    { return s.emoji("⚠️") + s.paint(ansiYellow, text) }
func (s style) success(text string) string { return s.emoji("✅") + s.paint(ansiGreen, text) }

// table prints aligned columns. Widths are computed on the plain text, so
// colors applied by paint (per column) do not break the alignment.
func (s style) table(w io.Writer, header []string, rows [][]string, paint []func(string) string) {
	widths := make([]int, len(header))
	for _, row := range append([][]string{header}, rows...) {
		for i, cell := range row {
			if n := utf8.RuneCountInString(cell); n > widths[i] {
				widths[i] = n
			}
		}
	}
	line := func(cells []string, color func(int, string) string) {
		var b strings.Builder
		for i, cell := range cells {
			if i > 0 {
				b.WriteString("  ")
			}
			pad := ""
			if i < len(cells)-1 {
				pad = strings.Repeat(" ", widths[i]-utf8.RuneCountInString(cell))
			}
			b.WriteString(color(i, cell) + pad)
		}
		fmt.Fprintln(w, b.String())
	}
	line(header, func(_ int, c string) string { return s.bold(c) })
	for _, row := range rows {
		line(row, func(i int, c string) string {
			if i < len(paint) && paint[i] != nil {
				return paint[i](c)
			}
			return c
		})
	}
}
