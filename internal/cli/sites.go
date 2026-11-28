package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/config"
	"github.com/encodia/wpatrol/internal/discovery"
)

// discoveryFlags are shared by every command that needs to find sites.
type discoveryFlags struct {
	roots    []string
	exclude  []string
	maxDepth int
	jsonOut  bool
}

func (f *discoveryFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringArrayVar(&f.roots, "root", nil,
		"directory to search (repeatable; default: "+strings.Join(discovery.DefaultRoots, ", ")+")")
	cmd.Flags().StringArrayVar(&f.exclude, "exclude", nil, "path prefix to skip (repeatable)")
	cmd.Flags().IntVar(&f.maxDepth, "max-depth", discovery.DefaultMaxDepth, "maximum directory depth below each root")
	cmd.Flags().BoolVar(&f.jsonOut, "json", false, "print machine-readable JSON")
}

// find runs discovery. Flags given on the command line win over the
// configuration file.
func (f *discoveryFlags) find(cmd *cobra.Command, cfg *config.Config) (discovery.Result, error) {
	opts := discovery.Options{Roots: cfg.Discovery.Roots, Exclude: cfg.Discovery.Exclude, MaxDepth: cfg.Discovery.MaxDepth}
	if cmd.Flags().Changed("root") {
		opts.Roots = f.roots
	}
	if cmd.Flags().Changed("exclude") {
		opts.Exclude = f.exclude
	}
	if cmd.Flags().Changed("max-depth") {
		opts.MaxDepth = f.maxDepth
	}
	return discovery.Find(opts)
}

func newSitesCmd() *cobra.Command {
	var flags discoveryFlags
	cmd := &cobra.Command{
		Use:   "sites",
		Short: "List the WordPress installations found on this server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			res, err := flags.find(cmd, cfg)
			if err != nil {
				return err
			}
			if flags.jsonOut {
				return writeJSON(cmd.OutOrStdout(), res)
			}
			out, errOut := styles(cmd)
			printSites(cmd.OutOrStdout(), out, res)
			printSkipped(cmd.ErrOrStderr(), errOut, res.Skipped)
			return nil
		},
	}
	flags.register(cmd)
	return cmd
}

func printSites(w io.Writer, st style, res discovery.Result) {
	if len(res.Sites) == 0 {
		fmt.Fprintln(w, st.warn("No WordPress installations found."))
		return
	}
	rows := make([][]string, 0, len(res.Sites))
	for _, s := range res.Sites {
		rows = append(rows, []string{s.Name, dash(s.Version), string(s.Layout), dash(s.Platform), dash(s.Owner), s.WebRoot})
	}
	st.table(w,
		[]string{"NAME", "VERSION", "LAYOUT", "PLATFORM", "OWNER", "WEB ROOT"},
		rows,
		[]func(string) string{st.bold, nil, nil, nil, nil, st.dim})

	for _, s := range res.Sites {
		for _, warn := range s.Warnings {
			fmt.Fprintf(w, "%s %s\n", st.warn("warning: "+warn), st.dim(s.WebRoot))
		}
	}
	fmt.Fprintf(w, "\n%s%d installation(s) found.\n", st.emoji("🔎"), len(res.Sites))
}

func printSkipped(w io.Writer, st style, skipped []discovery.Skipped) {
	for _, s := range skipped {
		fmt.Fprintf(w, "%s%s\n", st.emoji("ℹ️"), st.dim(fmt.Sprintf("note: not scanned: %s (%s)", s.Path, s.Reason)))
	}
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
