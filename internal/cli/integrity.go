package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/checks"
)

func newIntegrityCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "integrity",
		Short: "Approve changes to plugins and themes that wordpress.org cannot verify",
		Long: "Plugins and themes published on wordpress.org are compared with their official\n" +
			"release. The others (premium, custom, mu-plugins) are compared with a reference\n" +
			"recorded at the first scan and renewed by a new version or a deploy; a file\n" +
			"changed without either is reported until it is approved here.",
	}
	var flags discoveryFlags
	var all, yes bool
	approve := &cobra.Command{
		Use:     "approve [site...]",
		Short:   "Record the current plugin and theme files of sites as their reference",
		Example: "  wpatrol integrity approve shop\n  wpatrol integrity approve --all --yes",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && !all {
				return errors.New("name the sites to approve, or use --all")
			}
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			res, err := flags.find(cmd, cfg)
			if err != nil {
				return err
			}
			sites, err := selectSites(res.Sites, args, all)
			if err != nil {
				return err
			}
			env := checks.NewEnv()
			env.StateDir = cfg.StateDir
			check := checks.NewPluginIntegrity(env)
			out, _ := styles(cmd)
			w := cmd.OutOrStdout()
			pending := 0
			for _, s := range sites {
				fs, err := check.Run(cmd.Context(), s)
				var lines []string
				for _, f := range fs {
					if strings.Contains(f.Message, approveHint) {
						msg, _, _ := strings.Cut(f.Message, " (approve with:")
						lines = append(lines, fmt.Sprintf("  %s %s\n      %s", out.severity(f.Severity), msg, out.dim(f.Path)))
					}
				}
				if err != nil {
					fmt.Fprintf(w, "%s%s: %s\n", out.emoji("📁"), out.bold(s.Name), out.warn(err.Error()))
				}
				if len(lines) > 0 {
					fmt.Fprintf(w, "%s%s  %s\n%s\n", out.emoji("📁"), out.bold(s.Name), out.dim(s.WebRoot), strings.Join(lines, "\n"))
					pending += len(lines)
				}
			}
			if pending == 0 {
				fmt.Fprintln(w, out.success("Nothing to approve: plugins and themes match their reference."))
				return nil
			}
			if !yes {
				ok, err := confirm(cmd, fmt.Sprintf("\nApprove the plugin and theme files of %d site(s) as they are now? [y/N] ", len(sites)))
				if err != nil {
					return err
				}
				if !ok {
					fmt.Fprintln(w, "Nothing changed.")
					return nil
				}
			}
			for _, s := range sites {
				if _, err := check.Approve(cmd.Context(), s); err != nil {
					return fmt.Errorf("%s: %w", s.Name, err)
				}
			}
			fmt.Fprintln(w, out.success("Approved: the next scan no longer reports these changes."))
			return nil
		},
	}
	flags.register(approve)
	approve.Flags().MarkHidden("json")
	approve.Flags().BoolVar(&all, "all", false, "approve every site on this server")
	approve.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.AddCommand(approve)
	return cmd
}
