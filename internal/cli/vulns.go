package cli

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/checks"
)

func newVulnerabilitiesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "vulnerabilities",
		Short: "Manage the vulnerability feed",
	}
	var force, quiet bool
	update := &cobra.Command{
		Use:   "update",
		Short: "Download the vulnerability feed if the copy is a day old",
		Long: "Download the Wordfence Intelligence vulnerability feed when the copy kept in the\n" +
			"state directory is a day old (always with --force), unless Wordfence asked to\n" +
			"wait. `wpatrol schedule install` runs it every hour at this server's own\n" +
			"minute, so that servers sharing an API key do not download at the same time.\n\n" +
			"It fails (exit code 2) only when a download fails and no usable copy is left: a\n" +
			"download that has to wait, or fails while a recent copy is there, is retried at\n" +
			"the next run.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			out, errOut := styles(cmd)
			w := cmd.OutOrStdout()
			if cfg.Vulnerabilities.WordfenceAPIKey == "" {
				if !quiet {
					fmt.Fprintln(w, out.dim("No Wordfence Intelligence API key configured (vulnerabilities.wordfence_api_key): nothing to do."))
				}
				return nil
			}
			env := checks.NewEnv()
			env.StateDir = cfg.StateDir
			env.WordfenceKey = cfg.Vulnerabilities.WordfenceAPIKey
			env.WordfenceFeedURL = os.Getenv("WPATROL_WORDFENCE_FEED_URL")
			u, err := checks.FeedSource(env).Refresh(cmd.Context(), force)
			age := func() string { return time.Since(u.Fetched).Round(time.Minute).String() }
			switch {
			case err != nil && u.Usable:
				// The copy still serves: retried at the next run.
				fmt.Fprintln(cmd.ErrOrStderr(), errOut.warn("warning: "+err.Error()+" (the copy downloaded "+age()+" ago is used meanwhile)"))
				return nil
			case err != nil:
				return err
			case u.Status == "downloaded":
				fmt.Fprintln(w, out.success(fmt.Sprintf("Vulnerability feed downloaded: %d plugins, themes and core versions with known vulnerabilities.", u.Entries)))
			case quiet:
			case u.Status == "fresh":
				fmt.Fprintln(w, out.success("The vulnerability feed is up to date (downloaded "+age()+" ago)."))
			case u.Status == "postponed":
				fmt.Fprintln(w, out.warn("Wordfence asked to wait: next download after "+u.Until.Local().Format("15:04")+
					" (one download every 30 minutes per API key)."))
			}
			// Waiting is expected (another server with the same key just
			// downloaded): not a failure, even before the first copy; scans
			// report the check as not run meanwhile.
			return nil
		},
	}
	update.Flags().BoolVar(&force, "force", false, "download even if the copy is recent")
	update.Flags().BoolVar(&quiet, "quiet", false, "print only downloads and problems (for the scheduled job)")
	cmd.AddCommand(update)
	return cmd
}
