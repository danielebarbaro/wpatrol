package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/encodia/wpatrol/internal/admins"
	"github.com/encodia/wpatrol/internal/checks"
	"github.com/encodia/wpatrol/internal/discovery"
)

func newAdminsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "admins",
		Short: "Show and approve the administrators of each site",
		Long: "wpatrol scan reports changes to the administrators of each site (new\n" +
			"administrators, administrators removed, changed emails or logins, roles that\n" +
			"gain administrator-level permissions) until they are approved here.\n\n" +
			"Sites are named as in `wpatrol sites` (name or path).",
	}
	cmd.AddCommand(newAdminsListCmd(), newAdminsApproveCmd())
	return cmd
}

// adminSite is the administrators of one site compared with its reference.
type adminSite struct {
	site    discovery.Site
	key     string
	current admins.Snapshot
	record  admins.Record
	known   bool // a reference exists
	changes []admins.Change
	err     error
}

// readAdminSites finds the sites named in args (all when empty or all is
// set) and reads their administrators.
func readAdminSites(cmd *cobra.Command, flags *discoveryFlags, args []string, all bool) ([]adminSite, *admins.Store, error) {
	cfg, err := loadConfig(cmd)
	if err != nil {
		return nil, nil, err
	}
	res, err := flags.find(cmd, cfg)
	if err != nil {
		return nil, nil, err
	}
	sites, err := selectSites(res.Sites, args, all)
	if err != nil {
		return nil, nil, err
	}
	store, err := admins.OpenStore(cfg.StateDir)
	if err != nil {
		return nil, nil, err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	var out []adminSite
	for _, s := range sites {
		a := adminSite{site: s, key: admins.Key(s)}
		a.current, a.err = checks.ReadAdmins(ctx, s)
		a.record, a.known = store.Get(a.key)
		if a.err == nil && a.known {
			a.changes = admins.Diff(a.record.Approved, a.current)
		}
		out = append(out, a)
	}
	return out, store, nil
}

func selectSites(all []discovery.Site, names []string, everything bool) ([]discovery.Site, error) {
	if everything || len(names) == 0 {
		return all, nil
	}
	var out []discovery.Site
	for _, n := range names {
		found := false
		for _, s := range all {
			if n == s.Name || n == s.WebRoot || n == admins.Key(s) || strings.TrimSuffix(n, "/") == s.WebRoot {
				out = append(out, s)
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("no site named %q (see `wpatrol sites`)", n)
		}
	}
	return out, nil
}

func newAdminsListCmd() *cobra.Command {
	var flags discoveryFlags
	cmd := &cobra.Command{
		Use:   "list [site...]",
		Short: "List the administrators of each site and the changes to approve",
		RunE: func(cmd *cobra.Command, args []string) error {
			list, _, err := readAdminSites(cmd, &flags, args, false)
			if err != nil {
				return err
			}
			out, _ := styles(cmd)
			w := cmd.OutOrStdout()
			failed := false
			for _, a := range list {
				fmt.Fprintf(w, "%s%s  %s\n", out.emoji("📁"), out.bold(a.site.Name), out.dim(a.site.WebRoot))
				if a.err != nil {
					failed = true
					fmt.Fprintln(w, "  "+out.warn(a.err.Error()))
					fmt.Fprintln(w)
					continue
				}
				for _, ad := range a.current.Sorted() {
					fmt.Fprintln(w, "  "+a.current.Describe(ad))
				}
				if len(a.current.Admins) == 0 {
					fmt.Fprintln(w, "  "+out.warn("no administrators"))
				}
				switch {
				case !a.known:
					fmt.Fprintln(w, "  "+out.dim("No reference yet: the next scan records these administrators."))
				case len(a.changes) == 0:
					fmt.Fprintln(w, "  "+out.dim("Unchanged since "+a.record.ApprovedAt.Local().Format("2006-01-02 15:04")+"."))
				default:
					fmt.Fprintln(w, "  "+out.bold("To approve:"))
					printChanges(w, out, a.changes)
				}
				fmt.Fprintln(w)
			}
			if failed {
				return exitError{ExitError}
			}
			return nil
		},
	}
	flags.register(cmd)
	cmd.Flags().MarkHidden("json")
	return cmd
}

func printChanges(w io.Writer, out style, changes []admins.Change) {
	for _, c := range changes {
		fmt.Fprintf(w, "  %s %s\n", out.severity(c.Severity), c.Message)
	}
}

func newAdminsApproveCmd() *cobra.Command {
	var flags discoveryFlags
	var all, yes bool
	cmd := &cobra.Command{
		Use:   "approve [site...]",
		Short: "Approve the current administrators of sites as their new reference",
		Long: "Show what changed in the administrators of the named sites (or of every site\n" +
			"with --all) and, after confirmation, record the current administrators as\n" +
			"the reference. The changes are then no longer reported.",
		Example: "  wpatrol admins approve blog\n  wpatrol admins approve --all\n  wpatrol admins approve shop --yes",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && !all {
				return errors.New("name the sites to approve, or use --all")
			}
			list, store, err := readAdminSites(cmd, &flags, args, all)
			if err != nil {
				return err
			}
			out, _ := styles(cmd)
			w := cmd.OutOrStdout()
			var todo []adminSite
			failed := false
			for _, a := range list {
				switch {
				case a.err != nil:
					failed = true
					fmt.Fprintf(w, "%s%s: %s\n", out.emoji("📁"), out.bold(a.site.Name), out.warn(a.err.Error()))
				case !a.known || len(a.changes) > 0:
					fmt.Fprintf(w, "%s%s  %s\n", out.emoji("📁"), out.bold(a.site.Name), out.dim(a.site.WebRoot))
					if !a.known {
						fmt.Fprintf(w, "  No reference yet: %d administrator(s) will be recorded.\n", len(a.current.Admins))
					}
					printChanges(w, out, a.changes)
					todo = append(todo, a)
				}
			}
			if len(todo) == 0 {
				fmt.Fprintln(w, out.success("Nothing to approve."))
				if failed {
					return exitError{ExitError}
				}
				return nil
			}
			if !yes {
				ok, err := confirm(cmd, fmt.Sprintf("\nApprove the administrators of %d site(s) as they are now? [y/N] ", len(todo)))
				if err != nil {
					return err
				}
				if !ok {
					fmt.Fprintln(w, "Nothing changed.")
					return nil
				}
			}
			for _, a := range todo {
				store.Set(a.key, admins.Record{Approved: a.current, ApprovedAt: time.Now()})
			}
			if err := store.Save(); err != nil {
				return err
			}
			fmt.Fprintln(w, out.success(fmt.Sprintf("Approved %d site(s): the next scan no longer reports these changes.", len(todo))))
			if failed {
				return exitError{ExitError}
			}
			return nil
		},
	}
	flags.register(cmd)
	cmd.Flags().MarkHidden("json")
	cmd.Flags().BoolVar(&all, "all", false, "approve every site on this server")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

// confirm asks a yes/no question on the terminal.
func confirm(cmd *cobra.Command, question string) (bool, error) {
	in := cmd.InOrStdin()
	if f, ok := in.(*os.File); ok {
		if info, err := f.Stat(); err != nil || info.Mode()&os.ModeCharDevice == 0 {
			return false, errors.New("not a terminal: add --yes to approve without confirmation")
		}
	}
	fmt.Fprint(cmd.OutOrStdout(), question)
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return false, nil
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes" || answer == "s" || answer == "si" || answer == "sì", nil
}
