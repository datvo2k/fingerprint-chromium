// Command browserctl manages identities and WireGuard endpoints, and runs one
// browser per identity inside its own network namespace.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/datvo2k/fingerprint-chromium/internal/config"
	"github.com/datvo2k/fingerprint-chromium/internal/endpoint"
	"github.com/datvo2k/fingerprint-chromium/internal/identity"
	"github.com/datvo2k/fingerprint-chromium/internal/nethelper"
	"github.com/datvo2k/fingerprint-chromium/internal/persona"
	"github.com/datvo2k/fingerprint-chromium/internal/runner"
)

const usage = `usage:
  browserctl endpoint import <dir> [--country <code>]
  browserctl endpoint list [--country <code>] [--healthy]
  browserctl endpoint check --all | <id>...
  browserctl endpoint disable <id>

  browserctl identity create [--persona <id|file>] [--country <code>] [--label <name>]
  browserctl identity list
  browserctl identity delete <id>

  browserctl run <identity> [-- <browser arguments>]
  browserctl stop <identity>
  browserctl cleanup
`

var countryRE = regexp.MustCompile(`^([A-Z]{2})?$`)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	err := run(ctx, os.Args[1:])
	stop()
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "browserctl:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) (err error) {
	if len(args) == 0 {
		return flag.ErrHelp
	}
	if os.Getuid() == 0 {
		return errors.New("do not run as root")
	}
	// Everything after "--" goes to the browser untouched.
	var browserArgs []string
	for i, a := range args {
		if a == "--" {
			args, browserArgs = args[:i], args[i+1:]
			break
		}
	}
	name, rest := args[0], args[1:]
	if (name == "endpoint" || name == "identity") && len(rest) > 0 {
		name, rest = name+" "+rest[0], rest[1:]
	}

	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var country, label, personaRef string
	var healthy, all bool
	switch name {
	case "endpoint import":
		fs.StringVar(&country, "country", "", "")
	case "endpoint list":
		fs.StringVar(&country, "country", "", "")
		fs.BoolVar(&healthy, "healthy", false, "")
	case "endpoint check":
		fs.BoolVar(&all, "all", false, "")
	case "identity create":
		fs.StringVar(&country, "country", "", "")
		fs.StringVar(&label, "label", "", "")
		fs.StringVar(&personaRef, "persona", "linux-desktop-01", "")
	}
	pos, err := parse(fs, rest)
	if err != nil {
		return err
	}
	if !countryRE.MatchString(country) {
		return errors.New("--country must be a two-letter code such as VN")
	}
	if len(browserArgs) > 0 && name != "run" {
		return flag.ErrHelp
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	dir, err := config.DataDir()
	if err != nil {
		return err
	}
	store, err := endpoint.Open(ctx, filepath.Join(dir, "state.db"))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	r := &runner.Runner{
		Config:     cfg,
		Endpoints:  store,
		Identities: identity.Store{Root: filepath.Join(dir, "identities")},
		Helper:     nethelper.Client{Path: cfg.HelperPath},
		Log:        os.Stderr,
	}

	switch {
	case name == "endpoint import" && len(pos) == 1:
		return importDir(ctx, r, pos[0], country)
	case name == "endpoint list" && len(pos) == 0:
		return listEndpoints(ctx, r, country, healthy)
	case name == "endpoint check" && all != (len(pos) > 0):
		return checkEndpoints(ctx, r, pos)
	case name == "endpoint disable" && len(pos) == 1:
		return store.Disable(ctx, pos[0])
	case name == "identity create" && len(pos) == 0:
		return createIdentity(ctx, r, personaRef, country, label)
	case name == "identity list" && len(pos) == 0:
		return listIdentities(ctx, r)
	case name == "identity delete" && len(pos) == 1:
		return deleteIdentity(r, pos[0])
	case name == "run" && len(pos) == 1:
		return r.Run(ctx, pos[0], browserArgs)
	case name == "stop" && len(pos) == 1:
		return r.Stop(ctx, pos[0])
	case name == "cleanup" && len(pos) == 0:
		return r.Cleanup(ctx)
	}
	return flag.ErrHelp
}

// parse allows flags before and after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func importDir(ctx context.Context, r *runner.Runner, dir, country string) error {
	files, err := filepath.Glob(filepath.Join(dir, "*.conf"))
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no .conf files in %s", dir)
	}
	added, known, failed := 0, 0, 0
	for _, path := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		label := strings.TrimSuffix(filepath.Base(path), ".conf")
		isNew, err := importFile(ctx, r, path, label, country)
		switch {
		case err != nil:
			failed++
			fmt.Fprintf(os.Stderr, "%s: %v\n", filepath.Base(path), err)
		case isNew:
			added++
		default:
			known++
		}
	}
	fmt.Printf("imported %d, already known %d, failed %d\n", added, known, failed)
	if failed > 0 {
		return fmt.Errorf("%d of %d configs were not imported", failed, len(files))
	}
	return nil
}

func importFile(ctx context.Context, r *runner.Runner, path, label, country string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	res, err := r.Helper.Import(ctx, f)
	if err != nil {
		return false, err
	}
	return r.Endpoints.Add(ctx, res.ID, label, country, res.KeyFingerprint)
}

func listEndpoints(ctx context.Context, r *runner.Runner, country string, healthy bool) error {
	list, err := r.Endpoints.List(ctx, country, healthy)
	if err != nil {
		return err
	}
	return table("ID\tLABEL\tCOUNTRY\tSTATUS\tEXIT IP\tLATENCY\tKEY\tLEASED BY", func(w io.Writer) {
		for _, e := range list {
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%dms\t%s\t%s\n", e.ID, e.Label, dash(e.Country), e.Status,
				dash(e.LastExitIP), e.LatencyMS, e.KeyFingerprint[:8], dash(e.LeasedBy))
		}
	})
}

func checkEndpoints(ctx context.Context, r *runner.Runner, ids []string) error {
	var list []endpoint.Endpoint
	if len(ids) == 0 {
		all, err := r.Endpoints.List(ctx, "", false)
		if err != nil {
			return err
		}
		for _, e := range all {
			if e.Status != "disabled" {
				list = append(list, e)
			}
		}
	}
	for _, id := range ids {
		e, err := r.Endpoints.Get(ctx, id)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		list = append(list, e)
	}
	failed := 0
	err := r.Check(ctx, list, func(c runner.CheckResult) {
		switch {
		case c.Skipped:
			fmt.Printf("%s  skipped  %v\n", c.Endpoint.ID, c.Err)
		case c.Err != nil:
			failed++
			fmt.Printf("%s  FAILED   %v\n", c.Endpoint.ID, c.Err)
		default:
			fmt.Printf("%s  ok       %s\n", c.Endpoint.ID, c.ExitIP)
		}
	})
	if err != nil {
		return err
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d endpoints failed", failed, len(list))
	}
	return nil
}

func createIdentity(ctx context.Context, r *runner.Runner, personaRef, country, label string) error {
	p, err := persona.Load(personaRef)
	if err != nil {
		return err
	}
	existing, err := r.Identities.List()
	if err != nil {
		return err
	}
	bound := map[string]bool{}
	for _, i := range existing {
		bound[i.EndpointID] = true
	}
	e, err := r.Endpoints.Pick(ctx, country, bound)
	if err != nil {
		return err
	}
	i, err := r.Identities.Create(p, label, e.Country, e.ID)
	if err != nil {
		return err
	}
	fmt.Println(i.ID)
	return nil
}

func listIdentities(ctx context.Context, r *runner.Runner) error {
	list, err := r.Identities.List()
	if err != nil {
		return err
	}
	leases, err := r.Endpoints.Leases(ctx)
	if err != nil {
		return err
	}
	state := map[string]string{}
	for _, l := range leases {
		state[l.Owner] = "running"
		if !l.Proc.Alive() {
			state[l.Owner] = "stale"
		}
	}
	return table("ID\tLABEL\tPERSONA\tCOUNTRY\tENDPOINT\tCHROMIUM\tSTATE", func(w io.Writer) {
		for _, i := range list {
			s := state[i.ID]
			if s == "" {
				s = "stopped"
			}
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", i.ID, dash(i.Label), i.Persona.ID, dash(i.Country),
				i.EndpointID, dash(i.ChromiumVersion), s)
		}
	})
}

func deleteIdentity(r *runner.Runner, id string) error {
	i, err := r.Identities.Load(id)
	if err != nil {
		return err
	}
	// Fail before asking. Delete takes the lock again.
	unlock, err := r.Identities.Lock(id)
	if err != nil {
		return err
	}
	unlock()
	fmt.Fprintf(os.Stderr, "This permanently deletes identity %s (%s) with its cookies and logins.\nType the ID to confirm: ", id, dash(i.Label))
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if strings.TrimSpace(line) != id {
		return errors.New("not confirmed, nothing was deleted")
	}
	return r.Identities.Delete(id)
}

func table(header string, rows func(io.Writer)) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, header)
	rows(w)
	return w.Flush()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
