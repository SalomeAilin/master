package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"syscall"
	"time"

	"network-owned-engine/internal/deploy"
	"network-owned-engine/internal/dnsobserver"
	"network-owned-engine/internal/dnsservice"
	"network-owned-engine/internal/evidence"
	"network-owned-engine/internal/healthcheck"
	"network-owned-engine/internal/policy"
	"network-owned-engine/internal/proxyconfig"
	"network-owned-engine/internal/routing"
	"network-owned-engine/internal/runtimecheck"
	"network-owned-engine/internal/service"
	"network-owned-engine/internal/statuspage"
	"network-owned-engine/internal/wiredguard"
)

func applicationCommand(args []string) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}
	switch args[0] {
	case "service", "worker", "prepare-service", "check-service", "config", "status", "evidence", "upgrade", "maintenance", "wired-app":
	default:
		return false, nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var err error
	switch args[0] {
	case "wired-app":
		err = wiredguard.Run(ctx, args[1:])
	case "evidence":
		err = evidence.Run(args[1:])
	case "upgrade":
		flags := flag.NewFlagSet("upgrade", flag.ContinueOnError)
		native := flags.Bool("native-dns", false, "replace the external DNS backend")
		recoverWired := flags.Bool("recover-wired-after-reboot", false, "archive a verified stale wired session before upgrading")
		if err := flags.Parse(args[1:]); err != nil {
			return true, err
		}
		if flags.NArg() > 1 {
			return true, errors.New("usage: network-domain-engine upgrade [-native-dns] [service.json]")
		}
		var releaseWired func()
		if *recoverWired {
			releaseWired, err = wiredguard.LockForUpgradeAfterReboot(ctx)
		} else {
			releaseWired, err = wiredguard.LockForUpgrade()
		}
		if err != nil {
			return true, err
		}
		defer releaseWired()
		config := service.ConfigPath
		if flags.NArg() == 1 {
			config = flags.Arg(0)
		}
		executable, e := os.Executable()
		if e != nil {
			return true, e
		}
		executable, e = filepath.EvalSymlinks(executable)
		if e != nil {
			return true, e
		}
		_, err = deploy.Consolidate(ctx, filepath.Dir(executable), config, os.Stdout, false, *native)
	case "maintenance":
		err = maintenanceCommand(ctx, args[1:])
	case "service", "check-service":
		flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
		path := flags.String("c", service.ConfigPath, "unified service configuration")
		live := flags.Bool("live", false, "run the isolated proxy preflight without installing")
		native := flags.Bool("native-dns", false, "include native DNS migration preflight")
		if err = flags.Parse(args[1:]); err == nil {
			if flags.NArg() != 0 {
				return true, errors.New("positional service arguments rejected")
			}
			if args[0] == "service" {
				if *live || *native {
					return true, errors.New("live preflight is only available with check-service")
				}
				err = service.Run(ctx, *path)
			} else if *live {
				executable, e := os.Executable()
				if e != nil {
					return true, e
				}
				_, err = deploy.Consolidate(ctx, filepath.Dir(executable), *path, os.Stdout, true, *native)
			} else {
				if *native {
					return true, errors.New("-native-dns requires -live")
				}
				var c service.Config
				c, err = service.Load(*path, false)
				if err == nil && c.Version == 2 {
					err = service.CheckInstallation(c)
				}
			}
		}
	case "worker":
		err = worker(ctx, args[1:])
	case "prepare-service":
		if len(args) != 2 {
			return true, errors.New("usage: network-domain-engine prepare-service output.json")
		}
		var account *user.User
		account, err = user.Current()
		if err != nil {
			break
		}
		var c service.Config
		c, err = service.Prepare(account, runtimecheck.Run)
		if err != nil {
			break
		}
		var data []byte
		data, err = json.MarshalIndent(c, "", "  ")
		if err == nil {
			err = service.WriteNew(args[1], append(data, '\n'))
		}
	case "config":
		err = configCommand(args[1:])
	case "status":
		if len(args) != 1 {
			return true, errors.New("usage: network-domain-engine status")
		}
		err = statusCommand(ctx, []string{"-check"}, false)
	}
	if err == context.Canceled || errors.Is(err, flag.ErrHelp) {
		err = nil
	}
	return true, err
}

func maintenanceCommand(ctx context.Context, args []string) error {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Println("maintenance: backups | inspect-backup <exact-path> | remove-backup <exact-path> | residues | cleanup-residues | enable | rollback")
		return nil
	}
	if !validMaintenanceArguments(args) {
		return errors.New("invalid maintenance arguments")
	}
	if os.Geteuid() != 0 {
		return errors.New("administrator authorization required")
	}
	paths := runtimecheck.Unified()
	if _, err := os.Stat(service.PlistPath); os.IsNotExist(err) {
		paths = runtimecheck.Production
	} else if err != nil {
		return err
	} else {
		c, err := service.Load(service.ConfigPath, true)
		if err != nil {
			return err
		}
		paths.NativeDNS = c.Version == 2
	}
	d := deploy.New(paths, "", os.Stdout)
	d.Context = ctx
	d.Interrupted = func() bool { return ctx.Err() != nil }
	return runMaintenance(d, args)
}

func validMaintenanceArguments(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "backups", "residues", "cleanup-residues", "enable", "rollback":
		return len(args) == 1
	case "inspect-backup", "remove-backup":
		return len(args) == 2
	default:
		return false
	}
}

func runMaintenance(d *deploy.Deployer, args []string) error {
	if !validMaintenanceArguments(args) {
		return errors.New("invalid maintenance arguments")
	}
	release, err := d.Lock()
	if err != nil {
		return err
	}
	defer release()
	var result any
	switch args[0] {
	case "backups":
		result, err = d.Backups()
	case "inspect-backup":
		result, err = d.InspectBackup(args[1])
	case "remove-backup":
		err = d.RemoveBackup(args[1])
	case "residues":
		result, err = d.Residues()
	case "cleanup-residues":
		err = d.CleanupResidues(false)
	case "enable":
		err = d.Enable()
	case "rollback":
		err = d.Rollback()
	}
	if err == nil && result != nil {
		err = json.NewEncoder(d.Out).Encode(result)
	}
	return err
}

func configCommand(args []string) error {
	flags := flag.NewFlagSet("config", flag.ContinueOnError)
	dir := flags.String("policy-dir", "", "repository policy directory")
	rules := flags.String("rules-directory", "", "installed seed directory")
	cache := flags.String("cache-path", "", "private rule cache")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return errors.New("usage: network-domain-engine config [flags] output.json")
	}
	if *dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return err
		}
		*dir, err = proxyconfig.FindPolicyDir(wd)
		if err != nil {
			return err
		}
	}
	c, err := proxyconfig.Build(*dir, *rules, *cache)
	if err != nil {
		return err
	}
	data, err := proxyconfig.Encode(c)
	if err != nil {
		return err
	}
	return service.WriteNew(flags.Arg(0), data)
}

func worker(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("missing worker role")
	}
	if args[0] == "dns" {
		return dnsWorker(ctx, args[1:])
	}
	if args[0] == "status" {
		if os.Geteuid() == 0 {
			return errors.New("status publishing requires its unprivileged account")
		}
		return statusCommand(ctx, args[1:], true)
	}
	if os.Geteuid() != 0 {
		return errors.New("routing workers require administrator privileges")
	}
	syscall.Umask(0o077)
	flags := flag.NewFlagSet("worker", flag.ContinueOnError)
	path := flags.String("service-config", service.ConfigPath, "installed service configuration")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || *path != service.ConfigPath {
		return errors.New("unexpected worker configuration")
	}
	c, err := service.Load(*path, true)
	if err != nil {
		return err
	}
	switch args[0] {
	case "guard", "routes":
		routes := c.Routes
		if args[0] == "routes" {
			routes.GuardLog = routes.ChinaLog
		}
		g := routing.New(routes)
		g.Updates = routing.NewAddressUpdater(addressSource(c), deploy.New(deploy.Production, "", os.Stderr).Lock)
		g.Run = func(args ...string) (string, error) { return runtimecheck.RunContext(ctx, 8*time.Second, args...) }
		if args[0] == "guard" {
			return g.RunOnce(ctx)
		}
		return g.Rebuild(ctx)
	case "health":
		job := healthcheck.ProductionJob(ctx)
		job.Paths = runtimecheck.Unified()
		job.Paths.NativeDNS = c.Version == 2
		return job.HealthCheck()
	case "observe":
		log := dnsobserver.NewLogger("/var/log/network-split-dns-event-route-agent.log")
		defer log.Close()
		router := &dnsobserver.Router{LockBindings: c.Routes.LockBindings, Policy: policy.New(c.Routes.ChinaList, c.Routes.ExtraList), Command: dnsobserver.RunCommand, Log: log, Gateway: c.Routes.WiredGateway, Interface: c.Routes.WiredInterface}
		follower := &dnsobserver.Follower{LogPath: "/var/log/dnsmasq-network-split-query.log", ConfigPath: c.Routes.DNSConfig, MaxBytes: dnsobserver.MaxQueryLogBytes, NativeWriter: c.Version == 2,
			Correlator: dnsobserver.NewCorrelator(nil, router.Bind), Log: log, Sleep: time.Sleep}
		return follower.Run(ctx)
	default:
		return errors.New("unknown worker role")
	}
}

func dnsWorker(ctx context.Context, args []string) error {
	if os.Geteuid() != -2 && uint64(os.Geteuid()) != 4294967294 {
		return errors.New("DNS worker must run as nobody")
	}
	flags := flag.NewFlagSet("worker dns", flag.ContinueOnError)
	path := flags.String("policy", "", "DNS policy")
	wired := flags.String("wired-interface", "", "domestic interface")
	wifi := flags.String("wifi-interface", "", "foreign interface")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !filepath.IsAbs(*path) {
		return errors.New("invalid DNS worker arguments")
	}
	c, err := dnsservice.Load(*path)
	if err != nil {
		return err
	}
	hosts, err := dnsservice.LoadHosts()
	if err != nil {
		return err
	}
	r, err := dnsservice.NewResolver(c, *wired, *wifi, hosts)
	if err != nil {
		return err
	}
	allowed, err := dnsservice.LocalNetworks()
	if err != nil {
		return err
	}
	logger := &dnsservice.QueryLogger{Path: c.QueryLog}
	if err := logger.Check(); err != nil {
		return err
	}
	l, err := c.ActivatedListeners()
	if err != nil {
		return err
	}
	s := dnsservice.Server{Resolver: r, Allowed: allowed, Logger: logger}
	return s.Serve(ctx, l)
}

func statusCommand(ctx context.Context, args []string, unified bool) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	flags := flag.NewFlagSet("status", flag.ContinueOnError)
	output := flags.String("output", "", "existing status HTML destination")
	state := flags.String("state", filepath.Join(home, "Library/Caches/network-split-log-guard.state"), "status state")
	log := flags.String("log", filepath.Join(home, "Library/Logs/network-split-log-guard.log"), "status log")
	check := flags.Bool("check", false, "collect without publishing")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !*check && !filepath.IsAbs(*output) {
		return errors.New("invalid status arguments")
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	collector := statuspage.New()
	if !unified {
		out, e := runtimecheck.RunContext(ctx, 4*time.Second, "/bin/launchctl", "print", "system/"+service.Label)
		unified = e == nil && service.ParseLaunch(out).Program == service.Binary
	}
	if unified {
		collector.Launchd = service.JobsDirectory
		collector.ObserverProgram = service.Binary
		if _, err := os.Lstat(filepath.Join(service.JobsDirectory, service.NativeDNSLabel+".plist")); err == nil {
			collector.NativeDNSProgram = service.Binary
		}
	}
	report := collector.Collect(ctx)
	if ctx.Err() == context.Canceled {
		return ctx.Err()
	}
	if *check {
		fmt.Printf("state=%s checked=%s checks=%d domain_routes=%d\n", report.State, report.Updated.Format(time.RFC3339), len(report.Checks), len(report.Domains))
		for _, row := range append(report.Checks, report.Domains...) {
			if row.State == "bad" || row.State == "drift" || row.State == "unknown" {
				fmt.Printf("%s: %s %s\n", row.Name, row.State, row.Detail)
			}
		}
		return nil
	}
	if err := report.Publish(*output, *state, *log); err != nil {
		return errors.Join(err, statuspage.RecordFailure(*state, *log, err))
	}
	return nil
}
