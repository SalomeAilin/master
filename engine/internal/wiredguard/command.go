package wiredguard

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strconv"
	"time"
)

func Run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Println("wired-app: plan | preflight | open | start | status | evidence | recover | recover-reboot | release [-uid <existing-user-id>] [-app baidu|feishu]")
		fmt.Println("start requires the installed engine, administrator authorization, and all existing target application processes closed. No daemon is installed.")
		fmt.Println("open reuses a verified session for the same user or starts a new foreground session. Direct application launches are not covered.")
		fmt.Println("evidence samples the proxy and controlled app processes three times, with private PF counters and recent proxy logs in JSON.")
		return nil
	}
	action := args[0]
	switch action {
	case "plan", "preflight", "open", "start", "status", "evidence", "recover", "recover-reboot", "release", "_launch":
	default:
		return errors.New("unknown wired-app action")
	}
	flags := flag.NewFlagSet("wired-app "+action, flag.ContinueOnError)
	uidDefault := os.Getuid()
	if uidDefault == 0 {
		if parsed, err := strconv.Atoi(os.Getenv("SUDO_UID")); err == nil {
			uidDefault = parsed
		}
	}
	appName := "baidu"
	if action != "_launch" && action != "status" && action != "evidence" {
		flags.StringVar(&appName, "app", "baidu", "target application (baidu or feishu)")
	}
	uid := flags.Uint("uid", uint(uidDefault), "existing unprivileged GUI account UID")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || uint64(*uid) > 2147483647 {
		return errors.New("invalid wired-app arguments")
	}
	intent, err := targetState(appName)
	if err != nil {
		return err
	}
	intent.UID = uint32(*uid)
	if action == "plan" {
		account, err := LookupAccount(uint32(*uid))
		if err != nil {
			return err
		}
		wired, err := installedWiredInterface(ctx, false)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"application": intent.executable(), "launch_arguments": intent.launchArgs(), "uid": account.UID, "original_gid": account.GID, "groups_before_primary_replacement": account.Groups, "proxy": "127.0.0.1:17891", "interface": wired, "anchor": Anchor, "state_directory": Directory, "deployment_verified": false, "requires": "administrator preflight, explicit app restart, live PF/socket verification and physical wired disconnect test", "boundary": "only processes and TCP/UDP sockets retaining the dedicated session credentials; external Finder/XPC brokers are not included"})
	}
	if os.Geteuid() != 0 {
		return errors.New("administrator authorization is required for PF and complete socket ownership inspection")
	}
	store := Store{Path: Directory, Owner: 0}
	if action == "evidence" {
		state, err := store.Read()
		if err != nil {
			return err
		}
		account, err := LookupAccount(state.UID)
		if err != nil {
			return err
		}
		report, err := (&Native{Store: store, Account: account}).Evidence(ctx, state)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(report)
	}
	if action == "status" {
		state, err := store.Read()
		if os.IsNotExist(err) {
			return json.NewEncoder(os.Stdout).Encode(map[string]any{"session": "absent", "verified": false})
		}
		if err != nil {
			return err
		}
		account, err := LookupAccount(state.UID)
		if err != nil {
			return err
		}
		native := &Native{Store: store, Account: account}
		snap, inspectErr := native.Inspect(ctx, &state)
		processes, sockets, ownerErr := Ownership(state, snap)
		counts, countErr := CountSockets(state, snap)
		verifyErr := native.Verify(ctx, state)
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"state": state, "controlled_processes": processes, "remaining_socket_objects": sockets, "controlled_holder_socket_objects": counts.Controlled, "seen_socket_objects_still_held": counts.Observed, "socket_observation_persisted": state.SocketObservationStarted, "status_observation_saved": false, "original_socket_credentials": "unknown: libproc does not expose so_cred", "unresolved_paths": snap.UnresolvedPaths, "barrier_verified": verifyErr == nil, "inspection_error": errorText(errors.Join(inspectErr, ownerErr, countErr, verifyErr)), "physical_disconnect_verified": false, "boundary": "ordinary-GID external brokers and socket transfers never observed by the controller are outside this session"})
	}
	if action != "preflight" {
		if err := RequireInstalled(); err != nil {
			return err
		}
	}
	if action == "open" {
		state, readErr := store.Read()
		if readErr == nil {
			if intent.Target != state.Target {
				return errors.New("another application owns the current wired session")
			}
			return reuseSession(ctx, store, state, uint32(*uid))
		}
		if !os.IsNotExist(readErr) {
			return readErr
		}
		action = "start"
	}
	if action == "_launch" {
		state, err := store.Read()
		if err != nil {
			return err
		}
		if state.UID != uint32(*uid) {
			return errors.New("launcher account differs from stored intent")
		}
		account, err := LookupAccount(state.UID)
		if err != nil {
			return err
		}
		return (&Native{Store: store, Account: account}).launchChild(ctx, state)
	}
	if action == "preflight" {
		account, err := LookupAccount(uint32(*uid))
		if err != nil {
			return err
		}
		native := &Native{Store: store, Account: account}
		_, err = store.Read()
		if err == nil {
			return errors.New("existing wired session must be inspected or released first")
		}
		if !os.IsNotExist(err) {
			return err
		}
		snap, err := native.Inspect(ctx, &intent)
		if err != nil {
			return err
		}
		gid, err := SelectGID(account, snap)
		if err != nil {
			return err
		}
		for _, p := range snap.Processes {
			if intent.matchesApp(p) {
				return errors.New("existing application process must be closed before start")
			}
		}
		intent.Wired, err = installedWiredInterface(ctx, true)
		if err != nil {
			return err
		}
		intent.Phase, intent.GID = "reserved", gid
		if err = native.Preflight(ctx, &intent); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"preflight": "passed", "application": intent.executable(), "uid": account.UID, "candidate_gid": gid, "unresolved_paths": snap.UnresolvedPaths, "system_changed": false, "live_disconnect_test": "not_run"})
	}
	release, err := store.Lock()
	if err != nil {
		return err
	}
	defer release()
	state, err := store.Read()
	if action == "start" {
		if err == nil {
			return errors.New("existing wired session must be recovered or released first")
		}
		if !os.IsNotExist(err) {
			return err
		}
		account, err := LookupAccount(uint32(*uid))
		if err != nil {
			return err
		}
		native := &Native{Store: store, Account: account}
		snap, err := native.Inspect(ctx, &intent)
		if err != nil {
			return err
		}
		gid, err := SelectGID(account, snap)
		if err != nil {
			return err
		}
		wired, err := installedWiredInterface(ctx, true)
		if err != nil {
			return err
		}
		bootID, _, bootErr := bootIdentity()
		if bootErr != nil {
			return bootErr
		}
		state = intent
		state.BootID, state.GID, state.Phase, state.Wired = bootID, gid, "reserved", wired
		controller := Controller{System: native}
		if err = controller.Start(ctx, &state); err != nil {
			return err
		}
		if err = json.NewEncoder(os.Stdout).Encode(map[string]any{"session": "started", "state": state, "unresolved_paths": native.lastUnresolvedPaths, "download_verified": false, "instruction": state.instruction()}); err != nil {
			return err
		}
		return controller.supervise(ctx, &state, wait)
	}
	if err != nil {
		return err
	}
	if intent.Target != state.Target {
		return errors.New("specify the application that owns the wired session")
	}
	account, err := LookupAccount(state.UID)
	if err != nil {
		return err
	}
	controller := Controller{System: &Native{Store: store, Account: account}}
	if action == "recover-reboot" {
		archive, recoverErr := (&Native{Store: store, Account: account}).recoverReboot(ctx, state)
		if recoverErr != nil {
			return recoverErr
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"session": "archived", "record": archive, "pf_changed": false, "cache_removed": false})
	}
	if action == "recover" {
		if err := controller.Recover(ctx, &state); err != nil {
			return err
		}
		if state.Phase == "released" {
			return nil
		}
		// This process holds the same session lock as start. Keep it while it
		// supervises the recovered session so open can verify the controller.
		return controller.supervise(ctx, &state, wait)
	}
	return controller.Release(ctx, &state)
}

func (c Controller) supervise(ctx context.Context, s *State, pause func(context.Context, time.Duration) error) error {
	for {
		err := pause(ctx, 5*time.Second)
		if err != nil {
			err = errors.New("controller stopped; PF retained until the controlled app and socket handles are gone")
		} else {
			err = c.System.Verify(ctx, *s)
		}
		if err != nil {
			stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if s.Proxy != nil {
				_ = c.System.StopProxy(stopCtx, *s.Proxy)
			}
			cancel()
			return c.hold(s, err)
		}
		snap, err := c.System.Inspect(ctx, s)
		if err != nil {
			return c.hold(s, err)
		}
		if err = c.Observe(s, snap); err != nil {
			return c.hold(s, err)
		}
		processes, sockets, err := Ownership(*s, snap)
		if err != nil {
			return c.hold(s, err)
		}
		if s.Proxy == nil || !slices.ContainsFunc(snap.Processes, func(p Identity) bool { return SameProcess(p, *s.Proxy) }) {
			return c.hold(s, errors.New("temporary proxy exited; PF remains installed"))
		}
		if processes == 0 && sockets == 0 {
			return c.Release(ctx, s)
		}
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// LockForUpgrade serializes the entire upgrade with session creation. A read
// followed by a separate deployment lock would leave a start/upgrade race.
func LockForUpgrade() (func(), error) {
	return lockForUpgrade(context.Background(), false)
}

// LockForUpgradeAfterReboot is an explicit administrative action; the lock is
// held across the stale-record check, archive, and the entire upgrade.
func LockForUpgradeAfterReboot(ctx context.Context) (func(), error) {
	return lockForUpgrade(ctx, true)
}

func lockForUpgrade(ctx context.Context, recoverReboot bool) (func(), error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("administrator authorization is required for upgrade")
	}
	store := Store{Path: Directory, Owner: 0}
	release, err := store.Lock()
	if err != nil {
		return nil, err
	}
	state, err := store.Read()
	if os.IsNotExist(err) {
		return release, nil
	}
	if err != nil {
		release()
		return nil, fmt.Errorf("cannot establish wired session state before upgrade: %w", err)
	}
	if recoverReboot {
		account, accountErr := LookupAccount(state.UID)
		if accountErr != nil {
			release()
			return nil, accountErr
		}
		archive, recoveryErr := (&Native{Store: store, Account: account}).recoverReboot(ctx, state)
		if recoveryErr != nil {
			release()
			return nil, fmt.Errorf("wired reboot recovery refused: %w", recoveryErr)
		}
		fmt.Fprintf(os.Stdout, "Previous wired session archived at %s; PF and cache unchanged.\n", archive)
		return release, nil
	}
	release()
	return nil, errors.New("wired-app session exists; close its controlled app and release it before upgrading")
}
