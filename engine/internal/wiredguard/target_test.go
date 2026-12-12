package wiredguard

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestTargetSelectionPreservesBaiduAndRejectsOtherPrograms(t *testing.T) {
	old, err := targetState("baidu")
	if err != nil || old.Version != 1 || old.executable() != App || old.Target != "" || len(old.launchArgs()) != 0 {
		t.Fatal(old, err)
	}
	for _, name := range []string{"", feishuApp, "untrusted", "../feishu"} {
		if _, err := targetState(name); err == nil {
			t.Fatal("unsafe target", name)
		}
	}
	s, err := targetState("feishu")
	if err != nil || s.executable() != feishuApp || !slices.Equal(s.launchArgs(), []string{"--proxy-server=http://127.0.0.1:17891", "--disable-quic"}) {
		t.Fatal(s, err)
	}
	for _, p := range []string{feishuApp, feishuBundle + "/Contents/Frameworks/Helper", "/other/Feishu Helper (Renderer)"} {
		if !s.matchesApp(Identity{Path: p}) || old.matchesApp(Identity{Path: p}) {
			t.Fatal(p)
		}
	}
	if s.matchesApp(appIdentity()) || s.matchesApp(Identity{Path: feishuBundle + ".old/Helper"}) {
		t.Fatal("unrelated app recognized")
	}
	if !protectedProcess(kernelProcess{Comm: "Feishu Helper"}, &s) {
		t.Fatal("unresolved helper accepted")
	}
}

func TestFeishuIdentityAndReuse(t *testing.T) {
	s, controller, snap := reusableFixture()
	s.Version, s.Target = 2, feishu
	if err := s.Validate(); err == nil {
		t.Fatal("accepted Baidu path for Feishu")
	}
	s.App.Path = feishuApp
	snap.Processes[0] = *s.App
	if err := reusableSession(s, s.UID, controller, snap); err != nil {
		t.Fatal(err)
	}
	legacy := s
	legacy.Version, legacy.Target = 1, ""
	if sameSession(legacy, s) || legacy.Validate() == nil {
		t.Fatal("cross-application reuse")
	}
	bad := s
	bad.Target = ""
	if bad.Validate() == nil {
		t.Fatal("missing session target")
	}
	in, err := Rules(s)
	if err != nil || !strings.Contains(in, "wired-app-deny-udp") || !strings.Contains(in, "wired-app-deny-tcp") || !strings.Contains(in, "on "+s.Wired+" inet proto tcp") {
		t.Fatal(in, err)
	}
	helper := *s.App
	helper.PID++
	helper.Path = feishuBundle + "/Contents/Frameworks/Helper"
	snap.Processes = append(snap.Processes, helper)
	if _, _, err := Ownership(s, snap); err != nil {
		t.Fatal(err)
	}
	snap.Processes[len(snap.Processes)-1].GID = 20
	if _, _, err := Ownership(s, snap); err == nil {
		t.Fatal("uncontrolled helper was accepted")
	}
	if err := emptyAfterReboot(s, Snapshot{Processes: []Identity{snap.Processes[len(snap.Processes)-1]}}); err == nil {
		t.Fatal("did not detect Feishu after reboot")
	}
}

type feishuSystem struct{ fakeSystem }

func (f *feishuSystem) LaunchApp(ctx context.Context, s *State) (Identity, error) {
	app, err := f.fakeSystem.LaunchApp(ctx, s)
	app.Path = feishuApp
	return app, err
}

func TestFeishuStartAndRefusalBeforePF(t *testing.T) {
	for _, running := range []bool{true, false} {
		s := freshState()
		s.Version, s.Target = 2, feishu
		f := &feishuSystem{}
		if running {
			f.snapshot.Processes = []Identity{{UID: s.UID, Path: feishuApp, GID: 20}}
		}
		err := (Controller{System: f}).Start(t.Context(), &s)
		if running {
			if err == nil || f.barrier || f.token || !slices.Equal(f.events, []string{"inspect"}) {
				t.Fatal(err, f.events)
			}
		} else if err != nil || s.Phase != "active" || s.App.Path != feishuApp || !f.barrier || s.Validate() != nil {
			t.Fatal(err, f.events)
		}
	}
}

func TestLocalFeishuPath(t *testing.T) {
	if os.Getenv("NETWORK_TEST_FEISHU_PATH") != "1" {
		t.Skip("local app inspection not selected")
	}
	if err := checkFeishuPath(feishuApp, uint32(os.Getuid())); err != nil {
		t.Fatal(err)
	}
}
