package wiredguard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	feishu            = "feishu"
	feishuBundle      = "/Applications/Lark.app"
	feishuApp         = feishuBundle + "/Contents/MacOS/Feishu"
	feishuRequirement = `=identifier "com.electron.lark" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "XY6NLV7YTS"`
)

// Version 1 has no target field. Old controllers must reject a Feishu
// session even if it stopped before recording the application PID.
func targetState(name string) (State, error) {
	switch name {
	case "baidu":
		return State{Version: 1}, nil
	case feishu:
		return State{Version: 2, Target: feishu}, nil
	default:
		return State{}, errors.New("expected -app baidu or -app feishu")
	}
}

func (s State) executable() string {
	if s.Target == feishu {
		return feishuApp
	}
	return App
}

func (s State) bundle() string {
	if s.Target == feishu {
		return feishuBundle
	}
	return AppBundle
}

func (s State) matchesApp(p Identity) bool {
	if s.Target != feishu {
		return IsBaidu(p)
	}
	if strings.HasPrefix(p.Path, feishuBundle+"/") {
		return true
	}
	name := strings.ToLower(filepath.Base(p.Path))
	return name == "feishu" || name == "lark" || strings.HasPrefix(name, "feishu helper") || strings.HasPrefix(name, "lark helper")
}

func (s State) launchArgs() []string {
	if s.Target == feishu {
		return []string{fmt.Sprintf("--proxy-server=http://127.0.0.1:%d", Port), "--disable-quic"}
	}
	return nil
}

func (s State) instruction() string {
	if s.Target == feishu {
		return "verify Feishu proxy use and helper sockets with actual traffic; UDP and direct connections routed to Wi-Fi are blocked"
	}
	return "set Baidu's HTTP proxy to 127.0.0.1:17891; verify controlled helpers and an actual download before claiming wired-only operation"
}

// Feishu can be installed by the GUI account. Only the fixed signed app
// runs as that user. Keep the controller and Baidu ownership checks separate.
func checkFeishuPath(path string, uid uint32) error {
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		st := info.Sys().(*syscall.Stat_t)
		if current == "/Applications" || current == "/" {
			if !info.IsDir() || st.Uid != 0 || (info.Mode().Perm()&0022 != 0 && !(current == "/Applications" && st.Gid == 80 && info.Mode().Perm() == 0775)) {
				return errors.New("unsafe applications directory")
			}
		} else if (st.Uid != 0 && st.Uid != uid) || info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|0022) != 0 ||
			(current == path && (!info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || st.Nlink != 1)) || (current != path && !info.IsDir()) {
			return fmt.Errorf("unsafe Feishu executable or parent: %s", current)
		}
		if current == "/" {
			return nil
		}
	}
}

func (n *Native) verifyApplication(ctx context.Context, s *State) error {
	if s == nil || s.Target == "" {
		if err := trustedExecutable(App); err != nil {
			return err
		}
		_, err := command(ctx, "", "/usr/bin/codesign", "--verify", "--deep", "--strict", "-R", appRequirement, AppBundle)
		return err
	}
	if s.Target != feishu || n.Account.UID == 0 || s.UID != n.Account.UID {
		return errors.New("invalid Feishu launch identity")
	}
	if err := checkFeishuPath(feishuApp, s.UID); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--deep", "--strict", "-R", feishuRequirement, feishuBundle)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: s.UID, Gid: n.Account.GID, Groups: n.Account.Groups}}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("Feishu signature verification failed: %w", err)
	}
	return nil
}
