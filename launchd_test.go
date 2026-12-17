package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderPlistAndPathEnv(t *testing.T) {
	dir := shortTempDir(t)
	paths := Paths{Label: DefaultLabel}
	plist, err := renderPlist(paths, "/tmp/rc & bin/rc", "/tmp/rc.log", "/tmp/rc-example-home & data", "/opt/homebrew/bin:/usr/bin")
	if err != nil {
		t.Fatal(err)
	}
	text := string(plist)
	for _, want := range []string{
		"<string>" + DefaultLabel + "</string>",
		"<string>/tmp/rc &amp; bin/rc</string>",
		"<string>daemon</string>",
		"<key>RunAtLoad</key>",
		"<key>KeepAlive</key>",
		"<key>Umask</key>\n\t<integer>63</integer>",
		"<string>/tmp/rc.log</string>",
		"<string>/tmp/rc-example-home &amp; data</string>",
		"<key>PATH</key>",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("plist missing %q:\n%s", want, text)
		}
	}
	if err := validateXML(plist); err != nil {
		t.Fatalf("plist is not well-formed: %v", err)
	}
	if _, err := renderPlist(paths, "bad\nbin", "/tmp/log", "/tmp", "/usr/bin"); err == nil {
		t.Fatal("control char plist accepted")
	}
	plistPath := filepath.Join(dir, "test.plist")
	if err := os.WriteFile(plistPath, plist, 0o600); err != nil {
		t.Fatal(err)
	}
	if plutil, err := exec.LookPath("plutil"); err == nil {
		if out, err := exec.Command(plutil, "-lint", plistPath).CombinedOutput(); err != nil {
			t.Fatalf("plutil -lint failed: %v: %s", err, out)
		}
	}
	env := plistPathEnv("/opt/homebrew/bin/tmux")
	if !strings.Contains(env, "/opt/homebrew/bin") || !strings.Contains(env, "/usr/bin") {
		t.Fatalf("path env = %q", env)
	}
}

func TestLaunchdInstallLifecycleFake(t *testing.T) {
	root := shortTempDir(t)
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	paths := Paths{
		DataDir:        filepath.Join(root, "rc-data"),
		Config:         filepath.Join(root, "rc-data", "config.json"),
		State:          filepath.Join(root, "rc-data", "state.json"),
		RunDir:         filepath.Join(root, "rc-data", "run"),
		Socket:         filepath.Join(root, "data", "rc.sock"),
		Log:            filepath.Join(root, "rc-data", "daemon.log"),
		BinDir:         filepath.Join(root, "bin"),
		Bin:            filepath.Join(root, "bin", "rc"),
		LaunchAgentDir: filepath.Join(root, "LaunchAgents"),
		Plist:          filepath.Join(root, "LaunchAgents", DefaultLabel+".plist"),
		Label:          DefaultLabel,
	}
	src := filepath.Join(root, "rc-source")
	if err := os.WriteFile(src, []byte("#!/bin/sh\necho fake rc\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	type call struct {
		name string
		args []string
	}
	var calls []call
	loaded := true // simulate an existing loaded agent during upgrade
	runner := func(name string, args ...string) (string, error) {
		calls = append(calls, call{name: name, args: append([]string(nil), args...)})
		if name != "launchctl" {
			return "", errors.New("unexpected command " + name)
		}
		switch args[0] {
		case "print":
			if loaded {
				return "loaded", nil
			}
			return "Could not find service \"dev.rc.daemon\" in domain for port", errors.New("exit status 113")
		case "bootstrap":
			loaded = true
			return "", nil
		case "bootout":
			loaded = false
			return "", nil
		case "kickstart":
			return "", nil
		}
		return "", errors.New("unexpected launchctl args")
	}
	l := &launchd{
		paths: paths,
		uid:   501,
		goos:  "darwin",
		run:   runner,
		lookPath: func(name string) (string, error) {
			if name == "tmux" {
				return "/opt/homebrew/bin/tmux", nil
			}
			return "", errors.New("not found")
		},
		execPath: func() (string, error) { return src, nil },
		homeDir:  func() (string, error) { return home, nil },
	}
	if err := l.Install(); err != nil {
		t.Fatalf("Install: %v", err)
	}
	info, err := os.Stat(paths.Bin)
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("installed binary mode/info: %v err=%v", info.Mode().Perm(), err)
	}
	binData, _ := os.ReadFile(paths.Bin)
	if !strings.Contains(string(binData), "fake rc") {
		t.Fatal("binary content not copied")
	}
	cfgInfo, err := os.Stat(paths.Config)
	if err != nil || cfgInfo.Mode().Perm() != 0o600 {
		t.Fatalf("config mode/info: %v err=%v", cfgInfo.Mode().Perm(), err)
	}
	dirInfo, _ := os.Stat(paths.DataDir)
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("data dir mode = %o", dirInfo.Mode().Perm())
	}
	plistInfo, err := os.Stat(paths.Plist)
	if err != nil || plistInfo.Mode().Perm() != 0o644 {
		t.Fatalf("plist mode/info: %v err=%v", plistInfo.Mode().Perm(), err)
	}
	plistData, _ := os.ReadFile(paths.Plist)
	if !strings.Contains(string(plistData), paths.Bin) || !strings.Contains(string(plistData), "<string>daemon</string>") {
		t.Fatalf("unexpected plist content: %s", plistData)
	}
	if !loaded {
		t.Fatal("service not loaded after install")
	}
	// Verify bootout then bootstrap were called.
	sawBootout, sawBootstrap := false, false
	for _, c := range calls {
		if len(c.args) > 0 && c.args[0] == "bootout" {
			sawBootout = true
		}
		if len(c.args) > 0 && c.args[0] == "bootstrap" {
			sawBootstrap = true
			if len(c.args) != 3 || c.args[2] != paths.Plist || c.args[1] != "gui/501" {
				t.Fatalf("unexpected bootstrap args: %v", c.args)
			}
		}
	}
	if !sawBootout || !sawBootstrap {
		t.Fatalf("missing launchctl lifecycle calls: %+v", calls)
	}
	// Idempotent re-install.
	if err := l.Install(); err != nil {
		t.Fatalf("second Install: %v", err)
	}
	// Start/Stop/Restart.
	calls = nil
	if err := l.Start(); err != nil {
		t.Fatalf("Start loaded: %v", err)
	}
	if len(calls) == 0 || calls[len(calls)-1].args[0] != "kickstart" || calls[len(calls)-1].args[len(calls[len(calls)-1].args)-1] != "gui/501/"+DefaultLabel {
		t.Fatalf("Start loaded calls: %+v", calls)
	}
	if err := l.Stop(); err != nil || loaded {
		t.Fatalf("Stop: err=%v loaded=%v", err, loaded)
	}
	if err := l.Start(); err != nil || !loaded {
		t.Fatalf("Start unloaded: err=%v loaded=%v", err, loaded)
	}
	if err := l.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if err := l.Stop(); err != nil || loaded {
		t.Fatal("Stop for uninstall failed")
	}

	// Uninstall preserves data by default.
	if err := l.Uninstall(false); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if _, err := os.Stat(paths.Plist); !os.IsNotExist(err) {
		t.Fatal("plist not removed")
	}
	if _, err := os.Stat(paths.Bin); !os.IsNotExist(err) {
		t.Fatal("binary not removed")
	}
	if _, err := os.Stat(paths.Config); err != nil {
		t.Fatal("default uninstall removed config")
	}
	// Reinstall then purge removes data directory.
	if err := l.Install(); err != nil {
		t.Fatalf("reinstall: %v", err)
	}
	if err := l.Uninstall(true); err != nil {
		t.Fatalf("Uninstall purge: %v", err)
	}
	if _, err := os.Stat(paths.DataDir); !os.IsNotExist(err) {
		t.Fatal("purge did not remove data dir")
	}

	// Missing tmux gives clear remediation.
	l.lookPath = func(string) (string, error) { return "", errors.New("missing") }
	if err := l.Install(); err == nil || !strings.Contains(err.Error(), "tmux not found") || !strings.Contains(err.Error(), "brew install tmux") {
		t.Fatalf("missing tmux error = %v", err)
	}
	// Non-darwin fails clearly.
	l2 := *l
	l2.goos = "linux"
	if err := l2.Install(); err == nil || !strings.Contains(err.Error(), "macOS") {
		t.Fatalf("non-darwin Install error = %v", err)
	}
	// Start without plist errors with install hint.
	nopl := *l
	nopl.lookPath = func(string) (string, error) { return "/opt/homebrew/bin/tmux", nil }
	if err := nopl.Start(); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("Start without plist error = %v", err)
	}
	// Safe purge refusals.
	if err := safeRemoveDataDir("/"); err == nil {
		t.Fatal("purge of / allowed")
	}
	realHome, _ := os.UserHomeDir()
	if err := safeRemoveDataDir(realHome); err == nil {
		t.Fatal("purge of home allowed")
	}
}

func TestLaunchdConfigPermissions(t *testing.T) {
	root := shortTempDir(t)
	paths := Paths{
		DataDir: filepath.Join(root, "data"), Config: filepath.Join(root, "data", "config.json"),
		BinDir: filepath.Join(root, "bin"), Bin: filepath.Join(root, "bin", "rc"),
		LaunchAgentDir: filepath.Join(root, "agents"), Plist: filepath.Join(root, "agents", "p.plist"), Label: DefaultLabel,
	}
	if err := ensurePrivateDir(paths.DataDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Config, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(root, "src")
	_ = os.WriteFile(src, []byte("x"), 0o755)
	l := &launchd{
		paths: paths, uid: 1, goos: "darwin",
		run:      func(string, ...string) (string, error) { return "", nil },
		lookPath: func(string) (string, error) { return "/usr/bin/tmux", nil },
		execPath: func() (string, error) { return src, nil },
		homeDir:  func() (string, error) { return root, nil },
	}
	if err := l.Install(); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("open config permissions error = %v", err)
	}
}

func TestLaunchdBootoutFailureFailsClosed(t *testing.T) {
	root := shortTempDir(t)
	paths := Paths{
		DataDir: filepath.Join(root, "data"),
		BinDir:  filepath.Join(root, "bin"),
		Bin:     filepath.Join(root, "bin", "rc"),
		Plist:   filepath.Join(root, "agent.plist"),
		Label:   DefaultLabel,
	}
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.BinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Bin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Plist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	l := &launchd{
		paths: paths, uid: 501, goos: "darwin",
		run: func(name string, args ...string) (string, error) {
			switch args[0] {
			case "print":
				return "loaded", nil
			case "bootout":
				return "cannot stop", errors.New("bootout failed")
			}
			return "", errors.New("unexpected")
		},
		lookPath: func(string) (string, error) { return "/opt/homebrew/bin/tmux", nil },
		execPath: func() (string, error) { return paths.Bin, nil },
		homeDir:  func() (string, error) { return root, nil },
	}
	if err := l.Stop(); err == nil {
		t.Fatal("Stop succeeded despite bootout failure")
	}
	if err := l.Uninstall(false); err == nil {
		t.Fatal("Uninstall succeeded despite bootout failure")
	}
	if _, err := os.Stat(paths.Plist); err != nil {
		t.Fatal("plist removed despite failed bootout")
	}
	if _, err := os.Stat(paths.Bin); err != nil {
		t.Fatal("binary removed despite failed bootout")
	}
	if _, err := os.Stat(paths.DataDir); err != nil {
		t.Fatal("data dir removed despite failed bootout")
	}
}

func TestLaunchdPrintErrorFailsClosed(t *testing.T) {
	root := shortTempDir(t)
	paths := Paths{
		DataDir: filepath.Join(root, "rc-data"), BinDir: filepath.Join(root, "bin"),
		Bin: filepath.Join(root, "bin", "rc"), Plist: filepath.Join(root, "agent.plist"), Label: DefaultLabel,
	}
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(paths.BinDir, 0o755)
	if err := os.WriteFile(paths.Bin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Plist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	l := &launchd{
		paths: paths, uid: 501, goos: "darwin",
		run: func(name string, args ...string) (string, error) {
			if args[0] == "print" {
				return "permission denied", errors.New("exit status 1")
			}
			return "", errors.New("unexpected launchctl call")
		},
		lookPath: func(string) (string, error) { return "/opt/homebrew/bin/tmux", nil },
		execPath: func() (string, error) { return paths.Bin, nil },
		homeDir:  func() (string, error) { return root, nil },
	}
	if err := l.Stop(); err == nil {
		t.Fatal("Stop succeeded when launchctl print failed operationally")
	}
	if err := l.Uninstall(false); err == nil {
		t.Fatal("Uninstall succeeded when launchctl print failed operationally")
	}
	if _, err := os.Stat(paths.Plist); err != nil {
		t.Fatal("plist removed despite unknown launchd state")
	}
	if _, err := os.Stat(paths.Bin); err != nil {
		t.Fatal("binary removed despite unknown launchd state")
	}
	if _, err := os.Stat(paths.DataDir); err != nil {
		t.Fatal("data dir removed despite unknown launchd state")
	}
}

func TestSafeRemoveDataDirRefusesUnsafePaths(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	linkDir := shortTempDir(t)
	link := filepath.Join(linkDir, "rc-link")
	if err := os.Symlink("/private/tmp", link); err != nil {
		t.Fatal(err)
	}
	refuse := []string{
		"/", "/tmp", "/private", "/private/tmp", "/private/var", "/var", "/etc", "/Users", "/System",
		cwd, home, link, link + "/", link + "/.",
	}
	for _, path := range refuse {
		if err := safeRemoveDataDir(path); err == nil {
			t.Errorf("safeRemoveDataDir(%q) unexpectedly allowed", path)
		}
	}
	// The symlink refusal must also hold when the target is an approved rc-*
	// leaf under a temp root (the Clean-before-Lstat fix is load-bearing here).
	victimParent := shortTempDir(t)
	victim := filepath.Join(victimParent, "rc-victim")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(victim, "marker")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	leafLink := filepath.Join(victimParent, "rc-leaf-link")
	if err := os.Symlink(victim, leafLink); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{leafLink, leafLink + "/", leafLink + "/."} {
		if err := safeRemoveDataDir(path); err == nil {
			t.Errorf("safeRemoveDataDir(%q) followed approved-leaf symlink and deleted target", path)
		}
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("approved-leaf symlink target was removed: %v", err)
	}
	// A dedicated rc-* leaf under a disposable root remains removable.
	safeDir := filepath.Join(linkDir, "rc-safe-remove")
	if err := os.Mkdir(safeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(safeDir, "state.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safeRemoveDataDir(safeDir); err != nil {
		t.Fatalf("safeRemoveDataDir(dedicated): %v", err)
	}
	if _, err := os.Stat(safeDir); !os.IsNotExist(err) {
		t.Fatal("dedicated data directory was not removed")
	}
}

func TestUninstallPurgePreflightPreservesInstall(t *testing.T) {
	root := shortTempDir(t)
	paths := Paths{
		DataDir: filepath.Join(root, "data"), Config: filepath.Join(root, "data", "config.json"),
		State: filepath.Join(root, "data", "state.json"), Socket: filepath.Join(root, "data", "rc.sock"),
		BinDir: filepath.Join(root, "bin"), Bin: filepath.Join(root, "bin", "rc"),
		Plist: filepath.Join(root, "agent.plist"), Label: DefaultLabel,
	}
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(paths.BinDir, 0o755)
	if err := os.WriteFile(paths.Bin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Plist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	l := &launchd{
		paths: paths, uid: 501, goos: "darwin",
		run: func(name string, args ...string) (string, error) {
			if args[0] == "print" {
				return "Could not find service \"dev.rc.daemon\" in domain for port", errors.New("exit status 113")
			}
			return "", errors.New("unexpected launchctl call")
		},
		lookPath: func(string) (string, error) { return "/opt/homebrew/bin/tmux", nil },
		execPath: func() (string, error) { return paths.Bin, nil },
		homeDir:  func() (string, error) { return root, nil },
	}
	if err := l.Uninstall(true); err == nil {
		t.Fatal("Uninstall --purge accepted unsafe data directory")
	}
	for name, path := range map[string]string{"plist": paths.Plist, "binary": paths.Bin, "data": paths.DataDir} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("%s was modified before purge preflight failed: %v", name, err)
		}
	}
}

func TestUninstallPurgePreservesFilesWhileDaemonLockHeld(t *testing.T) {
	root := shortTempDir(t)
	paths := Paths{
		DataDir: filepath.Join(root, "rc-data"), Config: filepath.Join(root, "rc-data", "config.json"),
		State: filepath.Join(root, "rc-data", "state.json"), Socket: filepath.Join(root, "rc-data", "rc.sock"),
		BinDir: filepath.Join(root, "bin"), Bin: filepath.Join(root, "bin", "rc"),
		Plist: filepath.Join(root, "agent.plist"), Label: DefaultLabel,
	}
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(paths.BinDir, 0o755)
	if err := os.WriteFile(paths.Bin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Plist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	lock, err := acquireDaemonLock(paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	l := &launchd{
		paths: paths, uid: 501, goos: "darwin",
		run: func(name string, args ...string) (string, error) {
			if args[0] == "print" {
				return "Could not find service \"dev.rc.daemon\" in domain for port", errors.New("exit status 113")
			}
			return "", errors.New("unexpected launchctl call")
		},
		lookPath: func(string) (string, error) { return "/opt/homebrew/bin/tmux", nil },
		execPath: func() (string, error) { return paths.Bin, nil },
		homeDir:  func() (string, error) { return root, nil },
	}
	if err := l.Uninstall(true); err == nil {
		t.Fatal("Uninstall --purge succeeded while daemon lock was held")
	}
	for name, path := range map[string]string{"plist": paths.Plist, "binary": paths.Bin, "data": paths.DataDir} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("%s removed while daemon lock held: %v", name, err)
		}
	}
}
