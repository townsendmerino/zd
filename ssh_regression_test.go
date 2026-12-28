package zd

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestShellQuoteRemotePathExpandsHomeTilde(t *testing.T) {
	for in, want := range map[string]string{
		"~":             "~/",
		"~/":            "~/",
		"~/dir":         "~/'dir'",
		"~/my dir/it's": `~/'my dir/it'\''s'`,
		"/abs/dir":      "'/abs/dir'",
		"rel/~/dir":     "'rel/~/dir'",
		"~other/dir":    "'~other/dir'",
		"~/$(id)":       "~/'$(id)'",
	} {
		got, err := shellQuoteRemotePath(in)
		if err != nil || got != want {
			t.Errorf("shellQuoteRemotePath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := shellQuoteRemotePath("~/bad\nname"); err == nil {
		t.Error("control characters after ~/ must still be rejected")
	}
}

// buildZDForSSHTest builds cmd/zd and returns it with a fake remote shell that runs the remote
// command locally with HOME set to home, then runs tail before it exits.
func buildZDForSSHTest(t *testing.T, home, tail string) (zdBin, rsh string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	tmp := t.TempDir()
	zdBin = filepath.Join(tmp, "zd_bin")
	build := exec.Command("go", "build", "-o", zdBin, "./cmd/zd")
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/zd: %v\n%s", err, out)
	}
	rsh = filepath.Join(tmp, "fake_rsh.sh")
	body := "#!/bin/sh\nif [ \"$1\" = \"--\" ]; then shift; fi\nshift\nHOME='" + home + "' sh -c \"$@\"\nrc=$?\n" + tail + "\nexit $rc\n"
	if err := os.WriteFile(rsh, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return zdBin, rsh
}

// host:~/dir was single-quoted whole, so the remote shell looked for a directory literally
// named "~" instead of the home directory.
func TestSyncSSHRemoteTildeIsHomeDirectory(t *testing.T) {
	home := t.TempDir()
	zdBin, rsh := buildZDForSSHTest(t, home, ":")
	src := t.TempDir()
	mustWrite(t, filepath.Join(src, "a.txt"), "pushed to the home directory")
	if err := os.MkdirAll(filepath.Join(home, "app dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncSSH(src, "host:~/app dir", WithRemoteShell(rsh), WithRemoteBinary(zdBin)); err != nil {
		t.Fatalf("SyncSSH push to ~/: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(home, "app dir", "a.txt"))
	if err != nil || string(got) != "pushed to the home directory" {
		t.Fatalf("file did not land under the remote home: %q, %v", got, err)
	}
}

// A sync whose final ACK arrived was reported as failed when the remote shell took more than
// three seconds to hang up, although every file had been written and verified.
func TestSyncSSHSlowRemoteExitAfterAckIsSuccess(t *testing.T) {
	home := t.TempDir()
	zdBin, rsh := buildZDForSSHTest(t, home, "sleep 5")
	src, dst := t.TempDir(), t.TempDir()
	mustWrite(t, filepath.Join(src, "a.txt"), "payload")
	start := time.Now()
	if _, err := SyncSSH(src, "host:"+dst, WithRemoteShell(rsh), WithRemoteBinary(zdBin)); err != nil {
		t.Fatalf("SyncSSH reported failure after a completed sync: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dst, "a.txt")); err != nil || string(got) != "payload" {
		t.Fatalf("destination not synced: %q, %v", got, err)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("SyncSSH took %v; the grace period should still bound a slow remote exit", d)
	}
}
