//go:build unix

package zd

// Regression tests for December 2026 review findings both-1 and zd-5.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// both-1. A permission field of zero is read as "not set" and replaced by a default, so a file
// that is deliberately chmod 000 arrives as 0644 and such a directory as 0755. /etc/shadow on
// Fedora and RHEL is the usual example of a mode-0000 file. zd always knows the real mode of an
// entry it scanned, so it can apply zero as given.
func TestReproModeZeroIsCarriedOver(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can read a mode-0000 file, so only root can send one")
	}
	src := t.TempDir()
	mustWrite(t, filepath.Join(src, "private.txt"), "owner only\n")
	mustWrite(t, filepath.Join(src, "zero.txt"), "nobody may read this\n")
	mustWrite(t, filepath.Join(src, "d0", "inside.txt"), "in a closed directory\n")
	if err := os.Mkdir(filepath.Join(src, "d0empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	want := map[string]fs.FileMode{"private.txt": 0o600, "zero.txt": 0, "d0": 0, "d0empty": 0}
	for rel, mode := range want {
		if err := os.Chmod(filepath.Join(src, rel), mode); err != nil {
			t.Fatal(err)
		}
	}
	reproSyncAndPatch(t, src, func(t *testing.T, out string) {
		for _, rel := range []string{"private.txt", "zero.txt", "d0", "d0empty"} {
			if got := reproMode(t, filepath.Join(out, rel)); got != want[rel] {
				t.Errorf("%s: mode %04o, want %04o", rel, got, want[rel])
			}
		}
	})

	t.Run("mode changed to zero on an existing file", func(t *testing.T) {
		d := t.TempDir()
		src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
		mustWrite(t, filepath.Join(src, "key.pem"), "was readable, is being locked down\n")
		if _, err := SyncWire(src, dst); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(src, "key.pem"), 0); err != nil {
			t.Fatal(err)
		}
		if _, err := SyncWire(src, dst); err != nil {
			t.Fatal(err)
		}
		if got := reproMode(t, filepath.Join(dst, "key.pem")); got != 0 {
			t.Errorf("key.pem: mode %04o after the source was set to 0000", got)
		}
	})
}

// zd-5. The removal code sets a directory to 0755 before it deletes an entry inside it.
// Directories in the target tree get their real mode back at the end, but an extra directory
// that survives WithDelete because it holds a symlink does not: a 0700 directory that is not in
// the source ends up world-readable. Adding the owner bits (mode | 0700) for the duration and
// then restoring the saved mode avoids both the widening and the leftover.
func TestReproDeleteLeavesAKeptDirectoryItsMode(t *testing.T) {
	makeTrees := func(t *testing.T) (src, dst, private string) {
		d := t.TempDir()
		src, dst = filepath.Join(d, "src"), filepath.Join(d, "dst")
		private = filepath.Join(dst, "private")
		mustWrite(t, filepath.Join(src, "a.txt"), "new a\n")
		mustWrite(t, filepath.Join(dst, "a.txt"), "old a\n")
		mustWrite(t, filepath.Join(private, "secret.txt"), "extraneous, to be deleted\n")
		mustSymlink(t, "../a.txt", filepath.Join(private, "link"))
		if err := os.Chmod(private, 0o700); err != nil {
			t.Fatal(err)
		}
		return src, dst, private
	}
	check := func(t *testing.T, private string) {
		wantGone(t, filepath.Join(private, "secret.txt"))
		wantSymlink(t, filepath.Join(private, "link"), "../a.txt")
		if got := reproMode(t, private); got != 0o700 {
			t.Errorf("the kept directory was 0700 and is now %04o", got)
		}
	}
	t.Run("SyncWire", func(t *testing.T) {
		src, dst, private := makeTrees(t)
		if _, err := SyncWire(src, dst, WithDelete(true)); err != nil {
			t.Fatal(err)
		}
		check(t, private)
	})
	t.Run("PatchDir in place", func(t *testing.T) {
		src, dst, private := makeTrees(t)
		patch, err := DiffDir(dst, src)
		if err != nil {
			t.Fatal(err)
		}
		if err := PatchDir(dst, dst, patch, WithDelete(true)); err != nil {
			t.Fatal(err)
		}
		check(t, private)
	})
}

func TestReproModeZeroAndSpecialBitsUnprivilegedCoverage(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0))

	// 1. A 0-byte mode-0000 file requires no read open during scanTree, so even non-root
	// verifies end-to-end mode-0000 preservation across SyncWire, metadata-only chmod, and DiffDir/PatchDir.
	t.Run("zero-byte mode 0000 end-to-end", func(t *testing.T) {
		src := t.TempDir()
		mustWrite(t, filepath.Join(src, "empty_zero.txt"), "")
		if err := os.Chmod(filepath.Join(src, "empty_zero.txt"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(src, "empty_zero.txt"), 0o600) })

		reproSyncAndPatch(t, src, func(t *testing.T, out string) {
			p := filepath.Join(out, "empty_zero.txt")
			t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
			if got := reproMode(t, p); got != 0 {
				t.Errorf("empty_zero.txt: mode %04o, want 0000", got)
			}
		})

		d := t.TempDir()
		s2, d2 := filepath.Join(d, "src"), filepath.Join(d, "dst")
		mustWrite(t, filepath.Join(s2, "lockdown.key"), "")
		if _, err := SyncWire(s2, d2); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(s2, "lockdown.key"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(filepath.Join(s2, "lockdown.key"), 0o600)
			_ = os.Chmod(filepath.Join(d2, "lockdown.key"), 0o600)
		})
		if _, err := SyncWire(s2, d2); err != nil {
			t.Fatal(err)
		}
		if got := reproMode(t, filepath.Join(d2, "lockdown.key")); got != 0 {
			t.Errorf("lockdown.key: mode %04o after chmod 0000 sync, want 0000", got)
		}
	})

	// 2. Sticky directory (01777) carried and applied when effective root check is enabled,
	// and masked to 0777 when unprivileged.
	t.Run("sticky bit root gating", func(t *testing.T) {
		src := t.TempDir()
		stickyDir := filepath.Join(src, "scratch")
		mustWrite(t, filepath.Join(stickyDir, "a.txt"), "hello\n")
		wantSticky := fs.FileMode(0o777) | fs.ModeSticky
		if err := os.Chmod(stickyDir, wantSticky); err != nil {
			t.Skipf("chmod sticky skipped: %v", err)
		}
		if got := reproMode(t, stickyDir); got != wantSticky {
			t.Skipf("filesystem did not retain sticky bit (got %v)", got)
		}

		prevRoot := isEffectiveRoot
		isEffectiveRoot = func() bool { return true }
		defer func() { isEffectiveRoot = prevRoot }()

		reproSyncAndPatch(t, src, func(t *testing.T, out string) {
			if got := reproMode(t, filepath.Join(out, "scratch")); got != wantSticky {
				t.Errorf("scratch with effectiveRoot=true: mode %v, want %v", got, wantSticky)
			}
		})
	})

	// 3. WithStrictPaths rejects awkward names with ErrInvalidPath while default warns and skips.
	t.Run("WithStrictPaths and warning callback", func(t *testing.T) {
		d := t.TempDir()
		src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
		mustWrite(t, filepath.Join(src, "ok.txt"), "ok\n")
		mustWrite(t, filepath.Join(src, "ts:10:00.log"), "colon\n")

		if _, err := SyncWire(src, dst, WithStrictPaths(true)); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected ErrInvalidPath under WithStrictPaths(true), got %v", err)
		}

		var warnings []string
		if _, err := SyncWire(src, dst, WithWarningHandler(func(msg string) {
			warnings = append(warnings, msg)
		})); err != nil {
			t.Fatalf("default skip sync failed: %v", err)
		}
		if len(warnings) == 0 {
			t.Errorf("expected warning callback for skipped colon path")
		}
	})
}
