//go:build unix

package zd

// Regression tests for December 2026 review findings that need Unix permissions or inode numbers.

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const reproModeBits = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky

func reproMode(t *testing.T, path string) fs.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode() & reproModeBits
}

func reproInode(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return uint64(fi.Sys().(*syscall.Stat_t).Ino)
}

// reproSyncAndPatch delivers src by each of the two tree paths: SyncWire into an empty
// directory, and DiffDir against an empty base followed by PatchDir into a new directory.
func reproSyncAndPatch(t *testing.T, src string, check func(t *testing.T, out string)) {
	t.Helper()
	t.Run("SyncWire", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), "dst")
		if _, err := SyncWire(src, dst); err != nil {
			t.Fatalf("SyncWire: %v", err)
		}
		check(t, dst)
	})
	t.Run("DiffDir and PatchDir", func(t *testing.T) {
		d := t.TempDir()
		base, out := filepath.Join(d, "base"), filepath.Join(d, "out")
		if err := os.Mkdir(base, 0o755); err != nil {
			t.Fatal(err)
		}
		patch, err := DiffDir(base, src, WithLevel(LevelFast))
		if err != nil {
			t.Fatalf("DiffDir: %v", err)
		}
		if err := PatchDir(base, out, patch); err != nil {
			t.Fatalf("PatchDir: %v", err)
		}
		check(t, out)
	})
}

// zd-4. The sender calls a file unchanged only when size, digest, mode and mtime all match.
// The same content with a new mtime or mode becomes a clone of itself, so the receiver copies
// the whole file over its own path, and for a file over 2 MiB that goes through the
// rename-away staging of zd-1. A `touch` on a large file therefore costs a full local rewrite
// and a window in which a kill loses the file. The receiver already has code that only fixes
// the metadata; the sender never triggers it.
func TestReproMetadataOnlyChangeDoesNotRewriteTheFile(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
	mustWrite(t, filepath.Join(src, "big.bin"), string(reproRandBytes(5, 3<<20)))
	mustWrite(t, filepath.Join(src, "small.txt"), "a small file\n")
	if _, err := SyncWire(src, dst); err != nil {
		t.Fatal(err)
	}
	earlier := time.Unix(1_700_000_000, 0)
	for _, tc := range []struct {
		name   string
		change func(path string) error
	}{
		{"new mtime", func(p string) error { return os.Chtimes(p, earlier, earlier) }},
		{"new mode", func(p string) error { return os.Chmod(p, 0o600) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := []string{"big.bin", "small.txt"}
			before := map[string]uint64{}
			for _, name := range files {
				if err := tc.change(filepath.Join(src, name)); err != nil {
					t.Fatal(err)
				}
				before[name] = reproInode(t, filepath.Join(dst, name))
			}
			st, err := SyncWire(src, dst)
			if err != nil {
				t.Fatal(err)
			}
			if st.FilesCloned+st.FilesPatched+st.FilesNew != 0 {
				t.Errorf("no content changed, but the sync reports %d cloned, %d patched, %d new",
					st.FilesCloned, st.FilesPatched, st.FilesNew)
			}
			for _, name := range files {
				if got := reproInode(t, filepath.Join(dst, name)); got != before[name] {
					t.Errorf("%s was rewritten: it is a new file on disk (inode %d, was %d)", name, got, before[name])
				}
				want, err := os.Stat(filepath.Join(src, name))
				if err != nil {
					t.Fatal(err)
				}
				got, err := os.Stat(filepath.Join(dst, name))
				if err != nil {
					t.Fatal(err)
				}
				// zd carries mtimes in whole seconds.
				if got.Mode().Perm() != want.Mode().Perm() || got.ModTime().Unix() != want.ModTime().Unix() {
					t.Errorf("%s: metadata not carried over: mode %04o mtime %v, want %04o %v",
						name, got.Mode().Perm(), got.ModTime().UTC(), want.Mode().Perm(), want.ModTime().UTC())
				}
			}
		})
	}
}

// both-3. Only the nine permission bits are carried, so setuid, setgid and the sticky bit are
// dropped: a 1777 shared scratch directory arrives as 0777. The README compares zd with rsync,
// which keeps these bits under -p, and does not mention the difference. The review suggested
// either saying so in the README, or carrying the three bits and applying them when running as
// root. This test is for the second option: if the decision is to keep dropping them, delete it.
func TestReproSpecialModeBitsAreCarriedOver(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("runs as root, the one case where every answer to this finding carries the bits")
	}
	defer syscall.Umask(syscall.Umask(0))
	src := t.TempDir()
	cases := []struct {
		rel   string
		mode  fs.FileMode
		isDir bool
	}{
		{"scratch", 0o777 | fs.ModeSticky, true},
		{"team", 0o775 | fs.ModeSetgid, true},
		{"tool", 0o755 | fs.ModeSetuid, false},
		{"spool", 0o755 | fs.ModeSetgid, false},
	}
	for _, tc := range cases {
		p := filepath.Join(src, tc.rel)
		if tc.isDir {
			mustWrite(t, filepath.Join(p, "inside.txt"), tc.rel)
		} else {
			mustWrite(t, p, tc.rel)
		}
		if err := os.Chmod(p, tc.mode); err != nil {
			t.Fatal(err)
		}
		if got := reproMode(t, p); got != tc.mode {
			t.Skipf("this filesystem does not keep %v on %s (got %v)", tc.mode, tc.rel, got)
		}
	}
	reproSyncAndPatch(t, src, func(t *testing.T, out string) {
		for _, tc := range cases {
			if got := reproMode(t, filepath.Join(out, tc.rel)); got != tc.mode {
				t.Errorf("%s: mode %v, want %v", tc.rel, got, tc.mode)
			}
		}
	})
}

// both-2. Tree scans reject any name with a colon, a backslash, a control character or invalid
// UTF-8, and the whole operation fails with "unsupported relative path". The names are legal
// where they live and would be legal where they are going. That rules out a Maildir (every
// message name has ":2,") and logs named with ISO timestamps. The scan of the destination
// applies the same rule, so a sync also fails when the only such name is a file that already
// sits in the destination and is not part of the transfer at all.
//
// The review left the policy open: skip such entries with a warning and offer a strict mode, or
// accept them and reject only what the local filesystem cannot hold. This test passes under
// either: the operation must succeed and the ordinary files must arrive. It logs which way the
// awkward name went.
func TestReproOneAwkwardNameDoesNotFailTheWholeRun(t *testing.T) {
	names := []struct{ why, rel string }{
		{"colon in a Maildir message", "mail/cur/1700000000.M1P1.host:2,S"},
		{"colon in an ISO timestamp", "logs/2026-12-28T10:00:00.log"},
		{"backslash", `odd/back\slash.txt`},
		{"control character", "odd/tab\there.txt"},
		{"not UTF-8", "odd/caf\xe9.txt"},
	}
	const ordinary, ordinaryData = "keep/a.txt", "an ordinary file\n"
	writeAwkward := func(t *testing.T, root, rel string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("awkward\n"), 0o644); err != nil {
			t.Skipf("this filesystem cannot hold the name: %v", err)
		}
	}
	checkOrdinary := func(t *testing.T, root string) {
		if got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(ordinary))); err != nil || string(got) != ordinaryData {
			t.Errorf("%s did not arrive: %q, %v", ordinary, got, err)
		}
	}
	logAwkward := func(t *testing.T, root, rel string) {
		if got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			t.Logf("%q was left out", rel)
		} else if string(got) != "awkward\n" {
			t.Errorf("%q arrived with the wrong content", rel)
		} else {
			t.Logf("%q was carried", rel)
		}
	}
	for _, tc := range names {
		t.Run(tc.why+"/in the source, SyncWire", func(t *testing.T) {
			d := t.TempDir()
			src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
			mustWrite(t, filepath.Join(src, filepath.FromSlash(ordinary)), ordinaryData)
			writeAwkward(t, src, tc.rel)
			if _, err := SyncWire(src, dst); err != nil {
				t.Fatalf("one file name failed the whole sync: %v", err)
			}
			checkOrdinary(t, dst)
			logAwkward(t, dst, tc.rel)
		})
		t.Run(tc.why+"/in the source, DiffDir and PatchDir", func(t *testing.T) {
			d := t.TempDir()
			base, src, out := filepath.Join(d, "base"), filepath.Join(d, "src"), filepath.Join(d, "out")
			if err := os.Mkdir(base, 0o755); err != nil {
				t.Fatal(err)
			}
			mustWrite(t, filepath.Join(src, filepath.FromSlash(ordinary)), ordinaryData)
			writeAwkward(t, src, tc.rel)
			patch, err := DiffDir(base, src)
			if err != nil {
				t.Fatalf("one file name failed the whole dir-diff: %v", err)
			}
			if err := PatchDir(base, out, patch); err != nil {
				t.Fatalf("PatchDir: %v", err)
			}
			checkOrdinary(t, out)
			logAwkward(t, out, tc.rel)
		})
		t.Run(tc.why+"/only in the destination", func(t *testing.T) {
			d := t.TempDir()
			src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
			mustWrite(t, filepath.Join(src, filepath.FromSlash(ordinary)), ordinaryData)
			writeAwkward(t, dst, tc.rel)
			if _, err := SyncWire(src, dst); err != nil {
				t.Fatalf("a file that is not part of the transfer failed the whole sync: %v", err)
			}
			checkOrdinary(t, dst)
			if got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(tc.rel))); err != nil || string(got) != "awkward\n" {
				t.Errorf("the destination's own %q was disturbed by a sync without delete: %q, %v", tc.rel, got, err)
			}
		})
	}
}
