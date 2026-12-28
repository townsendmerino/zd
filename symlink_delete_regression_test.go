package zd

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// zd never scans or transfers symlinks, so the target tree cannot say whether a destination
// symlink belongs. WithDelete used to remove every one of them as extraneous, including links
// the source tree also had. They must survive unless they block a path the target needs.

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatal(err)
	}
}

func mustWrite(t *testing.T, name, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func wantSymlink(t *testing.T, link, target string) {
	t.Helper()
	got, err := os.Readlink(link)
	if err != nil {
		t.Errorf("symlink %s was removed: %v", link, err)
		return
	}
	if filepath.ToSlash(got) != filepath.ToSlash(target) {
		t.Errorf("symlink %s points to %q, want %q", link, got, target)
	}
}

func wantGone(t *testing.T, name string) {
	t.Helper()
	if _, err := os.Lstat(name); !os.IsNotExist(err) {
		t.Errorf("%s should have been removed (Lstat err = %v)", name, err)
	}
}

// makeSymlinkTrees builds a source tree and a destination that both carry current -> v1, where
// the destination also has an extraneous file, an extraneous empty directory, and an extraneous
// directory whose only content is a symlink.
func makeSymlinkTrees(t *testing.T) (src, dst string) {
	t.Helper()
	d := t.TempDir()
	src, dst = filepath.Join(d, "src"), filepath.Join(d, "dst")
	mustWrite(t, filepath.Join(src, "v1", "app"), "new app")
	mustSymlink(t, "v1", filepath.Join(src, "current"))

	mustWrite(t, filepath.Join(dst, "v1", "app"), "old app")
	mustSymlink(t, "v1", filepath.Join(dst, "current"))
	mustWrite(t, filepath.Join(dst, "stale.txt"), "stale")
	mustWrite(t, filepath.Join(dst, "staledir", "junk.txt"), "junk")
	mustWrite(t, filepath.Join(dst, "linkdir", "sub", "junk.txt"), "junk")
	mustSymlink(t, "../../v1/app", filepath.Join(dst, "linkdir", "sub", "app-link"))
	return src, dst
}

func checkSymlinkTrees(t *testing.T, dst string) {
	t.Helper()
	wantSymlink(t, filepath.Join(dst, "current"), "v1")
	wantSymlink(t, filepath.Join(dst, "linkdir", "sub", "app-link"), "../../v1/app")
	// Regular extraneous content still goes, including files beside a kept symlink.
	wantGone(t, filepath.Join(dst, "stale.txt"))
	wantGone(t, filepath.Join(dst, "staledir"))
	wantGone(t, filepath.Join(dst, "linkdir", "sub", "junk.txt"))
	if got, err := os.ReadFile(filepath.Join(dst, "v1", "app")); err != nil || string(got) != "new app" {
		t.Errorf("v1/app = %q, %v; want %q", got, err, "new app")
	}
}

func TestSyncWireDeleteKeepsSymlinks(t *testing.T) {
	src, dst := makeSymlinkTrees(t)
	if _, err := SyncWire(src, dst, WithDelete(true)); err != nil {
		t.Fatal(err)
	}
	checkSymlinkTrees(t, dst)
}

func TestPatchDirInPlaceDeleteKeepsSymlinks(t *testing.T) {
	src, dst := makeSymlinkTrees(t)
	patch, err := DiffDir(dst, src)
	if err != nil {
		t.Fatal(err)
	}
	if err := PatchDir(dst, dst, patch, WithDelete(true)); err != nil {
		t.Fatal(err)
	}
	checkSymlinkTrees(t, dst)
}

// A symlink on a path the target needs as a file or directory, or under a directory the target
// replaces with a file, is in the way and is still removed.
func TestSyncWireDeleteRemovesObstructingSymlinks(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
	mustWrite(t, filepath.Join(src, "asfile"), "file now")
	mustWrite(t, filepath.Join(src, "asdir", "inner"), "inner")
	mustWrite(t, filepath.Join(src, "wasdir"), "file where a directory was")

	mustWrite(t, filepath.Join(dst, "victim"), "untouched")
	mustSymlink(t, "victim", filepath.Join(dst, "asfile"))
	mustSymlink(t, "victim", filepath.Join(dst, "asdir"))
	if err := os.MkdirAll(filepath.Join(dst, "wasdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, "../victim", filepath.Join(dst, "wasdir", "link"))
	mustSymlink(t, "victim", filepath.Join(dst, "keep-link"))

	if _, err := SyncWire(src, dst, WithDelete(true)); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"asfile":      "file now",
		"asdir/inner": "inner",
		"wasdir":      "file where a directory was",
	} {
		p := filepath.Join(dst, filepath.FromSlash(name))
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() {
			t.Errorf("%s: not a regular file (%v, %v)", name, st, err)
			continue
		}
		if got, _ := os.ReadFile(p); string(got) != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	wantSymlink(t, filepath.Join(dst, "keep-link"), "victim")
	// "victim" is an extraneous regular file, so delete still removes it.
	wantGone(t, filepath.Join(dst, "victim"))
}

// PatchDir (which clears obstructions solely via pruneDestinationRoot) must also remove
// directory-target symlinks and case-aliased obstructing symlinks before writing target entries.
func TestPatchDirRemovesObstructingDirectoryAndCaseAliasSymlinks(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
	mustWrite(t, filepath.Join(src, "asfile"), "file replacing dir symlink")
	mustWrite(t, filepath.Join(src, "asdir", "inner"), "inner")

	if err := os.MkdirAll(filepath.Join(dst, "real_dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, "real_dir", filepath.Join(dst, "asfile"))
	mustSymlink(t, "real_dir", filepath.Join(dst, "ASDIR"))
	mustSymlink(t, "real_dir", filepath.Join(dst, "keep-link"))

	patch, err := DiffDir(dst, src)
	if err != nil {
		t.Fatal(err)
	}
	if err := PatchDir(dst, dst, patch, WithDelete(true)); err != nil {
		t.Fatalf("PatchDir: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dst, "asfile")); err != nil || string(got) != "file replacing dir symlink" {
		t.Fatalf("asfile = %q, %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(dst, "asdir", "inner")); err != nil || string(got) != "inner" {
		t.Fatalf("asdir/inner = %q, %v", got, err)
	}
	wantSymlink(t, filepath.Join(dst, "keep-link"), "real_dir")
}
