package zd

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func listTree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if rel, _ := filepath.Rel(root, p); rel != "." {
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// old: x/f, y (file)    new: x (file), y/g
func makeTypeSwapTrees(t *testing.T) (old, nw string) {
	t.Helper()
	d := t.TempDir()
	old, nw = filepath.Join(d, "old"), filepath.Join(d, "new")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(old, "x"), 0o755))
	must(os.WriteFile(filepath.Join(old, "x", "f"), []byte("in x"), 0o644))
	must(os.WriteFile(filepath.Join(old, "y"), []byte("precious y content"), 0o644))
	must(os.MkdirAll(filepath.Join(nw, "y"), 0o755))
	must(os.WriteFile(filepath.Join(nw, "y", "g"), []byte("g"), 0o644))
	must(os.WriteFile(filepath.Join(nw, "x"), []byte("x is now a file"), 0o644))
	return old, nw
}

// Without WithDelete a non-empty directory cannot make way for a file. That has to be refused
// before anything is removed: failing after the sibling file y was already deleted left an
// in-place tree that matched neither old nor new, and no later PatchDir could repair it.
func TestPatchDirInPlaceRefusesOccupiedDirBeforeChangingAnything(t *testing.T) {
	old, nw := makeTypeSwapTrees(t)
	patch, err := DiffDir(old, nw)
	if err != nil {
		t.Fatal(err)
	}
	before := listTree(t, old)

	err = PatchDir(old, old, patch)
	if !errors.Is(err, ErrDirNotEmpty) {
		t.Fatalf("PatchDir without delete: got %v, want ErrDirNotEmpty", err)
	}
	if after := listTree(t, old); !slices.Equal(before, after) {
		t.Fatalf("refused patch still changed the tree: %v -> %v", before, after)
	}
	if b, _ := os.ReadFile(filepath.Join(old, "y")); string(b) != "precious y content" {
		t.Fatalf("y was modified: %q", b)
	}

	if err := PatchDir(old, old, patch, WithDelete(true)); err != nil {
		t.Fatalf("retry with WithDelete: %v", err)
	}
	if got, want := listTree(t, old), listTree(t, nw); !slices.Equal(got, want) {
		t.Fatalf("after retry tree is %v, want %v", got, want)
	}
}

func TestSyncWireRefusesOccupiedDirBeforeChangingAnything(t *testing.T) {
	dst, src := makeTypeSwapTrees(t)
	before := listTree(t, dst)

	_, err := SyncWire(src, dst)
	if !errors.Is(err, ErrDirNotEmpty) {
		t.Fatalf("SyncWire without delete: got %v, want ErrDirNotEmpty", err)
	}
	if after := listTree(t, dst); !slices.Equal(before, after) {
		t.Fatalf("refused sync still changed the tree: %v -> %v", before, after)
	}

	if _, err := SyncWire(src, dst, WithDelete(true)); err != nil {
		t.Fatalf("retry with WithDelete: %v", err)
	}
	if got, want := listTree(t, dst), listTree(t, src); !slices.Equal(got, want) {
		t.Fatalf("after retry tree is %v, want %v", got, want)
	}
}

// A directory that holds only empty directories can still make way for a file without WithDelete.
func TestSyncWireReplacesDirOfEmptyDirsWithoutDelete(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
	if err := os.MkdirAll(filepath.Join(dst, "x", "sub", "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "x"), []byte("file now"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncWire(src, dst); err != nil {
		t.Fatalf("SyncWire: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "x")); err != nil || string(b) != "file now" {
		t.Fatalf("x not replaced by the file: %q, %v", b, err)
	}

	// Verify PatchDir in-place handles a directory of empty subdirectories consistently too.
	dst2 := filepath.Join(d, "dst2")
	if err := os.MkdirAll(filepath.Join(dst2, "x", "sub", "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	patch, err := DiffDir(dst2, src)
	if err != nil {
		t.Fatalf("DiffDir: %v", err)
	}
	if err := PatchDir(dst2, dst2, patch); err != nil {
		t.Fatalf("PatchDir: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dst2, "x")); err != nil || string(b) != "file now" {
		t.Fatalf("PatchDir: x not replaced by the file: %q, %v", b, err)
	}
}
