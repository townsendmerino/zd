package zd_test

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/townsendmerino/zd"
)

func TestCaseAliasedObstructedDirsAndNestedParents(t *testing.T) {
	probe := t.TempDir()
	if err := os.Mkdir(filepath.Join(probe, "lower"), 0o755); err != nil {
		t.Fatal(err)
	}
	st1, _ := os.Lstat(filepath.Join(probe, "lower"))
	st2, err := os.Lstat(filepath.Join(probe, "LOWER"))
	if err != nil || !os.SameFile(st1, st2) {
		t.Skip("filesystem is case-sensitive")
	}

	// 1. Case-aliased obstructed directory containing a symlink under PatchDir(..., WithDelete(true)).
	d1 := t.TempDir()
	src1, dst1 := filepath.Join(d1, "src"), filepath.Join(d1, "dst")
	if err := os.MkdirAll(filepath.Join(dst1, "FOO"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst1, "keep"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../keep", filepath.Join(dst1, "FOO", "link")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if err := os.MkdirAll(src1, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src1, "foo"), []byte("foo is file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src1, "keep"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	p1, err := zd.DiffDir(dst1, src1)
	if err != nil {
		t.Fatal(err)
	}
	if err := zd.PatchDir(dst1, dst1, p1, zd.WithDelete(true)); err != nil {
		t.Fatalf("PatchDir(FOO/link -> foo, WithDelete): %v", err)
	}

	// 2. Case-aliased obstructed directory of empty dirs without WithDelete.
	d2 := t.TempDir()
	src2, dst2 := filepath.Join(d2, "src"), filepath.Join(d2, "dst")
	if err := os.MkdirAll(filepath.Join(dst2, "X", "sub", "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(src2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src2, "x"), []byte("file x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := zd.SyncWire(src2, dst2); err != nil {
		t.Fatalf("SyncWire(X/sub/deep -> x): %v", err)
	}

	// 3. Nested parent case difference: dst/Pkg/sub (file) -> src/pkg/sub/a.go (dir) and ErrDirNotEmpty preflight.
	d3 := t.TempDir()
	src3, dst3 := filepath.Join(d3, "src"), filepath.Join(d3, "dst")
	if err := os.MkdirAll(filepath.Join(dst3, "Pkg", "Sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst3, "Pkg", "Sub", "f.txt"), []byte("occupied"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src3, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src3, "pkg", "sub"), []byte("now file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := zd.SyncWire(src3, dst3); !errors.Is(err, zd.ErrDirNotEmpty) {
		t.Fatalf("SyncWire(Pkg/Sub/f.txt -> pkg/sub, no-delete): got %v, want ErrDirNotEmpty", err)
	}
	if _, err := zd.SyncWire(src3, dst3, zd.WithDelete(true)); err != nil {
		t.Fatalf("SyncWire(Pkg/Sub/f.txt -> pkg/sub, WithDelete): %v", err)
	}
}

func TestSiblingHardlinkPreservedOnCaseInsensitiveAliasSync(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "TARGET.txt"), []byte("old shared"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dst, "TARGET.txt"), filepath.Join(dst, "A_keep.txt")); err != nil {
		t.Skipf("hardlinks unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(src, "target.txt"), []byte("new target content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := zd.SyncWire(src, dst); err != nil {
		t.Fatalf("SyncWire: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dst, "A_keep.txt")); err != nil || string(got) != "old shared" {
		t.Fatalf("sibling hardlink A_keep.txt lost or corrupted: %q, %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(dst, "target.txt")); err != nil || string(got) != "new target content" {
		t.Fatalf("target.txt = %q, %v", got, err)
	}
}

func TestLargeDonorInObstructedDirRefusedWithoutDelete(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
	if err := os.MkdirAll(filepath.Join(dst, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 3<<20)
	rng := rand.New(rand.NewPCG(9, 9))
	for i := range big {
		big[i] = byte(rng.Uint32())
	}
	if err := os.WriteFile(filepath.Join(dst, "x", "donor.bin"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "moved"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "x"), []byte("regular file x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "moved", "donor.bin"), big, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := zd.SyncWire(src, dst); !errors.Is(err, zd.ErrDirNotEmpty) {
		t.Fatalf("SyncWire without delete: got %v, want ErrDirNotEmpty", err)
	}
	if got, err := os.ReadFile(filepath.Join(dst, "x", "donor.bin")); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("donor inside obstructed dir was moved or lost despite ErrDirNotEmpty: err=%v", err)
	}
}

func TestStaleDonorSkippedByScansAndSmallMemorySyncSucceeds(t *testing.T) {
	// 1. Stale .zd.donor.*.tmp ignored by DiffDir/PatchDir.
	d := t.TempDir()
	oldD, newD, outD := filepath.Join(d, "old"), filepath.Join(d, "new"), filepath.Join(d, "out")
	for _, p := range []string{oldD, newD} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(oldD, "a.txt"), []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newD, "a.txt"), []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	zdd, err := zd.DiffDir(oldD, newD)
	if err != nil {
		t.Fatal(err)
	}
	// Inject a stale donor into oldD *after* DiffDir: PatchDir must ignore it rather than fail ErrBaseMismatch.
	if err := os.WriteFile(filepath.Join(oldD, ".zd.donor.0.0123456789abcdef.tmp"), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := zd.PatchDir(oldD, outD, zdd); err != nil {
		t.Fatalf("PatchDir tripped over stale donor in oldDir: %v", err)
	}

	// 2. Small WithMaxMemory(128 KiB) SyncWire on a 200 KiB modified file streams multi-window cleanly.
	sDir, rDir := filepath.Join(d, "s128"), filepath.Join(d, "r128")
	for _, p := range []string{sDir, rDir} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	base200k := bytes.Repeat([]byte("0123456789abcdef"), 200*1024/16)
	mod200k := bytes.Clone(base200k)
	copy(mod200k[64*1024:], []byte("EDITED_WINDOW_SPAN"))
	if err := os.WriteFile(filepath.Join(rDir, "f.bin"), base200k, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sDir, "f.bin"), mod200k, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := zd.SyncWire(sDir, rDir, zd.WithMaxMemory(128<<10)); err != nil {
		t.Fatalf("SyncWire(128 KiB budget, 200 KiB file): %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(rDir, "f.bin")); err != nil || !bytes.Equal(got, mod200k) {
		t.Fatalf("f.bin not updated under 128 KiB budget: err=%v", err)
	}
}

func TestParseEndpointSchemeHandling(t *testing.T) {
	ep, err := zd.ParseEndpoint("HTTPS://cdn.example.com/dist/")
	if err != nil || ep.Kind != zd.EndpointHTTP || ep.Path != "https://cdn.example.com/dist/" {
		t.Fatalf("ParseEndpoint(HTTPS://...): got %+v, %v", ep, err)
	}
	for _, bad := range []string{"ssh://user@host/dir", "s3://bucket/key", "file:///tmp/dir"} {
		if _, err := zd.ParseEndpoint(bad); !errors.Is(err, zd.ErrInvalidEndpoint) {
			t.Errorf("ParseEndpoint(%q): got err=%v, want ErrInvalidEndpoint", bad, err)
		}
	}
}
