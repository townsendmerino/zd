package zd

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

var updateGolden = flag.Bool("update-golden", false, "regenerate testdata/golden/* fixtures")

func deterministicDeltaCorpus(t *testing.T) (oldBin, newBin []byte, oldDir, newDir string) {
	t.Helper()
	oldBin = makeSyntheticARM64(96*1024, 0, nil, 0)
	ins := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 32)
	newBin = makeSyntheticARM64(96*1024, 24*1024, ins, 2048)

	ts := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	base := t.TempDir()
	oldDir = filepath.Join(base, "v1")
	newDir = filepath.Join(base, "v2")

	txtOld := bytes.Repeat([]byte("package service\nfunc Serve(x int) int { return x + 1 }\n"), 300)
	txtNew := append([]byte("// v2 header\n"), txtOld...)
	asset := bytes.Repeat([]byte("immutable binary asset payload 0123456789\n"), 250)

	writeDet := func(root, rel string, data []byte) {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(full, 0o644) // umask-independent on Unix
		if err := os.Chtimes(full, ts, ts); err != nil {
			t.Fatal(err)
		}
	}

	writeDet(oldDir, "src/service.go", txtOld)
	writeDet(oldDir, "assets/logo.bin", asset)
	writeDet(oldDir, "bin/app", oldBin[:32*1024])
	writeDet(oldDir, "old_only.txt", []byte("obsolete\n"))

	writeDet(newDir, "src/service.go", txtNew)
	writeDet(newDir, "moved/logo.bin", asset)
	writeDet(newDir, "bin/app", newBin[:32*1024])
	writeDet(newDir, "added.txt", []byte("fresh file\n"))

	for _, d := range []string{
		filepath.Join(oldDir, "src"), filepath.Join(oldDir, "assets"), filepath.Join(oldDir, "bin"), oldDir,
		filepath.Join(newDir, "src"), filepath.Join(newDir, "moved"), filepath.Join(newDir, "bin"), newDir,
	} {
		_ = os.Chmod(d, 0o755)
		_ = os.Chtimes(d, ts, ts)
	}
	return oldBin, newBin, oldDir, newDir
}

func hexSHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestGoldenWireAndCrossISADeterminism(t *testing.T) {
	goldenDir := filepath.Join("testdata", "golden")
	oldBin, newBin, oldDir, newDir := deterministicDeltaCorpus(t)

	patchCases := []struct {
		file       string
		level      int
		wantSHA256 string
	}{
		{"patch_l1.zdp", LevelFast, "ce381dadaeb26e8cd5474c305535560266cc7ea8b7002bdb63e4f3efc215c983"},
		{"patch_l2.zdp", LevelDefault, "7affe536dd8163f67d4350d7a61cdc14bd75e7cb18628688683fd7dc2bbdae49"},
		{"patch_l3.zdp", LevelBest, "bd71b0f6a95e672595d84da0dda4f33b76ccb2e073c156bd0f60e29abf6e7c5b"},
	}

	if *updateGolden {
		if err := os.MkdirAll(goldenDir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	for _, pc := range patchCases {
		pPath := filepath.Join(goldenDir, pc.file)
		p1, err := Diff(nil, oldBin, newBin, WithLevel(pc.level), WithWorkers(1))
		if err != nil {
			t.Fatalf("Diff L%d w=1: %v", pc.level, err)
		}
		p4, err := Diff(nil, oldBin, newBin, WithLevel(pc.level), WithWorkers(4))
		if err != nil {
			t.Fatalf("Diff L%d w=4: %v", pc.level, err)
		}
		if !bytes.Equal(p1, p4) {
			t.Fatalf("Diff L%d non-deterministic across workers: w1=%s w4=%s", pc.level, hexSHA256(p1), hexSHA256(p4))
		}

		if *updateGolden {
			if err := os.WriteFile(pPath, p1, 0o644); err != nil {
				t.Fatal(err)
			}
		}

		raw, err := os.ReadFile(pPath)
		if err != nil {
			t.Fatalf("missing golden %s (run with -update-golden): %v", pPath, err)
		}
		if !bytes.Equal(p1, raw) || hexSHA256(p1) != pc.wantSHA256 {
			t.Fatalf("cross-ISA wire drift on %s: got sha256=%s, golden=%s, want=%s", pc.file, hexSHA256(p1), hexSHA256(raw), pc.wantSHA256)
		}
		restored, err := Patch(nil, oldBin, raw, WithWorkers(2))
		if err != nil || !bytes.Equal(restored, newBin) {
			t.Fatalf("golden %s Patch mismatch: err=%v", pc.file, err)
		}
	}

	// HTTP single-file FastCDC index golden fixture + cross-ISA byte identity!
	hiPath := filepath.Join(goldenDir, "http_file.zdhi")
	hiBytes, err := BuildHTTPFileIndex(newBin)
	if err != nil {
		t.Fatalf("BuildHTTPFileIndex: %v", err)
	}
	if *updateGolden {
		if err := os.WriteFile(hiPath, hiBytes, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wantHI, err := os.ReadFile(hiPath)
	if err != nil {
		t.Fatalf("missing golden %s (run with -update-golden): %v", hiPath, err)
	}
	if !bytes.Equal(hiBytes, wantHI) || hexSHA256(hiBytes) != "2d658655055e7a254ed08bf0f2ee382ece5c3266843b373b8ccf8d9d369b9283" {
		t.Fatalf("cross-ISA wire drift on http_file.zdhi: got %s, want %s", hexSHA256(hiBytes), hexSHA256(wantHI))
	}

	// ZDD1 directory delta bundle golden fixture (POSIX 0644/0755 modes hashed into BaseTreeSHA256_128;
	// on Windows NTFS os.Stat reports 0666/0777, so verify committed POSIX fixture on Unix and live DiffDir/PatchDir on all OSes).
	zddPath := filepath.Join(goldenDir, "dirdiff_l2.zdd")
	if *updateGolden && runtime.GOOS != "windows" {
		dd, err := DiffDir(oldDir, newDir, WithLevel(LevelDefault), WithWorkers(2))
		if err != nil {
			t.Fatalf("DiffDir golden: %v", err)
		}
		if err := os.WriteFile(zddPath, dd, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS != "windows" {
		rawZDD, err := os.ReadFile(zddPath)
		if err != nil {
			t.Fatalf("missing golden %s (run with -update-golden): %v", zddPath, err)
		}
		outDir := filepath.Join(t.TempDir(), "out_golden")
		if err := PatchDir(oldDir, outDir, rawZDD, WithWorkers(2)); err != nil {
			t.Fatalf("golden dirdiff_l2.zdd PatchDir failed: %v", err)
		}
		assertTreesEqual(t, newDir, outDir)
	}

	// Verify multi-worker DiffDir determinism + round-trip apply on ALL OSes (including Windows)!
	dd1, err := DiffDir(oldDir, newDir, WithLevel(LevelDefault), WithWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	dd4, err := DiffDir(oldDir, newDir, WithLevel(LevelDefault), WithWorkers(4))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dd1, dd4) {
		var pfx [16]byte
		copy(pfx[:], dd1)
		t.Fatalf("DiffDir(w=1) != DiffDir(w=4): hdr=%x sha1=%s sha4=%s", binary.LittleEndian.Uint64(pfx[:8]), hexSHA256(dd1), hexSHA256(dd4))
	}
	liveOut := filepath.Join(t.TempDir(), "out_live")
	if err := PatchDir(oldDir, liveOut, dd4, WithWorkers(2)); err != nil {
		t.Fatalf("live PatchDir failed: %v", err)
	}
	assertTreesEqual(t, newDir, liveOut)
}
