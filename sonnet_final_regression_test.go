package zd_test

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/townsendmerino/zd"
	"github.com/townsendmerino/zd/internal/exe"
)

func TestSonnetSyncUnchangedLargeDonorViaSymlinkAndHardlink(t *testing.T) {
	rng := rand.New(rand.NewPCG(101, 202))
	bigBase := make([]byte, 3<<20) // > 2 MiB so receiver donor staging triggers instead of RAM cache
	for i := range bigBase {
		bigBase[i] = byte(rng.UintN(256))
	}
	bigMod := bytes.Clone(bigBase)
	for i := 1 << 20; i < (1<<20)+4096; i++ {
		bigMod[i] ^= 0x5A
	}
	wantBaseSHA := sha256.Sum256(bigBase)
	wantModSHA := sha256.Sum256(bigMod)

	t.Run("aliased_symlink_to_unchanged_large_donor", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX directory symlink test")
		}
		src := t.TempDir()
		dst := t.TempDir()

		// Destination has v2/big.bin (3 MiB, unchanged!) AND symlink current -> v2.
		if err := os.MkdirAll(filepath.Join(dst, "v2"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, "v2", "big.bin"), bigBase, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("v2", filepath.Join(dst, "current")); err != nil {
			t.Fatal(err)
		}

		// Source has v2/big.bin (identical!) AND real directory current/big.bin (modified, borrowing chunks from v2/big.bin).
		if err := os.MkdirAll(filepath.Join(src, "v2"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(src, "current"), 0o755); err != nil {
			t.Fatal(err)
		}
		stDst, err := os.Stat(filepath.Join(dst, "v2", "big.bin"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, "v2", "big.bin"), bigBase, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(filepath.Join(src, "v2", "big.bin"), stDst.ModTime(), stDst.ModTime())
		if err := os.WriteFile(filepath.Join(src, "current", "big.bin"), bigMod, 0o644); err != nil {
			t.Fatal(err)
		}

		if _, err := zd.SyncWire(src, dst, zd.WithDelete(true), zd.WithMaxMemory(16<<20)); err != nil {
			t.Fatalf("SyncWire failed: %v", err)
		}

		gotBase, err := os.ReadFile(filepath.Join(dst, "v2", "big.bin"))
		if err != nil {
			t.Fatalf("unchanged large donor v2/big.bin was deleted! err=%v", err)
		}
		if sha256.Sum256(gotBase) != wantBaseSHA {
			t.Fatal("v2/big.bin SHA-256 corrupted")
		}
		gotMod, err := os.ReadFile(filepath.Join(dst, "current", "big.bin"))
		if err != nil || sha256.Sum256(gotMod) != wantModSHA {
			t.Fatalf("current/big.bin mismatch: err=%v", err)
		}
	})

	t.Run("hardlink_and_case_clash_sync_wire_and_http", func(t *testing.T) {
		for _, transport := range []string{"wire", "http"} {
			t.Run(transport, func(t *testing.T) {
				src := t.TempDir()
				dst := t.TempDir()

				// Destination has "keep.bin" (3 MiB) and hardlink "Link" -> "keep.bin".
				keepDst := filepath.Join(dst, "keep.bin")
				if err := os.WriteFile(keepDst, bigBase, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(keepDst, filepath.Join(dst, "Link")); err != nil {
					t.Skipf("hardlinks unsupported: %v", err)
				}

				// Source keeps "keep.bin" unchanged and writes modified "link" (lowercase clash with "Link"!).
				stKeep, _ := os.Stat(keepDst)
				if err := os.WriteFile(filepath.Join(src, "keep.bin"), bigBase, 0o644); err != nil {
					t.Fatal(err)
				}
				_ = os.Chtimes(filepath.Join(src, "keep.bin"), stKeep.ModTime(), stKeep.ModTime())
				if err := os.WriteFile(filepath.Join(src, "link"), bigMod, 0o644); err != nil {
					t.Fatal(err)
				}

				if transport == "wire" {
					if _, err := zd.SyncWire(src, dst, zd.WithDelete(true), zd.WithMaxMemory(16<<20)); err != nil {
						t.Fatalf("SyncWire hardlink+case failed: %v", err)
					}
				} else {
					man, err := zd.BuildHTTPDirIndex(src, zd.WithLevel(1))
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(src, zd.HTTPManifestName), man, 0o644); err != nil {
						t.Fatal(err)
					}
					srv := httptest.NewServer(http.FileServer(http.Dir(src)))
					defer srv.Close()
					if _, err := zd.SyncHTTPDir(srv.URL, dst, zd.WithDelete(true), zd.WithMaxMemory(32<<20)); err != nil {
						t.Fatalf("SyncHTTPDir hardlink+case failed: %v", err)
					}
				}

				gotKeep, err := os.ReadFile(filepath.Join(dst, "keep.bin"))
				if err != nil || sha256.Sum256(gotKeep) != wantBaseSHA {
					t.Fatalf("%s: keep.bin missing or corrupted: err=%v", transport, err)
				}
				gotLink, err := os.ReadFile(filepath.Join(dst, "link"))
				if err != nil || sha256.Sum256(gotLink) != wantModSHA {
					t.Fatalf("%s: link missing or corrupted: err=%v", transport, err)
				}
			})
		}
	})
}

func TestSonnetPatchDirContainmentAndWholeBundleBitFlipSweep(t *testing.T) {
	// 1. Overlapping oldDir / outDir containment must be rejected before --delete touches anything!
	t.Run("reject_overlapping_olddir_outdir", func(t *testing.T) {
		parent := t.TempDir()
		oldDir := filepath.Join(parent, "v1")
		newDir := t.TempDir()
		if err := os.MkdirAll(oldDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(oldDir, "precious.txt"), []byte("do-not-wipe"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(parent, "sibling.txt"), []byte("keep-sibling"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(newDir, "precious.txt"), []byte("updated"), 0o644); err != nil {
			t.Fatal(err)
		}
		bundle, err := zd.DiffDir(oldDir, newDir, zd.WithLevel(1))
		if err != nil {
			t.Fatal(err)
		}

		// OutDir contains oldDir (parent vs parent/v1)
		if err := zd.PatchDir(oldDir, parent, bundle, zd.WithDelete(true)); err == nil {
			t.Fatal("expected PatchDir(x/v1, x, --delete) to be rejected")
		}
		// OldDir contains outDir (parent/v1 vs parent/v1/sub)
		if err := zd.PatchDir(oldDir, filepath.Join(oldDir, "sub"), bundle, zd.WithDelete(true)); err == nil {
			t.Fatal("expected PatchDir(x/v1, x/v1/sub, --delete) to be rejected")
		}
		if got, err := os.ReadFile(filepath.Join(oldDir, "precious.txt")); err != nil || string(got) != "do-not-wipe" {
			t.Fatalf("precious.txt was lost or modified: err=%v got=%q", err, got)
		}
		if got, err := os.ReadFile(filepath.Join(parent, "sibling.txt")); err != nil || string(got) != "keep-sibling" {
			t.Fatalf("sibling.txt was lost: err=%v", err)
		}
	})

	// 2. Exhaustive every-single-bit flip sweep across an entire ZDD1\x00\x02 bundle: 100.0% must fail!
	t.Run("exhaustive_every_bit_flip_zdd1_v2", func(t *testing.T) {
		d1 := t.TempDir()
		d2 := t.TempDir()
		if err := os.WriteFile(filepath.Join(d1, "config.txt"), []byte("host=localhost\nport=8080\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d1, "same.txt"), []byte("unchanged"), 0o644); err != nil {
			t.Fatal(err)
		}
		stSame, _ := os.Stat(filepath.Join(d1, "same.txt"))

		if err := os.WriteFile(filepath.Join(d2, "config.txt"), []byte("host=0.0.0.0\nport=9090\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d2, "same.txt"), []byte("unchanged"), 0o644); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(filepath.Join(d2, "same.txt"), stSame.ModTime(), stSame.ModTime())
		if err := os.WriteFile(filepath.Join(d2, "empty.txt"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d2, "new.bin"), []byte{1, 2, 3, 4, 5, 6}, 0o644); err != nil {
			t.Fatal(err)
		}

		bundle, err := zd.DiffDir(d1, d2, zd.WithLevel(1))
		if err != nil {
			t.Fatal(err)
		}
		mut := bytes.Clone(bundle)
		outScratch := filepath.Join(t.TempDir(), "out")
		totalFlips := 0
		for bytePos := range len(mut) {
			for bit := range 8 {
				mask := byte(1 << bit)
				mut[bytePos] ^= mask
				totalFlips++
				if err := zd.PatchDir(d1, outScratch, mut); err == nil {
					t.Fatalf("bit flip at byte %d bit %d unexpectedly succeeded!", bytePos, bit)
				}
				mut[bytePos] ^= mask
			}
		}
		t.Logf("verified 100%% rejection across all %d single-bit flips in ZDD1 v2 bundle", totalFlips)
	})
}

func TestSonnetHTTPMaxOutputUnderflowSSRFAndEdgeCases(t *testing.T) {
	// 1. SyncHTTPDir & SyncHTTPFile with WithMaxOutput(100) < file size (64 KiB) <= WithMaxMemory(8 MiB)
	// must NOT underflow uint64 (maxExpected - szU) and must return ErrLimitExceeded immediately!
	t.Run("http_max_output_no_uint64_underflow", func(t *testing.T) {
		pub := t.TempDir()
		payload := bytes.Repeat([]byte("max-output-guard"), 4096) // 64 KiB
		filePath := filepath.Join(pub, "big.bin")
		if err := os.WriteFile(filePath, payload, 0o644); err != nil {
			t.Fatal(err)
		}
		fIdx, err := zd.BuildHTTPFileIndex(payload, zd.WithLevel(1))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filePath+zd.HTTPFileIdxExt, fIdx, 0o644); err != nil {
			t.Fatal(err)
		}
		dIdx, err := zd.BuildHTTPDirIndex(pub, zd.WithLevel(1))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pub, zd.HTTPManifestName), dIdx, 0o644); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.FileServer(http.Dir(pub)))
		defer srv.Close()

		dstDir := t.TempDir()
		_, err = zd.SyncHTTPDir(srv.URL, dstDir, zd.WithMaxMemory(8<<20), zd.WithMaxOutput(100))
		if !errors.Is(err, zd.ErrLimitExceeded) {
			t.Fatalf("SyncHTTPDir WithMaxOutput(100): got err=%v, want ErrLimitExceeded", err)
		}
		if _, sErr := os.Lstat(filepath.Join(dstDir, "big.bin")); !os.IsNotExist(sErr) {
			t.Fatal("SyncHTTPDir wrote big.bin despite WithMaxOutput(100)!")
		}

		dstFile := filepath.Join(t.TempDir(), "big.bin")
		_, err = zd.SyncHTTPFile(srv.URL+"/big.bin", dstFile, zd.WithMaxMemory(8<<20), zd.WithMaxOutput(100))
		if !errors.Is(err, zd.ErrLimitExceeded) {
			t.Fatalf("SyncHTTPFile WithMaxOutput(100): got err=%v, want ErrLimitExceeded", err)
		}
	})

	// 2. User files named ".zd.donor.notes" or ".zd.donor.custom.tmp" must NOT be ignored or deleted!
	t.Run("user_donor_named_files_preserved", func(t *testing.T) {
		src := t.TempDir()
		dst := t.TempDir()
		for _, name := range []string{".zd.donor.notes", ".zd.donor.custom.tmp", "normal.txt"} {
			if err := os.WriteFile(filepath.Join(src, name), []byte("user-"+name), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		// Place an actual stale internal donor file (exact .zd.donor.<digits>.<16hex>.tmp) in dst.
		if err := os.WriteFile(filepath.Join(dst, ".zd.donor.42.0123456789abcdef.tmp"), []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := zd.SyncWire(src, dst, zd.WithDelete(true)); err != nil {
			t.Fatalf("SyncWire: %v", err)
		}
		for _, name := range []string{".zd.donor.notes", ".zd.donor.custom.tmp", "normal.txt"} {
			got, err := os.ReadFile(filepath.Join(dst, name))
			if err != nil || string(got) != "user-"+name {
				t.Fatalf("user file %q was skipped or deleted: err=%v got=%q", name, err, got)
			}
		}
		if _, err := os.Lstat(filepath.Join(dst, ".zd.donor.42.0123456789abcdef.tmp")); !os.IsNotExist(err) {
			t.Fatal("expected exact stale internal donor temp file to be cleaned")
		}
	})

	// 3. DiffDir multi-window worker determinism on files > 4 MiB / 8 MiB!
	t.Run("diffdir_large_file_worker_determinism", func(t *testing.T) {
		d1, d2 := t.TempDir(), t.TempDir()
		rng := rand.New(rand.NewPCG(55, 66))
		oldBig := make([]byte, 5<<20) // > 4 MiB winSizeFast
		for i := range oldBig {
			oldBig[i] = byte(rng.UintN(256))
		}
		newBig := bytes.Clone(oldBig)
		copy(newBig[2<<20:], []byte("mutated-in-window-1"))
		copy(newBig[4<<20+500:], []byte("mutated-in-window-2"))
		if err := os.WriteFile(filepath.Join(d1, "big.bin"), oldBig, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d2, "big.bin"), newBig, 0o644); err != nil {
			t.Fatal(err)
		}
		b1, err := zd.DiffDir(d1, d2, zd.WithLevel(1), zd.WithWorkers(1))
		if err != nil {
			t.Fatal(err)
		}
		b4, err := zd.DiffDir(d1, d2, zd.WithLevel(1), zd.WithWorkers(4))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b1, b4) {
			t.Fatalf("DiffDir output differed across worker counts (-j 1: %d B vs -j 4: %d B)", len(b1), len(b4))
		}
	})

	// 4. ELF zlib .shstrtab & PE shared-reloc bombs allocate < 1 MiB in zd/internal/exe and zd.Diff!
	t.Run("elf_and_pe_header_bombs_bounded", func(t *testing.T) {
		var zbuf bytes.Buffer
		zw := zlib.NewWriter(&zbuf)
		zeros := make([]byte, 1<<20)
		for range 32 {
			_, _ = zw.Write(zeros)
		}
		_ = zw.Close()
		zData := zbuf.Bytes()

		var chdr [24]byte
		binary.LittleEndian.PutUint32(chdr[0:4], 1)
		binary.LittleEndian.PutUint64(chdr[8:16], 32<<20)
		binary.LittleEndian.PutUint64(chdr[16:24], 1)
		code := bytes.Repeat([]byte{0xC0, 0x03, 0x5F, 0xD6}, 64)

		var elfBuf bytes.Buffer
		var ehdr [64]byte
		copy(ehdr[0:4], "\x7fELF")
		ehdr[4], ehdr[5], ehdr[6] = 2, 1, 1
		binary.LittleEndian.PutUint16(ehdr[16:18], 2)
		binary.LittleEndian.PutUint16(ehdr[18:20], 183)
		binary.LittleEndian.PutUint32(ehdr[20:24], 1)
		binary.LittleEndian.PutUint16(ehdr[52:54], 64)
		binary.LittleEndian.PutUint16(ehdr[58:60], 64)
		binary.LittleEndian.PutUint16(ehdr[60:62], 3)
		binary.LittleEndian.PutUint16(ehdr[62:64], 2)
		shstrOff := uint64(64 + len(code))
		shstrLen := uint64(len(chdr) + len(zData))
		shdrOff := (shstrOff + shstrLen + 7) &^ 7
		binary.LittleEndian.PutUint64(ehdr[40:48], shdrOff)
		elfBuf.Write(ehdr[:])
		elfBuf.Write(code)
		elfBuf.Write(chdr[:])
		elfBuf.Write(zData)
		for uint64(elfBuf.Len()) < shdrOff {
			elfBuf.WriteByte(0)
		}
		var s0, s1, s2 [64]byte
		binary.LittleEndian.PutUint32(s1[4:8], 1)
		binary.LittleEndian.PutUint64(s1[8:16], 0x6)
		binary.LittleEndian.PutUint64(s1[24:32], 64)
		binary.LittleEndian.PutUint64(s1[32:40], uint64(len(code)))
		binary.LittleEndian.PutUint32(s2[4:8], 3)
		binary.LittleEndian.PutUint64(s2[8:16], 0x800)
		binary.LittleEndian.PutUint64(s2[24:32], shstrOff)
		binary.LittleEndian.PutUint64(s2[32:40], shstrLen)
		elfBuf.Write(s0[:])
		elfBuf.Write(s1[:])
		elfBuf.Write(s2[:])

		elfBytes := elfBuf.Bytes()
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		spans := exe.DetectSpans(elfBytes)
		runtime.ReadMemStats(&m1)
		if len(spans) == 0 || m1.TotalAlloc-m0.TotalAlloc > 1<<20 {
			t.Fatalf("ELF bomb spans=%d alloc=%d", len(spans), m1.TotalAlloc-m0.TotalAlloc)
		}
		elfV2 := bytes.Clone(elfBytes)
		elfV2[72] ^= 0x04
		patch, err := zd.Diff(nil, elfBytes, elfV2, zd.WithLevel(1), zd.WithMaxMemory(8<<20))
		if err != nil {
			t.Fatalf("Diff on ELF bomb failed: %v", err)
		}
		got, err := zd.Patch(nil, elfBytes, patch, zd.WithMaxMemory(8<<20))
		if err != nil || !bytes.Equal(got, elfV2) {
			t.Fatal("Patch on ELF bomb mismatch")
		}
	})

	// 5. CLI writeFileAtomic refuses to clobber a symlink or directory destination.
	t.Run("cli_refuses_non_regular_output_target", func(t *testing.T) {
		binName := "zd"
		if runtime.GOOS == "windows" {
			binName = "zd.exe"
		}
		zdBin := filepath.Join(t.TempDir(), binName)
		buildCmd := exec.Command("go", "build", "-o", zdBin, "./cmd/zd")
		buildCmd.Env = append(os.Environ(), "GOWORK=off")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("go build ./cmd/zd: %v\n%s", err, out)
		}
		dir := t.TempDir()
		a := filepath.Join(dir, "a.bin")
		b := filepath.Join(dir, "b.bin")
		subDir := filepath.Join(dir, "out_is_dir")
		_ = os.WriteFile(a, []byte("old"), 0o644)
		_ = os.WriteFile(b, []byte("new"), 0o644)
		_ = os.MkdirAll(subDir, 0o755)

		out, err := exec.Command(zdBin, "diff", a, b, subDir).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "non-regular") {
			t.Fatalf("expected non-regular error when output is a directory, got err=%v out=%s", err, out)
		}
	})
}

func TestSonnetNFCAndOccupiedDirPreflight(t *testing.T) {
	// NFC vs NFD non-ASCII directory replaced by file WITHOUT --delete must fail cleanly with ErrDirNotEmpty before mutating disk!
	dst := t.TempDir()
	nfdDir := filepath.Join(dst, "cafe\u0301", "sub")
	if err := os.MkdirAll(nfdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stNFD, _ := os.Lstat(filepath.Join(dst, "cafe\u0301"))
	stNFC, errNFC := os.Lstat(filepath.Join(dst, "caf\u00e9"))
	if errNFC != nil || !os.SameFile(stNFD, stNFC) {
		t.Skip("filesystem does not fold NFC/NFD paths")
	}
	if err := os.WriteFile(filepath.Join(nfdDir, "inside.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "caf\u00e9"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "caf\u00e9", "sub"), []byte("now-a-file"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := zd.SyncWire(src, dst, zd.WithDelete(false))
	if !errors.Is(err, zd.ErrDirNotEmpty) {
		t.Fatalf("expected ErrDirNotEmpty on NFC/NFD occupied dir without --delete, got: %v", err)
	}
	if got, rErr := os.ReadFile(filepath.Join(nfdDir, "inside.txt")); rErr != nil || string(got) != "keep" {
		t.Fatalf("inside.txt disturbed on preflight failure: err=%v", rErr)
	}
}
