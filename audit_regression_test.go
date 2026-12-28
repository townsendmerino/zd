package zd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAudit1SignWrapAnd32BitSafety(t *testing.T) {
	// 1. WithMaxMemory(math.MaxInt64) must not overflow maxMemory*2 to negative.
	oldB := []byte("alpha beta gamma delta 1234567890")
	newB := []byte("alpha beta CHANGED delta 1234567890")
	p, err := Diff(nil, oldB, newB, WithMaxMemory(math.MaxInt64))
	if err != nil {
		t.Fatalf("Diff with MaxInt64 failed: %v", err)
	}
	got, err := Patch(nil, oldB, p, WithMaxMemory(math.MaxInt64))
	if err != nil || !bytes.Equal(got, newB) {
		t.Fatalf("Patch with MaxInt64 failed: %v", err)
	}

	// 2. Crafted Patch with newLenU = 1<<63 | 16 (sign-wraps int64 negative) must reject cleanly without panic.
	var badPatch []byte
	badPatch = append(badPatch, patchMagic...)
	badPatch = append(badPatch, 0)
	badPatch = putUvar(badPatch, uint64(len(oldB)))
	badPatch = putUvar(badPatch, (uint64(1)<<63)|16)
	var crcs [8]byte
	binary.LittleEndian.PutUint32(crcs[0:4], crc32c(oldB))
	badPatch = append(badPatch, crcs[:]...)
	if _, err := Patch(nil, oldB, badPatch); !errors.Is(err, ErrLimitExceeded) && !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrLimitExceeded/ErrCorrupt on sign-wrap newLenU, got %v", err)
	}

	// 3. Crafted PatchDir with cL = 1<<63 (sign-wraps negative) must reject cleanly without panic.
	var badDirPatch []byte
	badDirPatch = append(badDirPatch, dirPatchMagic...)
	for range 6 {
		badDirPatch = putUvar(badDirPatch, 0)
		badDirPatch = putUvar(badDirPatch, uint64(1)<<63)
	}
	tmp := t.TempDir()
	if err := PatchDir(tmp, tmp, badDirPatch); !errors.Is(err, ErrCorrupt) && !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrCorrupt/ErrLimitExceeded on sign-wrap PatchDir, got %v", err)
	}
}

func TestAudit2SeekDeltaInt64Overflow(t *testing.T) {
	// Craft a valid Patch control frame whose seekDelta = math.MaxInt64 - 2 with oldCur > 4, addLen = 10
	// so int64(oldCur) + seekDelta + int64(addLen) would wrap negative without subtraction check.
	oldB := bytes.Repeat([]byte("ABCDEFGH"), 16) // 128 bytes
	var ctrl []byte
	// Step 1: valid addLen = 8 at oldPos = 8 (oldCur becomes 16)
	ctrl = putUvar(ctrl, 8)
	ctrl = putUvar(ctrl, 0)
	ctrl = putUvar(ctrl, 0)
	ctrl = putUvar(ctrl, zigZagEncode(8))
	// Step 2: addLen = 8, seekDelta = math.MaxInt64 - 20 -> oldCur(16) + seekDelta = MaxInt64 - 4 (>0), + 8 wraps negative!
	ctrl = putUvar(ctrl, 8)
	ctrl = putUvar(ctrl, 0)
	ctrl = putUvar(ctrl, 0)
	ctrl = putUvar(ctrl, zigZagEncode(math.MaxInt64-20))

	if _, ok := applySingleWindowDelta(oldB, 16, ctrl, nil, nil, nil); ok {
		t.Fatalf("applySingleWindowDelta accepted overflowing seekDelta")
	}

	// Same check through full Patch() entrypoint.
	compCtrl := compressStream(ctrl, LevelFast, false, false, 1)
	compEmpty := compressStream(nil, LevelFast, false, false, 1)

	var pkt []byte
	pkt = append(pkt, patchMagic...)
	pkt = append(pkt, 0)
	pkt = putUvar(pkt, uint64(len(oldB)))
	pkt = putUvar(pkt, 16)
	var crcs [8]byte
	binary.LittleEndian.PutUint32(crcs[0:4], crc32c(oldB))
	pkt = append(pkt, crcs[:]...)
	pkt = putUvar(pkt, 1)     // nWins = 1
	pkt = putUvar(pkt, 1<<20) // winSize
	pkt = putUvar(pkt, uint64(len(ctrl)))
	pkt = putUvar(pkt, 0)
	pkt = putUvar(pkt, 0)
	pkt = putUvar(pkt, 0)
	pkt = putUvar(pkt, 0)
	pkt = putUvar(pkt, uint64(len(compCtrl)))
	pkt = putUvar(pkt, uint64(len(compEmpty)))
	pkt = putUvar(pkt, uint64(len(compEmpty)))
	pkt = putUvar(pkt, uint64(len(compEmpty)))
	pkt = putUvar(pkt, uint64(len(compEmpty)))
	pkt = append(pkt, compCtrl...)
	for range 4 {
		pkt = append(pkt, compEmpty...)
	}
	if _, err := Patch(nil, oldB, pkt); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt on overflowing seekDelta in Patch, got %v", err)
	}
}

func TestAudit3MetadataAndLZPBombs(t *testing.T) {
	// 1. nChunksU = 1<<20 metadata bomb on a 10-byte buffer must fail immediately without allocating 125 MiB.
	var bomb []byte
	bomb = putUvar(bomb, 1<<20)
	bomb = append(bomb, 1, 0, 'A')
	if _, _, err := decompressStream(bomb, 0, 1, 2<<20, 4); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt on chunkSlice bomb, got %v", err)
	}

	// 2. subFlagLZP with lzpU = (1<<24)-1 on a 4-byte raw sub-chunk must be rejected before BWT allocation.
	var lzpBomb []byte
	lzpBomb = putUvar(lzpBomb, 1) // 1 sub-chunk
	lzpBomb = putUvar(lzpBomb, 4) // rLen = 4
	lzpBomb = append(lzpBomb, subCodecBWT|subFlagLZP)
	lzpBomb = putUvar(lzpBomb, 24)         // cLen = 24
	lzpBomb = putUvar(lzpBomb, (1<<24)-10) // malicious lzpU >> rLen!
	lzpBomb = append(lzpBomb, make([]byte, 24)...)
	if _, _, err := decompressStream(lzpBomb, 0, 4, 2<<20, 4); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt on LZP amplification bomb, got %v", err)
	}
}

func TestAudit4HTTP200FallbackPresignedURLAndDowngrade(t *testing.T) {
	base := bytes.Repeat([]byte("chunk-alpha-1234567890-"), 4000) // ~92 KB
	updated := append([]byte(nil), base...)
	// Mutate 4 separate spots so multiple missing Range intervals exist!
	for _, off := range []int{1000, 25000, 55000, 80000} {
		copy(updated[off:], []byte("MUTATED_SPOT_XYZ"))
	}

	idxBytes, err := BuildHTTPFileIndex(updated)
	if err != nil {
		t.Fatal(err)
	}

	// Server that requires presigned query ?token=ok AND ignores Range (always returns 200 OK full body!).
	var fullHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != "secret123" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if strings.HasSuffix(r.URL.Path, HTTPFileIdxExt) {
			_, _ = w.Write(idxBytes)
			return
		}
		fullHits.Add(1)
		w.WriteHeader(http.StatusOK) // Deliberately ignore Range header!
		_, _ = w.Write(updated)
	}))
	defer srv.Close()

	tmp := t.TempDir()
	localFile := filepath.Join(tmp, "exec.bin")
	if err := os.WriteFile(localFile, base, 0o755); err != nil {
		t.Fatal(err)
	}

	st, err := SyncHTTPFile(srv.URL+"/app.bin?token=secret123", localFile, WithWorkers(8))
	if err != nil {
		t.Fatalf("SyncHTTPFile 200-fallback + presigned query failed: %v", err)
	}
	got, err := os.ReadFile(localFile)
	if err != nil || !bytes.Equal(got, updated) {
		t.Fatalf("200-fallback content mismatch")
	}
	if st.RangeRequests != 1 {
		t.Fatalf("expected RangeRequests=1 on 200 fallback, got %+v", st)
	}
	// Verify executable 0o755 permission was preserved on POSIX platforms!
	if runtime.GOOS != "windows" {
		info, err := os.Stat(localFile)
		if err != nil || (info.Mode().Perm()&0o111) == 0 {
			t.Fatalf("expected 0o755 executable bit preserved, got %v", info.Mode())
		}
	}

	// Server returning 206 Partial Content WITHOUT Content-Range header must be rejected!
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, HTTPFileIdxExt) {
			_, _ = w.Write(idxBytes)
			return
		}
		w.WriteHeader(http.StatusPartialContent) // Missing Content-Range!
		_, _ = w.Write(updated[:100])
	}))
	defer badSrv.Close()
	_ = os.WriteFile(localFile, base, 0o755)
	if _, err := SyncHTTPFile(badSrv.URL+"/app.bin", localFile); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt on missing Content-Range 206, got %v", err)
	}
}

func TestAudit6SSHEarlyErrorNoDeadlockAndIPv6UTF8(t *testing.T) {
	// 1. IPv6 endpoint parsing + UTF-8 splitCommandArgs + control-char shellQuotePOSIX guards.
	ep, err := ParseEndpoint("deploy@[2001:db8::1]:/srv/app")
	if err != nil || ep.Kind != EndpointSSH || ep.Host != "deploy@2001:db8::1" || ep.Path != "/srv/app" {
		t.Fatalf("IPv6 SSH endpoint parse failed: %+v err=%v", ep, err)
	}
	if _, err := shellQuotePOSIX("/bad/\nnewline"); err == nil {
		t.Fatalf("expected newline rejection in shellQuotePOSIX")
	}
	parts, err := splitCommandArgs(`ssh -i "/chlüssel/id_ed25519"`)
	if err != nil || len(parts) != 3 || parts[2] != "/chlüssel/id_ed25519" {
		t.Fatalf("UTF-8 splitCommandArgs corrupted path: %+v err=%v", parts, err)
	}

	// 2. Remote child writing 512 KiB of garbage to stdout + 256 KiB to stderr must NOT deadlock cmd.Wait()!
	tmp := t.TempDir()
	noisyRsh := filepath.Join(tmp, "noisy_rsh.sh")
	// Emits invalid frame header (huge size -> immediate ErrLimitExceeded on client) followed by 512 KiB stdout & 256 KiB stderr!
	script := "#!/bin/sh\ndd if=/dev/zero bs=1024 count=256 >&2 2>/dev/null\nperl -e 'print \"\\xff\\xff\\xff\\x7f\\xff\\xff\\xff\\x7f\"; print \"A\" x 524288;'\n"
	if err := os.WriteFile(noisyRsh, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := SyncSSH("host:/remote", tmp, WithRemoteShell(noisyRsh), WithMaxMemory(1<<20))
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("expected error from noisy invalid remote stream")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("SyncSSH deadlocked on early error while remote wrote >64 KiB to stdout/stderr!")
	}
}

func TestAudit7And8PathValidatorSymlinkAndReadOnlyDirs(t *testing.T) {
	// 1. Path validator rejects unsorted, duplicate, and file/dir prefix collisions.
	v := newPathOrderValidator(4)
	if !v.Add("a/b", false) {
		t.Fatal("valid path rejected")
	}
	if v.Add("a/b", false) {
		t.Fatal("duplicate path accepted")
	}
	if v.Add("a/b/c", false) {
		t.Fatal("child under regular file ancestor accepted")
	}
	if v.Add("a/a", false) {
		t.Fatal("out-of-order path accepted")
	}

	// 2. Intra-root symlink in destination + 0o555 read-only directory + file<->dir transition with --delete!
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	dstDir := filepath.Join(tmp, "dst")
	for _, d := range []string{srcDir, dstDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// In dstDir, create victim.txt AND an intra-root symlink link.txt -> victim.txt,
	// plus a regular file "was_file" that becomes a directory "was_file/child.txt" in srcDir!
	victimPath := filepath.Join(dstDir, "victim.txt")
	if err := os.WriteFile(victimPath, []byte("DO_NOT_CLOBBER"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("victim.txt", filepath.Join(dstDir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dstDir, "was_file"), []byte("old file"), 0o444); err != nil {
		t.Fatal(err)
	}

	// In srcDir, link.txt is a regular file, victim.txt is kept as "DO_NOT_CLOBBER", and ro_dir is 0o555!
	if err := os.WriteFile(filepath.Join(srcDir, "victim.txt"), []byte("DO_NOT_CLOBBER"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "link.txt"), []byte("REPLACED_SYMLINK_SAFELY"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "was_file"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "was_file/child.txt"), []byte("now inside dir"), 0o644); err != nil {
		t.Fatal(err)
	}
	roSrc := filepath.Join(srcDir, "ro_dir")
	if err := os.MkdirAll(roSrc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(roSrc, "locked.txt"), []byte("inside 0555 dir"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roSrc, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(roSrc, 0o755)
	defer os.Chmod(filepath.Join(dstDir, "ro_dir"), 0o755)

	if _, err := SyncWire(srcDir, dstDir, WithDelete(true), WithWorkers(4)); err != nil {
		t.Fatalf("SyncWire with symlink + 0555 dir + type transition failed: %v", err)
	}

	// Verify victim.txt was NOT clobbered via intra-root symlink following, and link.txt is now a real regular file!
	vData, err := os.ReadFile(victimPath)
	if err != nil || string(vData) != "DO_NOT_CLOBBER" {
		t.Fatalf("intra-root symlink clobbered victim.txt: %q err=%v", string(vData), err)
	}
	lst, err := os.Lstat(filepath.Join(dstDir, "link.txt"))
	if err != nil || !lst.Mode().IsRegular() {
		t.Fatalf("expected link.txt to become regular file, got %v", lst.Mode())
	}
	assertTreesEqual(t, srcDir, dstDir)
}

func TestCarbonReviewRegressions(t *testing.T) {
	// C1: Patch(old[:0], old, patch) & Diff(old[:0], old, new) slice-aliasing safety under -race (multi-window, non-EXE).
	oldMulti := bytes.Repeat([]byte("0123456789abcdef_non_exe_window_payload\n"), 70000) // ~2.8 MiB (> 1 MiB fast window -> 3 windows)
	newMulti := append([]byte("LEADING_INSERT_SHIFTING_OFFSETS\n"), oldMulti...)
	copy(newMulti[1500000:], []byte("MID_WINDOW_MUTATION_XYZ"))

	patchMulti, err := Diff(nil, oldMulti, newMulti, WithLevel(LevelFast), WithWorkers(4))
	if err != nil {
		t.Fatalf("Diff multi-window: %v", err)
	}
	oldCopy := bytes.Clone(oldMulti)
	gotAlias, err := Patch(oldCopy[:0], oldCopy, patchMulti, WithWorkers(4))
	if err != nil || !bytes.Equal(gotAlias, newMulti) {
		t.Fatalf("C1 Patch(old[:0], old, patch) failed: err=%v equal=%v", err, bytes.Equal(gotAlias, newMulti))
	}
	if !bytes.Equal(oldCopy, oldMulti) {
		t.Fatalf("C1 Patch mutated caller's old buffer in-place")
	}
	// Short tail-alignment regression discovered by FuzzDiffPatch ("hello world" -> "00000 wor").
	pTail, err := Diff(nil, []byte("hello world"), []byte("00000 wor"), WithLevel(LevelDefault))
	if err != nil {
		t.Fatal(err)
	}
	gotTail, err := Patch(nil, []byte("hello world"), pTail)
	if err != nil || string(gotTail) != "00000 wor" {
		t.Fatalf("short tail alignment round-trip failed: got %q err=%v", string(gotTail), err)
	}
	// Empty identical Patch(nil, nil, patch) returns non-nil []byte{} matching pFlagEmptyNew.
	pEmptyIdent, err := Diff(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	gotEmptyIdent, err := Patch(nil, nil, pEmptyIdent)
	if err != nil || gotEmptyIdent == nil || len(gotEmptyIdent) != 0 {
		t.Fatalf("expected non-nil empty slice on identical empty patch, got nil=%v len=%d err=%v", gotEmptyIdent == nil, len(gotEmptyIdent), err)
	}

	// C2: PatchDir base-tree digest, unchanged file CRC, cloned file CRC, and ModTime preservation.
	tmp := t.TempDir()
	v1 := filepath.Join(tmp, "c2_v1")
	v2 := filepath.Join(tmp, "c2_v2")
	for _, d := range []string{v1, v2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	unchangedContent := []byte("unchanged file content verified by CRC-32C")
	clonedContent := []byte("cloned content moved to new path in v2!!")
	if err := os.WriteFile(filepath.Join(v1, "same.txt"), unchangedContent, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v1, "orig.txt"), clonedContent, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v2, "same.txt"), unchangedContent, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v2, "moved.txt"), clonedContent, 0o644); err != nil {
		t.Fatal(err)
	}
	tNew := time.Unix(1700000500, 0).UTC()
	if err := os.Chtimes(filepath.Join(v2, "same.txt"), tNew, tNew); err != nil {
		t.Fatal(err)
	}

	bundle, err := DiffDir(v1, v2)
	if err != nil {
		t.Fatalf("C2 DiffDir: %v", err)
	}
	outClean := filepath.Join(tmp, "c2_out_clean")
	if err := PatchDir(v1, outClean, bundle); err != nil {
		t.Fatalf("C2 PatchDir clean: %v", err)
	}
	stSame, err := os.Stat(filepath.Join(outClean, "same.txt"))
	if err != nil || stSame.ModTime().UTC().Unix() != tNew.Unix() {
		t.Fatalf("C2 ModTime update dropped: got %v, want %v", stSame.ModTime().UTC().Unix(), tNew.Unix())
	}

	// Mutate same-sized byte in v1/orig.txt (cloned donor) -> must fail with ErrBaseMismatch!
	v1CorruptClone := filepath.Join(tmp, "c2_v1_bad_clone")
	_ = os.MkdirAll(v1CorruptClone, 0o755)
	_ = os.WriteFile(filepath.Join(v1CorruptClone, "same.txt"), unchangedContent, 0o644)
	badClone := bytes.Clone(clonedContent)
	badClone[0] ^= 0xFF
	_ = os.WriteFile(filepath.Join(v1CorruptClone, "orig.txt"), badClone, 0o644)
	if err := PatchDir(v1CorruptClone, filepath.Join(tmp, "c2_out_bad1"), bundle); !errors.Is(err, ErrBaseMismatch) {
		t.Fatalf("C2 expected ErrBaseMismatch on corrupted clone base file, got %v", err)
	}

	// Re-bundle with matching ModTime so same.txt uses dEntrySameIdx, then corrupt same.txt in-place!
	_ = os.Chtimes(filepath.Join(v1, "same.txt"), tNew, tNew)
	bundleSameIdx, err := DiffDir(v1, v2)
	if err != nil {
		t.Fatal(err)
	}
	v1InPlaceBad := filepath.Join(tmp, "c2_v1_inplace_bad")
	_ = os.MkdirAll(v1InPlaceBad, 0o755)
	badSame := bytes.Clone(unchangedContent)
	badSame[5] ^= 0xFF
	_ = os.WriteFile(filepath.Join(v1InPlaceBad, "same.txt"), badSame, 0o644)
	_ = os.Chtimes(filepath.Join(v1InPlaceBad, "same.txt"), tNew, tNew)
	_ = os.WriteFile(filepath.Join(v1InPlaceBad, "orig.txt"), clonedContent, 0o644)
	if err := PatchDir(v1InPlaceBad, v1InPlaceBad, bundleSameIdx); !errors.Is(err, ErrBaseMismatch) {
		t.Fatalf("C2 expected ErrBaseMismatch on in-place corrupted dEntrySameIdx file, got %v", err)
	}

	// H1: SyncHTTPFile must create a 0-byte remote file when localPath does not exist, and replace a local symlink!
	emptyIdx, err := BuildHTTPFileIndex(nil)
	if err != nil {
		t.Fatal(err)
	}
	emptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, HTTPFileIdxExt) {
			_, _ = w.Write(emptyIdx)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer emptySrv.Close()

	missingZeroPath := filepath.Join(tmp, "new_zero.bin")
	stZero, err := SyncHTTPFile(emptySrv.URL+"/zero.bin", missingZeroPath)
	if err != nil {
		t.Fatalf("H1 0-byte SyncHTTPFile failed: %v", err)
	}
	zInfo, err := os.Lstat(missingZeroPath)
	if err != nil || !zInfo.Mode().IsRegular() || zInfo.Size() != 0 || stZero.FilesDownloaded != 1 {
		t.Fatalf("H1 expected 0-byte regular file created on disk, err=%v stats=%+v", err, stZero)
	}

	// H3 & M5: joinBaseURLPath with %20 + 200 OK fallback racing slow 206 workers must succeed cleanly!
	uJoined, err := joinBaseURLPath("https://cdn.example.com/my%20bucket/", "dir a/file b.bin")
	if err != nil || uJoined != "https://cdn.example.com/my%20bucket/dir%20a/file%20b.bin" {
		t.Fatalf("M5 joinBaseURLPath failed: got %q err=%v", uJoined, err)
	}

	raceBase := make([]byte, 128<<10)
	for i := range raceBase {
		raceBase[i] = byte((i*131 + (i>>5)*17) ^ (i >> 9))
	}
	raceNew := bytes.Clone(raceBase)
	for _, off := range []int{2000, 36000, 72000, 110000} {
		copy(raceNew[off:], []byte("CHANGED_SEGMENT!"))
	}
	raceIdx, err := BuildHTTPFileIndex(raceNew)
	if err != nil {
		t.Fatal(err)
	}
	var reqSeq atomic.Int32
	raceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, HTTPFileIdxExt) {
			_, _ = w.Write(raceIdx)
			return
		}
		n := reqSeq.Add(1)
		if n == 1 {
			// Slow partial 206 stream with valid Content-Range that blocks until worker 2 claims 200 OK and cancels rangeCtx!
			cr := strings.Replace(r.Header.Get("Range"), "bytes=", "bytes ", 1) + "/*"
			w.Header().Set("Content-Range", cr)
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(raceNew[:10])
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raceNew)
	}))
	defer raceSrv.Close()

	raceLocal := filepath.Join(tmp, "race_http.bin")
	_ = os.WriteFile(raceLocal, raceBase, 0o644)
	if _, err := SyncHTTPFile(raceSrv.URL+"/race.bin", raceLocal, WithWorkers(4)); err != nil {
		t.Fatalf("H3 200-OK vs slow-206 fallback race failed: %v", err)
	}
	gotRace, _ := os.ReadFile(raceLocal)
	if !bytes.Equal(gotRace, raceNew) {
		t.Fatalf("H3 content mismatch")
	}

	// H2: WithContext cancellation honored at entry of Patch, Diff, BuildHTTPFileIndex, and SyncWire.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Diff(nil, oldMulti[:64], newMulti[:64], WithContext(ctx)); !errors.Is(err, context.Canceled) {
		t.Fatalf("Diff cancelled ctx: got %v", err)
	}
	if _, err := Patch(nil, oldMulti, patchMulti, WithContext(ctx)); !errors.Is(err, context.Canceled) {
		t.Fatalf("Patch cancelled ctx: got %v", err)
	}
	if _, err := BuildHTTPFileIndex(oldMulti[:64], WithContext(ctx)); !errors.Is(err, context.Canceled) {
		t.Fatalf("BuildHTTPFileIndex cancelled ctx: got %v", err)
	}
	if _, err := SyncWire(v2, outClean, WithContext(ctx)); !errors.Is(err, context.Canceled) {
		t.Fatalf("SyncWire cancelled ctx: got %v", err)
	}

	// M1 & L5: Control/colon path rejection, case-collision guard on case-insensitive roots, and @host SSH guard.
	for _, badRel := range []string{"bad\nname", "bad\x1besc", "win:ads", "C:rel"} {
		if validateRelPath(badRel) {
			t.Fatalf("M1 expected validateRelPath(%q) == false", badRel)
		}
	}
	for _, badSSH := range []string{"user@:/srv", "@host:/srv", "user@-oProxy:/srv", "a@b@c:/srv"} {
		if ep, err := ParseEndpoint(badSSH); err == nil && ep.Kind == EndpointSSH {
			t.Fatalf("L5 expected SSH rejection for %q, got %+v", badSSH, ep)
		}
	}

	pv := newPathOrderValidator(4)
	if !pv.Add("App.txt", false) || !pv.Add("app.txt", false) {
		t.Fatalf("expected case-distinct sorted paths to parse in validator")
	}
	if !pv.hasCaseCollision {
		t.Fatalf("M1 expected hasCaseCollision == true for App.txt vs app.txt")
	}
	ciRoot, err := os.OpenRoot(tmp)
	if err != nil {
		t.Fatal(err)
	}
	isCI, err := isRootCaseInsensitive(ciRoot)
	if err != nil {
		_ = ciRoot.Close()
		t.Fatal(err)
	}
	chkErr := pv.CheckRoot(ciRoot)
	_ = ciRoot.Close()
	if isCI && !errors.Is(chkErr, ErrCorrupt) {
		t.Fatalf("M1 expected ErrCorrupt on case-insensitive filesystem, got %v", chkErr)
	}

	// M2: Direct RunReceiver + RunSender populates sender WireStats.RxBytes / TxBytes / TotalWireBytes.
	p1R, p1W := io.Pipe()
	p2R, p2W := io.Pipe()
	directDst := filepath.Join(tmp, "m2_dst")
	var directStats WireStats
	recvDone := make(chan error, 1)
	go func() {
		err := RunReceiver(directDst, p2R, p1W)
		_ = p1W.Close()
		recvDone <- err
	}()
	if err := RunSender(v2, p1R, p2W, &directStats); err != nil {
		t.Fatalf("M2 RunSender: %v", err)
	}
	_ = p2W.Close()
	if err := <-recvDone; err != nil {
		t.Fatalf("M2 RunReceiver: %v", err)
	}
	if directStats.RxBytes <= 0 || directStats.TxBytes <= 0 || directStats.TotalWireBytes != directStats.RxBytes+directStats.TxBytes {
		t.Fatalf("M2 expected non-zero RxBytes/TxBytes in standalone RunSender, got %+v", directStats)
	}

	// C3: CLI trailing flags (`zd http-index <dir> -q`) must NOT create a file named "-q"!
	zdBin := filepath.Join(tmp, "zd_cli_test")
	if runtime.GOOS == "windows" {
		zdBin += ".exe"
	}
	bCmd := exec.Command("go", "build", "-o", zdBin, "./cmd/zd")
	bCmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := bCmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/zd: %v\n%s", err, string(out))
	}
	c3Work := filepath.Join(tmp, "c3_work")
	_ = os.MkdirAll(c3Work, 0o755)
	idxCmd := exec.Command(zdBin, "http-index", v2, "-q")
	idxCmd.Dir = c3Work
	if out, err := idxCmd.CombinedOutput(); err != nil {
		t.Fatalf("C3 zd http-index <dir> -q failed: %v\n%s", err, string(out))
	}
	if _, err := os.Stat(filepath.Join(c3Work, "-q")); err == nil {
		t.Fatalf("C3 zd http-index <dir> -q created a literal '-q' file!")
	}
	if _, err := os.Stat(filepath.Join(v2, HTTPManifestName)); err != nil {
		t.Fatalf("C3 expected %s to be written: %v", HTTPManifestName, err)
	}
	_ = os.Remove(filepath.Join(v2, HTTPManifestName))
}

func FuzzPatchMalformed(f *testing.F) {
	oldB := []byte("base binary payload 0123456789abcdefghijklmnopqrstuvwxyz")
	newB := []byte("base binary payload CHANGED abcdefghijklmnopqrstuvwxyz!!")
	validPatch, err := Diff(nil, oldB, newB)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(validPatch)
	f.Add([]byte(patchMagic + "\x00\x05\x05abcdefgh"))
	f.Add([]byte(dirPatchMagic + "\x00\x00\x00\x00"))
	f.Add([]byte("corrupt-header"))

	baseDir := f.TempDir()
	_ = os.WriteFile(filepath.Join(baseDir, "a.txt"), oldB, 0o644)

	f.Fuzz(func(t *testing.T, untrusted []byte) {
		_, _ = Patch(nil, oldB, untrusted, WithMaxMemory(4<<20), WithWorkers(2))
		outDir := t.TempDir()
		_ = PatchDir(baseDir, outDir, untrusted, WithMaxMemory(4<<20), WithWorkers(2))
	})
}

func TestAnthropicAuditRegressions(t *testing.T) {
	writeTestFile := func(p string, b []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// 1. CRITICAL-1: Case-only rename & Unicode NFD->NFC rename + --delete must never delete synced files.
	for _, tr := range []string{"wire", "http"} {
		for _, pair := range [][2]string{
			{"Readme.txt", "README.txt"},
			{"Src/a.go", "src/a.go"},
			{"cafe\u0301.txt", "caf\u00e9.txt"},
		} {
			s, d := t.TempDir(), t.TempDir()
			wantBody := []byte("precious contents, more than nothing")
			writeTestFile(filepath.Join(d, pair[0]), wantBody)
			writeTestFile(filepath.Join(s, pair[1]), wantBody)
			var err error
			if tr == "wire" {
				_, err = SyncWire(s, d, WithDelete(true))
			} else {
				idx, e := BuildHTTPDirIndex(s)
				if e != nil {
					t.Fatal(e)
				}
				writeTestFile(filepath.Join(s, HTTPManifestName), idx)
				srv := httptest.NewServer(http.FileServer(http.Dir(s)))
				_, err = SyncHTTPDir(srv.URL, d, WithDelete(true))
				srv.Close()
			}
			if err != nil {
				t.Fatalf("%s case/NFC rename %q -> %q failed: %v", tr, pair[0], pair[1], err)
			}
			got, rErr := os.ReadFile(filepath.Join(d, filepath.FromSlash(pair[1])))
			if rErr != nil || !bytes.Equal(got, wantBody) {
				t.Fatalf("%s case/NFC rename %q -> %q lost file! rErr=%v got=%q", tr, pair[0], pair[1], rErr, got)
			}
		}
	}

	// Also verify case rename WITHOUT --delete canonicalizes on-disk spelling instead of keeping stale spelling.
	{
		s, d := t.TempDir(), t.TempDir()
		writeTestFile(filepath.Join(d, "Readme"), []byte("old"))
		writeTestFile(filepath.Join(s, "README"), []byte("new!"))
		if _, err := SyncWire(s, d); err != nil {
			t.Fatalf("case rename without delete failed: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(d, "README"))
		if err != nil || string(got) != "new!" {
			t.Fatalf("case rename without delete mismatch: err=%v got=%q", err, got)
		}
	}

	// 2. MEDIUM-10: Intra-manifest case & Unicode normalization aliases on normalizing/CI filesystems must reject with ErrCorrupt.
	{
		probe := t.TempDir()
		writeTestFile(filepath.Join(probe, "CaseProbe"), []byte("1"))
		_, ciErr := os.Stat(filepath.Join(probe, "caseprobe"))
		isCI := ciErr == nil

		writeTestFile(filepath.Join(probe, "e\u0301.probe"), []byte("1"))
		_, nfcErr := os.Stat(filepath.Join(probe, "\u00e9.probe"))
		isNorm := nfcErr == nil

		buildTwoEmptyRecv := func(p1, p2 string) error {
			if p1 > p2 {
				p1, p2 = p2, p1
			}
			var r []byte
			r = putUvar(r, 2)
			for _, p := range []string{p1, p2} {
				r = append(r, wOpEmpty)
				r = putUvar(r, uint64(len(p)))
				r = append(r, p...)
				r = putUvar(r, 0o644)
				r = append(r, 0)
			}
			var in bytes.Buffer
			_ = writeFrame(nil, &in, []byte{0}, 2, false, false, 1)
			_ = writeFrame(nil, &in, r, 2, false, false, 1)
			_ = writeFrame(nil, &in, nil, 2, false, false, 1)
			_ = writeFrame(nil, &in, nil, 2, false, false, 1)
			return RunReceiver(t.TempDir(), &in, io.Discard)
		}
		if isCI {
			if err := buildTwoEmptyRecv("K", "k"); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("expected ErrCorrupt on intra-manifest case collision K/k, got %v", err)
			}
		}
		if isNorm {
			if err := buildTwoEmptyRecv("e\u0301.txt", "\u00e9.txt"); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("expected ErrCorrupt on intra-manifest NFD/NFC collision, got %v", err)
			}
		}
	}

	// 3. HIGH-2 (Opus): 50,000 tiny 1-byte stored sub-chunks must be rejected immediately without O(N^2) sort hang.
	{
		const n = 50000
		var st []byte
		st = putUvar(st, n)
		for range n {
			st = append(st, 1, 0, 'a')
		}
		var p []byte
		p = append(p, patchMagic...)
		p = append(p, 0)
		p = putUvar(p, 0)
		p = putUvar(p, n)
		p = append(p, make([]byte, 8)...)
		p = putUvar(p, 1)
		p = putUvar(p, n)
		for _, v := range []int{0, 0, 0, 0, n, 1, 1, 1, 1, len(st)} {
			p = putUvar(p, uint64(v))
		}
		p = append(p, 0, 0, 0, 0)
		p = append(p, st...)
		t0 := time.Now()
		_, err := Patch(nil, nil, p)
		if !errors.Is(err, ErrCorrupt) || time.Since(t0) > 250*time.Millisecond {
			t.Fatalf("expected fast ErrCorrupt on tiny non-final sub-chunks, got err=%v in %v", err, time.Since(t0))
		}
	}

	// 4. HIGH-3 (Opus): Deep path bomb & cumulative ZDS1 recipe pieces bomb must fail fast within budget.
	{
		deepPath := "A00001" + strings.Repeat("/a", 200)
		if validateRelPath(deepPath) {
			t.Fatalf("expected >128-component path to be rejected by validateRelPath")
		}

		const tasks, np = 15, 1 << 18
		var r []byte
		r = putUvar(r, tasks)
		for i := range tasks {
			r = append(r, wOpRecipe, 2, 'a', byte('a'+i))
			r = putUvar(r, 0o644)
			r = append(r, 0)
			r = putUvar(r, np)
			r = append(r, 0, 0, 0, 0)
			r = putUvar(r, np)
			r = append(r, bytes.Repeat([]byte{1, 1}, np)...)
		}
		var in bytes.Buffer
		_ = writeFrame(nil, &in, []byte{0}, 2, false, false, 1)
		_ = writeFrame(nil, &in, r, 2, true, false, 4)
		_ = writeFrame(nil, &in, bytes.Repeat([]byte{'x'}, tasks*np), 2, true, false, 4)
		_ = writeFrame(nil, &in, nil, 2, false, false, 1)
		if err := RunReceiver(t.TempDir(), &in, io.Discard, WithMaxMemory(8<<20)); !errors.Is(err, ErrLimitExceeded) {
			t.Fatalf("expected ErrLimitExceeded on cumulative recipe pieces bomb, got %v", err)
		}
	}

	// 5. HIGH-5 (Opus): Oversized HTTP 200 response for 100-byte manifest entries must fail fast without 8x maxMem buffering.
	{
		s, d := t.TempDir(), t.TempDir()
		for i := range 8 {
			writeTestFile(filepath.Join(s, fmt.Sprintf("f%d", i)), bytes.Repeat([]byte{byte('0' + i)}, 100))
		}
		idx, err := BuildHTTPDirIndex(s)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, HTTPManifestName) {
				_, _ = w.Write(idx)
				return
			}
			chunk := make([]byte, 64<<10)
			for range 64 {
				if _, wErr := w.Write(chunk); wErr != nil {
					return
				}
			}
		}))
		_, err = SyncHTTPDir(srv.URL, d, WithMaxMemory(32<<20), WithWorkers(8))
		srv.Close()
		if !errors.Is(err, ErrCorrupt) {
			t.Fatalf("expected ErrCorrupt on oversized HTTP whole-file body, got %v", err)
		}
	}

	// 6. HIGH-3 (Sonnet) & MEDIUM-6/7/8/9 (Opus): Blocking weighted memory semaphore, streaming clones,
	// shared delta base cache, WithMaxOutput disk-bomb protection, and pre-prune out-of-place base verification.
	{
		s, d := t.TempDir(), t.TempDir()
		rng := rand.New(rand.NewPCG(7, 11))
		for i := range 8 {
			b := make([]byte, 2<<20)
			for k := 0; k+8 <= len(b); k += 8 {
				binary.LittleEndian.PutUint64(b[k:], rng.Uint64())
			}
			writeTestFile(filepath.Join(d, fmt.Sprintf("old%02d.bin", i)), b)
			writeTestFile(filepath.Join(s, fmt.Sprintf("new%02d.bin", i)), b)
		}
		if _, err := SyncWire(s, d, WithMaxMemory(5<<20), WithWorkers(8), WithDelete(true)); err != nil {
			t.Fatalf("expected streaming clone + blocking budget SyncWire at -j 8 to succeed, got %v", err)
		}

		// Out-of-place PatchDir with wrong base must abort BEFORE --delete prunes outDir.
		a, bDir, badBase, out := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
		mt := time.Unix(1700000000, 0)
		for _, dir := range []string{a, bDir} {
			p := filepath.Join(dir, "f")
			writeTestFile(p, []byte("AAAA-same-size"))
			_ = os.Chtimes(p, mt, mt)
		}
		pBad := filepath.Join(badBase, "f")
		writeTestFile(pBad, []byte("BBBB-same-size"))
		_ = os.Chtimes(pBad, mt, mt)
		keepPath := filepath.Join(out, "precious-user-data")
		writeTestFile(keepPath, []byte("keep-me"))
		patchBytes, err := DiffDir(a, bDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := PatchDir(badBase, out, patchBytes, WithDelete(true)); !errors.Is(err, ErrBaseMismatch) {
			t.Fatalf("expected ErrBaseMismatch on mismatched base content, got %v", err)
		}
		if gotKeep, err := os.ReadFile(keepPath); err != nil || string(gotKeep) != "keep-me" {
			t.Fatalf("out-of-place PatchDir pruned user file before verifying base! err=%v got=%q", err, gotKeep)
		}

		// WithMaxOutput cap rejects 300 x 256 KiB clone disk bomb under 2 MiB maxOutput.
		cBase, cTgt, cOut := t.TempDir(), t.TempDir(), t.TempDir()
		seedBlob := bytes.Repeat([]byte("clone-payload-1234"), 16384)
		writeTestFile(filepath.Join(cBase, "seed"), seedBlob)
		for i := range 32 {
			writeTestFile(filepath.Join(cTgt, fmt.Sprintf("copy%02d", i)), seedBlob)
		}
		cPatch, err := DiffDir(cBase, cTgt)
		if err != nil {
			t.Fatal(err)
		}
		if err := PatchDir(cBase, cOut, cPatch, WithMaxOutput(2<<20)); !errors.Is(err, ErrLimitExceeded) {
			t.Fatalf("expected ErrLimitExceeded from WithMaxOutput(2 MiB), got %v", err)
		}
	}

	// 7. HIGH-4 (Opus) & HIGH-2/5 (Sonnet): O(N) near-copy Diff, zero false ARM64 spans on random high-entropy data,
	// and parallel multi-window DiffDir on large single files.
	{
		const n = 512 << 10
		rng := rand.New(rand.NewPCG(1, 2))
		r := make([]byte, n)
		for k := 0; k+8 <= len(r); k += 8 {
			binary.LittleEndian.PutUint64(r[k:], rng.Uint64())
		}
		near := bytes.Clone(r)
		for i := 64; i < 67; i++ {
			near[i] ^= 0xff
		}
		for i := n - 100; i < n-96; i++ {
			near[i] ^= 0xff
		}
		old := append(near, r...)

		t0 := time.Now()
		p, err := Diff(nil, old, r, WithLevel(LevelDefault))
		el := time.Since(t0)
		if err != nil || el > 500*time.Millisecond {
			t.Fatalf("near-copy Diff regression: err=%v elapsed=%v", err, el)
		}
		rest, err := Patch(nil, old, p)
		if err != nil || !bytes.Equal(rest, r) {
			t.Fatalf("near-copy Patch round-trip mismatch: err=%v", err)
		}

		// High-entropy random 4 MiB buffer with 16-byte edit must NOT set pFlagOldExe or pFlagNewExe.
		randOld := make([]byte, 4<<20)
		for k := 0; k+8 <= len(randOld); k += 8 {
			binary.LittleEndian.PutUint64(randOld[k:], rng.Uint64())
		}
		randNew := bytes.Clone(randOld)
		for i := 1 << 20; i < (1<<20)+16; i++ {
			randNew[i] ^= 0x5A
		}
		randPatch, err := Diff(nil, randOld, randNew, WithLevel(LevelFast))
		if err != nil {
			t.Fatal(err)
		}
		if (randPatch[len(patchMagic)] & (pFlagOldExe | pFlagNewExe)) != 0 {
			t.Fatalf("false ARM64/x86 executable flag set on random data: flags=0x%02x len=%d", randPatch[len(patchMagic)], len(randPatch))
		}
		if len(randPatch) > 1024 {
			t.Fatalf("expected compact patch (<1 KiB) on 16-byte edit of 4 MiB random file, got %d B", len(randPatch))
		}

		// Parallel multi-window DiffDir on >4 MiB file round-trip.
		dOld, dNew, dOut := t.TempDir(), t.TempDir(), t.TempDir()
		writeTestFile(filepath.Join(dOld, "big.bin"), randOld)
		writeTestFile(filepath.Join(dNew, "big.bin"), randNew)
		dp, err := DiffDir(dOld, dNew, WithWorkers(4), WithLevel(LevelFast))
		if err != nil {
			t.Fatalf("parallel DiffDir failed: %v", err)
		}
		if err := PatchDir(dOld, dOut, dp, WithWorkers(4)); err != nil {
			t.Fatalf("PatchDir after parallel DiffDir failed: %v", err)
		}
		gotBig, err := os.ReadFile(filepath.Join(dOut, "big.bin"))
		if err != nil || !bytes.Equal(gotBig, randNew) {
			t.Fatalf("parallel DiffDir big.bin mismatch: err=%v", err)
		}
	}

	// 8. MEDIUM-11/12/13 & LOW-17 (Opus): Cross-origin Referer/token redaction, SSH trailing-output hang prevention,
	// >2 GiB uint32 span offsets, and nonexistent wOpUnchanged rejection.
	{
		var leakedReferer atomic.Value
		leakedReferer.Store("")
		evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			leakedReferer.Store(r.Referer())
			w.WriteHeader(http.StatusNotFound)
		}))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, evil.URL+"/x", http.StatusFound)
		}))
		_, err := SyncHTTPFile(srv.URL+"/f.bin?token=SUPERSECRET", filepath.Join(t.TempDir(), "f"))
		srv.Close()
		evil.Close()
		if ref := leakedReferer.Load().(string); ref != "" {
			t.Fatalf("cross-origin redirect leaked Referer %q", ref)
		}
		if err == nil || strings.Contains(err.Error(), "SUPERSECRET") {
			t.Fatalf("HTTP error leaked secret query token: %v", err)
		}

		// >2 GiB uint32 span offset accepted by decodeSpans.
		spEnc := putUvar(nil, 1)
		spEnc = append(spEnc, 1)
		spEnc = putUvar(spEnc, 3<<30)
		spEnc = putUvar(spEnc, 4096)
		if _, _, ok := decodeSpans(spEnc, 0, 8<<30); !ok {
			t.Fatal("expected decodeSpans to accept 3 GiB offset within uint32 range")
		}

		// wOpUnchanged for nonexistent destination file must fail with ErrCorrupt.
		var r []byte
		r = putUvar(r, 1)
		r = append(r, wOpUnchanged, 7)
		r = append(r, "missing"...)
		r = putUvar(r, 0o644)
		r = append(r, 0)
		var in bytes.Buffer
		_ = writeFrame(nil, &in, []byte{0}, 2, false, false, 1)
		_ = writeFrame(nil, &in, r, 2, false, false, 1)
		_ = writeFrame(nil, &in, nil, 2, false, false, 1)
		_ = writeFrame(nil, &in, nil, 2, false, false, 1)
		if err := RunReceiver(t.TempDir(), &in, io.Discard); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("expected ErrCorrupt on nonexistent wOpUnchanged target, got %v", err)
		}

		// SSH trailing-bytes hang prevention.
		if runtime.GOOS != "windows" {
			tmp := t.TempDir()
			zdBin := filepath.Join(tmp, "zd_ssh_trail")
			bCmd := exec.Command("go", "build", "-o", zdBin, "./cmd/zd")
			bCmd.Env = append(os.Environ(), "GOWORK=off")
			if out, bErr := bCmd.CombinedOutput(); bErr != nil {
				t.Fatalf("build cmd/zd: %v\n%s", bErr, string(out))
			}
			rsh := filepath.Join(tmp, "rsh_trail.sh")
			_ = os.WriteFile(rsh, []byte("#!/bin/sh\nwhile [ \"$1\" != \"--\" ]; do shift; done; shift; shift\nsh -c \"$1\"\nhead -c 2000000 /dev/zero\n"), 0o755)
			s, d := t.TempDir(), t.TempDir()
			writeTestFile(filepath.Join(s, "a.txt"), []byte("hello"))
			t0 := time.Now()
			_, sErr := SyncSSH("host:"+s, d, WithRemoteShell(rsh), WithRemoteBinary(zdBin))
			if !errors.Is(sErr, ErrCorrupt) || time.Since(t0) > 4*time.Second {
				t.Fatalf("expected fast ErrCorrupt on trailing SSH stdout bytes, got err=%v in %v", sErr, time.Since(t0))
			}
		}
	}
}

func TestMultiWindowStreamingSyncAndSelfClone(t *testing.T) {
	srcDir, dstDir := t.TempDir(), t.TempDir()
	rng := rand.New(rand.NewPCG(42, 99))

	// Build a 9 MiB high-entropy binary blob (> 3x larger than the 3 MiB WithMaxMemory budget,
	// forcing multi-window streaming batches on both sender and receiver) plus an identical
	// duplicate copy in another subdirectory (testing 0-wire-byte wOpSelfClone) and small files.
	bigBlob := make([]byte, 9<<20)
	for i := 0; i+8 <= len(bigBlob); i += 8 {
		binary.LittleEndian.PutUint64(bigBlob[i:], rng.Uint64())
	}
	for _, rel := range []string{"models/a/weights.safetensors", "worktrees/dup/weights.safetensors"} {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, bigBlob, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 24 {
		full := filepath.Join(srcDir, "pkg", fmt.Sprintf("file_%02d.go", i))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, bytes.Repeat([]byte(fmt.Sprintf("package pkg // %d\n", i)), 120), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Cold sync (18+ MiB output under 3 MiB WithMaxMemory budget): second 9 MiB file must self-clone for 0 wire bytes!
	st1, err := SyncWire(srcDir, dstDir, WithMaxMemory(3<<20), WithWorkers(4), WithDelete(true))
	if err != nil {
		t.Fatalf("cold multi-window streaming SyncWire failed: %v", err)
	}
	if st1.FilesCloned != 1 {
		t.Fatalf("expected 1 intra-transfer wOpSelfClone duplicate, got %+v", st1)
	}
	if st1.TotalWireBytes >= 10<<20 {
		t.Fatalf("expected <10 MiB wire bytes via wOpSelfClone dedup of 2x9 MiB blobs, got %d B", st1.TotalWireBytes)
	}
	for _, rel := range []string{"models/a/weights.safetensors", "worktrees/dup/weights.safetensors"} {
		got, rErr := os.ReadFile(filepath.Join(dstDir, filepath.FromSlash(rel)))
		if rErr != nil || !bytes.Equal(got, bigBlob) {
			t.Fatalf("cold sync mismatch on %s: err=%v", rel, rErr)
		}
	}

	// 2. Incremental in-place update of the 9 MiB file (mutating 32 bytes in the middle) under 3 MiB WithMaxMemory:
	// exercises zero-copy .zd.donor.* staging + streaming FastCDC delta reuse!
	mutBlob := bytes.Clone(bigBlob)
	copy(mutBlob[4<<20:], []byte("INCREMENTAL_WEIGHT_TENSOR_PATCH!"))
	if err := os.WriteFile(filepath.Join(srcDir, "models/a/weights.safetensors"), mutBlob, 0o600); err != nil {
		t.Fatal(err)
	}

	st2, err := SyncWire(srcDir, dstDir, WithMaxMemory(3<<20), WithWorkers(4), WithDelete(true))
	if err != nil {
		t.Fatalf("incremental multi-window streaming SyncWire failed: %v", err)
	}
	if st2.FilesPatched != 1 || st2.FilesUnchanged < 24 {
		t.Fatalf("expected FilesPatched=1 and >=24 unchanged on incremental sync, got %+v", st2)
	}
	if st2.TotalWireBytes > 128<<10 {
		t.Fatalf("expected <128 KiB delta wire bytes on 32-byte edit of 9 MiB file, got %d B", st2.TotalWireBytes)
	}
	gotMut, err := os.ReadFile(filepath.Join(dstDir, "models/a/weights.safetensors"))
	if err != nil || !bytes.Equal(gotMut, mutBlob) {
		t.Fatalf("incremental sync content mismatch: err=%v", err)
	}
	ents, err := os.ReadDir(dstDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, de := range ents {
		if strings.HasPrefix(de.Name(), ".zd.") {
			t.Fatalf("leftover temporary staging file in dstDir: %s", de.Name())
		}
	}
}
