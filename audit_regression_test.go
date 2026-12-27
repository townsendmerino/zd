package zd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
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
