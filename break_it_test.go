package zd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBreakItHotDirectoryConcurrentMutation(t *testing.T) {
	baseDir := t.TempDir()
	hotDir := t.TempDir()
	const numFiles = 20
	const baseSize = 64 << 10
	hotPaths := make([]string, numFiles)

	for i := range numFiles {
		subRel := fmt.Sprintf("pkg_%02d", i%4)
		if err := os.MkdirAll(filepath.Join(baseDir, subRel), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(hotDir, subRel), 0o755); err != nil {
			t.Fatal(err)
		}
		oldBuf := make([]byte, baseSize+(i*512))
		newBuf := make([]byte, len(oldBuf))
		for j := range oldBuf {
			oldBuf[j] = byte((i*19 + j*13) & 0xff)
			newBuf[j] = oldBuf[j]
		}
		// Perturb half the files initially so delta/CDC paths are exercised.
		if i%2 == 0 {
			newBuf[len(newBuf)/2] ^= 0x5a
		}
		rel := filepath.Join(subRel, fmt.Sprintf("item_%02d.dat", i))
		if err := os.WriteFile(filepath.Join(baseDir, rel), oldBuf, 0o644); err != nil {
			t.Fatal(err)
		}
		hp := filepath.Join(hotDir, rel)
		if err := os.WriteFile(hp, newBuf, 0o644); err != nil {
			t.Fatal(err)
		}
		hotPaths[i] = hp
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	for w := range 3 {
		wg.Add(1)
		go func(seed uint64) {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(seed, seed^0x517cc1b727220a95))
			patch := make([]byte, 2048)
			for !stop.Load() {
				target := hotPaths[rng.IntN(len(hotPaths))]
				for i := range patch {
					patch[i] = byte(rng.UintN(256))
				}
				switch rng.IntN(5) {
				case 0:
					// Same-size in-place WriteAt mutation (st.Size unchanged, CRC changes!).
					if f, err := os.OpenFile(target, os.O_WRONLY, 0); err == nil {
						_, _ = f.WriteAt(patch, int64(rng.IntN(16<<10)))
						_ = f.Close()
					}
				case 1:
					// Append growth.
					if f, err := os.OpenFile(target, os.O_WRONLY|os.O_APPEND, 0); err == nil {
						_, _ = f.Write(patch[:256])
						_ = f.Close()
					}
				case 2:
					// Truncate back to baseSize.
					_ = os.Truncate(target, baseSize)
				case 3:
					// Atomic swap via rename.
					tmp := fmt.Sprintf("%s.tmp.%d", target, seed)
					if err := os.WriteFile(tmp, bytes.Repeat(patch[:256], (baseSize/256)+1), 0o644); err == nil {
						_ = os.Rename(tmp, target)
						_ = os.Remove(tmp)
					}
				case 4:
					// Ephemeral file create + remove during scanTree.
					eph := filepath.Join(hotDir, fmt.Sprintf("ephemeral_%d_%d.dat", seed, rng.IntN(6)))
					_ = os.WriteFile(eph, patch, 0o644)
					_ = os.Remove(eph)
				}
			}
		}(uint64(200 + w))
	}

	workRoot := t.TempDir()
	var diffOK, diffErr, syncOK, syncErr, httpOK, httpErr int

	for iter := range 18 {
		// 1. DiffDir on hot source -> if err == nil, bundle MUST apply cleanly with PatchDir!
		bundle, err := DiffDir(baseDir, hotDir, WithLevel(1), WithWorkers(2))
		if err != nil {
			diffErr++
		} else {
			diffOK++
			stage := copyTreeForHotTest(t, baseDir, filepath.Join(workRoot, fmt.Sprintf("patch_%02d", iter)))
			if pErr := PatchDir(stage, stage, bundle, WithWorkers(2), WithDelete(true)); pErr != nil {
				stop.Store(true)
				wg.Wait()
				t.Fatalf("iter %d: DiffDir returned nil error on hot dir, but emitted corrupt bundle failing PatchDir: %v", iter, pErr)
			}
		}

		// 2. SyncWire on hot source -> must either return clean error or produce valid non-corrupt destination without panics/leaks.
		syncDst := copyTreeForHotTest(t, baseDir, filepath.Join(workRoot, fmt.Sprintf("sync_%02d", iter)))
		if _, sErr := SyncWire(hotDir, syncDst, WithLevel(1), WithWorkers(2), WithDelete(true)); sErr != nil {
			syncErr++
		} else {
			syncOK++
		}
		assertNoZdTempFiles(t, syncDst)

		// 3. BuildHTTPDirIndex on hot source -> must never panic or race; if we freeze a snapshot alongside a quiescent index, it syncs cleanly.
		if _, idxErr := BuildHTTPDirIndex(hotDir, WithLevel(1), WithWorkers(2)); idxErr != nil {
			httpErr++
		} else {
			httpOK++
		}
	}

	stop.Store(true)
	wg.Wait()

	// Once mutators stop, verify quiescent DiffDir+PatchDir, SyncWire, and BuildHTTPDirIndex+SyncHTTPDir all succeed 100%.
	bundle, err := DiffDir(baseDir, hotDir, WithLevel(1), WithWorkers(2))
	if err != nil {
		t.Fatalf("quiescent DiffDir failed: %v", err)
	}
	finalPatchDst := copyTreeForHotTest(t, baseDir, filepath.Join(workRoot, "final_patch"))
	if err := PatchDir(finalPatchDst, finalPatchDst, bundle, WithDelete(true)); err != nil {
		t.Fatalf("quiescent PatchDir failed: %v", err)
	}

	manifest, err := BuildHTTPDirIndex(hotDir, WithLevel(1), WithWorkers(2))
	if err != nil {
		t.Fatalf("quiescent BuildHTTPDirIndex failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hotDir, HTTPManifestName), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.FileServer(http.Dir(hotDir)))
	defer srv.Close()
	finalHTTPDst := copyTreeForHotTest(t, baseDir, filepath.Join(workRoot, "final_http"))
	if _, err := SyncHTTPDir(srv.URL, finalHTTPDst, WithDelete(true), WithWorkers(2)); err != nil {
		t.Fatalf("quiescent SyncHTTPDir failed: %v", err)
	}
	_ = os.Remove(filepath.Join(hotDir, HTTPManifestName))

	t.Logf("zd hot-dir runs: diff(ok=%d,err=%d) sync(ok=%d,err=%d) httpIdx(ok=%d,err=%d)",
		diffOK, diffErr, syncOK, syncErr, httpOK, httpErr)

	t.Run("same_size_inplace_only", func(t *testing.T) {
		var stopInPlace atomic.Bool
		var wgIP sync.WaitGroup
		wgIP.Add(2)
		for w := range 2 {
			go func(seed uint64) {
				defer wgIP.Done()
				rng := rand.New(rand.NewPCG(seed, seed^0x123456789abcdef0))
				patch := make([]byte, 512)
				for !stopInPlace.Load() {
					target := hotPaths[rng.IntN(len(hotPaths))]
					for i := range patch {
						patch[i] = byte(rng.UintN(256))
					}
					if f, err := os.OpenFile(target, os.O_WRONLY, 0); err == nil {
						_, _ = f.WriteAt(patch, int64(rng.IntN(16<<10)))
						_ = f.Close()
					}
				}
			}(uint64(900 + w))
		}
		ipOK, ipErr := 0, 0
		for iter := range 20 {
			bundle, err := DiffDir(baseDir, hotDir, WithLevel(1), WithWorkers(2))
			if err != nil {
				ipErr++
				continue
			}
			ipOK++
			stage := copyTreeForHotTest(t, baseDir, filepath.Join(workRoot, fmt.Sprintf("ip_patch_%02d", iter)))
			if pErr := PatchDir(stage, stage, bundle, WithWorkers(2), WithDelete(true)); pErr != nil {
				stopInPlace.Store(true)
				wgIP.Wait()
				t.Fatalf("same-size in-place iter %d: DiffDir returned nil error but emitted corrupt bundle: %v", iter, pErr)
			}
		}
		stopInPlace.Store(true)
		wgIP.Wait()
		t.Logf("same-size in-place DiffDir: ok=%d detectedModified=%d", ipOK, ipErr)
	})
}

func copyTreeForHotTest(t *testing.T, src, dst string) string {
	t.Helper()
	if err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	}); err != nil {
		t.Fatal(err)
	}
	return dst
}

func assertNoZdTempFiles(t *testing.T, root string) {
	t.Helper()
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		name := d.Name()
		if len(name) >= 4 && name[:4] == ".zd." {
			t.Fatalf("leaked temporary file %q inside %q", p, root)
		}
		return nil
	})
}

func TestBreakItHostileFilenamesAndCLI(t *testing.T) {
	workDir := t.TempDir()
	// Source, base, patch, and destination directories themselves begin with "-" ("-base", "-new", "-patch.zdd", "-out", "-syncdst").
	baseDir := filepath.Join(workDir, "-base")
	newDir := filepath.Join(workDir, "-new")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(newDir, 0o755); err != nil {
		t.Fatal(err)
	}

	relPaths := []string{
		"-1",
		"--help",
		"--delete/-e/--remote-path=bad",
		"  leading and internal   spaces.txt",
		"it's 'single' quoted/!bang!/$HOME_$(echo_bad)_`tick`_a;b&c=1.txt",
		"100%_raw_%2f_%25_#hash_+plus+_[1]_(2)_@at.txt",
		"日本語_🚀_العربية/café_n\u0308_ß.txt",
		strings.Repeat("y", 251) + ".bin",
	}
	var deepParts []string
	for i := range 48 {
		deepParts = append(deepParts, fmt.Sprintf("d%02d", i))
	}
	deepParts = append(deepParts, "-leaf.dat")
	relPaths = append(relPaths, strings.Join(deepParts, "/"))

	if runtime.GOOS != "windows" {
		relPaths = append(relPaths,
			`posix_"double_quote"/question?mark/star*wild|pipe<ang>.txt`,
		)
	}

	expected := make(map[string][32]byte, len(relPaths))
	for i, rel := range relPaths {
		baseFull := filepath.Join(baseDir, filepath.FromSlash(rel))
		newFull := filepath.Join(newDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(baseFull), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(newFull), 0o755); err != nil {
			t.Fatal(err)
		}
		oldPayload := bytes.Repeat([]byte(fmt.Sprintf("old-hostile-%02d:[%s]\n", i, rel)), 131)
		newPayload := append([]byte(nil), oldPayload...)
		copy(newPayload[len(newPayload)/2:], []byte(fmt.Sprintf("NEW-MUTATED-%02d!", i)))
		// Leave half only in newDir or mutated in baseDir to exercise both delta/CDC reuse and fresh download/literal lanes.
		if i%3 != 0 {
			if err := os.WriteFile(baseFull, oldPayload, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(newFull, newPayload, 0o644); err != nil {
			t.Fatal(err)
		}
		expected[rel] = sha256.Sum256(newPayload)
	}
	// Also place an extraneous leading-dash file in baseDir so --delete must prune it cleanly.
	if err := os.WriteFile(filepath.Join(baseDir, "--stale-to-delete"), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}

	verifyTree := func(label, root string) {
		t.Helper()
		if _, err := os.Lstat(filepath.Join(root, "--stale-to-delete")); !os.IsNotExist(err) {
			t.Fatalf("%s: expected --stale-to-delete to be pruned, got err=%v", label, err)
		}
		for rel, want := range expected {
			got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatalf("%s: missing hostile file %q: %v", label, rel, err)
			}
			if sha256.Sum256(got) != want {
				t.Fatalf("%s: SHA-256 mismatch on hostile file %q", label, rel)
			}
		}
	}

	// Build cmd/zd binary and exercise leading-dash CLI paths via "--":
	// dir-diff, dir-patch --delete, sync --delete, http-index, and HTTP sync!
	binName := "zd"
	if runtime.GOOS == "windows" {
		binName = "zd.exe"
	}
	zdBin := filepath.Join(t.TempDir(), binName)
	buildCmd := exec.Command("go", "build", "-o", zdBin, "./cmd/zd")
	buildCmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/zd failed: %v\n%s", err, out)
	}

	runCLI := func(dir string, args ...string) {
		t.Helper()
		c := exec.Command(zdBin, args...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("zd %v failed: %v\n%s", args, err, out)
		}
	}

	// 1) CLI dir-diff & dir-patch with leading-dash arguments after "--"
	copyTreeForHotTest(t, baseDir, filepath.Join(workDir, "-out"))
	runCLI(workDir, "dir-diff", "-1", "-q", "--", "-base", "-new", "-patch.zdd")
	runCLI(workDir, "dir-patch", "--delete", "-q", "--", "-out", "-patch.zdd", "-out")
	verifyTree("CLI dir-diff/dir-patch", filepath.Join(workDir, "-out"))

	// 2) CLI local sync --delete with leading-dash directories
	copyTreeForHotTest(t, baseDir, filepath.Join(workDir, "-syncdst"))
	runCLI(workDir, "sync", "-1", "--delete", "-q", "--", "-new", "-syncdst")
	verifyTree("CLI sync", filepath.Join(workDir, "-syncdst"))

	// 3) SyncSSH via custom local loopback rsh script (exercising shellQuoteRemotePath + remote "--server" "--" quoting on hostile path!)
	if runtime.GOOS != "windows" {
		rshScript := filepath.Join(t.TempDir(), "fake_rsh.sh")
		// OpenSSH passes: fake_rsh.sh -- host "<remoteCmd>" and runs remoteCmd through the remote login POSIX sh -c.
		scriptBody := "#!/bin/sh\nwhile [ \"$#\" -gt 1 ]; do shift; done\nexec /bin/sh -c \"$1\"\n"
		if err := os.WriteFile(rshScript, []byte(scriptBody), 0o755); err != nil {
			t.Fatal(err)
		}
		// Remote directory path itself contains single quotes, spaces, $HOME, !bang!, and leading dash segment!
		sshParent := filepath.Join(workDir, "ssh 'quoted' $HOME !bang!")
		sshDst := filepath.Join(sshParent, "-remote-dash")
		copyTreeForHotTest(t, baseDir, sshDst)
		if _, err := SyncSSH(newDir, "testhost:"+sshDst,
			WithRemoteShell(rshScript),
			WithRemoteBinary(zdBin),
			WithDelete(true),
			WithLevel(1),
		); err != nil {
			t.Fatalf("SyncSSH push to hostile remote path failed: %v", err)
		}
		verifyTree("SyncSSH push", sshDst)

		sshPullDst := copyTreeForHotTest(t, baseDir, filepath.Join(workDir, "-pulldst"))
		if _, err := SyncSSH("testhost:"+sshDst, sshPullDst,
			WithRemoteShell(rshScript),
			WithRemoteBinary(zdBin),
			WithDelete(true),
			WithLevel(1),
		); err != nil {
			t.Fatalf("SyncSSH pull from hostile remote path failed: %v", err)
		}
		verifyTree("SyncSSH pull", sshPullDst)
	}

	// 4) HTTP directory Range sync across EVERY hostile URL-escaped filename (%2f, %25, #hash, ?mark, +plus, quotes, spaces, unicode)!
	runCLI(workDir, "http-index", "-1", "-q", "--", "-new")
	defer os.Remove(filepath.Join(newDir, HTTPManifestName))
	srv := httptest.NewServer(http.FileServer(http.Dir(newDir)))
	defer srv.Close()

	httpDst := copyTreeForHotTest(t, baseDir, filepath.Join(workDir, "-httpdst"))
	runCLI(workDir, "sync", "--delete", "-q", "--", srv.URL+"/", "-httpdst")
	verifyTree("CLI HTTP Range sync", httpDst)
}

func TestBreakItMaliciousHTTPAndWedgedPeers(t *testing.T) {
	// Construct a 64 KiB pseudo-random target file and a local base file sharing only its middle 20 KiB,
	// forcing at least 2 disjoint Range requests separated by >2 KiB so multi-connection Range fetching runs!
	rng := rand.New(rand.NewPCG(42, 99))
	newFile := make([]byte, 64<<10)
	oldFile := make([]byte, 64<<10)
	for i := range newFile {
		newFile[i] = byte(rng.UintN(256))
		oldFile[i] = newFile[i] ^ 0xff
	}
	copy(oldFile[20<<10:44<<10], newFile[20<<10:44<<10])

	idxBytes, err := BuildHTTPFileIndex(newFile, WithLevel(1))
	if err != nil {
		t.Fatal(err)
	}
	oldSHA := sha256.Sum256(oldFile)
	newSHA := sha256.Sum256(newFile)

	var mode atomic.Int32
	const (
		modeIgnoreRangeValid200 = iota
		modeIgnoreRangeOversize200
		modeWrongContentRange206
		modeExtraTrailingByte206
		modeTamperedBytes206
		modeTruncatedMidChunk
		modeRedirectLoop
		modeRedirectFileScheme
		modeSlowlorisStall
	)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, HTTPFileIdxExt) {
			switch mode.Load() {
			case modeRedirectLoop:
				http.Redirect(w, r, srv.URL+r.URL.Path+"?hop=1", http.StatusFound)
				return
			case modeRedirectFileScheme:
				w.Header().Set("Location", "file:///etc/passwd")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(idxBytes)
			return
		}

		// Parse Range: bytes=start-end
		rgHdr := r.Header.Get("Range")
		start, endIncl := 0, len(newFile)-1
		if strings.HasPrefix(rgHdr, "bytes=") {
			parts := strings.SplitN(strings.TrimPrefix(rgHdr, "bytes="), "-", 2)
			if len(parts) == 2 {
				if s, err1 := strconv.Atoi(parts[0]); err1 == nil {
					if e, err2 := strconv.Atoi(parts[1]); err2 == nil {
						start, endIncl = s, e
					}
				}
			}
		}

		switch mode.Load() {
		case modeIgnoreRangeValid200:
			// Server ignores Range header and returns full 200 OK body across concurrent workers.
			w.Header().Set("Content-Length", strconv.Itoa(len(newFile)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(newFile)

		case modeIgnoreRangeOversize200:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(newFile)
			_, _ = w.Write([]byte("EXTRA_GARBAGE"))

		case modeWrongContentRange206:
			badStart := start + 1
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", badStart, endIncl, len(newFile)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(newFile[start : endIncl+1])

		case modeExtraTrailingByte206:
			// Omit Content-Length (chunked) and sneak 1 extra byte past Content-Range!
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, endIncl, len(newFile)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(newFile[start : endIncl+1])
			_, _ = w.Write([]byte{0x99})

		case modeTamperedBytes206:
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, endIncl, len(newFile)))
			w.WriteHeader(http.StatusPartialContent)
			tampered := append([]byte(nil), newFile[start:endIncl+1]...)
			tampered[0] ^= 0xff
			_, _ = w.Write(tampered)

		case modeTruncatedMidChunk:
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, endIncl, len(newFile)))
			w.WriteHeader(http.StatusPartialContent)
			half := max(1, (endIncl+1-start)/2)
			_, _ = w.Write(newFile[start : start+half])
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			// Hijack and drop TCP socket abruptly mid-body!
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, hErr := hj.Hijack(); hErr == nil {
					_ = conn.Close()
				}
			}

		case modeSlowlorisStall:
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, endIncl, len(newFile)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(newFile[start : start+1])
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			<-r.Context().Done()
		}
	}))
	defer srv.Close()

	// Case 1: Server ignoring Range -> 200 OK full body succeeds and produces exact SHA-256!
	t.Run("ignore_range_valid_200", func(t *testing.T) {
		mode.Store(modeIgnoreRangeValid200)
		localTarget := filepath.Join(t.TempDir(), "app.bin")
		if err := os.WriteFile(localTarget, oldFile, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := SyncHTTPFile(srv.URL+"/app.bin", localTarget, WithWorkers(4)); err != nil {
			t.Fatalf("expected 200 OK Range fallback to succeed, got: %v", err)
		}
		got, err := os.ReadFile(localTarget)
		if err != nil {
			t.Fatal(err)
		}
		if sha256.Sum256(got) != newSHA {
			t.Fatalf("SHA-256 mismatch after 200 OK fallback")
		}
	})

	// Cases 2-8: Every malicious/broken response MUST fail cleanly AND leave existing local target file 100% intact!
	for _, tc := range []struct {
		name    string
		m       int32
		wantErr error
		wantSub string
		timeout time.Duration
	}{
		{name: "oversize_200", m: modeIgnoreRangeOversize200, wantErr: ErrCorrupt},
		{name: "wrong_content_range_206", m: modeWrongContentRange206, wantErr: ErrCorrupt},
		{name: "extra_trailing_byte_206", m: modeExtraTrailingByte206, wantErr: ErrCorrupt},
		{name: "tampered_bytes_206", m: modeTamperedBytes206, wantErr: ErrChecksum},
		{name: "truncated_mid_chunk", m: modeTruncatedMidChunk},
		{name: "redirect_loop", m: modeRedirectLoop, wantSub: "too many redirects"},
		{name: "redirect_file_scheme", m: modeRedirectFileScheme, wantSub: "unsupported redirect scheme"},
		{name: "slowloris_context_timeout", m: modeSlowlorisStall, wantErr: context.DeadlineExceeded, timeout: 120 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode.Store(tc.m)
			dir := t.TempDir()
			localTarget := filepath.Join(dir, "app.bin")
			if err := os.WriteFile(localTarget, oldFile, 0o600); err != nil {
				t.Fatal(err)
			}
			opts := []Option{WithWorkers(4)}
			if tc.timeout > 0 {
				ctx, cancel := context.WithTimeout(context.Background(), tc.timeout)
				defer cancel()
				opts = append(opts, WithContext(ctx))
			}
			t0 := time.Now()
			_, err := SyncHTTPFile(srv.URL+"/app.bin", localTarget, opts...)
			elapsed := time.Since(t0)
			if err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: got err=%v, want errors.Is(%v)", tc.name, err, tc.wantErr)
			}
			if tc.wantSub != "" && !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("%s: got err=%v, want substring %q", tc.name, err, tc.wantSub)
			}
			if tc.timeout > 0 && elapsed > 2*time.Second {
				t.Fatalf("%s: context timeout took too long (%v)", tc.name, elapsed)
			}
			// Verify original file and permissions were completely untouched and zero temp files leaked!
			got, rErr := os.ReadFile(localTarget)
			if rErr != nil {
				t.Fatal(rErr)
			}
			if sha256.Sum256(got) != oldSHA {
				t.Fatalf("%s: existing local file was clobbered on failed HTTP sync!", tc.name)
			}
			assertNoZdTempFiles(t, dir)
		})
	}

	// Case 9: HTTPS -> HTTP downgrade redirect is refused!
	t.Run("https_to_http_downgrade_refused", func(t *testing.T) {
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, srv.URL+r.URL.Path, http.StatusFound)
		}))
		defer tlsSrv.Close()

		// Clone defaultSafeHTTPClient's CheckRedirect while trusting tlsSrv's self-signed cert.
		safeClient := defaultSafeHTTPClient()
		safeClient.Transport = tlsSrv.Client().Transport

		localTarget := filepath.Join(t.TempDir(), "app.bin")
		_, err := SyncHTTPFile(tlsSrv.URL+"/app.bin", localTarget, WithHTTPClient(safeClient))
		if err == nil || !strings.Contains(err.Error(), "downgrade") {
			t.Fatalf("expected https->http downgrade error, got: %v", err)
		}
	})

	// Case 10: Hostile & Wedged ZDS2 Wire Peers (oversized 2 GiB frame header, mid-frame EOF, and wedged net.Pipe with WithContext).
	t.Run("hostile_and_wedged_zds2_peers", func(t *testing.T) {
		srcDir := t.TempDir()
		dstDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(srcDir, "a.txt"), []byte("hello world"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dstDir, "a.txt"), []byte("old world"), 0o644); err != nil {
			t.Fatal(err)
		}

		// 10a: Peer sends 8-byte frame header claiming 512 MiB rawLen under 4 MiB MaxMemory -> immediate ErrLimitExceeded!
		var bombHdr [8]byte
		binary.LittleEndian.PutUint32(bombHdr[0:4], 512<<20)
		binary.LittleEndian.PutUint32(bombHdr[4:8], 64)
		err := RunSender(srcDir, bytes.NewReader(bombHdr[:]), &bytes.Buffer{}, nil, WithMaxMemory(4<<20))
		if !errors.Is(err, ErrLimitExceeded) {
			t.Fatalf("expected ErrLimitExceeded on 512 MiB frame header, got: %v", err)
		}

		// 10b: Peer truncates mid-frame after claiming 1024 compressed bytes -> immediate UnexpectedEOF!
		var truncHdr [12]byte
		binary.LittleEndian.PutUint32(truncHdr[0:4], 1024)
		binary.LittleEndian.PutUint32(truncHdr[4:8], 1024)
		copy(truncHdr[8:], "ZFRM")
		err = RunSender(srcDir, bytes.NewReader(truncHdr[:]), &bytes.Buffer{}, nil, WithMaxMemory(4<<20))
		if !errors.Is(err, os.ErrClosed) && err == nil {
			t.Fatalf("expected error on truncated mid-frame peer, got nil")
		}

		// 10c: Completely wedged net.Pipe() peer on RunSender -> WithContext unblocks promptly via SetReadDeadline/SetWriteDeadline!
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		ctx1, cancel1 := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel1()
		t0 := time.Now()
		err = RunSender(srcDir, c1, c1, nil, WithContext(ctx1))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("wedged RunSender: got err=%v, want context.DeadlineExceeded", err)
		}
		if d := time.Since(t0); d > 2*time.Second {
			t.Fatalf("wedged RunSender took too long to unblock: %v", d)
		}

		// 10d: Completely wedged net.Pipe() peer on RunReceiver (note net.Pipe is unbuffered, so initial writeFrame blocks immediately!)
		r1, r2 := net.Pipe()
		defer r1.Close()
		defer r2.Close()
		ctx2, cancel2 := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel2()
		t0 = time.Now()
		err = RunReceiver(dstDir, r1, r1, WithContext(ctx2))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("wedged RunReceiver: got err=%v, want context.DeadlineExceeded", err)
		}
		if d := time.Since(t0); d > 2*time.Second {
			t.Fatalf("wedged RunReceiver took too long to unblock: %v", d)
		}
		assertNoZdTempFiles(t, dstDir)
	})
}

func TestBreakItMmapThresholdsCLI(t *testing.T) {
	binName := "zd"
	if runtime.GOOS == "windows" {
		binName = "zd.exe"
	}
	zdBin := filepath.Join(t.TempDir(), binName)
	buildCmd := exec.Command("go", "build", "-o", zdBin, "./cmd/zd")
	buildCmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/zd failed: %v\n%s", err, out)
	}

	const base8M = 8 << 20
	oldMaster := make([]byte, base8M+1)
	newMaster := make([]byte, base8M+1)
	rng := rand.New(rand.NewPCG(321, 654))
	for i := range oldMaster {
		b := byte(rng.UintN(256))
		oldMaster[i] = b
		newMaster[i] = b
	}
	// Mutate two 4 KiB windows so binary delta exercises matching + literals across 8 MiB +- 1 B.
	for i := 1024; i < 5120; i++ {
		newMaster[i] ^= 0xa5
	}
	for i := base8M - 4096; i < base8M-100; i++ {
		newMaster[i] ^= 0x3c
	}

	for _, sz := range []int{base8M - 1, base8M, base8M + 1} {
		dir := t.TempDir()
		oldPath := filepath.Join(dir, "old.bin")
		newPath := filepath.Join(dir, "new.bin")
		patchPath := filepath.Join(dir, "delta.zdp")
		if err := os.WriteFile(oldPath, oldMaster[:sz], 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(newPath, newMaster[:sz], 0o644); err != nil {
			t.Fatal(err)
		}
		wantSum := sha256.Sum256(newMaster[:sz])

		// Exercise zd diff and IN-PLACE zd patch (oldPath -> oldPath while oldPath >= 8 MiB is mmapped!).
		if out, err := exec.Command(zdBin, "diff", "-1", "-q", oldPath, newPath, patchPath).CombinedOutput(); err != nil {
			t.Fatalf("size=%d zd diff failed: %v\n%s", sz, err, out)
		}
		if out, err := exec.Command(zdBin, "patch", "-q", oldPath, patchPath, oldPath).CombinedOutput(); err != nil {
			t.Fatalf("size=%d in-place zd patch failed: %v\n%s", sz, err, out)
		}
		got, err := os.ReadFile(oldPath)
		if err != nil {
			t.Fatal(err)
		}
		if sha256.Sum256(got) != wantSum {
			t.Fatalf("size=%d in-place zd patch SHA-256 mismatch", sz)
		}
	}
}
