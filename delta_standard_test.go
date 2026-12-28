package zd

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func makeDeltaFibonacciHistogram() []byte {
	fib := make([]int, 20)
	fib[0], fib[1] = 1, 1
	for i := 2; i < len(fib); i++ {
		fib[i] = fib[i-1] + fib[i-2]
	}
	var out []byte
	for sym, cnt := range fib {
		for range cnt {
			out = append(out, byte('a'+sym))
		}
	}
	st := uint32(0x12345678)
	for i := len(out) - 1; i > 0; i-- {
		st = st*1664525 + 1013904223
		j := int(st % uint32(i+1))
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func makeDeltaThueMorse(n int) []byte {
	out := make([]byte, n)
	for i := range n {
		v := uint(i)
		p := uint(0)
		for v != 0 {
			p ^= v & 1
			v >>= 1
		}
		out[i] = byte('0' + p)
	}
	return out
}

func makeDeltaFull256Text(n int) []byte {
	snip := []byte("package delta\nfunc Transform(buf []byte, stride int) error { return nil }\n")
	out := make([]byte, 0, n)
	for len(out) < n {
		take := min(len(snip), n-len(out))
		out = append(out, snip[:take]...)
	}
	if len(out) >= 512 {
		for b := range 256 {
			out[b*2] = byte(b)
		}
	}
	return out
}

func TestDeltaPathologicalTopologiesAndBoundaries(t *testing.T) {
	// 1. Block permutation / transposition ([A, B, C, D] -> [D, B, A, C])
	blkA := makeDeltaFull256Text(96 * 1024)
	blkB := makeSyntheticARM64(96*1024, 0, nil, 0)
	blkC := makeDeltaThueMorse(96 * 1024)
	blkD := append(makeDeltaFibonacciHistogram(), bytes.Repeat([]byte("tail-padding-block-D\n"), 3000)...)

	oldPerm := bytes.Join([][]byte{blkA, blkB, blkC, blkD}, nil)
	newPerm := bytes.Join([][]byte{blkD, blkB, blkA, blkC}, nil)

	// 2. 1-byte insertion at offset 0 shifting an entire 512 KiB executable
	exeBase := makeSyntheticARM64(512*1024, 0, nil, 0)
	exeShift1 := append([]byte{0x7F}, exeBase...)

	// 3. Uncorrelated CSPRNG noise -> CSPRNG noise
	rndOld := make([]byte, 65537)
	rndNew := make([]byte, 65537)
	_, _ = rand.Read(rndOld)
	_, _ = rand.Read(rndNew)

	cases := []struct {
		name     string
		old, new []byte
		maxRatio float64 // 0 = don't enforce ratio
	}{
		{"zero_to_zero", nil, nil, 0},
		{"zero_to_1B", nil, []byte{0xFF}, 0},
		{"1B_to_zero", []byte{0xFF}, nil, 0},
		{"block_transposition_ABCD_to_DBAC", oldPerm, newPerm, 0.05},
		{"offset0_1byte_insert_512K_exe", exeBase, exeShift1, 0.05},
		{"fibonacci_to_full256_text", makeDeltaFibonacciHistogram(), makeDeltaFull256Text(65536), 0},
		{"thue_morse_edit", blkC, append(append([]byte("edit!"), blkC[:40000]...), blkC[40010:]...), 0.05},
		{"csprng_to_csprng_65537", rndOld, rndNew, 0},
	}

	for _, lvl := range []int{LevelFast, LevelDefault, LevelBest} {
		for _, tc := range cases {
			patch, err := Diff(nil, tc.old, tc.new, WithLevel(lvl), WithWorkers(3))
			if err != nil {
				t.Fatalf("L%d %s Diff: %v", lvl, tc.name, err)
			}
			if tc.maxRatio > 0 && float64(len(patch)) > float64(len(tc.new))*tc.maxRatio {
				t.Fatalf("L%d %s patch unexpectedly large: %d B for %d B target", lvl, tc.name, len(patch), len(tc.new))
			}
			got, err := Patch(nil, tc.old, patch, WithWorkers(3))
			if err != nil {
				t.Fatalf("L%d %s Patch: %v", lvl, tc.name, err)
			}
			if !bytes.Equal(got, tc.new) {
				t.Fatalf("L%d %s round-trip mismatch (got=%d want=%d)", lvl, tc.name, len(got), len(tc.new))
			}
		}
	}

	// 4. File <-> Directory in-place type swaps in BOTH DiffDir/PatchDir AND ZDS2 SyncWire(--delete)!
	d1, d2, syncDst := t.TempDir(), t.TempDir(), t.TempDir()
	for _, base := range []string{d1, syncDst} {
		if err := os.WriteFile(filepath.Join(base, "become_dir"), bytes.Repeat([]byte("was file\n"), 200), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(base, "become_file/nested"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, "become_file/nested/child.txt"), []byte("child"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(d2, "become_dir/sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d2, "become_dir/sub/leaf.go"), bytes.Repeat([]byte("package leaf\n"), 200), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d2, "become_file"), bytes.Repeat([]byte("now regular file\n"), 200), 0o644); err != nil {
		t.Fatal(err)
	}

	zdd, err := DiffDir(d1, d2, WithLevel(LevelDefault))
	if err != nil {
		t.Fatalf("DiffDir file<->dir swap: %v", err)
	}
	outPatch := filepath.Join(t.TempDir(), "patched")
	if err := PatchDir(d1, outPatch, zdd); err != nil {
		t.Fatalf("PatchDir file<->dir swap: %v", err)
	}
	assertTreesEqual(t, d2, outPatch)

	if _, err := SyncWire(d2, syncDst, WithDelete(true), WithMaxMemory(4<<20), WithWorkers(2)); err != nil {
		t.Fatalf("SyncWire file<->dir swap: %v", err)
	}
	assertTreesEqual(t, d2, syncDst)
}

func TestExhaustiveTruncationAndByteFlipSweep(t *testing.T) {
	oldB := makeSyntheticARM64(8192, 0, nil, 0)
	newB := makeSyntheticARM64(8192, 2048, []byte{1, 2, 3, 4}, 512)

	// 1. ZDP1 single-file patch truncation + full single-byte XOR sweep across L1..L3.
	for _, lvl := range []int{LevelFast, LevelDefault, LevelBest} {
		patch, err := Diff(nil, oldB, newB, WithLevel(lvl))
		if err != nil {
			t.Fatal(err)
		}
		for cut := range len(patch) {
			if _, err := Patch(nil, oldB, patch[:cut]); err == nil {
				t.Fatalf("L%d ZDP1[:%d/%d] unexpectedly succeeded on truncated patch", lvl, cut, len(patch))
			}
		}
		mut := bytes.Clone(patch)
		rejected := 0
		for pos := range len(mut) {
			mut[pos] ^= 0x5A
			got, err := Patch(nil, oldB, mut)
			if err == nil && !bytes.Equal(got, newB) {
				t.Fatalf("L%d ZDP1 byte flip at %d/%d produced silent corrupted output!", lvl, pos, len(mut))
			}
			if err != nil {
				rejected++
			} else if pos < len(patchMagic) {
				t.Fatalf("L%d ZDP1 magic byte flip at %d/%d unexpectedly succeeded", lvl, pos, len(mut))
			}
			mut[pos] ^= 0x5A
		}
		if rejected < len(mut)*3/4 {
			t.Fatalf("L%d ZDP1 rejected too few byte flips: %d/%d", lvl, rejected, len(mut))
		}
	}

	// 2. ZDD1 directory delta bundle exhaustive truncation + single-byte XOR sweep.
	d1, d2 := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(d1, "a.go"), makeDeltaFull256Text(2048), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d2, "a.go"), append([]byte("// v2\n"), makeDeltaFull256Text(2048)...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d2, "b.bin"), newB[:2048], 0o755); err != nil {
		t.Fatal(err)
	}
	zdd, err := DiffDir(d1, d2, WithLevel(LevelDefault))
	if err != nil {
		t.Fatal(err)
	}
	scratchOut := filepath.Join(t.TempDir(), "zdd_out")
	for cut := range len(zdd) {
		_ = os.RemoveAll(scratchOut)
		if err := PatchDir(d1, scratchOut, zdd[:cut]); err == nil {
			t.Fatalf("ZDD1[:%d/%d] unexpectedly succeeded on truncated bundle", cut, len(zdd))
		}
	}
	wantD2, err := scanTree(d2, true, defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	mutZDD := bytes.Clone(zdd)
	zddRejected := 0
	for pos := 0; pos < len(mutZDD); pos += max(1, len(mutZDD)/256) {
		mutZDD[pos] ^= 0xA5
		_ = os.RemoveAll(scratchOut)
		pErr := PatchDir(d1, scratchOut, mutZDD)
		if pErr != nil {
			zddRejected++
		} else {
			if pos < 6 {
				t.Fatalf("ZDD1 magic byte flip at %d/%d unexpectedly succeeded", pos, len(mutZDD))
			}
			// Any unrejected flip inside an uncompressed stored meta stream (e.g. ModTimeUnix or
			// valid-UTF8 ASCII path byte) must still reconstruct 100% CRC-verified file payloads!
			gotD2, sErr := scanTree(scratchOut, true, defaultConfig())
			if sErr != nil || len(gotD2) != len(wantD2) {
				t.Fatalf("ZDD1 byte flip at %d/%d corrupted entry count: err=%v got=%d", pos, len(mutZDD), sErr, len(gotD2))
			}
			for k := range wantD2 {
				if gotD2[k].Size != wantD2[k].Size || gotD2[k].CRC32 != wantD2[k].CRC32 || !bytes.Equal(gotD2[k].Data, wantD2[k].Data) {
					t.Fatalf("ZDD1 byte flip at %d/%d silently corrupted file payload %d!", pos, len(mutZDD), k)
				}
			}
		}
		mutZDD[pos] ^= 0xA5
	}
	if zddRejected < (256 * 3 / 4) {
		t.Fatalf("ZDD1 rejected too few corrupted bundles: %d", zddRejected)
	}

	// 3. ZDHI HTTP index parser truncation + byte-flip sweep via single reused httptest server.
	hi, err := BuildHTTPFileIndex(newB)
	if err != nil {
		t.Fatal(err)
	}
	var servedIdx atomic.Value
	servedIdx.Store(hi)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".zdi") {
			b := servedIdx.Load().([]byte)
			_, _ = w.Write(b)
			return
		}
		http.ServeContent(w, r, "f.bin", time.Time{}, bytes.NewReader(newB))
	}))
	defer srv.Close()

	httpOut := filepath.Join(t.TempDir(), "http.bin")
	for cut := range len(hi) {
		servedIdx.Store(hi[:cut])
		if _, err := SyncHTTPFile(srv.URL+"/f.bin", httpOut, WithHTTPClient(srv.Client())); err == nil {
			t.Fatalf("ZDHI[:%d/%d] unexpectedly succeeded on truncated index", cut, len(hi))
		}
	}
	mutHI := bytes.Clone(hi)
	hiRejected := 0
	for pos := range len(mutHI) {
		mutHI[pos] ^= 0x33
		servedIdx.Store(bytes.Clone(mutHI))
		_, err := SyncHTTPFile(srv.URL+"/f.bin", httpOut, WithHTTPClient(srv.Client()))
		if err != nil {
			hiRejected++
		} else {
			// Flipping a chunk cache-hint digest safely triggers an HTTP Range cache miss,
			// which MUST still reconstruct and verify the 100% authentic full-file SHA-256!
			gotHTTP, rErr := os.ReadFile(httpOut)
			if rErr != nil || !bytes.Equal(gotHTTP, newB) {
				t.Fatalf("ZDHI byte flip at %d/%d wrote silent corrupted file!", pos, len(mutHI))
			}
			if pos < len(httpFileIdxMagic) {
				t.Fatalf("ZDHI magic byte flip at %d/%d unexpectedly succeeded", pos, len(mutHI))
			}
		}
		mutHI[pos] ^= 0x33
	}
	if hiRejected < len(mutHI)/3 {
		t.Fatalf("ZDHI rejected too few byte flips: %d/%d", hiRejected, len(mutHI))
	}
}

func appendZDS2Task(dst []byte, op uint8, rel string, mode uint64, modZig uint64) []byte {
	dst = append(dst, op)
	dst = putUvar(dst, uint64(len(rel)))
	dst = append(dst, rel...)
	dst = putUvar(dst, mode)
	dst = putUvar(dst, modZig)
	return dst
}

func appendSizeCRC(dst []byte, sz uint64, crc uint32) []byte {
	dst = putUvar(dst, sz)
	var c [4]byte
	binary.LittleEndian.PutUint32(c[:], crc)
	return append(dst, c[:]...)
}

func driveReceiverWithCustomZDS2(dstDir string, buildFrames func() [][]byte) error {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	var recErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		recErr = RunReceiver(dstDir, s2cR, c2sW, WithMaxMemory(8<<20), WithDelete(true))
		_ = c2sW.Close()
		_ = s2cR.Close()
	}()

	// 1. Read Frame 1 (receiver manifest), send Frame 2 (0 chunk requests), read Frame 3 (0 chunk sigs).
	if _, err := readFrame(nil, c2sR, 8<<20, 1); err != nil {
		_ = s2cW.Close()
		wg.Wait()
		return err
	}
	if err := writeFrame(nil, s2cW, putUvar(nil, 0), LevelFast, false, false, 1); err != nil {
		_ = s2cW.Close()
		wg.Wait()
		return err
	}
	if _, err := readFrame(nil, c2sR, 8<<20, 1); err != nil {
		_ = s2cW.Close()
		wg.Wait()
		return err
	}

	// 2. Drain c2sR concurrently so an early ACK frame on unbuffered io.Pipe never deadlocks,
	//    then send custom Frame 4..K ZDS2 frames!
	var drainWG sync.WaitGroup
	drainWG.Add(1)
	go func() {
		defer drainWG.Done()
		_, _ = io.Copy(io.Discard, c2sR)
		_ = c2sR.Close()
	}()
	for _, fr := range buildFrames() {
		if err := writeFrame(nil, s2cW, fr, LevelFast, false, false, 1); err != nil {
			break
		}
	}
	_ = s2cW.Close()
	drainWG.Wait()
	wg.Wait()
	return recErr
}

func TestZDS2AdversarialMalformedWire(t *testing.T) {
	payload := []byte("hello zds2 adversarial wire")
	crc := crc32c(payload)

	badPlans := []struct {
		name   string
		frames func() [][]byte
	}{
		{
			name: "selfclone_self_reference_donor_eq_i",
			frames: func() [][]byte {
				var m []byte
				m = append(m, syncPlanV2Magic...)
				m = putUvar(m, 1)
				m = appendZDS2Task(m, wOpSelfClone, "a.txt", 0o644, 0)
				m = appendSizeCRC(m, uint64(len(payload)), crc)
				m = putUvar(m, 0) // donor == self!
				return [][]byte{m}
			},
		},
		{
			name: "selfclone_chained_to_selfclone",
			frames: func() [][]byte {
				var m []byte
				m = append(m, syncPlanV2Magic...)
				m = putUvar(m, 3)
				m = appendZDS2Task(m, wOpRecipe, "a.txt", 0o644, 0)
				m = appendSizeCRC(m, uint64(len(payload)), crc)
				m = appendZDS2Task(m, wOpSelfClone, "b.txt", 0o644, 0)
				m = appendSizeCRC(m, uint64(len(payload)), crc)
				m = putUvar(m, 0)
				m = appendZDS2Task(m, wOpSelfClone, "c.txt", 0o644, 0)
				m = appendSizeCRC(m, uint64(len(payload)), crc)
				m = putUvar(m, 1) // points to wOpSelfClone task 1!
				return [][]byte{m}
			},
		},
		{
			name: "selfclone_crc_mismatch_with_donor",
			frames: func() [][]byte {
				var m []byte
				m = append(m, syncPlanV2Magic...)
				m = putUvar(m, 2)
				m = appendZDS2Task(m, wOpRecipe, "a.txt", 0o644, 0)
				m = appendSizeCRC(m, uint64(len(payload)), crc)
				m = appendZDS2Task(m, wOpSelfClone, "b.txt", 0o644, 0)
				m = appendSizeCRC(m, uint64(len(payload)), crc^0xFF)
				m = putUvar(m, 0)
				return [][]byte{m}
			},
		},
		{
			name: "premature_eof_batch_before_recipe_completed",
			frames: func() [][]byte {
				var m []byte
				m = append(m, syncPlanV2Magic...)
				m = putUvar(m, 1)
				m = appendZDS2Task(m, wOpRecipe, "incomplete.txt", 0o644, 0)
				m = appendSizeCRC(m, uint64(len(payload)), crc)
				eofBatch := putUvar(nil, 0) // NumRecords == 0 while incomplete.txt was never sent!
				return [][]byte{m, eofBatch}
			},
		},
		{
			name: "recipe_batch_isfinal_mismatch",
			frames: func() [][]byte {
				var m []byte
				m = append(m, syncPlanV2Magic...)
				m = putUvar(m, 1)
				m = appendZDS2Task(m, wOpRecipe, "badwin.txt", 0o644, 0)
				m = appendSizeCRC(m, 100, crc)

				var ctrl []byte
				ctrl = putUvar(ctrl, 1)  // 1 record
				ctrl = putUvar(ctrl, 0)  // targetIdx 0
				ctrl = putUvar(ctrl, 0)  // winOff 0
				ctrl = putUvar(ctrl, 50) // winLen 50 (< 100!)
				ctrl = append(ctrl, 1)   // isFinal = 1 despite 0+50 != 100!
				ctrl = putUvar(ctrl, 1)  // 1 piece
				ctrl = append(ctrl, 1)   // tag = 1 (text literal)
				ctrl = putUvar(ctrl, 50)
				return [][]byte{m, ctrl, make([]byte, 50), nil}
			},
		},
		{
			name: "intra_batch_duplicate_targetIdx_omitting_second_recipe",
			frames: func() [][]byte {
				var m []byte
				m = append(m, syncPlanV2Magic...)
				m = putUvar(m, 2) // 2 wOpRecipe targets declared
				m = appendZDS2Task(m, wOpRecipe, "a.txt", 0o644, 0)
				m = appendSizeCRC(m, uint64(len(payload)), crc)
				m = appendZDS2Task(m, wOpRecipe, "b.txt", 0o644, 0)
				m = appendSizeCRC(m, uint64(len(payload)), crc)

				// Malicious batch sends targetIdx 0 twice (single + multi) and omits targetIdx 1!
				var ctrl []byte
				ctrl = putUvar(ctrl, 2)
				for range 2 {
					ctrl = putUvar(ctrl, 0) // duplicate targetIdx 0!
					ctrl = putUvar(ctrl, 0)
					ctrl = putUvar(ctrl, uint64(len(payload)))
					ctrl = append(ctrl, 1)
					ctrl = putUvar(ctrl, 1)
					ctrl = append(ctrl, 1)
					ctrl = putUvar(ctrl, uint64(len(payload)))
				}
				lits := append(bytes.Clone(payload), payload...)
				return [][]byte{m, ctrl, lits, nil, putUvar(nil, 0)}
			},
		},
	}

	for _, bp := range badPlans {
		err := driveReceiverWithCustomZDS2(t.TempDir(), bp.frames)
		if !errors.Is(err, ErrCorrupt) {
			t.Fatalf("%s: expected ErrCorrupt, got %v", bp.name, err)
		}
	}

	// [HIGH-1] Re-syncing a directory containing .zdmanifest must succeed cleanly on repeated syncs!
	sMan, dMan := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(sMan, "app.txt"), []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	idx1, err := BuildHTTPDirIndex(sMan)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sMan, HTTPManifestName), idx1, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncWire(sMan, dMan, WithDelete(true)); err != nil {
		t.Fatalf("initial sync with .zdmanifest failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sMan, "app.txt"), []byte("v2 updated"), 0o644); err != nil {
		t.Fatal(err)
	}
	idx2, err := BuildHTTPDirIndex(sMan)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sMan, HTTPManifestName), idx2, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncWire(sMan, dMan, WithDelete(true)); err != nil {
		t.Fatalf("[HIGH-1] re-syncing updated .zdmanifest failed: %v", err)
	}
	assertTreesEqual(t, sMan, dMan)

	// [HIGH-2] Case-differing file <-> directory type swap with donor clone ("foo" -> "FOO/bar.txt" + "moved/foo")!
	sSwap, dSwap := t.TempDir(), t.TempDir()
	donorBody := bytes.Repeat([]byte("case-insensitive donor payload\n"), 200)
	if err := os.WriteFile(filepath.Join(dSwap, "foo"), donorBody, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sSwap, "FOO"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sSwap, "FOO/bar.txt"), []byte("child"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sSwap, "moved/foo"), donorBody, 0o644); err != nil {
		// Create parent moved/ first
		_ = os.MkdirAll(filepath.Join(sSwap, "moved"), 0o755)
		if err := os.WriteFile(filepath.Join(sSwap, "moved/foo"), donorBody, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := SyncWire(sSwap, dSwap, WithDelete(true)); err != nil {
		t.Fatalf("[HIGH-2] case-differing file->dir swap with donor clone failed: %v", err)
	}
	assertTreesEqual(t, sSwap, dSwap)
}

func TestTrue64BitOver4GiBSparseDeltaSyncAndBoundedHeap(t *testing.T) {
	if testing.Short() || zdTestRaceEnabled {
		t.Skip("skipping >4 GiB 64-bit sparse sync test in -short or -race mode")
	}
	if runtime.GOOS == "windows" || math.MaxInt == math.MaxInt32 {
		t.Skip("requires 64-bit Unix sparse file support (0 physical disk blocks)")
	}

	srcDir, dstDir := t.TempDir(), t.TempDir()
	const over4GiB = int64(4<<30) + int64(48<<20) // 4.046875 GiB (> math.MaxUint32)
	const highEditOff = int64(4<<30) + int64(8<<20)

	writeSparse := func(full string, patchAtHighOff []byte) {
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(full)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt([]byte("ZD64-HEADER-V1"), 0); err != nil {
			_ = f.Close()
			t.Skipf("sparse WriteAt(0) unsupported: %v", err)
		}
		if err := f.Truncate(over4GiB); err != nil {
			_ = f.Close()
			t.Skipf("sparse Truncate(>4 GiB) unsupported: %v", err)
		}
		if len(patchAtHighOff) > 0 {
			if _, err := f.WriteAt(patchAtHighOff, highEditOff); err != nil {
				_ = f.Close()
				t.Skipf("sparse WriteAt(>4 GiB) unsupported: %v", err)
			}
		}
		if _, err := f.WriteAt([]byte("ZD64-COMMON-TRAILER"), over4GiB-32); err != nil {
			_ = f.Close()
			t.Skipf("sparse WriteAt(tail) unsupported: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// Exercise 64-bit FastCDC + RunSender over 2 x 4.05 GiB sparse inputs (0 physical disk blocks)
	// against a mocked ZDS2 receiver loop that verifies Frame 4..K (>4 GiB offsets, wOpSelfClone,
	// and < 8 MiB delta wire bytes) without writing 8.10 GiB of dense zeros to CI/local disk!
	writeSparse(filepath.Join(dstDir, "models/weights.safetensors"), []byte("OLD-TENSOR-AT-4.01-GIB"))
	writeSparse(filepath.Join(srcDir, "models/weights.safetensors"), []byte("NEW-FINETUNED-TENSOR-PAST-UINT32!"))
	writeSparse(filepath.Join(srcDir, "worktree/weights_dup.safetensors"), []byte("NEW-FINETUNED-TENSOR-PAST-UINT32!"))

	dstRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dstRoot.Close()

	// Stream-chunk the 4.05 GiB destination basis file via streamFastCDCFile64 (verifying >4 GiB 64-bit offsets!).
	bits := targetCDCBitsForSize(uint64(over4GiB))
	type sigItem struct {
		length int
		dg     [16]byte
	}
	var basisSigs []sigItem
	var maxSeenOff int64
	if err := streamFastCDCFile64(dstRoot, "models/weights.safetensors", uint64(over4GiB), bits, func(off int64, length int, dg [16]byte) {
		basisSigs = append(basisSigs, sigItem{length: length, dg: dg})
		if off > maxSeenOff {
			maxSeenOff = off
		}
	}); err != nil {
		t.Fatalf("streamFastCDCFile64(>4 GiB): %v", err)
	}
	if maxSeenOff <= math.MaxUint32 {
		t.Fatalf("expected 64-bit FastCDC offsets > MaxUint32, maxSeenOff=%d", maxSeenOff)
	}

	r2sR, r2sW := io.Pipe()
	s2rR, s2rW := io.Pipe()
	var sawPast4GiBWin atomic.Bool
	var mockErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { _ = r2sW.Close(); _ = s2rR.Close() }()
		// Frame 1: Receiver manifest with 1 old file (4.05 GiB).
		oldEnts, sErr := scanTree(dstDir, false, applyOptions([]Option{WithMaxMemory(64 << 20), WithWorkers(4)}))
		if sErr != nil {
			mockErr = sErr
			return
		}
		var f1 []byte
		f1 = append(f1, syncWireMagic...)
		f1 = putUvar(f1, uint64(len(oldEnts)))
		for _, e := range oldEnts {
			f1 = putUvar(f1, uint64(len(e.Path)))
			f1 = append(f1, e.Path...)
			f1 = putUvar(f1, uint64(e.Mode))
			f1 = putUvar(f1, zigZagEncode(e.ModTime))
			if !e.Mode.IsDir() {
				f1 = putUvar(f1, e.Size)
				f1 = append(f1, e.Digest[:]...)
			}
		}
		if mockErr = writeFrame(nil, r2sW, f1, LevelFast, false, false, 1); mockErr != nil {
			return
		}
		// Frame 2: Read signature request.
		if _, mockErr = readFrame(nil, s2rR, 64<<20, 1); mockErr != nil {
			return
		}
		// Frame 3: Send basisSigs.
		var f3 []byte
		f3 = putUvar(f3, 1)
		f3 = putUvar(f3, uint64(len(basisSigs)))
		for _, sg := range basisSigs {
			f3 = putUvar(f3, uint64(sg.length))
			f3 = append(f3, sg.dg[:]...)
		}
		if mockErr = writeFrame(nil, r2sW, f3, LevelFast, false, false, 1); mockErr != nil {
			return
		}
		// Frame 4: ZDS2 target manifest header.
		plan4, rErr := readFrame(nil, s2rR, 64<<20, 1)
		if rErr != nil || !strings.HasPrefix(string(plan4), syncPlanV2Magic) {
			mockErr = fmt.Errorf("invalid ZDS2 plan4: err=%v", rErr)
			return
		}
		// Frames 5..K: Drain streaming batches until EOF batch (NumRecords == 0).
		for {
			ctrl, bErr := readFrame(nil, s2rR, 64<<20, 1)
			if bErr != nil {
				mockErr = bErr
				return
			}
			nRec, p, ok := readUvar(ctrl, 0)
			if !ok {
				mockErr = ErrCorrupt
				return
			}
			if nRec == 0 {
				break
			}
			_, winP, _ := readUvar(ctrl, p) // targetIdx
			winOff, _, okW := readUvar(ctrl, winP)
			if okW && winOff > math.MaxUint32 {
				sawPast4GiBWin.Store(true)
			}
			if _, mockErr = readFrame(nil, s2rR, 64<<20, 1); mockErr != nil {
				return
			}
			if _, mockErr = readFrame(nil, s2rR, 64<<20, 1); mockErr != nil {
				return
			}
		}
		// Frame 6: Send "OK" ACK.
		mockErr = writeFrame(nil, r2sW, []byte(syncAckPayload), LevelFast, false, false, 1)
	}()

	var st WireStats
	err = RunSender(srcDir, r2sR, s2rW, &st,
		WithLevel(LevelFast),
		WithMaxMemory(64<<20),
		WithMaxOutput(16<<30),
		WithWorkers(4),
	)
	_ = s2rW.Close()
	_ = r2sR.Close()
	wg.Wait()
	if err != nil || mockErr != nil {
		t.Fatalf("RunSender(>4 GiB sparse delta + self-clone) failed: sendErr=%v mockErr=%v", err, mockErr)
	}
	if !sawPast4GiBWin.Load() {
		t.Fatal("expected ZDS2 streaming batch with 64-bit winOff > math.MaxUint32")
	}

	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("8.09 GiB (>4 GiB x 2) ZDS2 RunSender: wire=%d B, patched=%d, cloned=%d, HeapInuse=%d MiB",
		st.TotalWireBytes, st.FilesPatched, st.FilesCloned, ms.HeapInuse>>20)

	if st.FilesPatched != 1 || st.FilesCloned != 1 {
		t.Fatalf("expected FilesPatched=1 and FilesCloned=1 on >4 GiB sync, got %+v", st)
	}
	if st.TotalWireBytes > 8<<20 {
		t.Fatalf("expected < 8 MiB wire bytes on >4 GiB incremental delta + clone, got %d B", st.TotalWireBytes)
	}
	if ms.HeapInuse > 384<<20 {
		t.Fatalf("unbounded heap on >4 GiB sync: HeapInuse=%d MiB", ms.HeapInuse>>20)
	}
}

func TestCLISubprocessMatrixAndExitCodes(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	zdBin := filepath.Join(t.TempDir(), "zd"+ext)
	buildCmd := exec.Command(goBin, "build", "-o", zdBin, "./cmd/zd")
	buildCmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build ./cmd/zd: %v\n%s", err, string(out))
	}

	// 1. Single-file CLI diff -> patch -> wrong-base exit!=0 -> corrupt-patch exit!=0
	tmp := t.TempDir()
	oldP := filepath.Join(tmp, "old.bin")
	newP := filepath.Join(tmp, "new.bin")
	patchP := filepath.Join(tmp, "delta.zdp")
	outP := filepath.Join(tmp, "restored.bin")

	oldData := makeSyntheticARM64(64*1024, 0, nil, 0)
	newData := makeSyntheticARM64(64*1024, 16*1024, []byte{1, 2, 3, 4}, 1024)
	if err := os.WriteFile(oldP, oldData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newP, newData, 0o644); err != nil {
		t.Fatal(err)
	}

	if out, err := exec.Command(zdBin, "diff", "-2", "-q", oldP, newP, patchP).CombinedOutput(); err != nil {
		t.Fatalf("zd diff failed: %v\n%s", err, string(out))
	}
	if out, err := exec.Command(zdBin, "patch", "-q", oldP, patchP, outP).CombinedOutput(); err != nil {
		t.Fatalf("zd patch failed: %v\n%s", err, string(out))
	}
	got, err := os.ReadFile(outP)
	if err != nil || !bytes.Equal(got, newData) {
		t.Fatalf("zd patch output mismatch: err=%v", err)
	}

	// Wrong basis file must exit non-zero without panicking!
	if out, err := exec.Command(zdBin, "patch", newP, patchP, filepath.Join(tmp, "bad.bin")).CombinedOutput(); err == nil {
		t.Fatalf("zd patch with wrong basis unexpectedly succeeded: %s", string(out))
	} else if strings.Contains(string(out), "panic:") {
		t.Fatalf("zd patch panicked on wrong basis:\n%s", string(out))
	}

	// 2. Directory CLI dir-diff -> dir-patch & local zd sync --delete!
	d1, d2, dPatched, dSynced := filepath.Join(tmp, "d1"), filepath.Join(tmp, "d2"), filepath.Join(tmp, "dPatched"), filepath.Join(tmp, "dSynced")
	for _, d := range []string{d1, dSynced} {
		if err := os.MkdirAll(filepath.Join(d, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "sub/a.go"), makeDeltaFull256Text(4096), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "stale.txt"), []byte("delete me"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(d2, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d2, "sub/a.go"), append([]byte("// cli\n"), makeDeltaFull256Text(4096)...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d2, "dup.go"), append([]byte("// cli\n"), makeDeltaFull256Text(4096)...), 0o644); err != nil {
		t.Fatal(err)
	}

	zddPath := filepath.Join(tmp, "bundle.zdd")
	if out, err := exec.Command(zdBin, "dir-diff", "-1", "-q", d1, d2, zddPath).CombinedOutput(); err != nil {
		t.Fatalf("zd dir-diff failed: %v\n%s", err, string(out))
	}
	if out, err := exec.Command(zdBin, "dir-patch", "-q", d1, zddPath, dPatched).CombinedOutput(); err != nil {
		t.Fatalf("zd dir-patch failed: %v\n%s", err, string(out))
	}
	assertTreesEqual(t, d2, dPatched)

	if out, err := exec.Command(zdBin, "sync", "-1", "-q", "--delete", d2, dSynced).CombinedOutput(); err != nil {
		t.Fatalf("zd sync local failed: %v\n%s", err, string(out))
	}
	assertTreesEqual(t, d2, dSynced)

	// Corrupted ZDD1 bundle must fail cleanly with non-zero exit code!
	badZDD := filepath.Join(tmp, "bad.zdd")
	rawZDD, _ := os.ReadFile(zddPath)
	rawZDD[len(rawZDD)-5] ^= 0xFF
	_ = os.WriteFile(badZDD, rawZDD, 0o644)
	if out, err := exec.Command(zdBin, "dir-patch", d1, badZDD, filepath.Join(tmp, "bad_out")).CombinedOutput(); err == nil {
		t.Fatalf("zd dir-patch unexpectedly succeeded on corrupt bundle")
	} else if strings.Contains(string(out), "panic:") {
		t.Fatalf("zd dir-patch panicked on corrupt bundle:\n%s", fmt.Sprint(string(out)))
	}
}

func FuzzDirPatchAndHTTPIndexMalformed(f *testing.F) {
	d1, err1 := os.MkdirTemp("", "zd-fuzz-d1-*")
	d2, err2 := os.MkdirTemp("", "zd-fuzz-d2-*")
	if err1 == nil && err2 == nil {
		_ = os.WriteFile(filepath.Join(d1, "a.txt"), []byte("alpha beta gamma"), 0o644)
		_ = os.WriteFile(filepath.Join(d2, "a.txt"), []byte("alpha beta delta"), 0o644)
		_ = os.WriteFile(filepath.Join(d2, "b.bin"), makeSyntheticARM64(2048, 0, nil, 0), 0o755)
		if zdd, err := DiffDir(d1, d2, WithLevel(LevelFast)); err == nil {
			f.Add(zdd)
		}
		if hi, err := BuildHTTPDirIndex(d2); err == nil {
			f.Add(hi)
		}
	}
	if d1 != "" {
		_ = os.RemoveAll(d1)
	}
	if d2 != "" {
		_ = os.RemoveAll(d2)
	}
	if fhi, err := BuildHTTPFileIndex([]byte("fuzz http file index seed payload")); err == nil {
		f.Add(fhi)
	}

	var fuzzIdx atomic.Value
	fuzzIdx.Store([]byte(nil))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := fuzzIdx.Load().([]byte)
		_, _ = w.Write(b)
	}))
	f.Cleanup(srv.Close)

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 512*1024 {
			return
		}
		fuzzIdx.Store(data)
		_, _ = SyncHTTPFile(srv.URL+"/f.bin", filepath.Join(t.TempDir(), "f.bin"), WithHTTPClient(srv.Client()), WithMaxMemory(2<<20))
		_, _ = SyncHTTPDir(srv.URL, filepath.Join(t.TempDir(), "d"), WithHTTPClient(srv.Client()), WithMaxMemory(2<<20), WithMaxOutput(2<<20))
		if len(data) >= 6 && string(data[:6]) == "ZDD1\x00\x01" {
			base := t.TempDir()
			_ = os.WriteFile(filepath.Join(base, "a.txt"), []byte("alpha beta gamma"), 0o644)
			_ = PatchDir(base, filepath.Join(t.TempDir(), "out"), data, WithMaxMemory(2<<20), WithMaxOutput(2<<20), WithWorkers(2))
		}
	})
}

func FuzzZDS2ReceiverMalformed(f *testing.F) {
	var seed []byte
	seed = append(seed, syncPlanV2Magic...)
	seed = putUvar(seed, 1)
	seed = appendZDS2Task(seed, wOpEmpty, "empty.txt", 0o644, 0)
	f.Add(seed)

	f.Fuzz(func(t *testing.T, planBytes []byte) {
		if len(planBytes) > 512*1024 {
			return
		}
		_ = driveReceiverWithCustomZDS2(t.TempDir(), func() [][]byte {
			return [][]byte{planBytes, putUvar(nil, 0)}
		})
	})
}
