package zd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEqualBytes64SWAR(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 99))
	for i := range 20000 {
		var x uint64
		switch {
		case i == 0:
			x = 0
		case i == 1:
			x = ^uint64(0)
		case i < 200:
			for b := range 8 {
				if rng.IntN(2) == 0 {
					vals := []uint8{0x00, 0x01, 0x7F, 0x80, 0x81, 0xFE, 0xFF}
					x |= uint64(vals[rng.IntN(len(vals))]) << (8 * b)
				}
			}
		default:
			x = rng.Uint64()
			for b := range 8 {
				if rng.IntN(3) == 0 {
					x &^= uint64(0xFF) << (8 * b)
				}
			}
		}
		want := 0
		for b := range 8 {
			if byte(x>>(8*b)) == 0 {
				want++
			}
		}
		if got := equalBytes64(x); got != want {
			t.Fatalf("equalBytes64(0x%016x) = %d, want %d", x, got, want)
		}
	}
}

func makeSyntheticARM64(size int, shiftOff int, insertBytes []byte, mutateEvery int) []byte {
	nWords := size / 4
	raw := make([]byte, nWords*4)
	rng := rand.New(rand.NewPCG(1234, 5678))
	for i := range nWords {
		var ins uint32
		switch i % 8 {
		case 0: // ARM64 stp x29, x30, [sp, #-32]!
			ins = 0xA9BE7BFD
		case 1: // ARM64 mov x29, sp
			ins = 0x910003FD
		case 3: // ARM64 BL to runtime helper at word 16 or shifted target
			target := 16
			if i%16 == 3 {
				target = min(nWords-1, i+64)
			}
			// Adjust target if target is past shiftOff and insertBytes was added!
			rel := int32(target - i)
			ins = 0x94000000 | (uint32(rel) & 0x03FFFFFF)
		case 5: // ARM64 ADRP
			targetPage := (i*4)/4096 + 4
			relPage := int32(targetPage - (i*4)/4096)
			u := uint32(relPage) & 0x1FFFFF
			ins = 0x90000005 | ((u & 3) << 29) | ((u >> 2) << 5)
		case 7: // ARM64 ret
			ins = 0xD65F03C0
		default:
			ins = 0x91000400 | uint32(rng.IntN(1024))
		}
		binary.LittleEndian.PutUint32(raw[i*4:], ins)
	}
	if len(insertBytes) == 0 && mutateEvery == 0 {
		return raw
	}
	out := make([]byte, 0, len(raw)+len(insertBytes))
	out = append(out, raw[:shiftOff]...)
	out = append(out, insertBytes...)
	out = append(out, raw[shiftOff:]...)

	// Fix PC-relative BL calls across the shift boundary just like a real linker!
	deltaWords := len(insertBytes) / 4
	for off := shiftOff + len(insertBytes); off+4 <= len(out); off += 4 {
		ins := binary.LittleEndian.Uint32(out[off:])
		if (ins & 0xFC000000) == 0x94000000 {
			oldOff := off - len(insertBytes)
			oldPC := oldOff / 4
			rel := int32(ins<<6) >> 6
			oldTarget := oldPC + int(rel)
			if oldTarget*4 < shiftOff {
				// Target is before insertion -> PC increased by deltaWords, so rel decreases by deltaWords!
				newRel := int(rel) - deltaWords
				binary.LittleEndian.PutUint32(out[off:], 0x94000000|(uint32(newRel)&0x03FFFFFF))
			}
		}
	}
	if mutateEvery > 0 {
		for off := 64; off < len(out); off += mutateEvery {
			out[off] ^= 0x05
		}
	}
	return out
}

func TestBinaryDiffPatchAndDeterminism(t *testing.T) {
	oldBin := makeSyntheticARM64(3<<20+12345, 0, nil, 0) // ~3 MiB (multi-window)
	ins := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 128)
	newBin := makeSyntheticARM64(3<<20+12345, 512<<10, ins, 4096)

	for _, lvl := range []int{LevelFast, LevelDefault, LevelBest} {
		p1, err := Diff(nil, oldBin, newBin, WithLevel(lvl), WithWorkers(1))
		if err != nil {
			t.Fatalf("Diff level %d w=1: %v", lvl, err)
		}
		p4, err := Diff(nil, oldBin, newBin, WithLevel(lvl), WithWorkers(4))
		if err != nil {
			t.Fatalf("Diff level %d w=4: %v", lvl, err)
		}
		if !bytes.Equal(p1, p4) {
			t.Fatalf("level %d non-deterministic across workers: len(w1)=%d len(w4)=%d", lvl, len(p1), len(p4))
		}
		if len(p1) >= len(newBin)/10 {
			t.Fatalf("expected tiny patch on shifted ARM64 binary, got %d bytes for %d bytes", len(p1), len(newBin))
		}

		got, err := Patch(nil, oldBin, p4, WithWorkers(4))
		if err != nil {
			t.Fatalf("Patch level %d: %v", lvl, err)
		}
		if !bytes.Equal(got, newBin) {
			t.Fatalf("Patch level %d output mismatch", lvl)
		}
	}

	// Edge cases: empty & identical & base mismatch & corruption
	pEmpty, err := Diff(nil, oldBin, nil)
	if err != nil {
		t.Fatal(err)
	}
	gotEmpty, err := Patch(nil, oldBin, pEmpty)
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("empty target patch failed: %v len=%d", err, len(gotEmpty))
	}

	pFromEmpty, err := Diff(nil, nil, newBin[:65536], WithLevel(LevelDefault))
	if err != nil {
		t.Fatal(err)
	}
	gotFromEmpty, err := Patch(nil, nil, pFromEmpty)
	if err != nil || !bytes.Equal(gotFromEmpty, newBin[:65536]) {
		t.Fatalf("from-empty patch failed: %v", err)
	}

	pIdent, err := Diff(nil, oldBin[:4096], oldBin[:4096])
	if err != nil {
		t.Fatal(err)
	}
	gotIdent, err := Patch(nil, oldBin[:4096], pIdent)
	if err != nil || !bytes.Equal(gotIdent, oldBin[:4096]) {
		t.Fatalf("identical patch failed: %v", err)
	}

	// Wrong base file -> ErrBaseMismatch
	badOld := append([]byte(nil), oldBin...)
	badOld[100] ^= 1
	pReal, _ := Diff(nil, oldBin[:65536], newBin[:65536])
	if _, err := Patch(nil, badOld[:65536], pReal); !errors.Is(err, ErrBaseMismatch) {
		t.Fatalf("expected ErrBaseMismatch, got %v", err)
	}

	// Budget limit -> ErrLimitExceeded
	if _, err := Patch(nil, oldBin[:65536], pReal, WithMaxMemory(1024)); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded, got %v", err)
	}
}

func TestDirDiffPatchAndSyncWire(t *testing.T) {
	tmp := t.TempDir()
	oldDir := filepath.Join(tmp, "v1")
	newDir := filepath.Join(tmp, "v2")
	outPatchDir := filepath.Join(tmp, "restored_patch")
	syncDstDir := filepath.Join(tmp, "sync_dst")

	mustMkdir := func(p string) {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite := func(p string, b []byte, mode os.FileMode) {
		mustMkdir(filepath.Dir(p))
		if err := os.WriteFile(p, b, mode); err != nil {
			t.Fatal(err)
		}
	}

	srcText1 := bytes.Repeat([]byte("package engine\n\nfunc Compute(x int) int { return x * 42 }\n"), 400)
	srcText2 := append(append([]byte(nil), srcText1[:4000]...), append([]byte("// inserted header\n"), srcText1[4000:]...)...)
	movedSame := bytes.Repeat([]byte("unchanged large asset payload 1234567890\n"), 2000)
	movedEditedOld := bytes.Repeat([]byte("module config line alpha beta gamma delta\n"), 1500)
	movedEditedNew := append([]byte("# v2 moved and edited\n"), movedEditedOld...)
	binV1 := makeSyntheticARM64(256<<10, 0, nil, 0)
	binV2 := makeSyntheticARM64(256<<10, 64<<10, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 2048)

	// Populate v1 (and identical copy into sync_dst)
	for _, base := range []string{oldDir, syncDstDir} {
		mustWrite(filepath.Join(base, "README.md"), []byte("hello v1\n"), 0o644)
		mustWrite(filepath.Join(base, "pkg/engine.go"), srcText1, 0o644)
		mustWrite(filepath.Join(base, "assets/blob.txt"), movedSame, 0o644)
		mustWrite(filepath.Join(base, "legacy/conf.cfg"), movedEditedOld, 0o644)
		mustWrite(filepath.Join(base, "bin/tool"), binV1, 0o755)
		mustWrite(filepath.Join(base, "obsolete/remove_me.txt"), []byte("stale"), 0o644)
		mustWrite(filepath.Join(base, "swap/a.txt"), bytes.Repeat([]byte("AAA"), 500), 0o644)
		mustWrite(filepath.Join(base, "swap/b.txt"), bytes.Repeat([]byte("BBB"), 500), 0o644)
		mustMkdir(filepath.Join(base, "emptydir"))
	}

	// Populate v2 (renamed files, swapped files, edited source, updated ARM64 binary, new file, deleted obsolete)
	mustWrite(filepath.Join(newDir, "README.md"), []byte("hello v1\n"), 0o644) // unchanged
	mustWrite(filepath.Join(newDir, "pkg/engine.go"), srcText2, 0o644)         // edited
	mustWrite(filepath.Join(newDir, " relocated/blob_renamed.txt"[1:]), movedSame, 0o644)
	mustWrite(filepath.Join(newDir, "config/v2/conf.cfg"), movedEditedNew, 0o644)
	mustWrite(filepath.Join(newDir, "bin/tool"), binV2, 0o755)
	mustWrite(filepath.Join(newDir, "pkg/new_feature.go"), []byte("package engine\nconst Version = 2\n"), 0o644)
	mustWrite(filepath.Join(newDir, "empty.txt"), nil, 0o644)
	mustWrite(filepath.Join(newDir, "swap/a.txt"), bytes.Repeat([]byte("BBB"), 500), 0o644) // swapped!
	mustWrite(filepath.Join(newDir, "swap/b.txt"), bytes.Repeat([]byte("AAA"), 500), 0o644) // swapped!
	mustMkdir(filepath.Join(newDir, "emptydir"))

	// 1. Verify DiffDir + PatchDir
	dirPatch, err := DiffDir(oldDir, newDir, WithLevel(LevelDefault), WithWorkers(4))
	if err != nil {
		t.Fatalf("DiffDir: %v", err)
	}
	if err := PatchDir(oldDir, outPatchDir, dirPatch, WithWorkers(4)); err != nil {
		t.Fatalf("PatchDir: %v", err)
	}
	assertTreesEqual(t, newDir, outPatchDir)

	// 2. Verify Blind 2-Party SyncWire (including in-place A<->B file swap and --delete!)
	st, err := SyncWire(newDir, syncDstDir, WithLevel(LevelDefault), WithWorkers(4), WithDelete(true))
	if err != nil {
		t.Fatalf("SyncWire: %v", err)
	}
	if st.FilesCloned < 3 {
		t.Fatalf("expected >=3 cloned/swapped files, got %+v", st)
	}
	assertTreesEqual(t, newDir, syncDstDir)
}

func assertTreesEqual(t *testing.T, wantDir, gotDir string) {
	t.Helper()
	cfg := defaultConfig()
	want, err := scanTree(wantDir, true, cfg)
	if err != nil {
		t.Fatalf("scan wantDir: %v", err)
	}
	got, err := scanTree(gotDir, true, cfg)
	if err != nil {
		t.Fatalf("scan gotDir: %v", err)
	}
	if len(want) != len(got) {
		t.Fatalf("entry count mismatch: want %d, got %d", len(want), len(got))
	}
	for i := range want {
		w, g := want[i], got[i]
		if w.Path != g.Path || w.Mode.IsDir() != g.Mode.IsDir() || w.Size != g.Size || w.CRC32 != g.CRC32 {
			t.Fatalf("entry %d mismatch: want (%s dir=%v sz=%d crc=%x) got (%s dir=%v sz=%d crc=%x)",
				i, w.Path, w.Mode.IsDir(), w.Size, w.CRC32, g.Path, g.Mode.IsDir(), g.Size, g.CRC32)
		}
		if !bytes.Equal(w.Data, g.Data) {
			t.Fatalf("content mismatch on %s", w.Path)
		}
	}
}

func TestSSHTransportAndInjectionGuards(t *testing.T) {
	// 1. Security guards against SSH flag injection & malformed endpoints.
	badSpecs := []string{
		"-oProxyCommand=evil:/tmp/x",
		"-V:/tmp/x",
		"bad host:/tmp/x",
		"host;id:/tmp/x",
		"host`id`:/tmp/x",
		"host$foo:/tmp/x",
		"host:",
		"host:/tmp/null\x00byte",
	}
	for _, spec := range badSpecs {
		if ep, err := ParseEndpoint(spec); err == nil && ep.Kind == EndpointSSH {
			t.Fatalf("expected SSH endpoint rejection for %q, got %+v", spec, ep)
		}
	}
	// Windows drive path must parse as local, never SSH.
	if ep, err := ParseEndpoint(`C:\Users\alice\dir`); err != nil || ep.Kind != EndpointLocal {
		t.Fatalf("Windows path misparsed: %+v err=%v", ep, err)
	}

	// 2. Build real cmd/zd binary and test SyncSSH Push & Pull over local rsh wrapper (including spaces & quotes in path!).
	tmp := t.TempDir()
	zdBin := filepath.Join(tmp, "zd_bin")
	if runtime.GOOS == "windows" {
		zdBin += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", zdBin, "./cmd/zd")
	buildCmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/zd: %v\n%s", err, string(out))
	}

	if runtime.GOOS != "windows" {
		// Fake POSIX rsh script: receives (`--`, host, remoteCmdString) -> executes `sh -c remoteCmdString` locally.
		rshScript := filepath.Join(tmp, "fake_rsh.sh")
		scriptBody := "#!/bin/sh\nif [ \"$1\" = \"--\" ]; then shift; fi\nhost=\"$1\"\nshift\nexec sh -c \"$@\"\n"
		if err := os.WriteFile(rshScript, []byte(scriptBody), 0o755); err != nil {
			t.Fatal(err)
		}

		srcDir := filepath.Join(tmp, "src_local")
		remotePushDir := filepath.Join(tmp, "remote dir 'quoted'")
		pullLocalDir := filepath.Join(tmp, "pulled_local")

		for _, d := range []string{srcDir, remotePushDir, pullLocalDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}

		payloadA := bytes.Repeat([]byte("alpha line for ssh transport\n"), 600)
		payloadB := bytes.Repeat([]byte("beta payload moved across dirs\n"), 500)
		if err := os.WriteFile(filepath.Join(remotePushDir, "old_loc.txt"), payloadB, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(remotePushDir, "stale.txt"), []byte("delete me"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "a.txt"), payloadA, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "sub/moved.txt"), payloadB, 0o644); err != nil {
			t.Fatal(err)
		}

		// Push: local -> testuser@localhost:<remotePushDir>
		pushSt, err := SyncSSH(srcDir, "testuser@localhost:"+remotePushDir,
			WithRemoteShell(rshScript),
			WithRemoteBinary(zdBin),
			WithDelete(true),
			WithWorkers(2),
		)
		if err != nil {
			t.Fatalf("SyncSSH push: %v", err)
		}
		if pushSt.FilesCloned != 1 || pushSt.TotalWireBytes == 0 {
			t.Fatalf("unexpected push stats: %+v", pushSt)
		}
		assertTreesEqual(t, srcDir, remotePushDir)

		// Pull: testuser@localhost:<remotePushDir> -> pullLocalDir
		pullSt, err := SyncSSH("testuser@localhost:"+remotePushDir, pullLocalDir,
			WithRemoteShell(rshScript),
			WithRemoteBinary(zdBin),
			WithDelete(true),
			WithWorkers(2),
		)
		if err != nil {
			t.Fatalf("SyncSSH pull: %v", err)
		}
		if pullSt.TotalWireBytes == 0 {
			t.Fatalf("unexpected pull stats: %+v", pullSt)
		}
		assertTreesEqual(t, srcDir, pullLocalDir)
	}

	// 3. Test >= 8 MiB read-only mmap fast path in cmd/zd diff & patch!
	oldLargePath := filepath.Join(tmp, "large_old.bin")
	newLargePath := filepath.Join(tmp, "large_new.bin")
	patchLargePath := filepath.Join(tmp, "large.zd")
	restLargePath := filepath.Join(tmp, "large_rest.bin")

	largeOld := makeSyntheticARM64(9<<20, 0, nil, 0) // 9 MiB (> 8 MiB mmapThreshold)
	largeNew := makeSyntheticARM64(9<<20, 2<<20, []byte{9, 8, 7, 6, 5, 4, 3, 2}, 16384)
	if err := os.WriteFile(oldLargePath, largeOld, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newLargePath, largeNew, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(zdBin, "diff", "-1", "-q", oldLargePath, newLargePath, patchLargePath).CombinedOutput(); err != nil {
		t.Fatalf("cli mmap diff: %v\n%s", err, string(out))
	}
	if out, err := exec.Command(zdBin, "patch", "-q", oldLargePath, patchLargePath, restLargePath).CombinedOutput(); err != nil {
		t.Fatalf("cli mmap patch: %v\n%s", err, string(out))
	}
	gotLarge, err := os.ReadFile(restLargePath)
	if err != nil || !bytes.Equal(gotLarge, largeNew) {
		t.Fatalf("cli mmap round-trip mismatch")
	}
}

func TestHTTPRangeFileAndDirSync(t *testing.T) {
	tmp := t.TempDir()
	pubDir := filepath.Join(tmp, "cdn_root")
	clientDir := filepath.Join(tmp, "client_dir")
	if err := os.MkdirAll(pubDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(clientDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Build a deterministic 512 KiB pseudo-random buffer with a small 512 B edit in the middle
	// so FastCDC reuses >95% of chunks locally and downloads <5% via HTTP Range!
	rng := rand.New(rand.NewPCG(777, 888))
	baseBlob := make([]byte, 512<<10)
	for i := 0; i < len(baseBlob); i += 8 {
		binary.LittleEndian.PutUint64(baseBlob[i:], rng.Uint64())
	}
	newBlob := append([]byte(nil), baseBlob...)
	copy(newBlob[250<<10:], bytes.Repeat([]byte("UPDATED_CHUNK!"), 40))

	movedBlob := bytes.Repeat([]byte("moved static asset content\n"), 2000)

	// Populate local client v1 state
	localSingle := filepath.Join(tmp, "local_single.bin")
	if err := os.WriteFile(localSingle, baseBlob, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(clientDir, "app.bin"), baseBlob, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(clientDir, "old_folder/asset.txt"), movedBlob, 0o644); err != nil {
		// create parent first
		_ = os.MkdirAll(filepath.Join(clientDir, "old_folder"), 0o755)
		if err := os.WriteFile(filepath.Join(clientDir, "old_folder/asset.txt"), movedBlob, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(clientDir, "obsolete.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Populate CDN v2 directory + generate both single-file .zdi and directory .zdmanifest
	if err := os.WriteFile(filepath.Join(pubDir, "app.bin"), newBlob, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pubDir, "new folder"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pubDir, "new folder/asset_renamed.txt"), movedBlob, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pubDir, "notes.txt"), []byte("release v2 notes\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	fIdx, err := BuildHTTPFileIndex(newBlob)
	if err != nil {
		t.Fatalf("BuildHTTPFileIndex: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pubDir, "app.bin"+HTTPFileIdxExt), fIdx, 0o644); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.FileServer(http.Dir(pubDir)))
	defer srv.Close()

	// 1. Single-file HTTP Range Sync
	fStats, err := SyncHTTPFile(srv.URL+"/app.bin", localSingle)
	if err != nil {
		t.Fatalf("SyncHTTPFile: %v", err)
	}
	gotSingle, err := os.ReadFile(localSingle)
	if err != nil || !bytes.Equal(gotSingle, newBlob) {
		t.Fatalf("SyncHTTPFile content mismatch")
	}
	if fStats.RangeBytes >= int64(len(newBlob))/4 || fStats.LocalReusedBytes < int64(len(newBlob))*3/4 {
		t.Fatalf("expected >75%% local chunk reuse via HTTP Range, got %+v", fStats)
	}

	// Remove .zdi before indexing directory so expected tree comparison is clean
	_ = os.Remove(filepath.Join(pubDir, "app.bin"+HTTPFileIdxExt))
	dIdx, err := BuildHTTPDirIndex(pubDir)
	if err != nil {
		t.Fatalf("BuildHTTPDirIndex: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pubDir, HTTPManifestName), dIdx, 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Directory HTTP Range Sync (with URL-escaped spaces in "new folder" and --delete!)
	dStats, err := SyncHTTPDir(srv.URL, clientDir, WithDelete(true), WithWorkers(4))
	if err != nil {
		t.Fatalf("SyncHTTPDir: %v", err)
	}
	if dStats.FilesCloned != 1 || dStats.FilesPatched != 1 {
		t.Fatalf("expected 1 cloned + 1 Range-patched file, got %+v", dStats)
	}
	_ = os.Remove(filepath.Join(pubDir, HTTPManifestName))
	assertTreesEqual(t, pubDir, clientDir)
}

func FuzzDiffPatch(f *testing.F) {
	f.Add([]byte("hello world"), []byte("hello brave new world"))
	f.Add([]byte{}, []byte("from empty"))
	f.Add([]byte("to empty"), []byte{})
	f.Add(bytes.Repeat([]byte{1, 2, 3, 4}, 256), bytes.Repeat([]byte{1, 2, 3, 5}, 260))

	f.Fuzz(func(t *testing.T, oldB, newB []byte) {
		if len(oldB) > 256<<10 || len(newB) > 256<<10 {
			return
		}
		for _, lvl := range []int{LevelFast, LevelDefault} {
			patch, err := Diff(nil, oldB, newB, WithLevel(lvl), WithWorkers(2))
			if err != nil {
				t.Fatalf("Diff lvl=%d: %v", lvl, err)
			}
			got, err := Patch(nil, oldB, patch, WithWorkers(2))
			if err != nil {
				t.Fatalf("Patch lvl=%d: %v", lvl, err)
			}
			if !bytes.Equal(got, newB) {
				t.Fatalf("round-trip mismatch lvl=%d: len(old)=%d len(new)=%d len(got)=%d", lvl, len(oldB), len(newB), len(got))
			}
		}
	})
}
