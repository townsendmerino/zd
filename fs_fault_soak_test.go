package zd_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/townsendmerino/zd"
)

type zdSoakSpec struct {
	files map[string]zdSoakFile
	dirs  map[string]fs.FileMode
}

type zdSoakFile struct {
	data []byte
	perm fs.FileMode
}

func makeZDWritableCleanup(t *testing.T, root string) {
	t.Helper()
	t.Cleanup(func() {
		makeZDTreeWritable(root)
	})
}

func makeZDTreeWritable(root string) {
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o755)
		} else if d.Type().IsRegular() {
			_ = os.Chmod(p, 0o644)
		}
		return nil
	})
}

func genZDPayload(rng *rand.Rand, kind, size int) []byte {
	b := make([]byte, size)
	switch kind % 4 {
	case 0:
		tokens := []string{"package app\n", "func handle() error {\n", "\treturn nil\n}\n", "// line comment\n"}
		for pos := 0; pos < size; {
			pos += copy(b[pos:], tokens[rng.IntN(len(tokens))])
		}
	case 1:
		v := uint32(rng.Uint32())
		for i := 0; i+4 <= size; i += 4 {
			v += uint32(rng.IntN(17)) - 8
			b[i] = byte(v)
			b[i+1] = byte(v >> 8)
			b[i+2] = byte(v >> 16)
			b[i+3] = byte(v >> 24)
		}
	case 2:
		for i := 0; i+4 <= size; i += 4 {
			if rng.IntN(6) == 0 {
				w := uint32(0x94000000) | (uint32(rng.IntN(2048)) & 0x03ffffff)
				b[i] = byte(w)
				b[i+1] = byte(w >> 8)
				b[i+2] = byte(w >> 16)
				b[i+3] = byte(w >> 24)
			} else {
				b[i] = byte(i * 3)
				b[i+1] = byte(rng.IntN(64))
			}
		}
	default:
		for i := range b {
			b[i] = byte(rng.IntN(160))
		}
	}
	return b
}

func buildZDSoakSpec(rng *rand.Rand, step int, baseDonor []byte) zdSoakSpec {
	spec := zdSoakSpec{
		files: make(map[string]zdSoakFile),
		dirs:  make(map[string]fs.FileMode),
	}

	// Flip "swap" between regular file and occupied directory on most steps, while leaving
	// every 3rd step without a dir->file obstruction so PatchDir's no-delete success path runs too.
	if step%3 == 0 {
		spec.dirs["swap"] = 0o755
		spec.files["swap/swap"] = zdSoakFile{data: bytes.Clone(baseDonor), perm: 0o644}
		spec.dirs["swap_other"] = 0o755
		spec.files["swap_other/swap"] = zdSoakFile{data: bytes.Clone(baseDonor), perm: 0o444}
	} else if step%2 == 0 {
		edited := bytes.Clone(baseDonor)
		if len(edited) > 8192 {
			for k := range 64 {
				edited[4096+k] ^= byte(step + k)
			}
		}
		spec.files["swap"] = zdSoakFile{data: edited, perm: 0o644}
		spec.dirs["swap_other"] = 0o755
		spec.files["swap_other/swap"] = zdSoakFile{data: bytes.Clone(baseDonor), perm: 0o444}
	} else {
		spec.dirs["swap"] = 0o755
		spec.files["swap/swap"] = zdSoakFile{data: bytes.Clone(baseDonor), perm: 0o644}
		spec.files["swap/meta.txt"] = zdSoakFile{data: []byte(fmt.Sprintf("step=%d\n", step)), perm: 0o444}
		spec.files["swap_other"] = zdSoakFile{data: []byte("now a regular file"), perm: 0o644}
	}

	// Case-variant path oscillation to stress case-insensitive APFS/NTFS and case-sensitive ext4 alike.
	caseName := "pkg/Handler.go"
	if step%2 == 1 {
		caseName = "pkg/handler.go"
	}
	spec.dirs["pkg"] = 0o755
	spec.files[caseName] = zdSoakFile{
		data: genZDPayload(rng, 0, 12<<10+rng.IntN(16<<10)),
		perm: 0o644,
	}

	// Read-only directory box on POSIX + duplicate/self-clone files + empty file.
	roPerm := fs.FileMode(0o755)
	if runtime.GOOS != "windows" && step%2 == 0 {
		roPerm = 0o555
	}
	spec.dirs["vault"] = roPerm
	spec.files["vault/config.json"] = zdSoakFile{
		data: []byte(fmt.Sprintf(`{"gen":%d,"mode":"strict"}`, step)),
		perm: 0o444,
	}

	shared := genZDPayload(rng, step+2, 96<<10+rng.IntN(160<<10))
	locA := fmt.Sprintf("mod_%d/bin_a.dat", step%3)
	locB := fmt.Sprintf("mod_%d/bin_b_clone.dat", (step+1)%3)
	spec.dirs[filepath.ToSlash(filepath.Dir(locA))] = 0o755
	spec.dirs[filepath.ToSlash(filepath.Dir(locB))] = 0o755
	spec.files[locA] = zdSoakFile{data: shared, perm: 0o755}
	spec.files[locB] = zdSoakFile{data: bytes.Clone(shared), perm: 0o644}

	if rng.IntN(2) == 0 {
		spec.files["empty.marker"] = zdSoakFile{data: nil, perm: 0o644}
	}
	if rng.IntN(2) == 0 {
		spec.dirs["only_empty_sub/leaf"] = 0o755
	} else {
		spec.files["only_empty_sub"] = zdSoakFile{data: []byte("replaced empty dir subtree"), perm: 0o644}
	}
	return spec
}

func materializeZDTree(t *testing.T, dir string, spec zdSoakSpec) {
	t.Helper()
	makeZDTreeWritable(dir)
	for d := range spec.dirs {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(d)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for rel, f := range spec.files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, f.data, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, f.perm); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS != "windows" {
		for _, depth := range []int{3, 2, 1} {
			for d, perm := range spec.dirs {
				if strings.Count(d, "/")+1 == depth && perm != 0o755 {
					if err := os.Chmod(filepath.Join(dir, filepath.FromSlash(d)), perm); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
}

func verifyZDTreeMatchesSpec(t *testing.T, label, dir string, spec zdSoakSpec, checkExactDelete bool) {
	t.Helper()
	gotFiles := make(map[string][32]byte)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		name := d.Name()
		if strings.HasPrefix(name, ".zd.") && strings.HasSuffix(name, ".tmp") {
			t.Errorf("%s: leaked internal staging/temp file: %s", label, relSlash)
		}
		if name == zd.HTTPManifestName {
			return nil
		}
		if d.Type().IsRegular() {
			b, rErr := os.ReadFile(p)
			if rErr != nil {
				return rErr
			}
			gotFiles[relSlash] = sha256.Sum256(b)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("%s: walk %s: %v", label, dir, err)
	}

	for rel, f := range spec.files {
		want := sha256.Sum256(f.data)
		got, ok := gotFiles[rel]
		if !ok || got != want {
			t.Fatalf("%s: file %q mismatch (exists=%v, gotFiles=%d)", label, rel, ok, len(gotFiles))
		}
	}
	if checkExactDelete && len(gotFiles) != len(spec.files) {
		t.Fatalf("%s: regular file count = %d, want %d", label, len(gotFiles), len(spec.files))
	}
}

type dropStreamWriter struct {
	w    io.Writer
	left int
}

func (d *dropStreamWriter) Write(p []byte) (int, error) {
	if d.left <= 0 {
		return 0, errors.New("injected transport drop")
	}
	if len(p) > d.left {
		n, err := d.w.Write(p[:d.left])
		d.left = 0
		if err != nil {
			return n, err
		}
		return n, errors.New("injected transport drop")
	}
	n, err := d.w.Write(p)
	d.left -= n
	return n, err
}

// TestStatefulTreeTransitionAndFaultSoak drives multi-generation directory transitions
// (file<->dir swaps, case-only renames, read-only 0444/0555 entries, symlinks, FastCDC
// donors, and tight memory budgets) across SyncWire (ZDS2), DiffDir/PatchDir (ZDD1),
// and SyncHTTPDir (ZDHD), injecting mid-transfer drops and verifying clean recovery.
func TestStatefulTreeTransitionAndFaultSoak(t *testing.T) {
	iters := 18
	if testing.Short() {
		iters = 6
	}
	if raw := os.Getenv("SOAK_ITERS"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			iters = v
		}
	}

	rng := rand.New(rand.NewPCG(0xdeadbeef, 0x20261228))
	baseDonor := genZDPayload(rng, 3, 1500<<10) // 1.5 MiB donor so WithMaxMemory(8 MiB) stages or streams cleanly

	wireDst := t.TempDir()
	patchDst := t.TempDir()
	httpDst := t.TempDir()
	makeZDWritableCleanup(t, wireDst)
	makeZDWritableCleanup(t, patchDst)
	makeZDWritableCleanup(t, httpDst)

	initSpec := buildZDSoakSpec(rng, 0, baseDonor)
	materializeZDTree(t, wireDst, initSpec)
	materializeZDTree(t, patchDst, initSpec)
	materializeZDTree(t, httpDst, initSpec)

	// Plant persistent non-obstructing symlinks (including one inside an otherwise-extraneous directory)
	// in all three destinations: WithDelete(true) must preserve them across every single generation!
	symlinksSupported := false
	for _, root := range []string{wireDst, patchDst, httpDst} {
		_ = os.MkdirAll(filepath.Join(root, "keep_links", "sub"), 0o755)
		_ = os.WriteFile(filepath.Join(root, "keep_links", "sub", "stale.txt"), []byte("delete me"), 0o644)
		if err := os.Symlink("../../pkg", filepath.Join(root, "keep_links", "sub", "pkg_link")); err == nil {
			symlinksSupported = true
		}
	}

	for step := 1; step <= iters; step++ {
		src := t.TempDir()
		makeZDWritableCleanup(t, src)
		spec := buildZDSoakSpec(rng, step, baseDonor)
		materializeZDTree(t, src, spec)

		level := (step-1)%3 + 1
		workers := 1 + (step % 4)
		const budget = 8 << 20

		// If symlinks are available, occasionally plant an obstructing directory-target symlink on a
		// target file path in wireDst and patchDst to verify clean removal before writing.
		if symlinksSupported && step%3 == 0 {
			for _, root := range []string{wireDst, patchDst} {
				makeZDTreeWritable(root)
				obsTarget := filepath.Join(root, "empty.marker")
				if _, ok := spec.files["empty.marker"]; ok {
					_ = os.RemoveAll(obsTarget)
					_ = os.Symlink("pkg", obsTarget)
				}
			}
		}

		// 1. SyncWire (ZDS2): First verify ErrDirNotEmpty preflight when WithDelete(false) hits an
		// occupied directory replaced by a file, then inject a mid-stream wire drop, then recover with WithDelete(true).
		makeZDTreeWritable(wireDst)
		if _, err := zd.SyncWire(src, wireDst, zd.WithLevel(level), zd.WithWorkers(workers), zd.WithMaxMemory(budget)); err != nil {
			if !errors.Is(err, zd.ErrDirNotEmpty) {
				t.Fatalf("step %d: SyncWire(no-delete) unexpected error: %v", step, err)
			}
		}

		// Fault injection: drop sender->receiver stream partway through ZDS2 transfer.
		r2sR, r2sW := io.Pipe()
		s2rR, s2rW := io.Pipe()
		recErrCh := make(chan error, 1)
		go func() {
			e := zd.RunReceiver(wireDst, s2rR, r2sW, zd.WithDelete(true), zd.WithWorkers(workers), zd.WithMaxMemory(budget))
			_ = r2sW.CloseWithError(io.ErrClosedPipe)
			_ = s2rR.CloseWithError(io.ErrClosedPipe)
			recErrCh <- e
		}()
		dropAt := 256 + rng.IntN(120<<10)
		_ = zd.RunSender(src, r2sR, &dropStreamWriter{w: s2rW, left: dropAt}, nil, zd.WithLevel(level), zd.WithWorkers(workers), zd.WithMaxMemory(budget))
		_ = s2rW.CloseWithError(io.ErrUnexpectedEOF)
		<-recErrCh

		// Verify zero leaked .zd.donor.*.tmp after aborted receive, then recover cleanly via full SyncWire!
		if ents, err := os.ReadDir(wireDst); err == nil {
			for _, e := range ents {
				if strings.HasPrefix(e.Name(), ".zd.donor.") {
					t.Fatalf("step %d: aborted RunReceiver leaked staged donor %s", step, e.Name())
				}
			}
		}
		if _, err := zd.SyncWire(src, wireDst, zd.WithDelete(true), zd.WithLevel(level), zd.WithWorkers(workers), zd.WithMaxMemory(budget)); err != nil {
			t.Fatalf("step %d: recovery SyncWire failed: %v", step, err)
		}
		verifyZDTreeMatchesSpec(t, fmt.Sprintf("step %d SyncWire", step), wireDst, spec, true)

		// 2. DiffDir + PatchDir in-place (ZDD1): verify ErrDirNotEmpty without delete leaves patchDst
		// intact enough to immediately succeed when retried with WithDelete(true)!
		makeZDTreeWritable(patchDst)
		zdd, err := zd.DiffDir(patchDst, src, zd.WithLevel(level), zd.WithWorkers(workers), zd.WithMaxMemory(budget))
		if err != nil {
			t.Fatalf("step %d: DiffDir: %v", step, err)
		}
		if err := zd.PatchDir(patchDst, patchDst, zdd, zd.WithWorkers(workers), zd.WithMaxMemory(budget)); err != nil {
			if !errors.Is(err, zd.ErrDirNotEmpty) {
				t.Fatalf("step %d: PatchDir(no-delete) unexpected error: %v", step, err)
			}
			// Retry the exact same patch with WithDelete(true): works only if the refused run did zero partial damage!
			if err := zd.PatchDir(patchDst, patchDst, zdd, zd.WithDelete(true), zd.WithWorkers(workers), zd.WithMaxMemory(budget)); err != nil {
				t.Fatalf("step %d: PatchDir retry with WithDelete(true) failed: %v", step, err)
			}
		} else {
			// Prune extraneous files for exact equivalence with src before next generation.
			zddClean, err := zd.DiffDir(patchDst, src, zd.WithLevel(level), zd.WithWorkers(workers), zd.WithMaxMemory(budget))
			if err != nil {
				t.Fatalf("step %d: DiffDir clean: %v", step, err)
			}
			if err := zd.PatchDir(patchDst, patchDst, zddClean, zd.WithDelete(true), zd.WithWorkers(workers), zd.WithMaxMemory(budget)); err != nil {
				t.Fatalf("step %d: PatchDir clean: %v", step, err)
			}
		}
		verifyZDTreeMatchesSpec(t, fmt.Sprintf("step %d PatchDir", step), patchDst, spec, true)

		// 3. BuildHTTPDirIndex + SyncHTTPDir (ZDHD): inject transient HTTP 500 on first Range fetch,
		// then verify clean retry produces exact src tree.
		idxBytes, err := zd.BuildHTTPDirIndex(src, zd.WithLevel(level), zd.WithWorkers(workers), zd.WithMaxMemory(budget))
		if err != nil {
			t.Fatalf("step %d: BuildHTTPDirIndex: %v", step, err)
		}
		if err := os.WriteFile(filepath.Join(src, zd.HTTPManifestName), idxBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		var failFirstRange atomic.Bool
		failFirstRange.Store(true)
		fileSrv := http.FileServer(http.Dir(src))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Header.Get("Range") != "" && failFirstRange.CompareAndSwap(true, false) {
				http.Error(w, "injected range failure", http.StatusInternalServerError)
				return
			}
			fileSrv.ServeHTTP(w, req)
		}))
		makeZDTreeWritable(httpDst)
		_, _ = zd.SyncHTTPDir(srv.URL, httpDst, zd.WithDelete(true), zd.WithWorkers(workers), zd.WithMaxMemory(budget))
		failFirstRange.Store(false)
		if _, err := zd.SyncHTTPDir(srv.URL, httpDst, zd.WithDelete(true), zd.WithWorkers(workers), zd.WithMaxMemory(budget)); err != nil {
			srv.Close()
			t.Fatalf("step %d: recovery SyncHTTPDir failed: %v", step, err)
		}
		srv.Close()
		verifyZDTreeMatchesSpec(t, fmt.Sprintf("step %d SyncHTTPDir", step), httpDst, spec, true)

		if symlinksSupported {
			for _, root := range []string{wireDst, patchDst, httpDst} {
				linkP := filepath.Join(root, "keep_links", "sub", "pkg_link")
				gotTgt, lErr := os.Readlink(linkP)
				if lErr != nil || filepath.ToSlash(gotTgt) != "../../pkg" {
					t.Fatalf("step %d: kept symlink missing in %s: target=%q err=%v", step, root, gotTgt, lErr)
				}
				if _, sErr := os.Lstat(filepath.Join(root, "keep_links", "sub", "stale.txt")); !os.IsNotExist(sErr) {
					t.Fatalf("step %d: extraneous sibling stale.txt survived WithDelete in %s", step, root)
				}
			}
		}
	}
}
