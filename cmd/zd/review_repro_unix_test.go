//go:build unix

package main

// Regression tests for December 2026 review findings that exercise real process signals.

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/townsendmerino/zd"
)

func reproBuildZD(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "zd_bin")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func reproRandBytes(seed uint64, n int) []byte {
	rng := rand.New(rand.NewPCG(seed, 0x7a64))
	b := make([]byte, n)
	for i := 0; i+8 <= n; i += 8 {
		v := rng.Uint64()
		for j := range 8 {
			b[i+j] = byte(v >> (8 * j))
		}
	}
	return b
}

func reproWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// reproStopWhen starts cmd, sends it sig as soon as ready reports true, and waits for it. It
// returns the command's exit error, and nil if the command finished on its own first.
func reproStopWhen(t *testing.T, cmd *exec.Cmd, sig syscall.Signal, ready func() bool) error {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	deadline := time.Now().Add(60 * time.Second)
	for {
		select {
		case err := <-done:
			return err
		default:
		}
		if ready() {
			_ = cmd.Process.Signal(sig)
			return <-done
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			<-done
			t.Fatal("the command never reached the point this test stops it at")
		}
		time.Sleep(200 * time.Microsecond)
	}
}

func reproTempFiles(t *testing.T, root string) []string {
	t.Helper()
	var found []string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasPrefix(d.Name(), ".zd.") {
			rel, _ := filepath.Rel(root, p)
			found = append(found, rel)
		}
		return nil
	})
	return found
}

// reproWritingOutput reports whether dir holds a temporary output file (.zd.<hex>.tmp) that is
// not a staged donor: the receiver has started writing a file's new version.
func reproWritingOutput(dir string) bool {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".zd.") && !strings.HasPrefix(e.Name(), ".zd.donor.") {
			return true
		}
	}
	return false
}

var reproSignals = []struct {
	name     string
	sig      syscall.Signal
	rollback bool // the process gets to run its cleanup, so nothing may be left behind
}{
	{"SIGTERM", syscall.SIGTERM, true},
	{"SIGHUP", syscall.SIGHUP, true},
	{"SIGKILL", syscall.SIGKILL, false},
}

// zd-1. Before any data moves, the receiver renames each old file it will both read from and
// overwrite to .zd.donor.<n>.<hex>.tmp in the destination root (files over 2 MiB, or any size
// once the preload budget is spent). The file's own path stays empty until its new version
// lands. The undo is a deferred function, so it runs on errors, SIGINT and SIGTERM, but not on
// SIGKILL, on SIGHUP from a closed terminal or a dropped SSH session, on an OOM kill or on
// power loss. After any of those the destination has lost the file, and the next run makes it
// permanent: scans skip staged donors and the end-of-run cleanup deletes them, so the file is
// sent again in full, and the dead run's .zd.<hex>.tmp output is never swept.
//
// rsync keeps the old file in place until the new one is complete. A file being updated should
// stay reachable under its own name, with its old or its new content, at every moment, and a
// second run should leave no temporary files. The SIGTERM case passes today and is here as the
// control for the other two.
func TestReproSyncStoppedMidRunKeepsLargeFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary and syncs a 24 MiB file several times")
	}
	bin := reproBuildZD(t)
	oldData := reproRandBytes(1, 24<<20)
	newData := bytes.Clone(oldData)
	copy(newData[8<<20:], "EDIT")
	copy(newData[16<<20:], "EDIT")

	for _, tc := range reproSignals {
		t.Run(tc.name, func(t *testing.T) {
			for attempt := 0; attempt < 5; attempt++ {
				d := t.TempDir()
				src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
				reproWrite(t, filepath.Join(src, "big.bin"), newData)
				reproWrite(t, filepath.Join(dst, "big.bin"), oldData)

				var stderr bytes.Buffer
				cmd := exec.Command(bin, "sync", "-q", src, dst)
				cmd.Stderr = &stderr
				waitErr := reproStopWhen(t, cmd, tc.sig, func() bool { return reproWritingOutput(dst) })
				if waitErr == nil {
					continue // the sync finished before the signal landed: try again
				}

				got, err := os.ReadFile(filepath.Join(dst, "big.bin"))
				switch {
				case err != nil:
					ents, _ := os.ReadDir(dst)
					var names []string
					for _, e := range ents {
						names = append(names, e.Name())
					}
					t.Errorf("after %s mid-sync, big.bin is gone from the destination, which now holds %v", tc.name, names)
				case !bytes.Equal(got, oldData) && !bytes.Equal(got, newData):
					t.Errorf("after %s mid-sync, big.bin holds neither its old nor its new content (%d bytes)", tc.name, len(got))
				}
				if left := reproTempFiles(t, dst); tc.rollback && len(left) > 0 {
					t.Errorf("after %s mid-sync, temporary files were left behind: %v", tc.name, left)
				}
				if t.Failed() {
					t.Logf("zd sync exited with %v; stderr: %s", waitErr, strings.TrimSpace(stderr.String()))
				}

				if out, err := exec.Command(bin, "sync", "-q", src, dst).CombinedOutput(); err != nil {
					t.Fatalf("second sync: %v\n%s", err, out)
				}
				if got, err := os.ReadFile(filepath.Join(dst, "big.bin")); err != nil || !bytes.Equal(got, newData) {
					t.Errorf("after a second sync, big.bin is not the source's: err=%v", err)
				}
				if left := reproTempFiles(t, dst); len(left) > 0 {
					t.Errorf("after a second sync, temporary files from the stopped run are still there: %v", left)
				}
				return
			}
			t.Skip("the sync finished before the signal could land, five times in a row")
		})
	}
}

// zd-1, second part. A file whose content already exists in the destination under another name
// (a rename or a copy, and with zd-4 any metadata-only change) is cloned locally, and the clone
// is written straight to its final name rather than to a temporary file that is renamed when
// complete. Anything reading the destination sees a short file while the copy runs, and a kill
// leaves it truncated under its real name.
func TestReproSyncKilledMidCopyLeavesNoTruncatedFile(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary and syncs a 32 MiB file several times")
	}
	bin := reproBuildZD(t)
	data := reproRandBytes(2, 32<<20)

	for attempt := 0; attempt < 5; attempt++ {
		d := t.TempDir()
		src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
		reproWrite(t, filepath.Join(src, "model.bin"), data)
		reproWrite(t, filepath.Join(src, "copies", "model-copy.bin"), data)
		reproWrite(t, filepath.Join(dst, "model.bin"), data)
		// Same mtime on both sides, so model.bin itself is unchanged and only the copy is new.
		when := time.Unix(1_700_000_000, 0)
		for _, p := range []string{filepath.Join(src, "model.bin"), filepath.Join(dst, "model.bin")} {
			if err := os.Chtimes(p, when, when); err != nil {
				t.Fatal(err)
			}
		}
		target := filepath.Join(dst, "copies", "model-copy.bin")
		cmd := exec.Command(bin, "sync", "-q", src, dst)
		waitErr := reproStopWhen(t, cmd, syscall.SIGKILL, func() bool {
			_, err := os.Lstat(target)
			return err == nil
		})
		if waitErr == nil {
			continue
		}
		fi, err := os.Lstat(target)
		if err != nil {
			continue // killed before the file appeared under its name: nothing to judge
		}
		if fi.Size() != int64(len(data)) {
			t.Fatalf("killed mid-copy, the destination holds copies/model-copy.bin with %d of %d bytes under its final name",
				fi.Size(), len(data))
		}
		if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("killed mid-copy, copies/model-copy.bin has the right size and the wrong content: err=%v", err)
		}
	}
}

// zd-2. `zd dir-patch dir bundle dir` rewrites files in place one at a time. Interrupt it and
// the tree is part old and part new; run the same command again and it fails its base check
// ("base file size or CRC-32C does not match patch"), because the files it already patched no
// longer match the base. zd alone offers no way forward or back.
//
// Running the same command again after Ctrl-C should finish the job, whether the fix is to
// resume (count a file as done when it already matches the target) or to stage every output and
// swap them in at the end.
func TestReproDirPatchInterruptedInPlaceCanBeRunAgain(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary and patches a 50 MiB tree in place")
	}
	bin := reproBuildZD(t)
	tmp := t.TempDir()
	base, target := filepath.Join(tmp, "base"), filepath.Join(tmp, "target")
	const nFiles, fileSize = 200, 256 << 10
	names := make([]string, nFiles)
	baseData := make([][]byte, nFiles)
	targetData := make([][]byte, nFiles)
	for i := range nFiles {
		names[i] = fmt.Sprintf("d%02d/f%03d.bin", i%10, i)
		baseData[i] = reproRandBytes(uint64(100+i), fileSize)
		targetData[i] = append(bytes.Clone(baseData[i]), []byte("appended in the target\n")...)
		copy(targetData[i][4096:], "edited")
		reproWrite(t, filepath.Join(base, names[i]), baseData[i])
		reproWrite(t, filepath.Join(target, names[i]), targetData[i])
	}
	patch, err := zd.DiffDir(base, target, zd.WithLevel(zd.LevelFast))
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(tmp, "patch.zdd")
	if err := os.WriteFile(bundle, patch, 0o644); err != nil {
		t.Fatal(err)
	}

	for attempt := 0; attempt < 5; attempt++ {
		work := filepath.Join(t.TempDir(), "work")
		for i := range nFiles {
			reproWrite(t, filepath.Join(work, names[i]), baseData[i])
		}
		patched := func() int {
			n := 0
			for i := range nFiles {
				if fi, err := os.Stat(filepath.Join(work, names[i])); err == nil && fi.Size() == int64(len(targetData[i])) {
					n++
				}
			}
			return n
		}
		var stderr bytes.Buffer
		cmd := exec.Command(bin, "dir-patch", "-q", work, bundle, work)
		cmd.Stderr = &stderr
		waitErr := reproStopWhen(t, cmd, syscall.SIGINT, func() bool { return patched() >= 5 })
		if waitErr == nil {
			continue // the patch finished before the interrupt landed: try again
		}
		t.Logf("interrupted with %d of %d files patched (%v)", patched(), nFiles, waitErr)

		if out, err := exec.Command(bin, "dir-patch", "-q", work, bundle, work).CombinedOutput(); err != nil {
			t.Fatalf("running the same dir-patch again after the interrupt: %v\n%s", err, strings.TrimSpace(string(out)))
		}
		wrong := 0
		for i := range nFiles {
			if got, err := os.ReadFile(filepath.Join(work, names[i])); err != nil || !bytes.Equal(got, targetData[i]) {
				wrong++
			}
		}
		if wrong > 0 {
			t.Errorf("after the second run, %d of %d files do not match the target", wrong, nFiles)
		}
		if left := reproTempFiles(t, work); len(left) > 0 {
			t.Errorf("after the second run, temporary files are left: %v", left)
		}
		return
	}
	t.Skip("the patch finished before the interrupt could land, five times in a row")
}
