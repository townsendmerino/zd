package zd

// Regression tests for findings from the December 2026 correctness review. The tests that need
// Unix permissions or signals are in review_repro_unix_test.go,
// review_repro_permissions_unix_test.go, and cmd/zd/review_repro_unix_test.go.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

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

// reproSnapshot maps every path under root to its content, or to "<dir>".
func reproSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	snap := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		switch {
		case rel == ".":
		case d.IsDir():
			snap[filepath.ToSlash(rel)] = "<dir>"
		default:
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			snap[filepath.ToSlash(rel)] = string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func reproSnapshotDiff(before, after map[string]string) (lost, added, changed []string) {
	for p, b := range before {
		if a, ok := after[p]; !ok {
			lost = append(lost, p)
		} else if a != b {
			changed = append(changed, p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			added = append(added, p)
		}
	}
	slices.Sort(lost)
	slices.Sort(added)
	slices.Sort(changed)
	return lost, added, changed
}

// zd-2. PatchDir with outDir == oldDir rewrites files one at a time. If the run is interrupted
// the tree is part old and part new, and a second run then fails its base check, because the
// files already patched no longer match the base. zd alone offers no way forward or back.
//
// This is the state such a run leaves, built by hand: a third of the files already hold their
// target content. The review's first suggestion was to make the patch resumable by counting a
// file as done when it fails base verification but already has the target's size and CRC-32C;
// this test is for that fix. cmd/zd has the end-to-end version, which also passes if the fix is
// to stage every output and swap them in at the end.
func TestReproPatchDirInPlaceFinishesAPartlyPatchedTree(t *testing.T) {
	d := t.TempDir()
	base, target, work := filepath.Join(d, "base"), filepath.Join(d, "target"), filepath.Join(d, "work")
	const n = 24
	names := make([]string, n)
	targetData := make([][]byte, n)
	for i := range n {
		names[i] = fmt.Sprintf("dir%d/f%02d.bin", i%3, i)
		old := reproRandBytes(uint64(i+1), 64<<10)
		nw := append(bytes.Clone(old), []byte("appended in the target\n")...)
		copy(nw[1000:], "edited")
		targetData[i] = nw
		mustWrite(t, filepath.Join(base, names[i]), string(old))
		mustWrite(t, filepath.Join(work, names[i]), string(old))
		mustWrite(t, filepath.Join(target, names[i]), string(nw))
	}
	patch, err := DiffDir(base, target, WithLevel(LevelFast))
	if err != nil {
		t.Fatal(err)
	}
	for i := range n / 3 {
		mustWrite(t, filepath.Join(work, names[i]), string(targetData[i]))
	}
	if err := PatchDir(work, work, patch); err != nil {
		t.Fatalf("applying the bundle to a tree that an earlier run had patched a third of: %v", err)
	}
	assertTreesEqual(t, target, work)
}

// zd-3. SyncWire has no check that one tree lies inside the other, although PatchDir has one
// (checkPatchDirContainment). With the source inside the destination and WithDelete set, the
// receiver deletes everything the source does not have, which includes the source directory
// itself: `zd sync --delete proj/build proj` exits 0 and leaves proj holding only the build
// output. With the destination inside the source, the sync copies the tree into itself.
func TestReproSyncRefusesTreesThatContainEachOther(t *testing.T) {

	t.Run("source inside destination with delete", func(t *testing.T) {
		proj := filepath.Join(t.TempDir(), "proj")
		mustWrite(t, filepath.Join(proj, "main.go"), "package main\n")
		mustWrite(t, filepath.Join(proj, "README"), "the only copy of the README\n")
		mustWrite(t, filepath.Join(proj, "build", "out.bin"), "build output\n")
		before := reproSnapshot(t, proj)
		_, err := SyncWire(filepath.Join(proj, "build"), proj, WithDelete(true))
		if err == nil {
			t.Errorf("syncing proj/build into proj with delete reported success")
		}
		lost, added, changed := reproSnapshotDiff(before, reproSnapshot(t, proj))
		if len(lost)+len(added)+len(changed) > 0 {
			t.Errorf("the tree was modified: lost %v, added %v, changed %v", lost, added, changed)
		}
	})

	t.Run("destination inside source", func(t *testing.T) {
		proj := filepath.Join(t.TempDir(), "proj")
		mustWrite(t, filepath.Join(proj, "main.go"), "package main\n")
		mustWrite(t, filepath.Join(proj, "docs", "notes.txt"), "notes\n")
		before := reproSnapshot(t, proj)
		_, err := SyncWire(proj, filepath.Join(proj, "backup"))
		if err == nil {
			t.Errorf("syncing proj into proj/backup reported success")
		}
		lost, added, changed := reproSnapshotDiff(before, reproSnapshot(t, proj))
		if len(lost)+len(added)+len(changed) > 0 {
			t.Errorf("the tree was modified: lost %v, added %v, changed %v", lost, added, changed)
		}
	})
}

// reproSyncThroughProxy joins a real sender and a real receiver through a proxy that decodes
// every frame and hands its payload to onFrame, which returns the payload to pass on. frame
// counts from zero in each direction. If the two ends have not both returned within timeout,
// finished is false and the pipes are torn down to release them.
func reproSyncThroughProxy(t *testing.T, src, dst string, timeout time.Duration,
	onFrame func(senderToReceiver bool, frame int, payload []byte) []byte) (sendErr, recvErr error, finished bool) {
	t.Helper()
	ctx := context.Background()
	sOutR, sOutW := io.Pipe() // sender   -> proxy
	rInR, rInW := io.Pipe()   // proxy    -> receiver
	rOutR, rOutW := io.Pipe() // receiver -> proxy
	sInR, sInW := io.Pipe()   // proxy    -> sender

	var proxies sync.WaitGroup
	proxy := func(in *io.PipeReader, out *io.PipeWriter, senderToReceiver bool) {
		defer proxies.Done()
		defer func() { _ = in.CloseWithError(io.ErrClosedPipe) }()
		for frame := 0; ; frame++ {
			payload, err := readFrame(ctx, in, 64<<20, 1)
			if err != nil {
				_ = out.CloseWithError(io.ErrUnexpectedEOF)
				return
			}
			payload = onFrame(senderToReceiver, frame, payload)
			if err := writeFrame(ctx, out, payload, LevelFast, false, false, 1); err != nil {
				return
			}
		}
	}
	proxies.Add(2)
	go proxy(sOutR, rInW, true)
	go proxy(rOutR, sInW, false)

	var ends sync.WaitGroup
	ends.Add(2)
	go func() {
		defer ends.Done()
		recvErr = RunReceiver(dst, rInR, rOutW)
		_ = rOutW.Close()
		_ = rInR.CloseWithError(io.ErrClosedPipe)
	}()
	go func() {
		defer ends.Done()
		sendErr = RunSender(src, sInR, sOutW, nil)
		_ = sOutW.Close()
		_ = sInR.CloseWithError(io.ErrClosedPipe)
	}()
	done := make(chan struct{})
	go func() { ends.Wait(); close(done) }()

	select {
	case <-done:
		finished = true
	case <-time.After(timeout):
		for _, w := range []*io.PipeWriter{sOutW, rInW, rOutW, sInW} {
			_ = w.CloseWithError(io.ErrClosedPipe)
		}
		<-done
	}
	_ = sOutR.CloseWithError(io.ErrClosedPipe)
	_ = rOutR.CloseWithError(io.ErrClosedPipe)
	proxies.Wait()
	return sendErr, recvErr, finished
}

// zd-6. The receiver treats any plan frame that does not start with the ZDS2 magic as a legacy
// V1 recipe and waits for two more frames before it looks at the recipe at all. A V2 sender
// with nothing to transfer sends one more frame and then waits for the receiver's
// acknowledgment. The wire protocol has no I/O timeout, so the two ends wait on each other for
// good. A peer that speaks a newer plan version would do this, and the review's frame-mutating
// proxy did. Both ends should give up promptly instead, whether by rejecting the unknown magic
// or by timing out.
func TestReproUnknownPlanMagicDoesNotLeaveBothEndsWaiting(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
	when := time.Unix(1_700_000_000, 0)
	for _, root := range []string{src, dst} {
		mustWrite(t, filepath.Join(root, "same.txt"), "identical on both sides\n")
		if err := os.Chtimes(filepath.Join(root, "same.txt"), when, when); err != nil {
			t.Fatal(err)
		}
	}
	damaged := false
	sendErr, recvErr, finished := reproSyncThroughProxy(t, src, dst, 5*time.Second,
		func(senderToReceiver bool, frame int, payload []byte) []byte {
			if senderToReceiver && frame == 1 && bytes.HasPrefix(payload, []byte(syncPlanV2Magic)) {
				damaged = true
				payload = bytes.Clone(payload)
				payload[3] = '9' // "ZDS2" -> "ZDS9"
			}
			return payload
		})
	if !damaged {
		t.Fatal("the sender's second frame is no longer the V2 plan: point this test at the frame that is")
	}
	if !finished {
		t.Errorf("sender and receiver were still waiting on each other after 5 s")
	} else if recvErr == nil {
		t.Errorf("the receiver accepted a plan with an unknown magic (sender: %v)", sendErr)
	}
}

// zd-6. A source file that changes between the sender's scan and its transfer makes the sender
// return an error ("concurrent file modification", or the base-mismatch error when the size
// changed) and the whole sync fails, so one busy log file keeps every other file from arriving. rsync warns about such a file and carries on. The review
// listed this as a behavior to document at least; this test is for changing it. If the
// decision is to keep the abort, turn it into a test that pins the error.
func TestReproChangedSourceFileDoesNotStopTheOtherFiles(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
	others := map[string]string{
		"b/steady.bin": string(reproRandBytes(7, 200<<10)),
		"c/notes.txt":  "a file nobody is writing to\n",
	}
	busy := filepath.Join(src, "a-busy.log")
	mustWrite(t, busy, "line 1\nline 2\n")
	for rel, data := range others {
		mustWrite(t, filepath.Join(src, filepath.FromSlash(rel)), data)
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	appended := false
	sendErr, recvErr, finished := reproSyncThroughProxy(t, src, dst, 30*time.Second,
		func(senderToReceiver bool, frame int, payload []byte) []byte {
			// The receiver's second frame goes out after the sender has scanned its tree
			// and before it reads any file content.
			if !senderToReceiver && frame == 1 {
				f, err := os.OpenFile(busy, os.O_APPEND|os.O_WRONLY, 0)
				if err == nil {
					_, err = f.WriteString("line 3, written while the sync was running\n")
					_ = f.Close()
				}
				appended = err == nil
			}
			return payload
		})
	if !appended {
		t.Fatal("the busy file was never appended to: the frame order has changed, update this test")
	}
	if !finished {
		t.Fatal("sync did not finish within 30 s")
	}
	got := reproSnapshot(t, dst)
	var missing []string
	for rel, data := range others {
		if got[rel] != data {
			missing = append(missing, rel)
		}
	}
	slices.Sort(missing)
	if len(missing) > 0 {
		t.Errorf("a-busy.log changed mid-run and %v did not arrive (sender: %v, receiver: %v; destination holds %v)",
			missing, sendErr, recvErr, slices.Sorted(maps.Keys(got)))
	}
}

func TestReproWireIdleIOTimeoutUnblocksStalledPeer(t *testing.T) {
	d := t.TempDir()
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()

	err := RunReceiver(d, r, io.Discard, WithIOTimeout(80*time.Millisecond))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded from stalled wire stream, got %v", err)
	}
}
