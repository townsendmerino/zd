package zd

import (
	"errors"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type failAfterWriter struct {
	w io.Writer
	n int
}

func (f *failAfterWriter) Write(p []byte) (int, error) {
	if f.n -= len(p); f.n < 0 {
		return 0, errors.New("link dropped")
	}
	return f.w.Write(p)
}

func stagedDonorsIn(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".zd.donor.") {
			out = append(out, e.Name())
		}
	}
	return out
}

// A receive that fails after staging a large donor whose path has since become a directory
// used to leave .zd.donor.<n>.<rand>.tmp, a full copy of the old file, in the destination
// root. Scans skip that name, so no later sync without WithDelete ever removed it.
func TestFailedReceiveDoesNotLeakStagedDonor(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
	big := make([]byte, 3<<20)
	rand.New(rand.NewSource(3)).Read(big)
	mustWrite(t, filepath.Join(dst, "p"), string(big)) // old: regular file "p"
	mustWrite(t, filepath.Join(src, "p", "a.txt"), "small")
	big2 := append([]byte{}, big...)
	rand.New(rand.NewSource(4)).Read(big2[1<<20 : 2<<20])
	mustWrite(t, filepath.Join(src, "p", "p"), string(big2)) // same basename: old "p" becomes the donor

	r2sR, r2sW := io.Pipe()
	s2rR, s2rW := io.Pipe()
	errc := make(chan error, 1)
	go func() {
		e := RunReceiver(dst, s2rR, r2sW, WithMaxMemory(8<<20))
		r2sW.CloseWithError(io.ErrClosedPipe)
		s2rR.CloseWithError(io.ErrClosedPipe)
		errc <- e
	}()
	sErr := RunSender(src, r2sR, &failAfterWriter{w: s2rW, n: 600 << 10}, nil, WithMaxMemory(8<<20))
	s2rW.CloseWithError(io.ErrUnexpectedEOF)
	rErr := <-errc
	if sErr == nil || rErr == nil {
		t.Fatalf("sync was meant to fail part-way: sender err=%v receiver err=%v", sErr, rErr)
	}
	if left := stagedDonorsIn(t, dst); len(left) != 0 {
		t.Errorf("failed receive left staged donors behind: %v", left)
	}
}

// A receive killed outright cannot clean up after itself; the next successful one must.
func TestSyncRemovesStaleStagedDonor(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
	mustWrite(t, filepath.Join(src, "a.txt"), "hello")
	mustWrite(t, filepath.Join(dst, ".zd.donor.0.0123456789abcdef.tmp"), "stale donor")
	mustWrite(t, filepath.Join(dst, "unrelated.txt"), "keep me")
	if _, err := SyncWire(src, dst); err != nil {
		t.Fatal(err)
	}
	if left := stagedDonorsIn(t, dst); len(left) != 0 {
		t.Errorf("stale staged donors survived a successful sync: %v", left)
	}
	if _, err := os.Stat(filepath.Join(dst, "unrelated.txt")); err != nil {
		t.Errorf("sync without delete removed an unrelated file: %v", err)
	}
}
