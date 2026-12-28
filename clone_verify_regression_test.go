package zd

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A clone whose source no longer matches the expected CRC must fail without touching what is
// already at the destination. The copy used to be renamed over the destination first and the
// caller then removed it, so a failed sync destroyed the user's previous version of the file.
func TestCopyFileVerifiesBeforeReplacingDestination(t *testing.T) {
	sentinel := errors.New("mismatch sentinel")
	const precious = "PRECIOUS previous version"
	for _, tc := range []struct {
		name string
		size int
	}{
		{"buffered", 4 << 10},
		{"streamed", scanScratchSize + 4096},
	} {
		for _, known := range []bool{false, true} {
			dir := t.TempDir()
			src := make([]byte, tc.size)
			rng := rand.New(rand.NewPCG(1, uint64(tc.size)))
			for i := range src {
				src[i] = byte(rng.Uint32())
			}
			if err := os.WriteFile(filepath.Join(dir, "donor.bin"), src, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "target.bin"), []byte(precious), 0o644); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			var tr *destAliasTracker
			if known {
				tr = &destAliasTracker{knownExistingFiles: map[string]bool{"target.bin": true}}
			}

			err = copyFileInPreparedDir(root, "donor.bin", uint64(len(src)), crc32c(src)^1, sentinel, root, ".", "target.bin", 0o644, 1700000000, tr)
			if !errors.Is(err, sentinel) {
				t.Fatalf("%s known=%v: got %v, want the mismatch error", tc.name, known, err)
			}
			got, rErr := os.ReadFile(filepath.Join(dir, "target.bin"))
			if rErr != nil || string(got) != precious {
				t.Fatalf("%s known=%v: destination was not preserved (err=%v, %d bytes)", tc.name, known, rErr, len(got))
			}
			if ents, _ := os.ReadDir(dir); len(ents) != 2 {
				t.Fatalf("%s known=%v: %d entries left behind, want 2", tc.name, known, len(ents))
			}

			if known {
				tr = &destAliasTracker{knownExistingFiles: map[string]bool{"target.bin": true}}
			}
			if err := copyFileInPreparedDir(root, "donor.bin", uint64(len(src)), crc32c(src), sentinel, root, ".", "target.bin", 0o644, 1700000000, tr); err != nil {
				t.Fatalf("%s known=%v: matching copy failed: %v", tc.name, known, err)
			}
			if got, _ := os.ReadFile(filepath.Join(dir, "target.bin")); !bytes.Equal(got, src) {
				t.Fatalf("%s known=%v: matching copy produced wrong content", tc.name, known)
			}
		}
	}
}

// End to end: the local donor changes (same size) after it was scanned but before it is cloned.
// The sync must fail and leave the old target in place.
func TestSyncHTTPDirDonorChangedKeepsOldTarget(t *testing.T) {
	d := t.TempDir()
	pub, dst := filepath.Join(d, "pub"), filepath.Join(d, "dst")
	for _, p := range []string{pub, dst} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	x := make([]byte, 300000)
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range x {
		x[i] = byte(rng.Uint32())
	}
	if err := os.WriteFile(filepath.Join(pub, "target.bin"), x, 0o644); err != nil {
		t.Fatal(err)
	}
	idx, err := BuildHTTPDirIndex(pub)
	if err != nil {
		t.Fatal(err)
	}
	const precious = "PRECIOUS previous version of target"
	os.WriteFile(filepath.Join(dst, "donor.bin"), x, 0o644)
	os.WriteFile(filepath.Join(dst, "target.bin"), []byte(precious), 0o644)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/"+HTTPManifestName {
			http.NotFound(w, req)
			return
		}
		time.Sleep(700 * time.Millisecond) // let the local scan record the donor first
		x2 := bytes.Clone(x)
		x2[1000] ^= 0xff
		os.WriteFile(filepath.Join(dst, "donor.bin"), x2, 0o644)
		w.Write(idx)
	}))
	defer srv.Close()

	if _, err := SyncHTTPDir(srv.URL, dst); err == nil {
		t.Fatal("sync succeeded although the donor no longer matches")
	}
	got, rErr := os.ReadFile(filepath.Join(dst, "target.bin"))
	if rErr != nil || string(got) != precious {
		t.Fatalf("failed sync destroyed the existing target (err=%v, %d bytes)", rErr, len(got))
	}
}
