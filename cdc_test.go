package zd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func splitFastCDCScalarRef(data []byte, targetBits uint) []cdcSpan {
	n := len(data)
	if n == 0 {
		return nil
	}
	avg := 1 << targetBits
	minC := max(256, avg>>2)
	maxC := avg << 2
	if n <= minC {
		return []cdcSpan{{off: 0, len: n, digest: digest128(data)}}
	}

	maskS := ((uint64(1) << (targetBits + 1)) - 1) << (64 - (targetBits + 1))
	maskL := ((uint64(1) << (targetBits - 1)) - 1) << (64 - (targetBits - 1))
	gt := &cdcGear

	var out []cdcSpan
	pos := 0
	for pos < n {
		rem := n - pos
		if rem <= minC {
			out = append(out, cdcSpan{off: pos, len: rem, digest: digest128(data[pos:])})
			break
		}
		limit := min(n, pos+maxC)
		normPivot := min(limit, pos+avg)
		var h uint64
		warm := max(pos, pos+minC-32)
		for i := warm; i < pos+minC; i++ {
			h = (h << 1) + gt[data[i]]
		}
		cut := limit
		i := pos + minC
		for ; i < normPivot; i++ {
			h = (h << 1) + gt[data[i]]
			if (h & maskS) == 0 {
				cut = i + 1
				break
			}
		}
		if cut == limit {
			for ; i < limit; i++ {
				h = (h << 1) + gt[data[i]]
				if (h & maskL) == 0 {
					cut = i + 1
					break
				}
			}
		}
		out = append(out, cdcSpan{off: pos, len: cut - pos, digest: digest128(data[pos:cut])})
		pos = cut
	}
	return out
}

func TestFastCDCUnrolledMatchesScalarAndStream(t *testing.T) {
	rng := rand.New(rand.NewPCG(9001, 2027))
	randBuf := make([]byte, (1<<20)+37)
	for i := 0; i+8 <= len(randBuf); i += 8 {
		binary.LittleEndian.PutUint64(randBuf[i:], rng.Uint64())
	}
	for i := len(randBuf) &^ 7; i < len(randBuf); i++ {
		randBuf[i] = byte(rng.Uint32())
	}

	tmp := t.TempDir()
	root, err := os.OpenRoot(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	corpora := [][]byte{
		nil,
		{0x42},
		randBuf[:255],
		randBuf[:256],
		randBuf[:257],
		randBuf[:259],
		randBuf[:1023],
		randBuf[:1024],
		randBuf[:1027],
		randBuf[:4095],
		randBuf[:4099],
		bytes.Repeat([]byte{0x00}, 100<<10),
		bytes.Repeat([]byte("abcd1234xyz"), 9000),
		randBuf,
	}

	for cIdx, buf := range corpora {
		relName := "sample.bin"
		if err := os.WriteFile(filepath.Join(tmp, relName), buf, 0o644); err != nil {
			t.Fatal(err)
		}
		for _, bits := range []uint{8, 10, 11, 12, 13, 15, 16} {
			want := splitFastCDCScalarRef(buf, bits)
			got := splitFastCDC(buf, bits)
			if !slices.Equal(want, got) {
				t.Fatalf("corpus %d (len=%d) bits=%d: splitFastCDC mismatch: got %d spans, want %d spans",
					cIdx, len(buf), bits, len(got), len(want))
			}

			var streamed []cdcSpan
			if err := streamFastCDCFile(root, relName, uint64(len(buf)), bits, func(off, length int, dg [16]byte) {
				streamed = append(streamed, cdcSpan{off: off, len: length, digest: dg})
			}); err != nil {
				t.Fatalf("streamFastCDCFile corpus %d bits=%d: %v", cIdx, bits, err)
			}
			if !slices.Equal(want, streamed) {
				t.Fatalf("corpus %d (len=%d) bits=%d: streamFastCDCFile mismatch: got %d spans, want %d spans",
					cIdx, len(buf), bits, len(streamed), len(want))
			}
		}
	}
}

func TestContextCancellationAllTreeAndTransportOps(t *testing.T) {
	tmp := t.TempDir()
	d1 := filepath.Join(tmp, "d1")
	d2 := filepath.Join(tmp, "d2")
	for _, d := range []string{d1, d2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(d1, "a.txt"), bytes.Repeat([]byte("old\n"), 512), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d2, "a.txt"), bytes.Repeat([]byte("new\n"), 512), 0o644); err != nil {
		t.Fatal(err)
	}

	validPatch, err := DiffDir(d1, d2)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	cfg := applyOptions([]Option{WithContext(ctx)})
	if _, err := walkTreeMeta(d1, cfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("walkTreeMeta expected context.Canceled, got %v", err)
	}
	if _, err := scanTree(d1, false, cfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("scanTree expected context.Canceled, got %v", err)
	}
	if _, err := DiffDir(d1, d2, WithContext(ctx)); !errors.Is(err, context.Canceled) {
		t.Fatalf("DiffDir expected context.Canceled, got %v", err)
	}
	if err := PatchDir(d1, filepath.Join(tmp, "out"), validPatch, WithContext(ctx)); !errors.Is(err, context.Canceled) {
		t.Fatalf("PatchDir expected context.Canceled, got %v", err)
	}
	if err := RunReceiver(d1, bytes.NewReader(nil), &bytes.Buffer{}, WithContext(ctx)); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunReceiver expected context.Canceled, got %v", err)
	}
	if err := RunSender(d2, bytes.NewReader(nil), &bytes.Buffer{}, nil, WithContext(ctx)); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunSender expected context.Canceled, got %v", err)
	}
	if _, err := BuildHTTPDirIndex(d2, WithContext(ctx)); !errors.Is(err, context.Canceled) {
		t.Fatalf("BuildHTTPDirIndex expected context.Canceled, got %v", err)
	}
	if _, err := SyncHTTPDir("http://127.0.0.1:9", d1, WithContext(ctx)); !errors.Is(err, context.Canceled) {
		t.Fatalf("SyncHTTPDir expected context.Canceled, got %v", err)
	}
	if _, err := SyncSSH("host:/remote", d1, WithContext(ctx)); !errors.Is(err, context.Canceled) {
		t.Fatalf("SyncSSH expected context.Canceled, got %v", err)
	}
}

func TestHTTPDirInPlaceSwapAndTypeConflicts(t *testing.T) {
	tmp := t.TempDir()
	pubDir := filepath.Join(tmp, "pub")
	dstDir := filepath.Join(tmp, "dst")
	for _, d := range []string{pubDir, dstDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	blobA := bytes.Repeat([]byte("SWAP_PAYLOAD_ALPHA_12345\n"), 400)
	blobB := bytes.Repeat([]byte("SWAP_PAYLOAD_BRAVO_67890\n"), 400)

	// In dstDir: swap/a.txt has blobA, swap/b.txt has blobB, file_to_dir is a file, dir_to_file/x.txt is a dir.
	_ = os.MkdirAll(filepath.Join(dstDir, "swap"), 0o755)
	_ = os.WriteFile(filepath.Join(dstDir, "swap/a.txt"), blobA, 0o644)
	_ = os.WriteFile(filepath.Join(dstDir, "swap/b.txt"), blobB, 0o644)
	_ = os.WriteFile(filepath.Join(dstDir, "file_to_dir"), []byte("was file"), 0o644)
	_ = os.MkdirAll(filepath.Join(dstDir, "dir_to_file"), 0o755)
	_ = os.WriteFile(filepath.Join(dstDir, "dir_to_file/x.txt"), []byte("inside old dir"), 0o644)

	// In pubDir: swap/a.txt has blobB, swap/b.txt has blobA, file_to_dir/c.txt is a dir, dir_to_file is a file.
	_ = os.MkdirAll(filepath.Join(pubDir, "swap"), 0o755)
	_ = os.WriteFile(filepath.Join(pubDir, "swap/a.txt"), blobB, 0o644)
	_ = os.WriteFile(filepath.Join(pubDir, "swap/b.txt"), blobA, 0o644)
	_ = os.MkdirAll(filepath.Join(pubDir, "file_to_dir"), 0o755)
	_ = os.WriteFile(filepath.Join(pubDir, "file_to_dir/c.txt"), []byte("now in dir"), 0o644)
	_ = os.WriteFile(filepath.Join(pubDir, "dir_to_file"), []byte("now a file"), 0o644)

	man, err := BuildHTTPDirIndex(pubDir)
	if err != nil {
		t.Fatal(err)
	}
	httpFS := http.FileServer(http.Dir(pubDir))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/"+HTTPManifestName {
			_, _ = w.Write(man)
			return
		}
		httpFS.ServeHTTP(w, r)
	}))
	defer srv.Close()

	st, err := SyncHTTPDir(srv.URL, dstDir, WithDelete(true), WithWorkers(4))
	if err != nil {
		t.Fatalf("SyncHTTPDir swap + type transitions: %v", err)
	}
	if st.FilesCloned != 2 {
		t.Fatalf("expected 2 swapped files cloned locally, got %+v", st)
	}
	assertTreesEqual(t, pubDir, dstDir)
}
