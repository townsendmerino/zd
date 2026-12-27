package zd_test

import (
	"bytes"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"time"

	"github.com/townsendmerino/zd"
)

func ExampleDiff() {
	oldBin := bytes.Repeat([]byte("v1.0-payload-block-0123456789abcdef\n"), 256)
	newBin := append([]byte(nil), oldBin...)
	copy(newBin[128:], []byte("v2.0-UPDATED-block"))

	patch, err := zd.Diff(nil, oldBin, newBin, zd.WithLevel(zd.LevelDefault))
	if err != nil {
		log.Fatal(err)
	}

	restored, err := zd.Patch(nil, oldBin, patch)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("equal=%v patch<%d\n", bytes.Equal(restored, newBin), 256)
	// Output:
	// equal=true patch<256
}

func ExampleDiffDir() {
	tmp, err := os.MkdirTemp("", "zd-example-dir-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(tmp)

	v1 := filepath.Join(tmp, "v1")
	v2 := filepath.Join(tmp, "v2")
	out := filepath.Join(tmp, "restored")
	_ = os.MkdirAll(v1, 0o755)
	_ = os.MkdirAll(v2, 0o755)

	_ = os.WriteFile(filepath.Join(v1, "config.json"), []byte(`{"version":1}`), 0o644)
	_ = os.WriteFile(filepath.Join(v2, "config.json"), []byte(`{"version":2}`), 0o644)

	bundle, err := zd.DiffDir(v1, v2)
	if err != nil {
		log.Fatal(err)
	}
	if err := zd.PatchDir(v1, out, bundle); err != nil {
		log.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(out, "config.json"))
	fmt.Println(string(got))
	// Output:
	// {"version":2}
}

func ExampleSyncHTTPFile() {
	tmp, err := os.MkdirTemp("", "zd-example-http-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(tmp)

	v1 := bytes.Repeat([]byte("static-cdn-chunk-payload-"), 1024)
	v2 := append([]byte(nil), v1...)
	copy(v2[4096:], []byte("HOTFIX_APPLIED"))

	localFile := filepath.Join(tmp, "app.bin")
	_ = os.WriteFile(localFile, v1, 0o755)

	idxBytes, err := zd.BuildHTTPFileIndex(v2)
	if err != nil {
		log.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app.bin"+zd.HTTPFileIdxExt {
			_, _ = w.Write(idxBytes)
			return
		}
		http.ServeContent(w, r, "app.bin", time.Time{}, bytes.NewReader(v2))
	}))
	defer srv.Close()

	if _, err := zd.SyncHTTPFile(srv.URL+"/app.bin", localFile); err != nil {
		log.Fatal(err)
	}
	got, _ := os.ReadFile(localFile)
	fmt.Println("synced:", bytes.Equal(got, v2))
	// Output:
	// synced: true
}
