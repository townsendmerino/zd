package zd

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSonnetWhiteboxDialSSRFAndDeferredPrune(t *testing.T) {
	t.Run("dial_time_ssrf_blocks_localhost_dot_and_127_1_redirects", func(t *testing.T) {
		var hit atomic.Bool
		localVictim := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hit.Store(true)
			w.WriteHeader(http.StatusOK)
		}))
		defer localVictim.Close()

		client := defaultSafeHTTPClient()

		// 1. CheckRedirect blocks trailing-dot "localhost." and ".localhost." immediately.
		origReq, _ := http.NewRequest(http.MethodGet, "https://cdn.example.com/file.bin", nil)
		for _, badURL := range []string{
			"https://localhost./secret",
			"https://sub.localhost./secret",
			"https://127.0.0.1/secret",
		} {
			rReq, _ := http.NewRequest(http.MethodGet, badURL, nil)
			err := client.CheckRedirect(rReq, []*http.Request{origReq})
			if err == nil || !strings.Contains(err.Error(), "private/loopback") {
				t.Fatalf("CheckRedirect(%s): got err=%v, want private/loopback rejection", badURL, err)
			}
		}

		// 2. When a cross-origin redirect from http://cdn.example.com targets a shorthand IP like 127.1
		// (which net.ParseIP returns nil for!), CheckRedirect attaches blockPrivateDialCtxKey and
		// DialContext's Control callback aborts BEFORE connect()!
		httpOrigReq, _ := http.NewRequest(http.MethodGet, "http://cdn.example.com/file.bin", nil)
		dnsRebindReq, _ := http.NewRequest(http.MethodGet, strings.Replace(localVictim.URL, "127.0.0.1", "127.1", 1), nil)
		if err := client.CheckRedirect(dnsRebindReq, []*http.Request{httpOrigReq}); err != nil {
			t.Fatalf("expected CheckRedirect on 127.1 to defer to dial-time guard, got: %v", err)
		}
		_, err := client.Do(dnsRebindReq)
		if err == nil || !strings.Contains(err.Error(), "private/loopback") {
			t.Fatalf("dial-time Control failed to block 127.1 -> 127.0.0.1: err=%v", err)
		}
		if hit.Load() {
			t.Fatal("victim server on 127.0.0.1 received TCP request despite SSRF dial guard!")
		}

		// Also test direct guarded dial against localVictim.URL (simulating DNS rebinding from public.example -> 127.0.0.1).
		rebindCtx := context.WithValue(context.Background(), blockPrivateDialCtxKey{}, true)
		rebindReq, _ := http.NewRequestWithContext(rebindCtx, http.MethodGet, localVictim.URL, nil)
		_, err = client.Do(rebindReq)
		if err == nil || !strings.Contains(err.Error(), "private/loopback") {
			t.Fatalf("DNS-rebinding dial guard failed: err=%v", err)
		}
		if hit.Load() {
			t.Fatal("victim server was reached on simulated DNS rebinding!")
		}
	})

	t.Run("failed_patchdir_with_delete_does_not_pre_prune_extraneous", func(t *testing.T) {
		oldDir := t.TempDir()
		newDir := t.TempDir()
		payloadOld := bytes.Repeat([]byte("alpha-bravo-charlie-"), 300)
		payloadNew := bytes.Repeat([]byte("alpha-bravo-DELTA---"), 300)
		if err := os.WriteFile(filepath.Join(oldDir, "app.bin"), payloadOld, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(newDir, "app.bin"), payloadNew, 0o644); err != nil {
			t.Fatal(err)
		}
		v2, err := DiffDir(oldDir, newDir, WithLevel(1))
		if err != nil {
			t.Fatal(err)
		}

		// Strip ZDD1\x00\x02 32-byte SHA-256 trailer into a legacy ZDD1\x00\x01 bundle, decompress its 6 streams,
		// corrupt the last byte of ctrlAll (so applySingleWindowDelta fails during execFileJob!), and re-pack as ZDD1\x00\x01.
		v1Body := bytes.Clone(v2[:len(v2)-32])
		copy(v1Body[:6], dirPatchMagicV1)
		pos := len(dirPatchMagicV1)
		var rawLens, compLens [6]int
		for k := range 6 {
			rL, p1, _ := readUvar(v1Body, pos)
			cL, p2, _ := readUvar(v1Body, p1)
			rawLens[k], compLens[k] = int(rL), int(cL)
			pos = p2
		}
		var specs [6]compStreamSpec
		for k := range 6 {
			specs[k] = compStreamSpec{src: v1Body[pos : pos+compLens[k]], expectedTotal: rawLens[k]}
			pos += compLens[k]
		}
		dec, err := decompressStreams(specs[:], defaultMaxMemory, 1, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Corrupt ctrl stream (stream 1) so delta application fails inside execFileJob.
		dec[1] = append(dec[1], 0xff, 0xff, 0xff)
		var encSpecs [6]rawStreamSpec
		for k := range 6 {
			encSpecs[k] = rawStreamSpec{data: dec[k]}
		}
		recomp, err := compressStreams(encSpecs[:], LevelFast, 1, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		var badV1 []byte
		badV1 = append(badV1, dirPatchMagicV1...)
		for k := range 6 {
			badV1 = putUvar(badV1, uint64(len(dec[k])))
			badV1 = putUvar(badV1, uint64(len(recomp[k])))
		}
		for k := range 6 {
			badV1 = append(badV1, recomp[k]...)
		}

		// Create in-place target directory with an extra file that --delete would prune on success;
		// wait: walkTreeMeta checks oldDir, so pass oldDir (clean) and outDir (containing app.bin + extra.txt)!
		outDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(outDir, "app.bin"), payloadOld, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outDir, "extra_keep.txt"), []byte("must-not-be-deleted-on-fail"), 0o644); err != nil {
			t.Fatal(err)
		}
		err = PatchDir(oldDir, outDir, badV1, WithDelete(true))
		if !errors.Is(err, ErrCorrupt) {
			t.Fatalf("expected ErrCorrupt from tampered ctrl stream, got: %v", err)
		}
		if got, rErr := os.ReadFile(filepath.Join(outDir, "extra_keep.txt")); rErr != nil || string(got) != "must-not-be-deleted-on-fail" {
			t.Fatalf("failed PatchDir prematurely pruned extra_keep.txt! err=%v got=%q", rErr, got)
		}
	})
}
