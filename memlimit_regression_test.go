package zd

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A delta job needs its base and its output in memory together. When the two exceeded
// WithMaxMemory the worker waited on the limiter for a release only it could make, so
// PatchDir never returned. A patch DiffDir produces under a budget must apply under it.
func TestPatchDirBasePlusTargetOverBudgetDoesNotHang(t *testing.T) {
	rng := rand.New(rand.NewPCG(4, 4))
	oldB := make([]byte, 3<<20)
	for i := range oldB {
		oldB[i] = byte(rng.Uint32())
	}
	newB := append([]byte("hdr"), oldB...)
	newB[1<<20] ^= 1

	for _, workers := range []int{1, 4} {
		d1, d2, out := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "o")
		for _, name := range []string{"a.bin", "b.bin", "c.bin"} {
			if err := os.WriteFile(filepath.Join(d1, name), oldB, 0o644); err != nil {
				t.Fatal(err)
			}
			nb := bytes.Clone(newB)
			nb[0] = name[0] // distinct targets, so none becomes a clone of another
			if err := os.WriteFile(filepath.Join(d2, name), nb, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		const budget = 12 << 20 // holds either tree (9 MiB), not a tree plus an output
		zdd, err := DiffDir(d1, d2, WithMaxMemory(budget))
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- PatchDir(d1, out, zdd, WithMaxMemory(budget), WithWorkers(workers)) }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("workers=%d: PatchDir: %v", workers, err)
			}
		case <-time.After(60 * time.Second):
			t.Fatalf("workers=%d: PatchDir did not return within 60s", workers)
		}
		for _, name := range []string{"a.bin", "b.bin", "c.bin"} {
			want, _ := os.ReadFile(filepath.Join(d2, name))
			got, err := os.ReadFile(filepath.Join(out, name))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("workers=%d: %s not reproduced (err=%v)", workers, name, err)
			}
		}
	}
}

// Reserved bytes are never released, so a request that cannot fit beside them must fail
// at once rather than wait for a release that will not come.
func TestMemLimiterAcquireBeyondReservationFails(t *testing.T) {
	l := newMemLimiter(100)
	if !l.Reserve(60) {
		t.Fatal("Reserve(60) of 100 refused")
	}
	done := make(chan error, 1)
	go func() {
		_, err := l.Acquire(context.Background(), 50)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrLimitExceeded) {
			t.Fatalf("Acquire(50) with 60 of 100 reserved: got %v, want ErrLimitExceeded", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Acquire waited on a permanent reservation")
	}
	rel, err := l.Acquire(context.Background(), 40)
	if err != nil {
		t.Fatalf("Acquire(40) should fit beside the reservation: %v", err)
	}
	rel()
}
