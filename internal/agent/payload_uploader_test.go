package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/cloud"
)

type fakeUploader struct {
	err  map[string]error
	sent []string
	idx  []int
}

func (f *fakeUploader) UploadPayload(_ context.Context, id string, index int, _, _ string) error {
	f.sent = append(f.sent, id)
	f.idx = append(f.idx, index)
	return f.err[id]
}

func TestUploadPayloadsDeletesOnlyWhatThePlatformHasOrRefused(t *testing.T) {
	dir := t.TempDir()
	ok, flaky, refused := "6f1c2b8e-1d3a-4c5e-9f00-000000000001", "6f1c2b8e-1d3a-4c5e-9f00-000000000002", "6f1c2b8e-1d3a-4c5e-9f00-000000000003"
	for _, n := range []string{ok + "-0", flaky + "-1", refused + "-63", "20261125T221049Z-203.0.113.9-80-123", ok + "-64", ok + "-x"} {
		os.WriteFile(filepath.Join(dir, n+".bin"), []byte("x"), 0o600)
	}
	up := &fakeUploader{err: map[string]error{
		flaky:   errors.New("connection reset"),
		refused: cloud.ErrPayloadRejected{Status: 422},
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	uploadPayloads(ctx, dir, up, make(chan string))

	left, _ := os.ReadDir(dir)
	if len(left) != 1 || left[0].Name() != flaky+"-1.bin" {
		names := []string{}
		for _, e := range left {
			names = append(names, e.Name())
		}
		t.Fatalf("left %v, want only the failed upload kept for retry", names)
	}
	if len(up.sent) != 3 {
		t.Fatalf("sent %v; the unnamed capture must not be uploaded", up.sent)
	}
}

func TestUploadPayloadsTakesQueuedFiles(t *testing.T) {
	dir := t.TempDir()
	up := &fakeUploader{}
	q := make(chan string, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { uploadPayloads(ctx, dir, up, q); close(done) }()

	id := "6f1c2b8e-1d3a-4c5e-9f00-0000000000aa"
	p := filepath.Join(dir, id+"-2.bin")
	os.WriteFile(p, []byte("payload"), 0o600)
	q <- p
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(p); os.IsNotExist(err) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if _, err := os.Stat(p); !os.IsNotExist(err) || len(up.sent) != 1 || up.sent[0] != id {
		t.Fatalf("queued file not uploaded and removed: sent %v", up.sent)
	}
}

func TestUploadPayloadsTreatsLegacyNameAsIndexZero(t *testing.T) {
	dir := t.TempDir()
	id := "6f1c2b8e-1d3a-4c5e-9f00-0000000000bb"
	os.WriteFile(filepath.Join(dir, id+".bin"), []byte("x"), 0o600)
	up := &fakeUploader{}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	uploadPayloads(ctx, dir, up, make(chan string))
	if len(up.sent) != 1 || up.idx[0] != 0 {
		t.Fatalf("sent %v idx %v", up.sent, up.idx)
	}
}
