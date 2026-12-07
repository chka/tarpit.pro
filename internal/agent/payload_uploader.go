package agent

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/tarpit-pro/tarpit-agent/internal/cloud"
)

// This file moves captured payload files from the spill directory to the
// platform. Files on disk are the queue: the in-memory channel only speeds
// up delivery of new ones, and a restart, crash or full channel loses
// nothing because the directory is swept again.

// payloadRetryInterval is how often files left by failed uploads, or by a
// restart, are tried again.
const payloadRetryInterval = 5 * time.Minute

type payloadUploader interface {
	UploadPayload(ctx context.Context, attackID string, index int, name, path string) error
}

// uploadPayloads sends every full payload to the platform and deletes the local
// copy once it is stored there. One upload at a time keeps the agent's
// bandwidth and memory use flat under a flood.
func uploadPayloads(ctx context.Context, dir string, up payloadUploader, queue <-chan string) {
	sweep := func() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if ctx.Err() != nil {
				return
			}
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".bin") {
				uploadOne(ctx, up, filepath.Join(dir, e.Name()))
			}
		}
	}
	sweep()
	t := time.NewTicker(payloadRetryInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case path := <-queue:
			uploadOne(ctx, up, path)
		case <-t.C:
			sweep()
		}
	}
}

// parseSpillName reads <uuid>-<index>.bin, or the legacy <uuid>.bin as index 0.
// Parsing is strict (a real UUID, a canonical index from 0 to 63) because the
// name becomes part of the upload URL; anything else in the directory is not
// ours to send.
func parseSpillName(base string) (id string, index int, ok bool) {
	stem := strings.TrimSuffix(base, ".bin")
	if _, err := uuid.Parse(stem); err == nil {
		return stem, 0, true
	}
	i := strings.LastIndexByte(stem, '-')
	if i < 0 {
		return "", 0, false
	}
	n, err := strconv.Atoi(stem[i+1:])
	if err != nil || n < 0 || n > 63 || stem[i+1:] != strconv.Itoa(n) {
		return "", 0, false
	}
	if _, err := uuid.Parse(stem[:i]); err != nil {
		return "", 0, false
	}
	return stem[:i], n, true
}

// uploadOne uploads one file and decides its fate: delete on success or on a
// permanent rejection, keep for the next sweep on any other error. A failed
// upload is never retried in a tight loop; the next try is the next sweep,
// payloadRetryInterval later.
func uploadOne(ctx context.Context, up payloadUploader, path string) {
	id, index, ok := parseSpillName(filepath.Base(path))
	if !ok {
		// A capture interrupted before it was named; nothing can claim it.
		os.Remove(path)
		return
	}
	if _, err := os.Stat(path); err != nil {
		return // already uploaded by an earlier sweep
	}
	err := up.UploadPayload(ctx, id, index, filepath.Base(path), path)
	var rejected cloud.ErrPayloadRejected
	switch {
	case err == nil:
		os.Remove(path)
	case errors.As(err, &rejected):
		log.Printf("Payload for attack %s dropped: %v", id, err)
		os.Remove(path)
	default:
		log.Printf("Payload upload for attack %s failed, will retry: %v", id, err)
	}
}
