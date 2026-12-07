package cloud

import (
	"context"
	"log"
	"time"
)

// BatchSender flushes a Client's HTTP batch buffer on a fixed interval. The
// agent in this edition does not start one: the storage package drives
// delivery itself and only uses the Client's buffer as a fallback.
type BatchSender struct {
	client   *Client
	interval time.Duration
	stopCh   chan struct{}
}

// NewBatchSender creates a new batch sender
func NewBatchSender(client *Client, interval time.Duration) *BatchSender {
	return &BatchSender{
		client:   client,
		interval: interval,
		stopCh:   make(chan struct{}),
	}
}

// Start begins the periodic batch sending
func (b *BatchSender) Start(ctx context.Context) {
	ticker := time.NewTicker(b.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			// ctx is already cancelled, so the final flush gets a fresh context;
			// otherwise the shutdown flush would fail before it started.
			b.client.FlushBatch(context.Background())
			return
		case <-b.stopCh:
			return
		case <-ticker.C:
			if err := b.client.FlushBatch(ctx); err != nil {
				log.Printf("Failed to flush batch: %v", err)
			}
		}
	}
}

// Stop stops the batch sender
func (b *BatchSender) Stop() {
	close(b.stopCh)
}
