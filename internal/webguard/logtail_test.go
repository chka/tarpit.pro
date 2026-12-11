package webguard

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func appendTo(t *testing.T, p, s string) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

func expect(t *testing.T, ch <-chan string, want string) {
	t.Helper()
	select {
	case got := <-ch:
		if got != want {
			t.Fatalf("got %q want %q", got, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %q", want)
	}
}

func TestTailerRotation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "access.log")
	appendTo(t, p, "old history\n")

	ch := make(chan string, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go newTailer(p, 10*time.Millisecond, ch).run(ctx)
	time.Sleep(50 * time.Millisecond)

	appendTo(t, p, "one\ntw")
	expect(t, ch, "one\n")
	appendTo(t, p, "o\n")
	expect(t, ch, "two\n")

	// rename rotation: the last line in the old file is still read
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, p+".1", "late\n")
	expect(t, ch, "late\n")
	appendTo(t, p, "fresh\n")
	expect(t, ch, "fresh\n")

	// copytruncate
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	appendTo(t, p, "after\n")
	expect(t, ch, "after\n")

	// file disappears and reappears
	os.Remove(p)
	time.Sleep(50 * time.Millisecond)
	appendTo(t, p, "back\n")
	expect(t, ch, "back\n")

	select {
	case got := <-ch:
		t.Fatalf("unexpected %q", got)
	default:
	}
}

func TestTailerMissingAtStart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access.log")
	ch := make(chan string, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go newTailer(p, 10*time.Millisecond, ch).run(ctx)
	time.Sleep(30 * time.Millisecond)
	appendTo(t, p, "first\n")
	expect(t, ch, "first\n")
}
