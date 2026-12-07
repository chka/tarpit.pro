package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func mongoStart(t *testing.T) (net.Conn, <-chan *Session) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	done := make(chan *Session, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		done <- Serve(context.Background(), "mongodb", c, 27017)
	}()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, done
}

func mongoReadReply(t *testing.T, r io.Reader) (responseTo, op int32, body []byte) {
	t.Helper()
	var h [16]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		t.Fatal(err)
	}
	n := binary.LittleEndian.Uint32(h[:])
	body = make([]byte, n-16)
	if _, err := io.ReadFull(r, body); err != nil {
		t.Fatal(err)
	}
	return int32(binary.LittleEndian.Uint32(h[8:])), int32(binary.LittleEndian.Uint32(h[12:])), body
}

// The fixture is what mongosh 2.x (mongo:7 image) sent on its command
// connection for listDatabases, dropDatabase, insertOne and find.
func TestMongoHelloAndInsert(t *testing.T) {
	fixture, err := os.ReadFile("testdata/mongosh_insert.bin")
	if err != nil {
		t.Fatal(err)
	}
	c, done := mongoStart(t)
	if _, err := c.Write(fixture); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	to, op, body := mongoReadReply(t, br)
	if to != 10 || op != mongoOpReply {
		t.Fatalf("first reply responseTo=%d op=%d", to, op)
	}
	hello, _, err := (&mongoDecoder{}).doc(body[20:], 0)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := hello.get("maxWireVersion"); v != int32(17) {
		t.Fatalf("hello = %v", hello)
	}
	for i := 0; i < 4; i++ {
		if _, op, _ := mongoReadReply(t, br); op != mongoOpMsg {
			t.Fatalf("reply %d op %d", i, op)
		}
	}
	c.(*net.TCPConn).CloseWrite()

	s := waitSession(t, done)
	if !hasCommand(s, "listDatabases") || !hasCommand(s, "dropDatabase customers") {
		t.Errorf("commands = %q", s.commands)
	}
	if s.attackType != "mongodb_extortion" {
		t.Errorf("attack type = %q", s.attackType)
	}
	if len(s.files) != 1 || s.files[0].name != "insert-customers.READ_ME.json" || !bytes.Contains(s.files[0].data, []byte("0.01 BTC")) {
		t.Errorf("ransom note not captured: %+v", s.files)
	}
}

func TestMongoListDatabases(t *testing.T) {
	c, done := mongoStart(t)
	cmd := mongoEncode(mongoDoc{{"listDatabases", int32(1)}, {"$db", "admin"}})
	msg := make([]byte, 16, 64)
	msg = append(msg, 0, 0, 0, 0, 0)
	msg = append(msg, cmd...)
	binary.LittleEndian.PutUint32(msg, uint32(len(msg)))
	binary.LittleEndian.PutUint32(msg[4:], 7)
	binary.LittleEndian.PutUint32(msg[12:], mongoOpMsg)
	c.Write(msg)
	to, _, body := mongoReadReply(t, c)
	d, _, err := (&mongoDecoder{}).doc(body[5:], 0)
	if err != nil || to != 7 {
		t.Fatalf("reply to %d: %v", to, err)
	}
	var names []string
	dbs, _ := d.get("databases")
	for _, x := range dbs.([]any) {
		names = append(names, x.(mongoDoc).str("name"))
	}
	if strings.Join(names, ",") != "admin,billing,customers" {
		t.Errorf("databases = %v", names)
	}
	c.Close()
	waitSession(t, done)
}

// A declared length is never allocated, deep nesting stops at the depth cap,
// and an 8 MiB flood of maximum-size junk messages ends within the error cap.
func TestMongoFloodBounded(t *testing.T) {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	c, done := mongoStart(t)
	var h [16]byte
	binary.LittleEndian.PutUint32(h[:], 0x7fffffff)
	binary.LittleEndian.PutUint32(h[12:], mongoOpMsg)
	c.Write(h[:])
	waitSession(t, done)

	c, done = mongoStart(t)
	nested := bytes.Repeat([]byte{0x03, 'a', 0}, 4000)
	go func() {
		for sent := 0; sent < 8<<20; {
			msg := make([]byte, mongoMaxMessage)
			binary.LittleEndian.PutUint32(msg, mongoMaxMessage)
			binary.LittleEndian.PutUint32(msg[12:], mongoOpMsg)
			msg[20] = 0
			binary.LittleEndian.PutUint32(msg[21:], uint32(mongoMaxMessage-21))
			copy(msg[25:], nested)
			if _, err := c.Write(msg); err != nil {
				return
			}
			sent += len(msg)
		}
	}()
	select {
	case s := <-done:
		if s == nil {
			t.Fatal("no session")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("flood session did not end")
	}
	runtime.ReadMemStats(&after)
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 96<<20 {
		t.Errorf("allocated %d MiB for an 8 MiB flood", grew>>20)
	}
}
