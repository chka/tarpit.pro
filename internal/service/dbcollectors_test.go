package service

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// mysqlRunBytes writes everything up front like a pipelining bot, half-closes
// and returns what the persona said and the finished session.
func mysqlRunBytes(t *testing.T, name string, port int, input []byte) ([]byte, *Session) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan *Session, 1)
	go func() {
		defer l.Close()
		c, err := l.Accept()
		if err != nil {
			done <- nil
			return
		}
		done <- Serve(context.Background(), name, c, port)
	}()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	go func() {
		c.Write(input)
		c.(*net.TCPConn).CloseWrite()
	}()
	out, _ := io.ReadAll(c)
	select {
	case s := <-done:
		if s == nil {
			t.Fatal("no session")
		}
		return out, s
	case <-time.After(20 * time.Second):
		t.Fatal("session still running")
	}
	return nil, nil
}

func mysqlFixture(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mysqlPkt(seq byte, payload []byte) []byte {
	return append([]byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), seq}, payload...)
}

func TestMySQLLoginAndShowDatabases(t *testing.T) {
	login := mysqlFixture(t, "mysql", "login.bin")
	in := bytes.Repeat(login, 3)
	in = append(in, mysqlPkt(0, append([]byte{3}, "SHOW DATABASES"...))...)
	in = append(in, mysqlPkt(0, append([]byte{3}, "select @@version_comment limit 1"...))...)
	in = append(in, mysqlPkt(0, append([]byte{3}, "SELECT 'x' INTO OUTFILE '/var/www/s.php'"...))...)
	out, s := mysqlRunBytes(t, "mysql", 3306, in)
	if !bytes.HasPrefix(out[4:], []byte("\x0a8.0.35\x00")) {
		t.Fatalf("greeting %q", out[:20])
	}
	if n := bytes.Count(out, []byte("Access denied for user 'root'@'127.0.0.1' (using password: YES)")); n != 2 {
		t.Fatalf("%d denials", n)
	}
	for _, w := range []string{"customers", "billing", "MySQL Community Server - GPL", "information_schema"} {
		if !bytes.Contains(out, []byte(w)) {
			t.Errorf("reply lacks %q", w)
		}
	}
	if len(s.creds) != 3 || s.creds[0].Username != "root" || s.creds[0].Password != "2d5b4c0a7972fd25272230dba385eb1d397e667a" {
		t.Fatalf("creds %+v", s.creds)
	}
	if s.attackType != "mysql_rce" || len(s.files) != 1 || s.files[0].name != "/var/www/s.php" || string(s.files[0].data) != "x" {
		t.Fatalf("type %q files %+v", s.attackType, s.files)
	}
}

func TestMySQLBruteforceType(t *testing.T) {
	_, s := mysqlRunBytes(t, "mysql", 3306, mysqlFixture(t, "mysql", "login.bin"))
	if s.attackType != "mysql_bruteforce" || s.LoginAttempts() != 1 {
		t.Fatalf("type %q attempts %d", s.attackType, s.LoginAttempts())
	}
}

func pgQueryMsg(q string) []byte {
	b := []byte{'Q'}
	b = binary.BigEndian.AppendUint32(b, uint32(len(q)+5))
	return append(append(b, q...), 0)
}

func TestPostgresCleartextPassword(t *testing.T) {
	startup := mysqlFixture(t, "postgres", "startup.bin")
	pass := mysqlFixture(t, "postgres", "password.bin")
	ssl := []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}
	in := append([]byte{}, ssl...)
	for i := 0; i < 3; i++ {
		in = append(in, startup...)
		in = append(in, pass...)
	}
	in = append(in, pgQueryMsg("SELECT version()")...)
	in = append(in, pgQueryMsg("COPY t FROM PROGRAM 'id > /tmp/o'")...)
	in = append(in, 'X', 0, 0, 0, 4)
	out, s := mysqlRunBytes(t, "postgres", 5432, in)
	if out[0] != 'N' {
		t.Fatalf("ssl reply %q", out[:1])
	}
	if n := bytes.Count(out, []byte("28P01")); n != 2 {
		t.Fatalf("%d auth failures", n)
	}
	if !bytes.Contains(out, []byte("PostgreSQL 15.5")) || !bytes.Contains(out, []byte("COPY 0")) {
		t.Fatalf("query replies missing: %q", out)
	}
	if len(s.creds) != 3 || s.creds[0].Username != "admin" || s.creds[0].Password != "hunter2" {
		t.Fatalf("creds %+v", s.creds)
	}
	if s.attackType != "postgres_rce" || !strings.Contains(strings.Join(s.commands, "\n"), "program id > /tmp/o") {
		t.Fatalf("type %q commands %q", s.attackType, s.commands)
	}
	if !strings.Contains(strings.Join(s.commands, "\n"), "startup user=admin database=shop") {
		t.Fatalf("commands %q", s.commands)
	}
}

func mssqlPkt(typ byte, payload []byte) []byte {
	l := len(payload) + 8
	return append([]byte{typ, 1, byte(l >> 8), byte(l), 0, 0, 1, 0}, payload...)
}

func mssqlBatchPkt(q string) []byte {
	h := []byte{22, 0, 0, 0, 18, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	return mssqlPkt(1, append(h, mssqlEncode(q)...))
}

func TestMSSQLDeobfuscate(t *testing.T) {
	// "Passw0rd" as sqlcmd sent it: UTF-16LE, each byte nibble-swapped then XOR 0xA5.
	b := []byte{0xa0, 0xa5, 0xb3, 0xa5, 0x92, 0xa5, 0x92, 0xa5, 0xd2, 0xa5, 0xa6, 0xa5, 0x82, 0xa5, 0xe3, 0xa5}
	if got := mssqlDeobfuscate(b); got != "Passw0rd" {
		t.Fatalf("got %q", got)
	}
}

func TestMSSQLXpCmdshellRecorded(t *testing.T) {
	pre := mysqlFixture(t, "mssql", "prelogin.bin")
	login := mysqlFixture(t, "mssql", "login7.bin")
	in := append([]byte{}, pre...)
	in = append(in, bytes.Repeat(login, 3)...)
	in = append(in, mssqlBatchPkt("EXEC xp_cmdshell 'whoami'")...)
	out, s := mysqlRunBytes(t, "mssql", 1433, in)
	if len(out) < 8 || out[0] != 4 || out[8+11+6] != 2 {
		t.Fatalf("prelogin reply %x", out[:min(len(out), 32)])
	}
	if n := bytes.Count(out, mssqlEncode("Login failed for user 'sa'.")); n != 2 {
		t.Fatalf("%d login failures", n)
	}
	if !bytes.Contains(out, []byte{0xad}) || !bytes.Contains(out, mssqlEncode("nt service")) {
		t.Fatalf("no login ack or result")
	}
	if len(s.creds) != 3 || s.creds[0].Username != "sa" || s.creds[0].Password != "Passw0rd" {
		t.Fatalf("creds %+v", s.creds)
	}
	if s.attackType != "mssql_rce" || !strings.Contains(strings.Join(s.commands, "\n"), "xp_cmdshell 'whoami'") {
		t.Fatalf("type %q commands %q", s.attackType, s.commands)
	}
}

func TestDBCollectorsFloodBounded(t *testing.T) {
	big := 8<<20 + 1<<16
	cases := map[string]struct {
		port    int
		prefix  []byte
		unit    []byte
		garbage []byte
	}{
		"mysql": {3306, bytes.Repeat(mysqlFixture(t, "mysql", "login.bin"), 3), mysqlPkt(0, []byte{0x0e}), []byte{0xff, 0xff, 0xff, 0}},
		"postgres": {5432, bytes.Repeat(append(mysqlFixture(t, "postgres", "startup.bin"), mysqlFixture(t, "postgres", "password.bin")...), 3),
			[]byte{'S', 0, 0, 0, 4}, []byte{'Q', 0xff, 0xff, 0xff, 0xff}},
		"mssql": {1433, append(append([]byte{}, mysqlFixture(t, "mssql", "prelogin.bin")...), bytes.Repeat(mysqlFixture(t, "mssql", "login7.bin"), 3)...),
			mssqlBatchPkt("select 1"), []byte{1, 1, 0xff, 0xff, 0, 0, 1, 0}},
	}
	for name, c := range cases {
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		in := append(append([]byte{}, c.prefix...), bytes.Repeat(c.unit, big/len(c.unit))...)
		_, s := mysqlRunBytes(t, name, c.port, in)
		if len(s.commands) > 1100 {
			t.Errorf("%s: recorded %d commands", name, len(s.commands))
		}
		in = append(append([]byte{}, c.prefix...), c.garbage...)
		in = append(in, bytes.Repeat([]byte{'A'}, 100)...)
		mysqlRunBytes(t, name, c.port, in)
		runtime.ReadMemStats(&m1)
		if d := m1.TotalAlloc - m0.TotalAlloc; d > 200<<20 {
			t.Errorf("%s: allocated %d bytes", name, d)
		}
	}
}
