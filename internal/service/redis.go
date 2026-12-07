package service

// Redis emulator.
//
// Redis speaks RESP, the REdis Serialization Protocol documented at
// redis.io/docs/reference/protocol-spec: a request is an array of bulk
// strings ("*<n>\r\n" then "$<len>\r\n<bytes>\r\n" per argument), and
// replies are simple strings ("+"), errors ("-"), integers (":"), bulk
// strings ("$") and arrays ("*"). The server also accepts "inline" commands,
// a single space separated line, which is what someone typing into telnet or
// a crude scanner sends. Both forms are parsed here.
//
// An exposed Redis without requirepass is one of the most abused services on
// the internet, so the emulator presents exactly that: an unauthenticated
// Redis 6.2 on Ubuntu 22.04 that accepts AUTH with any password. Bots
// typically check INFO (version, OS, role) and CONFIG GET dir, then attempt
// one of three takeovers, each of which is captured instead of carried out:
//
//   - File write: CONFIG SET dir and dbfilename to a cron directory or an
//     .ssh path, SET a key holding a cron line or public key, then SAVE. The
//     "dump" is recorded as a file under the requested file name and nothing
//     is written to disk.
//   - Rogue replication: SLAVEOF/REPLICAOF host port, followed by MODULE
//     LOAD of the module the rogue master pushed. The master address is
//     recorded as a destination; no connection is made, so no module ever
//     arrives, and MODULE LOAD fails the way a real load failure does.
//   - Lua: EVAL of a script (often a sandbox escape such as CVE-2022-0543).
//     The script is recorded as a file and answered with a compile error.
//
// AUTH credentials, every other command line (trimmed) and large values are
// recorded. The emulator keeps an in-memory keyspace so that SET then GET,
// KEYS and DBSIZE are consistent within one session; it is discarded when the
// session ends. Pub/sub, transactions, streams, cluster and the rest of the
// command table are deliberately absent and answered as unknown commands,
// which is also what a renamed-command hardened server would say.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
)

func init() {
	Register("redis", []int{6379}, serveRedis)
}

// Limits on what one client can make the emulator hold. The parse limits
// mirror real server defaults where they exist (an inline request over 64 KiB
// is rejected by Redis too) and are otherwise far below Redis's own maxima
// (512 MiB bulk), because nothing legitimate is stored here.
const (
	redisMaxArgs    = 1024
	redisMaxBulk    = 8 << 20
	redisMaxInline  = 64 << 10
	redisMaxHeader  = 64
	redisMaxKeys    = 1024
	redisMaxConfig  = 64
	redisMaxRecords = 1000
	redisRecordLen  = 1024
	redisMaxDests   = 50
	redisMaxAuths   = 200
	// Every command is answered, so a flood of tiny ones (GET of a large
	// value, KEYS, INFO) would amplify without bound; past these caps the
	// connection is closed. GET replies are cut to redisMaxReply.
	redisMaxCommands = 1000
	redisMaxErrors   = 20
	redisMaxReply    = 64 << 10
	// fileThreshold is where a stored value stops being a command argument and
	// becomes a captured file.
	redisFileThreshold = 256
)

// errRedisProto marks a framing error. Its text after "protocol: " is sent
// back as "-ERR Protocol error: ..." with the wording Redis uses, before the
// connection is closed as Redis also does.
var errRedisProto = errors.New("protocol")

// redisState is one session's fake server: keyspace (with insertion order
// so KEYS is stable), CONFIG values, counters for the caps above plus the
// randomised run_id and uptime that INFO reports. rce latches once a
// takeover attempt is seen so later probe commands do not downgrade the
// attack type; cfgSet records that the client moved dir, which is what
// turns a later SAVE into a captured file write.
type redisState struct {
	s      *Session
	kv     map[string][]byte
	order  []string
	cfg    map[string]string
	recs   int
	dests  int
	auths  int
	cmds   int
	errs   int
	rce    bool
	cfgSet bool
	runID  string
	up     int
}

func serveRedis(ctx context.Context, s *Session) {
	br := bufio.NewReaderSize(s, 16<<10)
	bw := bufio.NewWriterSize(s, 16<<10)
	defer bw.Flush()
	st := &redisState{
		s:  s,
		kv: map[string][]byte{},
		cfg: map[string]string{
			"dir": "/var/lib/redis", "dbfilename": "dump.rdb", "port": "6379", "bind": "127.0.0.1 -::1",
			"appendonly": "no", "save": "3600 1 300 100 60 10000", "requirepass": "", "maxmemory": "0",
			"timeout": "0", "databases": "16", "protected-mode": "yes",
		},
		runID: randHex(40),
		up:    3600 + rand.IntN(86400*30),
	}
	for ctx.Err() == nil {
		args, err := readRedisCommand(br)
		if err != nil {
			if errors.Is(err, errRedisProto) {
				bw.WriteString("-ERR Protocol error: " + err.Error()[len("protocol: "):] + "\r\n")
			}
			return
		}
		// An empty or null multibulk ("*0", "*-1") is legal and ignored.
		if len(args) == 0 {
			continue
		}
		if st.cmds++; st.cmds > redisMaxCommands {
			bw.WriteString("-ERR max number of clients reached\r\n")
			return
		}
		if !st.exec(bw, args) || st.errs > redisMaxErrors {
			return
		}
		// Flush only when the input is drained, so a pipelined batch is
		// answered in one write as a real server would.
		if br.Buffered() == 0 {
			if bw.Flush() != nil {
				return
			}
		}
	}
}

func redisProto(msg string) error { return fmt.Errorf("%w: %s", errRedisProto, msg) }

// readRedisLine reads a CRLF or LF terminated line of at most max bytes; a
// longer one is an error rather than an unbounded buffer.
func readRedisLine(br *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(line)+len(chunk) > max+2 {
			return nil, redisProto("too big inline request")
		}
		line = append(line, chunk...)
		if err == nil {
			break
		}
		if err != bufio.ErrBufferFull {
			return nil, err
		}
	}
	line = line[:len(line)-1]
	return bytes.TrimSuffix(line, []byte{'\r'}), nil
}

// readRedisCount reads a "*<n>" or "$<n>" header and checks n is within
// [lo, hi]; -1 is allowed for a null multibulk.
func readRedisCount(br *bufio.Reader, prefix byte, lo, hi int, msg string) (int, error) {
	line, err := readRedisLine(br, redisMaxHeader)
	if err != nil {
		return 0, err
	}
	if len(line) == 0 || line[0] != prefix {
		return 0, redisProto(fmt.Sprintf("expected '%c', got '%.1s'", prefix, line))
	}
	n, err := strconv.Atoi(string(line[1:]))
	if err != nil || n < lo || n > hi {
		return 0, redisProto(msg)
	}
	return n, nil
}

// readRedisCommand reads one request in either form. A first byte other
// than '*' means an inline command, the same rule the real server applies.
func readRedisCommand(br *bufio.Reader) ([][]byte, error) {
	b, err := br.Peek(1)
	if err != nil {
		return nil, err
	}
	if b[0] != '*' {
		line, err := readRedisLine(br, redisMaxInline)
		if err != nil {
			return nil, err
		}
		return splitRedisInline(line)
	}
	n, err := readRedisCount(br, '*', -1, redisMaxArgs, "invalid multibulk length")
	if err != nil || n <= 0 {
		return nil, err
	}
	// Capacity is capped for the same reason as readRedisBulk: the count
	// is a claim until the arguments actually arrive.
	args := make([][]byte, 0, min(n, 16))
	for i := 0; i < n; i++ {
		l, err := readRedisCount(br, '$', 0, redisMaxBulk, "invalid bulk length")
		if err != nil {
			return nil, err
		}
		arg, err := readRedisBulk(br, l)
		if err != nil {
			return nil, err
		}
		args = append(args, arg)
	}
	return args, nil
}

// readRedisBulk allocates for the bytes that arrive, not the length the client
// declared, so a header claiming 8 MiB costs nothing until the data follows.
func readRedisBulk(br *bufio.Reader, n int) ([]byte, error) {
	buf := make([]byte, 0, min(n, 4096))
	for len(buf) < n {
		p, err := br.Peek(min(n-len(buf), br.Size()))
		buf = append(buf, p...)
		br.Discard(len(p))
		if err != nil {
			return nil, err
		}
	}
	var crlf [2]byte
	if _, err := io.ReadFull(br, crlf[:]); err != nil {
		return nil, err
	}
	if crlf != [2]byte{'\r', '\n'} {
		return nil, redisProto("invalid bulk terminator")
	}
	return buf, nil
}

// splitRedisInline follows redis-cli's quoting: double quotes honour a few
// escapes, single quotes are literal.
func splitRedisInline(line []byte) ([][]byte, error) {
	var args [][]byte
	i := 0
	for i < len(line) && len(args) < redisMaxArgs {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) {
			break
		}
		var cur []byte
		switch line[i] {
		case '"', '\'':
			q := line[i]
			i++
			closed := false
			for i < len(line) {
				c := line[i]
				if c == q {
					i++
					closed = true
					break
				}
				if q == '"' && c == '\\' && i+1 < len(line) {
					i++
					switch line[i] {
					case 'n':
						c = '\n'
					case 'r':
						c = '\r'
					case 't':
						c = '\t'
					default:
						c = line[i]
					}
				}
				cur = append(cur, c)
				i++
			}
			if !closed {
				return nil, redisProto("unbalanced quotes in request")
			}
		default:
			for i < len(line) && line[i] != ' ' && line[i] != '\t' {
				cur = append(cur, line[i])
				i++
			}
		}
		args = append(args, cur)
	}
	return args, nil
}

// randHex returns n random lowercase hex digits, the shape of Redis run_id
// and replication ids. It is not a secret, so math/rand is enough.
func randHex(n int) string {
	const hex = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		b[i] = hex[rand.IntN(16)]
	}
	return string(b)
}

func redisBulk(w *bufio.Writer, s string) { fmt.Fprintf(w, "$%d\r\n%s\r\n", len(s), s) }

func redisTrunc(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	return string(b)
}

// record adds a command line, cut to redisRecordLen bytes in total, until
// redisMaxRecords have been kept.
func (st *redisState) record(args [][]byte) {
	if st.recs >= redisMaxRecords {
		return
	}
	st.recs++
	parts := make([]string, 0, len(args))
	room := redisRecordLen
	for _, a := range args {
		if room <= 0 {
			break
		}
		p := redisTrunc(a, room)
		room -= len(p) + 1
		parts = append(parts, p)
	}
	st.s.AddCommand(strings.Join(parts, " "))
}

func (st *redisState) markRCE() {
	st.rce = true
	st.s.SetAttackType("redis_rce")
}

// exec answers one command; false ends the session.
func (st *redisState) exec(w *bufio.Writer, args [][]byte) bool {
	if !st.rce {
		st.s.SetAttackType("redis_probe")
	}
	name := strings.ToUpper(redisTrunc(args[0], 64))
	// Real Redis closes the connection with this exact message when an HTTP
	// request arrives (protection against cross protocol scripting), and
	// scanners use it to fingerprint Redis behind an HTTP probe.
	if name == "POST" || strings.HasPrefix(name, "HOST:") {
		w.WriteString("-ERR Possible SECURITY ATTACK detected. It looks like somebody is sending POST or Host: commands to Redis. This is likely due to an attacker attempting to use Cross Protocol Scripting to compromise your Redis instance. Connection aborted.\r\n")
		return false
	}
	// AUTH is recorded as a credential, not a command line, so the password
	// is not duplicated into the command log.
	if name != "AUTH" {
		st.record(args)
	}
	argc := len(args)
	switch name {
	case "PING":
		if argc > 1 {
			redisBulk(w, redisTrunc(args[1], 1024))
		} else {
			w.WriteString("+PONG\r\n")
		}
	case "ECHO":
		if argc != 2 {
			st.arity(w, name)
		} else {
			redisBulk(w, redisTrunc(args[1], 1024))
		}
	case "QUIT":
		w.WriteString("+OK\r\n")
		return false
	case "AUTH":
		if argc < 2 || argc > 3 {
			st.arity(w, name)
			break
		}
		// Redis 6 ACL form is AUTH user pass; the one argument form
		// authenticates the "default" user.
		if st.auths < redisMaxAuths {
			st.auths++
			user, pass := "default", redisTrunc(args[1], redisRecordLen)
			if argc == 3 {
				user, pass = redisTrunc(args[1], redisRecordLen), redisTrunc(args[2], redisRecordLen)
			}
			st.s.AddCredential(user, pass)
		}
		w.WriteString("+OK\r\n")
	case "INFO":
		section := ""
		if argc > 1 {
			section = strings.ToLower(redisTrunc(args[1], 32))
		}
		redisBulk(w, st.info(section))
	case "CONFIG":
		st.config(w, args)
	case "SET":
		if argc < 3 {
			st.arity(w, name)
			break
		}
		st.set(redisTrunc(args[1], 256), args[2])
		w.WriteString("+OK\r\n")
	case "GET":
		if argc != 2 {
			st.arity(w, name)
		} else if v, ok := st.kv[string(args[1])]; ok {
			redisBulk(w, string(v[:min(len(v), redisMaxReply)]))
		} else {
			w.WriteString("$-1\r\n")
		}
	case "DEL", "EXISTS":
		n := 0
		for _, k := range args[1:] {
			if _, ok := st.kv[string(k)]; ok {
				n++
				if name == "DEL" {
					st.del(string(k))
				}
			}
		}
		fmt.Fprintf(w, ":%d\r\n", n)
	case "KEYS":
		fmt.Fprintf(w, "*%d\r\n", len(st.order))
		for _, k := range st.order {
			redisBulk(w, k)
		}
	case "DBSIZE":
		fmt.Fprintf(w, ":%d\r\n", len(st.kv))
	case "FLUSHALL", "FLUSHDB":
		st.kv, st.order = map[string][]byte{}, nil
		w.WriteString("+OK\r\n")
	case "SELECT", "CLIENT", "READONLY":
		w.WriteString("+OK\r\n")
	case "COMMAND":
		w.WriteString("*0\r\n")
	case "SAVE":
		st.save()
		w.WriteString("+OK\r\n")
	case "BGSAVE":
		st.save()
		w.WriteString("+Background saving started\r\n")
	case "SLAVEOF", "REPLICAOF":
		st.replicaof(w, args)
	case "MODULE":
		st.module(w, args)
	case "EVAL", "EVAL_RO":
		if argc < 3 {
			st.arity(w, name)
			break
		}
		st.markRCE()
		st.s.AddFile("eval-script", args[1])
		w.WriteString("-ERR Error compiling script (new function): user_script:1: unexpected symbol near '<eof>'\r\n")
	case "EVALSHA", "EVALSHA_RO":
		w.WriteString("-NOSCRIPT No matching script. Please use EVAL.\r\n")
	default:
		st.errs++
		fmt.Fprintf(w, "-ERR unknown command `%s`, with args beginning with: ", strings.ReplaceAll(redisTrunc(args[0], 64), "\r\n", " "))
		for _, a := range args[1:min(argc, 4)] {
			fmt.Fprintf(w, "`%s`, ", strings.ReplaceAll(redisTrunc(a, 32), "\r\n", " "))
		}
		w.WriteString("\r\n")
	}
	return true
}

func (st *redisState) arity(w *bufio.Writer, name string) {
	st.errs++
	fmt.Fprintf(w, "-ERR wrong number of arguments for '%s' command\r\n", strings.ToLower(name))
}

// set stores val, keeping at most redisMaxKeys keys; once full, new keys are
// dropped silently while existing ones may still be overwritten. A value
// large enough to be a payload (a cron line with a URL, an SSH key, a module)
// is also captured as a file.
func (st *redisState) set(key string, val []byte) {
	if _, ok := st.kv[key]; !ok {
		if len(st.kv) >= redisMaxKeys {
			return
		}
		st.order = append(st.order, key)
	}
	st.kv[key] = val
	if len(val) > redisFileThreshold {
		st.s.AddFile("key:"+key[:min(len(key), 64)], val)
	}
}

func (st *redisState) del(key string) {
	delete(st.kv, key)
	for i, k := range st.order {
		if k == key {
			st.order = append(st.order[:i], st.order[i+1:]...)
			break
		}
	}
}

// save is the second half of the classic write-a-file attack: the attacker
// points dir and dbfilename at cron or authorized_keys, plants a value and
// saves. The dump is recorded instead of written anywhere.
func (st *redisState) save() {
	if !st.cfgSet {
		return
	}
	var data []byte
	for _, k := range st.order {
		data = append(data, st.kv[k]...)
	}
	st.markRCE()
	if len(data) == 0 {
		return
	}
	name := path.Base(st.cfg["dbfilename"])
	if name == "." || name == "/" || name == ".." {
		name = "dump.rdb"
	}
	st.s.AddFile(name, data)
}

// replicaof records the rogue master address. "NO ONE" is the attacker
// cleaning up afterwards and is just acknowledged.
func (st *redisState) replicaof(w *bufio.Writer, args [][]byte) {
	if len(args) != 3 {
		st.arity(w, strings.ToUpper(string(args[0])))
		return
	}
	if strings.EqualFold(string(args[1]), "no") && strings.EqualFold(string(args[2]), "one") {
		w.WriteString("+OK\r\n")
		return
	}
	port, err := strconv.Atoi(string(args[2]))
	if err != nil || port < 0 || port > 65535 {
		w.WriteString("-ERR value is not an integer or out of range\r\n")
		return
	}
	st.markRCE()
	if st.dests < redisMaxDests {
		st.dests++
		st.s.AddDestination(net.JoinHostPort(redisTrunc(args[1], 255), strconv.Itoa(port)))
	}
	w.WriteString("+OK\r\n")
}

// module answers MODULE. LOAD is the last step of the rogue replication
// attack (loading the .so the rogue master sent as an RDB); it always fails.
func (st *redisState) module(w *bufio.Writer, args [][]byte) {
	if len(args) < 2 {
		st.arity(w, "MODULE")
		return
	}
	switch strings.ToUpper(redisTrunc(args[1], 16)) {
	case "LOAD", "LOADEX":
		st.markRCE()
		w.WriteString("-ERR Error loading the extension. Please check the server logs.\r\n")
	case "LIST":
		w.WriteString("*0\r\n")
	case "UNLOAD":
		w.WriteString("-ERR Error unloading module: no such module with that name\r\n")
	default:
		w.WriteString("-ERR unknown subcommand. Try MODULE HELP.\r\n")
	}
}

// config implements CONFIG GET with glob patterns and CONFIG SET of any
// number of pairs (the Redis 7 multi-pair form is accepted as well). The
// table starts with the values bots read before a file write attack, and new
// keys are capped at redisMaxConfig entries.
func (st *redisState) config(w *bufio.Writer, args [][]byte) {
	if len(args) < 2 {
		st.arity(w, "CONFIG")
		return
	}
	switch strings.ToUpper(redisTrunc(args[1], 16)) {
	case "GET":
		if len(args) != 3 {
			w.WriteString("-ERR wrong number of arguments for 'config|get' command\r\n")
			return
		}
		pat := strings.ToLower(redisTrunc(args[2], 64))
		var keys []string
		for k := range st.cfg {
			if ok, _ := path.Match(pat, k); ok {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		fmt.Fprintf(w, "*%d\r\n", len(keys)*2)
		for _, k := range keys {
			redisBulk(w, k)
			redisBulk(w, st.cfg[k])
		}
	case "SET":
		if len(args) < 4 || len(args)%2 != 0 {
			w.WriteString("-ERR wrong number of arguments for 'config|set' command\r\n")
			return
		}
		for i := 2; i+1 < len(args); i += 2 {
			k := strings.ToLower(redisTrunc(args[i], 64))
			if _, known := st.cfg[k]; !known && len(st.cfg) >= redisMaxConfig {
				continue
			}
			st.cfg[k] = redisTrunc(args[i+1], 4096)
			if k == "dir" {
				st.cfgSet = true
			}
		}
		w.WriteString("+OK\r\n")
	case "REWRITE", "RESETSTAT":
		w.WriteString("+OK\r\n")
	default:
		w.WriteString("-ERR unknown subcommand. Try CONFIG HELP.\r\n")
	}
}

// info renders INFO in the section order and field names of Redis 6.2 on an
// Ubuntu 22.04 kernel. Volatile fields (pid, run_id, uptime, counters) are
// randomised per session so two connections do not return an identical
// fingerprint, but stay plausible for a lightly used instance.
func (st *redisState) info(section string) string {
	keys := "# Keyspace\r\n"
	if len(st.kv) > 0 {
		keys += fmt.Sprintf("db0:keys=%d,expires=0,avg_ttl=0\r\n", len(st.kv))
	}
	secs := [][2]string{
		{"server", "# Server\r\nredis_version:6.2.14\r\nredis_git_sha1:00000000\r\nredis_git_dirty:0\r\nredis_build_id:" + st.runID[:16] +
			"\r\nredis_mode:standalone\r\nos:Linux 5.15.0-91-generic x86_64\r\narch_bits:64\r\nmultiplexing_api:epoll\r\natomicvar_api:c11-builtin\r\ngcc_version:11.4.0\r\nprocess_id:" +
			strconv.Itoa(700+rand.IntN(3000)) + "\r\nprocess_supervised:systemd\r\nrun_id:" + st.runID +
			"\r\ntcp_port:6379\r\nserver_time_usec:1\r\nuptime_in_seconds:" + strconv.Itoa(st.up) + "\r\nuptime_in_days:" + strconv.Itoa(st.up/86400) +
			"\r\nhz:10\r\nconfigured_hz:10\r\nlru_clock:" + strconv.Itoa(rand.IntN(16000000)) + "\r\nexecutable:/usr/bin/redis-server\r\nconfig_file:/etc/redis/redis.conf\r\nio_threads_active:0\r\n"},
		{"clients", "# Clients\r\nconnected_clients:1\r\ncluster_connections:0\r\nmaxclients:10000\r\nclient_recent_max_input_buffer:24\r\nclient_recent_max_output_buffer:0\r\nblocked_clients:0\r\ntracking_clients:0\r\nclients_in_timeout_table:0\r\n"},
		{"memory", "# Memory\r\nused_memory:874392\r\nused_memory_human:853.90K\r\nused_memory_rss:5988352\r\nused_memory_rss_human:5.71M\r\nused_memory_peak:921560\r\nused_memory_peak_human:899.96K\r\nused_memory_lua:37888\r\nmaxmemory:0\r\nmaxmemory_human:0B\r\nmaxmemory_policy:noeviction\r\nmem_fragmentation_ratio:7.04\r\nmem_allocator:jemalloc-5.1.0\r\n"},
		{"persistence", "# Persistence\r\nloading:0\r\nrdb_changes_since_last_save:0\r\nrdb_bgsave_in_progress:0\r\nrdb_last_save_time:" + strconv.Itoa(1700000000+st.up) + "\r\nrdb_last_bgsave_status:ok\r\naof_enabled:0\r\naof_rewrite_in_progress:0\r\n"},
		{"stats", "# Stats\r\ntotal_connections_received:" + strconv.Itoa(40+rand.IntN(400)) + "\r\ntotal_commands_processed:" + strconv.Itoa(900+rand.IntN(9000)) + "\r\ninstantaneous_ops_per_sec:0\r\nrejected_connections:0\r\nexpired_keys:0\r\nevicted_keys:0\r\nkeyspace_hits:0\r\nkeyspace_misses:0\r\npubsub_channels:0\r\npubsub_patterns:0\r\n"},
		{"replication", "# Replication\r\nrole:master\r\nconnected_slaves:0\r\nmaster_failover_state:no-failover\r\nmaster_replid:" + randHex(40) + "\r\nmaster_replid2:0000000000000000000000000000000000000000\r\nmaster_repl_offset:0\r\nsecond_repl_offset:-1\r\nrepl_backlog_active:0\r\nrepl_backlog_size:1048576\r\n"},
		{"cpu", "# CPU\r\nused_cpu_sys:12.481920\r\nused_cpu_user:9.113204\r\nused_cpu_sys_children:0.000000\r\nused_cpu_user_children:0.003112\r\n"},
		{"modules", "# Modules\r\n"},
		{"cluster", "# Cluster\r\ncluster_enabled:0\r\n"},
		{"keyspace", keys},
	}
	var out []string
	for _, sec := range secs {
		if section == "" || section == "all" || section == "everything" || section == "default" || section == sec[0] {
			out = append(out, sec[1])
		}
	}
	return strings.Join(out, "\r\n")
}
