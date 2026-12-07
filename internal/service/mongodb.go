package service

// MongoDB emulator.
//
// MongoDB clients talk to mongod over the MongoDB Wire Protocol: every
// message starts with a 16 byte little endian header (messageLength,
// requestID, responseTo, opCode) followed by an opcode specific body whose
// documents are BSON (bsonspec.org). Two request opcodes matter in practice:
//
//   - OP_MSG (2013), used by every driver since MongoDB 3.6: flag bits, then
//     sections. A kind 0 section is the command document itself; kind 1
//     sections are document sequences (an identifier such as "documents"
//     followed by BSON documents), used for bulk inserts.
//   - OP_QUERY (2004), deprecated but still what old drivers, Shodan style
//     probes and hand written scanners send for the initial handshake. A
//     query against "<db>.$cmd" is a command; the reply is an OP_REPLY (1).
//
// The emulator plays a MongoDB 6.0 with authentication disabled and bound to
// all interfaces, the configuration behind the long running wave of
// "your database has been backed up, pay to recover it" extortion. Those bots
// run hello/isMaster, buildInfo and listDatabases, enumerate collections,
// sometimes dump them with find, then drop the databases and insert a ransom
// note. All of that is recorded as commands; inserted documents are kept as
// files (the note carries the wallet address and contact), and an insert
// after a drop marks the session as extortion. Credential attempts
// (saslStart, authenticate) are recorded and refused.
//
// The database and collection names advertised look worth stealing, but
// every collection is empty: find and aggregate return an empty cursor and
// counts are zero, so nothing that resembles data is ever served. Writes are
// acknowledged and discarded. Compressed messages (OP_COMPRESSED), legacy
// write opcodes and getMore on a live cursor are not implemented; unknown
// opcodes count as errors and are recorded by number.

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
)

func init() {
	Register("mongodb", []int{27017}, serveMongo)
}

// Wire opcodes and the limits on one session. mongoMaxDepth and
// mongoMaxElems bound the BSON decoder, which is recursive and runs on
// attacker bytes: a 1 MiB message can otherwise nest documents tens of
// thousands deep or carry hundreds of thousands of tiny elements.
const (
	mongoOpReply = 1
	mongoOpQuery = 2004
	mongoOpMsg   = 2013

	// mongoMaxMessage bounds one wire message. The declared messageLength is
	// the attacker's, so it is only ever a ceiling for reading, never a size
	// to allocate.
	mongoMaxMessage  = 1 << 20
	mongoMaxMessages = 1000
	mongoMaxErrors   = 20
	mongoMaxDepth    = 32
	mongoMaxElems    = 10000
	mongoMaxInsFiles = 20
	mongoRecordLen   = 1024
)

var errMongoBSON = errors.New("mongodb: bad bson")

// mongoKV is one BSON element; mongoDoc keeps order, which the wire format
// and the first-key command convention depend on.
type mongoKV struct {
	K string
	V any
}

type mongoDoc []mongoKV

// get returns the first element named k. Linear search is fine at the sizes
// commands have, and keeps duplicate keys in the order they arrived.
func (d mongoDoc) get(k string) (any, bool) {
	for _, e := range d {
		if e.K == k {
			return e.V, true
		}
	}
	return nil, false
}

func (d mongoDoc) str(k string) string {
	v, _ := d.get(k)
	s, _ := v.(string)
	return s
}

type mongoObjectID [12]byte

// mongoDecoder parses BSON from bytes already received; every length field is
// checked against what is left instead of being trusted.
type mongoDecoder struct {
	elems int
}

// doc decodes the BSON document at the start of b and returns it with the
// number of bytes it occupied. The declared int32 length must fit inside b
// and end with the 0x00 terminator before any element is read.
func (m *mongoDecoder) doc(b []byte, depth int) (mongoDoc, int, error) {
	if depth > mongoMaxDepth || len(b) < 5 {
		return nil, 0, errMongoBSON
	}
	n := int(int32(binary.LittleEndian.Uint32(b)))
	if n < 5 || n > len(b) || b[n-1] != 0 {
		return nil, 0, errMongoBSON
	}
	body := b[4 : n-1]
	var d mongoDoc
	for len(body) > 0 {
		m.elems++
		if m.elems > mongoMaxElems {
			return nil, 0, errMongoBSON
		}
		t := body[0]
		key, rest, err := mongoCString(body[1:])
		if err != nil {
			return nil, 0, err
		}
		v, used, err := m.value(t, rest, depth)
		if err != nil {
			return nil, 0, err
		}
		d = append(d, mongoKV{key, v})
		body = rest[used:]
	}
	return d, n, nil
}

func mongoCString(b []byte) (string, []byte, error) {
	for i, c := range b {
		if c == 0 {
			return string(b[:i]), b[i+1:], nil
		}
	}
	return "", nil, errMongoBSON
}

// value decodes one element of BSON type t from b and returns how many bytes
// it used. Types the emulator never needs to read back (JavaScript with
// scope, DBPointer) are rejected as malformed; that only fails the one
// message. Strings, JavaScript code and symbols share a layout and all decode
// to Go strings. Decimal128 is kept as a placeholder because nothing here
// does arithmetic with it.
func (m *mongoDecoder) value(t byte, b []byte, depth int) (any, int, error) {
	need := func(n int) error {
		if len(b) < n {
			return errMongoBSON
		}
		return nil
	}
	switch t {
	case 0x01:
		if err := need(8); err != nil {
			return nil, 0, err
		}
		return math.Float64frombits(binary.LittleEndian.Uint64(b)), 8, nil
	case 0x02, 0x0D, 0x0E:
		if err := need(4); err != nil {
			return nil, 0, err
		}
		n := int(int32(binary.LittleEndian.Uint32(b)))
		if n < 1 || n > len(b)-4 || b[3+n] != 0 {
			return nil, 0, errMongoBSON
		}
		return string(b[4 : 3+n]), 4 + n, nil
	case 0x03, 0x04:
		d, n, err := m.doc(b, depth+1)
		if err != nil {
			return nil, 0, err
		}
		if t == 0x04 {
			arr := make([]any, len(d))
			for i, e := range d {
				arr[i] = e.V
			}
			return arr, n, nil
		}
		return d, n, nil
	case 0x05:
		if err := need(5); err != nil {
			return nil, 0, err
		}
		n := int(int32(binary.LittleEndian.Uint32(b)))
		if n < 0 || n > len(b)-5 {
			return nil, 0, errMongoBSON
		}
		return append([]byte(nil), b[5:5+n]...), 5 + n, nil
	case 0x06, 0x0A, 0x7F, 0xFF:
		return nil, 0, nil
	case 0x07:
		if err := need(12); err != nil {
			return nil, 0, err
		}
		var id mongoObjectID
		copy(id[:], b)
		return id, 12, nil
	case 0x08:
		if err := need(1); err != nil {
			return nil, 0, err
		}
		return b[0] != 0, 1, nil
	case 0x09:
		if err := need(8); err != nil {
			return nil, 0, err
		}
		return time.UnixMilli(int64(binary.LittleEndian.Uint64(b))).UTC(), 8, nil
	case 0x0B:
		p, rest, err := mongoCString(b)
		if err != nil {
			return nil, 0, err
		}
		o, rest2, err := mongoCString(rest)
		if err != nil {
			return nil, 0, err
		}
		return "/" + p + "/" + o, len(b) - len(rest2), nil
	case 0x10:
		if err := need(4); err != nil {
			return nil, 0, err
		}
		return int32(binary.LittleEndian.Uint32(b)), 4, nil
	case 0x11, 0x12:
		if err := need(8); err != nil {
			return nil, 0, err
		}
		return int64(binary.LittleEndian.Uint64(b)), 8, nil
	case 0x13:
		if err := need(16); err != nil {
			return nil, 0, err
		}
		return "decimal128", 16, nil
	}
	return nil, 0, errMongoBSON
}

// mongoEncode writes d as BSON. Only the types the persona itself produces are
// supported.
func mongoEncode(d mongoDoc) []byte {
	var out []byte
	out = append(out, 0, 0, 0, 0)
	for _, e := range d {
		out = mongoAppendValue(out, e.K, e.V)
	}
	out = append(out, 0)
	binary.LittleEndian.PutUint32(out, uint32(len(out)))
	return out
}

func mongoAppendValue(out []byte, k string, v any) []byte {
	key := func(t byte) {
		out = append(out, t)
		out = append(out, k...)
		out = append(out, 0)
	}
	switch v := v.(type) {
	case float64:
		key(0x01)
		out = binary.LittleEndian.AppendUint64(out, math.Float64bits(v))
	case string:
		key(0x02)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(v)+1))
		out = append(out, v...)
		out = append(out, 0)
	case mongoDoc:
		key(0x03)
		out = append(out, mongoEncode(v)...)
	case []any:
		key(0x04)
		arr := make(mongoDoc, len(v))
		for i, x := range v {
			arr[i] = mongoKV{strconv.Itoa(i), x}
		}
		out = append(out, mongoEncode(arr)...)
	case bool:
		key(0x08)
		if v {
			out = append(out, 1)
		} else {
			out = append(out, 0)
		}
	case time.Time:
		key(0x09)
		out = binary.LittleEndian.AppendUint64(out, uint64(v.UnixMilli()))
	case nil:
		key(0x0A)
	case int32:
		key(0x10)
		out = binary.LittleEndian.AppendUint32(out, uint32(v))
	case int:
		key(0x10)
		out = binary.LittleEndian.AppendUint32(out, uint32(int32(v)))
	case int64:
		key(0x12)
		out = binary.LittleEndian.AppendUint64(out, uint64(v))
	case mongoObjectID:
		key(0x07)
		out = append(out, v[:]...)
	}
	return out
}

// mongoText renders a decoded value as relaxed extended JSON, bounded by the
// size of what was decoded, for the transcript and captured notes.
func mongoText(v any, b *strings.Builder) {
	if b.Len() > mongoMaxMessage {
		return
	}
	switch v := v.(type) {
	case mongoDoc:
		b.WriteByte('{')
		for i, e := range v {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(strconv.Quote(e.K))
			b.WriteString(": ")
			mongoText(e.V, b)
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, x := range v {
			if i > 0 {
				b.WriteString(", ")
			}
			mongoText(x, b)
		}
		b.WriteByte(']')
	case string:
		b.WriteString(strconv.Quote(v))
	case mongoObjectID:
		fmt.Fprintf(b, `{"$oid": "%x"}`, v[:])
	case []byte:
		fmt.Fprintf(b, `{"$binary": "%x"}`, v)
	case time.Time:
		b.WriteString(`{"$date": "` + v.Format(time.RFC3339) + `"}`)
	case nil:
		b.WriteString("null")
	default:
		fmt.Fprint(b, v)
	}
}

type mongoState struct {
	s        *Session
	bw       *bufio.Writer
	reqID    int32
	messages int
	errors   int
	dropped  bool
	insFiles int
	connID   int32
}

func serveMongo(_ context.Context, s *Session) {
	br := bufio.NewReaderSize(s, 16<<10)
	st := &mongoState{s: s, bw: bufio.NewWriterSize(s, 16<<10), connID: int32(1000 + time.Now().UnixNano()%9000)}
	defer st.bw.Flush()
	var hdr [16]byte
	for st.messages < mongoMaxMessages && st.errors < mongoMaxErrors {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		st.messages++
		size := int(int32(binary.LittleEndian.Uint32(hdr[0:])))
		reqID := int32(binary.LittleEndian.Uint32(hdr[4:]))
		op := int32(binary.LittleEndian.Uint32(hdr[12:]))
		if size < 16 || size > mongoMaxMessage {
			// mongod closes on a length it will not accept; nothing past
			// the header can be framed.
			return
		}
		// responseTo (hdr[8:]) is ignored: clients never send a reply.
		// ReadAll grows with what arrives, so a large declared length that
		// never comes costs nothing.
		body, err := io.ReadAll(io.LimitReader(br, int64(size-16)))
		if err != nil || len(body) != size-16 {
			return
		}
		switch op {
		case mongoOpMsg:
			st.opMsg(reqID, body)
		case mongoOpQuery:
			st.opQuery(reqID, body)
		default:
			st.errors++
			st.s.AddCommand(fmt.Sprintf("opcode %d", op))
		}
		if st.bw.Buffered() > 0 && st.bw.Flush() != nil {
			return
		}
	}
}

// opMsg parses an OP_MSG body. With the checksumPresent flag (bit 0) the
// trailing CRC-32C is dropped without being checked; a bad checksum would
// only mean the client is broken. Kind 1 sequences are merged into the
// command by name, which is how insert's "documents" usually travels.
func (st *mongoState) opMsg(reqID int32, body []byte) {
	if len(body) < 5 {
		st.errors++
		return
	}
	flags := binary.LittleEndian.Uint32(body)
	sections := body[4:]
	if flags&1 != 0 && len(sections) >= 4 {
		sections = sections[:len(sections)-4]
	}
	dec := &mongoDecoder{}
	var cmd mongoDoc
	seqs := map[string][]any{}
	for len(sections) > 0 {
		kind := sections[0]
		sections = sections[1:]
		switch kind {
		case 0:
			d, n, err := dec.doc(sections, 0)
			if err != nil {
				st.errors++
				return
			}
			cmd = d
			sections = sections[n:]
		case 1:
			if len(sections) < 4 {
				st.errors++
				return
			}
			n := int(int32(binary.LittleEndian.Uint32(sections)))
			if n < 5 || n > len(sections) {
				st.errors++
				return
			}
			id, docs, err := mongoCString(sections[4:n])
			if err != nil {
				st.errors++
				return
			}
			for len(docs) > 0 {
				d, used, err := dec.doc(docs, 0)
				if err != nil {
					st.errors++
					return
				}
				// Cap distinct sequence identifiers; real commands use one.
				if len(seqs) < 8 {
					seqs[id] = append(seqs[id], d)
				}
				docs = docs[used:]
			}
			sections = sections[n:]
		default:
			st.errors++
			return
		}
	}
	if cmd == nil {
		st.errors++
		return
	}
	reply := st.command(cmd, cmd.str("$db"), seqs)
	doc := mongoEncode(reply)
	// Reply: header, flagBits 0, one kind 0 section holding the reply.
	st.writeHeader(16+5+len(doc), reqID, mongoOpMsg)
	st.bw.Write([]byte{0, 0, 0, 0, 0})
	st.bw.Write(doc)
}

// opQuery parses a legacy OP_QUERY: flags, fullCollectionName,
// numberToSkip and numberToReturn, then the query document (an optional
// returnFieldsSelector after it is ignored). The reply is an OP_REPLY with
// one document for a command and none for a plain collection query.
func (st *mongoState) opQuery(reqID int32, body []byte) {
	if len(body) < 4 {
		st.errors++
		return
	}
	ns, rest, err := mongoCString(body[4:])
	if err != nil || len(rest) < 8 {
		st.errors++
		return
	}
	q, _, err := (&mongoDecoder{}).doc(rest[8:], 0)
	if err != nil {
		st.errors++
		return
	}
	// Drivers wrap the legacy handshake as {$query: {...}, $readPreference}.
	if inner, ok := q.get("$query"); ok {
		if d, ok := inner.(mongoDoc); ok {
			q = d
		}
	}
	db, coll, _ := strings.Cut(ns, ".")
	var reply mongoDoc
	if coll == "$cmd" {
		reply = st.command(q, db, nil)
	} else {
		st.record("query " + ns + " " + mongoRender(q))
		reply = nil
	}
	var docs []byte
	n := int32(0)
	if reply != nil {
		docs = mongoEncode(reply)
		n = 1
	}
	st.writeHeader(16+20+len(docs), reqID, mongoOpReply)
	var rh [20]byte
	binary.LittleEndian.PutUint32(rh[0:], 8) // AwaitCapable, as mongod sets it
	binary.LittleEndian.PutUint32(rh[16:], uint32(n))
	st.bw.Write(rh[:])
	st.bw.Write(docs)
}

// writeHeader starts a reply. responseTo must echo the request's requestID
// or drivers discard the reply; the server's own requestID just increments.
func (st *mongoState) writeHeader(size int, responseTo int32, op int32) {
	st.reqID++
	var h [16]byte
	binary.LittleEndian.PutUint32(h[0:], uint32(size))
	binary.LittleEndian.PutUint32(h[4:], uint32(st.reqID))
	binary.LittleEndian.PutUint32(h[8:], uint32(responseTo))
	binary.LittleEndian.PutUint32(h[12:], uint32(op))
	st.bw.Write(h[:])
}

func mongoRender(v any) string {
	var b strings.Builder
	mongoText(v, &b)
	return b.String()
}

func (st *mongoState) record(line string) {
	st.s.AddCommand(line[:min(len(line), mongoRecordLen)])
}

// mongoDatabases and mongoCollections are the catalogue listDatabases and
// listCollections advertise. The names suggest payment and customer data so
// that an extortion bot proceeds to its drop and ransom step; the
// collections themselves are always empty.
var mongoDatabases = []string{"admin", "billing", "customers"}

var mongoCollections = map[string][]string{
	"admin":     {"system.version", "system.users"},
	"billing":   {"invoices", "payments", "cards"},
	"customers": {"profiles", "addresses", "sessions"},
}

func mongoOK(extra ...mongoKV) mongoDoc {
	return append(mongoDoc(extra), mongoKV{"ok", 1.0})
}

func mongoCursor(ns, batch string) mongoDoc {
	return mongoOK(mongoKV{"cursor", mongoDoc{{batch, []any{}}, {"id", int64(0)}, {"ns", ns}}})
}

// command answers one database command the way a stock mongod 6.0 with no
// authentication does. The command name is the first key of the document
// (a MongoDB convention, matched case insensitively as mongod does for
// isMaster) and for collection commands its value is the collection name.
// Error replies use mongod's real codes (59 CommandNotFound, 18
// AuthenticationFailed) because drivers and tools branch on them.
func (st *mongoState) command(cmd mongoDoc, db string, seqs map[string][]any) mongoDoc {
	if len(cmd) == 0 {
		st.errors++
		return mongoDoc{{"ok", 0.0}, {"errmsg", "no command"}, {"code", int32(59)}, {"codeName", "CommandNotFound"}}
	}
	name := cmd[0].K
	arg, _ := cmd[0].V.(string)
	if db == "" {
		db = "admin"
	}
	switch strings.ToLower(name) {
	case "hello", "ismaster":
		return st.hello(name == "hello")
	case "ping", "endsessions", "killcursors", "logout":
		return mongoOK()
	case "buildinfo":
		return mongoOK(
			mongoKV{"version", "6.0.12"},
			mongoKV{"gitVersion", "21e6e8e11a45dfbdb7ca6cf95fa8c5f859e2b118"},
			mongoKV{"versionArray", []any{int32(6), int32(0), int32(12), int32(0)}},
			mongoKV{"bits", int32(64)},
			mongoKV{"maxBsonObjectSize", int32(16777216)},
		)
	case "listdatabases":
		st.record("listDatabases")
		var dbs []any
		for _, n := range mongoDatabases {
			dbs = append(dbs, mongoDoc{{"name", n}, {"sizeOnDisk", int64(73728 + len(n)*4096000)}, {"empty", false}})
		}
		return mongoOK(mongoKV{"databases", dbs}, mongoKV{"totalSize", int64(212336640)}, mongoKV{"totalSizeMb", int64(202)})
	case "listcollections":
		st.record("listCollections " + db)
		var cs []any
		for _, c := range mongoCollections[db] {
			cs = append(cs, mongoDoc{{"name", c}, {"type", "collection"}, {"options", mongoDoc{}}})
		}
		if cs == nil {
			cs = []any{}
		}
		return mongoOK(mongoKV{"cursor", mongoDoc{{"id", int64(0)}, {"ns", db + ".$cmd.listCollections"}, {"firstBatch", cs}}})
	case "find", "aggregate":
		st.record(name + " " + db + "." + arg + " " + mongoRender(cmd[1:]))
		return mongoCursor(db+"."+arg, "firstBatch")
	case "getmore":
		return mongoCursor(db+"."+cmd.str("collection"), "nextBatch")
	case "count", "countdocuments":
		st.record(name + " " + db + "." + arg)
		return mongoOK(mongoKV{"n", int32(0)})
	case "insert":
		docs, _ := cmd.get("documents")
		list, _ := docs.([]any)
		list = append(list, seqs["documents"]...)
		st.insert(db, arg, list)
		return mongoOK(mongoKV{"n", int32(len(list))})
	case "update", "delete", "findandmodify":
		st.record(name + " " + db + "." + arg + " " + mongoRender(cmd[1:]))
		return mongoOK(mongoKV{"n", int32(0)})
	case "drop":
		st.dropped = true
		st.record("drop " + db + "." + arg)
		return mongoOK(mongoKV{"nIndexesWas", int32(1)}, mongoKV{"ns", db + "." + arg})
	case "dropdatabase":
		st.dropped = true
		st.record("dropDatabase " + db)
		return mongoOK(mongoKV{"dropped", db})
	case "saslstart", "authenticate":
		st.record(name + " " + mongoRender(cmd[1:]))
		return mongoDoc{{"ok", 0.0}, {"errmsg", "Authentication failed."}, {"code", int32(18)}, {"codeName", "AuthenticationFailed"}}
	case "getparameter":
		return mongoOK(mongoKV{"featureCompatibilityVersion", mongoDoc{{"version", "6.0"}}})
	case "getcmdlineopts":
		return mongoOK(mongoKV{"argv", []any{"/usr/bin/mongod", "--config", "/etc/mongod.conf"}}, mongoKV{"parsed", mongoDoc{{"net", mongoDoc{{"bindIp", "0.0.0.0"}, {"port", int32(27017)}}}}})
	case "getlog":
		return mongoOK(mongoKV{"totalLinesWritten", int32(0)}, mongoKV{"log", []any{}})
	case "connectionstatus":
		return mongoOK(mongoKV{"authInfo", mongoDoc{{"authenticatedUsers", []any{}}, {"authenticatedUserRoles", []any{}}}})
	case "serverstatus", "hostinfo", "dbstats", "collstats":
		st.record(name + " " + db)
		return mongoOK(mongoKV{"host", "db-prod-01"}, mongoKV{"version", "6.0.12"}, mongoKV{"process", "mongod"})
	}
	st.record(name + " " + db)
	return mongoDoc{{"ok", 0.0}, {"errmsg", "no such command: '" + name[:min(len(name), 128)] + "'"}, {"code", int32(59)}, {"codeName", "CommandNotFound"}}
}

// hello answers the connection handshake. maxWireVersion 17 is what MongoDB
// 6.0 reports and is the first thing scanners use to date the server; the
// legacy isMaster form gets "ismaster" instead of "isWritablePrimary", as
// mongod does. helloOk tells drivers they may switch to hello.
func (st *mongoState) hello(modern bool) mongoDoc {
	primary := mongoKV{"ismaster", true}
	if modern {
		primary = mongoKV{"isWritablePrimary", true}
	}
	return mongoOK(
		mongoKV{"helloOk", true},
		primary,
		mongoKV{"topologyVersion", mongoDoc{{"processId", mongoObjectID{0x65, 0x5f, 0x1a, 0x2b, 0x9c, 0x3d, 0x4e, 0x5f, 0x60, 0x71, 0x82, 0x93}}, {"counter", int64(0)}}},
		mongoKV{"maxBsonObjectSize", int32(16777216)},
		mongoKV{"maxMessageSizeBytes", int32(48000000)},
		mongoKV{"maxWriteBatchSize", int32(100000)},
		mongoKV{"localTime", time.Now().UTC()},
		mongoKV{"logicalSessionTimeoutMinutes", int32(30)},
		mongoKV{"connectionId", st.connID},
		mongoKV{"minWireVersion", int32(0)},
		mongoKV{"maxWireVersion", int32(17)},
		mongoKV{"readOnly", false},
	)
}

// insert keeps what an extortion bot writes: the ransom note is the evidence,
// and an insert after a drop is the wipe-and-ransom pattern.
func (st *mongoState) insert(db, coll string, docs []any) {
	text := mongoRender(docs)
	st.record("insert " + db + "." + coll + " " + text)
	if st.insFiles < mongoMaxInsFiles && len(docs) > 0 {
		st.insFiles++
		name := fmt.Sprintf("insert-%s.%s.json", db, coll)
		st.s.AddFile(name[:min(len(name), 128)], []byte(text))
	}
	if st.dropped {
		st.s.SetAttackType("mongodb_extortion")
	}
}
