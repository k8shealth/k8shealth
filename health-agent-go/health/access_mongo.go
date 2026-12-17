package health

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"time"

	"github.com/fx/health-agent-go/models"
)

// bsonEl is one field of a BSON document we send. Values: string, int, []byte (binary), bool, []bsonEl (sub document).
type bsonEl struct {
	K string
	V interface{}
}

func bsonEncode(doc []bsonEl) []byte {
	out := []byte{0, 0, 0, 0}
	for _, e := range doc {
		switch v := e.V.(type) {
		case string:
			out = append(out, 0x02)
			out = append(out, e.K...)
			out = append(out, 0)
			out = binary.LittleEndian.AppendUint32(out, uint32(len(v)+1))
			out = append(out, v...)
			out = append(out, 0)
		case int:
			out = append(out, 0x10)
			out = append(out, e.K...)
			out = append(out, 0)
			out = binary.LittleEndian.AppendUint32(out, uint32(int32(v)))
		case bool:
			out = append(out, 0x08)
			out = append(out, e.K...)
			out = append(out, 0)
			if v {
				out = append(out, 1)
			} else {
				out = append(out, 0)
			}
		case []byte:
			out = append(out, 0x05)
			out = append(out, e.K...)
			out = append(out, 0)
			out = binary.LittleEndian.AppendUint32(out, uint32(len(v)))
			out = append(out, 0)
			out = append(out, v...)
		case []bsonEl:
			out = append(out, 0x03)
			out = append(out, e.K...)
			out = append(out, 0)
			out = append(out, bsonEncode(v)...)
		}
	}
	out = append(out, 0)
	binary.LittleEndian.PutUint32(out, uint32(len(out)))
	return out
}

// bsonDecode reads a document into map[string]interface{} (sub documents the same, arrays as []interface{},
// binary as []byte, numbers as float64). Types we never need are skipped.
func bsonDecode(b []byte) (map[string]interface{}, error) {
	if len(b) < 5 || int(binary.LittleEndian.Uint32(b)) > len(b) {
		return nil, errors.New("bad BSON document")
	}
	b = b[:binary.LittleEndian.Uint32(b)]
	m := map[string]interface{}{}
	off := 4
	for off < len(b)-1 {
		t := b[off]
		off++
		end := off
		for end < len(b) && b[end] != 0 {
			end++
		}
		if end >= len(b) {
			return nil, errors.New("bad BSON key")
		}
		key := string(b[off:end])
		off = end + 1
		need := func(n int) error {
			if n < 0 || off+n > len(b) {
				return errors.New("bad BSON value")
			}
			return nil
		}
		switch t {
		case 0x01:
			if err := need(8); err != nil {
				return nil, err
			}
			m[key] = math.Float64frombits(binary.LittleEndian.Uint64(b[off:]))
			off += 8
		case 0x02:
			if err := need(4); err != nil {
				return nil, err
			}
			n := int(binary.LittleEndian.Uint32(b[off:]))
			off += 4
			if err := need(n); err != nil || n < 1 {
				return nil, errors.New("bad BSON string")
			}
			m[key] = string(b[off : off+n-1])
			off += n
		case 0x03, 0x04:
			if err := need(4); err != nil {
				return nil, err
			}
			n := int(binary.LittleEndian.Uint32(b[off:]))
			if err := need(n); err != nil {
				return nil, err
			}
			sub, err := bsonDecode(b[off : off+n])
			if err != nil {
				return nil, err
			}
			if t == 0x04 {
				var arr []interface{}
				for i := 0; ; i++ {
					v, ok := sub[fmt.Sprint(i)]
					if !ok {
						break
					}
					arr = append(arr, v)
				}
				m[key] = arr
			} else {
				m[key] = sub
			}
			off += n
		case 0x05:
			if err := need(5); err != nil {
				return nil, err
			}
			n := int(binary.LittleEndian.Uint32(b[off:]))
			off += 5
			if err := need(n); err != nil {
				return nil, err
			}
			m[key] = append([]byte(nil), b[off:off+n]...)
			off += n
		case 0x08:
			if err := need(1); err != nil {
				return nil, err
			}
			m[key] = b[off] == 1
			off++
		case 0x10:
			if err := need(4); err != nil {
				return nil, err
			}
			m[key] = float64(int32(binary.LittleEndian.Uint32(b[off:])))
			off += 4
		case 0x12:
			if err := need(8); err != nil {
				return nil, err
			}
			m[key] = float64(int64(binary.LittleEndian.Uint64(b[off:])))
			off += 8
		case 0x0A, 0xFF, 0x7F:
		case 0x07:
			off += 12
		case 0x09, 0x11:
			off += 8
		case 0x13:
			off += 16
		default:
			return nil, fmt.Errorf("unsupported BSON type 0x%02x", t)
		}
	}
	return m, nil
}

// mongoConn is a minimal MongoDB client (OP_MSG, one command at a time). It exists only to log in with the check's
// own user and read its roles, so the agent does not need the MongoDB driver (which adds megabytes to every pod).
type mongoConn struct {
	c   net.Conn
	to  time.Duration
	req uint32
}

func (m *mongoConn) run(db string, cmd []bsonEl) (map[string]interface{}, error) {
	m.c.SetDeadline(time.Now().Add(m.to))
	m.req++
	doc := bsonEncode(append(cmd, bsonEl{"$db", db}))
	msg := make([]byte, 0, 21+len(doc))
	msg = binary.LittleEndian.AppendUint32(msg, uint32(21+len(doc)))
	msg = binary.LittleEndian.AppendUint32(msg, m.req)
	msg = binary.LittleEndian.AppendUint32(msg, 0)
	msg = binary.LittleEndian.AppendUint32(msg, 2013) // OP_MSG
	msg = binary.LittleEndian.AppendUint32(msg, 0)    // flags
	msg = append(msg, 0)                              // section kind 0: one document
	msg = append(msg, doc...)
	if _, err := m.c.Write(msg); err != nil {
		return nil, err
	}
	var h [4]byte
	if _, err := io.ReadFull(m.c, h[:]); err != nil {
		return nil, err
	}
	n := int(binary.LittleEndian.Uint32(h[:]))
	if n < 26 || n > 1<<20 {
		return nil, errors.New("unexpected reply size")
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(m.c, body); err != nil {
		return nil, err
	}
	// body: requestID, responseTo, opCode (12), flagBits (4), section kind (1), document
	if binary.LittleEndian.Uint32(body[8:12]) != 2013 {
		return nil, errors.New("unexpected reply type")
	}
	res, err := bsonDecode(body[17:])
	if err != nil {
		return nil, err
	}
	if ok, _ := res["ok"].(float64); ok != 1 {
		msg, _ := res["errmsg"].(string)
		if msg == "" {
			msg = "command failed"
		}
		return nil, errors.New(msg)
	}
	return res, nil
}

func (m *mongoConn) login(user, pass, authDB string) error {
	mech := "SCRAM-SHA-256"
	if res, err := m.run("admin", []bsonEl{{"isMaster", 1}, {"saslSupportedMechs", authDB + "." + user}}); err == nil {
		if list, ok := res["saslSupportedMechs"].([]interface{}); ok {
			has256 := false
			for _, v := range list {
				if v == "SCRAM-SHA-256" {
					has256 = true
				}
			}
			if !has256 {
				mech = "SCRAM-SHA-1"
			}
		}
	}
	newHash, secret := sha256New, pass
	if mech == "SCRAM-SHA-1" {
		newHash = sha1New
		sum := md5.Sum([]byte(user + ":mongo:" + pass))
		secret = hex.EncodeToString(sum[:])
	}
	sc := newScram(newHash, user, secret)
	res, err := m.run(authDB, []bsonEl{{"saslStart", 1}, {"mechanism", mech}, {"payload", []byte(sc.First(true))}, {"autoAuthorize", 1}})
	if err != nil {
		return err
	}
	payload, _ := res["payload"].([]byte)
	final, err := sc.Final(string(payload))
	if err != nil {
		return err
	}
	conv, _ := res["conversationId"].(float64)
	res, err = m.run(authDB, []bsonEl{{"saslContinue", 1}, {"conversationId", int(conv)}, {"payload", []byte(final)}})
	if err != nil {
		return err
	}
	if p, _ := res["payload"].([]byte); len(p) > 0 {
		if err := sc.VerifyServer(string(p)); err != nil {
			return err
		}
	}
	for i := 0; i < 3; i++ {
		if done, _ := res["done"].(bool); done {
			return nil
		}
		if res, err = m.run(authDB, []bsonEl{{"saslContinue", 1}, {"conversationId", int(conv)}, {"payload", []byte{}}}); err != nil {
			return err
		}
	}
	return errors.New("login did not finish")
}

// readMongoAccess logs in as the check's user and reads the roles it holds (connectionStatus). Read only.
func readMongoAccess(hostPort, user, pass, authDB string, timeout time.Duration) *models.AccessInfo {
	if authDB == "" {
		authDB = "admin"
	}
	host := strings.TrimPrefix(hostPort, "mongodb://")
	if i := strings.Index(host, "/"); i >= 0 {
		host = host[:i]
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		host += ":27017"
	}
	c, err := net.DialTimeout("tcp", host, timeout)
	if err != nil {
		return accessUnknown("mongodb", user, "Could not connect to read access: "+shortErr(err))
	}
	defer c.Close()
	m := &mongoConn{c: c, to: timeout}
	if err := m.login(user, pass, authDB); err != nil {
		return accessUnknown("mongodb", user, "Could not log in to read access: "+shortErr(err))
	}
	res, err := m.run("admin", []bsonEl{{"connectionStatus", 1}})
	if err != nil {
		return accessUnknown("mongodb", user, "Could not read roles: "+shortErr(err))
	}
	info := &models.AccessInfo{Engine: "mongodb", User: user, Raw: true}
	if ai, ok := res["authInfo"].(map[string]interface{}); ok {
		list, _ := ai["authenticatedUserRoles"].([]interface{})
		for _, it := range list {
			if len(info.Roles) >= accessRawCap {
				info.Truncated = true
				break
			}
			if r, ok := it.(map[string]interface{}); ok {
				role, _ := r["role"].(string)
				db, _ := r["db"].(string)
				info.Roles = append(info.Roles, role+"|"+db) // the manager splits it; "|" cannot be part of a database name
			}
		}
	}
	return info
}
