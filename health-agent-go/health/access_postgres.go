package health

import (
	"bufio"
	"crypto/md5"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/fx/health-agent-go/models"
)

// pgConn is a minimal PostgreSQL client (protocol 3, simple queries, text results). It exists only to log in with the
// check's own user and read what that role can reach, so the agent does not need a database driver (a driver adds
// megabytes to every pod's memory).
type pgConn struct {
	c  net.Conn
	r  *bufio.Reader
	to time.Duration
}

func (p *pgConn) deadline() { p.c.SetDeadline(time.Now().Add(p.to)) }

func (p *pgConn) send(typ byte, body []byte) error {
	p.deadline()
	msg := make([]byte, 0, 5+len(body))
	if typ != 0 {
		msg = append(msg, typ)
	}
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(body)+4))
	msg = append(msg, l[:]...)
	msg = append(msg, body...)
	_, err := p.c.Write(msg)
	return err
}

func (p *pgConn) recv() (byte, []byte, error) {
	p.deadline()
	var h [5]byte
	if _, err := io.ReadFull(p.r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint32(h[1:])) - 4
	if n < 0 || n > 1<<20 {
		return 0, nil, errors.New("unexpected message size")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(p.r, body); err != nil {
		return 0, nil, err
	}
	return h[0], body, nil
}

// pgError reads the message ('M') out of an ErrorResponse body.
func pgError(body []byte) error {
	msg := "error"
	for i := 0; i < len(body) && body[i] != 0; {
		code := body[i]
		j := i + 1
		for j < len(body) && body[j] != 0 {
			j++
		}
		if code == 'M' {
			msg = string(body[i+1 : j])
		}
		i = j + 1
	}
	return errors.New(msg)
}

func pgDial(hostPort string, timeout time.Duration) (*pgConn, error) {
	if !strings.Contains(hostPort, ":") {
		hostPort += ":5432"
	}
	c, err := net.DialTimeout("tcp", hostPort, timeout)
	if err != nil {
		return nil, err
	}
	p := &pgConn{c: c, to: timeout}
	// Ask for TLS like the connection check does; use it when the server has it (not verified, same as sslmode=require).
	p.deadline()
	if _, err := c.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
		c.Close()
		return nil, err
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		c.Close()
		return nil, err
	}
	if b[0] == 'S' {
		host, _, _ := net.SplitHostPort(hostPort)
		t := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: host})
		t.SetDeadline(time.Now().Add(timeout))
		if err := t.Handshake(); err != nil {
			c.Close()
			return nil, err
		}
		p.c = t
	}
	p.r = bufio.NewReader(p.c)
	return p, nil
}

func (p *pgConn) login(user, pass, dbName string) error {
	body := []byte{0, 3, 0, 0}
	for _, kv := range [][2]string{{"user", user}, {"database", dbName}, {"application_name", "k8shealth-agent"}} {
		body = append(body, kv[0]...)
		body = append(body, 0)
		body = append(body, kv[1]...)
		body = append(body, 0)
	}
	body = append(body, 0)
	if err := p.send(0, body); err != nil {
		return err
	}
	var sc *scramClient
	for {
		typ, b, err := p.recv()
		if err != nil {
			return err
		}
		switch typ {
		case 'E':
			return pgError(b)
		case 'Z':
			return nil
		case 'R':
			if len(b) < 4 {
				return errors.New("bad authentication message")
			}
			switch binary.BigEndian.Uint32(b) {
			case 0: // authenticated
			case 3: // cleartext
				if err := p.send('p', append([]byte(pass), 0)); err != nil {
					return err
				}
			case 5: // md5
				if len(b) < 8 {
					return errors.New("bad md5 challenge")
				}
				inner := md5.Sum([]byte(pass + user))
				outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), b[4:8]...))
				if err := p.send('p', []byte("md5"+hex.EncodeToString(outer[:])+"\x00")); err != nil {
					return err
				}
			case 10: // SASL: SCRAM-SHA-256
				if !strings.Contains(string(b[4:]), "SCRAM-SHA-256") {
					return errors.New("server offers no supported login method")
				}
				sc = newScram(sha256New, user, pass)
				first := sc.First(false)
				mech := "SCRAM-SHA-256\x00"
				msg := append([]byte(mech), 0, 0, 0, 0)
				binary.BigEndian.PutUint32(msg[len(mech):], uint32(len(first)))
				msg = append(msg, first...)
				if err := p.send('p', msg); err != nil {
					return err
				}
			case 11: // SASL continue
				if sc == nil {
					return errors.New("unexpected SASL message")
				}
				final, err := sc.Final(string(b[4:]))
				if err != nil {
					return err
				}
				if err := p.send('p', []byte(final)); err != nil {
					return err
				}
			case 12: // SASL final
				if sc == nil {
					return errors.New("unexpected SASL message")
				}
				if err := sc.VerifyServer(string(b[4:])); err != nil {
					return err
				}
			default:
				return fmt.Errorf("unsupported authentication method %d", binary.BigEndian.Uint32(b))
			}
		}
	}
}

// query runs one simple query and returns its rows as text ("" for NULL).
func (p *pgConn) query(sql string) ([][]string, error) {
	if err := p.send('Q', append([]byte(sql), 0)); err != nil {
		return nil, err
	}
	var rows [][]string
	var qerr error
	for {
		typ, b, err := p.recv()
		if err != nil {
			return nil, err
		}
		switch typ {
		case 'D':
			if len(b) < 2 {
				return nil, errors.New("bad row")
			}
			n := int(binary.BigEndian.Uint16(b))
			row := make([]string, 0, n)
			off := 2
			for i := 0; i < n; i++ {
				if off+4 > len(b) {
					return nil, errors.New("bad row")
				}
				l := int(int32(binary.BigEndian.Uint32(b[off:])))
				off += 4
				if l < 0 {
					row = append(row, "")
					continue
				}
				if off+l > len(b) {
					return nil, errors.New("bad row")
				}
				row = append(row, string(b[off:off+l]))
				off += l
			}
			rows = append(rows, row)
		case 'E':
			qerr = pgError(b)
		case 'Z':
			return rows, qerr
		}
	}
}

// readPostgresAccess logs in as the check's user and reads what that role can reach. Never changes anything.
func readPostgresAccess(hostPort, user, pass, dbName string, timeout time.Duration) *models.AccessInfo {
	if dbName == "" {
		dbName = "postgres"
	}
	p, err := pgDial(hostPort, timeout)
	if err != nil {
		return accessUnknown("postgres", user, "Could not log in to read access: "+shortErr(err))
	}
	defer p.c.Close()
	if err := p.login(user, pass, dbName); err != nil {
		return accessUnknown("postgres", user, "Could not log in to read access: "+shortErr(err))
	}
	return postgresAccess(p, user)
}

// postgresAccess reads the role's attributes, the built-in roles it belongs to, the databases it can use and the schemas
// it can touch, and forwards them as they are. The manager decides what they add up to.
func postgresAccess(p *pgConn, user string) *models.AccessInfo {
	info := &models.AccessInfo{Engine: "postgres", User: user, Raw: true}
	rows, err := p.query("SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls FROM pg_roles WHERE rolname = current_user")
	if err != nil || len(rows) != 1 || len(rows[0]) < 4 {
		if err == nil {
			err = errors.New("role not found")
		}
		return accessUnknown("postgres", user, "Could not read the role: "+shortErr(err))
	}
	for i, name := range [4]string{"super", "createdb", "createrole", "bypassrls"} {
		if rows[0][i] == "t" {
			info.Flags = append(info.Flags, name)
		}
	}
	info.Roles = pgColumn(p, "SELECT rolname FROM pg_roles WHERE rolname LIKE 'pg\\_%' AND pg_has_role(current_user, oid, 'member')", info)
	info.Databases = pgColumn(p, "SELECT datname FROM pg_database WHERE NOT datistemplate AND datallowconn AND (datname = current_database() OR has_database_privilege(current_user, oid, 'CREATE'))", info)
	info.Schemas = pgColumn(p, `SELECT DISTINCT n.nspname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relkind IN ('r','v','m','p','f') AND n.nspname NOT LIKE 'pg\_%' AND n.nspname <> 'information_schema'
		AND has_table_privilege(current_user, c.oid, 'SELECT,INSERT,UPDATE,DELETE')`, info)
	return info
}

// pgColumn runs a query and returns its first column, cut at accessRawCap (info.Truncated says so).
func pgColumn(p *pgConn, sql string, info *models.AccessInfo) []string {
	rs, err := p.query(sql)
	if err != nil {
		return nil
	}
	if len(rs) > accessRawCap {
		rs, info.Truncated = rs[:accessRawCap], true
	}
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		if len(r) > 0 {
			out = append(out, r[0])
		}
	}
	return out
}
