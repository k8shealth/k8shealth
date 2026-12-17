package health

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/fx/health-agent-go/models"
)

// readRedisAccess asks Redis what the connected user may do: ACL WHOAMI and ACL GETUSER (Redis 6+), and which
// logical databases hold keys. Redis without ACL gives a password full access, which is said as such.
func readRedisAccess(hostPort, user, pass string, timeout time.Duration) *models.AccessInfo {
	conn, err := net.DialTimeout("tcp", hostPort, timeout)
	if err != nil {
		return accessUnknown("redis", user, "Could not connect to read access: "+shortErr(err))
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	r := bufio.NewReader(conn)

	if pass != "" {
		args := []string{"AUTH"}
		if user != "" {
			args = append(args, user)
		}
		args = append(args, pass)
		if _, err := redisCmd(conn, r, args...); err != nil {
			return accessUnknown("redis", user, "Could not log in to read access: "+shortErr(err))
		}
	}
	who := user
	if v, err := redisCmd(conn, r, "ACL", "WHOAMI"); err == nil {
		if s, ok := v.(string); ok && s != "" {
			who = s
		}
	} else if strings.Contains(strings.ToLower(err.Error()), "unknown") {
		info := &models.AccessInfo{Engine: "redis", User: user, Raw: true, Flags: []string{"noacl"}}
		info.Databases = redisKeyspaces(conn, r)
		return info
	} else {
		return redisCannotRead(user, err)
	}
	v, err := redisCmd(conn, r, "ACL", "GETUSER", who)
	if err != nil {
		return redisCannotRead(who, err)
	}
	fields, _ := v.([]interface{})
	f := redisFieldMap(fields)
	info := &models.AccessInfo{Engine: "redis", User: who, Raw: true}
	info.Commands, _ = f["commands"].(string)
	keys, _ := f["keys"].(string)
	info.Keys = strings.Fields(keys)
	if len(info.Keys) > accessRawCap {
		info.Keys, info.Truncated = info.Keys[:accessRawCap], true
	}
	info.Databases = redisKeyspaces(conn, r)
	return info
}

// redisCannotRead answers for a user that is not allowed to read its own ACL. The manager words what that means.
func redisCannotRead(user string, err error) *models.AccessInfo {
	if strings.Contains(strings.ToUpper(err.Error()), "NOPERM") {
		return &models.AccessInfo{Engine: "redis", User: user, Scope: "unknown", Raw: true, Flags: []string{"acl-denied"}}
	}
	return accessUnknown("redis", user, "Could not read access: "+shortErr(err))
}

// redisFieldMap turns the flat [name, value, name, value ...] ACL GETUSER reply into a map.
func redisFieldMap(fields []interface{}) map[string]interface{} {
	m := map[string]interface{}{}
	for i := 0; i+1 < len(fields); i += 2 {
		if k, ok := fields[i].(string); ok {
			m[k] = fields[i+1]
		}
	}
	return m
}

// redisKeyspaces lists the logical databases that hold keys (db0, db1 ...), from INFO keyspace.
func redisKeyspaces(conn net.Conn, r *bufio.Reader) []string {
	v, err := redisCmd(conn, r, "INFO", "keyspace")
	if err != nil {
		return nil
	}
	s, _ := v.(string)
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "db") {
			if i := strings.Index(ln, ":"); i > 0 {
				out = append(out, ln[:i])
			}
		}
	}
	return out
}

// redisCmd sends one command in the RESP array form and reads the reply.
func redisCmd(conn net.Conn, r *bufio.Reader, args ...string) (interface{}, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return nil, err
	}
	return readResp(r, 0)
}

// readResp reads one RESP reply: simple string, error, integer, bulk string or (nested) array.
func readResp(r *bufio.Reader, depth int) (interface{}, error) {
	if depth > 6 {
		return nil, errors.New("reply too deep")
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil, errors.New("empty reply")
	}
	body := line[1:]
	switch line[0] {
	case '+':
		return body, nil
	case '-':
		return nil, errors.New(body)
	case ':':
		n, _ := strconv.ParseInt(body, 10, 64)
		return n, nil
	case '$':
		n, err := strconv.Atoi(body)
		if err != nil || n < 0 {
			return nil, err
		}
		if n > 1<<20 {
			return nil, errors.New("reply too large")
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*', '~':
		n, err := strconv.Atoi(body)
		if err != nil || n < 0 {
			return []interface{}{}, err
		}
		if n > 4096 {
			return nil, errors.New("reply too large")
		}
		out := make([]interface{}, 0, n)
		for i := 0; i < n; i++ {
			v, err := readResp(r, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case '%': // RESP3 map: flatten to name, value, name, value
		n, err := strconv.Atoi(body)
		if err != nil || n < 0 || n > 4096 {
			return nil, errors.New("bad map")
		}
		out := make([]interface{}, 0, 2*n)
		for i := 0; i < 2*n; i++ {
			v, err := readResp(r, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	return nil, errors.New("unexpected reply")
}
