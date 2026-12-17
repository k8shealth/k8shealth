package health

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fx/health-agent-go/models"
)

// Raw connection-load facts of a database, for every engine in the same shape (models.LoadInfo): the cap of the check's
// own user, how many sessions it holds, the server's own cap and use, and how many sockets this pod holds to it. The agent
// only reads and forwards; the manager decides what is too much. Every query needs nothing beyond the login.
// The answer is cached per check for loadRefresh (the checks run every few seconds, the numbers need not be that fresh).

const loadRefresh = 15 * time.Second // reuse a read answer, and retry a failed one, after this long

type cachedLoad struct {
	at   time.Time
	info *models.LoadInfo
}

var loadCache = struct {
	sync.Mutex
	m map[string]cachedLoad
}{m: map[string]cachedLoad{}}

// sockScanner is the pod's connection scanner (set in main); nil in tests and where /proc is not available.
var sockScanner *ConnectionScanner

// SetSocketScanner tells the load reads where to take socket counts from.
func SetSocketScanner(s *ConnectionScanner) { sockScanner = s }

// loadFor returns the cached answer for key or reads it again when it is older than loadRefresh. The read runs without
// the lock so a slow database never holds up the other checks.
func loadFor(key string, read func() *models.LoadInfo) *models.LoadInfo {
	loadCache.Lock()
	c, ok := loadCache.m[key]
	loadCache.Unlock()
	if ok && time.Since(c.at) < loadRefresh {
		return c.info
	}
	info := read()
	if info != nil {
		info.CheckedAt = time.Now().UTC()
	}
	loadCache.Lock()
	loadCache.m[key] = cachedLoad{at: time.Now(), info: info}
	loadCache.Unlock()
	return info
}

// loadSockets sets Sockets and SocketsPeak: the sockets from this pod to hostPort (every address its name resolves to).
func loadSockets(info *models.LoadInfo, hostPort string) {
	if sockScanner == nil {
		return
	}
	host, ps, err := net.SplitHostPort(hostPort)
	if err != nil {
		return
	}
	port, err := strconv.Atoi(ps)
	if err != nil {
		return
	}
	ips := []string{host}
	if net.ParseIP(host) == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if ips, err = net.DefaultResolver.LookupHost(ctx, host); err != nil {
			return
		}
	}
	if len(ips) > 8 {
		ips = ips[:8]
	}
	info.Addrs = nil
	now, peak := 0, 0
	for _, ip := range ips {
		if p := net.ParseIP(ip); p != nil {
			ip = p.String() // same spelling the scanner uses
		}
		info.Addrs = append(info.Addrs, ip)
		n, pk := sockScanner.CountTo(ip, port)
		now, peak = now+n, peak+pk
	}
	info.Sockets, info.SocketsPeak = &now, &peak
}

var errNoRow = errors.New("no row")

const maxHolders = 30

// holderKey is one (user, client host) pair; the counters are tiny (users x hosts) and dropped after each read.
type holderKey struct{ user, client string }

type holderCount map[holderKey]int

func (h holderCount) add(user, client string, n int) {
	if n > 0 {
		h[holderKey{user, client}] += n
	}
}

// holders returns the largest maxHolders pairs (ties by name, so the answer is stable); the rest is folded into one
// "(others)" entry so the sum of N stays right. nil when there is nothing.
func (h holderCount) holders() []models.Holder {
	if len(h) == 0 {
		return nil
	}
	all := make([]models.Holder, 0, len(h))
	for k, n := range h {
		all = append(all, models.Holder{User: k.user, Client: k.client, N: n})
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if a.N != b.N {
			return a.N > b.N
		}
		if a.User != b.User {
			return a.User < b.User
		}
		return a.Client < b.Client
	})
	if len(all) <= maxHolders {
		return all
	}
	rest := 0
	for _, x := range all[maxHolders:] {
		rest += x.N
	}
	return append(all[:maxHolders:maxHolders], models.Holder{User: "(others)", N: rest})
}

// hostOnly cuts the ":port" off a "host:port" or "ip:port" text as the servers print it (IPv6 without brackets too).
// Unix sockets and the local name are not a client host, so they give "".
func hostOnly(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s[0] == '/' || s[0] == '@' || s == "localhost" {
		return ""
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if s == "localhost" {
		return ""
	}
	return s
}

func intp(n int) *int { return &n }

func atoiOK(s string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	return n, err == nil
}

// readMySQLLoad reads the per-account cap (the session value is the one the server enforces; 0 = none), the server cap and
// use, and how many sessions this account holds. SHOW PROCESSLIST shows a plain user only its own account's threads and a
// user with PROCESS all of them, so the rows are filtered on User. Rows are counted and dropped.
func readMySQLLoad(db *sql.DB, user, hostPort string) *models.LoadInfo {
	info := &models.LoadInfo{Engine: "mysql", User: user}
	var notes []string
	var perUser, srvMax int
	if err := db.QueryRow("SELECT @@session.max_user_connections, @@global.max_connections").Scan(&perUser, &srvMax); err != nil {
		notes = append(notes, "limits: "+shortErr(err))
	} else {
		info.UserLimit, info.ServerMax = &perUser, &srvMax
	}
	if rows, err := db.Query("SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected','Max_used_connections','Connection_errors_max_connections')"); err != nil {
		notes = append(notes, "status: "+shortErr(err))
	} else {
		for rows.Next() {
			var k, v string
			if rows.Scan(&k, &v) != nil {
				continue
			}
			n, perr := strconv.ParseInt(v, 10, 64)
			if perr != nil {
				continue
			}
			switch k {
			case "Threads_connected":
				info.ServerNow = intp(int(n))
			case "Max_used_connections":
				info.ServerPeak = intp(int(n))
			case "Connection_errors_max_connections":
				info.Refused = &n
			}
		}
		rows.Close()
	}
	if rows, err := db.Query("SHOW PROCESSLIST"); err != nil {
		notes = append(notes, "sessions: "+shortErr(err))
	} else {
		own := 0
		cols, _ := rows.Columns()
		vals := make([]sql.RawBytes, len(cols))
		dest := make([]interface{}, len(cols))
		for i := range vals {
			dest[i] = &vals[i]
		}
		hc := holderCount{}
		for len(cols) > 1 && rows.Next() {
			if rows.Scan(dest...) != nil {
				continue
			}
			u := string(vals[1]) // column 2 is User
			if u == user {
				own++
			}
			if u == "system user" || u == "event_scheduler" || (len(vals) > 4 && string(vals[4]) == "Daemon") { // column 5 is Command
				continue
			}
			hc.add(u, hostOnly(string(vals[2])), 1) // column 3 is Host
		}
		rows.Close()
		info.Own = &own
		info.Holders = hc.holders()
	}
	info.Note = strings.Join(notes, "; ")
	loadSockets(info, hostPort)
	return info
}

// readPostgresLoad logs in as the check's user (the check itself only probes the port) and reads the role's cap, the
// server cap and the sessions in pg_stat_activity. Own is the role's client sessions. A plain role sees other roles'
// sessions only as rows without backend_type, so ServerNow is sent only when no such hidden row exists (the role sees all).
func readPostgresLoad(hostPort, user, pass, dbName string, timeout time.Duration) *models.LoadInfo {
	info := &models.LoadInfo{Engine: "postgres", User: user}
	defer loadSockets(info, hostPort)
	if user == "" {
		return info
	}
	if dbName == "" {
		dbName = "postgres"
	}
	p, err := pgDial(hostPort, timeout)
	if err == nil {
		defer p.c.Close()
		err = p.login(user, pass, dbName)
	}
	if err != nil {
		info.Note = "Could not log in to read load: " + shortErr(err)
		return info
	}
	// One round trip: the limits repeat on every row, the rows are the sessions grouped by role, client and kind.
	rows, err := p.query("SELECT (SELECT rolconnlimit FROM pg_roles WHERE rolname = current_user), current_setting('max_connections'), " +
		"current_user::text, coalesce(backend_type, ''), coalesce(usename::text, ''), coalesce(host(client_addr), ''), count(*) " +
		"FROM pg_stat_activity GROUP BY backend_type, usename, client_addr")
	if err != nil || len(rows) == 0 || len(rows[0]) < 7 {
		if err == nil {
			err = errNoRow
		}
		info.Note = "Could not read load: " + shortErr(err)
		return info
	}
	if n, ok := atoiOK(rows[0][0]); ok {
		if n < 0 {
			n = 0 // -1 = no limit
		}
		info.UserLimit = intp(n)
	}
	if n, ok := atoiOK(rows[0][1]); ok {
		info.ServerMax = intp(n)
	}
	own, all, hidden := 0, 0, 0
	hc := holderCount{}
	for _, r := range rows {
		if len(r) < 7 {
			continue
		}
		n, ok := atoiOK(r[6])
		if !ok {
			continue
		}
		switch {
		case r[3] == "": // a session of another role this role may not see
			hidden += n
		case r[3] == "client backend":
			all += n
			if r[4] == r[2] {
				own += n
			}
			if r[4] != "" {
				hc.add(r[4], r[5], n)
			}
		}
	}
	info.Own = intp(own)
	info.Holders = hc.holders()
	if hidden == 0 { // every session is visible to this role (superuser / pg_read_all_stats)
		info.ServerNow = intp(all)
	} else {
		info.Note = "server-wide session count not visible to this role"
	}
	return info
}

// readRedisLoad logs in like the access read does and reads INFO clients and CLIENT LIST. Redis has no per-user cap.
func readRedisLoad(hostPort, user, pass string, timeout time.Duration) *models.LoadInfo {
	info := &models.LoadInfo{Engine: "redis", User: user}
	defer loadSockets(info, hostPort)
	conn, err := net.DialTimeout("tcp", hostPort, timeout)
	if err != nil {
		info.Note = "Could not connect to read load: " + shortErr(err)
		return info
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	r := bufio.NewReader(conn)
	if pass != "" {
		args := []string{"AUTH"}
		if user != "" {
			args = append(args, user)
		}
		if _, err := redisCmd(conn, r, append(args, pass)...); err != nil {
			info.Note = "Could not log in to read load: " + shortErr(err)
			return info
		}
	}
	v, err := redisCmd(conn, r, "INFO", "clients")
	if err != nil {
		info.Note = "Could not read INFO clients: " + shortErr(err)
		return info
	}
	s, _ := v.(string)
	for _, ln := range strings.Split(s, "\n") {
		k, val, ok := strings.Cut(strings.TrimSpace(ln), ":")
		if !ok {
			continue
		}
		switch k {
		case "connected_clients":
			if n, ok := atoiOK(val); ok {
				info.ServerNow = intp(n)
			}
		case "maxclients":
			if n, ok := atoiOK(val); ok {
				info.ServerMax = intp(n)
			}
		}
	}
	who := user
	if who == "" {
		who = "default"
	}
	if v, err := redisCmd(conn, r, "CLIENT", "LIST"); err != nil {
		info.Note = "Own sessions not readable: " + shortErr(err)
	} else if s, _ := v.(string); s != "" {
		own, tag := 0, "user="+who
		hc := holderCount{}
		for _, ln := range strings.Split(s, "\n") {
			var u, addr string
			hasU := false
			for _, f := range strings.Fields(ln) {
				switch {
				case strings.HasPrefix(f, "user="):
					u, hasU = f[5:], true
				case strings.HasPrefix(f, "addr="):
					addr = hostOnly(f[5:])
				}
			}
			if hasU {
				if "user="+u == tag {
					own++
				}
				hc.add(u, addr, 1)
			}
		}
		info.Own = &own
		info.Holders = hc.holders()
	}
	return info
}

// mongoLoad: the app user cannot read serverStatus, so only the sockets are sent.
func mongoLoad(user, hostPort string) *models.LoadInfo {
	info := &models.LoadInfo{Engine: "mongodb", User: user, Note: "server connection counts are not readable for this user"}
	loadSockets(info, hostPort)
	return info
}
