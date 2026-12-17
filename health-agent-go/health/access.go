package health

import (
	"runtime/debug"
	"sync"
	"time"

	"github.com/fx/health-agent-go/models"
)

// What a check's own database user can reach, for every engine in the same shape (models.AccessInfo).
//
// The agent already logs in with the application's credentials to run the check, so it reads the grants of that
// same user: the account the application really uses. Nothing here changes the database; every query is a read.
// The result is cached per check because grants rarely change and the check itself runs every few seconds.

const (
	accessRefresh     = 10 * time.Minute // how long a read answer is reused
	accessRetryUnread = time.Minute      // how soon to retry when the grants could not be read
	accessRawCap      = 150              // a list forwarded to the manager is cut here (Truncated says so); keeps the cached answer small
)

type cachedAccess struct {
	at   time.Time
	info *models.AccessInfo
}

var accessCache = struct {
	sync.Mutex
	m map[string]cachedAccess
}{m: map[string]cachedAccess{}}

// accessFor returns the cached answer for key or reads it again when it is stale. The read runs without the lock
// so a slow database never holds up the other checks.
func accessFor(key string, read func() *models.AccessInfo) *models.AccessInfo {
	accessCache.Lock()
	c, ok := accessCache.m[key]
	accessCache.Unlock()
	if ok {
		ttl := accessRefresh
		if c.info == nil || c.info.Scope == "unknown" {
			ttl = accessRetryUnread
		}
		if time.Since(c.at) < ttl {
			return c.info
		}
	}
	info := read()
	// The read (login, TLS, query buffers) leaves a few MB of idle heap that Go would hand back only slowly; give it back
	// now so the pod's memory stays where it was. Runs once per check every few minutes.
	debug.FreeOSMemory()
	if info != nil {
		info.CheckedAt = time.Now().UTC()
		info.Freeze() // keep one compact JSON copy instead of many small strings
	}
	accessCache.Lock()
	accessCache.m[key] = cachedAccess{at: time.Now(), info: info}
	accessCache.Unlock()
	return info
}

// accessUnknown is the answer when the grants could not be read (no right to read them, old server, network).
func accessUnknown(engine, user, note string) *models.AccessInfo {
	return &models.AccessInfo{Engine: engine, User: user, Scope: "unknown", Note: note}
}

