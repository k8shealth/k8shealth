package health

import (
	"os"
	"strings"
	"sync"
	"time"
)

// A pod's environment is fixed when its container starts, but the check loop used to rebuild it twice per cycle (once
// in Load, once in runOnce): on a pod with many service variables that was about 7 MB of garbage in 8 minutes. It is
// now read once and refreshed every few minutes. Callers only read the returned map.
const processEnvTTL = 5 * time.Minute

var (
	procEnvMu   sync.Mutex
	procEnv     map[string]string
	procEnvTime time.Time
)

func processEnv() map[string]string {
	procEnvMu.Lock()
	defer procEnvMu.Unlock()
	if procEnv != nil && time.Since(procEnvTime) < processEnvTTL {
		return procEnv
	}
	env := make(map[string]string, len(procEnv)+8)
	for _, e := range os.Environ() {
		i := strings.Index(e, "=")
		if i <= 0 {
			continue
		}
		env[e[:i]] = e[i+1:]
	}
	procEnv, procEnvTime = env, time.Now()
	return env
}

// resetProcessEnv drops the cached copy (tests that change the environment).
func resetProcessEnv() {
	procEnvMu.Lock()
	procEnv = nil
	procEnvMu.Unlock()
}
