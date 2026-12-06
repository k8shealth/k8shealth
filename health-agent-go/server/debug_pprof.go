package server

import (
	"encoding/json"
	"net/http"
	"net/http/pprof"
	"os"
	"runtime"
)

// debugFlagFile switches the profiling routes on. It does not exist in a normal pod, so the routes answer 404; someone
// with kubectl exec into the agent container creates it for the length of an investigation and removes it again.
// (The pod's other containers share the loopback interface, and the agent's heap holds check settings, so the routes
// must not be open by default.)
var debugFlagFile = "/tmp/health-agent-debug"

func debugOnly(fn http.HandlerFunc) http.HandlerFunc {
	return localOnly(func(w http.ResponseWriter, r *http.Request) {
		if _, err := os.Stat(debugFlagFile); err != nil {
			http.NotFound(w, r)
			return
		}
		fn(w, r)
	})
}

// handleMemStats returns runtime.MemStats: where the process memory sits (live heap, freed-but-kept heap, stacks,
// runtime bookkeeping), which a heap profile alone does not show.
func handleMemStats(w http.ResponseWriter, r *http.Request) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"goVersion":     runtime.Version(),
		"gomaxprocs":    runtime.GOMAXPROCS(0),
		"numCPU":        runtime.NumCPU(),
		"numGoroutine":  runtime.NumGoroutine(),
		"numGC":         m.NumGC,
		"heapAlloc":     m.HeapAlloc,    // live objects + garbage not yet swept
		"heapInuse":     m.HeapInuse,    // pages holding at least one object
		"heapIdle":      m.HeapIdle,     // pages with nothing in them
		"heapReleased":  m.HeapReleased, // part of heapIdle already returned to the OS
		"heapSys":       m.HeapSys,
		"nextGC":        m.NextGC,
		"stackInuse":    m.StackInuse,
		"stackSys":      m.StackSys,
		"mspanInuse":    m.MSpanInuse,
		"mspanSys":      m.MSpanSys,
		"mcacheInuse":   m.MCacheInuse,
		"mcacheSys":     m.MCacheSys,
		"buckHashSys":   m.BuckHashSys,
		"gcSys":         m.GCSys,
		"otherSys":      m.OtherSys,
		"sys":           m.Sys,
		"totalAlloc":    m.TotalAlloc,
		"mallocs":       m.Mallocs,
		"frees":         m.Frees,
		"pauseTotalNs":  m.PauseTotalNs,
		"gcCPUFraction": m.GCCPUFraction,
	})
}

func registerDebugRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/debug/memstats", debugOnly(method("GET", handleMemStats)))
	mux.HandleFunc("/debug/pprof/", debugOnly(pprof.Index))
	mux.HandleFunc("/debug/pprof/profile", debugOnly(pprof.Profile))
	mux.HandleFunc("/debug/pprof/trace", debugOnly(pprof.Trace))
	mux.HandleFunc("/debug/pprof/symbol", debugOnly(pprof.Symbol))
	mux.HandleFunc("/debug/pprof/cmdline", debugOnly(pprof.Cmdline))
}
