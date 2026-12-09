// k8shealth health-agent
//
// Sidecar agent that runs in each monitored pod: it executes the configured health
// checks (HTTP, MySQL, file), collects what the pod can see, and reports to a
// k8shealth manager.
//
// Part of k8shealth - Kubernetes health monitoring.  https://k8shealth.io
// Copyright (c) 2026 Myfxbook Ltd

package main

import (
	"fmt"
	"log"
	"os"
	"runtime"

	"github.com/fx/health-agent-go/config"
	"github.com/fx/health-agent-go/health"
	"github.com/fx/health-agent-go/registry"
	"github.com/fx/health-agent-go/server"
	"github.com/fx/health-agent-go/sync"
	"github.com/fx/health-agent-go/update"
)

func main() {
	// A downloaded build is run once like this before it replaces the running agent (see package update).
	if len(os.Args) > 1 && os.Args[1] == update.SelftestFlag {
		fmt.Println("k8shealth-agent-ok " + config.Load().AgentVersion)
		return
	}
	go update.Cleanup() // older builds left behind by an in-place update
	cfg := config.Load()
	reg := registry.New(cfg)

	if installAgentSecret(cfg.ManagerURL) {
		config.LogWarnf("manager requests will carry X-Agent-Secret")
	}

	// Credit line at warn+ (same level as the boot line below) so it shows in default mode, once per start
	config.LogWarnf("k8shealth health-agent - https://k8shealth.io")
	// Boot line at warn+ so default mode still shows identity without debug spam
	config.LogWarnf("health-agent starting: namespace=%s pod=%s ip=%s deployment=%s port=%d",
		cfg.Namespace, cfg.PodName, cfg.PodIP, cfg.Deployment, cfg.ServerPort)
	config.LogDebugf("Discovered config (verbose):")
	config.LogDebugf(" - Namespace: %s", cfg.Namespace)
	config.LogDebugf(" - Pod Name: %s", cfg.PodName)
	config.LogDebugf(" - Pod IP: %s", cfg.PodIP)
	config.LogDebugf(" - Deployment: %s", cfg.Deployment)
	config.LogDebugf(" - Port: %d", cfg.ServerPort)

	// HTTP server (same port as Java: 8082)
	go func() {
		srv := &server.Server{Cfg: cfg, Registry: reg}
		if err := srv.Run(); err != nil {
			log.Fatalf("Server: %v", err)
		}
	}()

	// /proc/net/tcp scanner: accumulates 24h union of outbound TCP connections.
	// Runs only when /proc/net/tcp is available (Linux pods). No-op on Windows/local dev.
	connScanner := health.NewConnectionScanner()
	go connScanner.Run()

	// Infrastructure software fingerprint (Apache/nginx/Tomcat/Jetty/HAProxy/MySQL/Redis...) of this pod,
	// rescanned every few hours; the manager flags outdated / end-of-life versions.
	softwareScanner := health.NewSoftwareScanner(cfg.ServerPort)
	connScanner.AttachSoftwareScanner(softwareScanner)
	health.SetDefaultSoftwareScanner(softwareScanner)
	go softwareScanner.Run()

	// Sync intervals from manager settings (same as Java SyncIntervalConfig); shared by manager and agent sync
	intervals := sync.NewIntervals()

	// Manager sync: fetch intervals, callback + inactive keys
	go sync.RunManagerSyncWithScanner(cfg, reg, intervals, connScanner)

	// Agent sync: POST to peers (uses same intervals)
	go sync.RunAgentSync(cfg, reg, intervals)

	// Health checks from HEALTH_AGENT_HC_CHECKS_JSON or HC_CHECKS_JSON
	go health.RunHealthChecks(cfg, reg)

	select {}
}

// init trims the Go runtime's own footprint, which is most of what a sidecar this small uses:
//   - at most 2 worker threads unless GOMAXPROCS is set (the node has 16 visible CPUs, the pod is limited to half
//     of one, so more threads only means more stacks and per-thread caches);
//   - no allocation profiling unless HEALTH_AGENT_MEMPROFILE=1 (its bookkeeping table alone is ~1.5 MB of RSS);
//     /debug/memstats still works without it.
func init() {
	if os.Getenv("GOMAXPROCS") == "" && runtime.NumCPU() > 2 {
		runtime.GOMAXPROCS(2)
	}
	if os.Getenv("HEALTH_AGENT_MEMPROFILE") != "1" {
		runtime.MemProfileRate = 0
	}
}
