package sync

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fx/health-agent-go/config"
	"github.com/fx/health-agent-go/models"
	"github.com/fx/health-agent-go/registry"
)

// peerTimeout bounds one POST to a peer. Peers are pods of the same namespace, so a healthy one answers in
// milliseconds; waiting 10 s for each silent one stalled the whole round (and every other peer behind it).
const peerTimeout = 3 * time.Second

// Peers that do not answer are skipped for a growing pause (30 s, 1 min, 2 min ... at most 5 min) instead of being
// retried, and logged again, on every round. On a real namespace two such peers produced ~10,000 identical
// log lines each over three days on every agent.
const (
	peerBackoffFirst = 30 * time.Second
	peerBackoffMax   = 5 * time.Minute
)

type peerState struct {
	fails   int
	retryAt time.Time
}

// peerBackoff is only touched by the single RunAgentSync goroutine.
var peerBackoff = map[string]*peerState{}

// peerShouldSkip reports whether the peer is still inside its pause.
func peerShouldSkip(u string, now time.Time) bool {
	st := peerBackoff[u]
	return st != nil && now.Before(st.retryAt)
}

// peerFailed starts or lengthens the pause and returns how many times in a row the peer has failed.
func peerFailed(u string, now time.Time) int {
	st := peerBackoff[u]
	if st == nil {
		st = &peerState{}
		peerBackoff[u] = st
	}
	st.fails++
	pause := peerBackoffFirst << (st.fails - 1)
	if pause > peerBackoffMax || pause <= 0 {
		pause = peerBackoffMax
	}
	st.retryAt = now.Add(pause)
	return st.fails
}

func peerOK(u string) { delete(peerBackoff, u) }

// forgetPeersNotIn drops pause records of peers that are no longer in the list (pod gone).
func forgetPeersNotIn(urls []string) {
	if len(peerBackoff) == 0 {
		return
	}
	keep := make(map[string]struct{}, len(urls))
	for _, u := range urls {
		keep[u] = struct{}{}
	}
	for u := range peerBackoff {
		if _, ok := keep[u]; !ok {
			delete(peerBackoff, u)
		}
	}
}

// RunAgentSync runs the agent-to-agent sync: POST own payload to each peer. Sleep interval respects manager settings (updated when manager sync fetches).
func RunAgentSync(cfg *config.Config, reg *registry.Registry, intervals *Intervals) {
	if intervals == nil {
		intervals = NewIntervals()
	}
	client := &http.Client{Timeout: peerTimeout}
	for {
		runAgentOnce(cfg, reg, client)
		time.Sleep(intervals.GetAgentInterval())
	}
}

func runAgentOnce(cfg *config.Config, reg *registry.Registry, client *http.Client) {
	ownScript := reg.GetOwnScriptPayloads()
	if len(ownScript) == 0 {
			config.LogDebugf("Waiting for agent script to register...")
		return
	}
	payload := models.AgentPayload{
		PodName:            reg.EffectivePodName(),
		DeploymentName:     reg.EffectiveDeployment(),
		MemoryUsageBytes:   AgentProcessMemorySys(),
		ScriptPayloads:     reg.GetOwnScriptPayloads(),
		HealthBaseChecks:   reg.GetOwnHealthBaseChecks(),
		// No ClusterObject: it is ~125 KB of the ~130 KB a peer message used to be, every peer got it from this pod
		// every few seconds, and the manager already returns it to each agent on every callback.
	}
	body, err := json.Marshal(payload)
	if err != nil {
			config.LogErrorf("Agent sync: marshal: %v", err)
		return
	}
		config.LogDebugf("AgentSync: payload %d bytes", len(body))
	peerURLs := getPeerSyncURLs(cfg)
	forgetPeersNotIn(peerURLs)
	for _, u := range peerURLs {
		if peerShouldSkip(u, time.Now()) {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(body))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
			config.LogDebugf("Syncing with peer: %s", u)
		resp, err := client.Do(req)
		if err != nil {
			if n := peerFailed(u, time.Now()); n == 1 {
				config.LogErrorf("Agent sync to %s: %v (pausing this peer, retry with growing delay)", u, err)
			}
			continue
		}
		resp.Body.Close()
		peerOK(u)
	}
}

// getPeerSyncURLs returns full sync URLs (http://host:port/api/sync) for each peer.
// If PEER_AGENTS is set (e.g. "localhost:8082"), uses those as host:port and builds URLs.
// Otherwise resolves health-agents.{namespace}.svc.cluster.local and uses PEER_AGENT_PORT (default 8082).
func getPeerSyncURLs(cfg *config.Config) []string {
	if v := cfg.PeerAgents; v != "" {
		port := 8082
		if cfg.PeerAgentPort > 0 {
			port = cfg.PeerAgentPort
		}
		var urls []string
		for _, s := range strings.Split(v, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if strings.Contains(s, ":") {
				urls = append(urls, "http://"+s+"/api/sync")
			} else {
				urls = append(urls, "http://"+s+":"+strconv.Itoa(port)+"/api/sync")
			}
		}
		return urls
	}
	// DNS-based peer discovery (K8s)
	port := 8082
	if cfg.PeerAgentPort > 0 {
		port = cfg.PeerAgentPort
	}
	dns := "health-agents." + cfg.Namespace + ".svc.cluster.local"
	ips, err := net.LookupIP(dns)
	if err != nil {
		// No health-agents Service in this namespace — peer DNS discovery not configured. Not an error.
		config.LogDebugf("Agent sync: resolve %s: %v", dns, err)
		return nil
	}
	self := cfg.PodIP
	if self == "" {
		self = "127.0.0.1"
	}
	var urls []string
	for _, ip := range ips {
		ipStr := ip.String()
		if ipStr == self {
			continue
		}
		if ip.To4() != nil {
			urls = append(urls, "http://"+ipStr+":"+strconv.Itoa(port)+"/api/sync")
		}
	}
	return urls
}
