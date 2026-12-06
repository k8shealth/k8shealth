package registry

import (
	"testing"
	"time"

	"github.com/fx/health-agent-go/config"
	"github.com/fx/health-agent-go/models"
)

func peerData(r *Registry, pod string) {
	r.TouchPeer(pod)
	r.SetDeploymentForPod(pod, "web")
	r.ReplaceScriptPayloadsForPod(pod, map[string]models.ScriptPayload{"app": {Pod: pod}})
	r.ReplaceHealthCheckForPod(pod, map[string][]models.HealthCheck{"app": {{Name: "x"}}})
}

func held(r *Registry, pod string) bool {
	_, a := r.GetScriptPayloads()[pod]
	_, b := r.GetHealthBaseChecks()[pod]
	return a || b || r.GetDeploymentForPod(pod) != ""
}

func TestPruneDropsOnlyPeersSilentPastTheLimit(t *testing.T) {
	r := New(&config.Config{PodName: "me"})
	peerData(r, "gone")
	peerData(r, "alive")
	r.mu.Lock()
	r.peerSeen["gone"] = time.Now().Add(-PeerMaxAge - time.Minute)
	r.peerSeen["alive"] = time.Now().Add(-PeerMaxAge + time.Minute)
	r.mu.Unlock()

	r.PruneStalePeers(PeerMaxAge)

	if held(r, "gone") {
		t.Error("a peer silent past the limit must be dropped completely")
	}
	if !held(r, "alive") {
		t.Error("a peer inside the limit must be kept")
	}
}

func TestPruneNeverTouchesThisPodsOwnData(t *testing.T) {
	r := New(&config.Config{PodName: "me"})
	peerData(r, "me")
	r.mu.Lock()
	r.peerSeen["me"] = time.Now().Add(-24 * time.Hour)
	r.mu.Unlock()
	r.PruneStalePeers(PeerMaxAge)
	if !held(r, "me") {
		t.Error("own pod data must never be pruned")
	}
}

func TestPodsNeverSeenAsPeersAreNotPruned(t *testing.T) {
	r := New(&config.Config{PodName: "me"})
	r.SetDeploymentForPod("fromManager", "web")
	r.PruneStalePeers(PeerMaxAge)
	if r.GetDeploymentForPod("fromManager") != "web" {
		t.Error("only pods tracked through peer sync may be pruned")
	}
}

func TestPruneRunsAtMostOncePerMinute(t *testing.T) {
	r := New(&config.Config{PodName: "me"})
	r.PruneStalePeers(PeerMaxAge) // consumes the slot
	peerData(r, "gone")
	r.mu.Lock()
	r.peerSeen["gone"] = time.Now().Add(-time.Hour)
	r.mu.Unlock()
	r.PruneStalePeers(PeerMaxAge)
	if !held(r, "gone") {
		t.Error("a second call inside a minute must be a no-op")
	}
	r.mu.Lock()
	r.lastPrune = time.Now().Add(-2 * time.Minute)
	r.mu.Unlock()
	r.PruneStalePeers(PeerMaxAge)
	if held(r, "gone") {
		t.Error("after a minute the prune must run")
	}
}

func TestTouchPeerIgnoresEmptyName(t *testing.T) {
	r := New(&config.Config{PodName: "me"})
	r.TouchPeer("")
	if len(r.peerSeen) != 0 {
		t.Error("empty pod name must not be recorded")
	}
}
