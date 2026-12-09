package sync

import (
	"testing"
	"time"

	"github.com/fx/health-agent-go/config"
	"github.com/fx/health-agent-go/models"
	"github.com/fx/health-agent-go/registry"
)

func TestPeerBackoffGrowsCapsAndResets(t *testing.T) {
	peerBackoff = map[string]*peerState{}
	u := "http://10.0.0.9:8082/api/sync"
	now := time.Now()
	if peerShouldSkip(u, now) {
		t.Fatal("a peer that never failed must not be skipped")
	}
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	for i, w := range want {
		if n := peerFailed(u, now); n != i+1 {
			t.Fatalf("fail count %d, want %d", n, i+1)
		}
		if got := peerBackoff[u].retryAt.Sub(now); got != w {
			t.Fatalf("pause after %d failures = %v, want %v", i+1, got, w)
		}
	}
	if !peerShouldSkip(u, now.Add(4*time.Minute)) || peerShouldSkip(u, now.Add(5*time.Minute+time.Second)) {
		t.Error("skip must hold until the pause ends")
	}
	for i := 0; i < 200; i++ { // shift overflow must not turn the pause negative
		peerFailed(u, now)
	}
	if peerBackoff[u].retryAt.Sub(now) != 5*time.Minute {
		t.Error("pause must stay at the cap")
	}
	peerOK(u)
	if peerShouldSkip(u, now) {
		t.Error("a peer that answered is retried every round again")
	}
}

func TestForgetPeersNotIn(t *testing.T) {
	peerBackoff = map[string]*peerState{}
	now := time.Now()
	peerFailed("a", now)
	peerFailed("b", now)
	forgetPeersNotIn([]string{"a"})
	if _, ok := peerBackoff["b"]; ok {
		t.Error("record of a peer no longer listed must go")
	}
	if _, ok := peerBackoff["a"]; !ok {
		t.Error("record of a listed peer must stay")
	}
}

func clusterWith(deps map[string][]string) *models.ClusterObject {
	co := &models.ClusterObject{Deployments: map[string]models.DeploymentObj{}}
	for d, pods := range deps {
		p := map[string]models.PodObj{}
		for _, n := range pods {
			p[n] = models.PodObj{}
		}
		co.Deployments[d] = models.DeploymentObj{Name: d, Pods: p}
	}
	return co
}

func TestPendingTestsAskedOnlyForOwnDeploymentsAndExtras(t *testing.T) {
	reg := registry.New(&config.Config{PodName: "me"})
	reg.SetClusterObject(clusterWith(map[string][]string{
		"web":   {"me", "web-2"},
		"alias": {"me"}, // the manager lists this pod under another name too
		"api":   {"api-1"},
		"batch": {"batch-1"},
	}))
	got := map[string]bool{}
	for _, d := range buildPendingTestDeployments("web", "me", reg, "help, extra") {
		got[d] = true
	}
	for _, want := range []string{"web", "alias", "help", "extra"} {
		if !got[want] {
			t.Errorf("%q must be asked for, got %v", want, got)
		}
	}
	for _, no := range []string{"api", "batch"} {
		if got[no] {
			t.Errorf("%q holds no pod of ours and must not be asked for", no)
		}
	}
	if len(got) != 4 {
		t.Errorf("no duplicates or extras expected: %v", got)
	}
}

func TestPendingTestsWithoutClusterObjectStillAsksOwnDeployment(t *testing.T) {
	reg := registry.New(&config.Config{PodName: "me"})
	if got := buildPendingTestDeployments("web", "me", reg, ""); len(got) != 1 || got[0] != "web" {
		t.Errorf("got %v", got)
	}
}

func TestOtherDeploymentsAreDueOncePerMinute(t *testing.T) {
	otherFetched = map[string]time.Time{}
	now := time.Now()
	if !otherDeploymentDue("api", now) {
		t.Fatal("first time is due")
	}
	if otherDeploymentDue("api", now.Add(30*time.Second)) {
		t.Error("not due again inside a minute")
	}
	if !otherDeploymentDue("batch", now.Add(30*time.Second)) {
		t.Error("each deployment has its own clock")
	}
	if !otherDeploymentDue("api", now.Add(61*time.Second)) {
		t.Error("due again after a minute")
	}
}
