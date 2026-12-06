package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fx/health-agent-go/config"
	"github.com/fx/health-agent-go/models"
	"github.com/fx/health-agent-go/registry"
)

func post(s *Server, body string) int {
	w := httptest.NewRecorder()
	s.handleSync(w, httptest.NewRequest(http.MethodPost, "/api/sync", bytes.NewReader([]byte(body))))
	return w.Code
}

// An older peer still sends its copy of the cluster object. It must be accepted and skipped, not applied, and the
// peer's own data must still be stored.
func TestOldPeerWithClusterObjectIsAcceptedButItsClusterIsIgnored(t *testing.T) {
	reg := registry.New(&config.Config{PodName: "me"})
	own := &models.ClusterObject{Name: "mine", Deployments: map[string]models.DeploymentObj{"web": {Name: "web"}}}
	reg.SetClusterObject(own)
	s := &Server{Cfg: &config.Config{}, Registry: reg}

	code := post(s, `{"podName":"peer-1","deploymentName":"api",
	  "scriptPayloads":{"peer-1":{"app":{"pod":"peer-1","container":"app"}}},
	  "healthBaseChecks":{"peer-1":{"app":[{"name":"x"}]}},
	  "clusterObject":{"name":"theirs","deployments":{"other":{"name":"other"}}}}`)

	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if got := reg.GetClusterObject(); got == nil || got.Name != "mine" {
		t.Errorf("the peer's cluster object must not replace ours, got %+v", got)
	}
	if reg.GetDeploymentForPod("peer-1") != "api" {
		t.Error("deployment of the peer must be recorded")
	}
	if _, ok := reg.GetScriptPayloads()["peer-1"]["app"]; !ok {
		t.Error("peer script payload must be stored")
	}
	if len(reg.GetHealthBaseChecks()["peer-1"]["app"]) != 1 {
		t.Error("peer health checks must be stored")
	}
}

func TestNewPeerWithoutClusterObjectIsAccepted(t *testing.T) {
	reg := registry.New(&config.Config{PodName: "me"})
	s := &Server{Cfg: &config.Config{}, Registry: reg}
	if code := post(s, `{"podName":"peer-2","deploymentName":"api","scriptPayloads":{"peer-2":{"app":{"pod":"peer-2"}}}}`); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if _, ok := reg.GetScriptPayloads()["peer-2"]; !ok {
		t.Error("payload must be stored")
	}
}

func TestSyncForOwnPodAndBadJSON(t *testing.T) {
	reg := registry.New(&config.Config{PodName: "me"})
	s := &Server{Cfg: &config.Config{}, Registry: reg}
	post(s, `{"podName":"me","deploymentName":"x","scriptPayloads":{"me":{"app":{"pod":"me"}}}}`)
	if _, ok := reg.GetScriptPayloads()["me"]; ok {
		t.Error("a sync naming our own pod must be ignored")
	}
	if code := post(s, `{not json`); code != http.StatusBadRequest {
		t.Errorf("bad json should be 400, got %d", code)
	}
}
