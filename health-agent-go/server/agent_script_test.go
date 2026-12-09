package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestEmbeddedScriptDeclaresAVersion(t *testing.T) {
	v, sum := embeddedScriptInfo()
	if v == "" || len(sum) != 64 {
		t.Fatalf("embedded script has no usable version (%q, %q)", v, sum)
	}
	if bytes.Contains(agentScript, []byte("\r")) {
		t.Fatal("embedded script has CR characters; sh would choke on them")
	}
}

// The copy in agentscript/ must be the repository's health-agent/agent.sh (the build refreshes it after stamping the
// version); only the SCRIPT_VERSION line may differ.
func TestEmbeddedScriptMatchesSource(t *testing.T) {
	src, err := os.ReadFile("../../health-agent/agent.sh")
	if err != nil {
		t.Skip("health-agent/agent.sh is not next to this module")
	}
	strip := func(b []byte) string {
		return regexp.MustCompile(`(?m)^SCRIPT_VERSION=.*\n`).ReplaceAllString(strings.ReplaceAll(string(b), "\r\n", "\n"), "")
	}
	if strip(src) != strip(agentScript) {
		t.Fatal("server/agentscript/agent.sh differs from health-agent/agent.sh: copy it over (make sync-agent-sh)")
	}
}

func TestAgentScriptEndpoints(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.handleAgentScriptVersion(rec, httptest.NewRequest("GET", "/api/agent-script/version", nil))
	v, sum := embeddedScriptInfo()
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != v+" "+sum {
		t.Fatalf("version endpoint: %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.handleAgentScript(rec, httptest.NewRequest("GET", "/api/agent-script", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), agentScript) {
		t.Fatalf("script endpoint: %d", rec.Code)
	}
}

func TestAgentScriptOffWhenAutoUpdateDisabled(t *testing.T) {
	t.Setenv("HEALTH_AGENT_AUTOUPDATE", "off")
	s := &Server{}
	rec := httptest.NewRecorder()
	s.handleAgentScriptVersion(rec, httptest.NewRequest("GET", "/api/agent-script/version", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("version endpoint should be 204 when disabled, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.handleAgentScript(rec, httptest.NewRequest("GET", "/api/agent-script", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("script endpoint should be 404 when disabled, got %d", rec.Code)
	}
}
