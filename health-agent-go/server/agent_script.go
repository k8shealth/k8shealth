package server

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"

	"github.com/fx/health-agent-go/update"
)

// agentScript is the health-agent.sh that goes with this agent build. The script running inside each application
// container asks its pod's agent for it, so the script follows the agent: an in-place agent update (or a roll
// back to the image's build) carries the matching script along, with no ConfigMap and no pod restart.
// The copy in agentscript/ is kept identical to ../health-agent/agent.sh (the build copies it after stamping its
// version; a test fails if they drift).
//
//go:embed agentscript/agent.sh
var agentScript []byte

var scriptVersionRe = regexp.MustCompile(`(?m)^SCRIPT_VERSION="([0-9A-Za-z._-]{1,64})"\r?$`)

// embeddedScriptInfo returns the embedded script's version and sha256, or "" when it declares no version.
func embeddedScriptInfo() (version, sum string) {
	m := scriptVersionRe.FindSubmatch(agentScript)
	if m == nil {
		return "", ""
	}
	h := sha256.Sum256(agentScript)
	return string(m[1]), hex.EncodeToString(h[:])
}

// handleAgentScriptVersion answers "<version> <sha256>" so the script can decide cheaply whether to fetch the body.
// 204 means "do not update": self-update is switched off for this pod (HEALTH_AGENT_AUTOUPDATE=off).
func (s *Server) handleAgentScriptVersion(w http.ResponseWriter, r *http.Request) {
	version, sum := embeddedScriptInfo()
	if version == "" || update.Disabled() {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "%s %s\n", version, sum)
}

// handleAgentScript serves the script body. It is refused when self-update is off, so a pod that opted out never
// pulls a script from its agent.
func (s *Server) handleAgentScript(w http.ResponseWriter, r *http.Request) {
	if version, _ := embeddedScriptInfo(); version == "" || update.Disabled() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Write(agentScript)
}
