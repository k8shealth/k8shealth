package registry

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/fx/health-agent-go/config"
	"github.com/fx/health-agent-go/models"
)

// What the agent sends to the manager and to peers must not hold secrets, while the agent keeps the real values for itself.
func TestOutgoingScriptPayloadsAreMaskedButTheRegistryKeepsTheRealValues(t *testing.T) {
	r := New(&config.Config{PodName: "pod-1"})
	props := base64.StdEncoding.EncodeToString([]byte("server.port=8080\nspring.datasource.password=RealDbPw12345\n"))
	r.AddScriptPayload("pod-1", models.ScriptPayload{
		Pod: "pod-1", Container: "app",
		Files: []models.ConfigFile{{Path: "/app/a.properties", Type: "properties", Base64: props}},
		SpringDatasources: []models.SpringDatasource{{
			URL: "jdbc:mysql://db/app", Username: "app", Password: "RealDbPw12345", Profile: "prod", PropertiesBase64: props,
		}},
	})

	out := r.GetOwnScriptPayloads()["pod-1"]["app"]
	file, _ := base64.StdEncoding.DecodeString(out.Files[0].Base64)
	if strings.Contains(string(file), "RealDbPw12345") || !strings.Contains(string(file), "server.port=8080") {
		t.Errorf("outgoing file not masked correctly: %s", file)
	}
	if !strings.HasPrefix(out.SpringDatasources[0].Password, "[hidden:") || out.SpringDatasources[0].Username != "app" {
		t.Errorf("outgoing datasource not masked: %+v", out.SpringDatasources[0])
	}

	// Local use keeps the real values: the registry's own copies and the datasource store used for the MySQL checks.
	local := r.GetScriptPayloads()["pod-1"]["app"]
	localFile, _ := base64.StdEncoding.DecodeString(local.Files[0].Base64)
	if !strings.Contains(string(localFile), "RealDbPw12345") || local.SpringDatasources[0].Password != "RealDbPw12345" {
		t.Errorf("registry lost the real values: %+v", local.SpringDatasources)
	}
}
