package sync

import (
	"strings"
	"testing"
)

func TestClusterObjectKeepsPodNamesAndStartTimeAndSkipsTheRest(t *testing.T) {
	body := `{"name":"c","deployments":{"web":{"name":"web","pods":{
	  "web-1":{"startTime":"2026-12-06T09:27:42Z","containers":{"app":{"cpuUsage":1,"mounts":[{"a":1}]}},"configNaps":["x"]},
	  "web-2":{"containerReady":true}}}}}`
	co, ok := decodeClusterObject(strings.NewReader(body))
	if !ok {
		t.Fatal("must decode")
	}
	pods := co.Deployments["web"].Pods
	if len(pods) != 2 || pods["web-1"].StartTime != "2026-12-06T09:27:42Z" || pods["web-2"].StartTime != "" {
		t.Fatalf("got %+v", pods)
	}
	if _, ok := decodeClusterObject(strings.NewReader("{not json")); ok {
		t.Error("bad json must not be applied")
	}
	// the shared buffer is reused: a second, smaller body must not see leftovers of the first
	co, ok = decodeClusterObject(strings.NewReader(`{"deployments":{"a":{"pods":{"p":{}}}}}`))
	if !ok || len(co.Deployments) != 1 || len(co.Deployments["a"].Pods) != 1 {
		t.Fatalf("got %+v", co)
	}
}
