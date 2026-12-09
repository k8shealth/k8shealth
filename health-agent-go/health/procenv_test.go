package health

import "testing"

func TestProcessEnvIsCachedUntilReset(t *testing.T) {
	resetProcessEnv()
	t.Setenv("HM_PROCENV_X", "1")
	if processEnv()["HM_PROCENV_X"] != "1" {
		t.Fatal("first read must see the variable")
	}
	t.Setenv("HM_PROCENV_X", "2")
	if processEnv()["HM_PROCENV_X"] != "1" {
		t.Error("a second read inside the refresh period must be served from the cache")
	}
	resetProcessEnv()
	if processEnv()["HM_PROCENV_X"] != "2" {
		t.Error("after a reset the new value must be read")
	}
}
