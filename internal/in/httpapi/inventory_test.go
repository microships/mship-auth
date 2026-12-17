package httpapi

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated"
	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/core/auth/iam/local/strategies"
	"github.com/pelletier/go-toml/v2"
)

type allProviders struct{ federated.Flow }

func (allProviders) Providers() []iam.ProviderID {
	return []iam.ProviderID{iam.Google, iam.Apple, iam.Facebook}
}

// Match the projected inventory against the real mux without executing handlers.
func TestEntryInventory(t *testing.T) {
	api := API{Development: true, Federated: allProviders{}, Local: &local.Flow{Setup: strategies.Setup{}}}
	mux := api.primaryMux()
	read := func(path string, dst any) {
		t.Helper()
		data, err := os.ReadFile("../../../.mship/configs/" + path + ".toml")
		if err != nil {
			t.Fatal(err)
		}
		if err := toml.Unmarshal(data, dst); err != nil {
			t.Fatal(err)
		}
	}
	type route struct{ Method, Path, Transport string }
	var entries map[string]route
	read("ports/entries", &entries)
	if len(entries) != 18 {
		t.Fatalf("expected 18 operations, got %d", len(entries))
	}
	for _, env := range []string{"local", "stage", "prod"} {
		var plugs struct{ Entry map[string]route }
		read("plugs/"+env, &plugs)
		seen := map[string]bool{}
		for key, r := range entries {
			if r.Transport == "httpManual" {
				r = plugs.Entry[key]
			}
			path := strings.NewReplacer("{provider}", "google", "{operation}", "continue").Replace(r.Path)
			if r.Method == "" || !strings.HasPrefix(path, "/") {
				t.Fatalf("%s.%s: missing route", env, key)
			}
			_, pattern := mux.Handler(httptest.NewRequest(r.Method, path, nil))
			if pattern == "" || seen[pattern] {
				t.Errorf("%s.%s: missing or duplicate handler for %s %s", env, key, r.Method, path)
			}
			seen[pattern] = true
		}
	}
}
