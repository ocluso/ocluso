package cli

import (
	"testing"

	"github.com/ocluso/ocluso/internal/store"
)

func TestProtectedServer(t *testing.T) {
	f := &store.File{Settings: store.Settings{KubeProtected: []store.KubeCluster{{Context: "prod", Server: "https://rancher.example/k8s/clusters/c-prod"}}}}
	for s, want := range map[string]bool{"https://rancher.example/k8s/clusters/c-prod": true, "https://RANCHER.example:443/k8s//clusters/./c-prod/": true, "https://rancher.example/k8s/clusters/c%2dprod": true,
		"https://rancher.example/k8s/clusters/c-dev": false, "https://rancher.example/k8s/clusters/c-dev/../c-prod": true, "https://rancher.example": true, "https://other.example/k8s/clusters/c-prod": false} {
		if got := protectedServer(f, s) != ""; got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}
