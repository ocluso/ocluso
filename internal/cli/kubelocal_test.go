package cli

import (
	"net"
	"testing"
)

func TestLocalAddr(t *testing.T) {
	for server, want := range map[string]string{
		"https://127.0.0.1:6443":                  "127.0.0.1:6443",
		"https://0.0.0.0:41234":                   "0.0.0.0:41234",
		"https://localhost":                       "localhost:443",
		"https://[::1]:8443/":                     "[::1]:8443",
		"https://kubernetes.docker.internal:6443": "",
		"https://192.168.49.2:8443":               "",
		"https://k8s.example.com:443":             "",
		"127.0.0.1:6443":                          "",
	} {
		if got := localAddr(server); got != want {
			t.Errorf("%s: %q", server, got)
		}
	}
}

func TestTestCluster(t *testing.T) {
	for name, want := range map[string]bool{"kind-kind": true, "k3d-dev": true, "docker-desktop": true, "minikube": true, "prod": false, "kind": false, "my-kind-prod": false} {
		if testCluster(name) != want {
			t.Errorf("%s", name)
		}
	}
}

func TestRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	addr := l.Addr().String()
	if refused(addr) {
		t.Errorf("listening, but refused")
	}
	l.Close()
	if !refused(addr) {
		t.Errorf("closed, but not refused")
	}
}
