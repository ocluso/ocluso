package cli

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestKubeSA(t *testing.T) {
	jwt := func(c map[string]any) string {
		p := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
		return p(map[string]string{"alg": "RS256"}) + "." + p(c) + ".sig"
	}
	for _, c := range []struct {
		claims map[string]any
		want   string
	}{
		{map[string]any{"kubernetes.io/serviceaccount/namespace": "ci", "kubernetes.io/serviceaccount/service-account.name": "deployer"}, "ci/deployer"},
		{map[string]any{"kubernetes.io": map[string]any{"namespace": "ci", "serviceaccount": map[string]string{"name": "bot"}}}, "ci/bot"},
		{map[string]any{"sub": "system:serviceaccount:kube-system:admin"}, "kube-system/admin"},
		{map[string]any{"sub": "alice@example.com"}, ""},
		{map[string]any{"sub": "system:serviceaccount:a/b:c"}, ""},
	} {
		if got := kubeSA(jwt(c.claims)); got != c.want {
			t.Errorf("%v: %q", c.claims, got)
		}
	}
	if kubeSA("tok-not-a-jwt") != "" {
		t.Fatal("a plain token")
	}
}
