package outgoing

import (
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/keyformat"
)

// A company's own format is taken out of what goes to an AI provider.
func TestCompanyFormatOut(t *testing.T) {
	keyformat.Use([]keyformat.Format{{ID: "acme", Description: "Acme deploy token", Regex: `acme_dep_[A-Za-z0-9]{32}`, Source: keyformat.Company}})
	t.Cleanup(func() { keyformat.Use(nil) })
	key := "acme_dep_" + "Q7xk2Lm9Pz4Rt8Vw1Ny6Bc3Hd5Jf0GsW"
	out, names := New(nil).Text([]byte(`{"prompt":"deploy with `+key+` please"}`), false)
	if strings.Contains(string(out), key) || len(names) != 1 || names[0] != "Acme deploy token" {
		t.Errorf("%s %q", out, names)
	}
}
