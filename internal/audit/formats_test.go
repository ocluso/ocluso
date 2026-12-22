package audit

import (
	"testing"

	"github.com/DeeAjayi/ocluso/internal/keyformat"
)

// A command in the log has the company's own formats masked too.
func TestMaskCompanyFormat(t *testing.T) {
	keyformat.Use([]keyformat.Format{{ID: "acme", Regex: `acme_dep_[A-Za-z0-9]{32}`, Source: keyformat.Company}})
	t.Cleanup(func() { keyformat.Use(nil) })
	got := MaskCommand("deploy --key acme_dep_"+"Q7xk2Lm9Pz4Rt8Vw1Ny6Bc3Hd5Jf0GsW --now", nil)
	if got != "deploy --key [REDACTED] --now" {
		t.Errorf("%q", got)
	}
}
