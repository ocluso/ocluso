package checks

import (
	"testing"

	"github.com/DeeAjayi/ocluso/internal/store"
)

func TestHostOwner(t *testing.T) {
	for _, x := range []struct {
		host, name string
		resource   bool
	}{
		// AWS's own services, by region, and names its customers pick.
		{"lambda.eu-west-1.amazonaws.com", "aws", false}, {"sts.amazonaws.com", "aws", false}, {"KMS.EU-CENTRAL-1.amazonaws.com.", "aws", false},
		{"s3.us-east-1.amazonaws.com", "aws", false}, {"sts.eu-west-1.api.aws", "aws", false},
		{"tfy-infra-tf-us-east-1-073151756246.s3.us-east-1.amazonaws.com", "aws", true}, {"bucket.s3.amazonaws.com", "aws", true},
		{"ab12.execute-api.us-east-1.amazonaws.com", "aws", true}, {"x.lambda-url.eu-west-1.on.aws", "aws", true}, {"d111.cloudfront.net", "aws", true},
		{"lambda.eu-west-1.amazonaws.com.evil.example", "site:evil.example", true}, {"amazonaws.com", "aws", true},
		// Google and Azure.
		{"oauth2.googleapis.com", "google", false}, {"cloudresourcemanager.googleapis.com", "google", false}, {"accounts.google.com", "google", false},
		{"bucket.storage.googleapis.com", "google", true}, {"shop-abc-uc.a.run.app", "google", true}, {"europe-docker.pkg.dev", "google", false},
		{"management.azure.com", "azure", false}, {"login.microsoftonline.com", "azure", false},
		{"shop.blob.core.windows.net", "azure", true}, {"shop.vault.azure.net", "azure", true}, {"shop.azurewebsites.net", "azure", true},
		// The providers Ocluso knows, and everything else by its domain.
		{"api.github.com", "github", false}, {"api.stripe.com", "stripe", false},
		{"api.tailscale.com", "tailscale", false},
		{"api.linode.com", "site:linode.com", true}, {"login.linode.com:8443", "site:linode.com", true},
		{"api.example.co.uk", "site:example.co.uk", true}, {"localhost", "site:localhost", true}, {"140.82.121.6", "site:140.82.121.6", true},
	} {
		o := HostOwner(x.host)
		if o.Name != x.name || o.Resource != x.resource {
			t.Errorf("%s: got %+v, want %s resource=%v", x.host, o, x.name, x.resource)
		}
		if o.Known == (o.Name[:min(5, len(o.Name))] == "site:") {
			t.Errorf("%s: known is %v for %s", x.host, o.Known, o.Name)
		}
	}
}

// A cloud's own service is that cloud's address, also when Ocluso has no
// provider entry for it. What its customers pick stays unknown.
func TestPlaceOfCloud(t *testing.T) {
	github := &store.Token{Provider: "github"}
	for host, want := range map[string]string{
		"oauth2.googleapis.com":          "Google's address, not GitHub's",
		"management.azure.com":           "Azure's address, not GitHub's",
		"lambda.eu-west-1.amazonaws.com": "AWS's address, not GitHub's",
		"bucket.storage.googleapis.com":  "Not an address Ocluso knows for GitHub",
		"x.s3.us-east-1.amazonaws.com":   "Not an address Ocluso knows for GitHub",
	} {
		if p := PlaceOf(github, host); p == nil || p.Text != want || !p.Odd {
			t.Errorf("%s: got %+v, want %q", host, p, want)
		}
	}
	if p := PlaceOf(&store.Token{}, "oauth2.googleapis.com"); p == nil || p.Text != "Google's address" {
		t.Errorf("no provider: %+v", p)
	}
}
