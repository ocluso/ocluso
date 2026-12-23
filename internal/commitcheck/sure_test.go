package commitcheck

import (
	"strings"
	"testing"
)

func TestPossible(t *testing.T) {
	body := strings.Repeat("aB3dE5gH7jK9", 3)
	gh := "ghp_" + body
	aws := strings.Repeat("aB3dE5gH7j", 4)
	pem := "-----BEGIN " + "PRIVATE KEY-----\n" + strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7", 2)[:64] + "\n-----END PRIVATE KEY-----\n"
	for _, c := range []struct{ name, value, want string }{
		{"GITHUB_TOKEN", gh, ""},                                 // a provider's format
		{"NPM_TOKEN", gh, ""},                                    // whatever the name
		{"", "Bearer " + gh, ""},                                 // also inside a longer value
		{"AWS_SECRET_ACCESS_KEY", aws, ""},                       // a format that needs its name
		{"SIGNING_KEY", pem, ""},                                 // a private key
		{"INTERNAL_API_KEY", "9f8a" + body, ByName},              // random, but no known format
		{"MY_AWS_SECRET", aws, ByName},                           // the AWS format needs the AWS name
		{"GITHUB_TOKEN", "ghp_" + strings.ToLower(body), ByName}, // not what GitHub makes
	} {
		if got := Possible(c.name, c.value, ByName); got != c.want {
			t.Errorf("%s=%.12s…: got %q, want %q", c.name, c.value, got, c.want)
		}
	}
	if Format("GITHUB_TOKEN", "") != "" || Format("GITHUB_TOKEN", gh) != "GitHub token" {
		t.Error("Format")
	}
}

// A password the command names is only a possible key; a known format in the
// same command is a sure one.
func TestCommandPossible(t *testing.T) {
	gh := "ghp_" + strings.Repeat("aB3dE5gH7jK9", 3)
	got := map[string]string{}
	for _, k := range NewFinder(nil).Command("PGPASSWORD=Kx7!vmQ2pLw9 psql && GH_TOKEN=" + gh + " gh api user") {
		got[k.Name()] = k.Possible
	}
	if len(got) != 2 || got["PGPASSWORD"] != InCommand || got["GitHub token"] != "" {
		t.Fatalf("%v", got)
	}
}

func TestSplit(t *testing.T) {
	s := Scan{Hits: []Hit{{File: "a", Kind: "GitHub token"}, {File: "b", Kind: "PGPASSWORD", Possible: InCommand}, {File: "c", Kind: "decoy", Decoy: true, Possible: InCommand}}}
	sure, possible := s.Split()
	if len(sure) != 2 || sure[1].File != "c" || len(possible) != 1 || possible[0].File != "b" {
		t.Fatalf("%v %v", sure, possible)
	}
}
