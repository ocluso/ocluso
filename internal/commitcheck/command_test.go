package commitcheck

import (
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/redact"
)

func TestCommand(t *testing.T) {
	const pw = "Kx7!vmQ2pLw9"
	const long = "aB3dE5gH7jK9mN1pQ3sT5vW7"
	stored := "zz" + long + "Y8"
	f := NewFinder([]redact.Secret{{Name: "MINE", Value: stored}})
	for cmd, want := range map[string]string{
		"PGPASSWORD=" + pw + " psql -h db.acme.com":     "PGPASSWORD=" + pw,
		"export MYSQL_PWD='" + pw + "'; mysql":          "MYSQL_PWD=" + pw,
		"sshpass -p '" + pw + "' ssh root@1.2.3.4":      "ssh password=" + pw,
		"mysql -h db.acme.com -u root -p" + pw + " app": "MySQL password=" + pw,
		"mysql -p" + pw:                                               "MySQL password=" + pw,
		"mysql --password=" + pw + " app":                             "--password=" + pw,
		"curl -u admin:" + pw + " https://x.io":                       "password for curl=" + pw,
		`curl -H "Authorization: Bearer ` + long + `" https://x.io`:   "Authorization header=" + long,
		"curl -H 'X-Api-Key: " + long + "' https://x.io":              "X-Api-Key header=" + long,
		"psql postgres://app:" + pw + "@db.acme.com:5432/app":         "password in an address=" + pw,
		`curl -d '{"user":"a","password":"` + pw + `"}' https://x.io`: "password=" + pw,
		`curl -d "{\"client-secret\":\"` + pw + `\"}" https://x.io`:   "client-secret=" + pw,
		"tool --client-secret " + pw:                                  "--client-secret=" + pw,
		"deploy " + stored:                                            "MINE=" + stored,
		"ACME_TOKEN=" + stored + " deploy":                            "MINE=" + stored, // once, under the name it has in ocluso
		"A_TOKEN=" + long + " B_SECRET=" + pw + " x":                  "A_TOKEN=" + long + ",B_SECRET=" + pw,
		// Not keys.
		"PGPASSWORD=$PGPASSWORD psql": "", "PGPASSWORD=postgres psql": "", "PGPASSWORD=\"$(cat f)\" psql": "",
		`curl -H "Authorization: Bearer $TOKEN" https://x.io`: "", "curl -u \"me:$PASS\" https://x.io": "",
		"MAX_TOKENS=1234abcd run": "", "TOKEN_FILE=abc12345 run": "", "API_KEY=<your-key-1> run": "", "API_KEY=your-api-key-1 run": "",
		"docker run --name mysql -p3306:3306 mysql": "", "mysql --port=33061234 -p": "", "docker build --secret id=npm1,src=.npmrc .": "",
		"psql postgres://app:" + pw + "@localhost:5432/app": "", "psql postgres://app:" + pw + "@127.0.0.1/app": "",
		"git push https://github.com/a/b": "", "npm run test:*": "", "gh auth token": "", "docker login --password-stdin": "",
		"KEY_PASSWORD=/run/secrets/pw1 x": "", "tool --token ~/token1.txt": "", "curl -H 'Authorization: Bearer short1' x": "",
		"GITHUB_TOKEN=ghp_... gh": "", "": "",
		"OAUTH2_TOKEN_ENDPOINT=auth2.acme.io run": "", "TOKEN_HOST=auth2.acme.io run": "", "OIDC_TOKEN_URI=urn1:acme:token x": "",
		`curl -d '{"tokenEndpoint":"auth2.acme.io/x"}' https://x.io`: "", `curl -d '{"token_scope":"repo,gist2"}' https://x.io`: "",
	} {
		var got []string
		for _, x := range f.Command(cmd) {
			got = append(got, x.Name()+"="+cmd[x.Start:x.End])
		}
		if s := strings.Join(got, ","); s != want {
			t.Errorf("%s\n got %q\nwant %q", cmd, s, want)
		}
	}
}

func FuzzCommand(f *testing.F) {
	f.Add(`A_TOKEN="x`)
	f.Add("sshpass -p '''")
	find := NewFinder(nil)
	f.Fuzz(func(t *testing.T, s string) {
		end := 0
		for _, x := range find.Command(s) {
			if x.Start < end || x.End <= x.Start || x.End > len(s) {
				t.Fatalf("bad span %v in %q", x, s)
			}
			end = x.End
		}
	})
}
