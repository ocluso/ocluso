package cli

import (
	"testing"

	"github.com/ocluso/ocluso/internal/dotenv"
)

func TestFilledIn(t *testing.T) {
	a, _, _ := testApp(t)
	for _, c := range []struct {
		path, src string
		vars      map[string]string
		tokens    map[string]string
		want      string // "" = refused
	}{
		{"/p/terraform.tfvars", "a = 1\r\n# pw comes from ocluso as TF_VAR_pw # main\r\n", map[string]string{"TF_VAR_pw": `x"${y}\`}, nil, "a = 1\r\npw = \"x\\\"$${y}\\\\\" # main\r\n"},
		{"/p/terraform.tfvars", "# pw comes from ocluso as TF_VAR_other\n", map[string]string{"TF_VAR_pw": "x"}, nil, ""},
		{"/p/.npmrc", "//r/:_authToken=${T}\n", map[string]string{"T": "abc"}, nil, "//r/:_authToken=abc\n"},
		{"/p/.npmrc", "//r/:_authToken=${T}\n", map[string]string{"T": "a$b"}, nil, ""},
		{"/p/compose.yaml", "services:\n  a:\n    environment:\n      - \"K=${T:?start it with ocluso}\"\n", map[string]string{"T": "abc"}, nil, "services:\n  a:\n    environment:\n      - \"K=abc\"\n"},
		// The variable is handed on in a second way, which would be left empty.
		{"/p/compose.yaml", "services:\n  a:\n    environment:\n      - K=${T:?start it with ocluso}\n      - T\n", map[string]string{"T": "abc"}, nil, ""},
		{"/p/c.json", `{"a": "ocluso://K", "b": 1}`, nil, map[string]string{"K": "x\"\\\tü"}, `{"a": "x\"\\\t\u00fc", "b": 1}`},
		{"/p/c.ini", "[a]\nk = ocluso://K\n", nil, map[string]string{"K": "a;b"}, ""},
	} {
		d, err := a.newConfigDoc(c.path, &dotenv.File{Path: c.path, Src: c.src, Entries: dotenv.Parse(c.src)})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := d.filledIn(c.vars, c.tokens); got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("%s\n got %q %v\nwant %q", c.src, got, err, c.want)
		}
	}
}
