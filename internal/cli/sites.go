package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ocluso/ocluso/internal/store"
)

// Each vendor's documentation was read on 2026-12-09:
//
//	Vercel      openapi.vercel.sh; vercel.com/docs/environment-variables and
//	            .../sensitive-environment-variables. Variables have an id and a
//	            date of change. Only new deployments get a new value.
//	Cloudflare  github.com/cloudflare/api-schemas; developers.cloudflare.com/
//	            workers/configuration/secrets. Secrets have no date. Every
//	            change makes a new version of the Worker, deployed at once.
//	GitLab      docs.gitlab.com/api/project_level_variables and /ci/variables.
//	            Variables have no date, but their value can be read back.
//	Netlify     open-api.netlify.com; netlify/cli's env-set.ts for what a secret
//	            needs. One date for all deploy contexts of a variable.
//	Fly.io      docs.machines.dev/openapi.json. Secrets have a date of change.
//	            Setting one doesn't touch running Machines.
//	Railway     docs.railway.com/integrations/api/manage-variables and the
//	            schema in railwayapp/cli. Variables have an id and a date.
//	Supabase    api.supabase.com/api/v1-json; supabase.com/docs/guides/functions/
//	            secrets. Secrets have a date. Functions get a new value at once.
var sites = []site{
	{id: "vercel", label: "Vercel", api: "https://api.vercel.com", form: "vercel:PROJECT or vercel:TEAM/PROJECT",
		vars: []string{"VERCEL_TOKEN"}, tool: "vercel", page: "https://vercel.com/account/settings/tokens", rights: "access to the team that has the project",
		env: "production", envs: []string{"production", "preview", "development"},
		parse: func(s string) (string, bool) { return s, partsOK(s, 1, 2) },
		open:  func(x *siteAPI) outside { return vercelSite{x} }},
	{id: "cloudflare", label: "Cloudflare", api: "https://api.cloudflare.com/client/v4", form: "cloudflare:WORKER or cloudflare:ACCOUNT_ID/WORKER",
		vars: []string{"CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"}, tool: "wrangler", page: "https://dash.cloudflare.com/profile/api-tokens", rights: "Workers Scripts: Edit, for that account",
		parse: func(s string) (string, bool) { return s, cfRe.MatchString(s) },
		open:  func(x *siteAPI) outside { return cloudflareSite{x} }},
	{id: "gitlab", label: "GitLab", form: "gitlab:GROUP/PROJECT, or gitlab:HOST/GROUP/PROJECT for your own server",
		vars: []string{"GITLAB_TOKEN", "GL_TOKEN"}, tool: "glab", page: "https://gitlab.com/-/user_settings/personal_access_tokens", rights: "the api scope, and the Maintainer role in the project",
		scoped: true, parse: parseGitLab,
		open: func(x *siteAPI) outside { return &gitlabSite{siteAPI: x} }},
	{id: "netlify", label: "Netlify", api: "https://api.netlify.com/api/v1", form: "netlify:SITE",
		vars: []string{"NETLIFY_AUTH_TOKEN"}, tool: "netlify", page: "https://app.netlify.com/user/applications", rights: "access to the team that has the site",
		env: "production", envs: []string{"production", "deploy-preview", "branch-deploy"},
		parse: func(s string) (string, bool) { return s, partsOK(s, 1, 1) },
		open:  func(x *siteAPI) outside { return netlifySite{x} }},
	{id: "fly", label: "Fly.io", api: "https://api.machines.dev/v1", form: "fly:APP",
		vars: []string{"FLY_API_TOKEN"}, tool: "fly", page: "https://fly.io/dashboard (your app, Tokens)", rights: "a deploy token of the app",
		parse: func(s string) (string, bool) { return s, flyRe.MatchString(s) },
		open:  func(x *siteAPI) outside { return flySite{x} }},
	{id: "railway", label: "Railway", api: "https://backboard.railway.com/graphql/v2", form: "railway:PROJECT_ID/SERVICE. The ID is in the project's web address",
		vars: []string{"RAILWAY_API_TOKEN"}, tool: "railway", page: "https://railway.com/account/tokens", rights: "an account or workspace token, not a project token",
		env: "production", scoped: true, parse: parseRailway,
		open: func(x *siteAPI) outside { return railwaySite{x} }},
	{id: "supabase", label: "Supabase", api: "https://api.supabase.com/v1", form: "supabase:PROJECT_REF, the 20 letters in the project's web address",
		vars: []string{"SUPABASE_ACCESS_TOKEN"}, tool: "supabase", page: "https://supabase.com/dashboard/account/tokens", rights: "the Owner or Administrator role in the project",
		parse: func(s string) (string, bool) { return s, supabaseRe.MatchString(s) },
		open:  func(x *siteAPI) outside { return supabaseSite{x} }},
}

var (
	cfRe       = regexp.MustCompile(`^(?:[0-9a-f]{32}/)?[a-z0-9_][a-z0-9_-]*$`)
	flyRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	supabaseRe = regexp.MustCompile(`^[a-z]{20}$`)
	uuidRe     = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	hostRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*(\.[A-Za-z0-9-]+)+(:[0-9]{1,5})?$`)
)

// partsOK reports whether s is min to max ordinary names with / between them.
func partsOK(s string, min, max int) bool {
	parts := strings.Split(s, "/")
	for _, p := range parts {
		if !ghPartRe.MatchString(p) || p == "." || p == ".." {
			return false
		}
	}
	return len(parts) >= min && len(parts) <= max
}

func dayOf(s string) string { return strings.SplitN(s, "T", 2)[0] }

// --- Vercel ---------------------------------------------------------------------

type vercelSite struct{ *siteAPI }

type vercelVar struct {
	ID         string          `json:"id"`
	Key        string          `json:"key"`
	Type       string          `json:"type"`
	Visibility string          `json:"visibility"`
	Target     json.RawMessage `json:"target"` // "production" or ["production"]
	Branch     string          `json:"gitBranch"`
	By         string          `json:"configurationId"`
	Updated    int64           `json:"updatedAt"`
}

func (v vercelVar) targets() (l []string) {
	one := ""
	if json.Unmarshal(v.Target, &one) == nil && one != "" {
		return []string{one}
	}
	_ = json.Unmarshal(v.Target, &l)
	return l
}

func vercelPlace(place string) (team url.Values, project string) {
	project = strings.TrimPrefix(place, "vercel:")
	if t, p, ok := strings.Cut(project, "/"); ok {
		return url.Values{"slug": {t}}, p
	}
	return url.Values{}, project
}

func (x vercelSite) look(c store.Copy) (there, error) {
	w := there{place: c.Place, when: "Deployments that are running keep what they have: the value counts from the next deployment on. Ocluso starts none."}
	team, name := vercelPlace(c.Place)
	var p struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Account string `json:"accountId"`
	}
	err := x.call(http.MethodGet, apiPath("v9", "projects", name), team, nil, &p)
	if answered(err, 404) {
		return w, fmt.Errorf("there is no project %s at Vercel, or %s can't see it. A team's project: vercel:TEAM/PROJECT", name, x.login)
	}
	if err != nil {
		return w, err
	}
	if p.ID == "" || !partsOK(p.Name, 1, 1) {
		return w, siteError{msg: "Vercel's answer could not be read"}
	}
	w.in, w.what = p.ID, "a Vercel project"
	slug := team.Get("slug")
	if slug == "" && strings.HasPrefix(p.Account, "team_") { // the token's usual team can change
		var t struct {
			Slug string `json:"slug"`
		}
		if x.call(http.MethodGet, apiPath("v2", "teams", p.Account), nil, nil, &t) == nil && partsOK(t.Slug, 1, 1) {
			slug = t.Slug
		}
	}
	if w.place = "vercel:" + p.Name; slug != "" {
		w.place = "vercel:" + slug + "/" + p.Name
	}
	w.who = "Code in every " + c.Env + " deployment there can read it, and so can everyone who can deploy to that environment. Vercel doesn't show it again."
	if c.Env == "development" {
		w.who = "Vercel doesn't show it again, but everyone in the project can use it for development."
	}
	if c.Env == "preview" {
		w.who = "Code in every preview deployment can read it, from any branch. So can everyone who can push one. Vercel doesn't show it again."
	}
	var l struct {
		Envs []vercelVar `json:"envs"`
	}
	if err := x.call(http.MethodGet, apiPath("v10", "projects", p.ID, "env"), team, nil, &l); err != nil {
		return w, err
	}
	for _, v := range l.Envs {
		if v.Key != c.Secret || v.Branch != "" || !contains(v.targets(), c.Env) {
			continue
		}
		readable := v.Visibility == "config" || v.Visibility == "" && v.Type != "sensitive"
		switch {
		case v.By != "":
			return w, fmt.Errorf("%s at Vercel belongs to an integration. Use another name: --as NAME", c.Secret)
		case readable: // its kind can't be changed here for sure
			return w, fmt.Errorf("there already is a variable %s at Vercel whose value people in the project can read. Delete it there and send again, or use another name: --as NAME", c.Secret)
		}
		w.exists, w.id = true, v.ID
		if v.ID != "" && v.Updated != 0 {
			w.state = fmt.Sprintf("%s@%d", v.ID, v.Updated)
			w.day = time.UnixMilli(v.Updated).UTC().Format("2006-01-02")
		}
		if t := v.targets(); len(t) > 1 {
			w.also = "That variable is for " + strings.Join(t, ", ") + ", so it is replaced for all of them."
		}
		break
	}
	return w, nil
}

func (x vercelSite) put(c store.Copy, was there, value string) (string, error) {
	team, _ := vercelPlace(c.Place)
	if was.exists {
		if was.id == "" {
			return "", errors.New("Vercel's answer could not be read")
		}
		if err := x.call(http.MethodPatch, apiPath("v9", "projects", was.in, "env", was.id), team, map[string]string{"value": value}, nil); err != nil {
			return "", err
		}
		return settled(x, c, was.state), nil
	}
	// Without upsert=true, Vercel refuses if there is one after all.
	var out struct {
		Failed []json.RawMessage `json:"failed"`
	}
	err := x.call(http.MethodPost, apiPath("v10", "projects", was.in, "env"), team, map[string]any{"key": c.Secret, "value": value, "type": "sensitive", "target": []string{c.Env}}, &out)
	if err != nil {
		return "", err
	}
	if len(out.Failed) > 0 {
		return "", x.refused(400, vendorText(out.Failed[0]))
	}
	return settled(x, c, ""), nil
}

// --- Cloudflare Workers -----------------------------------------------------------

type cloudflareSite struct{ *siteAPI }

func (x cloudflareSite) account() (string, error) {
	var l struct {
		Result []struct{ ID, Name string } `json:"result"`
	}
	if err := x.call(http.MethodGet, "/accounts", url.Values{"per_page": {"50"}}, nil, &l); err != nil && !answered(err, 403) {
		return "", err
	}
	const write = "write it as cloudflare:ACCOUNT_ID/WORKER"
	switch len(l.Result) {
	case 0:
		return "", fmt.Errorf("%s can't list your Cloudflare accounts, so %s. The ID is in the dashboard's web address", x.login, write)
	case 1:
		return l.Result[0].ID, nil
	}
	s := ""
	for i, r := range l.Result {
		if i == 10 {
			break
		}
		s += "\n  " + printable(r.ID+"  "+r.Name)
	}
	return "", fmt.Errorf("%s can use several Cloudflare accounts, so %s:%s", x.login, write, s)
}

func (x cloudflareSite) version(dir string) (id string, num int, err error) {
	var l struct {
		Result struct {
			Items []struct {
				ID     string `json:"id"`
				Number int    `json:"number"`
			} `json:"items"`
		} `json:"result"`
	}
	if err := x.call(http.MethodGet, dir+"/versions", url.Values{"per_page": {"5"}}, nil, &l); err != nil {
		return "", 0, err
	}
	for _, v := range l.Result.Items {
		if v.Number > num {
			id, num = v.ID, v.Number
		}
	}
	return id, num, nil
}

func (x cloudflareSite) look(c store.Copy) (there, error) {
	// A Worker has one version after another. If the newest is the one that
	// sending the key made, nothing was changed since. If not, it may have been
	// new code only.
	w := there{place: c.Place, vague: true, what: "a Cloudflare Worker", when: "Cloudflare deploys the Worker again with it, so it counts at once. The code stays the same.",
		who: "The Worker's code can read it, and so can everyone who can deploy that Worker. Cloudflare doesn't show it again."}
	acc, worker, ok := strings.Cut(strings.TrimPrefix(c.Place, "cloudflare:"), "/")
	if !ok {
		worker = acc
		var err error
		if acc, err = x.account(); err != nil {
			return w, err
		}
	}
	if w.place = "cloudflare:" + acc + "/" + worker; !cfRe.MatchString(acc + "/" + worker) {
		return w, siteError{msg: "Cloudflare's answer could not be read"}
	}
	w.in = apiPath("accounts", acc, "workers", "scripts", worker)
	var err error
	if w.state, w.num, err = x.version(w.in); answered(err, 404) {
		return w, fmt.Errorf("there is no Worker %s in that Cloudflare account, or %s can't see it", worker, x.login)
	}
	if err != nil {
		return w, err
	}
	var s struct {
		Result struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"result"`
	}
	err = x.call(http.MethodGet, w.in+apiPath("secrets", c.Secret), nil, nil, &s)
	if answered(err, 404) {
		return w, nil
	}
	if err != nil {
		return w, err
	}
	if s.Result.Name != c.Secret || s.Result.Type != "secret_text" {
		return w, fmt.Errorf("%s at Cloudflare is another kind of secret. Use another name: --as NAME", c.Secret)
	}
	w.exists = true
	return w, nil
}

func (x cloudflareSite) put(c store.Copy, was there, value string) (string, error) {
	err := x.call(http.MethodPut, was.in+"/secrets", nil, map[string]string{"name": c.Secret, "text": value, "type": "secret_text"}, nil)
	var e siteError
	if errors.As(err, &e) && strings.Contains(e.says, "latest version") {
		return "", fmt.Errorf("the Worker's newest version isn't deployed, and Cloudflare changes secrets only then. Deploy it first. %w", err)
	}
	if err != nil {
		return "", err
	}
	for try := 0; try < 4; try++ {
		time.Sleep(time.Duration(try) * 500 * time.Millisecond)
		if id, num, err := x.version(was.in); err == nil && num != was.num {
			if num == was.num+1 && was.num > 0 { // ours, and nobody else's since
				return id, nil
			}
			break
		}
	}
	return "", nil
}

// --- GitLab -----------------------------------------------------------------------

type gitlabSite struct {
	*siteAPI
	allBranches bool // for a new variable
}

// gitlabHost is the server in gitlab:HOST/GROUP/PROJECT, "" if none is named.
// A group can have a dot in its name too; then the token doesn't fit the
// "server", and gitlab.com can be written in front.
func gitlabHost(place string) string {
	parts := strings.Split(strings.TrimPrefix(place, "gitlab:"), "/")
	if len(parts) >= 3 && hostRe.MatchString(parts[0]) {
		return strings.ToLower(parts[0])
	}
	return ""
}

func parseGitLab(s string) (string, bool) {
	h := gitlabHost(s)
	rest := s
	if h != "" {
		rest = s[len(h)+1:]
	}
	if !partsOK(rest, 2, 21) {
		return "", false
	}
	if h == "gitlab.com" && gitlabHost(rest) == "" {
		h = ""
	}
	if h != "" {
		rest = h + "/" + rest
	}
	return rest, true
}

type gitlabVar struct {
	Key       string  `json:"key"`
	Value     *string `json:"value"`
	Protected bool    `json:"protected"`
	Scope     string  `json:"environment_scope"`
}

func (x *gitlabSite) look(c store.Copy) (there, error) {
	w := there{place: c.Place, when: "Jobs that start from now on get it."}
	host, project := gitlabHost(c.Place), strings.TrimPrefix(c.Place, "gitlab:")
	if host != "" {
		project = project[len(host)+1:]
	}
	w.in = "/api/v4" + apiPath("projects", project) // the / in it as %2F
	var p struct {
		Path       string `json:"path_with_namespace"`
		Visibility string `json:"visibility"`
	}
	err := x.call(http.MethodGet, w.in, nil, nil, &p)
	if answered(err, 404) {
		return w, fmt.Errorf("there is no project %s at GitLab, or %s can't see it", project, x.login)
	}
	if err != nil {
		return w, err
	}
	full, ok := parseGitLab(firstNonEmpty(host, "gitlab.com") + "/" + p.Path)
	if !ok || p.Path == "" {
		return w, siteError{msg: "GitLab's answer could not be read"}
	}
	w.place, w.what = "gitlab:"+full, "a GitLab project"
	if p.Visibility != "" {
		w.what = strings.Replace("a "+p.Visibility, "a internal", "an internal", 1) + " GitLab project"
	}
	scope := firstNonEmpty(c.Env, "*")
	var v gitlabVar
	err = x.call(http.MethodGet, w.in+apiPath("variables", c.Secret), url.Values{"filter[environment_scope]": {scope}}, nil, &v)
	if err != nil && !answered(err, 404) {
		return w, err
	}
	if w.exists = err == nil; w.exists {
		if v.Key != c.Secret || v.Scope != scope {
			return w, siteError{msg: "GitLab's answer could not be read"}
		}
		if v.Protected && x.allBranches {
			return w, fmt.Errorf("%s at GitLab is only for protected branches. Change that in the project's settings, then send again without --all-branches", c.Secret)
		}
		if v.Value != nil { // hidden ones are null
			w.state = x.print(*v.Value)
		}
	}
	open := x.allBranches
	if w.exists {
		open = !v.Protected
	}
	w.who = "Jobs on protected branches and tags can use it, and code they run can read it."
	if open {
		w.who = "Jobs on every branch can use it, and code they run can read it: everyone who can push there."
	}
	w.who += " Maintainers can see it in the project's settings. It is masked in job logs."
	return w, nil
}

var gitlabMaskRe = regexp.MustCompile(`^\S{8,}$`)

func (x *gitlabSite) put(c store.Copy, was there, value string) (string, error) {
	if !gitlabMaskRe.MatchString(value) {
		return "", errors.New("GitLab can't hide a key in job logs if it is shorter than 8 characters or has spaces or several lines, so it was not sent")
	}
	scope := firstNonEmpty(c.Env, "*")
	// raw: GitLab must not replace a $ in the key.
	body := map[string]any{"value": value, "masked": true, "raw": true}
	var err error
	if was.exists {
		body["filter"] = map[string]string{"environment_scope": scope}
		err = x.call(http.MethodPut, was.in+apiPath("variables", c.Secret), nil, body, nil)
	} else {
		body["key"], body["environment_scope"], body["protected"] = c.Secret, scope, !x.allBranches
		err = x.call(http.MethodPost, was.in+"/variables", nil, body, nil)
	}
	if err != nil {
		return "", err
	}
	return x.print(value), nil
}

// --- Netlify ------------------------------------------------------------------------

type netlifySite struct{ *siteAPI }

func (x netlifySite) look(c store.Copy) (there, error) {
	w := there{place: c.Place, what: "a Netlify site", when: "It counts from the next build and deploy on. Ocluso starts none.",
		who: "Builds and functions there (" + c.Env + ") can read it, and so can everyone who can deploy to the site. Netlify doesn't show it again."}
	name := strings.TrimPrefix(c.Place, "netlify:")
	if !strings.Contains(name, ".") && !uuidRe.MatchString(name) {
		name += ".netlify.app"
	}
	var s struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Team string `json:"account_slug"`
	}
	err := x.call(http.MethodGet, apiPath("sites", name), nil, nil, &s)
	if answered(err, 404) {
		return w, fmt.Errorf("there is no site %s at Netlify, or %s can't see it", strings.TrimSuffix(name, ".netlify.app"), x.login)
	}
	if err != nil {
		return w, err
	}
	if s.ID == "" || s.Team == "" || !partsOK(s.Name, 1, 1) {
		return w, siteError{msg: "Netlify's answer could not be read"}
	}
	w.place, w.id, w.in = "netlify:"+s.Name, s.ID, apiPath("accounts", s.Team, "env")
	var v struct {
		Key     string `json:"key"`
		Secret  bool   `json:"is_secret"`
		Updated string `json:"updated_at"`
		Values  []struct {
			Context string `json:"context"`
		} `json:"values"`
	}
	err = x.call(http.MethodGet, w.in+apiPath(c.Secret), url.Values{"site_id": {s.ID}}, nil, &v)
	if answered(err, 404) {
		return w, nil
	}
	if err != nil {
		return w, err
	}
	if v.Key != c.Secret {
		return w, siteError{msg: "Netlify's answer could not be read"}
	}
	if !v.Secret {
		return w, fmt.Errorf("there already is a variable %s at Netlify whose value people in the team can read. Delete it there and send again, or use another name: --as NAME", c.Secret)
	}
	w.num = 1 // the variable exists, maybe only for other contexts
	for _, y := range v.Values {
		w.exists = w.exists || y.Context == c.Env || y.Context == "all"
	}
	if v.Updated != "" {
		w.state, w.day = c.Secret+"@"+v.Updated, dayOf(v.Updated)
	}
	return w, nil
}

func (x netlifySite) put(c store.Copy, was there, value string) (string, error) {
	one := map[string]string{"context": c.Env, "value": value}
	q := url.Values{"site_id": {was.id}}
	var err error
	if was.num == 1 {
		err = x.call(http.MethodPatch, was.in+apiPath(c.Secret), q, one, nil)
	} else {
		err = x.call(http.MethodPost, was.in, q, []any{map[string]any{"key": c.Secret, "is_secret": true, "scopes": []string{"builds", "functions", "runtime"}, "values": []any{one}}}, nil)
	}
	if err != nil {
		return "", err
	}
	return settled(x, c, was.state), nil
}

// --- Fly.io -------------------------------------------------------------------------

type flySite struct{ *siteAPI }

type flySecret struct {
	Name    string `json:"name"`
	Updated string `json:"updated_at"`
}

func (x flySite) look(c store.Copy) (there, error) {
	app := strings.TrimPrefix(c.Place, "fly:")
	w := there{place: c.Place, what: "a Fly.io app", in: apiPath("apps", app, "secrets", c.Secret),
		when: "Ocluso restarts nothing. Give it to the running Machines with your next deploy, or with: fly secrets deploy --app " + app,
		who:  "The app's code can read it, and so can everyone who can deploy the app. Fly.io doesn't show it again."}
	var a struct {
		Name string `json:"name"`
		Org  struct {
			Name string `json:"name"`
		} `json:"organization"`
	}
	err := x.call(http.MethodGet, apiPath("apps", app), nil, nil, &a)
	if answered(err, 404) {
		return w, fmt.Errorf("there is no app %s at Fly.io, or %s can't see it", app, x.login)
	}
	if err != nil {
		return w, err
	}
	if a.Name != app {
		return w, siteError{msg: "Fly.io's answer could not be read"}
	}
	if a.Org.Name != "" {
		w.what = "a Fly.io app of " + a.Org.Name
	}
	s, err := x.secret(w.in, nil)
	if answered(err, 404) {
		return w, nil
	}
	if err != nil {
		return w, err
	}
	w.exists, w.state, w.day = true, s.Updated, dayOf(s.Updated)
	return w, nil
}

func (x flySite) secret(path string, q url.Values) (s flySecret, err error) {
	err = x.call(http.MethodGet, path, q, nil, &s)
	return s, err
}

func (x flySite) put(c store.Copy, was there, value string) (string, error) {
	var out struct {
		Version int64 `json:"version"`
	}
	if err := x.call(http.MethodPost, was.in, nil, map[string]string{"value": value}, &out); err != nil {
		return "", err
	}
	if out.Version == 0 {
		return "", nil
	}
	// min_version: not an answer from before this change. The same value again
	// keeps its date, so it needn't be a new one.
	s, err := x.secret(was.in, url.Values{"min_version": {fmt.Sprint(out.Version)}})
	if err != nil {
		return "", nil
	}
	return s.Updated, nil
}

// --- Railway ------------------------------------------------------------------------

type railwaySite struct{ *siteAPI }

func parseRailway(s string) (string, bool) {
	id, service, ok := strings.Cut(s, "/")
	id = strings.ToLower(id)
	return id + "/" + service, ok && uuidRe.MatchString(id) && service != "" && !strings.Contains(service, "/") && strings.TrimSpace(service) == service && len(service) <= 100
}

func (x railwaySite) ask(query string, vars map[string]any, into any) error {
	var out struct {
		Data   json.RawMessage `json:"data"`
		Errors json.RawMessage `json:"errors"`
	}
	if err := x.call(http.MethodPost, "", nil, map[string]any{"query": query, "variables": vars}, &out); err != nil {
		return err
	}
	if e := string(out.Errors); e != "" && e != "null" && e != "[]" { // with HTTP 200
		says := vendorText([]byte(`{"errors":` + e + `}`))
		code := 400
		switch l := strings.ToLower(says); {
		case strings.Contains(l, "not authorized"):
			code = 403
		case strings.Contains(l, "not found"):
			code = 404
		}
		return x.refused(code, says)
	}
	if json.Unmarshal(out.Data, into) != nil {
		return siteError{msg: "Railway's answer could not be read"}
	}
	return nil
}

type railwayList struct {
	Edges []struct {
		Node struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Service string `json:"serviceId"`
			Sealed  bool   `json:"isSealed"`
			Updated string `json:"updatedAt"`
		} `json:"node"`
	} `json:"edges"`
	Page struct {
		More bool   `json:"hasNextPage"`
		End  string `json:"endCursor"`
	} `json:"pageInfo"`
}

// only returns the id of the one called name.
func (l railwayList) only(name string) (id string) {
	for _, e := range l.Edges {
		if e.Node.Name == name {
			if id != "" {
				return ""
			}
			id = e.Node.ID
		}
	}
	return id
}

func (x railwaySite) look(c store.Copy) (there, error) {
	w := there{place: c.Place, when: "The running deployment keeps what it has: the value counts from the next deployment on. Ocluso starts none.",
		who: "Code in that service can read it. Everyone with access to that environment can see it at Railway, until you choose Seal there."}
	project, service, _ := strings.Cut(strings.TrimPrefix(c.Place, "railway:"), "/")
	var p struct {
		Project struct {
			Name         string      `json:"name"`
			Environments railwayList `json:"environments"`
			Services     railwayList `json:"services"`
		} `json:"project"`
	}
	err := x.ask(`query($p:String!){project(id:$p){name environments(first:100){edges{node{id name}}} services(first:100){edges{node{id name}}}}}`, map[string]any{"p": project}, &p)
	if answered(err, 404) {
		return w, fmt.Errorf("there is no such project at Railway, or %s can't see it", x.login)
	}
	if err != nil {
		return w, err
	}
	w.what = "a service of the Railway project " + p.Project.Name
	if w.in = p.Project.Environments.only(c.Env); w.in == "" {
		return w, fmt.Errorf("the Railway project %s has no environment %s, or several", printable(p.Project.Name), printable(c.Env))
	}
	if w.id = p.Project.Services.only(service); w.id == "" {
		return w, fmt.Errorf("the Railway project %s has no service %s, or several", printable(p.Project.Name), printable(service))
	}
	// This list has names and dates, no values.
	for after, page := "", 0; ; page++ {
		var v struct {
			Environment struct {
				Variables railwayList `json:"variables"`
			} `json:"environment"`
		}
		vars := map[string]any{"e": w.in}
		if after != "" {
			vars["a"] = after
		}
		if err := x.ask(`query($e:String!,$a:String){environment(id:$e){variables(first:100,after:$a){edges{node{id name serviceId isSealed updatedAt}} pageInfo{hasNextPage endCursor}}}}`, vars, &v); err != nil {
			return w, err
		}
		l := v.Environment.Variables
		for _, e := range l.Edges {
			if n := e.Node; n.Name == c.Secret && n.Service == w.id {
				if w.exists = true; n.ID != "" && n.Updated != "" {
					w.state, w.day = n.ID+"@"+n.Updated, dayOf(n.Updated)
				}
				if n.Sealed {
					w.who = "Code in that service can read it, and so can everyone who can deploy there. It is sealed, so Railway doesn't show it."
				}
				return w, nil
			}
		}
		if !l.Page.More {
			return w, nil
		}
		if after = l.Page.End; after == "" || page == 50 { // a missed one would be overwritten
			return w, siteError{msg: "Railway's list of variables could not be read to its end"}
		}
	}
}

func (x railwaySite) put(c store.Copy, was there, value string) (string, error) {
	if strings.Contains(value, "${{") {
		return "", errors.New("Railway would replace the ${{ in this key, so it was not sent")
	}
	project, _, _ := strings.Cut(strings.TrimPrefix(c.Place, "railway:"), "/")
	var out struct {
		OK bool `json:"variableUpsert"`
	}
	err := x.ask(`mutation($i:VariableUpsertInput!){variableUpsert(input:$i)}`, map[string]any{"i": map[string]any{
		"projectId": project, "environmentId": was.in, "serviceId": was.id, "name": c.Secret, "value": value, "skipDeploys": true}}, &out)
	if err != nil {
		return "", err
	}
	if !out.OK {
		return "", siteError{msg: "Railway's answer could not be read"}
	}
	return settled(x, c, was.state), nil
}

// --- Supabase -----------------------------------------------------------------------

type supabaseSite struct{ *siteAPI }

func (x supabaseSite) look(c store.Copy) (there, error) {
	ref := strings.TrimPrefix(c.Place, "supabase:")
	w := there{place: c.Place, in: apiPath("projects", ref, "secrets"), when: "Edge Functions use it at once.",
		who: "Every Edge Function of the project can read it, and so can everyone who can deploy one. Supabase doesn't show it again."}
	var p struct {
		Name string `json:"name"`
	}
	err := x.call(http.MethodGet, apiPath("projects", ref), nil, nil, &p)
	if answered(err, 404) {
		return w, fmt.Errorf("there is no project %s at Supabase, or %s can't see it", ref, x.login)
	}
	if err != nil {
		return w, err
	}
	w.what = "the Supabase project " + p.Name
	var l []struct {
		Name    string `json:"name"`
		Updated string `json:"updated_at"`
	}
	if err := x.call(http.MethodGet, w.in, nil, nil, &l); err != nil {
		return w, err
	}
	for _, s := range l {
		if s.Name == c.Secret {
			if w.exists = true; s.Updated != "" {
				w.state, w.day = s.Name+"@"+s.Updated, dayOf(s.Updated)
			}
		}
	}
	return w, nil
}

func (x supabaseSite) put(c store.Copy, was there, value string) (string, error) {
	if err := x.call(http.MethodPost, was.in, nil, []any{map[string]string{"name": c.Secret, "value": value}}, nil); err != nil {
		return "", err
	}
	return settled(x, c, was.state), nil
}
