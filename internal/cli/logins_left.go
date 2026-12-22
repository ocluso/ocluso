package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/config"
)

// Logins that can't be taken over without breaking something. They are shown
// with the reason and with what to do instead.
//
// vercel, wrangler, gcloud and Hugging Face's browser login renew themselves:
// the program writes the new one back, so a copy would soon be a dead one. And
// none of these programs can ask another one for its login. An environment
// variable from a shim is no way out either: Hugging Face's file is read by
// Python programs, and twine mostly runs inside a virtual environment, whose
// folder comes before the shims.

var leftRe = map[string]*regexp.Regexp{
	"hf":        regexp.MustCompile(`\S{8}`),
	"hf more":   regexp.MustCompile(`(?m)^\s*hf_token\s*=\s*\S`),
	"uv":        regexp.MustCompile(`(?m)^\s*(?:password|token)\s*=\s*["']?[^"'\s]`),
	"vercel":    regexp.MustCompile(`"(?:token|refreshToken)"\s*:\s*"[^"]`),
	"wrangler":  regexp.MustCompile(`(?m)^\s*(?:oauth|refresh)_token\s*=\s*["'][^"']`),
	"gcloud":    regexp.MustCompile(`"(?:refresh_token|private_key)"\s*:\s*"[^"]`),
	"pypi pass": regexp.MustCompile(`^\s*password\s*[=:]\s*\S`),
}

// leftFiles are the files a tool keeps its login in. Not all have to exist.
func leftFiles(tool string) []string {
	home := config.Home()
	dir := func(env, mac, other string) string { // where node's xdg-app-paths looks
		if d := os.Getenv(env); d != "" {
			return d
		}
		if runtime.GOOS == "darwin" {
			return filepath.Join(home, mac)
		}
		return filepath.Join(home, other)
	}
	switch tool {
	case "hf":
		// https://github.com/huggingface/huggingface_hub/blob/main/src/huggingface_hub/constants.py
		cache := firstNonEmpty(os.Getenv("XDG_CACHE_HOME"), filepath.Join(home, ".cache"))
		file := untilde(firstNonEmpty(os.Getenv("HF_TOKEN_PATH"), filepath.Join(firstNonEmpty(os.Getenv("HF_HOME"), filepath.Join(cache, "huggingface")), "token")))
		return []string{file, filepath.Join(filepath.Dir(file), "stored_tokens")}
	case "pypi":
		// https://packaging.python.org/en/latest/specifications/pypirc/
		// https://docs.astral.sh/uv/concepts/authentication/cli/
		uv := firstNonEmpty(os.Getenv("UV_CREDENTIALS_DIR"), filepath.Join(firstNonEmpty(os.Getenv("XDG_DATA_HOME"), filepath.Join(home, ".local", "share")), "uv", "credentials"))
		return []string{filepath.Join(home, ".pypirc"), filepath.Join(uv, "credentials.toml")}
	case "vercel":
		// https://github.com/vercel/vercel/blob/main/packages/cli-config/src/paths.ts
		return []string{filepath.Join(dir("XDG_DATA_HOME", "Library/Application Support", ".local/share"), "com.vercel.cli", "auth.json")}
	case "wrangler":
		// https://developers.cloudflare.com/workers/wrangler/commands/general/#login
		var out []string
		for _, d := range []string{filepath.Join(home, ".wrangler"), filepath.Join(dir("XDG_CONFIG_HOME", "Library/Preferences", ".config"), ".wrangler")} {
			main := filepath.Join(d, "config", "default.toml")
			out = append(out, main)
			files, _ := filepath.Glob(filepath.Join(d, "config", "*.toml"))
			for _, p := range files {
				if p != main {
					out = append(out, p)
				}
			}
		}
		return out
	case "gcloud":
		// https://docs.cloud.google.com/docs/authentication/application-default-credentials
		d := firstNonEmpty(os.Getenv("CLOUDSDK_CONFIG"), filepath.Join(home, ".config", "gcloud"))
		return []string{filepath.Join(d, "credentials.db"), filepath.Join(d, "application_default_credentials.json")}
	case loginAzure:
		return azureFiles()
	}
	return nil
}

func leftLogins(tool string) (out []*login) {
	has := func(re, path string) bool { return leftRe[re].Match(readPlain(path, 16<<20)) }
	add := func(what, why string) { out = append(out, &login{Tool: tool, What: what, State: "left", Why: why}) }
	files := leftFiles(tool)
	switch tool {
	case loginAzure:
		return azureLogins()
	case "hf":
		if has("hf", files[0]) || has("hf more", files[1]) {
			add("huggingface.co", "Python programs read it from a file themselves, and would be signed out. Better: hf auth logout, then a read-only token with ocluso add HF_TOKEN, and ocluso run -t HF_TOKEN -- python ...")
		}
	case "pypi":
		section, seen := "", map[string]bool{}
		for _, l := range strings.Split(string(readPlain(files[0], 1<<20)), "\n") {
			if m := iniHead.FindStringSubmatch(l); m != nil {
				section = m[1]
			} else if leftRe["pypi pass"].MatchString(l) && !seen[section] {
				seen[section] = true
				add(firstNonEmpty(section, "~/.pypirc"), "twine mostly runs in a virtual environment, where ocluso's shims don't reach it. Better: take it out of ~/.pypirc, then a token for one project with ocluso add TWINE_PASSWORD, and ocluso run -t TWINE_PASSWORD -- twine upload ... (uv: UV_PUBLISH_TOKEN)")
			}
		}
		if has("uv", files[1]) {
			add("uv auth login", "uv reads it from a file itself. Better: uv auth logout, then give uv the password for a command with ocluso run and UV_INDEX_NAME_PASSWORD")
		}
	case "vercel":
		if has("vercel", files[0]) {
			add("vercel.com", "vercel renews it and writes the new one back, so a copy would stop working. Better: vercel logout, then a token that ends, with ocluso add VERCEL_TOKEN --for vercel")
		}
	case "wrangler":
		for _, p := range files {
			if has("wrangler", p) {
				add("Cloudflare", "wrangler renews it and writes the new one back, so a copy would stop working. Better: wrangler logout, then a token with few rights, with ocluso add CLOUDFLARE_API_TOKEN --for wrangler. Or: wrangler login --use-keyring")
				return out
			}
		}
	case "gcloud":
		if has("gcloud", files[0]) {
			add("Google Cloud", "gcloud keeps and renews it itself. Give other programs a key for an hour instead: ocluso add GOOGLE_OAUTH_ACCESS_TOKEN --from gcloud://active --for tofu")
		}
		if has("gcloud", files[1]) {
			add("application default", "Google's libraries read it from a file themselves. If only tofu or terraform need it: ocluso add GOOGLE_OAUTH_ACCESS_TOKEN --from gcloud://active --for tofu, then gcloud auth application-default revoke")
		}
	}
	return out
}
