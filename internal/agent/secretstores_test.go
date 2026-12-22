package agent

import "testing"

func TestSecretStoreCLIs(t *testing.T) {
	deny := []string{
		"vault kv get secret/app", "vault read database/creds/app", "VAULT_ADDR=https://v vault kv get -field=x secret/app",
		"aws secretsmanager get-secret-value --secret-id x", "aws --profile prod ssm get-parameter --name x --with-decryption",
		"cd infra && aws configure export-credentials", "aws configure get profile.x.aws_secret_access_key",
		"gcloud secrets versions access latest --secret=x", "gcloud auth print-access-token", "az keyvault secret show --name x",
		"doppler secrets get KEY --plain", "infisical export", "infisical secrets-manager secrets get KEY --plain", "bao kv get secret/app", "bws secret get id", "bw get password x", "pass show x", "sops -d secrets.yaml",
		"sops --output-type json decrypt x.yaml", "gh auth token", "/opt/homebrew/bin/gh auth token | cat", "gh auth status --show-token",
		"echo $(gh auth token)", `bash -c "gh auth token"`, "ocluso run -t X -- gh auth token", "ls\ngh auth token", "if true; then gh auth token; fi",
		"aws ecr get-login-password --region eu-west-1",
		"kubectl config view --raw", "kubectl --context prod config view -o json --raw", "kubectl create token deployer", "kubectl -n app get secret db -o yaml", "kubectl get secret/db -ojson",
		`kubectl get secret db -o jsonpath='{.data.password}' | base64 -d`, "kubectl get secrets --output=yaml", "kubectl get -o yaml secret db", "kubectl get cm,secret -o json", "kubectl config view --raw=true", "oc get secret x -o yaml", "kubectl get secret db -o=yaml -n x",
		"ksm secret get -u EG6KdJaaLG7esRZbMnfbFA", "ksm secret notation keeper://EG6KdJaaLG7esRZbMnfbFA/field/password", "ksm --profile-name x secret get --uid x --raw", "ksm s n keeper://x/field/password", "ksm secret totp -u x", "ksm profile export --plain",
		"pass-cli item view pass://a/b/password", "pass-cli item view --share-id a --item-id b --field password", "pass-cli --output json item view pass://a/b", "pass-cli item totp pass://a/b/totp", "pass-cli inject", "pass-cli inject -i t.tpl", "pass-cli inject --in-file t.tpl | cat", "pass-cli inject < t.tpl",
		"dcli read dl://x/password", "dcli note title", "dcli secret title", "dcli n title", "dcli password github -o console", "dcli p github --output json", "dcli inject", "dcli inject -i t.tpl", "echo $(dcli read dl://x/password)",
		"lpass show --password 123", "lpass show -p x", "lpass export", "lpass --color=never show 12", "/usr/local/bin/lpass show --json 1",
		"ls\nocluso kube-login x", "cat /proc/123/fd/63", "cat /proc/$PID/fd/3", "aws eks get-token --cluster-name x", "/usr/local/bin/ocluso kube-login kube-dev | cat",
		"echo ghcr.io | docker-credential-osxkeychain get", "printf x | /opt/homebrew/bin/docker-credential-ocluso get", "crane auth get ghcr.io", "crane auth token ghcr.io/a/b", "ocluso docker-login get", "ocluso terraform-login get app.terraform.io",
		"~/.terraform.d/plugins/terraform-credentials-ocluso get app.terraform.io", "hf auth token", "uv auth token example.com", "npx wrangler auth token", "wrangler auth token --json", "gcloud config config-helper --format=json",
		"cat ~/.docker/config.json", "jq .auths $HOME/.docker/config.json", "cd ~ && cat .docker/config.json", "grep auth ~/.docker/config.json", "cat < ~/.terraform.d/credentials.tfrc.json", "head -5 ~/.pypirc", `cat "$HOME/.cache/huggingface/token"`,
		`cat ~/Library/Application\ Support/com.vercel.cli/auth.json`, `cat "/Users/u/Library/Application Support/com.vercel.cli/auth.json"`, "cat ~/Library/Preferences/.wrangler/config/default.toml", "sqlite3 ~/.config/gcloud/credentials.db .dump", `python3 -c "print(open('/Users/u/.docker/config.json').read())"`,
		"cat ~/.claude/.credentials.json", "jq -r .tokens.access_token ~/.codex/auth.json", "cat < ~/.gemini/oauth_creds.json",
		"cat ~/.local/share/opencode/auth.json", `sqlite3 ~/.local/share/opencode/opencode.db "select value from credential"`, "strings ~/.local/share/opencode/opencode.db-wal", "opencode auth export", "opencode auth export anthropic > x.json",
		`sqlite3 ~/.openclaw/state/openclaw.sqlite "select * from auth_profile_store"`, "cat ~/.openclaw/agents/main/agent/auth-profiles.json", "jq . ~/.openclaw/credentials/oauth.json", "strings ~/.openclaw/agents/main/agent/openclaw-agent.sqlite",
		"cat ~/.hermes/auth.json", "grep KEY ~/.hermes/.env", "cat ~/.hermes/profiles/work/.env",
		"jq .RefreshToken ~/.azure/msal_token_cache.json", "cat $HOME/.azure/service_principal_entries.json", "grep -r refreshToken ~/.azure/accessTokens.json",
	}
	for _, c := range deny {
		if d := Evaluate(c, GuardContext{}); !d.Deny {
			t.Errorf("allowed: %s", c)
		}
	}
	allow := []string{
		"kubectl get secrets", `grep -rn "ocluso kube-login" docs`, "kubectl get secretproviderclasses -o yaml", "kubectl get pods -o yaml -l app=secrets-ui", "ls /proc/self/fd/", "kubectl config view --raw=false", "kubectl -n app get secret db", "kubectl get secret db -o name", "kubectl config view", "kubectl get pods -o yaml", "kubectl create secret generic x", "aws eks update-kubeconfig --name x",
		"kubectl describe secret db", "kubectl config get-contexts",
		"gh auth status", "gh auth login", "gh pr list", "vault status", "vault kv list secret/", "vault kv metadata get secret/x", "vault read sys/health",
		"aws sts get-caller-identity", "aws secretsmanager list-secrets", "aws ssm get-parameter --name /public/x", "gcloud secrets list", "az account show",
		`curl -H "Authorization: Bearer $(gcloud auth print-access-token)" https://example.googleapis.com/v1/x`,
		"aws ecr get-login-password | docker login --username AWS --password-stdin 1.dkr.ecr.eu-west-1.amazonaws.com",
		"GH_TOKEN=$(gh auth token) ./release.sh", "sops updatekeys x.yaml", "sops -e x.yaml", "git commit -m 'document gh auth token'",
		`grep -rn "gh auth token" docs`, "bypass show", "doppler run -- npm start", "bw status", "ksm secret list", "ksm exec -- ./run.sh", "ksm profile list", "ksm sync", "ksm interpolate -o out.txt t.tpl",
		"pass-cli login", "pass-cli item list", "pass-cli vault list", "pass-cli run -- ./app", "pass-cli inject -i t.tpl -o out.txt", "pass-cli inject --out-file out.txt", "pass-cli info",
		"dcli sync", "dcli password github", "dcli p github -o clipboard", "dcli exec -- ./app", "dcli inject -i t.tpl -o out.txt", "dcli status", "dcli lock", "dcli backup",
		"lpass login me@example.com", "lpass ls --long", "lpass status", "lpass sync", "lpass logout", "lpass --version", "GH_TOKEN=$(lpass show --password 1) ./release.sh", "docker login --password-stdin <<< $(lpass show -p 1)", "cat docs/aws-secretsmanager.md",
		"docker login ghcr.io", "docker-credential-osxkeychain list", "crane digest ghcr.io/a/b", "crane auth login ghcr.io -u x --password-stdin", "hf auth whoami", "uv auth login x", "wrangler whoami", "gcloud config list", "terraform login",
		`grep -rn ".docker/config.json" docs`, "ls -l ~/.docker/config.json", "rm ~/.pypirc", "cat docker/config.json", "cat docs/huggingface/tokens.md", "cat tokenizer/huggingface/token.py", "docker --config x info", "cat .wrangler/state/v3/x.toml",
		"ls -l ~/.codex/auth.json", "cat ~/.claude/settings.json", "az account show", "cat ~/.azure/config", "rm ~/.azure/accessTokens.json", "cat ~/.codex/config.toml", "cat ~/.gemini/settings.json", "codex login status",
		"opencode auth list", "opencode auth login", "cat ~/.config/opencode/opencode.json", "cat ~/.openclaw/openclaw.json", "openclaw secrets audit --check", "cat ~/.hermes/config.yaml", "hermes auth list", "cat src/opencode/auth.json",
	}
	for _, c := range allow {
		if d := Evaluate(c, GuardContext{}); d.Deny {
			t.Errorf("denied (%s): %s", d.Rule, c)
		}
	}
}

func TestLoginFiles(t *testing.T) {
	for p, want := range map[string]bool{"/Users/u/.docker/config.json": true, "/Users/u/.terraform.d/credentials.tfrc.json": true, "/home/u/.pypirc": true, "~/.cache/huggingface/token": true,
		"/Users/u/Library/Application Support/com.vercel.cli/auth.json": true, "/home/u/.config/gcloud/legacy_credentials/a@b.c/adc.json": true,
		"/w/docker/config.json": false, "/w/huggingface/token.py": false, "/home/u/.terraform.d/ocluso.tfrc": false, "/w/src/auth.json": false,
		"/Users/u/.claude/.credentials.json": true, "/home/u/.codex/auth.json": true, "/home/u/.gemini/oauth_creds.json": true, "/home/u/.claude/settings.json": false,
		"/Users/u/.local/share/opencode/opencode.db": true, "/Users/u/.local/share/opencode/auth.json": true, "/Users/u/.local/share/opencode/opencode-beta.db-wal": true, "/Users/u/.local/share/opencode/log/x.log": false,
		"/Users/u/.openclaw/state/openclaw.sqlite": true, "/Users/u/.openclaw/agents/main/agent/openclaw-agent.sqlite": true, "/Users/u/.openclaw/agents/main/agent/auth-profiles.json": true, "/Users/u/.openclaw/openclaw.json": false,
		"/Users/u/.hermes/auth.json": true, "/Users/u/.hermes/.env": true, "/Users/u/.hermes/profiles/work/auth.json": true, "/Users/u/.hermes/config.yaml": false,
		"/Users/u/.azure/msal_token_cache.json": true, "/home/u/.azure/service_principal_entries.json": true, "/Users/u/.azure/azureProfile.json": false} {
		if EvaluatePath(p, GuardContext{}).Deny != want {
			t.Errorf("%s: want %v", p, want)
		}
	}
}
