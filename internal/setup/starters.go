package setup

import "path"

// Starters are the usual ways to start a project's program from a terminal, as
// shell patterns for the command's name. The lines in the shell file ask ocluso
// about these, and about programs in the project's own folders, before they run
// in a folder whose .env holds references. Every other command is left alone
// without starting anything.
var Starters = []string{
	"node", "nodejs", "nodemon", "tsx", "ts-node", "deno", "bun", "npm", "pnpm", "yarn", "npx", "pnpx", "bunx",
	"next", "vite", "nuxt", "nest", "astro", "remix", "wrangler", "vercel", "netlify", "pm2",
	"python", "python[23]", "python3.[0-9]*", "pypy3", "uv", "uvx", "poetry", "pipenv", "pdm", "hatch", "flask", "uvicorn", "gunicorn",
	"hypercorn", "fastapi", "django-admin", "celery", "streamlit", "gradio", "pytest", "tox", "nox", "jupyter", "ipython",
	"ruby", "rails", "rake", "bundle", "rspec", "puma", "sidekiq", "foreman", "overmind", "hivemind", "honcho", "heroku",
	"go", "air", "cargo", "java", "gradle", "mvn", "dotnet", "php", "symfony", "mix", "iex", "elixir",
	"make", "just", "task", "docker", "docker-compose", "podman", "podman-compose", "dotenv", "dotenvx", "env-cmd",
}

// Starter reports whether a command of this name is one of Starters.
func Starter(name string) bool {
	for _, p := range Starters {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

// RefSchemes start a reference in a .env file: ocluso's own, and the addresses
// in other secret managers that a file may name. The shell file looks for them
// to tell a folder with references from one without; ocluso itself then reads
// the file properly.
var RefSchemes = []string{"ocluso", "op", "vault", "aws-sm", "aws-ssm", "gcp-sm", "azure-kv", "bw", "doppler", "infisical", "keeper", "pass", "dl", "lastpass"}
