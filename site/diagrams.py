#!/usr/bin/env python3
"""Draws the flow diagrams of the integration guides as site/diagram-*.svg.

    python3 site/diagrams.py && python3 site/guides.py

Each diagram is a column of steps, top to bottom, with what passes between
them written beside the arrow. One column stays readable on a phone. Not
uploaded (deploy.sh leaves out *.py).
"""
import html
import pathlib

SITE = pathlib.Path(__file__).resolve().parent
W = 460            # width of the drawing
X0, X1 = 16, 444   # left and right edge of a step
ARROW_X = 52       # arrows run down here, their labels to the right
BOX_H, SUB_H = 46, 64
GAP = 50           # room for an arrow and its label

SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
MONO = "ui-monospace, 'SF Mono', Menlo, Consolas, monospace"

# fill, stroke, small label in the corner
KINDS = {
    "you":     ("#ffffff", "#0c1413", ""),
    "tool":    ("#ffffff", "#0c1413", ""),
    "ocluso":  ("#e8faf6", "#0a7566", "ocluso"),
    "store":   ("#fff6e3", "#a86f00", "local"),
    "remote":  ("#f1f4f3", "#4f5d5a", "online"),
    "file":    ("#ffffff", "#4f5d5a", "file"),
    "blocked": ("#fdeeea", "#c4321f", "refused"),
    "kept":    ("#e8faf6", "#0a7566", ""),
    "leak":    ("#fdeeea", "#c4321f", "leaked"),
}


def esc(s):
    return html.escape(s, quote=True)


def text(x, y, s, size=15, weight=400, color="#0c1413", anchor="start", mono=False):
    fam = MONO if mono else SANS
    return (f'<text x="{x}" y="{y}" font-family="{fam}" font-size="{size}" font-weight="{weight}" '
            f'fill="{color}" text-anchor="{anchor}">{esc(s)}</text>')


def title_text(x, y, s, anchor="start", size=15):
    """A title in backticks is a command: monospace."""
    if s.startswith("`") and s.endswith("`") and s.count("`") == 2:
        return text(x, y, s[1:-1], size=size - 1, weight=600, anchor=anchor, mono=True)
    return text(x, y, s.replace("`", ""), size=size, weight=650, anchor=anchor)


def box(x, y, w, h, kind):
    fill, stroke, tag = KINDS[kind]
    dash = ' stroke-dasharray="5 4"' if kind in ("blocked", "file", "kept") else ""
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{fill}" stroke="{stroke}" stroke-width="1.5"{dash}/>']
    if tag and w > 200:
        out.append(text(x + w - 12, y + 18, tag, size=11, weight=600, color=stroke, anchor="end"))
    return out


def arrow(x1, y1, x2, y2, color="#0c1413", dashed=False):
    dash = ' stroke-dasharray="4 4"' if dashed else ""
    return (f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2 - 2}" stroke="{color}" stroke-width="1.6"{dash} '
            f'marker-end="url(#{MARKERS[color]})"/>')


def width(s, size, bold=False, mono=False):
    """A generous guess of how wide a line of text is drawn."""
    return len(s) * size * (0.61 if mono else 0.6 if bold else 0.54)


def fits(s, room, size, bold=False):
    mono = s.startswith("`") and s.endswith("`") and s.count("`") == 2
    if width(s.strip("`"), size, bold, mono) > room:
        TOO_LONG.append(f"{width(s.strip('`'), size, bold, mono) - room:+.0f}px  {s}")


TOO_LONG = []
MARKERS = {"#0c1413": "a", "#c4321f": "r", "#0a7566": "g"}   # arrowheads, by line colour
SIDE_X, SIDE_ARROW = 120, 140   # a refused branch: its box and its arrow


def draw(name, steps):
    """steps: dicts with title, sub, kind, and via: the label of the arrow into it.
    row: [(title, kind), ...] draws several boxes side by side. side: True hangs
    the step off to the right of the main line: something refused on the way."""
    out = []
    y = 12          # where the next thing is drawn
    prev = None     # bottom of the last step on the main line
    for s in steps:
        kind = s.get("kind", "tool")
        via = s.get("via", "")
        if s.get("side"):
            c = KINDS[kind][1]
            out.append(arrow(SIDE_ARROW, y, SIDE_ARROW, y + GAP, color=c, dashed=True))
            fits(via, X1 - SIDE_ARROW - 14, 12.5)
            out.append(text(SIDE_ARROW + 14, y + GAP / 2 + 5, via, size=12.5, color=c))
            y += GAP
            x, w = SIDE_X, X1 - SIDE_X
        elif "row" in s:
            # One line down, then across, then an arrow into each box.
            bus = y + GAP - 14
            x, w = X0, X1 - X0
            n, gap = len(s["row"]), 10
            bw = (w - gap * (n - 1)) / n
            centres = [x + i * (bw + gap) + bw / 2 for i in range(n)]
            out.append(f'<path d="M{ARROW_X} {prev}V{bus}M{ARROW_X} {bus}H{centres[-1]}" fill="none" stroke="#0c1413" stroke-width="1.6"/>')
            if centres[0] < ARROW_X:
                out.append(f'<path d="M{ARROW_X} {bus}H{centres[0]}" fill="none" stroke="#0c1413" stroke-width="1.6"/>')
            out += [arrow(cx, bus, cx, y + GAP) for cx in centres]
            if via:
                fits(via, X1 - ARROW_X - 14, 12.5)
                out.append(text(ARROW_X + 14, y + 22, via, size=12.5, color="#4f5d5a"))
            y += GAP
        else:
            if prev is not None:
                out.append(arrow(ARROW_X, prev, ARROW_X, y + GAP))
                if via:
                    fits(via, X1 - ARROW_X - 14, 12.5)
                    out.append(text(ARROW_X + 14, y + GAP / 2 + 5, via, size=12.5, color="#4f5d5a"))
                y += GAP
            x, w = X0, X1 - X0
        if "row" in s:
            for i, (t, k) in enumerate(s["row"]):
                bx = x + i * (bw + gap)
                fits(t, bw - 16, 14, bold=True)
                out += box(bx, y, bw, BOX_H, k)
                out.append(title_text(bx + bw / 2, y + 28, t, anchor="middle", size=14))
            y += BOX_H
            prev = y
            continue
        h = SUB_H if s.get("sub") else BOX_H
        tag = KINDS[kind][2]
        fits(s["title"], w - 28 - (width(tag, 11, True) + 12 if tag else 0), 15, bold=True)
        out += box(x, y, w, h, kind)
        out.append(title_text(x + 14, y + 27, s["title"]))
        if s.get("sub"):
            fits(s["sub"], w - 28, 13)
            out.append(text(x + 14, y + 49, s["sub"], size=13, color="#4f5d5a"))
        y += h
        if not s.get("side"):
            prev = y
    height = y + 12
    markers = "".join(f'<marker id="{m}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
                      f'orient="auto"><path d="M0 0L10 5L0 10z" fill="{c}"/></marker>' for c, m in MARKERS.items())
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {height:.0f}" width="{W}" height="{height:.0f}">\n'
           f'<defs>{markers}</defs>\n' + "\n".join(out) + "\n</svg>\n")
    (SITE / f"diagram-{name}.svg").write_text(svg)


DIAGRAMS = {
    "overview": [
        dict(title="Your keychain, 1Password or Vault", sub="where the key lives; ocluso reads it at the last moment", kind="store"),
        dict(title="ocluso", sub="checks who asks, for which command, in which folder", kind="ocluso", via="read when a command starts"),
        dict(row=[("shim", "ocluso"), ("run", "ocluso"), ("helper", "ocluso"), ("reference", "ocluso")], via="hands it over in one of four ways"),
        dict(title="The one command that needs it", sub="tofu, aws, kubectl, npm run dev, ssh…", kind="tool", via="in its environment, or as its login"),
        dict(title="Your screen or the agent's chat", sub="shows [REDACTED:NAME] where the key would be", kind="you", via="output, with the key hidden"),
    ],
    "aws": [
        dict(title="`aws s3 ls`, boto3, tofu…", sub="any AWS CLI or SDK", kind="tool"),
        dict(title="~/.aws/credentials", sub="credential_process = ocluso aws-login default", kind="file", via="needs credentials"),
        dict(title="ocluso aws-login", sub="answers AWS tools only, and logs the use", kind="ocluso", via="runs"),
        dict(title="Keychain", sub="the long-lived access key, never handed out", kind="store", via="reads the stored key"),
        dict(title="AWS STS", sub="makes a key that ends within an hour", kind="remote", via="asks for a temporary key"),
        dict(title="The AWS tool", sub="gets only the one-hour key", kind="tool", via="temporary key, back up the chain"),
    ],
    "terraform": [
        dict(title="`tofu plan`", sub="typed by you or an AI agent", kind="you"),
        dict(title="ocluso's shim for tofu", sub="first on PATH: ~/.config/ocluso/shims/tofu", kind="ocluso", via="resolves to"),
        dict(title="Keychain", sub="GITHUB_TOKEN, CLOUDFLARE_API_TOKEN", kind="store", via="reads the linked keys"),
        dict(title="The real tofu and its providers", sub="the key only in this process's environment", kind="tool", via="GITHUB_TOKEN=… for this run only"),
        dict(title="Never in .tfvars, plan or state", sub="the provider reads it, not Terraform", kind="kept", via="provider variable, not TF_VAR_", side=True),
        dict(title="Your terminal", sub="Authorization: token [REDACTED:GITHUB_TOKEN]", kind="you", via="output through ocluso's filter"),
    ],
    "github": [
        dict(title="`ocluso rotate OPENAI_API_KEY --check`", sub="you paste the new key once", kind="you"),
        dict(title="ocluso", sub="checks the new key with the provider, then stores it", kind="ocluso", via="hidden prompt"),
        dict(row=[("Actions secret", "remote"), ("Dependabot", "remote"), ("Environment", "remote")], via="gh encrypts and replaces every copy it sent"),
        dict(title="Changed there by someone?", sub="left alone, and ocluso tells you", kind="blocked", via="before replacing a copy", side=True),
    ],
    "gitlab": [
        dict(title="`ocluso rotate GITLAB_TOKEN --auto`", sub="you paste nothing", kind="you"),
        dict(title="GitLab", sub="POST /personal_access_tokens/self/rotate", kind="remote", via="asks with the current token"),
        dict(title="ocluso", sub="the old token stops working at once", kind="ocluso", via="new token, same scopes"),
        dict(title="Keychain", sub="the new token, never shown", kind="store", via="stores it at once"),
        dict(title="CI/CD variables you sent", sub="masked, protected branches, replaced too", kind="remote", via="ocluso send copies follow"),
    ],
    "kubernetes": [
        dict(title="`kubectl get pods`", sub="also helm, k9s", kind="you"),
        dict(title="~/.kube/config", sub="the login is now an exec entry, not a token", kind="file", via="reads the context"),
        dict(title="ocluso", sub="a Kubernetes client, about to talk to this cluster?", kind="ocluso", via="runs the exec command"),
        dict(title="An agent in \"production\"", sub="ocluso kube protect production", kind="blocked", via="agent in a protected context", side=True),
        dict(title="Keychain", sub="the token or client key", kind="store", via="yes: reads that cluster's login"),
        dict(title="The cluster's API server", sub="same address and certificate as when you moved it", kind="remote", via="kubectl signs in with it"),
    ],
    "docker": [
        dict(title="`docker pull ghcr.io/acme/app`", sub="also podman, skopeo, crane, helm", kind="you"),
        dict(title="~/.docker/config.json", sub="credHelpers: ghcr.io → ocluso", kind="file", via="which helper for ghcr.io?"),
        dict(title="ocluso's credential helper", sub="answers for that one registry", kind="ocluso", via="asks for ghcr.io"),
        dict(title="Keychain", sub="ghcr.io's login only; never another registry's", kind="store", via="reads"),
        dict(title="ghcr.io", sub="the pull or push goes ahead", kind="remote", via="docker signs in"),
    ],
    "node": [
        dict(title=".env", sub="STRIPE_KEY=ocluso://SHOP_STRIPE_KEY", kind="file"),
        dict(title="`npm run dev`", sub="the shim that convert linked", kind="you", via="you start the app as usual"),
        dict(title="ocluso", sub="fills in references; PORT and the rest stay", kind="ocluso", via="reads .env and .env.local"),
        dict(title="`npm install`", sub="install scripts get no app keys", kind="blocked", via="installs", side=True),
        dict(title="Your app", sub="process.env.STRIPE_KEY is the real key", kind="tool", via="real values in its environment"),
    ],
    "python-ai": [
        dict(title="Your Python app", sub="OPENAI_API_KEY = a random stand-in", kind="tool"),
        dict(title="ocluso on 127.0.0.1", sub="OPENAI_BASE_URL points here", kind="ocluso", via="the SDK sends its request as usual"),
        dict(title="Other keys in the request?", sub="replaced by [REDACTED:NAME], or refused", kind="blocked", via="searched first", side=True),
        dict(title="Keychain", sub="the real key, which the app never sees", kind="store", via="swaps the stand-in for the real key"),
        dict(title="api.openai.com", sub="and nowhere else", kind="remote", via="HTTPS, streaming works"),
    ],
    "ai-agents": [
        dict(title="AI agent", sub="Claude Code, Codex, Cursor, Gemini CLI…", kind="you"),
        dict(title="ocluso's guard hook", sub="checks each shell command before it runs", kind="ocluso", via="wants to run a command"),
        dict(title="echo $TOKEN, op read…", sub="refused, with the command to use instead", kind="blocked", via="reads a key", side=True),
        dict(title="`tofu plan` through the shim", sub="the key goes to tofu, not to the agent", kind="tool", via="uses a key: allowed"),
        dict(title="The agent's conversation", sub="only masked output: [REDACTED:GITHUB_TOKEN]", kind="you", via="output, key hidden"),
    ],
    "1password": [
        dict(title="`npm run dev`", sub=".env: STRIPE_KEY=\"op://Engineering/Stripe/key\"", kind="you"),
        dict(title="ocluso", sub="was this address approved with ocluso trust?", kind="ocluso", via="needs STRIPE_KEY"),
        dict(title="1Password app", sub="Touch ID, by your 1Password settings", kind="store", via="op read, with your own sign-in"),
        dict(title="The app", sub="gets the key; nothing is cached or copied", kind="tool", via="the value, for this run only"),
    ],
    "secret-managers": [
        dict(title="`ocluso run -- npm run dev`", sub="STRIPE_KEY is vault://secret/shop#stripe", kind="you"),
        dict(title="ocluso", sub="keeps only the address", kind="ocluso", via="needs STRIPE_KEY"),
        dict(title="vault, aws, gcloud, az, doppler…", sub="the manager's own CLI, with your own sign-in", kind="tool", via="runs, in your home folder"),
        dict(title="Vault, AWS, Google, Azure…", sub="its policies and audit log apply", kind="remote", via="reads the secret"),
        dict(title="Your command", sub="the current value; rotated there, new here", kind="tool", via="the value, for this run only"),
    ],
    "deploy-platforms": [
        dict(title="`ocluso rotate STRIPE_SECRET_KEY`", sub="once, on your computer", kind="you"),
        dict(title="ocluso", sub="knows every place it sent this key", kind="ocluso", via="new value"),
        dict(row=[("Vercel", "remote"), ("Cloudflare", "remote"), ("Fly.io", "remote")], via="each platform's API, over HTTPS"),
        dict(title="Copies you noted --by-hand", sub="a reminder to replace them yourself", kind="blocked", via="can't reach", side=True),
    ],
    "ssh-keys": [
        dict(title="`git push`, `ssh me@server`", sub="as always", kind="you"),
        dict(title="~/.ssh/config", sub="a few lines added by ocluso keep", kind="file", via="which agent signs?"),
        dict(title="ocluso", sub="Touch ID first, if you asked for it", kind="ocluso", via="please sign this"),
        dict(title="Keychain", sub="the private key, encrypted; never handed out", kind="store", via="signs inside ocluso"),
        dict(title="The server", sub="sees a valid signature, as with any SSH agent", kind="remote", via="only the signature"),
    ],
    "google-cloud": [
        dict(title="`tofu plan`", sub="the Google provider needs a token", kind="you"),
        dict(title="ocluso", sub="the key is a reference: gcloud://active", kind="ocluso", via="resolves to the shim"),
        dict(title="gcloud", sub="your own sign-in, which gcloud keeps and renews", kind="tool", via="auth print-access-token"),
        dict(title="Google", sub="makes an access token that ends within an hour", kind="remote", via="asks for a token"),
        dict(title="Never a key file", sub="no service account JSON on disk", kind="kept", via="no long-lived key", side=True),
        dict(title="The real tofu", sub="GOOGLE_OAUTH_ACCESS_TOKEN, for this run only", kind="tool", via="the one-hour token"),
    ],
    "azure": [
        dict(title="A script, through `ocluso run`", sub="it calls Azure's REST API", kind="you"),
        dict(title="ocluso", sub="the key is a reference: azure://arm", kind="ocluso", via="needs the token"),
        dict(title="az", sub="your own sign-in, which az keeps and renews", kind="tool", via="account get-access-token"),
        dict(title="Microsoft", sub="makes an access token for at most 60 minutes", kind="remote", via="asks for a token"),
        dict(title="Never a client secret", sub="nothing that lasts is handed out", kind="kept", via="no long-lived key", side=True),
        dict(title="Your script", sub="AZURE_ACCESS_TOKEN, for this run only", kind="tool", via="the token"),
    ],
    "tailscale": [
        dict(title="`tofu plan`", sub="the Tailscale provider needs a key", kind="you"),
        dict(title="ocluso", sub="Touch ID, once an hour in this terminal", kind="ocluso", via="resolves to the shim"),
        dict(title="Keychain", sub="the OAuth client's ID and secret", kind="store", via="reads both halves"),
        dict(title="Tailscale", sub="makes an access token that ends after an hour", kind="remote", via="asks for a token"),
        dict(title="The client's secret", sub="never handed to the command", kind="kept", via="stays in ocluso", side=True),
        dict(title="The real tofu", sub="TAILSCALE_API_KEY, for this run only", kind="tool", via="the one-hour token"),
    ],
    "jfrog": [
        dict(title="A script, through `ocluso run`", sub="it uploads to Artifactory", kind="you"),
        dict(title="ocluso", sub="Touch ID, once an hour in this terminal", kind="ocluso", via="needs the token"),
        dict(title="Keychain", sub="your JFrog access token", kind="store", via="reads"),
        dict(title="Your JFrog address", sub="makes a token for the same user, for an hour", kind="remote", via="only to acme.jfrog.io"),
        dict(title="Your own token", sub="never handed to the command", kind="kept", via="stays in ocluso", side=True),
        dict(title="Your script", sub="JFROG_ACCESS_TOKEN, for this run only", kind="tool", via="the one-hour token"),
    ],
    "databases": [
        dict(title=".env", sub="DATABASE_URL=ocluso://SHOP_DATABASE_URL", kind="file"),
        dict(title="`ocluso run -- npx prisma migrate deploy`", sub="or npm run dev, through the shim", kind="you", via="you start a migration"),
        dict(title="ocluso", sub="production URL? Touch ID first", kind="ocluso", via="needs DATABASE_URL"),
        dict(title="An AI agent, production", sub="ocluso edit NAME --no-agents", kind="blocked", via="agent asks", side=True),
        dict(title="Keychain", sub="the full connection string, password included", kind="store", via="reads"),
        dict(title="The migration tool", sub="connects; the URL is hidden in its output", kind="tool", via="DATABASE_URL for this run only"),
    ],
    "stripe": [
        dict(title="`ocluso add STRIPE_LIVE_KEY`", sub="you paste sk_live_…", kind="you"),
        dict(title="ocluso", sub="recognises a live key by its prefix", kind="ocluso", via="hidden prompt"),
        dict(title="Keychain, behind Touch ID", sub="every use asks you, and names the command", kind="store", via="stores it locked"),
        dict(title="AI agents", sub="ocluso edit STRIPE_LIVE_KEY --no-agents", kind="blocked", via="never for agents", side=True),
        dict(row=[("your script", "tool"), ("Vercel copy", "remote"), ("Netlify copy", "remote")], via="after Touch ID, or sent and kept in step"),
    ],
    "version-managers": [
        dict(title="`terraform plan`", sub="typed in your terminal", kind="you"),
        dict(title="ocluso's shim", sub="first on PATH; adds the key", kind="ocluso", via="PATH, first match"),
        dict(title="tfenv, asdf or mise shim", sub="the next terraform on PATH", kind="tool", via="runs the next one, not itself"),
        dict(title="mise activate", sub="puts the version first: the key is skipped", kind="blocked", via="if PATH is rearranged", side=True),
        dict(title="terraform 1.9.8", sub="the version this folder asks for, with the key", kind="tool", via="picks the version"),
    ],
    "log-tools": [
        dict(title="A key is used", sub="by you, a script or an AI agent", kind="you"),
        dict(title="ocluso's log on the laptop", sub="one line: who, which key, which program, result", kind="ocluso", via="one line per use"),
        dict(title="Never in a line", sub="the key, a command's arguments, free text", kind="kept", via="left out", side=True),
        dict(title="A small sending process", sub="batches; retries until the tool confirms", kind="ocluso", via="queued"),
        dict(title="Splunk, Datadog, Loki, Elastic…", sub="with a token that can only add lines", kind="remote", via="HTTPS"),
    ],
    "scripts-cron": [
        dict(title="`ocluso run -t API_KEY -- ./job.sh`", sub="by you, or a cron line", kind="you"),
        dict(title="ocluso", sub="adds only the keys you name to the job", kind="ocluso", via="reads"),
        dict(title="Mac locked? Touch ID key?", sub="no key; a failed line is logged", kind="blocked", via="nobody there", side=True),
        dict(title="job.sh", sub="$API_KEY in its environment, for this run", kind="tool", via="starts it"),
        dict(title="Its output or log file", sub="[REDACTED:API_KEY] where the key would be", kind="you", via="masked"),
    ],
    "pulumi": [
        dict(title="`pulumi up`", sub="typed by you or an AI agent", kind="you"),
        dict(title="ocluso's shim for pulumi", sub="reads the keys linked to pulumi", kind="ocluso", via="resolves to"),
        dict(title="Keychain", sub="PULUMI_ACCESS_TOKEN, PULUMI_CONFIG_PASSPHRASE", kind="store", via="reads"),
        dict(title="~/.pulumi/credentials.json", sub="no token there after pulumi logout", kind="kept", via="not needed", side=True),
        dict(title="The real pulumi", sub="plus one-hour AWS keys from your profile", kind="tool", via="for this run only"),
    ],
    "heroku-digitalocean-render": [
        dict(title="`heroku apps`", sub="also doctl and render", kind="you"),
        dict(title="ocluso's shim", sub="each CLI gets only its own token", kind="ocluso", via="resolves to"),
        dict(title="Keychain", sub="HEROKU_API_KEY, not in ~/.netrc", kind="store", via="reads"),
        dict(title="The real heroku CLI", sub="reads the variable instead of its login file", kind="tool", via="HEROKU_API_KEY for this run"),
        dict(title="Heroku", sub="the token is checked by ocluso too", kind="remote", via="HTTPS"),
    ],
    "ides": [
        dict(title="IDE terminal or task", sub="ocluso run -- node --inspect app.js", kind="you"),
        dict(title="ocluso", sub="fills in the keys; nothing in launch.json", kind="ocluso", via="starts it"),
        dict(title="Your app", sub="real keys in its environment, for this run", kind="tool", via="starts the program"),
        dict(title="The IDE's debugger", sub="attaches on port 9229; holds no key", kind="tool", via="attach"),
    ],
    "ai-agents-compromised": [
        dict(title="An injected instruction", sub="in a README, issue, web page or tool output", kind="file"),
        dict(title="AI agent", sub="follows it as if you had asked", kind="you", via="the agent reads it"),
        dict(title="Reading a key", sub="refused; so are --no-agents keys", kind="blocked", via="tries to read or ask", side=True),
        dict(title="`ocluso run -t KEY -- sh -c '…'`", sub="a key the agent is allowed to use", kind="tool", via="uses a key it may use"),
        dict(title="An attacker's server", sub="the command sends the key along", kind="leak", via="curl, inside that command"),
    ],
}

if __name__ == "__main__":
    for name, steps in DIAGRAMS.items():
        draw(name, steps)
    if TOO_LONG:
        raise SystemExit("too long for its box:\n" + "\n".join(TOO_LONG))
