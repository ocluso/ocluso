#!/usr/bin/env python3
"""Writes the integration guides in docs/integrations/*.md as site pages.

    python3 site/guides.py

docs/integrations/README.md becomes integrations.html, and NAME.md becomes
guide-NAME.html. They are the docs' Integrations part: every page is in the docs' frame (docs.py), with its
sidebar open to the groups of guides, the group you are in and the guide's own headings. integrations.html
opens with docs-src/tools.html, each tool on one line. Only the small Markdown subset those files use is understood:
headings, paragraphs, lists, tables, fenced code, images on a line of their
own, `code`, **bold** and links. Run site/diagrams.py first: an image's size
is read from its SVG.
No dependencies. Not uploaded (deploy.sh leaves out *.py).
"""
import html
import pathlib
import re
import sys

import docs  # the frame every docs page shares, and its sidebar

SITE = pathlib.Path(__file__).resolve().parent
SRC = SITE.parent / "docs" / "integrations"
DATE = "2026-12-24"
DATE_TEXT = "24 December 2026"
REPO = "https://github.com/DeeAjayi/ocluso"
BASE = "https://ocluso.example.com/"

# The order of the guides on the index page and in "More guides".
ORDER = ["aws", "google-cloud", "azure", "terraform", "pulumi", "kubernetes", "docker", "jfrog", "tailscale",
         "github", "gitlab",
         "node", "python-ai", "databases", "stripe", "deploy-platforms", "heroku-digitalocean-render",
         "ai-agents", "ides", "1password", "secret-managers", "ssh-keys", "version-managers",
         "scripts-cron", "log-tools"]


def page_name(md):
    return "integrations.html" if md == "README" else f"guide-{md}.html"


def link(url):
    """Turns a link between the Markdown files into one between the pages."""
    if re.match(r"^[a-z0-9-]+\.md(#.*)?$", url, re.I):
        name, _, frag = url.partition("#")
        return page_name(name[:-3]) + ("#" + frag if frag else "")
    if url.startswith("../../site/"):
        return url[len("../../site/"):]
    if url.startswith("../") and url.endswith(".md"):
        return f"{REPO}/blob/main/docs/{url[3:]}"
    if url.startswith("../../README.md"):
        return f"{REPO}/blob/main/{url[6:]}"
    return url


VER = re.compile(r" ?\((0\.\d+)\)")


def inline(text):
    # A link whose text holds `code` is set aside first: the split below would
    # cut it in two and leave the Markdown on the page.
    kept = []

    def keep(m):
        kept.append(f'<a href="{html.escape(link(m.group(2)))}">{inline(m.group(1))}</a>')
        return f"\x00{len(kept) - 1}\x00"

    text = re.sub(r"\[((?:[^\]`]|`[^`]+`)*`[^`]+`(?:[^\]`]|`[^`]+`)*)\]\(([^)\s]+)\)", keep, text)
    # Bold may have `code` in it, so it is opened and closed across the pieces
    # the split below makes, in the order the marks come.
    parts = re.split(r"(`[^`]+`)", text)
    paired = sum(p.count("**") for p in parts[::2]) % 2 == 0  # an odd mark out stays as typed
    out, bold = [], False
    for i, part in enumerate(parts):
        if i % 2:
            out.append("<code>" + html.escape(part[1:-1], quote=False) + "</code>")
            continue
        part = html.escape(part, quote=False)
        if paired:
            bits = part.split("**")
            part = bits[0]
            for b in bits[1:]:
                part += ("</strong>" if bold else "<strong>") + b
                bold = not bold
        # "(0.16)" after a name marks what is on main and not yet in a release.
        part = VER.sub(r'<span class="ver">\1</span>', part)
        part = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)",
                      lambda m: f'<a href="{html.escape(link(m.group(2)))}">{m.group(1)}</a>', part)
        out.append(part)
    return re.sub(r"\x00(\d+)\x00", lambda m: kept[int(m.group(1))], "".join(out))


def slug(text):
    return re.sub(r"[^a-z0-9]+", "-", re.sub(r"`|\*", "", VER.sub("", text).lower())).strip("-")


def cells(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def render(lines, cards=False):
    """Markdown body to HTML. With cards, link lists become the index's cards."""
    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
        elif line.startswith("```"):
            j = i + 1
            while not lines[j].startswith("```"):
                j += 1
            code = html.escape("\n".join(lines[i + 1:j]), quote=False)
            out.append(f'<figure class="code"><pre><code>{code}</code></pre></figure>')
            i = j + 1
        elif m := re.match(r"^!\[([^\]]+)\]\(([^)]+)\)$", line):
            src = link(m.group(2))
            vb = re.search(r'viewBox="0 0 ([\d.]+) ([\d.]+)"', (SITE / src).read_text())
            out.append(f'<figure class="diagram"><img src="{src}?v=dev" alt="{html.escape(m.group(1))}" '
                       f'width="{vb.group(1)}" height="{vb.group(2)}" loading="lazy"></figure>')
            i += 1
        elif m := re.match(r"^(#{2,3}) (.*)", line):
            n, text = len(m.group(1)), m.group(2)
            out.append(f'<h{n} id="{slug(text)}">{inline(text)}</h{n}>')
            i += 1
        elif line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(cells(lines[i]))
                i += 1
            head, body = rows[0], rows[2:]
            t = ['<div class="table-wrap"><table>']
            if any(head):
                t.append("<thead><tr>" + "".join(f'<th scope="col">{inline(c)}</th>' for c in head) + "</tr></thead>")
            else:  # a table without a heading: a list of facts
                body = rows[2:]
            t.append("<tbody>")
            for r in body:
                t.append("<tr>" + f'<th scope="row">{inline(r[0])}</th>' + "".join(f"<td>{inline(c)}</td>" for c in r[1:]) + "</tr>")
            t.append("</tbody></table></div>")
            out.append("".join(t))
        elif re.match(r"^(- |\d+\. )", line):
            ordered = not line.startswith("- ")
            marker = r"^- " if not ordered else r"^\d+\. "
            items, extra = [], []  # an item's text, and code blocks indented under it
            while i < len(lines):
                cur = lines[i]
                if not cur.strip():
                    # A blank line ends the list, unless more of it follows: an
                    # indented code block, or the next item of the same kind.
                    j = i
                    while j < len(lines) and not lines[j].strip():
                        j += 1
                    if j < len(lines) and (re.match(marker, lines[j]) or lines[j].startswith("   ")):
                        i = j
                        continue
                    break
                if re.match(marker, cur):
                    items.append(re.sub(r"^(- |\d+\. )", "", cur))
                    extra.append("")
                elif cur.startswith("  ") and cur.strip().startswith("```"):
                    j = i + 1
                    while not lines[j].strip().startswith("```"):
                        j += 1
                    pad = len(cur) - len(cur.lstrip())
                    code = html.escape("\n".join(l[pad:] for l in lines[i + 1:j]), quote=False)
                    extra[-1] += f'<figure class="code"><pre><code>{code}</code></pre></figure>'
                    i = j
                elif cur.startswith("  "):
                    items[-1] += " " + cur.strip()
                else:
                    break
                i += 1
            if cards and all(re.match(r"^\[[^\]]+\]\([^)]+\.md\): ", it) for it in items):
                li = []
                for it in items:
                    m = re.match(r"^\[([^\]]+)\]\(([^)]+)\): (.*)", it)
                    li.append(f'<li><a href="{link(m.group(2))}"><b>{inline(m.group(1))}</b><span>{inline(m.group(3))}</span></a></li>')
                out.append('<ul class="cards">' + "".join(li) + "</ul>")
            else:
                tag = "ol" if ordered else "ul"
                out.append(f"<{tag}>" + "".join(f"<li>{inline(it)}{ex}</li>" for it, ex in zip(items, extra)) + f"</{tag}>")
        else:
            para = []
            while i < len(lines) and lines[i].strip() and not re.match(r"^(#|```|\||- |\d+\. |!\[)", lines[i]):
                para.append(lines[i].strip())
                i += 1
            out.append(f"<p>{inline(' '.join(para))}</p>")
    return "\n".join(out)


def parse(path):
    text = path.read_text()
    _, front, body = text.split("---\n", 2)
    meta = dict(line.split(": ", 1) for line in front.strip().splitlines())
    lines = body.strip("\n").splitlines()
    assert lines[0].startswith("# "), path
    lines = lines[1:]
    while not lines[0].strip():
        lines = lines[1:]
    lede = []
    while lines and lines[0].strip():
        lede.append(lines.pop(0).strip())
    return meta, " ".join(lede), lines


TRY = """<aside class="try-it"><h2>See what's lying around on your computer</h2><p>Free and open source. It changes nothing and sends nothing.</p><pre><code>brew install deeajayi/tap/ocluso
ocluso report</code></pre></aside>"""


# What each guide leans on in the docs, by topic id: listed at its end as "In the docs".
IN_DOCS = {
    "aws": ["aws", "short-lived", "import"],
    "google-cloud": ["short-lived", "managers", "key-files"],
    "azure": ["short-lived", "managers", "logins"],
    "terraform": ["env", "version-managers", "logins"],
    "pulumi": ["short-lived", "logins"],
    "kubernetes": ["kubernetes", "kube-secrets", "short-lived-more", "send"],
    "docker": ["logins", "config-files"],
    "jfrog": ["short-lived-more", "health", "touch-id-window"],
    "tailscale": ["short-lived-more", "touch-id-window", "kubernetes"],
    "github": ["short-lived", "short-lived-more", "push-keys", "send", "logins"],
    "gitlab": ["short-lived-more", "send"],
    "node": ["env-files", "npm-credentials", "config-files"],
    "python-ai": ["stand-in", "env-files"],
    "databases": ["touch-id", "env-files", "config-files"],
    "stripe": ["touch-id", "protect", "rules"],
    "deploy-platforms": ["send", "where", "short-lived-more"],
    "heroku-digitalocean-render": ["logins", "add"],
    "ai-agents": ["agents", "guard", "agent-limits", "pause", "lockdown", "mcp", "mcp-keys", "seen"],
    "ides": ["config-files", "env-files"],
    "1password": ["managers", "backends"],
    "secret-managers": ["managers", "team", "backends", "short-lived-more"],
    "ssh-keys": ["key-files", "ssh-new"],
    "version-managers": ["version-managers", "shims", "no-shims"],
    "scripts-cron": ["run", "health", "scripting"],
    "log-tools": ["log-to", "trace", "leaked"],
}


# The guide that covers a service's keys, where there is one.
GUIDE_OF = {
    "aws": "aws", "azure": "azure", "github": "github", "gitlab": "gitlab", "jfrog": "jfrog", "tailscale": "tailscale",
    "stripe": "stripe", "vault": "secret-managers", "docker": "docker", "npm": "node", "pulumi": "pulumi",
    "terraform": "terraform", "openai": "python-ai", "anthropic": "python-ai", "gemini": "python-ai", "groq": "python-ai",
    "huggingface": "python-ai", "vercel": "deploy-platforms", "cloudflare": "deploy-platforms", "netlify": "deploy-platforms",
    "heroku": "heroku-digitalocean-render", "digitalocean": "heroku-digitalocean-render", "render": "heroku-digitalocean-render",
}
SERVICES = "<!-- services -->"  # where README.md wants the list


def services():
    """What ocluso can do with each service's keys, as a table. The rows are the README's copy of
    `ocluso providers`, the names are the program's own, and so is which services can give a key that ends
    by itself: nothing here is a list kept by hand."""
    root = SITE.parent
    table = (root / "README.md").read_text().split("### Providers and checks", 1)[1].split("| Provider |", 1)[1]
    rows = []
    for l in table.splitlines()[1:]:  # the first table of that section, and no line after it
        if not l.startswith("|"):
            break
        if l.startswith("| `"):
            rows.append(cells(l))
    label = dict(re.findall(r'\{Name: "([a-z0-9]+)", Label: "([^"]+)"', (root / "internal/checks/providers.go").read_text()))
    short = re.search(r"var shortLabel = map\[string\]string\{([^}]*)\}", (root / "internal/cli/shortauto.go").read_text())
    short = set(re.findall(r'"([a-z]+)":', short.group(1)))
    assert rows and short, "README.md or shortauto.go no longer has what the list of services is made from"
    can = ["checks it", "whose it is", "what it may do", "when it ends", "replaces it", "cancels it"]
    out = ['<div class="table-wrap"><table class="services">',
           '<thead><tr><th scope="col">Service</th><th scope="col">What ocluso can do with its key</th></tr></thead>', "<tbody>"]
    listed = []
    for r in rows:
        name = r[0].strip("`")
        if name == "custom":  # your own check, not a service: the text under the table says so
            continue
        assert name in label, f"internal/checks/providers.go has no Label for {name}"
        listed.append((("Any JWT" if name == "jwt" else label[name]), name, r))
    for text, name, r in sorted(listed, key=lambda x: (x[1] == "jwt", x[0].lower())):
        if name in GUIDE_OF:
            assert GUIDE_OF[name] in ORDER, f"GUIDE_OF[{name!r}] names no guide"
            text = f'<a href="{page_name(GUIDE_OF[name])}">{html.escape(text)}</a>'
        does = [c + ("*" if m == "yes*" else "") for c, m in zip(can, r[1:7]) if m != "-"]
        if name in short:
            does.append("keys that end by themselves")
        out.append(f'<tr><th scope="row">{text}</th><td>{" · ".join(does)}</td></tr>')
    out.append("</tbody></table></div>")
    return "".join(out)


def extra_head(meta, page, og, ld_type):
    """What a guide's head has beyond the docs pages': its kind, and the facts search engines read."""
    import json
    url = BASE + page
    ld = {"@context": "https://schema.org", "@type": ld_type, "headline": meta["title"],
          "description": meta["description"], "url": url}
    if ld_type == "TechArticle":
        ld.update({"datePublished": DATE, "dateModified": DATE,
                   "author": {"@type": "Organization", "name": "Ocluso", "url": BASE},
                   "mainEntityOfPage": url, "image": BASE + "og.png"})
    return f'  <meta name="twitter:card" content="summary_large_image">\n  <script type="application/ld+json">{json.dumps(ld)}</script>\n'


def page(meta, name, og, ld_type, side, main, where, problems, own):
    """A page of the Integrations part, in the docs' frame, with Integrations marked in the top navigation."""
    text = docs.frame({
        "title": f'{html.escape(meta["title"])} · Ocluso', "og_title": html.escape(meta["title"]),
        "description": html.escape(meta["description"]), "file": name,
        "head": extra_head(meta, name, og, ld_type), "sidebar": side, "main": main,
    })
    text = text.replace('<meta property="og:type" content="article">', f'<meta property="og:type" content="{og}">')
    text = text.replace('<li><a href="docs.html" aria-current="page">Docs</a></li>', '<li><a href="docs.html">Docs</a></li>')
    text = text.replace('<li class="wide"><a href="integrations.html">Integrations</a></li>', '<li class="wide"><a href="integrations.html" aria-current="page">Integrations</a></li>')
    return docs.point(text, where, name, problems, name, own)


def index_body(lines):
    """The index page's own text, with the list of services where README.md has its mark."""
    if SERVICES not in lines:
        sys.exit(f"docs/integrations/README.md has no line {SERVICES}")
    at = lines.index(SERVICES)
    return render(lines[:at], cards=True) + "\n" + services() + "\n" + render(lines[at + 1:], cards=True)


def main():
    guides = {name: parse(SRC / f"{name}.md") for name in ORDER}
    extra = sorted(p.stem for p in SRC.glob("*.md"))
    missing = set(extra) - set(ORDER) - {"README"}
    assert not missing, f"add these to ORDER: {missing}"
    pages, texts, where, problems = docs.model()
    part = next(i for i, p in enumerate(pages) if p[0] == "tools")
    _, part_title, _, part_topics = pages[part]
    names = {i: l for _, _, _, topics in pages for t in topics for i, l in [(t[0], t[1])] + t[2]}
    groups = docs.tool_groups()
    listed = [g for _, _, gs in groups for g, _ in gs]
    assert sorted(listed) == sorted(ORDER), f"README.md and ORDER differ: {set(listed) ^ set(ORDER)}"
    written = []

    def side(current=None, heads=()):
        """The open part's lines: the page's own topics, then each group; the group you are in shows its guides,
        and the guide you are in its headings."""
        at = "" if current else None  # on the index, links are to its own headings
        out = []
        for tid, tlabel, subs in part_topics:
            group = next((gs for _, gid, gs in groups if gid == tid), [])
            out.append(f'          <li><a href="{"integrations.html" if current else ""}#{tid}">{tlabel}</a></li>')
            if not current:
                out += [f'          <li class="sub"><a href="#{sid}">{slabel}</a></li>' for sid, slabel in subs]
            if current and current not in [g for g, _ in group]:
                continue
            for g, gname in group:
                here = ' aria-current="page"' if g == current else ""
                out.append(f'          <li class="sub"><a href="{page_name(g)}"{here}>{inline(gname)}</a></li>')
                if g == current:
                    out += [f'          <li class="sub2"><a href="#{hid}">{htext}</a></li>' for hid, htext in heads]
        return out

    for k, name in enumerate(ORDER):
        meta, lede, lines = guides[name]
        words = len(" ".join(lines).split())
        heads = [(slug(l[3:]), re.sub(r"<[^>]+>", "", inline(VER.sub("", l[3:])))) for l in lines if l.startswith("## ")]
        see = "".join(f'<li><a href="#{i}">{names[i]}</a></li>' for i in IN_DOCS.get(name, []) if i in names)
        for i in IN_DOCS.get(name, []):
            if i not in names:
                problems.append(f"guides.py IN_DOCS[{name!r}]: no docs topic has the id {i}")
        nav = []
        for other, word in ((ORDER[k - 1] if k else None, "Before this"), (ORDER[k + 1] if k + 1 < len(ORDER) else None, "Next")):
            if other:
                nav.append(f'    <a href="{page_name(other)}">{html.escape(guides[other][0]["title"])}<span>{word}</span></a>')
        body = (f'  <p class="meta"><a href="integrations.html">{html.escape(part_title)}</a> · <time datetime="{DATE}">{DATE_TEXT}</time> · {max(1, round(words / 220))} min read</p>\n'
                f'  <h1 class="doc-title">{html.escape(meta["title"])}</h1>\n'
                f'  <p class="doc-lede">{inline(lede)}</p>\n'
                f'{render(lines)}\n'
                + (f'<h2 id="in-the-docs">In the docs</h2>\n<ul>{see}</ul>\n' if see else "")
                + f'{TRY}\n  <nav class="next" aria-label="More guides">\n' + "\n".join(nav) + "\n  </nav>\n")
        own = {h for h, _ in heads} | set(re.findall(r'<h3 id="([^"]+)"', body))
        # "In the docs" links are to docs topics, also where a guide has a heading of the same id.
        own -= set(IN_DOCS.get(name, []))
        side_html = docs.sidebar("tools", meta["title"], pages, side(name, heads + ([("in-the-docs", "In the docs")] if see else [])))
        text = page(meta, page_name(name), "article", "TechArticle", side_html, body, where, problems, own | {"in-the-docs"})
        written.append((SITE / page_name(name), text.replace('<main id="main" class="doc">', '<main id="main" class="doc guide">')))

    meta, lede, lines = parse(SRC / "README.md")
    body = (f'  <h1 class="doc-title">{html.escape(part_title)}</h1>\n'
            f'  <p class="doc-lede">{inline(lede)}</p>\n\n'
            + re.sub(r' data-nav="[^"]*"', "", texts["tools"].rstrip("\n")) + "\n"
            f'{index_body(lines)}\n\n' + "\n".join(docs.neighbours(pages, part)) + "\n")
    side_html = docs.sidebar("tools", part_title, pages, side())
    text = page(meta, "integrations.html", "website", "CollectionPage", side_html, body, where, problems, set())
    written.append((SITE / "integrations.html", text.replace('<main id="main" class="doc">', '<main id="main" class="doc guide">')))
    if problems:
        sys.exit("No guide written:\n  " + "\n  ".join(dict.fromkeys(problems)))
    for p, text in written:
        if not p.exists() or p.read_text() != text:
            p.write_text(text)
            print("wrote", p.name)
    print(f"{len(ORDER)} guides")


if __name__ == "__main__":
    main()
