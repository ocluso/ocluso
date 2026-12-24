#!/usr/bin/env python3
"""Writes the integration guides in docs/integrations/*.md as site pages.

    python3 site/guides.py

docs/integrations/README.md becomes integrations.html, and NAME.md becomes
guide-NAME.html. Only the small Markdown subset those files use is understood:
headings, paragraphs, lists, tables, fenced code, images on a line of their
own, `code`, **bold** and links. Run site/diagrams.py first: an image's size
is read from its SVG.
No dependencies. Not uploaded (deploy.sh leaves out *.py).
"""
import html
import pathlib
import re

SITE = pathlib.Path(__file__).resolve().parent
SRC = SITE.parent / "docs" / "integrations"
DATE = "2026-12-10"
DATE_TEXT = "10 December 2026"
REPO = "https://github.com/DeeAjayi/ocluso"
BASE = "https://ocluso.example.com/"

# The order of the guides on the index page and in "More guides".
ORDER = ["aws", "google-cloud", "terraform", "pulumi", "kubernetes", "docker", "github", "gitlab",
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
    return url


def inline(text):
    # A link whose text holds `code` is set aside first: the split below would
    # cut it in two and leave the Markdown on the page.
    kept = []

    def keep(m):
        kept.append(f'<a href="{html.escape(link(m.group(2)))}">{inline(m.group(1))}</a>')
        return f"\x00{len(kept) - 1}\x00"

    text = re.sub(r"\[((?:[^\]`]|`[^`]+`)*`[^`]+`(?:[^\]`]|`[^`]+`)*)\]\(([^)\s]+)\)", keep, text)
    out = []
    for i, part in enumerate(re.split(r"(`[^`]+`)", text)):
        if i % 2:
            out.append("<code>" + html.escape(part[1:-1], quote=False) + "</code>")
            continue
        part = html.escape(part, quote=False)
        part = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", part)
        part = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)",
                      lambda m: f'<a href="{html.escape(link(m.group(2)))}">{m.group(1)}</a>', part)
        out.append(part)
    return re.sub(r"\x00(\d+)\x00", lambda m: kept[int(m.group(1))], "".join(out))


def slug(text):
    return re.sub(r"[^a-z0-9]+", "-", re.sub(r"`|\*", "", text.lower())).strip("-")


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


HEAD = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title} · Ocluso</title>
  <meta name="description" content="{desc}">
  <meta name="theme-color" content="#ffffff">
  <meta name="color-scheme" content="light">
  <link rel="canonical" href="{url}">
  <link rel="icon" href="favicon.svg?v=dev" type="image/svg+xml">
  <link rel="icon" href="favicon-32.png?v=dev" sizes="32x32" type="image/png">
  <link rel="apple-touch-icon" href="apple-touch-icon.png?v=dev">
  <meta property="og:type" content="{og}">
  <meta property="og:site_name" content="Ocluso">
  <meta property="og:title" content="{title}">
  <meta property="og:description" content="{desc}">
  <meta property="og:url" content="{url}">
  <meta property="og:image" content="https://ocluso.example.com/og.png">
  <meta name="twitter:card" content="summary_large_image">
  <link rel="stylesheet" href="styles.css?v=dev">
  <link rel="stylesheet" href="docs.css?v=dev">
  <script type="application/ld+json">{ld}</script>
  <script data-goatcounter="https://ocluso.goatcounter.com/count" async src="https://gc.zgo.at/count.js"></script>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<svg width="0" height="0" style="position:absolute" aria-hidden="true" focusable="false">
  <symbol id="i-logo" viewBox="3 3 26 26"><path d="M16 3A13 13 0 0 0 3.35 13H28.65A13 13 0 0 0 16 3zM3 16A13 13 0 0 0 4.22 21.5H27.78A13 13 0 0 0 29 16zM6.16 24.5A13 13 0 0 0 16 29 13 13 0 0 0 25.84 24.5z" fill="currentColor"/></symbol>
</svg>

<header class="nav">
  <div class="wrap nav-inner">
    <a class="brand" href="index.html"><svg aria-hidden="true"><use href="#i-logo"/></svg>Ocluso</a>
    <nav aria-label="Primary"><ul class="nav-links">
      <li class="wide"><a href="index.html#features">Features</a></li>
      <li class="wide"><a href="index.html#agents">Agents</a></li>
      <li><a href="docs.html">Docs</a></li>
      <li class="wide"><a href="integrations.html" aria-current="page">Integrations</a></li>
      <li class="wide"><a href="articles.html">Articles</a></li>
      <li><a href="https://github.com/DeeAjayi/ocluso">GitHub</a></li>
    </ul></nav>
    <a class="btn main" href="index.html#install">Install</a>
  </div>
</header>
"""

FOOT = """<footer>
  <div class="wrap foot">
    <div><a class="brand" href="index.html"><svg aria-hidden="true"><use href="#i-logo"/></svg>Ocluso</a><p>Open source under Apache 2.0. This site counts visits with <a href="https://www.goatcounter.com">GoatCounter</a>: no cookies, nothing about you.</p></div>
    <div><h3>Product</h3><ul><li><a href="index.html#features">Features</a></li><li><a href="index.html#install">Install</a></li><li><a href="https://github.com/DeeAjayi/ocluso/releases">Releases</a></li></ul></div>
    <div><h3>Docs</h3><ul><li><a href="docs-start.html#quickstart">Quick start</a></li><li><a href="docs-reference.html#commands">Commands</a></li><li><a href="integrations.html">Integrations</a></li><li><a href="docs-reference.html#security">Security model</a></li></ul></div>
    <div><h3>Project</h3><ul><li><a href="https://github.com/DeeAjayi/ocluso">GitHub</a></li><li><a href="https://github.com/DeeAjayi/ocluso/issues">Issues</a></li><li><a href="https://github.com/DeeAjayi/ocluso/blob/main/SECURITY.md">Report a vulnerability</a></li></ul></div>
  </div>
</footer>
</body>
</html>
"""

TRY = """<aside class="try-it"><h2>See what's lying around on your computer</h2><p>Free and open source. It changes nothing and sends nothing.</p><pre><code>brew install deeajayi/tap/ocluso
ocluso report</code></pre></aside>"""


def head(meta, page, og, ld_type):
    import json
    url = BASE + page
    ld = {"@context": "https://schema.org", "@type": ld_type, "headline": meta["title"],
          "description": meta["description"], "url": url}
    if ld_type == "TechArticle":
        ld.update({"datePublished": DATE, "dateModified": DATE,
                   "author": {"@type": "Organization", "name": "Ocluso", "url": BASE},
                   "mainEntityOfPage": url, "image": BASE + "og.png"})
    return HEAD.format(title=html.escape(meta["title"]), desc=html.escape(meta["description"]),
                       url=url, og=og, ld=json.dumps(ld))


def main():
    guides = {name: parse(SRC / f"{name}.md") for name in ORDER}
    extra = sorted(p.stem for p in SRC.glob("*.md"))
    missing = set(extra) - set(ORDER) - {"README"}
    assert not missing, f"add these to ORDER: {missing}"

    for name, (meta, lede, lines) in guides.items():
        words = len(" ".join(lines).split())
        others = [n for n in ORDER if n != name]
        more = "".join(f'<li><a href="{page_name(n)}">{html.escape(guides[n][0]["title"])}</a></li>' for n in others)
        body = (f'<main id="main" class="wrap article"><article class="doc">\n'
                f'<p class="meta"><a href="integrations.html">Integrations</a></p>\n'
                f'<h1 class="doc-title">{html.escape(meta["title"])}</h1>\n'
                f'<p class="meta"><time datetime="{DATE}">{DATE_TEXT}</time> · {max(1, round(words / 220))} min read</p>\n'
                f'<p class="doc-lede">{inline(lede)}</p>\n'
                f'{render(lines)}\n{TRY}\n'
                f'<h2>More integration guides</h2><ul>{more}</ul>\n'
                f'</article></main>\n')
        (SITE / page_name(name)).write_text(head(meta, page_name(name), "article", "TechArticle") + body + FOOT)

    meta, lede, lines = parse(SRC / "README.md")
    body = (f'<main id="main" class="wrap article"><div class="doc">'
            f'<h1 class="doc-title">{html.escape(meta["title"])}</h1>'
            f'<p class="doc-lede">{inline(lede)}</p>\n{render(lines, cards=True)}\n</div></main>\n')
    (SITE / "integrations.html").write_text(head(meta, "integrations.html", "website", "CollectionPage") + body + FOOT)


if __name__ == "__main__":
    main()
