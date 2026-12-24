#!/usr/bin/env python3
"""Writes the docs pages from site/docs-src.

    python3 site/docs.py

The docs are eleven parts, with one sidebar that lists the parts and opens the one you are in. Ten are a page
each: docs-src/NAME.html becomes docs-NAME.html. docs-src/index.html becomes docs.html (what Ocluso does, and a
map of the parts). The eleventh, Integrations, is integrations.html and a page for each guide, which guides.py
writes from docs/integrations/*.md; this script runs it too, so one command writes everything.
docs-src/_page.html is the page they all share: head, navigation and footer.

A part is a run of <section id="..."> blocks, each with an <h2>. Give a section data-nav="..." for a shorter
name in the sidebar. A link to another topic is written href="#its-id" wherever that topic lives: this script
finds the page. It stops if a link names an id that no page has, or if two pages use one id.

It also keeps links from the rest of the site right: docs.html#id in any other page, in llms.txt and in
guides.py is pointed at the page that has that id, and sitemap.xml lists every part. docs.html itself sends an
old docs.html#id address on to the new page, for links from outside.
No dependencies. Not uploaded (deploy.sh leaves out *.py and the docs-src folder).
"""
import html
import pathlib
import re
import sys

SITE = pathlib.Path(__file__).resolve().parent
SRC = SITE / "docs-src"
GUIDES = SITE.parent / "docs" / "integrations"
BASE = "https://ocluso.example.com/"
DATE = "2026-12-24"

# name, title, and one sentence on what the part holds (the page's lede and its description).
PARTS = [
    ("start", "Get started", "Install Ocluso, add a first key, and see how a command gets it."),
    ("tools", "Integrations", "How to set up Ocluso with the tools you already use: one line for each at a glance, and a guide for each."),
    ("bring", "Bring your keys in", "Wherever a key lies today, in a .env file, a shell file, a config file or another secret manager, this is how Ocluso takes it over."),
    ("manage", "Manage a key", "Add, replace and remove keys, say which projects get them, and see where they are used."),
    ("careful", "How careful", "Touch ID, levels and rules: how much a key may do without you."),
    ("projects", "Projects and teams", "What a repository asks for, who approves it, and how a team shares the list."),
    ("agents", "AI agents", "Connect your agents, see what they can and can't do, and stop one when you need to."),
    ("log", "See what happened", "The log of every use, what Ocluso alerts you to, and how to ask why."),
    ("trouble", "When something goes wrong", "A command that fails, a key that leaked, a computer that was broken into."),
    ("app", "The Mac app", "The same keys in a window and in the menu bar."),
    ("reference", "Reference", "The security model, every command, exit codes, files and JSON."),
]
HOME = ("index", "Developer docs", "Ocluso stores API credentials in your keychain or retrieves them from your team's secret manager. It makes each credential available to the command that needs it.")
# Pages with a name of their own. Integrations and its guides are written by guides.py, into this script's frame.
FILES = {"index": "docs.html", "tools": "integrations.html"}
# Ids that are gone, and where their readers should land.
MOVED = {"store": "docs-manage.html"}

SECTION = re.compile(r'<section id="([^"]+)"[^>]*?(?: data-nav="([^"]*)")?>\s*<h2 id="h-[^"]+">(.*?)</h2>(.*?)</section>', re.S)
SUB = re.compile(r'<h3 id="([^"]+)">(.*?)</h3>', re.S)


def file_of(name):
    return FILES.get(name, f"docs-{name}.html")


def slug(text):
    """A Markdown heading's id, as guides.py gives it."""
    return re.sub(r"[^a-z0-9]+", "-", re.sub(r"`|\*", "", text.lower())).strip("-")


def label(inner):
    """A heading as the sidebar says it: its text, and its release mark if it has one."""
    ver = re.search(r'<span class="ver">.*?</span>', inner)
    text = re.sub(r"<[^>]+>", "", re.sub(r'<span class="ver">.*?</span>', "", inner)).strip()
    return text + (" " + ver.group(0) if ver else "")


def read(name):
    """A part's source, and its topics: (id, sidebar label, [(id, label) of its sub-headings])."""
    text = (SRC / f"{name}.html").read_text()
    topics = [(m.group(1), m.group(2) or label(m.group(3)),
               [(s.group(1), label(s.group(2))) for s in SUB.finditer(m.group(4))]) for m in SECTION.finditer(text)]
    if text.count("<section ") != len(topics):
        sys.exit(f"docs-src/{name}.html: every <section> needs an id and an <h2 id=\"h-...\"> right after it")
    return text, topics


def tool_groups():
    """The Integrations page's own headings, from docs/integrations/README.md: (title, id, [(guide, its name)])."""
    out = []
    for line in (GUIDES / "README.md").read_text().split("---\n", 2)[2].splitlines():
        if line.startswith("## "):
            out.append((line[3:].strip(), slug(line[3:]), []))
        elif out and (m := re.match(r"^- \[([^\]]+)\]\(([a-z0-9-]+)\.md\)", line)):
            out[-1][2].append((m.group(2), m.group(1)))
    return out


def point(text, where, here, problems, what, own=()):
    """Points each link to a docs topic at the page that has it. `own` are the page's ids that are no docs topic."""
    def fix(m):
        target = m.group(2)
        if target in MOVED:
            return m.group(1) + MOVED[target]
        if target == "main" or target in own:  # the page's own "skip to content", and a guide's own headings
            return m.group(0)
        if target not in where:
            problems.append(f"{what}: a link to #{target}, which no page has")
            return m.group(0)
        return m.group(1) + ("" if where[target] == here else where[target]) + "#" + target
    return re.sub(r'(<a\b[^>]*?\bhref=")(?:docs\.html)?#([A-Za-z0-9_-]+)(?=")', fix, text)  # <a> only: <use href="#icon"> is no link


def sidebar(name, title, pages, inner=None):
    """The parts, with `name` open. `inner` are the open part's lines, where its topics are not what it shows."""
    out = ['<details class="toc" aria-label="Docs">', f"  <summary>Docs: {html.escape(title)}</summary>", '  <div class="toc-body">', '    <ul class="toc-parts">']
    for n, t, _, topics in pages:
        here = n == name
        cur = ' aria-current="page"' if here and inner is None else ""
        if not here or n == "index":
            mark = ' class="here"' if here else ""
            out.append(f'      <li{mark}><a class="part" href="{file_of(n)}"{cur}>{"Overview" if n == "index" else html.escape(t)}</a></li>')
            continue
        out.append(f'      <li class="here"><a class="part" href="{file_of(n)}"{cur}>{html.escape(t)}</a>')
        out.append("        <ul>")
        if inner is not None:
            out += inner
        for tid, tlabel, subs in topics if inner is None else []:
            out.append(f'          <li><a href="#{tid}">{tlabel}</a></li>')
            out += [f'          <li class="sub"><a href="#{sid}">{slabel}</a></li>' for sid, slabel in subs]
        out += ["        </ul>", "      </li>"]
    out += ["    </ul>", "  </div>", "</details>"]
    return "\n".join(out)


def parts_map(pages):
    """The start page's map: each part, what it holds, and its topics."""
    out = ['  <section id="parts" aria-labelledby="h-parts">', '    <h2 id="h-parts">What is in the docs</h2>', '    <ul class="doc-map">']
    for n, t, lede, topics in pages[1:]:
        links = " · ".join(f'<a href="{file_of(n)}#{tid}">{tlabel}</a>' for tid, tlabel, _ in topics)
        out.append(f'      <li><a class="part" href="{file_of(n)}">{html.escape(t)}</a><p>{html.escape(lede, quote=False)}</p><p class="topics">{links}</p></li>')
    out += ["    </ul>", "  </section>"]
    return "\n".join(out)


def neighbours(pages, k):
    """The links at a page's foot, to the part before it and the one after."""
    nav = []
    for other, word in ((pages[k - 1] if k else None, "Before this"), (pages[k + 1] if k + 1 < len(pages) else None, "Next")):
        if other:
            nav.append(f'    <a href="{file_of(other[0])}">{"Overview" if other[0] == "index" else html.escape(other[1])}<span>{word}</span></a>')
    return ['  <nav class="next" aria-label="More of the docs">'] + nav + ["  </nav>"]


def forward(where):
    """On docs.html: an address from when the docs were one page goes on to the page that has the topic now."""
    old = {i: f"{f}#{i}" for i, f in sorted(where.items()) if f != "docs.html"}
    old.update(MOVED)
    table = ",".join(f'"{k}":"{v}"' for k, v in sorted(old.items()))
    return f"  <script>(function(){{var m={{{table}}},h=location.hash.slice(1);if(m.hasOwnProperty(h))location.replace(m[h])}})()</script>\n"


def frame(values):
    """The shared page with its {{name}} places filled: title, og_title, description, file, head, sidebar, main."""
    page = (SRC / "_page.html").read_text()
    for key, value in values.items():
        page = page.replace("{{" + key + "}}", value)
    return page


def model():
    """Every part with its topics, each part's source, where each id lives, and what is wrong."""
    pages, texts, where, problems = [], {}, {}, []
    for name, title, lede in [HOME] + PARTS:
        texts[name], topics = read(name)
        if name == "tools":  # the page goes on with the guides, by group
            topics = topics + [(i, html.escape(t), []) for t, i, _ in tool_groups()]
        pages.append((name, title, lede, topics))
    for name, _, _, topics in pages:
        for i in [t[0] for t in topics] + [s[0] for t in topics for s in t[2]]:
            if i in where:
                problems.append(f"#{i} is in both {where[i]} and {file_of(name)}")
            where[i] = file_of(name)
    where["parts"] = "docs.html"
    return pages, texts, where, problems


def main():
    pages, texts, where, problems = model()
    written = []
    for k, (name, title, lede, topics) in enumerate(pages):
        if name == "tools":
            continue
        f = file_of(name)
        body = [f'  <h1 class="doc-title">{html.escape(title)}</h1>', f'  <p class="doc-lede">{html.escape(lede, quote=False)}</p>', "", texts[name].rstrip("\n")]
        if name == "index":
            body += ["", parts_map(pages)]
        body += [""] + neighbours(pages, k)
        page = frame({
            "title": "Developer docs · ocluso" if name == "index" else f"{html.escape(title)} · ocluso docs",
            "og_title": "ocluso developer docs" if name == "index" else f"{html.escape(title)} · ocluso docs",
            "description": html.escape(lede),
            "file": f,
            "head": forward(where) if name == "index" else "",
            "sidebar": sidebar(name, "Overview" if name == "index" else title, pages),
            "main": re.sub(r' data-nav="[^"]*"', "", "\n".join(body)) + "\n",
        })
        written.append((SITE / f, point(page, where, f, problems, f"docs-src/{name}.html")))

    # The rest of the site: a link to docs.html#id goes to the page that has the id.
    ours = {p.name for p, _ in written} | {"integrations.html"} | {p.name for p in SITE.glob("guide-*.html")}
    for p in sorted(SITE.glob("*.html")) + [SITE / "llms.txt", SITE / "guides.py"]:
        if p.name in ours:
            continue
        old = p.read_text()
        new = re.sub(r"docs(?:-[a-z]+)?\.html#([A-Za-z0-9_-]+)",
                     lambda m: MOVED.get(m.group(1)) or (f"{where[m.group(1)]}#{m.group(1)}" if m.group(1) in where else m.group(0)), old)
        for m in re.finditer(r"docs\.html#([A-Za-z0-9_-]+)", new):
            if m.group(1) not in where:
                problems.append(f"{p.name}: a link to docs.html#{m.group(1)}, which no page has")
        if new != old:
            written.append((p, new))
    if problems:
        sys.exit("Nothing written:\n  " + "\n  ".join(dict.fromkeys(problems)))

    sitemap = SITE / "sitemap.xml"
    lines = [l for l in sitemap.read_text().splitlines() if not re.search(r"/docs-[a-z]+\.html<", l)]
    at = next(i for i, l in enumerate(lines) if "/docs.html<" in l)
    lines[at + 1:at + 1] = [f"  <url><loc>{BASE}{file_of(n)}</loc><lastmod>{DATE}</lastmod></url>" for n, _, _ in PARTS if n not in FILES]
    written.append((sitemap, "\n".join(lines) + "\n"))
    for p, text in written:
        if not p.exists() or p.read_text() != text:
            p.write_text(text)
            print("wrote", p.name)
    print(f"{len(pages)} parts, {len(where)} topics")
    import guides  # Integrations and the guides, in the same frame
    guides.main()


if __name__ == "__main__":
    import docs  # the one copy of this file that guides.py imports too
    docs.main()
