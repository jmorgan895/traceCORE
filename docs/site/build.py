#!/usr/bin/env python3
"""Builds the traceCORE documentation site (plain HTML, no outside packages).

    python3 docs/site/build.py [out_dir]       default out_dir: _site

Pages are Markdown files in docs/site/pages/ plus a few documents from docs/ (listed in NAV). The build fails if a
page links to a page or file that does not exist, so a broken link never reaches the published site.
"""
import html, os, re, shutil, sys
from explore import EXPLORE, render as explore_page

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
OUT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(REPO, '_site')
GITHUB = 'https://github.com/jmorgan895/traceCORE'
REVISION = os.environ.get('GITHUB_SHA', '')
if REVISION and not re.fullmatch(r'[0-9a-fA-F]{40}', REVISION):
    sys.exit('docs site: invalid GITHUB_SHA')
REVISION_NOTE = ('Source revision <a href="%s/commit/%s">%s</a>.' % (GITHUB, REVISION, REVISION[:12])) if REVISION else 'Local review build; not deployed.'


def latest_technician_change():
    text = open(os.path.join(REPO, 'CHANGELOG.md'), encoding='utf-8').read()
    match = re.search(r'^### ([^\n]+)\n(.*?)(?=^### |\Z)', text, re.M | re.S)
    if not match:
        sys.exit('docs site: latest changelog entry missing')
    section = re.search(r"What's new for the technician\s*\n(.*?)(?=\nWhat changed in the code|\Z)", match.group(2), re.S)
    if not section or not section.group(1).strip():
        sys.exit('docs site: technician changelog summary missing')
    return '**' + match.group(1).strip() + '**\n\n' + section.group(1).strip()


# (section, [(slug, source relative to the repository, title in the menu)])
NAV = [
    ('Start', [('guides', 'docs/site/pages/index.md', 'All guides'), ('setup', 'docs/site/pages/setup.md', 'Set up the USB drive'),
               ('first-incident', 'docs/site/pages/first-incident.md', 'Your first incident'), ('demo', 'docs/site/pages/demo.md', 'Demo video')]),
    ('Tasks', [('incident-trace', 'docs/site/pages/incident-trace.md', 'Incident trace'), ('compromise-check', 'docs/site/pages/compromise-check.md', 'Compromise check'),
               ('timeline', 'docs/site/pages/timeline.md', 'Unified timeline'), ('case-timeline', 'docs/site/pages/case-timeline.md', 'Case timeline'),
               ('evidence-timeline', 'docs/site/pages/evidence-timeline.md', 'Evidence timeline'), ('offline-examination', 'docs/site/pages/offline-examination.md', 'Offline examination'),
               ('m365', 'docs/M365.md', 'Microsoft 365 collection'), ('import-tools', 'docs/site/pages/import-tools.md', 'Import tool output'),
               ('health-check', 'docs/site/pages/health-check.md', 'IT health check'), ('usage-timeline', 'docs/site/pages/usage-timeline.md', 'Usage timeline'),
               ('email-check', 'docs/site/pages/email-check.md', 'Email check')]),
    ('For investigators', [('reading-a-report', 'docs/site/pages/reading-a-report.md', 'Reading a traceCORE report'),
               ('custody-and-hashes', 'docs/site/pages/custody-and-hashes.md', 'Chain of custody and hashes'),
               ('times-and-zones', 'docs/site/pages/times-and-zones.md', 'Times and time zones'),
               ('evidence-pack', 'docs/site/pages/evidence-pack.md', 'Evidence pack for police and insurers')]),
    ('Reference', [('security', 'docs/THREAT-MODEL.md', 'Security and threat model'), ('optional-tools', 'docs/site/pages/optional-tools.md', 'Optional tools'),
               ('building', 'docs/BUILDING.md', 'Build from source'), ('faq', 'docs/site/pages/faq.md', 'FAQ'), ('roadmap', 'docs/site/pages/roadmap.md', 'Roadmap')]),
]
NAV.insert(0, ('Explore', [('index', 'docs/site/pages/home.md', 'From preserved records to reviewed findings'), ('architecture', 'docs/site/pages/architecture.md', 'Architecture'), ('workflow', 'docs/site/pages/workflow.md', 'Guided investigation example'), ('features-collection', 'docs/site/pages/features-collection.md', 'Collect within scope. Preserve the source.'), ('features-timeline', 'docs/site/pages/features-timeline.md', 'One chronology. Retain the uncertainty.'), ('features-reports', 'docs/site/pages/features-reports.md', 'Choose the recipient. Show the working.'), ('features-verification', 'docs/site/pages/features-verification.md', 'Read each verification result separately.'), ('features-platforms', 'docs/site/pages/features-platforms.md', 'Separate implementation from validation.')]))
# files copied as they are (published path: source)
ASSETS = {'img/traceCORE-icon.png': 'docs/traceCORE-icon.png', 'WHAT-IT-CHECKS.html': 'app/WHAT-IT-CHECKS.html'}
for f in os.listdir(os.path.join(REPO, 'docs')):
    if f.startswith('screenshot-') and f.endswith('.png'): ASSETS['img/' + f] = 'docs/' + f
for f in ('traceCORE-demo.mp4', 'traceCORE-demo.gif', 'demo-poster.png', 'demo-captions.vtt', 'demo-transcript.txt'):
    if os.path.exists(os.path.join(REPO, 'docs', f)): ASSETS['media/' + f] = 'docs/' + f

ASSETS['visual-provenance.json'] = 'docs/visual-provenance.json'
ASSETS['explore.css'] = 'docs/site/explore.css'
ASSETS['diagrams.css'] = 'docs/site/diagrams.css'
ASSETS['diagrams.js'] = 'docs/site/diagrams.js'
ASSETS['visual-diagrams.json'] = 'docs/visual-diagrams.json'
for f in sorted(os.listdir(os.path.join(REPO, 'docs'))):
    if re.fullmatch(r'diagram-[0-9]{2}-[a-z0-9-]+\.svg', f):
        ASSETS['diagrams/' + f] = 'docs/' + f

SLUG_OF = {}   # repository path of a page -> slug
for _, pages in NAV:
    for slug, src, _t in pages: SLUG_OF[src] = slug

# ---------------------------------------------------------------- a small Markdown reader (what these pages use)
def inline(t, src):
    out, i = [], 0
    for m in re.finditer(r'`([^`]+)`', t):
        out.append(inline_text(t[i:m.start()], src)); out.append('<code>' + html.escape(m.group(1)) + '</code>'); i = m.end()
    out.append(inline_text(t[i:], src))
    return ''.join(out)

def inline_text(t, src):
    t = html.escape(t, quote=False)
    def image(m):
        target = link(m.group(2), src)
        label = html.unescape(m.group(1))
        if re.fullmatch(r'diagrams/diagram-[0-9]{2}-[a-z0-9-]+\.svg', target):
            return '<a href="%s" class="diagram-preview" data-diagram="%s" aria-label="Expand diagram: %s"><img src="%s" alt="%s" loading="lazy"><span>Expand diagram &#8599;</span></a>' % (target, target, html.escape(label, quote=True), target, html.escape(label, quote=True))
        return '<img src="%s" alt="%s" loading="lazy">' % (target, html.escape(label, quote=True))
    t = re.sub(r'!\[([^\]]*)\]\(([^)\s]+)\)', image, t)
    t = re.sub(r'\[([^\]]+)\]\(([^)\s]+)\)', lambda m: '<a href="%s">%s</a>' % (link(m.group(2), src), m.group(1)), t)
    t = re.sub(r'\*\*([^*]+)\*\*', r'<b>\1</b>', t)
    t = re.sub(r'(?<![\w*])\*([^*\s][^*]*)\*(?![\w*])', r'<i>\1</i>', t)
    return t

BROKEN = []
def link(href, src):
    href = html.unescape(href)
    if re.match(r'^(https?:|mailto:|#)', href): return html.escape(href)
    path, _, frag = href.partition('#')
    base = os.path.normpath(os.path.join(os.path.dirname(src), path)).replace(os.sep, '/')
    if base in SLUG_OF: return SLUG_OF[base] + '.html' + ('#' + frag if frag else '')
    for pub, s in ASSETS.items():
        if s == base: return pub
    if path.endswith('.html') and path[:-5] in [p[0] for _, ps in NAV for p in ps]: return html.escape(href)
    if os.path.exists(os.path.join(REPO, base)): return GITHUB + '/blob/main/' + base
    BROKEN.append((src, href)); return html.escape(href)

def slugify(t): return re.sub(r'[^a-z0-9]+', '-', t.lower()).strip('-')

def md(text, src):
    lines = text.replace('\r\n', '\n').split('\n'); out = []; i = 0; title = ''
    def para(buf):
        if buf: out.append('<p>' + inline(' '.join(x.strip() for x in buf), src) + '</p>')
    buf = []
    while i < len(lines):
        ln = lines[i]
        if ln.startswith('```'):
            para(buf); buf = []; j = i + 1; code = []
            while j < len(lines) and not lines[j].startswith('```'): code.append(lines[j]); j += 1
            out.append('<pre><code>' + html.escape('\n'.join(code)) + '</code></pre>'); i = j + 1; continue
        m = re.match(r'^(#{1,4}) (.*)$', ln)
        if m:
            para(buf); buf = []; lvl = len(m.group(1)); t = m.group(2).strip()
            if lvl == 1 and not title: title = t; i += 1; continue
            out.append('<h%d id="%s">%s</h%d>' % (lvl, slugify(t), inline(t, src), lvl)); i += 1; continue
        if ln.startswith('|') and i + 1 < len(lines) and re.match(r'^\|[\s:|-]+\|$', lines[i + 1].strip()):
            para(buf); buf = []
            cells = lambda r: [c.strip() for c in r.strip().strip('|').split('|')]
            rows = [cells(ln)]; j = i + 2
            while j < len(lines) and lines[j].startswith('|'): rows.append(cells(lines[j])); j += 1
            h = ''.join('<th>' + inline(c, src) + '</th>' for c in rows[0])
            b = ''.join('<tr>' + ''.join('<td>' + inline(c, src) + '</td>' for c in r) + '</tr>' for r in rows[1:])
            out.append('<div class="tw"><table><thead><tr>' + h + '</tr></thead><tbody>' + b + '</tbody></table></div>'); i = j; continue
        if re.match(r'^\s*([-*]|\d+\.) ', ln):
            para(buf); buf = []; ordered = bool(re.match(r'^\s*\d+\. ', ln)); items = []; j = i
            while j < len(lines) and (re.match(r'^\s*([-*]|\d+\.) ', lines[j]) or (lines[j].startswith('  ') and lines[j].strip() and items)):
                mm = re.match(r'^(\s*)([-*]|\d+\.) (.*)$', lines[j])
                if mm and len(mm.group(1)) < 2: items.append([mm.group(3)])
                elif mm: items[-1].append('\x00' + mm.group(3))
                else: items[-1].append(lines[j].strip())
                j += 1
            def item_html(parts):
                main = [p for p in parts if not p.startswith('\x00')]; sub = [p[1:] for p in parts if p.startswith('\x00')]
                s = inline(' '.join(main), src)
                if sub: s += '<ul>' + ''.join('<li>' + inline(x, src) + '</li>' for x in sub) + '</ul>'
                return s
            tag = 'ol' if ordered else 'ul'
            out.append('<%s>' % tag + ''.join('<li>' + item_html(it) + '</li>' for it in items) + '</%s>' % tag); i = j; continue
        if ln.startswith('> '):
            para(buf); buf = []; q = []
            while i < len(lines) and lines[i].startswith('>'): q.append(lines[i][1:].strip()); i += 1
            out.append('<blockquote>' + inline(' '.join(q), src) + '</blockquote>'); continue
        if ln.startswith('<'):  # raw HTML block (video, picture)
            para(buf); buf = []; out.append(ln); i += 1; continue
        if not ln.strip(): para(buf); buf = []; i += 1; continue
        buf.append(ln); i += 1
    para(buf)
    return title, '\n'.join(out)

CSS = r'''
:root{--ink:#14324f;--text:#1b2228;--mut:#5d6872;--line:#e3e7eb;--acc:#0a6cdb;--soft:#f5f8fb;--bg:#fff}
@media (prefers-color-scheme:dark){:root{--ink:#cfe0f3;--text:#e6e9ec;--mut:#9aa6b2;--line:#2b333b;--acc:#4a9bff;--soft:#161d24;--bg:#0f1418}}
*{box-sizing:border-box}html{scroll-padding-top:70px}
body{margin:0;font:16px/1.6 Inter,"Segoe UI",system-ui,-apple-system,sans-serif;color:var(--text);background:var(--bg)}
a{color:var(--acc)}
header{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:14px;padding:12px 24px;border-bottom:1px solid var(--line);background:var(--bg)}
header .brand{display:flex;align-items:center;gap:10px;text-decoration:none;color:var(--ink);font-weight:700;font-size:19px}
header .brand img{width:30px;height:30px;border-radius:6px}header .by{color:var(--mut);font-size:14px}
header nav{margin-left:auto;display:flex;gap:18px;align-items:center;font-size:14px;font-weight:600}
header nav a{color:var(--text);text-decoration:none}header nav a.dl{background:var(--acc);color:#fff;padding:7px 16px;border-radius:999px}
#menu{display:none;background:none;border:1px solid var(--line);color:var(--text);border-radius:8px;padding:6px 10px;font:inherit}
.wrap{display:grid;grid-template-columns:250px minmax(0,1fr);max-width:1240px;margin:0 auto}
aside{padding:22px 18px;border-right:1px solid var(--line);font-size:14px;line-height:1.9;position:sticky;top:57px;height:calc(100vh - 57px);overflow:auto}
aside h4{margin:16px 0 2px;font-size:11.5px;letter-spacing:.07em;text-transform:uppercase;color:var(--mut)}aside h4:first-child{margin-top:0}
aside a{display:block;color:var(--text);text-decoration:none;padding:0 8px;border-radius:6px}aside a:hover{background:var(--soft)}
aside a.on{color:var(--acc);font-weight:600;background:var(--soft)}
main{padding:30px 44px 60px;min-width:0;max-width:900px}
main h1{font-size:36px;line-height:1.15;margin:0 0 12px;color:var(--ink);letter-spacing:-.01em}
main h2{font-size:23px;margin:34px 0 8px;color:var(--ink)}main h3{font-size:18px;margin:24px 0 6px;color:var(--ink)}
main img{max-width:100%;border:1px solid var(--line);border-radius:10px}
main video{width:100%;border-radius:10px;border:1px solid var(--line);background:#000}
code{font-family:Consolas,"Cascadia Mono",ui-monospace,monospace;font-size:.88em;background:var(--soft);padding:1px 5px;border-radius:4px;overflow-wrap:anywhere}
pre{background:var(--soft);border:1px solid var(--line);border-radius:8px;padding:12px 14px;overflow:auto}pre code{background:none;padding:0}
.tw{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14.5px;margin:10px 0}
th,td{text-align:left;vertical-align:top;padding:8px 10px;border-bottom:1px solid var(--line)}th{color:var(--mut);font-size:12.5px;text-transform:uppercase;letter-spacing:.04em}
blockquote{margin:16px 0;padding:12px 16px;border-left:4px solid var(--ink);background:var(--soft);border-radius:6px}
.lead{font-size:18.5px;color:var(--mut)}.btns{display:flex;flex-wrap:wrap;gap:10px;margin:18px 0 24px}
.btn{display:inline-block;padding:10px 20px;border-radius:999px;font-weight:600;text-decoration:none;border:1px solid var(--line);color:var(--text)}.btn.p{background:var(--acc);border-color:var(--acc);color:#fff}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin:22px 0}
.card{border:1px solid var(--line);border-radius:12px;padding:14px 16px}.card b{display:block;color:var(--ink)}.card span{font-size:14.5px;color:var(--mut)}
.pager{display:flex;justify-content:space-between;gap:12px;margin-top:44px;padding-top:18px;border-top:1px solid var(--line);font-weight:600}
footer{color:var(--mut);font-size:13px;margin-top:30px}
@media (max-width:860px){.wrap{grid-template-columns:1fr}aside{display:none;position:static;height:auto;border-right:0;border-bottom:1px solid var(--line)}
 aside.open{display:block}#menu{display:inline-block}header nav a:not(.dl){display:none}main{padding:22px 16px 48px}main h1{font-size:28px}header{padding:10px 16px}header .by{display:none}}
'''

def page(slug, title, body, prev, nxt):
    first = re.search(r'<p>(.*?)</p>', body, re.S)
    description = html.unescape(re.sub(r'<[^>]+>', '', first.group(1))) if first else title
    description = ' '.join(description.split())[:180]
    canonical = 'https://jmorgan895.github.io/traceCORE/' + slug + '.html'
    head_meta = ('<link rel="canonical" href="%s"><meta property="og:type" content="website">'
                 '<meta property="og:title" content="%s"><meta property="og:description" content="%s">'
                 '<meta property="og:url" content="%s"><meta property="og:image" content="https://jmorgan895.github.io/traceCORE/media/demo-poster.png">'
                 '<meta name="twitter:card" content="summary_large_image">') % (
                     html.escape(canonical, quote=True), html.escape(title + ' · traceCORE', quote=True),
                     html.escape(description, quote=True), html.escape(canonical, quote=True))

    if slug in EXPLORE:
        latest = md(latest_technician_change(), 'docs/site/pages/home.md')[1]
        return explore_page(slug, title, body, head_meta, REVISION_NOTE, latest)
    menu = []
    for sec, pages in NAV:
        menu.append('<h4>%s</h4>' % html.escape(sec))
        for s, _src, t in pages: menu.append('<a href="%s.html"%s>%s</a>' % (s, ' class="on" aria-current="page"' if s == slug else '', html.escape(t)))
    pager = '<div class="pager"><span>%s</span><span>%s</span></div>' % (
        '<a href="%s.html">&larr; %s</a>' % (prev[0], html.escape(prev[1])) if prev else '',
        '<a href="%s.html">%s &rarr;</a>' % (nxt[0], html.escape(nxt[1])) if nxt else '')
    head_title = 'traceCORE' if slug == 'index' else html.escape(title) + ' - traceCORE'
    return '''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title><meta name="description" content="Portable investigation, audience-specific reports and independent evidence checks. Unreleased 7.5 validation status and known limitations.">
<link rel="icon" href="img/traceCORE-icon.png">%s<style>%s</style></head><body>
<header><a class="brand" href="index.html"><img src="img/traceCORE-icon.png" alt="">traceCORE</a><span class="by">by Elemental Enterprise &middot; free and open source</span>
<nav><a href="index.html">Docs</a><a href="demo.html">Demo video</a><a href="%s">GitHub</a><a class="dl" href="%s/releases">Releases</a></nav>
<button id="menu" aria-expanded="false" aria-controls="side">Menu</button></header>
<div class="wrap"><aside id="side" aria-label="Documentation">%s</aside><main><h1>%s</h1>
%s
%s
<footer>%s<br>traceCORE is provided as is, without warranty. It helps you collect and organize facts; it does not replace a qualified examiner.
&ldquo;traceCORE&rdquo; and &ldquo;Elemental Enterprise&rdquo; are trademarks of Elemental Enterprise. <a href="%s/edit/main/%s">Suggest an edit</a></footer></main></div>
<script>document.getElementById('menu').onclick=function(){var a=document.getElementById('side');var o=a.classList.toggle('open');this.setAttribute('aria-expanded',o)};</script>
</body></html>''' % (head_title, head_meta, CSS, GITHUB, GITHUB, '\n'.join(menu), html.escape(title), body, pager, REVISION_NOTE, GITHUB, SRC_OF[slug])

SRC_OF = {slug: src for _, ps in NAV for slug, src, _t in ps}

def main():
    if os.path.isdir(OUT): shutil.rmtree(OUT)
    os.makedirs(OUT)
    flat = [(s, t) for _, ps in NAV for s, _src, t in ps]
    for n, (slug, menu_title) in enumerate(flat):
        src = SRC_OF[slug]
        text = open(os.path.join(REPO, src), encoding='utf-8').read()
        if slug == 'guides':
            text = text.replace('<!-- latest-change -->', latest_technician_change())
        title, body = md(text, src)
        open(os.path.join(OUT, slug + '.html'), 'w', encoding='utf-8').write(
            page(slug, title or menu_title, body, flat[n - 1] if n else None, flat[n + 1] if n + 1 < len(flat) else None).replace('</head>', '<link rel="stylesheet" href="diagrams.css"></head>').replace('</body>', '<script src="diagrams.js" defer></script></body>'))
    for pub, src in ASSETS.items():
        dp = os.path.join(OUT, pub); os.makedirs(os.path.dirname(dp), exist_ok=True); shutil.copyfile(os.path.join(REPO, src), dp)
        if pub == 'WHAT-IT-CHECKS.html':
            with open(dp, encoding='utf-8') as f: reference = f.read()
            with open(dp, 'w', encoding='utf-8') as f: f.write(re.sub(r'\blicence\b', 'license', reference))
    open(os.path.join(OUT, '.nojekyll'), 'w').close()
    # every local link and image in the built pages must exist
    for f in os.listdir(OUT):
        if not f.endswith('.html') or f == 'WHAT-IT-CHECKS.html': continue
        for ref in re.findall(r'(?:href|src)="([^"#:]+)(?:#[^"]*)?"', open(os.path.join(OUT, f), encoding='utf-8').read()):
            if not os.path.exists(os.path.join(OUT, ref)): BROKEN.append((f, ref))
    if BROKEN:
        for b in BROKEN: print('BROKEN LINK', b)
        sys.exit('docs site: %d broken link(s)' % len(BROKEN))
    print('docs site written: %d pages in %s' % (len(flat), OUT))

if __name__ == '__main__':
    main()
