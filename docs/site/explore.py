"""Approved public documentation layouts; no application bridge or external runtime."""
import html, pathlib
HERE=pathlib.Path(__file__).resolve().parent
EXPLORE={'index','architecture','workflow','features-collection','features-timeline','features-reports','features-verification','features-platforms'}
def render(slug,title,body,head_meta,revision_note,latest):
    if slug in {'index','workflow'}:
        body=(HERE/'templates'/('home.html' if slug=='index' else 'workflow.html')).read_text(encoding='utf-8')
        body=body.replace('{{LATEST_CHANGE}}',latest)
    else:
        body='<main class="details" id="content"><div class="eyebrow">Understand traceCORE · Unreleased 7.5</div><h1>'+html.escape(title)+'</h1>'+body+'</main>'
    if slug in {'index','workflow'}:body=body.replace('<main ', '<main id="content" ',1)
    links=''.join('<a href="%s.html"%s>%s</a>'%(s,' aria-current="page"' if s==slug else '',t) for s,t in [('architecture','Architecture'),('workflow','Investigation example'),('guides','All guides')])
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+html.escape(title+' · traceCORE')+'</title><meta name="description" content="Portable investigation, reviewed findings and independent evidence checks. Unreleased 7.5 software and hardware validation limits."><link rel="icon" href="img/traceCORE-icon.png"><link rel="stylesheet" href="explore.css">'+head_meta+'</head><body><a class="skip" href="#content">Skip to content</a><header><nav class="container nav" aria-label="Primary"><a class="brand" href="index.html"><img src="img/traceCORE-icon.png" alt="">traceCORE</a>'+links+'<a href="https://github.com/jmorgan895/traceCORE">GitHub ↗</a></nav></header>'+body+'<footer><div class="container">'+revision_note+'<br>By Elemental Enterprise · Apache License 2.0 · <a href="https://github.com/jmorgan895/traceCORE/releases">Release status</a> · <a href="roadmap.html">Validation and roadmap</a><br>Provided as is, without warranty; does not replace a qualified examiner. traceCORE and Elemental Enterprise are trademarks.<br>7.5 is unreleased. Whole-matter exchange remains held; H6 boot media remains proposal-only.</div></footer></body></html>'
