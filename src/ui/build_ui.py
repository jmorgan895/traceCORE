# Builds the app's screens (app/ui) from the design template, so the app shows exactly the designed screens.
#   python3 src/ui/build_ui.py            (run from anywhere; needs only Python 3)
# in : src/ui/Prototype.tpl.html (all screens, as one Design Component page), src/ui/app/*.js
# out: app/ui/index.html, app.css, proto.js (generated - do not edit), dc-lite.js, app.js; fonts stay in app/ui/fonts
import os, re
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
src = open(os.path.join(ROOT, 'src/ui/Prototype.tpl.html'), encoding='utf-8').read()
R = {'%H1%':"margin: 0; font-size: 28px; line-height: 34px; font-weight: 700;",'%H2%':"margin: 0; font-size: 17px; font-weight: 600;",'%H3%':"margin: 0; font-size: 15px; font-weight: 600;",'%CARD%':"background: #ffffff; border-radius: 18px; padding: 24px; display: flex; flex-direction: column; gap: 16px; box-sizing: border-box;",'%P%':"min-height: 44px; padding: 0 22px; border-radius: 999px; border: 0; background: #0a6cdb; color: #ffffff; font-weight: 600;",'%S%':"min-height: 44px; padding: 0 20px; border-radius: 999px; border: 1px solid #c6c6c8; background: #ffffff; font-weight: 600;",'%T%':"min-height: 44px; padding: 0 16px; border-radius: 999px; border: 0; background: transparent; color: #0a6cdb; font-weight: 600;",'%LINK%':"align-self: flex-start; border: 0; background: transparent; padding: 0; color: #0a6cdb; font-weight: 600; min-height: 36px; text-align: left;",'%INPUT%':"min-height: 44px; border-radius: 10px; border: 1px solid #c6c6c8; padding: 0 12px; background: #ffffff; box-sizing: border-box;",'%LBL%':"display: flex; flex-direction: column; gap: 6px; font-weight: 600;",'%CHK%':"display: flex; align-items: flex-start; gap: 10px; min-height: 44px; padding-top: 10px; box-sizing: border-box;",'%BOX%':"width: 18px; height: 18px; accent-color: #0a6cdb; flex: none; margin: 1px 0 0;",'%SEGBAR%':"display: flex; gap: 4px; background: #e3e3e8; border-radius: 999px; padding: 3px; align-self: flex-start;"}
for k, v in R.items():
    src = src.replace(k, v)
assert not re.findall(r'%[A-Z][A-Z0-9]*%', src), 'unknown style token in the template'
out = os.path.join(ROOT, 'app/ui')
os.makedirs(os.path.join(out, 'fonts'), exist_ok=True)
helmet = src[src.index('<helmet>') + 8:src.index('</helmet>')]
styles = '\n'.join(re.findall(r'<style>(.*?)</style>', helmet, re.S))
body = src[src.index('</helmet>') + 9:src.index('</x-dc>')]
script = re.search(r'<script[^>]*data-dc-script[^>]*>(.*?)</script>', src, re.S).group(1)
assert 'class Component extends DCLogic' in script
css = """/* traceCORE app styles: the prototype's base styles, local fonts, and the real window around them. */
@font-face{font-family:'Kristi';font-style:normal;font-weight:400;src:url(fonts/kristi-latin-400-normal.woff2) format('woff2')}
@font-face{font-family:'Poppins';font-style:normal;font-weight:600;src:url(fonts/poppins-latin-600-normal.woff2) format('woff2')}
html,body{height:100%}
""" + styles + """
/* The real Windows title bar replaces the drawn one: hide its minimise/maximise/close buttons. */
header button[aria-label="Minimize"],header button[aria-label="Maximize"],header button[aria-label="Close"]{display:none!important}
#app>div{min-height:100vh!important}
/* 7.2.1: buttons answer the moment they are pressed (they used to wait silently for the engine). */
button{cursor:pointer;transition:filter .12s ease,transform .06s ease,box-shadow .12s ease}
button:hover:not(:disabled){filter:brightness(.96)}
button:active:not(:disabled){transform:scale(.97);filter:brightness(.9)}
button:focus-visible{outline:2px solid #0a6cdb;outline-offset:2px}
button:disabled{cursor:default;opacity:.55}
/* 7.2.1: the window works at any size. The side bar never drops below the page; under 1180 px it becomes an
   icon rail, and the page uses the width it has instead of wrapping into a narrow column. */
#app>div>div:nth-of-type(1){flex-wrap:nowrap!important}
nav[aria-label="Main"]{flex:0 0 232px!important;max-width:232px!important;position:sticky;top:0;align-self:flex-start;height:calc(100vh - 41px);overflow-y:auto}
main{flex:1 1 auto!important;padding:22px 26px!important;gap:18px!important}
main[data-ws="yes"]{padding:0!important;gap:0!important;overflow:hidden!important}
main>div[role="status"]{width:auto!important;max-width:560px!important;margin:0!important}
main[data-ws="yes"]>div{max-width:none!important}
main[data-ws="yes"] section{border-radius:0!important}
@media (max-width:1180px){
  nav[aria-label="Main"]{flex:0 0 68px!important;max-width:68px!important;padding:14px 8px!important;align-items:center}
  nav[aria-label="Main"] button>span,nav[aria-label="Main"] button>div[aria-hidden="true"]:not(:first-child){display:none!important}
  nav[aria-label="Main"] button{justify-content:center!important;padding:0!important;min-width:48px}
  nav[aria-label="Main"] button>div[aria-hidden="true"]:first-child{transform:scale(.78)}
  main{padding:18px 18px!important}
}
@media (max-height:760px){main{padding-top:14px!important}}
/* 7.2.2 polish: one content width, one spacing rhythm, calmer motion. */
main>div{width:100%;max-width:1380px;margin:0 auto}
main section{border-radius:16px!important}
[data-grid="tiles"]{grid-template-columns:repeat(3,minmax(0,1fr))!important;gap:16px!important}
@media (max-width:1060px){[data-grid="tiles"]{grid-template-columns:repeat(2,minmax(0,1fr))!important}}
[data-grid="tiles"]>button{border-radius:16px!important;padding:20px!important;gap:10px!important;min-height:0!important;transition:transform .16s ease,box-shadow .16s ease,border-color .16s ease}
[data-grid="tiles"]>button:hover{transform:translateY(-2px);box-shadow:0 6px 18px rgba(0,0,0,.08);filter:none}
[data-grid="tiles"]>button:active{transform:translateY(0) scale(.99)}
nav[aria-label="Main"] button{transition:background-color .15s ease,color .15s ease}
main section h2{letter-spacing:-.01em}
input,select,textarea{transition:border-color .15s ease,box-shadow .15s ease}
input:focus,select:focus,textarea:focus{outline:none;border-color:#0a6cdb!important;box-shadow:0 0 0 3px rgba(10,108,219,.18)}
#app{animation:tcfade .25s ease}
@keyframes tcfade{from{opacity:0}to{opacity:1}}
@keyframes tcpulse{0%,100%{opacity:.35}50%{opacity:1}}
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
"""
open(os.path.join(out, 'app.css'), 'w', encoding='utf-8').write(css)
html = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>traceCORE</title>
<link rel="stylesheet" href="app.css">
</head>
<body>
<div id="app"></div>
<template id="tpl">""" + body + """</template>
<script src="dc-lite.js"></script>
<script src="proto.js"></script>
<script src="app.js"></script>
</body>
</html>
"""
open(os.path.join(out, 'index.html'), 'w', encoding='utf-8').write(html)
open(os.path.join(out, 'proto.js'), 'w', encoding='utf-8').write('/* Screens and logic from src/ui/Prototype.tpl.html. Generated; do not edit. */\n' + script)
for f in ('dc-lite.js', 'app.js'):
    open(os.path.join(out, f), 'w', encoding='utf-8').write(open(os.path.join(ROOT, 'src/ui/app', f), encoding='utf-8').read())
print('app/ui written')
