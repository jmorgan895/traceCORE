/* Documentation-only enlargement. Full SVG links remain functional without this script. */
(function(){
  if(!window.HTMLDialogElement||!HTMLDialogElement.prototype.showModal)return;
  var links=Array.from(document.querySelectorAll('a[data-diagram]'));if(!links.length)return;
  var dialog=document.createElement('dialog');dialog.className='diagram-viewer';dialog.setAttribute('aria-labelledby','diagram-viewer-title');
  dialog.innerHTML='<div class="diagram-toolbar"><h2 id="diagram-viewer-title">Expanded diagram</h2><a target="_blank" rel="noopener">Open full SVG</a><button type="button" autofocus>Close diagram</button></div><div class="diagram-canvas"><img alt=""></div>';
  document.body.appendChild(dialog);var image=dialog.querySelector('img'),open=dialog.querySelector('a'),close=dialog.querySelector('button'),title=dialog.querySelector('h2'),trigger=null;
  close.addEventListener('click',function(){dialog.close()});dialog.addEventListener('close',function(){if(trigger)trigger.focus()});
  dialog.addEventListener('click',function(e){var b=dialog.getBoundingClientRect();if(e.target===dialog&&(e.clientX<b.left||e.clientX>b.right||e.clientY<b.top||e.clientY>b.bottom))dialog.close()});
  links.forEach(function(link){link.addEventListener('click',function(e){if(e.ctrlKey||e.metaKey||e.shiftKey||e.altKey||e.button!==0)return;var source=link.getAttribute('href');if(!/^diagrams\/diagram-[0-9]{2}-[a-z0-9-]+\.svg$/.test(source))return;e.preventDefault();trigger=link;image.src=source;image.alt=link.querySelector('img').alt;title.textContent='Expanded diagram';open.href=source;dialog.querySelector('.diagram-canvas').scrollTop=0;dialog.showModal();close.focus()})});
})();
