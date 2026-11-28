/* traceCORE app - a small runtime for the screens designed in the prototype.
   Reads the same template (sc-if, sc-for, {{name}} bindings, onClick/onChange) and the same Component class,
   renders it, and patches the page in place on every setState so typing and focus are kept. No network use. */
(function () {
  'use strict';

  class DCLogic {
    constructor(props) { this.props = props || {}; this.state = {}; }
    setState(patch) {
      if (typeof patch === 'function') { patch = patch(this.state); }
      this.state = Object.assign({}, this.state, patch || {});
      if (this.__schedule) { this.__schedule(); }
    }
  }
  window.DCLogic = DCLogic;

  var SVG = 'http://www.w3.org/2000/svg';
  var BOOL_PROPS = { checked: 1, disabled: 1, readonly: 1, selected: 1, multiple: 1 };
  var TEXTLIKE = { text: 1, search: 1, email: 1, number: 1, date: 1, time: 1, tel: 1, url: 1, password: 1, '': 1 };

  function lookup(scopes, expr) {
    expr = expr.trim();
    if (expr === 'true') { return true; }
    if (expr === 'false') { return false; }
    if (expr === 'null') { return null; }
    if (/^-?\d+(\.\d+)?$/.test(expr)) { return +expr; }
    if (/^'.*'$/.test(expr)) { return expr.slice(1, -1); }
    var parts = expr.split('.');
    var head = parts[0], v;
    for (var i = scopes.length - 1; i >= 0; i--) {
      if (scopes[i] && Object.prototype.hasOwnProperty.call(scopes[i], head)) { v = scopes[i][head]; break; }
    }
    for (var j = 1; j < parts.length; j++) { if (v == null) { return undefined; } v = v[parts[j]]; }
    return v;
  }
  var ONE = /^\s*\{\{([^}]+)\}\}\s*$/;
  function evalAttr(scopes, text) {
    var m = ONE.exec(text);
    if (m) { return lookup(scopes, m[1]); }
    return text.replace(/\{\{([^}]+)\}\}/g, function (_, e) { var v = lookup(scopes, e); return v == null ? '' : String(v); });
  }

  // Template nodes -> fresh DOM nodes (never cloned, so no inline handler text is ever compiled).
  function build(node, scopes, inSvg, out) {
    if (node.nodeType === 3) {
      var t = node.nodeValue;
      out.push(document.createTextNode(t.indexOf('{{') >= 0 ? evalAttr(scopes, t) : t));
      return;
    }
    if (node.nodeType !== 1) { return; }
    var tag = node.localName;
    if (tag === 'sc-if') {
      if (lookup(scopes, (node.getAttribute('value') || '').replace(/[{}]/g, ''))) { kids(node, scopes, inSvg, out); }
      return;
    }
    if (tag === 'sc-for') {
      var list = lookup(scopes, (node.getAttribute('list') || '').replace(/[{}]/g, '')) || [];
      var as = node.getAttribute('as') || 'item';
      for (var i = 0; i < list.length; i++) { var sc = {}; sc[as] = list[i]; kids(node, scopes.concat([sc]), inSvg, out); }
      return;
    }
    var svg = inSvg || tag === 'svg';
    var el = svg ? document.createElementNS(SVG, tag) : document.createElement(tag);
    el.__h = null;
    for (var a = 0; a < node.attributes.length; a++) {
      var at = node.attributes[a], name = at.name, raw = at.value;
      if (name.indexOf('hint-placeholder') === 0) { continue; }
      var val = raw.indexOf('{{') >= 0 ? evalAttr(scopes, raw) : raw;
      if (name.length > 2 && name.slice(0, 2) === 'on') {
        if (typeof val === 'function') {
          var ev = name.slice(2);
          if (ev === 'change') {
            var type = (node.getAttribute('type') || '').toLowerCase();
            ev = (tag === 'textarea' || (tag === 'input' && TEXTLIKE[type])) ? 'input' : 'change';
          } else if (ev === 'focus') { ev = 'focusin'; } else if (ev === 'blur') { ev = 'focusout'; }
          (el.__h || (el.__h = {}))[ev] = val;
        }
        continue;
      }
      if (name === 'value' && (tag === 'input' || tag === 'textarea' || tag === 'select')) { el.__value = val == null ? '' : String(val); continue; }
      if (BOOL_PROPS[name]) { if (val === true || val === '' || val === 'true') { el.setAttribute(name, ''); } continue; }
      if (name.indexOf('aria-') === 0) { if (val != null) { el.setAttribute(name, String(val)); } continue; }
      if (val === false || val == null) { continue; }
      el.setAttribute(name, val === true ? '' : String(val));
    }
    var children = [];
    kids(node, scopes, svg, children);
    for (var c = 0; c < children.length; c++) { el.appendChild(children[c]); }
    out.push(el);
  }
  function kids(node, scopes, inSvg, out) {
    var src = node.localName === 'template' ? node.content.childNodes : node.childNodes;
    for (var i = 0; i < src.length; i++) { build(src[i], scopes, inSvg, out); }
  }

  // Patch the live page to match freshly built nodes.
  function syncProps(oldEl, newEl) {
    oldEl.__h = newEl.__h;
    if (newEl.__value !== undefined) {
      if (oldEl.value !== newEl.__value) { oldEl.value = newEl.__value; }
    }
    if (oldEl.localName === 'input' || oldEl.localName === 'option') {
      var want = newEl.hasAttribute('checked');
      if (oldEl.checked !== want && (oldEl.type === 'checkbox' || oldEl.type === 'radio')) { oldEl.checked = want; }
    }
    if ('disabled' in oldEl) { oldEl.disabled = newEl.hasAttribute('disabled'); }
  }
  function morphAttrs(oldEl, newEl) {
    var i, a;
    for (i = oldEl.attributes.length - 1; i >= 0; i--) { a = oldEl.attributes[i].name; if (!newEl.hasAttribute(a)) { oldEl.removeAttribute(a); } }
    for (i = 0; i < newEl.attributes.length; i++) { a = newEl.attributes[i]; if (oldEl.getAttribute(a.name) !== a.value) { oldEl.setAttribute(a.name, a.value); } }
  }
  function same(a, b) { return a.nodeType === b.nodeType && (a.nodeType !== 1 || a.namespaceURI === b.namespaceURI && a.localName === b.localName); }
  function morphChildren(parent, fresh) {
    var i;
    for (i = 0; i < fresh.length; i++) {
      var old = parent.childNodes[i], nw = fresh[i];
      if (!old) { parent.appendChild(nw); continue; }
      if (!same(old, nw)) { parent.replaceChild(nw, old); continue; }
      if (old.nodeType === 3) { if (old.nodeValue !== nw.nodeValue) { old.nodeValue = nw.nodeValue; } continue; }
      morphAttrs(old, nw);
      morphChildren(old, Array.prototype.slice.call(nw.childNodes));
      syncProps(old, nw);
    }
    while (parent.childNodes.length > fresh.length) { parent.removeChild(parent.lastChild); }
  }
  function initFresh(nodes) {
    // Elements created for the first time need their value/checked properties set.
    for (var i = 0; i < nodes.length; i++) {
      var n = nodes[i];
      if (n.nodeType !== 1) { continue; }
      if (n.__value !== undefined) { n.value = n.__value; }
      if (n.localName === 'input' && (n.type === 'checkbox' || n.type === 'radio')) { n.checked = n.hasAttribute('checked'); }
      initFresh(n.childNodes);
    }
  }

  function mount(Comp, root, tplRoot, props) {
    var comp = new Comp(props || {});
    var pending = false;
    function render() {
      pending = false;
      var vals;
      try { vals = comp.renderVals(); } catch (e) { console.error(e); if (window.traceAppError) { window.traceAppError(e); } return; }
      var fresh = [];
      kids(tplRoot, [vals], false, fresh);
      initFresh(fresh);
      morphChildren(root, fresh);
    }
    comp.__schedule = function () { if (!pending) { pending = true; requestAnimationFrame(render); } };
    ['click', 'input', 'change', 'focusin', 'focusout'].forEach(function (type) {
      root.addEventListener(type, function (e) {
        var n = e.target;
        while (n && n !== root) {
          if (n.__h && n.__h[type]) {
            if (type === 'click' && n.localName === 'a' && n.getAttribute('href') === '#') { e.preventDefault(); }
            try { n.__h[type](e); } catch (err) { console.error(err); if (window.traceAppError) { window.traceAppError(err); } }
            return;
          }
          n = n.parentNode;
        }
      });
    });
    render();
    if (comp.componentDidMount) { comp.componentDidMount(); }
    window.addEventListener('beforeunload', function () { if (comp.componentWillUnmount) { comp.componentWillUnmount(); } });
    return comp;
  }
  window.DCLite = { mount: mount };
})();
