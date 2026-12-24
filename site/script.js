/* Copy buttons, the levels and the walkthrough. The page works without this file. */
(function () {
  'use strict';
  var status = document.getElementById('copy-status');

  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    ta.remove();
    return ok ? Promise.resolve() : Promise.reject(new Error('copy failed'));
  }

  document.addEventListener('click', function (ev) {
    var btn = ev.target.closest('button.copy');
    if (!btn) return;
    var text = btn.getAttribute('data-copy') || '';
    var done = navigator.clipboard && window.isSecureContext
      ? navigator.clipboard.writeText(text).catch(function () { return fallbackCopy(text); })
      : fallbackCopy(text);
    done.then(function () {
      btn.classList.add('done');
      if (status) status.textContent = 'Copied';
      setTimeout(function () { btn.classList.remove('done'); if (status) status.textContent = ''; }, 1600);
    }, function () { if (status) status.textContent = 'Copy failed; select the text instead'; });
  });

  // Cards rise into place as they scroll into view. Without this script they are simply there.
  if ('IntersectionObserver' in window) {
    var cards = document.querySelectorAll('.four > li, .ways > li, .starts > div, .walk, .levels, .board, .talk, .card, .path > li:not(.zone), .after > li, .grid > div, .shots');
    var seen = new IntersectionObserver(function (es) {
      es.forEach(function (e) {
        if (!e.isIntersecting) return;
        e.target.classList.add('shown');
        seen.unobserve(e.target);
      });
    }, { threshold: 0.12, rootMargin: '0px 0px -40px 0px' });
    Array.prototype.forEach.call(cards, function (c) {
      var i = Array.prototype.indexOf.call(c.parentNode.children, c);
      c.style.setProperty('--d', (i % 3) * 90 + 'ms');
      c.classList.add('reveal');
      seen.observe(c);
    });
  }

  // Levels: one at a time, the steps below it tinted. Without this script all five are shown.
  var stair = document.querySelector('.stair');
  if (stair) {
    var lv = Array.prototype.slice.call(stair.querySelectorAll('[role="tab"]'));
    var pick = function (i, focus) {
      i = (i + lv.length) % lv.length;
      lv.forEach(function (b, k) {
        b.setAttribute('aria-selected', String(k === i));
        b.tabIndex = k === i ? 0 : -1;
        b.classList.toggle('upto', k < i);
        document.getElementById(b.getAttribute('aria-controls')).hidden = k !== i;
      });
      if (focus) lv[i].focus();
    };
    lv.forEach(function (b, i) {
      b.addEventListener('click', function () { pick(i); });
      b.addEventListener('keydown', function (e) {
        if (e.key === 'ArrowRight' || e.key === 'ArrowDown') { e.preventDefault(); pick(i + 1, true); }
        if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') { e.preventDefault(); pick(i - 1, true); }
      });
    });
    pick(Math.max(0, lv.findIndex(function (b) { return b.getAttribute('aria-selected') === 'true'; })));
  }

  // Walkthrough: one step at a time. Without this script every step is shown.
  var walk = document.querySelector('.walk');
  if (!walk) return;
  var tabs = Array.prototype.slice.call(walk.querySelectorAll('[role="tab"]'));
  var panes = Array.prototype.slice.call(walk.querySelectorAll('figure'));
  var next = walk.querySelector('.next');
  var at = 0;

  // Type each command, then print its output. A click on the terminal skips ahead.
  var still = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var pres = panes.map(function (p) { return p.querySelector('pre'); });
  var full = pres.map(function (p) { return Array.prototype.slice.call(p.childNodes); });
  var timer = 0;
  var playing = -1;
  function finish() {
    clearTimeout(timer);
    if (playing < 0) return;
    pres[playing].replaceChildren.apply(pres[playing], full[playing]);
    pres[playing].style.minHeight = '';
    playing = -1;
  }
  function play(i) {
    finish();
    if (still || !pres[i].replaceChildren) return;
    var pre = pres[i];
    var steps = []; // [milliseconds to wait, what to do]
    var cursor = document.createElement('span');
    cursor.className = 'cursor';
    full[i].forEach(function (node) {
      if (node.nodeName === 'KBD') {
        var kbd = document.createElement('kbd');
        steps.push([450, function () { pre.insertBefore(kbd, cursor); }]);
        node.textContent.split('').forEach(function (ch) { steps.push([45, function () { kbd.textContent += ch; }]); });
        steps.push([350, function () {}]);
      } else if (node.nodeType === 3) {
        (node.data.match(/[^\n]*\n|[^\n]+/g) || []).forEach(function (line) {
          steps.push([line.trim() ? 110 : 0, function () { pre.insertBefore(document.createTextNode(line), cursor); }]);
        });
      } else {
        steps.push([60, function () { pre.insertBefore(node.cloneNode(true), cursor); }]);
      }
    });
    pre.style.minHeight = pre.offsetHeight + 'px';
    pre.replaceChildren(cursor);
    playing = i;
    var n = 0;
    (function tick() {
      if (n === steps.length) { finish(); return; }
      timer = setTimeout(function () { steps[n++][1](); tick(); }, steps[n][0]);
    })();
  }
  pres.forEach(function (p) { p.addEventListener('click', finish); });

  function show(i, focus) {
    at = (i + tabs.length) % tabs.length;
    tabs.forEach(function (t, k) { t.setAttribute('aria-selected', String(k === at)); t.tabIndex = k === at ? 0 : -1; panes[k].hidden = k !== at; });
    next.textContent = at === tabs.length - 1 ? 'Start again' : 'Next';
    if (focus) tabs[at].focus();
  }
  tabs.forEach(function (t, i) {
    t.addEventListener('click', function () { show(i); play(i); });
    t.addEventListener('keydown', function (e) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowRight') { e.preventDefault(); show(at + 1, true); play(at); }
      if (e.key === 'ArrowUp' || e.key === 'ArrowLeft') { e.preventDefault(); show(at - 1, true); play(at); }
    });
  });
  next.addEventListener('click', function () { show(at + 1); play(at); });
  // Links elsewhere on the page that open a step.
  document.querySelectorAll('[data-step]').forEach(function (l) {
    l.addEventListener('click', function (e) {
      var i = tabs.indexOf(document.getElementById(l.dataset.step));
      if (i < 0) return;
      e.preventDefault();
      show(i);
      walk.scrollIntoView({ behavior: still ? 'auto' : 'smooth', block: 'center' });
      tabs[i].focus({ preventScroll: true });
      play(i);
    });
  });
  show(0);
  // The first step starts when it comes into view.
  if ('IntersectionObserver' in window) {
    var io = new IntersectionObserver(function (es) {
      if (!es[0].isIntersecting) return;
      io.disconnect();
      if (at === 0 && playing < 0) play(0);
    }, { threshold: 0.4 });
    io.observe(pres[0]);
  }
})();
