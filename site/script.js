/* Copy buttons, motion, the tabs and the walkthrough. The page works without this file. */
(function () {
  'use strict';
  var status = document.getElementById('copy-status');
  var still = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  function all(root, sel) { return Array.prototype.slice.call(root.querySelectorAll(sel)); }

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

  // Home page: the header stays in place, and gets a background once the page moves under it.
  var nav = document.querySelector('.home .nav');
  if (nav) {
    var stick = function () { nav.classList.toggle('stuck', window.scrollY > 24); };
    window.addEventListener('scroll', stick, { passive: true });
    stick();
  }

  // Cards rise into place as they scroll into view. Without this script they are simply there.
  if ('IntersectionObserver' in window) {
    var cards = document.querySelectorAll('.four > li, .ways > li, .refs, .starts > div, .walk, .levels, .board, .talk, .card, .path > li:not(.zone), .after > li, .grid > div, .shots');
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

  // A set of tabs with one panel shown. Returns a function that opens tab i.
  function tabset(tabs, onpick) {
    var open = function (i, focus) {
      i = (i + tabs.length) % tabs.length;
      tabs.forEach(function (b, k) {
        b.setAttribute('aria-selected', String(k === i));
        b.tabIndex = k === i ? 0 : -1;
        b.classList.toggle('upto', k < i);
        document.getElementById(b.getAttribute('aria-controls')).hidden = k !== i;
      });
      if (focus) tabs[i].focus();
      return i;
    };
    tabs.forEach(function (b, i) {
      b.addEventListener('click', function () { if (onpick) onpick(); open(i); });
      b.addEventListener('keydown', function (e) {
        var step = (e.key === 'ArrowRight' || e.key === 'ArrowDown') ? 1 : (e.key === 'ArrowLeft' || e.key === 'ArrowUp') ? -1 : 0;
        if (!step) return;
        e.preventDefault();
        if (onpick) onpick();
        open(i + step, true);
      });
    });
    return open;
  }
  function selected(tabs) {
    for (var i = 0; i < tabs.length; i++) if (tabs[i].getAttribute('aria-selected') === 'true') return i;
    return 0;
  }

  // Levels: one at a time, the steps below it tinted. Without this script all five are shown.
  var stair = document.querySelector('.stair');
  if (stair) {
    var lv = all(stair, '[role="tab"]');
    tabset(lv)(selected(lv));
  }

  // What is left in a file: one file at a time. It moves on by itself until you pick one.
  var refs = document.querySelector('.refs');
  if (refs) {
    var rt = all(refs, '[role="tab"]');
    var at = 0, auto = !still, near = false, over = false;
    var openRef = tabset(rt, function () { auto = false; });
    openRef(0);
    refs.addEventListener('pointerenter', function () { over = true; });
    refs.addEventListener('pointerleave', function () { over = false; });
    if (auto && 'IntersectionObserver' in window) {
      new IntersectionObserver(function (es) { near = es[0].isIntersecting; }, { threshold: 0.5 }).observe(refs);
      setInterval(function () {
        if (!auto || !near || over || document.hidden) return;
        at = openRef(selected(rt) + 1);
      }, 5200);
    }
  }

  // The first picture: commands keep arriving, and Ocluso answers each. Without this script it is a still drawing.
  var feed = document.querySelector('.feed');
  var tid = document.querySelector('.tid');
  if (feed && tid && !still && 'IntersectionObserver' in window) {
    var list = feed.querySelector('ol');
    var nums = feed.querySelectorAll('.feed-sum b');   // agents, uses, asked you, stopped
    var foot = feed.querySelector('.feed-foot');
    var uses = 41, asked = 1, stopped = 2, more = 38, next = 0, onscreen = true;
    var events = [
      { w: 'CC', n: 'Claude Code', f: 'shop-api', c: 'npm test', k: 'STRIPE_KEY', s: 'ok', v: ['Goes through.', 'The key stays hidden.'] },
      { w: 'CX', n: 'Codex', f: 'billing', c: 'gh pr view 214', k: 'GITHUB_TOKEN', s: 'ok', v: ['Goes through.', 'It only reads.'] },
      { w: 'CU', n: 'Cursor', f: 'shop-api', c: 'aws s3 ls', k: 'AWS · dev', s: 'swap', v: ["An hour's key.", 'Not the real one.'] },
      { w: 'CX', n: 'Codex', f: 'billing', c: 'psql -f migrate.sql', k: 'PROD_DB', s: 'ask', t: 'this once', v: ['Touch ID.', 'You said yes, this once.'] },
      { w: 'CC', n: 'Claude Code', f: 'shop-api', c: 'gh pr create --fill', k: 'GITHUB_TOKEN', s: 'ok', v: ['Goes through.', 'Your hour is open.'] },
      { w: 'CU', n: 'Cursor', f: 'shop-api', c: 'gh auth token', k: 'GITHUB_TOKEN', s: 'no', v: ['Stopped.', 'It prints the key itself.'] },
      { w: 'CC', n: 'Claude Code', f: 'shop-api', c: 'tofu plan', k: 'AWS · dev', s: 'swap', v: ["An hour's key.", 'Not the real one.'] },
      { w: 'CX', n: 'Codex', f: 'billing', c: 'git push --force', k: 'GITHUB_TOKEN', s: 'no', v: ['Refused.', "Agents don't force-push."] },
      { w: 'CU', n: 'Cursor', f: 'shop-api', c: 'python app.py', k: 'OPENAI_API_KEY', s: 'swap', v: ['A stand-in.', 'It never gets the real key.'] }
    ];
    var el = function (tag, cls, text) {
      var e = document.createElement(tag);
      if (cls) e.className = cls;
      if (text) e.textContent = text;
      return e;
    };
    var say = function (li, strong, rest) {
      var v = li.querySelector('.verdict > span');
      v.textContent = '';
      v.appendChild(el('b', '', strong));
      if (rest) v.appendChild(document.createTextNode(' ' + rest));
    };
    var row = function (e, cls) {
      var li = el('li', cls + ' in');
      var who = el('span', 'who');
      who.appendChild(el('i', '', e.w));
      who.appendChild(el('b', '', e.n));
      who.appendChild(el('small', '', e.f));
      li.appendChild(who);
      li.appendChild(el('code', '', e.c));
      li.appendChild(el('span', 'key', e.k));
      var v = el('span', 'verdict');
      v.appendChild(el('span'));
      li.appendChild(v);
      return li;
    };
    var count = function () {
      nums[1].textContent = uses;
      nums[2].textContent = asked;
      nums[3].textContent = stopped;
      foot.textContent = more + ' more uses this hour, all let through.';
    };
    var push = function (li) {
      list.insertBefore(li, list.firstChild);
      var rows = all(list, 'li:not(.out)');
      if (rows.length > 5) {
        var last = rows[rows.length - 1];
        if (!last.classList.contains('no')) more++;
        last.classList.add('out');
        setTimeout(function () { last.remove(); clip(); }, 420);
      }
      setTimeout(function () { li.classList.remove('in'); clip(); }, 700);
    };
    var clip = function () {          // rows of two lines don't all fit: let the last one fade out
      list.classList.toggle('clip', list.scrollHeight > list.clientHeight + 2);
    };
    var card = function (title, sub, line, state) {
      tid.querySelector('b').textContent = title;
      tid.querySelector('span').textContent = sub;
      tid.querySelector('em').textContent = line;
      tid.className = 'tid ' + state;
    };
    var hold = function () {          // the panel keeps its height, so nothing below it moves
      list.style.height = '';
      list.style.height = list.offsetHeight + 'px';
      clip();
    };
    var step = function () {
      if (!onscreen || document.hidden) { setTimeout(step, 1200); return; }
      var e = events[next++ % events.length];
      if (e.s === 'ask') {
        var li = row(e, 'ask wait');
        say(li, 'Asking you…');
        push(li);
        asked++;
        count();
        card(e.n + ' wants ' + e.k, e.c + ' · ~/' + e.f, 'Touch ID to allow, ' + e.t, 'asking');
        setTimeout(function () {
          li.classList.remove('wait');
          say(li, e.v[0], e.v[1]);
          uses++;
          count();
          card(e.n + ' wants ' + e.k, e.c + ' · ~/' + e.f, 'Allowed, ' + e.t, 'yes');
        }, 2000);
        setTimeout(function () { tid.classList.add('gone'); }, 3800);
        setTimeout(step, 5600);
        return;
      }
      var r = row(e, e.s);
      say(r, e.v[0], e.v[1]);
      push(r);
      if (e.s === 'no') stopped++; else uses++;
      count();
      setTimeout(step, 3000);
    };
    new IntersectionObserver(function (es) { onscreen = es[0].isIntersecting; }, { threshold: 0.2 }).observe(feed);
    // First the drawing as it is: the push is asked about, allowed, and the window goes. Then new commands.
    setTimeout(function () { card('Claude Code wants GITHUB_TOKEN', 'git push · ~/shop-api', 'Allowed, for 1 hour', 'yes'); }, 3600);
    setTimeout(function () { tid.classList.add('gone'); }, 5400);
    setTimeout(function () {
      hold();
      feed.classList.add('live');
      window.addEventListener('resize', function () {
        all(list, 'li.out').forEach(function (li) { li.remove(); });
        hold();
      });
      step();
    }, 6600);
  }

  // Walkthrough: one step at a time. Without this script every step is shown.
  var walk = document.querySelector('.walk');
  if (!walk) return;
  var tabs = all(walk, '[role="tab"]');
  var panes = all(walk, 'figure');
  var nextBtn = walk.querySelector('.next');
  var cur = 0;

  // Type each command, then print its output. A click on the terminal skips ahead.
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
    cur = (i + tabs.length) % tabs.length;
    tabs.forEach(function (t, k) { t.setAttribute('aria-selected', String(k === cur)); t.tabIndex = k === cur ? 0 : -1; panes[k].hidden = k !== cur; });
    nextBtn.textContent = cur === tabs.length - 1 ? 'Start again' : 'Next';
    if (focus) tabs[cur].focus();
  }
  tabs.forEach(function (t, i) {
    t.addEventListener('click', function () { show(i); play(i); });
    t.addEventListener('keydown', function (e) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowRight') { e.preventDefault(); show(cur + 1, true); play(cur); }
      if (e.key === 'ArrowUp' || e.key === 'ArrowLeft') { e.preventDefault(); show(cur - 1, true); play(cur); }
    });
  });
  nextBtn.addEventListener('click', function () { show(cur + 1); play(cur); });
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
      if (cur === 0 && playing < 0) play(0);
    }, { threshold: 0.4 });
    io.observe(pres[0]);
  }
})();
