/* ocluso docs: highlight the current topic in the sidebar, and keep the
   sidebar open on wide screens (it is a <details> so it can collapse on phones).
   The sidebar's other parts are links to their own pages, and are left alone. */
(function () {
  'use strict';
  var toc = document.querySelector('details.toc');
  if (!toc) return;

  var wide = window.matchMedia('(min-width: 961px)');
  function sync() { if (wide.matches) toc.open = true; }
  sync();
  if (wide.addEventListener) wide.addEventListener('change', sync);

  var links = Array.prototype.slice.call(toc.querySelectorAll('a[href^="#"]'));
  var byId = {};
  links.forEach(function (a) { byId[a.getAttribute('href').slice(1)] = a; });

  toc.addEventListener('click', function (ev) {
    if (ev.target.closest && ev.target.closest('a') && !wide.matches) toc.open = false;
  });

  // The current section is the last one whose top has passed just below the sticky header.
  var sections = Array.prototype.filter.call(document.querySelectorAll('main.doc [id]'), function (section) {
    return Object.prototype.hasOwnProperty.call(byId, section.id);
  });
  function mark() {
    var current = sections[0];
    for (var i = 0; i < sections.length; i++) {
      if (sections[i].getBoundingClientRect().top <= 120) current = sections[i];
    }
    var atEnd = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4;
    if (atEnd) current = sections[sections.length - 1];
    links.forEach(function (a) { a.classList.toggle('on', current && a === byId[current.id]); });
  }
  window.addEventListener('scroll', mark, { passive: true });
  window.addEventListener('resize', mark);
  mark();
})();
