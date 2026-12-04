// Highlights the section currently being read in the left-hand contents list.
(function () {
  var toc = document.querySelector('[data-toc]');
  if (!toc) return;
  var links = Array.prototype.slice.call(toc.querySelectorAll('a'));
  var targets = links
    .map(function (a) { return document.getElementById(decodeURIComponent(a.hash.slice(1))); })
    .filter(Boolean);
  var ticking = false;
  function update() {
    ticking = false;
    var current = null;
    targets.forEach(function (el) {
      if (el.getBoundingClientRect().top < window.innerHeight * 0.3) current = el.id;
    });
    links.forEach(function (a) {
      a.classList.toggle('is-active', decodeURIComponent(a.hash.slice(1)) === current);
    });
  }
  window.addEventListener('scroll', function () {
    if (!ticking) { ticking = true; window.requestAnimationFrame(update); }
  }, { passive: true });
  update();
})();
