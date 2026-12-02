// Animated favicon: বাক with pulsing audio-wave bars on both sides (like the login logo).
// Draws on a canvas and swaps the tab icon ~8 times a second. Static icon when the user prefers reduced motion.
(function () {
  if (!window.matchMedia || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  var S = 64, RED = '#e5262f';
  var c = document.createElement('canvas'); c.width = c.height = S;
  var x = c.getContext('2d'); if (!x || !window.Path2D) return;
  // bar heights as on the login logo (38/72/100/66/34 %), mirrored on the right
  var LEFT = [0.38, 0.72, 1.0], RIGHT = [1.0, 0.66, 0.34], BW = 3.2, GAP = 1.8;
  var glyph = null, link = null;
  fetch('/static/favicon.svg?v=3').then(function (r) { return r.text(); }).then(function (svg) {
    var m = svg.match(/ d="([^"]+)"/); if (!m) return;
    glyph = new Path2D(m[1]);
    document.querySelectorAll('link[rel~="icon"]').forEach(function (l) { l.parentNode.removeChild(l); });
    link = document.createElement('link'); link.rel = 'icon'; link.type = 'image/png';
    document.head.appendChild(link);
    tick(); setInterval(tick, 125);
  }).catch(function () {});
  function bars(x0, hs, t, phase) {
    hs.forEach(function (h, i) {
      // same rhythm as the CSS "pulse": 1.6 s period, 0.15 s steps between bars, shrink to 55 %
      var k = 0.5 - 0.5 * Math.cos(2 * Math.PI * ((t / 1600) - (phase + i) * 0.09375));
      var hh = 30 * h * (1 - 0.45 * k), y = 32 - hh / 2;
      x.globalAlpha = 1 - 0.25 * k;
      var bx = x0 + i * (BW + GAP);
      x.beginPath();
      if (x.roundRect) x.roundRect(bx, y, BW, hh, 1.6); else x.rect(bx, y, BW, hh);
      x.fill();
    });
    x.globalAlpha = 1;
  }
  function tick() {
    var t = performance.now();
    x.clearRect(0, 0, S, S); x.fillStyle = RED;
    bars(0.5, LEFT, t, 0);
    bars(S - 0.5 - (3 * BW + 2 * GAP), RIGHT, t, 3);
    // glyph (1727 x 707 units) fills the middle, stretched a little in height so it reads at 16 px
    var w = S - 2 * (3 * BW + 2 * GAP) - 3, sx = w / 1727, sy = sx * 1.45;
    x.save(); x.translate((S - w) / 2, 32 - 707 * sy / 2); x.scale(sx, sy); x.fill(glyph); x.restore();
    link.href = c.toDataURL('image/png');
  }
})();
