// Animated favicon: বাক with pulsing audio-wave bars on both sides (like the login logo), as big as the icon allows.
// The bars cycle through colours. Drawn on a canvas, the tab icon is swapped ~8 times a second.
// Static (multi-colour) favicon.svg when the user prefers reduced motion.
(function () {
  if (!window.matchMedia || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  var S = 64, RED = '#e5262f';
  var c = document.createElement('canvas'); c.width = c.height = S;
  var x = c.getContext('2d'); if (!x || !window.Path2D) return;
  // bar heights as on the login logo (38/72/100/66/34 %), mirrored on the right; full icon height
  var LEFT = [0.38, 0.72, 1.0], RIGHT = [1.0, 0.66, 0.34], BW = 3, GAP = 1.2, SPAN = 3 * BW + 2 * GAP;
  var glyph = null, link = null;
  fetch('/static/favicon.svg?v=5').then(function (r) { return r.text(); }).then(function (svg) {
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
      var hh = 62 * h * (1 - 0.45 * k), y = 32 - hh / 2;
      // colours run through the rainbow (one turn in 6 s), each bar a step further
      x.fillStyle = 'hsl(' + Math.round((t / 6000 * 360 + (phase + i) * 60) % 360) + ',90%,55%)';
      x.globalAlpha = 1 - 0.2 * k;
      var bx = x0 + i * (BW + GAP);
      x.beginPath();
      if (x.roundRect) x.roundRect(bx, y, BW, hh, 1.5); else x.rect(bx, y, BW, hh);
      x.fill();
    });
    x.globalAlpha = 1;
  }
  function tick() {
    var t = performance.now();
    x.clearRect(0, 0, S, S);
    bars(0.5, LEFT, t, 0);
    bars(S - 0.5 - SPAN, RIGHT, t, 3);
    // 3.26.0: the vector বাক glyph of the logo (x 14..1471, y 14..922 units) fills the middle,
    // stretched in height so it reads at 16 px
    var w = S - 2 * SPAN - 2, sx = w / 1457, sy = sx * 1.8;
    x.fillStyle = RED;
    x.save(); x.translate((S - w) / 2 - 14.4 * sx, 32 - 468 * sy); x.scale(sx, sy); x.fill(glyph, 'evenodd'); x.restore();
    link.href = c.toDataURL('image/png');
  }
})();
