// 3.61.0: an uploaded animated tab icon (GIF / WebP / APNG). Browsers show only its first picture, so where the browser can
// decode pictures one by one (Chrome, Edge) they are drawn on a canvas and swapped in. Everything else keeps the plain icon.
(function () {
  var link = document.querySelector('link[rel="icon"]');
  if (!link || !window.ImageDecoder || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  fetch(link.href).then(function (r) {
    var type = (r.headers.get('content-type') || '').split(';')[0];
    if (!/^image\/(gif|webp|png)$/.test(type)) return;
    return r.arrayBuffer().then(function (buf) {
      var dec = new ImageDecoder({ data: buf, type: type });
      return dec.tracks.ready.then(function () {
        var n = dec.tracks.selectedTrack.frameCount, i = 0;
        if (n < 2) return;
        var c = document.createElement('canvas'); c.width = c.height = 64;
        var x = c.getContext('2d');
        (function next() {
          dec.decode({ frameIndex: i }).then(function (res) {
            var f = res.image, k = Math.min(64 / f.displayWidth, 64 / f.displayHeight), w = f.displayWidth * k, h = f.displayHeight * k;
            x.clearRect(0, 0, 64, 64); x.drawImage(f, (64 - w) / 2, (64 - h) / 2, w, h);
            var ms = Math.max(100, (f.duration || 100000) / 1000); f.close();
            link.href = c.toDataURL('image/png'); i = (i + 1) % n; setTimeout(next, ms);
          }).catch(function () {});
        })();
      });
    });
  }).catch(function () {});
})();
