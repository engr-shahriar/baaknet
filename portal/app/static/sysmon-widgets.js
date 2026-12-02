/* Dashboard: live Server and Docker widgets (data from /api/sysinfo, every 15 s). */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  if (!$('sysWidgets')) return;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c];
    });
  }
  function bytes(n) {
    if (n == null || isNaN(n)) return '-';
    var u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'], i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(n < 10 ? 1 : 0) : n) + ' ' + u[i];
  }
  function uptime(s) {
    if (!s) return '-';
    var d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
    return (d ? d + ' d ' : '') + h + ' h ' + m + ' min';
  }
  function cls(pct, limit) {
    if (pct == null) return 'bg-secondary';
    if (limit && pct >= limit) return 'bg-danger';
    if (limit && pct >= limit - 10) return 'bg-warning';
    return 'bg-success';
  }
  function bar(key, pct, total, limit) {
    $('sys-' + key + '-total').textContent = total;
    var p = $('sys-' + key + '-pct');
    p.textContent = pct == null ? '-' : pct.toFixed(1) + ' %';
    p.className = 'fw-semibold' + (limit && pct >= limit ? ' text-danger' : '');
    var b = $('sys-' + key + '-bar');
    b.style.width = Math.min(100, pct || 0) + '%';
    b.className = 'progress-bar ' + cls(pct, limit);
  }
  function showErr(id, msg) {
    var e = $(id);
    e.textContent = msg || '';
    e.classList.toggle('d-none', !msg);
  }

  function render(d) {
    var h = d.host || {}, lim = d.limits || {};
    showErr('sysErr', d.error ? d.error + '. On the server: docker compose up -d sysmon' :
      (d.stale ? 'The server monitor has not reported for over 2 minutes (container sysmon).' : ''));
    $('sysAt').textContent = d.at ? 'updated ' + new Date(d.at * 1000).toLocaleTimeString() : '';
    $('sysHostname').textContent = h.hostname ? '· ' + h.hostname : '';
    $('sysOs').textContent = h.os ? h.os + (h.kernel ? ' (kernel ' + h.kernel + ')' : '') : '-';
    $('sysHost').textContent = h.hostname || '-';
    $('sysIps').innerHTML = (h.ips || []).map(function (x) {
      return esc(x.ip) + ' <span class="text-secondary">' + esc(x.iface) + '</span>';
    }).join('<br>') || '-';
    $('sysPub').textContent = h.public_ip || 'unknown (no internet access?)';
    $('sysUp').textContent = uptime(h.uptime);
    var c = h.cpu || {}, m = h.memory || {}, k = h.disk || {};
    bar('cpu', c.pct, c.count ? c.count + ' cores' + (c.model ? ', ' + c.model : '') : '', lim.cpu);
    bar('mem', m.pct, m.total ? bytes(m.used) + ' of ' + bytes(m.total) : '', lim.mem);
    bar('disk', k.pct, k.total ? bytes(k.used) + ' of ' + bytes(k.total) + ', ' + bytes(k.free) + ' free' : '', lim.disk);
    var parts = [];
    [['cpu', 'CPU'], ['mem', 'memory'], ['disk', 'storage']].forEach(function (x) {
      if (lim[x[0]]) parts.push(x[1] + ' ' + lim[x[0]] + '%');
    });
    $('sysLimits').innerHTML = '<i class="bi bi-bell"></i> Alert at ' + (parts.join(', ') || 'off') +
      (c.avg1m != null ? ' · CPU 1-minute average ' + c.avg1m + '%' : '');

    var dk = d.docker || {};
    $('dkCpus').textContent = c.count || '?';
    showErr('dkErr', d.error ? '' : dk.error);
    $('dkVer').textContent = dk.version ? '· ' + dk.version + ' (API ' + dk.api + ')' : '';
    $('dkRun').textContent = (dk.running == null ? '…' : dk.running) + ' running';
    $('dkStop').textContent = (dk.stopped == null ? '…' : dk.stopped) + ' stopped';
    var rows = (dk.containers || []).map(function (x) {
      var run = x.state === 'running';
      var st = '<span class="badge ' + (run ? 'text-bg-success' : (x.state === 'restarting' ? 'text-bg-warning' : 'text-bg-secondary')) +
        '">' + esc(x.state) + '</span> <span class="text-secondary">' + esc(x.status) + '</span>';
      var mem = run && x.mem != null ? bytes(x.mem) + (x.mem_limit && m.total && x.mem_limit < m.total ?
        ' <span class="text-secondary">/ ' + bytes(x.mem_limit) + '</span>' : '') +
        (m.total ? '<div class="text-secondary">' + (100 * x.mem / m.total).toFixed(1) + '% of RAM</div>' : '') : '-';
      var cpu = run && x.cpu_pct != null ? (x.cpu_pct / (c.count || 1)).toFixed(1) + '%' : (run ? '…' : '-');
      return '<tr><td><div class="fw-semibold">' + esc(x.name) + '</div><div class="text-secondary">' + esc(x.image) + '</div></td>' +
        '<td>' + st + '</td><td class="text-end">' + cpu + '</td><td class="text-end">' + mem + '</td>' +
        '<td class="text-end">' + bytes(x.disk) + '<div class="text-secondary">image ' + bytes(x.image_size) + '</div></td></tr>';
    });
    $('dkRows').innerHTML = rows.join('') ||
      '<tr><td colspan="5" class="text-secondary p-3">' + (dk.error || d.error ? 'No data.' : 'No containers.') + '</td></tr>';
  }

  function load() {
    fetch('/api/sysinfo', {credentials: 'same-origin', headers: {'Accept': 'application/json'}})
      .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
      .then(render)
      .catch(function (e) { showErr('sysErr', 'Could not load server information: ' + e.message); });
  }
  load();
  setInterval(function () { if (!document.hidden) load(); }, 15000);
  document.addEventListener('visibilitychange', function () { if (!document.hidden) load(); });
})();
