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
      return esc(x.cidr || x.ip) + ' <span class="text-secondary">' + esc(x.iface) + '</span>';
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

    renderIfaces(h.interfaces);

    var dk = d.docker || {};
    renderNets(dk.networks, h.interfaces);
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
      var nets = (x.networks || []).map(function (n) {
        return (n.cidr ? '<span class="font-monospace">' + esc(n.cidr) + '</span>' : '<span class="text-secondary">' +
          (n.network === 'host' ? 'server\'s own IPs' : (run ? 'no IP' : 'not running')) + '</span>') +
          ' <span class="text-secondary">' + esc(n.network) + '</span>';
      }).join('<br>') || '<span class="text-secondary">' + esc(x.network_mode || '-') + '</span>';
      if (x.ports && x.ports.length) nets += '<div class="text-secondary">ports ' + x.ports.map(esc).join(', ') + '</div>';
      return '<tr><td><div class="fw-semibold">' + esc(x.name) + '</div><div class="text-secondary">' + esc(x.image) + '</div></td>' +
        '<td>' + st + '</td><td>' + nets + '</td><td class="text-end">' + cpu + '</td><td class="text-end">' + mem + '</td>' +
        '<td class="text-end">' + bytes(x.disk) + '<div class="text-secondary">image ' + bytes(x.image_size) + '</div></td></tr>';
    });
    $('dkRows').innerHTML = rows.join('') ||
      '<tr><td colspan="6" class="text-secondary p-3">' + (dk.error || d.error ? 'No data.' : 'No containers.') + '</td></tr>';
  }

  var KIND = {'physical': 'text-bg-primary', 'docker bridge': 'text-bg-info', 'bridge': 'text-bg-info',
    'container link': 'text-bg-light border', 'loopback': 'text-bg-light border', 'wireless': 'text-bg-primary'};
  var lastIfaces = null;
  function renderIfaces(list) {
    if (list) lastIfaces = list;
    list = lastIfaces || [];
    var showVeth = $('sysVeth').checked, veth = 0;
    var rows = list.filter(function (i) {
      if (i.kind === 'container link') { veth++; return showVeth; }
      return true;
    }).map(function (i) {
      var up = i.state === 'up' || (i.kind === 'loopback' && i.state === 'unknown');
      var ips = (i.ips || []).filter(function (a) { return a.scope !== 'link' || i.kind === 'physical'; })
        .map(function (a) {
          return '<span class="font-monospace">' + esc(a.cidr) + '</span>' + (a.scope !== 'global' ? ' <span class="text-secondary">' + esc(a.scope) + '</span>' : '');
        }).join('<br>') || '<span class="text-secondary">-</span>';
      return '<tr><td><i class="bi bi-circle-fill ' + (up ? 'text-success' : 'text-secondary') + '" style="font-size:.55rem" title="' + esc(i.state) + '"></i> ' +
        '<span class="fw-semibold font-monospace">' + esc(i.name) + '</span> <span class="badge ' + (KIND[i.kind] || 'text-bg-secondary') + '">' + esc(i.kind) + '</span>' +
        (i.master ? '<div class="text-secondary">in bridge ' + esc(i.master) + '</div>' : '') +
        (i.speed ? '<div class="text-secondary">' + (i.speed >= 1000 ? i.speed / 1000 + ' Gbit/s' : i.speed + ' Mbit/s') + ', MTU ' + i.mtu + '</div>' : '') + '</td>' +
        '<td>' + ips + '</td><td class="font-monospace text-secondary">' + esc(i.mac || '') + '</td>' +
        '<td class="text-end text-nowrap">' + bytes(i.rx) + ' / ' + bytes(i.tx) + '</td></tr>';
    });
    $('sysVethN').textContent = veth;
    $('sysIfaces').innerHTML = rows.join('') || '<tr><td colspan="4" class="text-secondary">No data.</td></tr>';
  }
  function renderNets(nets, ifaces) {
    var byName = {};
    (ifaces || []).forEach(function (i) { byName[i.name] = i; });
    $('dkNets').innerHTML = (nets || []).map(function (n) {
      var br = n.bridge && byName[n.bridge];
      return '<tr><td><span class="fw-semibold">' + esc(n.name) + '</span>' + (n.internal ? ' <span class="badge text-bg-secondary">internal</span>' : '') +
        (n.project ? '<div class="text-secondary">project ' + esc(n.project) + '</div>' : '') + '</td>' +
        '<td>' + esc(n.driver) + '</td><td class="font-monospace">' + (n.subnets.map(esc).join('<br>') || '<span class="text-secondary">-</span>') + '</td>' +
        '<td class="font-monospace">' + (n.gateways.map(esc).join('<br>') || '<span class="text-secondary">-</span>') + '</td>' +
        '<td class="font-monospace">' + (n.bridge ? esc(n.bridge) + (br && br.state !== 'up' ? ' <span class="text-secondary">(' + esc(br.state) + ')</span>' : '') : '<span class="text-secondary">' + (n.driver === 'host' ? 'server\'s own' : '-') + '</span>') + '</td>' +
        '<td class="text-end">' + n.containers + '</td></tr>';
    }).join('') || '<tr><td colspan="6" class="text-secondary">No data.</td></tr>';
  }
  $('sysVeth').addEventListener('change', function () {
    try { localStorage.setItem('sysVeth', this.checked ? '1' : ''); } catch (e) { /* ignore */ }
    renderIfaces();
  });
  try { $('sysVeth').checked = localStorage.getItem('sysVeth') === '1'; } catch (e) { /* ignore */ }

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
