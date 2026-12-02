// Copy buttons
document.querySelectorAll('[data-copy]').forEach(btn => btn.addEventListener('click', () => {
  const el = document.querySelector(btn.dataset.copy);
  navigator.clipboard.writeText(el.value || el.textContent).then(() => { btn.innerHTML = '<i class="bi bi-check2"></i> Copied'; });
}));
// Table -> chain dependent select on the rule form
(function () {
  const t = document.getElementById('tableSel'), c = document.getElementById('chainSel');
  if (!t || !c || !window.TABLE_CHAINS) return;
  function fill() {
    const cur = c.value || c.dataset.current;
    c.innerHTML = '';
    (window.TABLE_CHAINS[t.value] || []).forEach(ch => {
      const o = document.createElement('option'); o.textContent = ch; if (ch === cur) o.selected = true; c.appendChild(o);
    });
  }
  t.addEventListener('change', fill); fill();
})();
// Host page: select all / filter for the apply checklist
document.querySelectorAll('[data-check-all]').forEach(a => a.addEventListener('click', e => {
  e.preventDefault();
  const boxes = document.querySelectorAll(a.dataset.checkAll + ' input[type=checkbox]:not(:disabled)');
  const all = [...boxes].every(b => b.checked); boxes.forEach(b => { if (b.closest('.apply-item').style.display !== 'none') b.checked = !all; });
}));
document.querySelectorAll('[data-filter]').forEach(inp => inp.addEventListener('input', () => {
  const q = inp.value.toLowerCase();
  document.querySelectorAll(inp.dataset.filter + ' .apply-item').forEach(el => { el.style.display = el.dataset.name.includes(q) ? '' : 'none'; });
}));
// Who-picker (roles / user groups / domains / users, or Custom)
document.querySelectorAll('.subject-picker').forEach(sp => {
  const sel = sp.querySelector('.sp-select'), box = sp.querySelector('.sp-custom'), val = box.querySelector('input');
  const sync = () => { const c = sel.value === 'custom'; box.classList.toggle('d-none', !c); val.required = c; if (c) val.focus(); };
  sel.addEventListener('change', sync); sync();
});
// "Add" next to a picker that appends kind:value to a textarea (role approvers)
document.querySelectorAll('[data-sp-append]').forEach(btn => btn.addEventListener('click', () => {
  const sp = btn.closest('.sp-row').querySelector('.subject-picker'), sel = sp.querySelector('.sp-select');
  const ta = document.querySelector(btn.dataset.spAppend);
  let line = sel.value;
  if (line === 'custom') {
    const k = sp.querySelector('.sp-custom select').value, v = sp.querySelector('.sp-custom input').value.trim();
    line = v ? k + ':' + v : '';
  }
  if (!line) return;
  const lines = ta.value.split('\n').map(s => s.trim()).filter(Boolean);
  if (!lines.includes(line)) lines.push(line);
  ta.value = lines.join('\n'); sel.value = ''; sel.dispatchEvent(new Event('change'));
}));

// Sidebar module sections: folded by default when the user has several (the server renders that, with the
// section of the current page open). Sections the user opens stay open until the next login (sessionStorage).
(function () {
  let opened = [];
  try { opened = JSON.parse(sessionStorage.getItem('navOpen') || '[]'); } catch (e) { opened = []; }
  document.querySelectorAll('.sidebar-section').forEach(btn => {
    const id = btn.getAttribute('aria-controls'), box = document.getElementById(id);
    if (!box) return;
    if (opened.includes(id) && !box.classList.contains('show')) { box.classList.add('show'); btn.classList.remove('collapsed'); btn.setAttribute('aria-expanded', 'true'); }
    box.addEventListener('shown.bs.collapse', () => { if (!opened.includes(id)) opened.push(id); save(); });
    box.addEventListener('hidden.bs.collapse', () => { opened = opened.filter(x => x !== id); save(); });
  });
  function save() { try { sessionStorage.setItem('navOpen', JSON.stringify(opened)); } catch (e) { /* private mode */ } }
})();

// Any-text search over a table: <input data-table-filter="#tableId">. Words must all match (row text + data-search).
document.querySelectorAll('[data-table-filter]').forEach(inp => {
  const table = document.querySelector(inp.dataset.tableFilter), count = document.querySelector('[data-filter-count="' + inp.dataset.tableFilter + '"]');
  if (!table) return;
  const rows = [...table.tBodies[0].rows].filter(r => !r.querySelector('td[colspan]'));
  const run = () => {
    const words = inp.value.toLowerCase().split(/\s+/).filter(Boolean); let shown = 0;
    rows.forEach(r => { const t = (r.textContent + ' ' + (r.dataset.search || '')).toLowerCase(); const ok = words.every(w => t.includes(w)); r.style.display = ok ? '' : 'none'; if (ok) shown++; });
    if (count) count.textContent = words.length ? shown + ' / ' + rows.length : rows.length + ' host(s)';
    try { sessionStorage.setItem('filter:' + location.pathname, inp.value); } catch (e) { /* ignore */ }
  };
  try { inp.value = sessionStorage.getItem('filter:' + location.pathname) || ''; } catch (e) { /* ignore */ }
  inp.addEventListener('input', run); run();
});

// Notifications bell: unread count + latest items, refreshed every 30 s; colours by severity (see app.css .sev-*).
(function () {
  const btn = document.getElementById('bellBtn'); if (!btn) return;
  const count = document.getElementById('bellCount'), list = document.getElementById('bellList');
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || document.querySelector('input[name="csrf_token"]')?.value || '';
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const ICON = { critical: 'exclamation-octagon-fill', approval: 'person-check-fill', warning: 'exclamation-triangle-fill', info: 'info-circle-fill', success: 'check-circle-fill' };
  let last = -1;
  async function load() {
    try {
      const r = await fetch('/api/notifications', { credentials: 'same-origin' }); if (!r.ok) return;
      const j = await r.json();
      count.textContent = j.unread > 99 ? '99+' : j.unread; count.classList.toggle('d-none', !j.unread);
      btn.classList.toggle('bell-ring', j.unread > last && last >= 0); last = j.unread;
      list.innerHTML = j.items.length ? j.items.map(n =>
        `<a class="bell-item${n.read ? '' : ' unread'}" href="${esc(n.link || '/notifications')}" data-id="${n.id}">` +
        `<span class="t sev-${esc(n.severity)}"><i class="bi bi-${ICON[n.severity] || 'bell'}"></i> ${esc(n.title)}</span>` +
        `<span class="m">${esc(n.at)} · ${esc(n.severity)}${n.module && n.module !== 'core' ? ' · ' + esc(n.module) : ''}</span></a>`).join('')
        : '<div class="small text-secondary p-3">No notifications.</div>';
    } catch (e) { /* offline */ }
  }
  async function markRead(id) {
    const fd = new FormData(); fd.append('csrf_token', csrf); if (id) fd.append('id', id);
    await fetch('/notifications/read', { method: 'POST', body: fd, credentials: 'same-origin', headers: { Accept: 'application/json' } }).catch(() => {});
  }
  list.addEventListener('click', async e => {
    const a = e.target.closest('.bell-item'); if (!a) return;
    e.preventDefault(); await markRead(a.dataset.id); location.href = a.getAttribute('href');
  });
  document.getElementById('bellReadAll').addEventListener('click', async () => { await markRead(); load(); });
  btn.addEventListener('show.bs.dropdown', load);
  load(); setInterval(load, 30000);
})();
