// Column chooser (3.17.0): <table data-columns="<key>">. Each user can hide columns and change their order; the
// settings are saved on the server for that user (POST /account/columns, users.prefs_json "cols") and handed back
// in base.html (#baakCols). A header cell's data-col names the column (else its text); header cells with no text
// (tick boxes, buttons) stay where they are. Runs before the search, sort and bulk code below, which then see the
// columns in the user's order. Every header cell gets data-col, so the sort and the filters remember columns by name.
(function () {
  let prefs = {};
  try { prefs = JSON.parse((document.getElementById('baakCols') || {}).textContent || '{}') || {}; } catch (e) { prefs = {}; }
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || '';
  const esc = s => String(s).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  let modal = null;
  document.querySelectorAll('table[data-columns]').forEach(table => {
    const tkey = table.dataset.columns, head = table.tHead && table.tHead.rows[0];
    if (!head) return;
    const ths = [...head.cells], n = ths.length, seen = {};
    const cols = ths.map((th, i) => {
      const label = th.innerText.trim() || th.title || '';
      let k = th.dataset.col || label.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || (label ? 'c' + i : '');
      if (k && seen[k]) k += '-' + i;
      if (k) { seen[k] = 1; th.dataset.col = k; }
      return {i, key: k, label: label || k, fixed: !th.innerText.trim() && !th.dataset.col};
    });
    const movable = cols.filter(c => !c.fixed), slots = movable.map(c => c.i);
    if (movable.length < 2) return;
    const byKey = Object.fromEntries(movable.map(c => [c.key, c]));
    function current() {
      const p = prefs[tkey] || {}, order = [...new Set((p.order || []).filter(k => byKey[k]))];
      movable.forEach(c => { if (!order.includes(c.key)) order.push(c.key); });   // columns added by a later version go last
      let hidden = (p.hidden || []).filter(k => byKey[k]);
      if (hidden.length >= movable.length) hidden = hidden.slice(1);
      return {order, hidden};
    }
    // put the cells of every full row in the wanted order (rows like "No hosts yet." with colspan are left alone)
    function apply() {
      const {order, hidden} = current();
      [...table.rows].filter(r => r.cells.length === n).forEach(r => {
        const cells = [...r.cells], at = {};
        cells.forEach(c => { if (c.dataset.colKey) at[c.dataset.colKey] = c; });
        if (order.some(k => !at[k])) return;
        const out = cells.slice();
        order.forEach((k, j) => { out[slots[j]] = at[k]; });
        out.forEach(c => { r.appendChild(c); c.classList.toggle('col-off', hidden.includes(c.dataset.colKey || '\u0000')); });
      });
    }
    // tag cells with their column once (the key travels with the cell when it moves)
    [...table.rows].filter(r => r.cells.length === n).forEach(r => [...r.cells].forEach((c, i) => { if (cols[i].key && !cols[i].fixed) c.dataset.colKey = cols[i].key; }));
    apply();
    // the "Columns" button: in the page's Filter by bar when there is one, else just above the table
    const btn = document.createElement('button');
    btn.type = 'button'; btn.className = 'btn btn-sm btn-outline-secondary col-btn';
    btn.title = 'Choose which columns to show and their order (saved for you)';
    btn.innerHTML = '<i class="bi bi-layout-three-columns"></i> Columns';
    const facets = table.id && document.querySelector('[data-facets="#' + table.id + '"]');
    if (facets) { btn.classList.add('ms-auto', 'order-last'); facets.appendChild(btn); }
    else {
      const bar = document.createElement('div'); bar.className = 'd-flex justify-content-end mb-1 frame-hide';
      bar.appendChild(btn);
      const anchor = table.closest('.card') && table.closest('.card').querySelectorAll('table').length === 1 ? table.closest('.card')
        : (table.closest('.table-responsive') || table);
      anchor.parentNode.insertBefore(bar, anchor);
    }
    btn.addEventListener('click', () => open());
    function open() {
      if (!modal) {
        const el = document.createElement('div'); el.className = 'modal fade'; el.tabIndex = -1;
        el.innerHTML = '<div class="modal-dialog modal-dialog-scrollable modal-sm"><div class="modal-content">' +
          '<div class="modal-header py-2"><h5 class="modal-title h6"><i class="bi bi-layout-three-columns"></i> Columns</h5><button type="button" class="btn-close" data-bs-dismiss="modal"></button></div>' +
          '<div class="modal-body"><div class="small text-secondary mb-2">Untick to hide a column. Drag, or use the arrows, to change the order. Saved for your user.</div><ul class="list-group col-list"></ul></div>' +
          '<div class="modal-footer py-2"><button type="button" class="btn btn-sm btn-link me-auto col-reset">Default</button>' +
          '<button type="button" class="btn btn-sm btn-outline-secondary" data-bs-dismiss="modal">Cancel</button><button type="button" class="btn btn-sm btn-baak col-save">Save</button></div></div></div>';
        document.body.appendChild(el);
        modal = {el, bs: new bootstrap.Modal(el), list: el.querySelector('.col-list')};
        let drag = null;
        modal.list.addEventListener('click', e => {
          const li = e.target.closest('li'); if (!li) return;
          if (e.target.closest('.col-up') && li.previousElementSibling) modal.list.insertBefore(li, li.previousElementSibling);
          if (e.target.closest('.col-down') && li.nextElementSibling) modal.list.insertBefore(li.nextElementSibling, li);
        });
        modal.list.addEventListener('dragstart', e => { drag = e.target.closest('li'); });
        modal.list.addEventListener('dragover', e => {
          e.preventDefault(); const li = e.target.closest('li'); if (!drag || !li || li === drag) return;
          const r = li.getBoundingClientRect(); modal.list.insertBefore(drag, e.clientY > r.top + r.height / 2 ? li.nextSibling : li);
        });
      }
      const {order, hidden} = current();
      modal.list.innerHTML = order.map(k => '<li class="list-group-item d-flex align-items-center gap-2 py-1" draggable="true" data-k="' + esc(k) + '">' +
        '<i class="bi bi-grip-vertical text-secondary" style="cursor:grab"></i><label class="d-flex gap-2 align-items-center flex-grow-1 mb-0"><input type="checkbox" class="form-check-input mt-0"' +
        (hidden.includes(k) ? '' : ' checked') + '><span>' + esc(byKey[k].label) + '</span></label>' +
        '<button type="button" class="btn btn-sm btn-link p-0 col-up" title="Move up"><i class="bi bi-arrow-up"></i></button>' +
        '<button type="button" class="btn btn-sm btn-link p-0 col-down" title="Move down"><i class="bi bi-arrow-down"></i></button></li>').join('');
      modal.el.querySelector('.col-save').onclick = () => {
        const lis = [...modal.list.children], o = lis.map(li => li.dataset.k);
        let h = lis.filter(li => !li.querySelector('input').checked).map(li => li.dataset.k);
        if (h.length >= o.length) h = h.slice(1);     // at least one column stays
        save({order: o.join(','), hidden: h.join(',')}, {order: o, hidden: h});
      };
      modal.el.querySelector('.col-reset').onclick = () => save({reset: '1'}, null);
      modal.bs.show();
    }
    function save(fields, val) {
      if (val) prefs[tkey] = val; else delete prefs[tkey];
      apply(); modal.bs.hide();
      table.dispatchEvent(new Event('columns', {bubbles: true}));
      const fd = new FormData(); fd.append('csrf_token', csrf); fd.append('table', tkey);
      Object.entries(fields).forEach(([k, v]) => fd.append(k, v));
      fetch('/account/columns', {method: 'POST', body: fd, credentials: 'same-origin'}).then(r => { if (!r.ok) throw new Error(r.status); })
        .catch(() => { btn.classList.add('btn-outline-danger'); btn.title = 'Could not save the column settings; reload the page and try again.'; });
    }
  });
})();

// Copy buttons
document.querySelectorAll('[data-copy]').forEach(btn => btn.addEventListener('click', () => {
  const el = document.querySelector(btn.dataset.copy);
  navigator.clipboard.writeText(el.value || el.textContent).then(() => { btn.innerHTML = '<i class="bi bi-check2"></i> Copied'; });
}));
// Table -> chain dependent select on the rule form (3.40.0: in every rule block of the form)
function ruleChainFill(block) {
  const t = block.querySelector('.rule-table'), c = block.querySelector('.rule-chain');
  if (!t || !c || !window.TABLE_CHAINS) return;
  const fill = () => {
    const cur = c.value || c.dataset.current;
    c.innerHTML = '';
    (window.TABLE_CHAINS[t.value] || []).forEach(ch => {
      const o = document.createElement('option'); o.textContent = ch; if (ch === cur) o.selected = true; c.appendChild(o);
    });
  };
  t.addEventListener('change', fill); fill();
}
// 3.40.0: several rules in one go. "+ Another rule" clones the first block of #ruleForm with the field names
// suffixed __2, __3 ... (reference, date, table, chain, protocol and action copied from the last block, the
// addresses and ports empty); the server saves them all or none (modules/ruddho/routes.rule_save).
(function () {
  const form = document.getElementById('ruleForm');
  if (!form) return;
  const first = form.querySelector('.rule-block');
  if (!first) return;
  ruleChainFill(first);
  const extra = document.getElementById('ruleExtra'), add = document.getElementById('ruleAnother'),
    submit = document.getElementById('ruleSubmit');
  if (!add) return;
  const KEEP = ['table_name', 'chain', 'protocol', 'target', 'rule_date', 'reference'];
  let next = 2;
  const blocks = () => [...form.querySelectorAll('.rule-block')];
  const renumber = () => {
    const all = blocks();
    all.forEach((b, i) => {
      b.querySelector('.rule-no').textContent = 'Rule ' + (i + 1);
      b.querySelector('.rule-block-head').classList.toggle('d-none', all.length < 2);
      b.querySelector('.rule-remove').classList.toggle('d-none', i === 0);
    });
    submit.textContent = all.length > 1 ? 'Submit ' + all.length + ' rules' : 'Submit rule';
  };
  const base = el => el.name.replace(/__\d+$/, '');
  const newBlock = (values) => {
    const last = blocks().pop(), n = next++;
    const b = first.cloneNode(true);
    b.dataset.n = n;
    b.removeAttribute('id');
    b.querySelectorAll('[id]').forEach(el => el.removeAttribute('id'));
    b.querySelectorAll('datalist').forEach(el => el.remove());
    b.classList.add('border-top', 'pt-2', 'mt-2');
    b.querySelectorAll('[name]').forEach(el => {
      const k = base(el);
      el.name = k + '__' + n;
      const prev = last.querySelector('[name="' + (last === first ? k : k + '__' + last.dataset.n) + '"]');
      if (values) el.value = values[k] != null ? values[k] : el.value;
      else if (KEEP.includes(k) && prev) el.value = prev.value;
      else if (el.tagName === 'INPUT') el.value = '';
      if (k === 'chain') el.dataset.current = values ? (values.chain || 'INPUT') : (prev ? prev.value : 'INPUT');
    });
    b.querySelector('.rule-remove').addEventListener('click', () => { b.remove(); renumber(); });
    extra.appendChild(b);
    ruleChainFill(b);
    renumber();
    return b;
  };
  add.addEventListener('click', () => { const b = newBlock(); const f = b.querySelector('input[name^="src"]'); if (f) f.focus(); });
  // after a failed submit the server sends the rules back (window.RULE_DRAFT): put them in the form again
  if (Array.isArray(window.RULE_DRAFT) && window.RULE_DRAFT.length) {
    const d = window.RULE_DRAFT;
    first.querySelectorAll('[name]').forEach(el => {
      const k = base(el); if (d[0][k] != null) el.value = d[0][k];
      if (k === 'chain') el.dataset.current = d[0].chain || 'INPUT';
    });
    first.querySelector('.rule-table').dispatchEvent(new Event('change'));
    d.slice(1).forEach(v => newBlock(v));
  }
  renumber();
})();
// Host page: select all / filter for the apply checklist
document.querySelectorAll('[data-check-all]').forEach(a => a.addEventListener('click', e => {
  e.preventDefault();
  const boxes = document.querySelectorAll(a.dataset.checkAll + ' input[type=checkbox]:not(:disabled)');
  const shown = [...boxes].filter(b => !b.closest('.apply-item').classList.contains('filtered-out'));
  const all = shown.every(b => b.checked); shown.forEach(b => { b.checked = !all; b.dispatchEvent(new Event('change', { bubbles: true })); });
}));
// 3.15.0: the rows are .d-flex (display:flex !important), so hide with an !important style, not style.display
document.querySelectorAll('[data-filter]').forEach(inp => inp.addEventListener('input', () => {
  const words = inp.value.toLowerCase().split(/\s+/).filter(Boolean);
  document.querySelectorAll(inp.dataset.filter + ' .apply-item').forEach(el => {
    const hit = words.every(w => (el.dataset.name + ' ' + el.textContent.toLowerCase()).includes(w));
    el.classList.toggle('filtered-out', !hit);
    if (hit) el.style.removeProperty('display'); else el.style.setProperty('display', 'none', 'important');
  });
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

// Sidebar module sections (3.36.0): every page opens only the section of the current page (the server renders
// that); sections opened by hand on the previous page fold again when the user moves to another page.
// A user with a single module keeps it open (server side).
try { sessionStorage.removeItem('navOpen'); } catch (e) { /* private mode / older versions' key */ }

// Table search (3.16.0): <input data-table-filter="#tableId">.
//  - several values: separate them with a comma, e.g. "web-01, web-02, 10.5.0." shows rows matching ANY of them;
//    words inside one value must all match ("dhaka online"). Row text + its data-search attribute are searched.
//  - per-column filters: a header cell <th data-facet> gets a drop-down with the column's values (from each
//    cell's data-facet, "|" between several values, else the cell text) to tick one or more; a row must match one
//    ticked value in every column that has ticks. The drop-downs go into [data-facets="#tableId"].
// Search text and ticks are kept per page for the browser tab (sessionStorage).
document.querySelectorAll('[data-table-filter]').forEach(inp => {
  const sel = inp.dataset.tableFilter, table = document.querySelector(sel);
  const count = document.querySelector('[data-filter-count="' + sel + '"]');
  if (!table) return;
  const rows = [...table.tBodies[0].rows].filter(r => !r.querySelector('td[colspan]'));
  const key = 'filter:' + location.pathname, fkey = 'facets:' + location.pathname;
  const ths = [...table.tHead.rows[0].cells];
  const esc = s => String(s).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const cellVals = (r, i) => {
    const td = r.cells[i]; if (!td) return [];
    const raw = td.dataset.facet != null ? td.dataset.facet.split('|') : [td.innerText];
    return raw.map(v => v.trim()).filter(Boolean);
  };
  let picked = {};
  try { picked = JSON.parse(sessionStorage.getItem(fkey) || '{}') || {}; } catch (e) { picked = {}; }
  const box = document.querySelector('[data-facets="' + sel + '"]');
  const facets = ths.map((th, i) => th.hasAttribute('data-facet') ? i : -1).filter(i => i >= 0);
  const pk = i => ths[i].dataset.col || String(i);   // 3.17.0: ticks are kept by column name (columns can move)
  if (box) facets.forEach(i => {
    const name = ths[i].innerText.trim(), counts = {};
    rows.forEach(r => { const vs = cellVals(r, i); (vs.length ? vs : ['(none)']).forEach(v => { counts[v] = (counts[v] || 0) + 1; }); });
    const vals = Object.keys(counts).sort((x, y) => x.localeCompare(y, undefined, {numeric: true}));
    if (!vals.length) return;
    picked[pk(i)] = (picked[pk(i)] || []).filter(v => counts[v]);
    const dd = document.createElement('div'); dd.className = 'dropdown';
    dd.innerHTML = '<button class="btn btn-sm btn-outline-secondary dropdown-toggle" type="button" data-bs-toggle="dropdown" data-bs-auto-close="outside">' +
      esc(name) + ' <span class="badge text-bg-primary d-none"></span></button>' +
      '<div class="dropdown-menu p-2 small" style="max-height:50vh;overflow:auto;min-width:14em">' +
      (vals.length > 8 ? '<input class="form-control form-control-sm mb-2 facet-find" placeholder="find…">' : '') +
      vals.map(v => '<label class="d-flex gap-2 align-items-center py-1 facet-opt" data-v="' + esc(v.toLowerCase()) + '"><input type="checkbox" class="form-check-input mt-0" value="' + esc(v) + '"' +
        (picked[pk(i)].includes(v) ? ' checked' : '') + '><span class="flex-grow-1">' + esc(v) + '</span><span class="text-secondary">' + counts[v] + '</span></label>').join('') +
      '<button type="button" class="btn btn-link btn-sm p-0 mt-1 facet-clear">clear</button></div>';
    const badge = dd.querySelector('.badge');
    const sync = () => { badge.textContent = picked[pk(i)].length; badge.classList.toggle('d-none', !picked[pk(i)].length);
      dd.querySelector('button').classList.toggle('btn-outline-primary', !!picked[pk(i)].length); };
    dd.addEventListener('change', e => { if (!e.target.matches('input[type=checkbox]')) return;
      picked[pk(i)] = [...dd.querySelectorAll('input[type=checkbox]:checked')].map(c => c.value); sync(); run(); });
    dd.querySelector('.facet-clear').addEventListener('click', () => { dd.querySelectorAll('input[type=checkbox]').forEach(c => { c.checked = false; }); picked[pk(i)] = []; sync(); run(); });
    const find = dd.querySelector('.facet-find');
    if (find) find.addEventListener('input', () => { const q = find.value.toLowerCase(); dd.querySelectorAll('.facet-opt').forEach(o => { o.classList.toggle('d-none', !o.dataset.v.includes(q)); }); });
    sync(); box.appendChild(dd);
  });
  function run() {
    const alts = inp.value.toLowerCase().split(',').map(a => a.split(/\s+/).filter(Boolean)).filter(a => a.length);
    let shown = 0;
    rows.forEach(r => {
      const t = (r.textContent + ' ' + (r.dataset.search || '')).toLowerCase();
      let ok = !alts.length || alts.some(words => words.every(w => t.includes(w)));
      if (ok) ok = facets.every(i => { const p = picked[pk(i)] || []; if (!p.length) return true;
        const vs = cellVals(r, i); return (vs.length ? vs : ['(none)']).some(v => p.includes(v)); });
      r.style.display = ok ? '' : 'none'; if (ok) shown++;
    });
    const active = alts.length || facets.some(i => (picked[pk(i)] || []).length);
    if (count) count.textContent = active ? shown + ' / ' + rows.length : rows.length + ' ' + (inp.dataset.unit || 'host(s)');
    try { sessionStorage.setItem(key, inp.value); sessionStorage.setItem(fkey, JSON.stringify(picked)); } catch (e) { /* ignore */ }
    table.dispatchEvent(new Event('change', {bubbles: true}));   // bulk-select header box follows the shown rows
  }
  try { inp.value = sessionStorage.getItem(key) || ''; } catch (e) { /* ignore */ }
  inp.addEventListener('input', run); run();
});

// Notifications bell: unread count + latest items, refreshed every 30 s; colours by severity (see app.css .sev-*).
(function () {
  const btn = document.getElementById('bellBtn'); if (!btn) return;
  // 3.25.3: phones - the menu is fixed to the screen edges (app.css), just under the navbar
  document.getElementById('bellBox')?.addEventListener('show.bs.dropdown', () => {
    const nav = btn.closest('nav') || btn;
    document.documentElement.style.setProperty('--bell-top', Math.round(nav.getBoundingClientRect().bottom + 4) + 'px');
  });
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

// ---- Baak SHOILI apps. The Android app (3.4.0) and the Windows app (3.46.0, APP.desktop) show this portal in a
// WebView and add window.BaakSALApp. Both register for push notifications and get the app menu button below.
// Android only: a WebView cannot save files made in the page or answers to POST forms, so those (export / download
// forms, SFTP files) are fetched here and handed to the app in pieces; the app saves them in the phone's Downloads
// folder. The Windows app (Edge WebView2) downloads by itself, like a browser.
(function () {
  const APP = window.BaakSALApp;
  if (!APP) return;
  document.documentElement.classList.add('in-app');
  if (APP.desktop) document.documentElement.classList.add('in-desktop-app');
  // push notifications (3.6.0): register this phone / PC once per signed-in user; the app then checks in the background
  const me = document.querySelector('meta[name="baak-user"]'), csrf = document.querySelector('meta[name="csrf-token"]');
  if (APP.pushRegister && APP.pushRegistered && me && me.content && csrf && !APP.pushRegistered(me.content)) {
    const fd = new FormData();
    fd.append('csrf_token', csrf.content);
    fd.append('name', APP.deviceName ? APP.deviceName() : 'Android phone');
    fd.append('device', APP.deviceId ? APP.deviceId() : '');
    fetch('/api/app/device', { method: 'POST', body: fd, credentials: 'same-origin' })
      .then(r => (r.ok ? r.json() : null)).then(j => { if (j && j.token) APP.pushRegister(j.token, j.device, j.user, String(j.last)); }).catch(() => {});
  }
  // the app's own menu (reload, change server, ...) next to the bell
  const right = document.querySelector('.nb-right');
  if (right && APP.menu) {
    const b = document.createElement('button');
    b.type = 'button'; b.className = 'btn btn-sm btn-outline-light'; b.title = 'App menu';
    b.innerHTML = APP.desktop ? '<i class="bi bi-window"></i>' : '<i class="bi bi-phone"></i>';
    b.addEventListener('click', () => APP.menu());
    right.appendChild(b);
  }
  if (!APP.downloadBegin) return;  // the rest is for the Android app only
  const CHUNK = 393216;  // 384 KB per piece (base64 over the bridge)
  const nameFrom = (resp, url) => {
    const cd = resp.headers.get('Content-Disposition') || '';
    const m = /filename\*=UTF-8''([^;]+)/i.exec(cd) || /filename="?([^";]+)"?/i.exec(cd);
    if (m) { try { return decodeURIComponent(m[1]); } catch (e) { return m[1]; } }
    return decodeURIComponent((url.split('?')[0].split('/').pop()) || 'download');
  };
  const b64 = blob => new Promise((ok, bad) => {
    const r = new FileReader(); r.onload = () => ok(String(r.result).split(',', 2)[1] || ''); r.onerror = () => bad(r.error); r.readAsDataURL(blob);
  });
  async function save(blob, name) {
    const id = APP.downloadBegin(name, blob.type || 'application/octet-stream', blob.size);
    if (!id) return;
    try {
      for (let i = 0; i < blob.size; i += CHUNK) APP.downloadChunk(id, await b64(blob.slice(i, i + CHUNK)));
      APP.downloadEnd(id);
    } catch (e) { APP.downloadFail(id, String(e)); }
  }
  window.baakAppSave = save;
  // returns false when the answer is a web page (e.g. an error message), so the caller can show it normally
  async function fetchSave(url, init) {
    if (APP.toast) APP.toast('Downloading…');
    const resp = await fetch(url, Object.assign({ credentials: 'same-origin' }, init));
    const ct = resp.headers.get('Content-Type') || '';
    if (!resp.headers.get('Content-Disposition') && /text\/html/i.test(ct)) return false;
    if (!resp.ok) { if (APP.toast) APP.toast(`Download failed: HTTP ${resp.status}`); return true; }
    await save(await resp.blob(), nameFrom(resp, resp.url || url));
    return true;
  }
  window.baakAppDownload = url => fetchSave(url).then(ok => { if (!ok) location.href = url; })
    .catch(e => APP.toast && APP.toast(`Download failed: ${e.message}`));
  // files made in the page (SFTP download). Plain download links (GET) are saved by the app itself.
  document.addEventListener('click', e => {
    const a = e.target.closest && e.target.closest('a[href]');
    if (!a || e.defaultPrevented || !/^(blob|data):/i.test(a.getAttribute('href') || '')) return;
    e.preventDefault();
    fetch(a.href).then(r => r.blob()).then(b => save(b, a.getAttribute('download') || 'download'));
  }, true);
  document.addEventListener('submit', e => {
    const f = e.target;
    if (e.defaultPrevented || f.dataset.appPlain || (f.method || '').toLowerCase() !== 'post') return;
    let u; try { u = new URL(f.action, location.href); } catch (err) { return; }
    if (u.origin !== location.origin || !/\/(export|download)$/.test(u.pathname)) return;
    e.preventDefault();
    fetchSave(u.href, { method: 'POST', body: new FormData(f) })
      .then(ok => { if (!ok) { f.dataset.appPlain = '1'; f.submit(); } })
      .catch(err => APP.toast && APP.toast(`Download failed: ${err.message}`));
  });
})();

// Sortable tables (3.11.0): <table data-sortable id="...">. Click a header to sort, again to reverse.
// A cell's data-sort wins over its text; IPv4 addresses and numbers sort by value. <th data-nosort> is fixed.
// The last sort of each table is kept in this browser (localStorage, key sort:<table id>).
(function () {
  const ipv4 = s => /^\d{1,3}(\.\d{1,3}){3}$/.test(s) ? s.split('.').reduce((a, o) => a * 256 + +o, 0) : null;
  const key = td => (td ? (td.dataset.sort != null ? td.dataset.sort : td.innerText) : '').trim();
  function cmp(a, b) {
    const ia = ipv4(a), ib = ipv4(b);
    if (ia != null && ib != null) return ia - ib;
    if (a === '' && b !== '') return 1;     // empty cells last
    if (b === '' && a !== '') return -1;
    return a.localeCompare(b, undefined, {numeric: true, sensitivity: 'base'});
  }
  document.querySelectorAll('table[data-sortable]').forEach(table => {
    const ths = [...table.tHead.rows[0].cells], body = table.tBodies[0];
    const store = 'sort:' + (table.id || table.dataset.columns || location.pathname);
    const colName = i => ths[i].dataset.col || String(i);   // 3.17.0: by name, so a moved column keeps its sort
    function sortBy(col, dir, save) {
      const rows = [...body.rows];
      if (rows.length < 2 || rows.some(r => r.cells.length < ths.length)) return;   // "No hosts yet." row
      rows.sort((x, y) => dir * cmp(key(x.cells[col]), key(y.cells[col])));
      rows.forEach(r => body.appendChild(r));
      ths.forEach((th, i) => {
        th.setAttribute('aria-sort', i === col ? (dir > 0 ? 'ascending' : 'descending') : 'none');
        const ic = th.querySelector('.sort-ic'); if (ic) ic.className = 'sort-ic bi ' + (i === col ? (dir > 0 ? 'bi-caret-up-fill' : 'bi-caret-down-fill') : 'bi-chevron-expand opacity-25');
      });
      if (save) { try { localStorage.setItem(store, colName(col) + ':' + dir); } catch (e) { /* ignore */ } }
    }
    ths.forEach((th, i) => {
      if (!th.innerText.trim()) th.setAttribute('data-nosort', '');   // tick box / buttons column
      if (th.hasAttribute('data-nosort')) return;
      th.style.cursor = 'pointer'; th.style.whiteSpace = 'nowrap'; th.title = th.title || 'Sort';
      th.insertAdjacentHTML('beforeend', ' <i class="sort-ic bi bi-chevron-expand opacity-25"></i>');
      th.addEventListener('click', () => sortBy(i, th.getAttribute('aria-sort') === 'ascending' ? -1 : 1, true));
    });
    try {
      const s = (localStorage.getItem(store) || '').split(':');
      const c = s.length === 2 ? ths.findIndex((th, i) => colName(i) === s[0]) : -1;
      if (c >= 0 && !ths[c].hasAttribute('data-nosort')) sortBy(c, +s[1] < 0 ? -1 : 1, false);
    } catch (e) { /* ignore */ }
  });
})();

// Bulk selection (3.12.0): <table data-bulk="#formId"> with <input type="checkbox" class="bulk-sel" value="<id>"> in
// each row and <input type="checkbox" class="bulk-all"> in the header. The form gets one hidden "ids" input per
// ticked row when it is sent; [data-bulk-count] shows how many are ticked; the submit button is enabled only then.
// An <option data-confirm="… {n} …"> of the form's "action" select asks before sending.
document.querySelectorAll('table[data-bulk]').forEach(table => {
  const form = document.querySelector(table.dataset.bulk); if (!form) return;
  const boxes = () => [...table.querySelectorAll('input.bulk-sel')];
  const visible = b => b.closest('tr').style.display !== 'none';
  const all = table.querySelector('input.bulk-all');
  function refresh() {
    const n = boxes().filter(b => b.checked && visible(b)).length;   // rows hidden by the search do not count
    form.querySelectorAll('[data-bulk-count]').forEach(el => { el.textContent = n ? n + ' selected' : 'Tick rows to act on several at once'; });
    form.querySelectorAll('button[type=submit], button:not([type])').forEach(b => { b.disabled = !n; });
    if (all) { const v = boxes().filter(visible); all.checked = v.length > 0 && v.every(b => b.checked); all.indeterminate = !all.checked && v.some(b => b.checked); }
    const act = form.querySelector('select[name=action]');
    if (act) form.querySelectorAll('[data-bulk-for]').forEach(el => { el.classList.toggle('d-none', !el.dataset.bulkFor.split(' ').includes(act.value)); });
  }
  table.addEventListener('change', e => { if (e.target === table || e.target.classList.contains('bulk-sel')) refresh(); });
  if (all) all.addEventListener('change', () => { boxes().filter(visible).forEach(b => { b.checked = all.checked; }); refresh(); });
  form.addEventListener('change', refresh);
  form.addEventListener('submit', e => {
    const sel = boxes().filter(b => b.checked && visible(b));
    const opt = form.querySelector('select[name=action]'), o = opt && opt.selectedOptions[0];
    if (!sel.length || (o && o.dataset.confirm && !confirm(o.dataset.confirm.replace('{n}', sel.length)))) { e.preventDefault(); return; }
    form.querySelectorAll('input[name=ids]').forEach(x => x.remove());
    sel.forEach(b => { const i = document.createElement('input'); i.type = 'hidden'; i.name = 'ids'; i.value = b.value; form.appendChild(i); });
  });
  refresh();
});

// 3.13.0: a page shown in the host page popup (iframe) - Esc closes the popup like it does outside the frame
if (document.documentElement.classList.contains('in-frame')) {
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') { try { window.parent.postMessage({baak: 'close-popup'}, location.origin); } catch (x) { /* ignore */ } }
  });
}
// 3.15.0: Enter in a checklist filter box must not submit the form around it (e.g. "Apply on selected hosts")
document.querySelectorAll('[data-filter]').forEach(inp => inp.addEventListener('keydown', e => { if (e.key === 'Enter') e.preventDefault(); }));

// 3.21.0: Import / export drop-down on the hosts, policies and host groups pages (templates/ruddho/_csv_tools.html).
// [data-csv-export="shown"|"ticked"] links export the rows with data-id that the search / filters leave shown, or the
// ticked ones among them; the counts are refreshed each time the drop-down opens.
(function () {
  const ids = a => {
    const t = document.querySelector(a.dataset.table); if (!t) return [];
    let rows = [...t.querySelectorAll('tbody tr[data-id]')].filter(r => r.style.display !== 'none');
    if (a.dataset.csvExport === 'ticked') rows = rows.filter(r => { const b = r.querySelector('input.bulk-sel'); return b && b.checked; });
    return rows.map(r => r.dataset.id);
  };
  document.querySelectorAll('[data-csv-menu]').forEach(btn => btn.addEventListener('show.bs.dropdown', () => {
    btn.parentElement.querySelectorAll('[data-csv-export]').forEach(a => {
      const n = ids(a).length;
      a.querySelector('[data-n]').textContent = n;
      a.classList.toggle('disabled', !n);
    });
  }));
  document.querySelectorAll('[data-csv-export]').forEach(a => a.addEventListener('click', e => {
    e.preventDefault();
    const list = ids(a); if (!list.length) return;   // an empty list would mean "everything" to the server
    location.href = a.getAttribute('href') + '?ids=' + list.join(',');
  }));
})();

// 3.37.0: edit an access grant in its add form (Baak Songjom access page and the "Who can access" cards).
// <button data-grant-edit="#formId" data-grant='{"id","subject","kind","value","host","policy","level","mh"}'>
(function () {
  const setSel = (sel, v) => { if (sel && [...sel.options].some(o => o.value === v)) { sel.value = v; sel.dispatchEvent(new Event('change', { bubbles: true })); return true; } return false; };
  document.querySelectorAll('[data-grant-edit]').forEach(btn => btn.addEventListener('click', () => {
    const f = document.querySelector(btn.dataset.grantEdit), g = JSON.parse(btn.dataset.grant || '{}');
    if (!f) return;
    f.querySelector('[name=grant_id]').value = g.id;
    const sp = f.querySelector('select[name=subject]');
    if (!setSel(sp, g.subject)) {   // not in the list (e.g. a typed value): the Custom fields
      setSel(sp, 'custom');
      const box = f.querySelector('.sp-custom'); if (box) box.classList.remove('d-none');
      setSel(f.querySelector('.sp-custom select'), g.kind);
      const inp = f.querySelector('.sp-custom input'); if (inp) inp.value = g.value;
    }
    const hc = f.querySelector('[name=host_choice]'); if (hc && hc.tagName === 'SELECT') setSel(hc, g.host);
    const pc = f.querySelector('[name=profile_choice]'); if (pc && pc.tagName === 'SELECT') setSel(pc, g.policy);
    setSel(f.querySelector('[name=level]'), g.level);
    const mh = f.querySelector('[name=manage_host]'); if (mh) mh.checked = !!g.mh;
    f.querySelectorAll('[data-grant-editing]').forEach(e => e.classList.remove('d-none'));
    f.querySelectorAll('[data-grant-new]').forEach(e => e.classList.add('d-none'));
    f.querySelectorAll('[data-grant-submit]').forEach(b => { b.dataset.label = b.dataset.label || b.textContent; b.textContent = 'Save change'; });
    f.classList.add('bg-warning-subtle');
    f.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }));
  document.querySelectorAll('[data-grant-cancel]').forEach(b => b.addEventListener('click', () => {
    const f = b.closest('form'); f.reset(); f.querySelector('[name=grant_id]').value = '';
    f.querySelectorAll('[data-grant-editing]').forEach(e => e.classList.add('d-none'));
    f.querySelectorAll('[data-grant-new]').forEach(e => e.classList.remove('d-none'));
    f.querySelectorAll('[data-grant-submit]').forEach(x => { if (x.dataset.label) x.textContent = x.dataset.label; });
    f.classList.remove('bg-warning-subtle');
  }));
})();

// 3.38.0: <input data-filter-select> right after a <select multiple>: typing hides the options that do not match
// (selected options always stay visible).
document.querySelectorAll('[data-filter-select]').forEach(inp => {
  const sel = inp.previousElementSibling;
  if (!sel || sel.tagName !== 'SELECT') return;
  inp.addEventListener('input', () => {
    const q = inp.value.toLowerCase().trim();
    [...sel.options].forEach(o => { o.hidden = !!q && !o.selected && !o.textContent.toLowerCase().includes(q); });
  });
});

// 3.39.0: search box for multi-select lists (<select multiple data-pick-filter>), e.g. the hosts of a host group or
// the policies of a policy group. Typing hides the options that do not match (hidden ones stay selected and are
// still saved); a plain click ticks / unticks one option (no Ctrl needed); "selected only", "select shown" and
// "clear shown" help with long lists; the count shows how many are selected in total.
document.querySelectorAll('select[multiple][data-pick-filter]').forEach(sel => {
  const bar = document.createElement('div');
  bar.className = 'pick-filter d-flex flex-wrap align-items-center gap-2 mb-1 small';
  bar.innerHTML = '<input type="search" class="form-control form-control-sm" style="flex:1 1 100%" placeholder="' +
    (sel.dataset.pickFilter || 'Search…') + '" aria-label="Search the list">' +
    '<label class="form-check-label text-nowrap"><input type="checkbox" class="form-check-input me-1">selected only</label>' +
    '<a href="#" class="pf-all">select shown</a><a href="#" class="pf-none">clear shown</a>' +
    '<span class="text-secondary text-nowrap pf-count"></span>';
  sel.parentNode.insertBefore(bar, sel);
  const q = bar.querySelector('input[type=search]'), only = bar.querySelector('input[type=checkbox]');
  const count = bar.querySelector('.pf-count');
  const opts = [...sel.options];
  const show = () => {
    const terms = q.value.toLowerCase().split(',').map(t => t.trim()).filter(Boolean);
    let n = 0;
    opts.forEach(o => {
      const txt = o.text.toLowerCase();
      const hit = (!terms.length || terms.some(t => t.split(/\s+/).every(w => txt.includes(w)))) && (!only.checked || o.selected);
      o.hidden = !hit; if (hit) n++;
    });
    count.textContent = sel.selectedOptions.length + ' selected' + (q.value || only.checked ? ', ' + n + ' shown' : '') + ' of ' + opts.length;
  };
  sel.addEventListener('mousedown', e => {   // plain click toggles, like a list of check boxes
    const o = e.target.closest('option'); if (!o || e.shiftKey) return;
    e.preventDefault();
    const top = sel.scrollTop; o.selected = !o.selected; sel.focus(); sel.scrollTop = top;
    sel.dispatchEvent(new Event('change', {bubbles: true}));
  });
  sel.addEventListener('change', show);
  q.addEventListener('input', show);
  q.addEventListener('keydown', e => { if (e.key === 'Enter') e.preventDefault(); });   // Enter does not save the form
  only.addEventListener('change', show);
  bar.querySelector('.pf-all').addEventListener('click', e => { e.preventDefault(); opts.forEach(o => { if (!o.hidden) o.selected = true; }); show(); });
  bar.querySelector('.pf-none').addEventListener('click', e => { e.preventDefault(); opts.forEach(o => { if (!o.hidden) o.selected = false; }); show(); });
  show();
});
// 3.48.0: raw iptables rules (templates/ruddho/_raw_form.html): "+" on a row opens the form at that position,
// the pencil of a raw rule opens it with the command to edit.
(function () {
  const form = document.getElementById('rawForm'), box = document.getElementById('rawBox');
  if (!form || !box) return;
  const E = form.elements, id = form.querySelector('.raw-id');
  const mode = editing => {
    form.querySelector('.raw-title').textContent = editing ? 'Edit raw iptables rule' : 'Add raw iptables rule(s)';
    form.querySelector('.raw-save').textContent = editing ? 'Save raw rule' : 'Add raw rule';
    form.querySelector('.raw-at-box').classList.toggle('d-none', editing);
  };
  const open = v => {
    id.value = v.id || '';
    E.commands.value = v.command || '';
    E.at.value = v.at || '';
    if (E.chain && v.chain) E.chain.value = v.chain;
    if (E.comment) E.comment.value = v.comment || '';
    if (E.reference && v.id) { E.reference.value = v.reference || ''; E.rule_date.value = v.date || E.rule_date.value; }
    mode(!!v.id);
    bootstrap.Collapse.getOrCreateInstance(box, {toggle: false}).show();
    form.scrollIntoView({block: 'center'});
    E.commands.focus({preventScroll: true});
  };
  document.querySelectorAll('.raw-plus').forEach(b => b.addEventListener('click', () => open({at: b.dataset.at, chain: b.dataset.chain})));
  document.querySelectorAll('.raw-edit').forEach(b => b.addEventListener('click', () => open(JSON.parse(b.dataset.raw))));
  form.querySelector('.raw-cancel').addEventListener('click', () => bootstrap.Collapse.getOrCreateInstance(box, {toggle: false}).hide());
  mode(!!id.value);
})();


// 3.55.0: Preset scripts -> Run scripts on several hosts. The host boxes inside a group are copies of the boxes in the
// "and / or hosts" list (that list is what is sent), so a host ticked in one place is ticked in all. A ticked group
// means all its hosts: its host boxes then show ticked and locked. The line next to the button says what will run where.
(function () {
  const form = document.getElementById('runForm'); if (!form) return;
  const groups = [...form.querySelectorAll('.rg')], hits = document.getElementById('rgHits'), top = document.getElementById('rgFilter'), state = document.getElementById('rgStatus');
  const main = new Map([...form.querySelectorAll('#runHosts input[type=checkbox]')].map(b => [b.value, b]));
  const copies = g => [...g.querySelectorAll('[data-host]')], usable = b => !b.hasAttribute('data-no');
  const words = v => v.toLowerCase().split(/\s+/).filter(Boolean), has = (el, w) => w.every(x => el.dataset.name.includes(x));
  const plural = (n, w) => n + ' ' + w + (n === 1 ? '' : 's');

  function sync() {
    const run = new Map();
    main.forEach((b, id) => { if (b.checked && !b.disabled) run.set(id, b); });
    groups.forEach(g => {
      const all = g.querySelector('.rg-all'), list = copies(g);
      list.forEach(b => {
        if (!usable(b)) return;
        if (all.checked) run.set(b.dataset.host, main.get(b.dataset.host));
        b.checked = all.checked || main.get(b.dataset.host).checked;
        b.disabled = all.checked;
      });
      const n = list.filter(b => b.checked).length;
      all.indeterminate = !all.checked && n > 0;
      g.querySelector('.rg-count').textContent = plural(list.length, 'host') + (all.checked ? ', whole group' : n ? ', ' + n + ' ticked' : '');
    });
    const scripts = form.querySelectorAll('#runScripts input:checked').length;
    const names = [...run.values()].map(b => b.closest('.apply-item').querySelector('b').textContent);
    const out = document.getElementById('runSummary');
    out.textContent = !scripts && !names.length ? 'Nothing ticked yet.' : 'Runs ' + plural(scripts, 'script') + ' on ' + plural(names.length, 'host')
      + (names.length ? ': ' + names.slice(0, 15).join(', ') + (names.length > 15 ? ' and ' + (names.length - 15) + ' more' : '') : '') + '.';
  }

  function open(g, on) {
    g.querySelector('.rg-body').classList.toggle('d-none', !on);
    const b = g.querySelector('.rg-open'); b.setAttribute('aria-expanded', on);
    b.querySelector('i').className = 'bi bi-chevron-' + (on ? 'up' : 'down');
  }
  const shownHosts = g => copies(g).filter(b => !b.closest('.rg-host').classList.contains('filtered-out') && usable(b));
  const isOpen = g => !g.querySelector('.rg-body').classList.contains('d-none');
  const okState = el => !state.value || el.dataset.status === state.value;
  function filter(g) {   // hosts of one group: its own filter, the status, and the filter above when that found hosts, not the group
    const own = words(g.querySelector('.rg-filter').value), up = g.byHost ? words(top.value) : [];
    let n = 0;
    g.querySelectorAll('.rg-host').forEach(el => {
      const hit = has(el, own) && has(el, up) && okState(el); n += hit;
      el.classList.toggle('filtered-out', !hit);
      if (hit) el.style.removeProperty('display'); else el.style.setProperty('display', 'none', 'important');
    });
    g.querySelector('.rg-none').classList.toggle('d-none', n > 0);
  }
  function tick(boxes) {   // tick them all, or untick when all are ticked already
    boxes = boxes.filter(b => !b.disabled); const on = !boxes.every(b => b.checked);
    boxes.forEach(b => { main.get(b.dataset.host).checked = on; }); sync();
  }
  const found = () => {   // different hosts to be seen in the open groups: the link ticks what is shown, nothing else
    const seen = new Map();
    if (top.value.trim() || state.value) groups.filter(g => !g.classList.contains('d-none') && isOpen(g))
      .forEach(g => shownHosts(g).forEach(b => seen.set(b.dataset.host, b)));
    return [...seen.values()];
  };
  function showHits() {
    const n = found().length;
    if (hits) { hits.classList.toggle('d-none', !n); hits.textContent = 'select ' + plural(n, 'shown host'); }
  }
  function filterAll() {
    const w = words(top.value);
    groups.forEach(g => {
      const rows = [...g.querySelectorAll('.rg-host')].filter(okState), match = rows.some(el => has(el, w));
      const byName = has(g, w) && (!state.value || rows.length > 0), was = g.auto;
      g.byHost = !byName && match;
      g.classList.toggle('d-none', !byName && !g.byHost);
      g.auto = (w.length > 0 && match) || (!!state.value && rows.length > 0);
      if (g.auto) open(g, true); else if (was) open(g, false);
      filter(g);
    });
    showHits();
  }
  top.addEventListener('input', filterAll); state.addEventListener('change', filterAll);
  if (hits) hits.addEventListener('click', e => { e.preventDefault(); tick(found()); });
  groups.forEach(g => {
    g.querySelector('.rg-open').addEventListener('click', () => { open(g, !isOpen(g)); showHits(); });
    g.querySelector('.rg-filter').addEventListener('input', () => { filter(g); showHits(); });
    g.querySelector('.rg-shown').addEventListener('click', e => { e.preventDefault(); tick(shownHosts(g)); });
  });
  form.querySelectorAll('#rgFilter, .rg-filter').forEach(i => i.addEventListener('keydown', e => { if (e.key === 'Enter') e.preventDefault(); }));
  form.addEventListener('change', e => {
    const id = e.target.dataset && e.target.dataset.host;
    if (id) main.get(id).checked = e.target.checked;
    sync();
  });
  window.addEventListener('pageshow', () => { sync(); if (top.value || state.value) filterAll(); });   // the browser may bring ticks back after "Back"
  sync();
})();
