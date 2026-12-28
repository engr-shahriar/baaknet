/* IlmAIS TeamFlow (3.23.0): date pickers, boards (drag and drop, resize, sort), modals. */
(function () {
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || '';
  function post(url, data) {
    const fd = new FormData(); fd.append('csrf_token', csrf);
    Object.entries(data || {}).forEach(([k, v]) => fd.append(k, v));
    return fetch(url, { method: 'POST', body: fd, credentials: 'same-origin' }).then(r => r.json().catch(() => ({ ok: false })));
  }

  // ---- date pickers: shown DD-MMM-YY (with HH:mm when there is a time), sent as YYYY-MM-DD [HH:mm]
  if (window.flatpickr) {
    const pickers = {};
    document.querySelectorAll('input.sh-date').forEach(el => {
      const time = !!el.dataset.time;
      pickers[el.name] = flatpickr(el, { allowInput: true, enableTime: time, time_24hr: true, altInput: true,
        altFormat: time ? 'd-M-y H:i' : 'd-M-y', dateFormat: time ? 'Y-m-d H:i' : 'Y-m-d', minuteIncrement: 5,
        disableMobile: true, clickOpens: !el.disabled });
    });
    // 3.57.0: a new deadline sets the reminder to 9 AM of its day, every time; it can then be changed by hand. When 9 AM
    // has passed (due today) the start time is used, as common.auto_reminder() does. Picker times are portal times.
    const st = pickers.start_at, dl = pickers.deadline, rm = pickers.reminder_at, note = document.getElementById('shRemNote');
    if (st && dl && rm && note && !rm.input.disabled) {
      rm.input.form.elements.reminder_js.value = '1';
      const isNew = note.dataset.new !== undefined, opened = Date.now(), base = new Date(note.dataset.now.replace(' ', 'T'));
      const now = () => new Date(base.getTime() + Date.now() - opened), key = p => p.selectedDates.length ? p.input.value : '';
      let manual = false, last = key(dl);
      const tell = why => {
        const r = rm.selectedDates[0], past = r && r <= now();
        note.textContent = !r ? 'No reminder' : past ? 'This time has passed: no reminder will come. Pick a later one.' : why;
        note.classList.toggle('text-danger', !!past);
      };
      const auto = () => {
        const d = dl.selectedDates[0], s = st.selectedDates[0], n = now();
        const nine = d && new Date(d.getFullYear(), d.getMonth(), d.getDate(), 9, 0);
        let v = nine, why = '9 AM on the deadline; you can change it';
        if (!nine || nine <= n) {
          const alt = s ? [new Date(s.getTime() - 15 * 60000), s].find(x => x > n) : null;
          if (alt) { v = alt; why = (nine ? '9 AM on the deadline has passed: ' : '') + 'set from the start time; you can change it'; }
        }
        if (v) rm.setDate(v, false);
        manual = false; tell(why);
      };
      const deadlineMoved = () => { if (key(dl) !== last) { last = key(dl); if (last) auto(); } };
      rm.config.onChange.push(() => { manual = true; tell('Set by you'); });
      dl.config.onChange.push(deadlineMoved);
      st.config.onChange.push(sel => {
        if (!sel.length) return;
        if (dl.selectedDates.length && dl.selectedDates[0] < new Date(sel[0].toDateString())) { dl.setDate(sel[0], false); deadlineMoved(); }
        else if (isNew && !manual) auto();
      });
      if (isNew && rm.selectedDates.length) {
        const r = rm.selectedDates[0]; tell(r.getHours() === 9 && !r.getMinutes() && last === rm.input.value.slice(0, 10) ? '9 AM on the deadline; you can change it' : 'Set from the start time (9 AM on the deadline has passed); you can change it');
      }
    }
  }

  // ---- boards: drag and drop between columns
  if (window.Sortable) {
    document.querySelectorAll('.sh-drop').forEach(col => {
      Sortable.create(col, {
        group: col.dataset.group, animation: 150, filter: '[data-locked]', preventOnFilter: false,
        ghostClass: 'sh-ghost', emptyInsertThreshold: 30,
        onEnd: ev => {
          const to = ev.to, id = ev.item.dataset.id;
          if (ev.from === to && ev.oldIndex === ev.newIndex) return;
          const order = [...to.querySelectorAll('.sh-card')].map(c => c.dataset.id).join(',');
          post('/shutro/api/move', { task: id, field: to.dataset.field, value: to.dataset.value, order }).then(r => {
            if (!r.ok) { alert(r.error || 'Could not move the task.'); location.reload(); return; }
            [ev.from, to].forEach(c => { const n = c.parentElement.querySelector('.sh-col-head .text-secondary, .sh-quad-head .text-secondary'); if (n) n.textContent = c.querySelectorAll('.sh-card').length; });
          });
        },
      });
    });
  }

  // ---- widgets: resize (bottom-right corner) and sort
  const timers = {};
  if (window.ResizeObserver) {
    const ro = new ResizeObserver(entries => entries.forEach(e => {
      const w = e.target, id = w.dataset.widgetId;
      if (!w.dataset.ready) { w.dataset.ready = 1; return; }   // first call = initial layout
      clearTimeout(timers[id]);
      timers[id] = setTimeout(() => {
        const full = w.offsetWidth >= w.parentElement.clientWidth - 4;
        post(`/shutro/api/widgets/${id}/size`, { width: full ? 0 : w.offsetWidth, height: w.offsetHeight });
      }, 700);
    }));
    document.querySelectorAll('.sh-widget').forEach(w => ro.observe(w));
  }
  document.querySelectorAll('[data-widget-sort]').forEach(s => s.addEventListener('change', () =>
    post(`/shutro/api/widgets/${s.dataset.widgetSort}/sort`, { sort: s.value }).then(() => location.reload())));

  // ---- modals filled from the button that opens them
  document.addEventListener('show.bs.modal', ev => {
    const b = ev.relatedTarget, m = ev.target;
    if (!b) return;
    if (b.dataset.widget !== undefined) {
      const w = JSON.parse(b.dataset.widget || '{}'), f = m.querySelector('form');
      f.id.value = w.id || ''; f.title.value = w.title || ''; f.group_by.value = w.group_by || 'matrix';
      f.sort.value = w.sort || 'priority'; f.scope.value = w.scope || 'all'; f.show_done.checked = !!w.show_done;
      m.querySelector('[data-delete]').classList.toggle('d-none', !w.id);
    }
    if (b.dataset.st !== undefined) {
      const s = JSON.parse(b.dataset.st || '{}'), f = m.querySelector('form');
      f.id.value = s.id || ''; f.name.value = s.name || ''; f.description.value = s.description || '';
      f.description2.value = s.description2 || ''; f.description3.value = s.description3 || '';
      f.description4.value = s.description4 || '';
    }
    if (b.dataset.updId || b.dataset.updNew !== undefined) {
      const f = m.querySelector('form');
      f.action = b.dataset.updId ? `/shutro/updates/${b.dataset.updId}` : f.dataset.newAction;
      f.body.value = b.dataset.updBody || '';
      f.files.value = '';
      const old = m.querySelector('#updOld'), list = JSON.parse(b.dataset.updFiles || '[]');   // 3.50.0: files already attached
      old.innerHTML = list.length ? '<div class="small fw-semibold mb-1">Attached (tick to remove)</div>' + list.map(x =>
        '<label class="d-block small"><input type="checkbox" class="form-check-input me-1" name="drop" value="' + x.id + '">' +
        x.name.replace(/[&<>"]/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;'}[c])) + '</label>').join('') : '';
      f.body.required = false;
      m.querySelector('[data-title]').textContent = b.dataset.updId ? 'Edit update' : 'Add update';
      setTimeout(() => f.body.focus(), 300);
    }
  });
})();

// 3.50.0: paste a screenshot (Ctrl+V) into the update box = attach it; the chosen file names are listed
(function () {
  const f = document.querySelector('#updModal form');
  if (!f) return;
  const inp = f.files, note = f.querySelector('#updPicked');
  const show = () => { note.textContent = inp.files.length ? inp.files.length + ' file(s): ' + [...inp.files].map(x => x.name).join(', ') : ''; };
  inp.addEventListener('change', show);
  f.body.addEventListener('paste', e => {
    const imgs = [...(e.clipboardData ? e.clipboardData.files : [])].filter(x => x.type.startsWith('image/'));
    if (!imgs.length) return;
    const dt = new DataTransfer();
    [...inp.files].forEach(x => dt.items.add(x));
    imgs.forEach((x, i) => dt.items.add(new File([x], 'screenshot-' + new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19) + (i ? '-' + i : '') + '.png', {type: x.type})));
    inp.files = dt.files; show(); e.preventDefault();
  });
})();

// 3.23.1: Stakeholder "Else Other": show a text box for a stakeholder that is not in the list
(function () {
  const sel = document.getElementById('shStake'), box = document.getElementById('shStakeOther');
  if (!sel || !box) return;
  const upd = () => { const o = sel.value === '__other__'; box.hidden = !o; box.required = o; if (o && !box.value) box.focus(); };
  sel.addEventListener('change', upd);
  box.hidden = sel.value !== '__other__'; box.required = !box.hidden;
})();

/* 3.38.0: search inside one widget, dashboard counters filter the task list. */
(function () {
  const st = document.createElement('style'); st.textContent = '.sh-hidden-counter{display:none!important}'; document.head.appendChild(st);
  document.querySelectorAll('[data-widget-search]').forEach(inp => {
    const w = inp.closest('.sh-widget');
    const run = () => {
      const words = inp.value.toLowerCase().split(/\s+/).filter(Boolean);
      w.querySelectorAll('.sh-card').forEach(c => {
        const text = c.textContent.toLowerCase();
        c.classList.toggle('d-none', !words.every(x => text.includes(x)));
      });
      w.querySelectorAll('.sh-col').forEach(col => {   // the count next to each column follows the search
        const n = col.querySelectorAll('.sh-card:not(.d-none)').length, all = col.querySelectorAll('.sh-card').length;
        const cnt = col.querySelector('.sh-col-head .text-secondary');
        if (cnt) cnt.textContent = words.length ? `${n} / ${all}` : String(all);
      });
    };
    inp.addEventListener('input', run);
  });
  let active = '';
  document.querySelectorAll('[data-counter]').forEach(btn => btn.addEventListener('click', async () => {
    const key = btn.dataset.counter, rows = document.querySelectorAll('#shTasks tbody tr[data-id]');
    const badge = document.getElementById('shCounterFilter');
    document.querySelectorAll('[data-counter]').forEach(b => b.classList.remove('bg-primary-subtle'));
    if (active === key) {   // second click: everything again
      active = ''; rows.forEach(r => r.classList.remove('sh-hidden-counter')); badge.classList.add('d-none'); return;
    }
    const r = await fetch(`/shutro/counter/${encodeURIComponent(key)}`, { credentials: 'same-origin' });
    const ids = new Set(((await r.json()).ids || []).map(String));
    active = key; btn.classList.add('bg-primary-subtle');
    let shown = 0;
    rows.forEach(tr => { const on = ids.has(tr.dataset.id); tr.classList.toggle('sh-hidden-counter', !on); shown += on ? 1 : 0; });
    badge.textContent = `${btn.querySelector('.small').textContent}: ${shown} shown` + (shown < ids.size ? ` (${ids.size - shown} not in this list: try All)` : '');
    badge.classList.remove('d-none');
    document.getElementById('shTasksSection').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }));
})();

/* 3.57.0: "Personal task: don't email teammates" asks with a caution first; the server refuses it unconfirmed. */
(function () {
  const box = document.getElementById('shLeadOnly'), m = document.getElementById('shLeadOnlyModal');
  if (!box || !m) return;
  const f = box.form, ok = f.elements.lead_only_ok;
  const label = o => o.textContent.trim(), mail = o => (label(o).match(/<([^>]+)>/) || [0, label(o)])[1].toLowerCase();
  let answered = false, send = false;
  function ask() {
    const lead = f.elements.lead_id.selectedOptions[0], has = lead && lead.value;
    const co = [...f.querySelector('select[name="colead_ids[]"]').selectedOptions].filter(o => !has || o.value !== lead.value);
    const names = co.map(o => label(o) + ' (Co-Lead)'), who = box.dataset.creator;
    if (who && !(has && mail(lead) === who.toLowerCase()) && !co.some(o => mail(o) === who.toLowerCase())) names.push(who + ' (creator)');
    m.querySelector('[data-lead]').textContent = has ? label(lead) : 'not chosen yet';
    m.querySelector('[data-names]').textContent = names.join(', ');
    m.querySelector('[data-lose]').hidden = !names.length;
    answered = false;
    bootstrap.Modal.getOrCreateInstance(m).show();
  }
  const need = () => box.checked && !box.dataset.was && ok.value !== '1';
  box.addEventListener('change', () => { ok.value = ''; send = false; if (need()) ask(); });
  m.querySelector('[data-yes]').addEventListener('click', () => { answered = true; ok.value = '1'; bootstrap.Modal.getInstance(m).hide(); });
  m.querySelector('[data-no]').addEventListener('click', () => bootstrap.Modal.getInstance(m).hide());
  m.addEventListener('hidden.bs.modal', () => {   // Cancel, Esc: not ticked, nothing sent
    if (!answered) box.checked = false; else if (send) f.requestSubmit();
    send = false;
  });
  f.addEventListener('submit', e => { if (need()) { e.preventDefault(); send = true; ask(); } });
})();
