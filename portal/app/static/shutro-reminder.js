/* IlmAIS TeamFlow (3.23.0): reminder box on every page (also inside the phone app) for the tasks you lead. */
(function () {
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || '';
  if (window.self !== window.top) return;    // not inside the host popup frame
  const later = {};                            // closed without a choice: ask again after 5 min
  let box = null, busy = false;
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const label = m => m < 60 ? m + ' min' : m < 1440 ? m / 60 + ' hr' : m / 1440 + (m < 2880 ? ' day' : ' days');   // 3.58.0: days

  function act(id, data) {
    const fd = new FormData(); fd.append('csrf_token', csrf);
    Object.entries(data).forEach(([k, v]) => fd.append(k, v));
    return fetch(`/shutro/api/reminders/${id}`, { method: 'POST', body: fd, credentials: 'same-origin' });
  }

  function show(r, snooze) {
    if (!box) {
      box = document.createElement('div');
      box.className = 'modal fade'; box.id = 'shReminder'; box.tabIndex = -1;
      document.body.appendChild(box);
    }
    box.innerHTML = `<div class="modal-dialog modal-dialog-centered"><div class="modal-content border-warning">
      <div class="modal-header bg-warning-subtle"><h5 class="modal-title"><i class="bi bi-alarm"></i> Reminder</h5>
        <button type="button" class="btn-close" data-bs-dismiss="modal" title="Ask again in 5 minutes"></button></div>
      <div class="modal-body">
        <div class="small text-secondary"><a href="/shutro/tasks/${r.id}" class="fw-semibold">${esc(r.taskid)}</a> · ${esc(r.status)}</div>
        <div class="fs-5 fw-semibold my-1">${esc(r.agenda)}</div>
        <div><i class="bi bi-building"></i> ${esc(r.stakeholder)}</div>
        <div class="small text-secondary mt-1">${r.start ? 'Start ' + esc(r.start) : ''}${r.deadline ? ' · Deadline ' + esc(r.deadline) : ''}</div>
      </div>
      <div class="modal-footer d-flex flex-wrap gap-2">
        <button class="btn btn-success" data-act="complete"><i class="bi bi-check2-circle"></i> Complete</button>
        <div class="input-group w-auto ms-auto"><select class="form-select" data-min>${snooze.map(m =>
          `<option value="${m}" ${m === 15 ? 'selected' : ''}>${label(m)}</option>`).join('')}</select>
          <button class="btn btn-outline-primary" data-act="snooze"><i class="bi bi-alarm"></i> Postpone</button></div>
      </div></div></div>`;
    const modal = bootstrap.Modal.getOrCreateInstance(box);
    let chosen = false;
    box.querySelectorAll('[data-act]').forEach(b => b.addEventListener('click', () => {
      chosen = true;
      const data = { action: b.dataset.act, minutes: box.querySelector('[data-min]').value };
      act(r.id, data).then(() => { modal.hide(); });
    }));
    box.addEventListener('hidden.bs.modal', () => { if (!chosen) later[r.id] = Date.now(); busy = false; setTimeout(poll, 500); }, { once: true });
    busy = true;
    modal.show();
  }

  function poll() {
    if (busy || document.hidden || !window.bootstrap) return;
    fetch('/shutro/api/reminders', { credentials: 'same-origin' }).then(r => r.ok ? r.json() : null).then(d => {
      if (!d || busy) return;
      const r = (d.items || []).find(x => !later[x.id] || Date.now() - later[x.id] > 5 * 60000);
      if (r) show(r, d.snooze || [5, 10, 15, 30, 60, 180, 1440, 2880, 4320, 7200, 10080, 20160]);
    }).catch(() => {});
  }
  setTimeout(poll, 1500);
  setInterval(poll, 30000);
  document.addEventListener('visibilitychange', poll);
})();
