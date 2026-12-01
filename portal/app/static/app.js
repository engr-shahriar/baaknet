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
