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
