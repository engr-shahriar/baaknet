/* Baak SHOILI knowledge base: animated step-by-step player (3.31.0).
 *
 * Reads the guide from <script id="kbpData"> (kb/routes.py player_data): pictures (clean screenshots) and steps
 * with the marked elements (position in picture pixels, kind = type | select | check | click | look, the example
 * value). For each step the pointer glides to the element, the camera zooms in, the element is spotlighted, and the
 * step is acted out: text is typed into a blanked box, a drop-down opens and picks the value, a tick box is ticked,
 * a button is clicked. Play / pause, previous / next, speed, zoom, keyboard (space, arrows) and step dots.
 */
(function () {
  'use strict';
  const dataEl = document.getElementById('kbpData');
  const root = document.getElementById('kbPlayer');
  if (!dataEl || !root) return;
  const D = JSON.parse(dataEl.textContent);
  if (!D.shots.length || !D.steps.length) return;

  const $ = id => document.getElementById(id);
  const stage = $('kbpStage'), cam = $('kbpCam'), img = $('kbpImg'), img2 = $('kbpImg2'), layer = $('kbpLayer');
  const spot = $('kbpSpot'), badge = $('kbpBadge'), cursor = $('kbpCursor'), ripple = $('kbpRipple');
  const numEl = $('kbpNum'), textEl = $('kbpText'), countEl = $('kbpCount'), dots = $('kbpDots');
  const startEl = $('kbpStart'), doneEl = $('kbpDone'), speedEl = $('kbpSpeed'), zoomEl = $('kbpZoom');
  const playBtn = root.querySelector('[data-kbp=play]');
  const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  let cur = -1, shotNo = -1, playing = false, token = 0, started = false;
  let cursorAt = {x: 0.5, y: 0.6};   // fractions of the picture
  const covers = new Map();          // "step:i" -> cover element

  const speed = () => parseFloat(speedEl.value) || 1;
  const sleep = (ms, tok) => new Promise((ok, no) => setTimeout(() => (tok === token ? ok() : no('stop')), reduced ? Math.min(ms, 120) : ms / speed()));
  const shot = () => D.shots[shotNo] || D.shots[0];
  const pct = (v, total) => (v / total * 100) + '%';

  // ---- picture scale: --k = shown width / picture width (fonts of typed text follow it)
  function scale() { stage.style.setProperty('--k', String(stage.clientWidth / shot().w)); }
  window.addEventListener('resize', scale);

  function union(marks) {
    if (!marks.length) return null;
    const x = Math.min(...marks.map(r => r.x)), y = Math.min(...marks.map(r => r.y));
    const x2 = Math.max(...marks.map(r => r.x + r.w)), y2 = Math.max(...marks.map(r => r.y + r.h));
    return {x, y, w: x2 - x, h: y2 - y};
  }

  // ---- covers: boxes / drop-downs / tick boxes of the current picture that are not filled in yet are blanked
  function cover(step, i, r) {
    const s = shot(), el = document.createElement('div');
    el.className = 'kbp-cover kbp-cover-' + r.kind;
    const inset = r.kind === 'check' ? 0 : 2;
    el.style.left = pct(r.x + inset, s.w); el.style.top = pct(r.y + inset, s.h);
    el.style.width = pct(r.w - 2 * inset, s.w); el.style.height = pct(r.h - 2 * inset, s.h);
    if (r.kind !== 'check') {
      el.style.background = r.bg || '#fff'; el.style.color = r.fg || '#212529';
      el.style.fontSize = `calc(var(--k) * ${r.fs || 14}px)`;
      el.style.paddingLeft = `calc(var(--k) * ${Math.max(0, (r.pl || 8) - inset)}px)`;
      if (r.multi) el.classList.add('kbp-multi');
      el.innerHTML = '<span class="kbp-typed"></span><span class="kbp-caret"></span>';
    }
    layer.appendChild(el);
    covers.set(step.n + ':' + i, el);
  }

  function resetCovers(fromIndex) {
    layer.innerHTML = ''; covers.clear();
    D.steps.forEach((st, k) => {
      if (st.shot !== shotNo || k < fromIndex) return;
      st.marks.forEach((r, i) => {
        if (r.kind === 'type' && r.value) cover(st, i, r);
        else if (r.kind === 'select' && r.value) cover(st, i, r);
        else if (r.kind === 'check' && r.value) cover(st, i, r);
      });
    });
  }

  async function showShot(n, fromIndex, tok) {
    if (n === null || n === undefined) return;
    if (n === shotNo) return;
    const s = D.shots[n], first = shotNo < 0;
    shotNo = n; scale();
    if (first || reduced) {
      img.src = s.img; resetCovers(fromIndex);
      await new Promise(ok => (img.complete ? ok() : img.addEventListener('load', ok, {once: true})));
      return;
    }
    // cross-fade to the next picture
    spot.classList.remove('on'); camTo(null);
    img2.src = s.img;
    await new Promise(ok => (img2.complete ? ok() : img2.addEventListener('load', ok, {once: true})));
    img2.classList.add('show');
    await sleep(450, tok);
    img.src = s.img; resetCovers(fromIndex);
    await new Promise(ok => (img.complete ? ok() : img.addEventListener('load', ok, {once: true})));
    img2.classList.remove('show');
  }

  // ---- camera, spotlight, pointer
  function camTo(u) {
    const s = shot();
    if (!u || !zoomEl.checked || reduced) { cam.style.transform = 'translate(0,0) scale(1)'; return; }
    const z = Math.max(1, Math.min(1.6, 0.55 * s.w / Math.max(u.w, 60), 0.6 * s.h / Math.max(u.h, 40)));
    if (z < 1.15) { cam.style.transform = 'translate(0,0) scale(1)'; return; }
    const cx = (u.x + u.w / 2) / s.w, cy = (u.y + u.h / 2) / s.h;
    // keep the picture filling the frame: the visible window is 1/z wide, centred on the element when possible
    const vx = Math.min(Math.max(cx - 0.5 / z, 0), 1 - 1 / z), vy = Math.min(Math.max(cy - 0.5 / z, 0), 1 - 1 / z);
    cam.style.transform = `translate(${-vx * z * 100}%, ${-vy * z * 100}%) scale(${z})`;
  }

  function spotOn(u, n) {
    const s = shot(), pad = 6;
    spot.style.left = pct(u.x - pad, s.w); spot.style.top = pct(u.y - pad, s.h);
    spot.style.width = pct(u.w + 2 * pad, s.w); spot.style.height = pct(u.h + 2 * pad, s.h);
    badge.textContent = n;
    spot.classList.add('on');
  }

  async function moveCursor(fx, fy, tok) {
    cursor.classList.add('on');
    const d = Math.hypot(fx - cursorAt.x, fy - cursorAt.y);
    const ms = reduced ? 0 : Math.round(Math.min(1100, 380 + d * 1300) / speed());
    cursor.style.transitionDuration = ms + 'ms';
    cursor.style.left = (fx * 100) + '%'; cursor.style.top = (fy * 100) + '%';
    cursorAt = {x: fx, y: fy};
    await sleep(ms * speed() + 60, tok);
  }

  async function click(tok) {
    ripple.classList.remove('go'); void ripple.offsetWidth; ripple.classList.add('go');
    cursor.classList.add('press'); await sleep(170, tok); cursor.classList.remove('press');
  }

  async function typeInto(el, text, tok) {
    const out = el.querySelector('.kbp-typed'); el.classList.add('typing');
    const per = Math.max(18, Math.min(70, 1600 / Math.max(text.length, 1)));
    for (let i = 1; i <= text.length; i++) { out.textContent = text.slice(0, i); await sleep(per, tok); }
    el.classList.remove('typing');
  }

  async function pickFrom(el, r, tok) {
    const s = shot(), pop = document.createElement('div');
    pop.className = 'kbp-pop';
    pop.style.left = pct(r.x, s.w); pop.style.top = pct(r.y + r.h, s.h); pop.style.minWidth = pct(r.w, s.w);
    pop.style.fontSize = `calc(var(--k) * ${r.fs || 14}px)`;
    const vals = r.value.split(', ');
    pop.innerHTML = '<div class="kbp-opt">…</div>' + vals.map(v => `<div class="kbp-opt kbp-sel"></div>`).join('') + '<div class="kbp-opt">…</div>';
    pop.querySelectorAll('.kbp-sel').forEach((o, i) => { o.textContent = vals[i]; });
    layer.appendChild(pop);
    await sleep(750, tok);
    el.querySelector('.kbp-typed').textContent = r.value;
    pop.remove();
  }

  function reveal(el) { if (el) { el.classList.add('gone'); setTimeout(() => el.remove(), 400); } }

  // ---- one step
  async function act(k, tok) {
    const st = D.steps[k];
    numEl.textContent = st.n;
    countEl.textContent = `Step ${k + 1} of ${D.steps.length}` + (D.shots.length > 1 && st.shot !== null ? ` · picture ${st.shot + 1} of ${D.shots.length}` : '');
    textEl.innerHTML = st.html; textEl.classList.remove('in'); void textEl.offsetWidth; textEl.classList.add('in');
    dots.querySelectorAll('button').forEach((b, i) => { b.classList.toggle('active', i === k); b.classList.toggle('seen', i < k); });
    doneEl.classList.add('d-none');
    await showShot(st.shot, k, tok);
    const s = shot(), marks = st.marks.filter(r => r.w > 0 && r.h > 0), u = union(marks);
    if (!u) { spot.classList.remove('on'); camTo(null); cursor.classList.remove('on'); await sleep(400, tok); return; }
    camTo(u); spotOn(u, st.n);
    await sleep(reduced ? 0 : 520, tok);
    for (let i = 0; i < st.marks.length; i++) {
      const r = st.marks[i]; if (!(r.w > 0 && r.h > 0)) continue;
      const el = covers.get(st.n + ':' + i);
      const fx = (r.kind === 'type' ? r.x + Math.min(r.w * 0.25, 40) : r.x + r.w / 2) / s.w;
      const fy = (r.kind === 'type' && r.multi ? r.y + Math.min(r.h / 2, 22) : r.y + r.h / 2) / s.h;
      await moveCursor(fx, fy, tok);
      if (r.kind === 'look') { await sleep(300, tok); continue; }
      await click(tok);
      if (r.kind === 'type' && el) { await typeInto(el, r.value, tok); await sleep(200, tok); reveal(el); }
      else if (r.kind === 'select' && el) { await pickFrom(el, r, tok); await sleep(250, tok); reveal(el); }
      else if (r.kind === 'check' && el) { reveal(el); }
      await sleep(120, tok);
    }
  }

  function readTime(k) {
    const words = D.steps[k].html.replace(/<[^>]+>/g, ' ').split(/\s+/).filter(Boolean).length;
    return Math.max(1500, Math.min(6000, 650 + words * 240));
  }

  async function run(k, auto) {
    const tok = ++token;
    cur = k;
    if (k < D.steps.length && D.steps[k].shot !== shotNo) { /* new picture: covers are set in showShot */ }
    else if (k < D.steps.length) resetCovers(k);   // same picture: blank again what this and later steps fill in
    try {
      await act(k, tok);
      if (!auto) return;
      await sleep(readTime(k), tok);
      if (k + 1 < D.steps.length) run(k + 1, true);
      else { await sleep(400, tok); finish(); }
    } catch (e) { if (e !== 'stop') throw e; }
  }

  function finish() {
    setPlaying(false);
    spot.classList.remove('on'); camTo(null); cursor.classList.remove('on');
    layer.innerHTML = ''; covers.clear();
    doneEl.classList.remove('d-none');
  }

  function setPlaying(on) {
    playing = on;
    playBtn.innerHTML = on ? '<i class="bi bi-pause-fill"></i> <span>Pause</span>' : '<i class="bi bi-play-fill"></i> <span>Play</span>';
    root.classList.toggle('playing', on);
  }

  function begin() { if (!started) { started = true; startEl.classList.add('d-none'); } }

  function go(k, auto) {
    begin();
    k = Math.max(0, Math.min(D.steps.length - 1, k));
    // jumping backwards to an earlier picture or within the picture: rebuild that picture's state
    if (D.steps[k].shot !== shotNo) { shotNo = -1; }
    setPlaying(auto);
    run(k, auto);
  }

  // ---- controls
  D.steps.forEach((st, i) => {
    const b = document.createElement('button');
    b.type = 'button'; b.title = `Step ${st.n}`; b.setAttribute('aria-label', `Step ${st.n}`);
    b.addEventListener('click', () => go(i, false));
    dots.appendChild(b);
  });
  root.addEventListener('click', e => {
    const b = e.target.closest('[data-kbp]'); if (!b) return;
    const a = b.dataset.kbp;
    if (a === 'play') {
      if (playing) { token++; setPlaying(false); }
      else if (!doneEl.classList.contains('d-none') || cur < 0) go(0, true);
      else go(cur, true);
    } else if (a === 'prev') go(cur - 1, false);
    else if (a === 'next') go(cur + 1, false);
    else if (a === 'restart') { shotNo = -1; go(0, true); }
  });
  $('kbpBig').addEventListener('click', () => go(0, true));
  zoomEl.addEventListener('change', () => { if (cur >= 0) camTo(union(D.steps[cur].marks)); });
  root.addEventListener('keydown', e => {
    if (e.target.closest('select, input')) return;
    if (e.key === ' ') { e.preventDefault(); playBtn.click(); }
    else if (e.key === 'ArrowRight') { e.preventDefault(); go(cur + 1, false); }
    else if (e.key === 'ArrowLeft') { e.preventDefault(); go(cur - 1, false); }
  });
  document.querySelectorAll('[data-kbp-jump]').forEach(b => b.addEventListener('click', () => {
    const k = D.steps.findIndex(st => String(st.n) === b.dataset.kbpJump);
    root.scrollIntoView({behavior: reduced ? 'auto' : 'smooth', block: 'start'});
    go(k, false);
  }));

  // first picture and first step text, without playing
  shotNo = D.steps[0].shot !== null ? D.steps[0].shot : 0;
  img.src = D.shots[shotNo].img; scale();
  numEl.textContent = D.steps[0].n;
  countEl.textContent = `Step 1 of ${D.steps.length}`;
  textEl.innerHTML = D.steps[0].html;
  img.addEventListener('load', scale);
})();
