/* Baakkalap console: tabbed SSH (xterm.js + SFTP) and RDP / VNC (guacamole-common-js) sessions.
 * Server side: app/modules/sutra/ssh_ws.py and guac_ws.py. Data from the page: #sutraData (JSON). */
(() => {
  'use strict';
  const D = JSON.parse(document.getElementById('sutraData').textContent);
  const $ = (sel, el = document) => el.querySelector(sel);
  const tabsEl = $('#sutraTabs'), panesEl = $('#sutraPanes'), emptyEl = $('#sutraEmpty');
  const modalEl = $('#sutraModal');
  const modal = new bootstrap.Modal(modalEl);
  const sessions = new Map();
  let seq = 0, current = null;
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const wsBase = (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host;
  const hostById = id => D.hosts.find(h => h.id === Number(id));
  const credById = id => D.creds.find(c => c.id === Number(id));
  const TERMINAL = ['ssh', 'telnet'];  // xterm.js tabs (3.35.0 telnet); the rest are guacd displays
  const PROTO_ICON = { ssh: 'terminal', telnet: 'terminal-dash', rdp: 'windows', vnc: 'display', winbox: 'router' };
  const GUAC_CODES = { 519: 'the remote-desktop gateway (guacd) is not reachable', 512: 'the remote-desktop gateway could not start the session',
    769: 'not signed in, or the one-time ticket expired: open the session again', 771: 'you may not open this session', 521: 'session closed',
    514: 'the host did not answer (timeout)', 515: 'the remote desktop closed the connection', 516: 'the remote desktop is busy or refused the login' };

  // ------------------------------------------------------------------ phones / tablets / the Android app (3.4.0)
  // A key bar under the screen gives the keys a phone keyboard lacks (Esc, Tab, Ctrl, Alt, arrows ...).
  const APP = window.BaakSALApp || null;
  const TOUCH = (!!APP && !APP.desktop) || (window.matchMedia && window.matchMedia('(pointer: coarse)').matches);
  function keyBar(keys, act) {
    const bar = document.createElement('div');
    bar.className = 'sutra-keybar';
    keys.forEach(([k, label, title]) => bar.insertAdjacentHTML('beforeend',
      `<button type="button" data-k="${k}" title="${title || label}">${label}</button>`));
    // pointerdown + preventDefault: the soft keyboard stays open and the focus stays in the session
    bar.addEventListener('pointerdown', e => {
      const b = e.target.closest('button'); if (!b) return;
      e.preventDefault(); act(b.dataset.k, b);
    });
    return bar;
  }
  const BAR_KEYS = [['kbd', '<i class="bi bi-keyboard"></i>', 'Show the keyboard'], ['esc', 'Esc'], ['tab', 'Tab'],
    ['ctrl', 'Ctrl', 'Ctrl: tap, then a key'], ['alt', 'Alt', 'Alt: tap, then a key'], ['left', '←'], ['up', '↑'], ['down', '↓'], ['right', '→'],
    ['home', 'Home'], ['end', 'End'], ['pgup', 'PgUp'], ['pgdn', 'PgDn']];

  // ------------------------------------------------------------------ new-session dialog
  const sf = {
    host: $('#sfHost'), filter: $('#sfHostFilter'), protos: $('#sfProtos'), cred: $('#sfCred'), user: $('#sfUser'),
    pass: $('#sfPass'), domain: $('#sfDomain'), key: $('#sfKey'), passphrase: $('#sfPassphrase'),
    sftp: $('#sfSftp'), log: $('#sfLog'), err: $('#sfErr'), port: $('#sfPort'), portHelp: $('#sfPortHelp'),
  };
  D.creds.forEach(c => sf.cred.insertAdjacentHTML('beforeend',
    `<option value="${c.id}">${esc(c.name)} (${esc(c.username)}, ${c.kind === 'key' ? 'key' : 'password'})</option>`));

  function fillHosts(keep) {
    const q = sf.filter.value.trim().toLowerCase();
    const sel = keep ?? sf.host.value;
    sf.host.innerHTML = '';
    D.hosts.filter(h => !q || `${h.name} ${h.address} ${h.description}`.toLowerCase().includes(q)).forEach(h => {
      sf.host.insertAdjacentHTML('beforeend', `<option value="${h.id}">${esc(h.name)} — ${esc(h.address)}${h.description ? ' · ' + esc(h.description) : ''}</option>`);
    });
    if (sel && [...sf.host.options].some(o => o.value === String(sel))) sf.host.value = String(sel);
    else if (sf.host.options.length === 1) sf.host.selectedIndex = 0;
    const opt = sf.host.selectedOptions[0];
    if (opt) opt.scrollIntoView({ block: 'nearest' });  // a long list: keep the chosen host in view
    renderProtos();
  }
  function protocol() { const r = sf.protos.querySelector('input:checked'); return r ? r.value : ''; }
  function renderProtos(prefer) {
    const h = hostById(sf.host.value);
    const was = prefer || protocol();
    sf.protos.innerHTML = '';
    if (!h) { sf.protos.innerHTML = '<span class="small text-secondary">Choose a host</span>'; syncFields(); return; }
    h.protocols.forEach(p => sf.protos.insertAdjacentHTML('beforeend',
      `<label class="btn btn-sm btn-outline-secondary text-start sf-proto"><input type="radio" name="sfProto" value="${p}" class="form-check-input me-1">` +
      `<i class="bi bi-${PROTO_ICON[p]}"></i> ${p === 'winbox' ? 'WinBox' : p === 'telnet' ? 'Telnet' : p.toUpperCase()}${p === h.protocol ? ' <span class="small opacity-75">(default)</span>' : ''}</label>`));
    const pick = h.protocols.includes(was) ? was : (h.protocols.includes(h.protocol) ? h.protocol : h.protocols[0]);
    const r = sf.protos.querySelector(`input[value="${pick}"]`);
    if (r) r.checked = true;
    syncFields();
    setPort();
  }
  function syncFields() {
    const p = protocol(), c = credById(sf.cred.value);
    modalEl.querySelectorAll('.sf-ssh').forEach(e => e.classList.toggle('d-none', p !== 'ssh'));
    modalEl.querySelectorAll('.sf-telnet').forEach(e => e.classList.toggle('d-none', p !== 'telnet'));
    modalEl.querySelectorAll('.sf-term').forEach(e => e.classList.toggle('d-none', !TERMINAL.includes(p)));
    modalEl.querySelectorAll('.sf-rdp').forEach(e => e.classList.toggle('d-none', p !== 'rdp'));
    modalEl.querySelectorAll('.sf-typed').forEach(e => { if (c) e.classList.add('d-none'); });
    sf.protos.querySelectorAll('.sf-proto').forEach(l => l.classList.toggle('active', l.querySelector('input').checked));
    sf.user.placeholder = c ? `${c.username} (from "${c.name}")` : (p === 'vnc' ? 'usually empty for VNC' : p === 'winbox' ? 'RouterOS user, e.g. admin' : 'user name');
  }
  sf.filter.addEventListener('input', () => fillHosts());
  sf.host.addEventListener('change', () => renderProtos());
  sf.host.addEventListener('dblclick', () => $('#sfGo').click());
  function setPort() {  // the host's port for the chosen protocol; may be changed for this session only
    const h = hostById(sf.host.value), p = protocol(), d = h && h.ports ? h.ports[p] : '';
    sf.port.value = d || '';
    sf.port.placeholder = d || '';
    sf.portHelp.textContent = d ? `host default ${d}` : '';
  }
  sf.protos.addEventListener('change', () => { syncFields(); setPort(); });
  sf.cred.addEventListener('change', syncFields);

  // hostId given (Hosts page button, Reconnect): that host is shown as chosen; "Change host" opens the list
  function showPicker(on) {
    $('#sfPicker').classList.toggle('d-none', !on);
    $('#sfChosen').classList.toggle('d-none', on);
    if (!on) { const h = hostById(sf.host.value); $('.sf-chosen-name', modalEl).textContent = h ? `${h.name} — ${h.address}${h.description ? ' · ' + h.description : ''}` : ''; }
  }
  function openDialog(hostId, proto, credId) {
    sf.err.classList.add('d-none');
    sf.filter.value = '';
    sf.pass.value = sf.key.value = sf.passphrase.value = '';
    if (credId !== undefined) sf.cred.value = String(credId);
    fillHosts(hostId || '');
    if (proto) renderProtos(proto);
    showPicker(!(hostId && hostById(hostId) && sf.host.value === String(hostId)));
    modal.show();
  }
  $('#sfChange').addEventListener('click', () => { showPicker(true); sf.filter.focus(); fillHosts(); });
  modalEl.addEventListener('shown.bs.modal', () => {
    (sf.host.value ? (sf.cred.value !== '0' ? $('#sfGo') : sf.user) : sf.filter).focus();
    const opt = sf.host.selectedOptions[0]; if (opt) opt.scrollIntoView({ block: 'nearest' });
  });
  document.querySelectorAll('#sutraNew, [data-sutra-new]').forEach(b => b.addEventListener('click', () => openDialog()));

  $('#sutraForm').addEventListener('submit', ev => {
    ev.preventDefault();
    const h = hostById(sf.host.value), p = protocol(), cred = Number(sf.cred.value || 0);
    const fail = m => { sf.err.textContent = m; sf.err.classList.remove('d-none'); };
    if (!h) return fail('Choose a host.');
    if (!p) return fail('You may not open sessions to this host.');
    const port = sf.port.value.trim();
    if (port && !(/^\d+$/.test(port) && +port >= 1 && +port <= 65535)) return fail('Port must be 1-65535.');
    const opts = { host: h, protocol: p, cred, username: sf.user.value.trim(), password: sf.pass.value, domain: sf.domain.value.trim(),
      key: sf.key.value.trim(), passphrase: sf.passphrase.value, sftp: sf.sftp.checked, log: D.log_force || sf.log.checked,
      port: port && h.ports && +port !== h.ports[p] ? +port : 0 };
    sf.pass.value = sf.key.value = sf.passphrase.value = '';
    modal.hide();
    (TERMINAL.includes(p) ? openSsh : openGuac)(opts);
  });

  // ------------------------------------------------------------------ tabs
  function newTab(opts) {
    const id = ++seq;
    const tab = document.createElement('div');
    tab.className = 'sutra-tab';
    tab.setAttribute('role', 'tab');
    tab.title = `${opts.host.name} (${opts.host.address}) · ${opts.protocol.toUpperCase()}`;
    tab.innerHTML = `<span class="sutra-dot connecting"></span><i class="bi bi-${PROTO_ICON[opts.protocol]}"></i>` +
      `<span class="sutra-tab-name">${esc(opts.host.name)}</span><span class="sutra-tab-proto">${opts.protocol}</span>` +
      '<span class="sutra-tab-mem" title="Memory this session uses on the Baak SHOILI server"></span>' +
      `<button type="button" class="sutra-tab-x" title="Close session"><i class="bi bi-x-lg"></i></button>`;
    tabsEl.insertBefore(tab, $('#sutraNew'));
    const pane = document.createElement('div');
    pane.className = `sutra-pane sutra-pane-${opts.protocol}`;
    panesEl.appendChild(pane);
    const s = { id, opts, tab, pane, state: 'connecting', close: () => {}, onShow: () => {} };
    sessions.set(id, s);
    tab.addEventListener('click', e => { if (!e.target.closest('.sutra-tab-x')) activate(id); });
    tab.addEventListener('auxclick', e => { if (e.button === 1) closeTab(id); });
    tab.querySelector('.sutra-tab-x').addEventListener('click', () => closeTab(id));
    activate(id);
    return s;
  }
  function activate(id) {
    current = id;
    sessions.forEach(s => {
      const on = s.id === id;
      s.tab.classList.toggle('active', on);
      s.tab.setAttribute('aria-selected', on);
      s.pane.classList.toggle('active', on);
    });
    emptyEl.classList.toggle('d-none', sessions.size > 0);
    const s = sessions.get(id);
    if (s) requestAnimationFrame(() => s.onShow());
  }
  function closeTab(id) {
    const s = sessions.get(id);
    if (!s) return;
    if (s.state === 'live' && !confirm(`End the ${s.opts.protocol.toUpperCase()} session to ${s.opts.host.name}?\n\n` +
      '(Leaving this page does not end it: the session keeps running until the idle timeout, and comes back here.)')) return;
    try { s.close(); } catch (e) { /* already gone */ }
    const order = [...sessions.keys()], i = order.indexOf(id);
    s.tab.remove(); s.pane.remove(); sessions.delete(id);
    if (current === id) activate(order[i + 1] ?? order[i - 1] ?? null);
    emptyEl.classList.toggle('d-none', sessions.size > 0);
  }
  function setState(s, state, text) {
    s.state = state;
    const dot = s.tab.querySelector('.sutra-dot');
    dot.className = `sutra-dot ${state}`;
    dot.title = text || state;
    s.tab.classList.toggle('ended', state === 'closed' || state === 'error');
    if (state === 'live') setTimeout(() => refreshMem(), 2000);
  }
  // showHere: the session still runs (it was opened in another browser tab); offer to show it in this one again
  function ended(s, msg, isError, showHere) {
    setState(s, isError ? 'error' : 'closed', msg);
    if (s.pane.querySelector('.sutra-ended')) return;
    const o = s.opts;
    const div = document.createElement('div');
    div.className = 'sutra-ended';
    div.innerHTML = `<i class="bi bi-${isError ? 'exclamation-octagon text-danger' : 'plug'}"></i> <span>${esc(msg)}</span> ` +
      `<button type="button" class="btn btn-sm btn-light">${showHere ? 'Show it here' : 'Reconnect…'}</button> <button type="button" class="btn btn-sm btn-outline-light">Close tab</button>`;
    div.querySelector('.btn-light').addEventListener('click', () => {
      if (!showHere) return openDialog(o.host.id, o.protocol, o.cred);
      s.forget = true; closeTab(s.id); reattach({ ...o, attach: o.sid });
    });
    div.querySelector('.btn-outline-light').addEventListener('click', () => closeTab(s.id));
    s.pane.appendChild(div);
  }
  // Leaving the page does not end sessions: they run on (detached) until the idle timeout and come back on return.
  let leaving = false;
  window.addEventListener('pagehide', () => { leaving = true; });
  window.addEventListener('beforeunload', () => { leaving = true; });

  // idle-timeout picker in a tab's status bar (only with permission sutra.sessions.idle)
  function idlePicker(s, slot) {
    if (!D.can_idle) { slot.innerHTML = `<span title="Idle timeout of this session">idle ${s.opts.idle || D.idle} min</span>`; return; }
    const cur = Number(s.opts.idle || D.idle);
    const choices = [...new Set([...D.idle_choices, cur])].sort((a, b) => a - b);
    slot.innerHTML = '<label class="d-inline-flex align-items-center gap-1" title="Idle timeout of this session only (until it ends)">' +
      '<i class="bi bi-hourglass-split"></i><select class="sb-idle">' +
      choices.map(m => `<option value="${m}"${m === cur ? ' selected' : ''}>idle ${m} min</option>`).join('') + '</select></label>';
    const sel = slot.querySelector('select');
    sel.addEventListener('change', async () => {
      if (!s.opts.sid) return;
      const fd = new FormData(); fd.append('csrf_token', D.csrf); fd.append('minutes', sel.value);
      try {
        const r = await fetch(`/sutra/sessions/${encodeURIComponent(s.opts.sid)}/idle`, { method: 'POST', body: fd, credentials: 'same-origin' });
        const j = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(j.error || r.status);
        s.opts.idle = j.idle_minutes; sel.title = `Idle timeout set to ${j.idle_minutes} min`;
      } catch (e) { sel.value = String(s.opts.idle || D.idle); alert(`Could not change the idle timeout: ${e.message}`); }
    });
  }
  const reattach = o => (TERMINAL.includes(o.protocol) ? openSsh : openGuac)(o);

  // ------------------------------------------------------------------ SSH
  function openSsh(o) {
    const s = newTab(o);
    s.pane.innerHTML = '<div class="sutra-ssh-main"><div class="sutra-term"></div>' +
      `<aside class="sutra-sftp collapsed ${o.sftp ? '' : 'd-none'}"></aside></div>` +
      '<div class="sutra-statusbar"><span class="sb-text">Connecting…</span><span class="ms-auto d-flex align-items-center gap-3">' +
      '<span class="sb-mem"></span><span class="sb-idle-slot"></span>' +
      `<button type="button" class="btn btn-link btn-sm p-0 sb-sftp ${o.sftp ? '' : 'd-none'}" title="Show / hide the SFTP file browser"><i class="bi bi-folder2-open"></i> SFTP</button>` +
      '<span class="sb-log"></span></span></div>';
    const term = new Terminal({
      cursorBlink: true, fontSize: 14, scrollback: 10000, allowProposedApi: false, convertEol: false,
      fontFamily: 'ui-monospace, "Cascadia Mono", "DejaVu Sans Mono", Menlo, Consolas, monospace',
      theme: { background: '#0d1117', foreground: '#d8dee9', cursor: '#f0f6fc', selectionBackground: '#264f78',
        black: '#21262d', red: '#ff7b72', green: '#3fb950', yellow: '#d29922', blue: '#58a6ff', magenta: '#bc8cff', cyan: '#39c5cf', white: '#b1bac4',
        brightBlack: '#6e7681', brightRed: '#ffa198', brightGreen: '#56d364', brightYellow: '#e3b341', brightBlue: '#79c0ff',
        brightMagenta: '#d2a8ff', brightCyan: '#56d4dd', brightWhite: '#f0f6fc' },
    });
    const fit = new FitAddon.FitAddon();
    term.loadAddon(fit);
    term.open($('.sutra-term', s.pane));
    const sb = $('.sb-text', s.pane);
    const doFit = () => { if (s.pane.classList.contains('active')) { try { fit.fit(); } catch (e) { /* hidden */ } } };
    doFit();
    s.onShow = () => { doFit(); term.focus(); };
    new ResizeObserver(() => doFit()).observe($('.sutra-term', s.pane));

    const ws = new WebSocket(o.attach ? `${wsBase}/sutra/ws/ssh?attach=${encodeURIComponent(o.attach)}` : `${wsBase}/sutra/ws/ssh?host=${o.host.id}&proto=${o.protocol === 'telnet' ? 'telnet' : 'ssh'}`);
    ws.binaryType = 'arraybuffer';
    const send = m => { if (ws.readyState === 1) ws.send(JSON.stringify(m)); };
    let ping = null, closedMsg = null;
    ws.onopen = () => {
      if (!o.attach) {
        send({ t: 'auth', cred: o.cred, username: o.username, password: o.password, key: o.key, passphrase: o.passphrase,
          port: o.port || 0, log: o.log, sftp: o.sftp, cols: term.cols, rows: term.rows });
        o.password = o.key = o.passphrase = '';  // forget typed secrets in this page
      }
      ping = setInterval(() => send({ t: 'p' }), 25000);
    };
    ws.onmessage = ev => {
      if (typeof ev.data !== 'string') { term.write(new Uint8Array(ev.data)); return; }
      const m = JSON.parse(ev.data);
      if (m.t === 'status') {
        if (m.msg === 'connected') {
          setState(s, 'live', 'connected'); s.prompting = false;
          o.sid = m.session;
          if (m.address) o.host = { ...o.host, address: m.address, name: m.host || o.host.name };
          sb.textContent = `${m.login || o.username || (credById(o.cred) || {}).username || ''}@${o.host.address} · ${o.protocol === 'telnet' ? 'Telnet (not encrypted)' : 'SSH'} · xterm-256color`;
          $('.sb-log', s.pane).innerHTML = m.log ? `<i class="bi bi-journal-text"></i> logging to ${esc(m.log)}` : '<span class="text-secondary">no session log</span>';
          idlePicker(s, $('.sb-idle-slot', s.pane));
          o.sftp = !!m.sftp;
          $('.sutra-sftp', s.pane).classList.toggle('d-none', !o.sftp);
          $('.sb-sftp', s.pane).classList.toggle('d-none', !o.sftp);
          if (o.sftp) sftp.start();
          if (m.again) { doFit(); send({ t: 'r', cols: term.cols, rows: term.rows }); }
          term.focus();
        } else { sb.textContent = m.msg; term.writeln(`\x1b[2m${m.msg}\x1b[0m`); }
      } else if (m.t === 'error') {
        closedMsg = m.msg; term.writeln(`\r\n\x1b[1;31m${m.msg}\x1b[0m`); sb.textContent = m.msg; ended(s, m.msg, true);
      } else if (m.t === 'closed') {
        if (m.status === 'moved') {  // the same session is now shown in another browser tab; it keeps running there
          closedMsg = 'This session is now shown in another browser tab';
          sb.textContent = closedMsg; setState(s, 'closed', closedMsg); ended(s, closedMsg, false, true); return;
        }
        closedMsg = `Session ${m.status === 'idle' || m.status === 'killed' ? m.status + ': ' : 'ended: '}${m.msg}`;
        term.writeln(`\r\n\x1b[1;33m[${closedMsg}]\x1b[0m`); sb.textContent = closedMsg;
        ended(s, closedMsg, m.status === 'killed' || m.status === 'failed');
      } else if (m.t === 'prompt') {  // the terminal asks for the login: send keys before the session is live
        s.prompting = !!m.on; if (m.on) { doFit(); term.focus(); }
      } else if (m.t === 'sftp') sftp.reply(m);
    };
    ws.onclose = ev => {
      clearInterval(ping);
      if (leaving || s.forget) return;  // page is going away: the session keeps running on the server
      if (!closedMsg) { const msg = `Connection closed (${ev.code})`; term.writeln(`\r\n\x1b[1;33m[${msg}]\x1b[0m`); ended(s, msg, ev.code !== 1000); }
    };
    const mods = { ctrl: false, alt: false };
    const withMods = d => {
      if (mods.ctrl && d.length === 1) { const c = d.toUpperCase().charCodeAt(0); if (c >= 64 && c <= 95) d = String.fromCharCode(c - 64); else if (d === ' ') d = '\x00'; }
      if (mods.alt) d = '\x1b' + d;
      if (mods.ctrl || mods.alt) { mods.ctrl = mods.alt = false; s.pane.querySelectorAll('.sutra-keybar .on').forEach(b => b.classList.remove('on')); }
      return d;
    };
    term.onData(d => { if (s.state === 'live' || s.prompting) send({ t: 'i', d: withMods(d) }); });
    if (TOUCH) {
      const app = () => term.modes && term.modes.applicationCursorKeysMode;
      const SEQ = { esc: '\x1b', tab: '\t', up: () => (app() ? '\x1bOA' : '\x1b[A'), down: () => (app() ? '\x1bOB' : '\x1b[B'),
        right: () => (app() ? '\x1bOC' : '\x1b[C'), left: () => (app() ? '\x1bOD' : '\x1b[D'), home: '\x1b[H', end: '\x1b[F', pgup: '\x1b[5~', pgdn: '\x1b[6~',
        bar: '|', slash: '/', tilde: '~', dash: '-' };
      const keys = BAR_KEYS.concat([['bar', '|'], ['slash', '/'], ['tilde', '~'], ['dash', '-'], ['paste', '<i class="bi bi-clipboard"></i>', 'Paste']]);
      s.pane.querySelector('.sutra-statusbar').before(keyBar(keys, async (k, b) => {
        if (k === 'kbd') { term.focus(); return; }
        if (k === 'ctrl' || k === 'alt') { mods[k] = !mods[k]; b.classList.toggle('on', mods[k]); term.focus(); return; }
        if (k === 'paste') { const t = await readText(); if (t && s.state === 'live') term.paste(t); term.focus(); return; }
        if (s.state !== 'live') return;
        const v = typeof SEQ[k] === 'function' ? SEQ[k]() : SEQ[k];
        // printable keys take Ctrl / Alt like typed ones; for Esc, Tab, arrows ... only Alt (as an Esc prefix) applies
        send({ t: 'i', d: v.length === 1 && k !== 'esc' && k !== 'tab' ? withMods(v) : (mods.alt ? '\x1b' : '') + v });
        if (mods.ctrl || mods.alt) withMods('');
      }));
      requestAnimationFrame(doFit);
    }
    // PuTTY style: selecting text copies it, right click pastes (Ctrl+Shift+V / Ctrl+V still work)
    const flash = t => { const old = sb.textContent; sb.textContent = t; setTimeout(() => { if (sb.textContent === t) sb.textContent = old; }, 1500); };
    term.onSelectionChange(() => {
      const t = term.getSelection(); if (!t) return;
      copyText(t).then(ok => { if (ok) flash(`Copied ${t.length} character(s)`); });
    });
    $('.sutra-term', s.pane).addEventListener('contextmenu', async e => {
      e.preventDefault();
      if (s.state !== 'live') return;
      const t = await readText();
      if (t) { term.paste(t); flash(`Pasted ${t.length} character(s)`); }
      term.focus();
    });
    term.onResize(({ cols, rows }) => send({ t: 'r', cols, rows }));
    s.close = () => {  // closing the tab on purpose ends the session (unless it moved to another browser tab)
      clearInterval(ping);
      if (!s.forget) send({ t: 'close' });
      try { ws.close(); } catch (e) { /* gone */ }
      term.dispose();
    };
    const sftp = makeSftp(s, $('.sutra-sftp', s.pane), send, doFit);
    $('.sb-sftp', s.pane).addEventListener('click', () => sftp.toggle());
  }

  // ------------------------------------------------------------------ clipboard helpers
  async function copyText(t) {
    if (APP && APP.setClipboard) { try { APP.setClipboard(t); return true; } catch (e) { /* old app */ } }
    try { await navigator.clipboard.writeText(t); return true; } catch (e) { /* not allowed: fall back */ }
    const ta = document.createElement('textarea'), act = document.activeElement;
    ta.value = t; ta.style.cssText = 'position:fixed;left:-9999px;top:0'; document.body.appendChild(ta); ta.select();
    let ok = false; try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    ta.remove(); if (act && act.focus) act.focus();
    return ok;
  }
  async function readText() {
    if (APP && APP.getClipboard) { try { return APP.getClipboard() || ''; } catch (e) { /* old app */ } }
    try { if (navigator.clipboard?.readText) return await navigator.clipboard.readText(); } catch (e) { /* denied */ }
    // the browser does not let the page read the clipboard (plain http, or permission denied): ask once
    return window.prompt('Your browser does not allow reading the clipboard here. Paste the text (Ctrl+V) and press OK:', '') || '';
  }

  // ------------------------------------------------------------------ SFTP panel (rides on the SSH WebSocket)
  function makeSftp(s, el, send, refit) {
    let path = '', rid = 0, started = false, items = [], sortBy = 'name', sortDir = 1;
    const waiting = new Map();
    const req = (op, extra = {}) => new Promise((resolve, reject) => {
      const id = ++rid;
      waiting.set(id, { resolve, reject, chunks: [] });
      send({ t: 'sftp', id, op, ...extra });
    });
    const join = (a, b) => (b.startsWith('/') ? b : (a.endsWith('/') ? a : a + '/') + b);
    const parent = p => (p === '/' ? '/' : p.replace(/\/[^/]+\/?$/, '') || '/');
    const size = n => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
    const when = t => { const d = new Date(t * 1000), now = new Date();
      return d.toDateString() === now.toDateString() ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
        : d.toLocaleDateString([], { year: d.getFullYear() === now.getFullYear() ? undefined : '2-digit', month: 'short', day: 'numeric' }); };
    // collapsed by default: a slim handle at the right edge; the listing starts on first open
    el.innerHTML = '<button type="button" class="sftp-handle" title="Show / hide the SFTP file browser"><i class="bi bi-chevron-double-left"></i><span>SFTP</span></button>' +
      '<div class="sftp-body"><div class="sftp-head"><div class="d-flex align-items-center gap-1"><i class="bi bi-folder2-open"></i><b class="small">SFTP</b>' +
      '<span class="ms-auto btn-group btn-group-sm">' +
      '<button type="button" class="btn btn-outline-secondary" data-a="up" title="Parent folder"><i class="bi bi-arrow-up"></i></button>' +
      '<button type="button" class="btn btn-outline-secondary" data-a="home" title="Home folder"><i class="bi bi-house"></i></button>' +
      '<button type="button" class="btn btn-outline-secondary" data-a="refresh" title="Refresh"><i class="bi bi-arrow-clockwise"></i></button>' +
      '<button type="button" class="btn btn-outline-secondary" data-a="mkdir" title="New folder"><i class="bi bi-folder-plus"></i></button>' +
      '<button type="button" class="btn btn-outline-secondary" data-a="upload" title="Upload files (or drop them here)"><i class="bi bi-upload"></i></button>' +
      '<button type="button" class="btn btn-outline-secondary" data-a="hide" title="Collapse to the right edge"><i class="bi bi-chevron-double-right"></i></button></span></div>' +
      '<input class="form-control form-control-sm mt-1 font-monospace sftp-path" spellcheck="false"></div>' +
      '<div class="sftp-cols"><button type="button" data-sort="name" class="c-nm">Name</button><button type="button" data-sort="size" class="c-sz">Size</button>' +
      '<button type="button" data-sort="mtime" class="c-tm">Modified</button></div>' +
      '<div class="sftp-list"><div class="small text-secondary p-2">Waiting for the SSH login…</div></div>' +
      '<div class="sftp-status small text-secondary"></div><input type="file" multiple class="d-none"></div>';
    const list = $('.sftp-list', el), pathIn = $('.sftp-path', el), status = $('.sftp-status', el), fileIn = $('input[type=file]', el);
    const say = (t, bad) => { status.textContent = t; status.classList.toggle('text-danger', !!bad); };

    function render() {  // folders first, then the chosen column (click again to reverse)
      const key = { name: it => it.name.toLowerCase(), size: it => it.size || 0, mtime: it => it.mtime || 0 }[sortBy];
      const sorted = [...items].sort((a, b) => (b.dir - a.dir) || ((key(a) > key(b) ? 1 : key(a) < key(b) ? -1 : 0) * sortDir) ||
        a.name.localeCompare(b.name));
      el.querySelectorAll('[data-sort]').forEach(b => {
        b.classList.toggle('on', b.dataset.sort === sortBy);
        b.dataset.dir = b.dataset.sort === sortBy ? (sortDir > 0 ? 'asc' : 'desc') : '';
      });
      list.innerHTML = '';
      if (path !== '/') list.insertAdjacentHTML('beforeend', '<div class="sftp-row" data-dir="1" data-name=".."><i class="bi bi-arrow-90deg-up"></i><span class="nm">..</span></div>');
      sorted.forEach(it => list.insertAdjacentHTML('beforeend',
        `<div class="sftp-row" data-dir="${it.dir ? 1 : ''}" data-name="${esc(it.name)}" title="${esc(it.mode)}  ${new Date(it.mtime * 1000).toLocaleString()}">` +
        `<i class="bi bi-${it.dir ? 'folder-fill text-warning' : it.link ? 'link-45deg' : 'file-earmark'}"></i><span class="nm">${esc(it.name)}</span>` +
        `<span class="sz">${it.dir ? '' : size(it.size)}</span><span class="tm">${it.mtime ? when(it.mtime) : ''}</span><span class="acts">` +
        (it.dir ? '' : '<button type="button" data-x="get" title="Download"><i class="bi bi-download"></i></button>') +
        '<button type="button" data-x="ren" title="Rename / move"><i class="bi bi-pencil"></i></button>' +
        '<button type="button" data-x="del" title="Delete"><i class="bi bi-trash"></i></button></span></div>'));
    }
    async function ls(p) {
      try {
        const r = await req('ls', { path: p });
        path = r.path; pathIn.value = path; items = r.items;
        render();
        say(`${r.items.length} item(s)`);
      } catch (e) { say(e.message, true); }
    }
    async function download(name) {
      const p = join(path, name);
      say(`Downloading ${name}…`);
      try {
        const r = await req('get', { path: p });
        const blob = new Blob(r.chunks.map(c => Uint8Array.from(atob(c), ch => ch.charCodeAt(0))));
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click();
        setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
        say(`Downloaded ${name} (${size(blob.size)})`);
      } catch (e) { say(e.message, true); }
    }
    async function upload(files) {
      const CH = 192 * 1024;
      for (const f of files) {
        const dest = join(path, f.name);
        try {
          const buf = new Uint8Array(await f.arrayBuffer());
          let off = 0;
          do {
            const part = buf.subarray(off, off + CH);
            let bin = '';
            for (let i = 0; i < part.length; i += 0x8000) bin += String.fromCharCode.apply(null, part.subarray(i, i + 0x8000));
            await req('put', { path: dest, offset: off, data: btoa(bin), last: off + part.length >= buf.length });
            off += part.length;
            say(`Uploading ${f.name}: ${Math.round((off / Math.max(buf.length, 1)) * 100)}%`);
          } while (off < buf.length);
          say(`Uploaded ${f.name} (${size(buf.length)})`);
        } catch (e) { say(`${f.name}: ${e.message}`, true); return ls(path); }
      }
      ls(path);
    }
    el.addEventListener('click', async e => {
      const a = e.target.closest('[data-a]')?.dataset.a;
      if (a === 'up') ls(parent(path));
      else if (a === 'home') ls('.');
      else if (a === 'refresh') ls(path);
      else if (a === 'upload') fileIn.click();
      else if (a === 'hide') toggle(false);
      const sb = e.target.closest('[data-sort]')?.dataset.sort;
      if (sb) { if (sb === sortBy) sortDir = -sortDir; else { sortBy = sb; sortDir = sb === 'name' ? 1 : -1; } render(); return; }
      if (e.target.closest('.sftp-handle')) return toggle();
      else if (a === 'mkdir') {
        const n = prompt('New folder name'); if (!n) return;
        try { await req('mkdir', { path: join(path, n) }); ls(path); } catch (er) { say(er.message, true); }
      }
      const row = e.target.closest('.sftp-row'), x = e.target.closest('[data-x]')?.dataset.x;
      if (!row || !x) return;
      const name = row.dataset.name, p = join(path, name);
      try {
        if (x === 'get') download(name);
        else if (x === 'ren') {
          const to = prompt('Rename / move to', name); if (!to || to === name) return;
          await req('rename', { path: p, to: join(path, to) }); ls(path);
        } else if (x === 'del' && confirm(`Delete ${row.dataset.dir ? 'folder (must be empty)' : 'file'} ${name}?`)) {
          await req(row.dataset.dir ? 'rmdir' : 'rm', { path: p }); ls(path);
        }
      } catch (er) { say(er.message, true); }
    });
    list.addEventListener('dblclick', e => {
      const row = e.target.closest('.sftp-row'); if (!row) return;
      if (row.dataset.dir) ls(row.dataset.name === '..' ? parent(path) : join(path, row.dataset.name));
      else download(row.dataset.name);
    });
    pathIn.addEventListener('keydown', e => { if (e.key === 'Enter') ls(pathIn.value.trim() || '.'); });
    fileIn.addEventListener('change', () => { upload([...fileIn.files]); fileIn.value = ''; });
    el.addEventListener('dragover', e => { e.preventDefault(); el.classList.add('drop'); });
    el.addEventListener('dragleave', () => el.classList.remove('drop'));
    el.addEventListener('drop', e => { e.preventDefault(); el.classList.remove('drop'); if (started) upload([...e.dataTransfer.files]); });
    let ready = false;  // SSH login done: the SFTP subsystem may be used
    function toggle(open) {
      const show = open ?? el.classList.contains('collapsed');
      el.classList.toggle('collapsed', !show);
      $('.sftp-handle i', el).className = `bi bi-chevron-double-${show ? 'right' : 'left'}`;
      if (show && ready && !started) { started = true; ls('.'); }
      refit();
    }
    return {
      toggle,
      start() { ready = true; if (!el.classList.contains('collapsed') && !started) { started = true; ls('.'); } },
      reply(m) {
        const w = waiting.get(m.id); if (!w) return;
        if (!m.ok) { waiting.delete(m.id); w.reject(new Error(m.error || 'failed')); return; }
        if (m.chunk !== undefined) { w.chunks.push(m.chunk); say(`Downloading… ${size(w.chunks.length * 262144)} of ${size(m.size || 0)}`); return; }
        waiting.delete(m.id);
        w.resolve({ ...m, chunks: w.chunks });
      },
    };
  }

  // ------------------------------------------------------------------ RDP / VNC (Apache Guacamole)
  let guacLib = null;
  const loadGuac = () => (guacLib ??= import('/static/vendor/guacamole-common-1.5.0.min.js').then(m => m.default));

  async function openGuac(o) {
    const s = newTab(o);
    s.pane.tabIndex = 0;
    s.pane.innerHTML = '<div class="sutra-guac"><div class="sutra-guac-display"></div></div>' +
      '<div class="sutra-statusbar"><span class="sb-text">Connecting…</span><span class="ms-auto d-flex align-items-center gap-3">' +
      '<span class="sb-mem"></span><span class="sb-idle-slot"></span>' +
      '<button type="button" class="btn btn-link btn-sm p-0 sb-clip" title="Send text to the remote clipboard / see what was copied there"><i class="bi bi-clipboard"></i> Clipboard</button>' +
      '<button type="button" class="btn btn-link btn-sm p-0 sb-cad" title="Send Ctrl+Alt+Del"><i class="bi bi-keyboard"></i> Ctrl+Alt+Del</button>' +
      '<button type="button" class="btn btn-link btn-sm p-0 sb-full" title="Full screen"><i class="bi bi-arrows-fullscreen"></i></button></span></div>' +
      '<div class="sutra-clip d-none"><textarea class="form-control form-control-sm font-monospace" rows="3" placeholder="Text here is sent to the remote clipboard; text copied on the remote side shows up here."></textarea>' +
      '<button type="button" class="btn btn-baak btn-sm mt-1">Send to remote clipboard</button></div>';
    const sb = $('.sb-text', s.pane), area = $('.sutra-guac', s.pane), holder = $('.sutra-guac-display', s.pane);
    let client = null, keyboard = null, closed = false;
    s.close = () => {  // closing the tab on purpose ends the session (client.disconnect sends "disconnect")
      closed = true;
      if (keyboard) { keyboard.onkeydown = keyboard.onkeyup = null; }
      if (client) { if (s.forget) { try { tunnel.disconnect(); } catch (e) { /* gone */ } } else client.disconnect(); }
    };
    const fail = msg => {
      if (closed || leaving || s.forget) return;
      closed = true; sb.textContent = msg;
      if (/another browser tab/.test(msg)) { s.forget = true; ended(s, 'This session is now shown in another browser tab', false, true); }
      else ended(s, msg, true);
    };
    let G;
    try { G = await loadGuac(); } catch (e) { return fail('Could not load the remote-desktop viewer (guacamole-common-js).'); }
    let ticket = '';
    if (o.attach) o.sid = o.attach;
    else try {
      const fd = new FormData();
      Object.entries({ csrf_token: D.csrf, host: o.host.id, protocol: o.protocol, cred: o.cred, username: o.username,
        password: o.password, domain: o.domain, port: o.port || '' }).forEach(([k, v]) => fd.append(k, v ?? ''));
      o.password = '';
      const r = await fetch('/sutra/guac/ticket', { method: 'POST', body: fd, credentials: 'same-origin' });
      const j = await r.json().catch(() => ({}));
      if (!r.ok || !j.ticket) return fail(`Not allowed: ${j.error || r.status}`);
      ticket = j.ticket; o.sid = j.session;
    } catch (e) { return fail(`Could not start the session: ${e.message}`); }
    if (closed) return;

    const tunnel = new G.WebSocketTunnel('/sutra/ws/guac');
    client = new G.Client(tunnel);
    const display = client.getDisplay();
    holder.appendChild(display.getElement());
    const rescale = () => {
      const w = display.getWidth(), h = display.getHeight();
      if (!w || !h) return;
      display.scale(Math.min(area.clientWidth / w, area.clientHeight / h, 1));
    };
    display.onresize = rescale;
    const codeText = st => (st.message && !/^\d+$/.test(st.message) ? st.message : GUAC_CODES[st.code] || `error ${st.code}`);
    client.onstatechange = st => {
      if (st === 3) {
        setState(s, 'live', 'connected');
        sb.textContent = `${o.protocol.toUpperCase()} · ${o.host.address}${o.attach ? ' · shown again' : ''}`;
        idlePicker(s, $('.sb-idle-slot', s.pane));
        s.pane.focus();
      } else if (st === 5 && !closed && !leaving && !s.forget) { closed = true; ended(s, 'Remote desktop disconnected', false); sb.textContent = 'disconnected'; }
    };
    client.onerror = st => fail(`Session ended: ${codeText(st)}`);
    tunnel.onerror = st => fail(`Connection failed: ${codeText(st)}`);

    const mouse = new G.Mouse(display.getElement());
    mouse.onEach(['mousedown', 'mouseup', 'mousemove'], e => { if (s.state === 'live') client.sendMouseState(e.state, true); });
    if (TOUCH) {  // finger = mouse pointer: tap = click, long press = right click, tap + touch again and move = drag
      const touch = new G.Mouse.Touchscreen(display.getElement());
      touch.onEach(['mousedown', 'mouseup', 'mousemove'], e => { if (s.state === 'live') client.sendMouseState(e.state, true); });
    }
    display.getElement().addEventListener('mousedown', () => s.pane.focus());
    keyboard = new G.Keyboard(s.pane);
    keyboard.onkeydown = k => { if (s.state === 'live' && !e2c(document.activeElement)) client.sendKeyEvent(1, k); return e2c(document.activeElement); };
    keyboard.onkeyup = k => { if (s.state === 'live') client.sendKeyEvent(0, k); };
    function e2c(el) { return !!el && el.tagName === 'TEXTAREA'; }  // typing into the clipboard box stays local
    if (TOUCH) {
      // phone keyboard: an invisible text box catches what is typed (also word suggestions) and sends it as keys
      const tap = (k, m = mods.list()) => { if (s.state !== 'live') return; m.forEach(x => client.sendKeyEvent(1, x)); client.sendKeyEvent(1, k); client.sendKeyEvent(0, k); m.reverse().forEach(x => client.sendKeyEvent(0, x)); mods.clear(); };
      const sym = ch => (ch === '\n' ? 0xFF0D : ch === '\t' ? 0xFF09 : ch.codePointAt(0) < 0x100 ? ch.codePointAt(0) : 0x01000000 | ch.codePointAt(0));
      const mods = { ctrl: false, alt: false, list() { return [this.ctrl && 0xFFE3, this.alt && 0xFFE9].filter(Boolean); },
        clear() { this.ctrl = this.alt = false; s.pane.querySelectorAll('.sutra-keybar .on').forEach(b => b.classList.remove('on')); } };
      const ime = document.createElement('textarea');
      ime.className = 'sutra-ime'; ime.setAttribute('autocapitalize', 'off'); ime.setAttribute('autocomplete', 'off'); ime.spellcheck = false;
      const BASE = '\u200b'.repeat(8);
      let last = BASE, composing = false;
      const resetIme = () => { ime.value = last = BASE; try { ime.setSelectionRange(BASE.length, BASE.length); } catch (e) { /* hidden */ } };
      ime.addEventListener('compositionstart', () => { composing = true; });
      ime.addEventListener('compositionend', () => { composing = false; if (ime.value.length < BASE.length || ime.value.length > 200) resetIme(); });
      ime.addEventListener('input', () => {
        const v = ime.value; let i = 0;
        while (i < v.length && i < last.length && v[i] === last[i]) i++;
        for (let n = last.length - i; n > 0; n--) tap(0xFF08);
        [...v.slice(i)].forEach(ch => tap(sym(ch)));
        last = v;
        if (!composing && (v.length < BASE.length || v.length > 200 || v.endsWith('\n'))) resetIme();
      });
      resetIme();
      area.appendChild(ime);
      const KS = { esc: 0xFF1B, tab: 0xFF09, left: 0xFF51, up: 0xFF52, right: 0xFF53, down: 0xFF54, home: 0xFF50, end: 0xFF57,
        pgup: 0xFF55, pgdn: 0xFF56, win: 0xFFEB, del: 0xFFFF, enter: 0xFF0D };
      $('.sutra-statusbar', s.pane).before(keyBar(BAR_KEYS.concat([['win', 'Win'], ['del', 'Del'], ['enter', '⏎', 'Enter']]), (k, b) => {
        if (k === 'kbd') { resetIme(); ime.focus(); return; }
        if (k === 'ctrl' || k === 'alt') { mods[k] = !mods[k]; b.classList.toggle('on', mods[k]); return; }
        tap(KS[k]);
      }));
    }

    // clipboard both ways
    const clip = $('.sutra-clip textarea', s.pane);
    $('.sb-clip', s.pane).addEventListener('click', () => $('.sutra-clip', s.pane).classList.toggle('d-none'));
    $('.sutra-clip button', s.pane).addEventListener('click', () => {
      const st = client.createClipboardStream('text/plain'), w = new G.StringWriter(st);
      w.sendText(clip.value); w.sendEnd(); sb.textContent = 'Clipboard sent'; s.pane.focus();
    });
    client.onclipboard = (stream, mimetype) => {
      if (!/^text\//.test(mimetype)) return;
      const r = new G.StringReader(stream); let text = '';
      r.ontext = t => { text += t; };
      r.onend = () => { clip.value = text; navigator.clipboard?.writeText(text).catch(() => {}); };
    };
    $('.sb-cad', s.pane).addEventListener('click', () => {
      [0xFFE3, 0xFFE9, 0xFFFF].forEach(k => client.sendKeyEvent(1, k)); [0xFFFF, 0xFFE9, 0xFFE3].forEach(k => client.sendKeyEvent(0, k));
    });
    $('.sb-full', s.pane).addEventListener('click', () => (document.fullscreenElement ? document.exitFullscreen() : s.pane.requestFullscreen()));

    let rt = null;
    new ResizeObserver(() => {
      clearTimeout(rt);
      rt = setTimeout(() => {
        if (!s.pane.classList.contains('active') || s.state !== 'live') return rescale();
        client.sendSize(Math.max(320, area.clientWidth), Math.max(200, area.clientHeight));
        rescale();
      }, 250);
    }).observe(area);
    s.onShow = () => { rescale(); s.pane.focus(); };
    window.addEventListener('blur', () => keyboard && keyboard.reset());
    const w = Math.max(640, area.clientWidth), h = Math.max(400, area.clientHeight);
    client.connect(`${o.attach ? 'attach=' + encodeURIComponent(o.attach) : 'ticket=' + encodeURIComponent(ticket)}&width=${w}&height=${h}&dpi=96`);
  }

  // ------------------------------------------------------------------ start
  emptyEl.classList.toggle('d-none', sessions.size > 0);
  // server memory per tab (and in the status bar), refreshed every 15 s
  const mb = b => (b >= 1073741824 ? `${(b / 1073741824).toFixed(2)} GB` : `${Math.max(0.1, b / 1048576).toFixed(b < 10485760 ? 1 : 0)} MB`);
  async function refreshMem() {
    if (document.hidden || !sessions.size) return;
    try {
      const j = await (await fetch('/sutra/api/sessions?mine=1', { credentials: 'same-origin' })).json();
      const by = new Map(j.sessions.map(x => [x.id, x]));
      sessions.forEach(s => {
        const x = by.get(s.opts.sid), el = s.tab.querySelector('.sutra-tab-mem');
        if (!x || !x.mem || s.state !== 'live') { el.textContent = ''; return; }
        el.textContent = mb(x.mem);
        const title = `Memory on the Baak SHOILI server: ${mb(x.mem)} (${x.mem_note})`;
        el.title = title;
        const sbm = s.pane.querySelector('.sb-mem');
        if (sbm) { sbm.innerHTML = `<i class="bi bi-memory"></i> ${mb(x.mem)}`; sbm.title = title; }
      });
    } catch (e) { /* offline */ }
  }
  setInterval(refreshMem, 15000);
  setTimeout(refreshMem, 4000);
  document.addEventListener('visibilitychange', refreshMem);

  // sessions still running from an earlier visit (or another browser tab) come back as tabs
  fetch('/sutra/api/sessions?mine=1', { credentials: 'same-origin' }).then(r => (r.ok ? r.json() : { sessions: [] })).then(j => {
    if (typeof j.can_idle === 'boolean') D.can_idle = j.can_idle;
    j.sessions.forEach(x => reattach({
      host: hostById(x.host_id) || { id: x.host_id, name: x.host, address: '' }, protocol: x.protocol, attach: x.id, sid: x.id,
      cred: 0, username: x.login, sftp: x.sftp, log: !!x.log, idle: x.idle_minutes,
    }));
    if (j.sessions.length && current !== null) activate(current);
  }).catch(() => {});
  if (D.open_host && hostById(D.open_host)) openDialog(D.open_host, D.open_protocol || undefined);
  else if (!D.hosts.length) emptyEl.querySelector('.small').textContent = 'No hosts you may connect to yet. Ask an administrator for Baakkalap access.';
})();
