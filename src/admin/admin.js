'use strict';

const OUTCOMES = { allowed: 'Allowed', prompted: 'Asked to log in', rejected: 'Failed login' };
const AUTH_TYPES = {
  ClientIp: 'Known IP', BasicAuth: 'Password',
  BypassTokenQuery: 'Token in ?token=', BypassTokenHeader: 'Token in header', BypassTokenPath: 'Token in path',
};
const $ = (selector) => document.querySelector(selector);
const main = $('main');
const number = new Intl.NumberFormat();
const compact = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 });
const big = (n) => (n < 10000 ? number : compact).format(n);
const time = (ts, options = { dateStyle: 'medium', timeStyle: 'medium' }) =>
  new Intl.DateTimeFormat(undefined, options).format(ts * 1000);

// Every value goes in as a text node or attribute: hosts, paths and usernames come from strangers.
function build(node, props, children) {
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === false) continue;
    if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? '' : value);
  }
  node.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}
const h = (tag, props, ...children) => build(document.createElement(tag), props, children);
const s = (tag, props, ...children) =>
  build(document.createElementNS('http://www.w3.org/2000/svg', tag), props, children);

function notify(message, isError = false) {
  const notice = $('#notice');
  notice.textContent = message;
  notice.classList.toggle('error', isError);
  notice.hidden = !message;
}

async function api(path, options) {
  const response = await fetch(`api/${path}`, options);
  if (!response.ok) throw new Error((await response.text()) || `Request failed (${response.status})`);
  return response.status === 204 ? null : response.json();
}

async function act(body, done) {
  try {
    await api('action', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-rauthy-admin': '1' },
      body: JSON.stringify(body),
    });
  } catch (error) {
    notify(error.message, true);
    return false;
  }
  notify(done);
  await render();
  return true;
}

function confirmThen(title, text, label, action) {
  return () => {
    const dialog = $('#confirm');
    $('#confirm-title').textContent = title;
    $('#confirm-text').textContent = text;
    $('#confirm-ok').textContent = label;
    dialog.returnValue = '';
    dialog.onclose = () => { if (dialog.returnValue === 'ok') action(); };
    dialog.showModal();
  };
}

function table(headings, rows, empty) {
  if (!rows.length) return h('p', { class: 'muted' }, empty);
  return h('div', { class: 'scroll' }, h('table', null,
    h('thead', null, h('tr', null, headings.map((t) =>
      h('th', { scope: 'col', class: t.startsWith('#') ? 'num' : undefined }, t.replace('#', ''))))),
    h('tbody', null, rows.map((cells) => h('tr', null, cells.map((c) => c instanceof Element && c.tagName === 'TD' ? c : h('td', null, c)))))));
}
const num = (n) => h('td', { class: 'num' }, number.format(n));
const when = (ts) => h('td', { class: 'time' }, ts ? time(ts) : '—');
const outcomeLabel = (key) => h('span', null, h('span', { class: `key ${key}` }), OUTCOMES[key]);

function onSubmit(handler) {
  return (event) => {
    event.preventDefault();
    handler(Object.fromEntries(new FormData(event.target)), event.target);
  };
}

/* ---------- Overview ---------- */

let hours = 24;

function niceMax(value) {
  const power = 10 ** Math.floor(Math.log10(Math.max(value, 4)));
  return [1, 2, 4, 6, 8, 10].map((m) => m * power).find((m) => m >= value && m >= 4);
}

function showTooltip(target, bucket, label) {
  const tooltip = $('#tooltip');
  tooltip.replaceChildren(h('div', { class: 'muted' }, label), ...Object.keys(OUTCOMES).map((key) =>
    h('div', null, h('span', { class: `key ${key}` }), h('strong', null, number.format(bucket[key])), ` ${OUTCOMES[key]}`)));
  tooltip.hidden = false;
  const box = target.getBoundingClientRect();
  const left = Math.min(box.right + 8, innerWidth - tooltip.offsetWidth - 8);
  tooltip.style.left = `${Math.max(8, left)}px`;
  tooltip.style.top = `${Math.max(8, box.top)}px`;
}

function chart(stats, width) {
  const height = 240, left = 48, bottom = 24, top = 10;
  const plot = height - bottom - top;
  const total = (b) => b.allowed + b.prompted + b.rejected;
  const max = niceMax(Math.max(...stats.buckets.map(total)));
  const slot = (width - left) / stats.buckets.length;
  const bar = Math.min(24, Math.max(2, slot - 4));
  const y = (value) => top + plot * (1 - value / max);
  const daily = stats.bucket_seconds >= 86400;
  const label = (ts) => time(ts, daily ? { month: 'short', day: 'numeric' }
    : hours > 24 ? { weekday: 'short', hour: 'numeric' } : { hour: 'numeric', minute: '2-digit' });
  const every = Math.ceil(stats.buckets.length / Math.max(2, Math.floor((width - left) / 90)));

  const svg = s('svg', { viewBox: `0 0 ${width} ${height}`, height, role: 'group', 'aria-label': 'Requests over time' });
  for (let i = 0; i <= 4; i++) {
    const value = (max / 4) * i;
    svg.append(
      s('line', { x1: left, x2: width, y1: y(value), y2: y(value), class: i ? 'grid' : 'base' }),
      s('text', { x: left - 8, y: y(value) + 4, 'text-anchor': 'end' }, big(value)));
  }
  stats.buckets.forEach((bucket, i) => {
    const x = left + i * slot + (slot - bar) / 2;
    const range = `${label(bucket.ts)} to ${label(bucket.ts + stats.bucket_seconds)}`;
    const shown = Object.keys(OUTCOMES).filter((key) => bucket[key]);
    const group = s('g', { class: 'column' });
    let base = height - bottom;
    shown.forEach((key, index) => {
      const size = (bucket[key] / max) * plot;
      const isTop = index === shown.length - 1;
      const visible = Math.max(1, size - (isTop ? 0 : 2));
      const r = isTop ? Math.min(4, bar / 2, visible) : 0;
      const tip = base - visible;
      group.append(s('path', { class: key, d:
        `M${x},${base}V${tip + r}Q${x},${tip} ${x + r},${tip}H${x + bar - r}Q${x + bar},${tip} ${x + bar},${tip + r}V${base}Z` }));
      base -= size;
    });
    const hide = () => { $('#tooltip').hidden = true; };
    const show = (event) => showTooltip(event.target, bucket, range);
    group.append(s('rect', {
      class: 'hit', x: left + i * slot, y: top, width: slot, height: plot, tabindex: '0', role: 'img',
      'aria-label': `${range}: ${Object.keys(OUTCOMES).map((k) => `${bucket[k]} ${OUTCOMES[k]}`).join(', ')}`,
      onpointerenter: show, onpointerleave: hide, onfocus: show, onblur: hide,
    }));
    svg.append(group);
    if (i % every === 0 && x + 60 < width) {
      svg.append(s('text', { x: left + i * slot, y: height - 6 }, label(bucket.ts)));
    }
  });
  return svg;
}

function bars(items, key, empty) {
  if (!items.length) return h('p', { class: 'muted' }, empty);
  const max = Math.max(...items.map((item) => item.count));
  return h('div', { class: 'bars' }, items.flatMap((item) => {
    const bar = h('span', { class: `bar ${key}` });
    bar.style.width = `${(item.count / max) * 75}%`;
    return [h('span', { class: 'name' }, item.name || '(no host)'), h('span', { class: 'track' }, bar, number.format(item.count))];
  }));
}

async function overview() {
  const stats = await api(`stats?hours=${hours}`);
  const tile = (label, value) => h('section', null, h('div', { class: 'muted' }, label), h('div', { class: 'tile-value' }, big(value)));
  const range = h('select', { onchange: (e) => { hours = Number(e.target.value); render(); } },
    [[24, 'Last 24 hours'], [168, 'Last 7 days'], [720, 'Last 30 days']].map(([value, text]) =>
      h('option', { value, selected: value === hours }, text)));
  const plot = h('div');
  const draw = () => plot.isConnected && plot.replaceChildren(chart(stats, Math.max(300, plot.clientWidth)));
  requestAnimationFrame(draw);
  window.onresize = draw;

  return [
    h('div', { class: 'row' }, h('label', null, 'Time range', range), h('button', { onclick: () => render() }, 'Refresh')),
    h('div', { class: 'tiles' },
      tile('Allowed requests', stats.totals.allowed), tile('Failed logins', stats.totals.rejected),
      tile('Asked to log in', stats.totals.prompted), tile('Allowed IPs seen', stats.unique_ips)),
    h('section', null, h('h2', null, 'Requests over time'),
      h('div', { class: 'legend' }, Object.keys(OUTCOMES).map(outcomeLabel)), plot,
      h('details', null, h('summary', null, 'Show as table'),
        table(['From', ...Object.values(OUTCOMES).map((t) => `#${t}`)],
          stats.buckets.map((b) => [when(b.ts), num(b.allowed), num(b.prompted), num(b.rejected)]), ''))),
    h('div', { class: 'columns' },
      h('section', null, h('h2', null, 'Users'),
        table(['User', '#Requests', '#IPs', 'Last seen'],
          stats.users.map((u) => [h('a', { href: `#log?q=${encodeURIComponent(u.user)}` }, u.user), num(u.requests), num(u.ips), when(u.last_seen)]),
          'No signed-in requests in this period.')),
      h('section', null, h('h2', null, 'How requests were allowed'),
        bars(stats.auth_types.map((t) => ({ ...t, name: AUTH_TYPES[t.name] || t.name })), 'allowed', 'No allowed requests in this period.')),
      h('section', null, h('h2', null, 'Allowed requests by host'), bars(stats.hosts, 'allowed', 'No allowed requests in this period.')),
      h('section', null, h('h2', null, 'Failed logins by IP'), bars(stats.rejected_ips, 'rejected', 'No failed logins in this period.'))),
  ];
}

/* ---------- Access log ---------- */

async function accessLog(params) {
  const q = params.get('q') || '';
  const outcome = params.get('outcome') || '';
  const fetchPage = (before) =>
    api(`log?${new URLSearchParams({ q, outcome, ...(before ? { before } : {}) })}`);
  const cells = (row) => [
    when(row.ts), outcomeLabel(row.outcome), row.user || '—', h('code', null, row.ip || 'unknown'),
    h('td', { class: 'path', title: row.user_agent }, h('code', null, row.host + row.path)),
    row.auth_type ? AUTH_TYPES[row.auth_type] || row.auth_type : '—',
  ];
  const headings = ['Time', 'Result', 'User', 'IP', 'Address', 'Allowed by'];
  let rows = await fetchPage();
  const list = table(headings, rows.map(cells), q || outcome ? 'Nothing matches this filter.' : 'No requests logged yet.');
  const more = h('button', { hidden: rows.length < 100, onclick: async () => {
    try {
      rows = await fetchPage(rows.at(-1).id);
      list.querySelector('tbody').append(...table(headings, rows.map(cells), '').querySelectorAll('tbody tr'));
      more.hidden = rows.length < 100;
    } catch (error) { notify(error.message, true); }
  } }, 'Show older');

  return [
    h('form', { class: 'row', onsubmit: onSubmit((data) => {
      const next = `#log?${new URLSearchParams(data)}`;
      if (location.hash === next) render(); else location.hash = next;
    }) },
      h('label', { class: 'grow' }, 'Search user, IP, host or path', h('input', { name: 'q', type: 'search', value: q })),
      h('label', null, 'Result', h('select', { name: 'outcome' }, h('option', { value: '' }, 'All'),
        Object.entries(OUTCOMES).map(([value, text]) => h('option', { value, selected: value === outcome }, text)))),
      h('button', { class: 'primary' }, 'Search')),
    h('section', null, list, more),
  ];
}

/* ---------- Users ---------- */

const revokeNote = 'IPs already on the allow list stay signed in until you remove them.';

function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function users() {
  const state = await api('state');
  const token = h('input', { name: 'token', autocomplete: 'off', spellcheck: 'false' });
  const chip = (content, label, onclick) => h('span', { class: 'chip' }, content, h('button', { onclick, 'aria-label': label, title: label }, '✕'));
  const rows = Object.entries(state.users).map(([name, user]) => [
    h('strong', null, name),
    user.has_password ? 'Set' : '—',
    h('div', { class: 'chips' }, user.tokens.map((t) => chip(h('code', null, t.hint), `Revoke token ${t.hint} for ${name}`,
      confirmThen('Revoke this token?', `Token ${t.hint} for ${name} stops working. ${revokeNote}`, 'Revoke token',
        () => act({ action: 'delete_token', id: t.id }, 'Token revoked.'))))),
    h('div', { class: 'chips' }, user.commands.map((c, index) => chip(h('code', null, c.name ? `${c.name}: ${c.command}` : c.command),
      `Remove command ${c.name || c.command} for ${name}`,
      confirmThen('Remove this command?', `"${c.command}" will no longer run when ${name} signs in.`, 'Remove command',
        () => act({ action: 'delete_command', username: name, index, command: c.command }, 'Command removed.'))))),
    num(user.ips.length),
    h('div', { class: 'chips' },
      h('a', { href: `#log?q=${encodeURIComponent(name)}` }, 'View log'),
      h('button', { class: 'small danger', onclick: confirmThen(`Delete ${name}?`,
        `Removes the password, tokens, commands and allowed IPs for ${name}. IPs shared with other users stay allowed.`, 'Delete user',
        () => act({ action: 'delete_user', username: name }, `${name} deleted.`)) }, 'Delete')),
  ]);
  return [
    h('section', null, h('h2', null, 'Add or update a user'),
      h('form', { class: 'row', onsubmit: onSubmit((data) => act({ action: 'save_user', ...data },
        data.token ? `${data.username} saved. Copy the token now, it won't be shown again: ${data.token}` : `${data.username} saved.`)) },
        h('label', { class: 'grow' }, 'Username', h('input', { name: 'username', required: true, autocomplete: 'off' })),
        h('label', { class: 'grow' }, 'New password', h('input', { name: 'password', type: 'password', autocomplete: 'new-password' })),
        h('label', { class: 'grow' }, 'New token', token),
        h('button', { type: 'button', onclick: () => { token.value = randomToken(); } }, 'Generate token'),
        h('button', { class: 'primary' }, 'Save user')),
      h('p', { class: 'muted' }, 'A new password replaces the old one. A new token is added alongside existing ones. Add login commands with "rauthy cmd", which needs ADMIN_TOKEN set while the server is running.')),
    h('section', null, table(['User', 'Password', 'Tokens', 'Commands', '#IPs', ''], rows, 'No users yet. Add one above.')),
  ];
}

/* ---------- IPs ---------- */

async function ips() {
  const state = await api('state');
  return [
    state.ignore_ip && h('section', null, 'IGNORE_IP is on, so this list is not used to allow requests.'),
    h('section', null, h('h2', null, 'Allow an IP'),
      h('form', { class: 'row', onsubmit: onSubmit((data) => act({ action: 'add_ip', ...data }, `${data.ip} allowed.`)) },
        h('label', { class: 'grow' }, 'IP address', h('input', { name: 'ip', required: true, autocomplete: 'off' })),
        h('label', { class: 'grow' }, 'User (optional)', h('input', { name: 'username', autocomplete: 'off' })),
        h('button', { class: 'primary' }, 'Allow IP')),
      h('p', { class: 'muted' }, 'Requests from these addresses skip login. Each successful password or token login adds its IP here.')),
    h('section', null,
      table(['IP', 'Users', 'Last request', 'Expires', ''], state.ips.map(({ ip, users: names, last_seen, expires }) => [
        h('code', null, ip), names.join(', ') || '—', when(last_seen), expires ? when(expires) : 'Never',
        h('div', { class: 'chips' }, h('a', { href: `#log?q=${encodeURIComponent(ip)}` }, 'View log'),
          h('button', { class: 'small danger', onclick: confirmThen(`Remove ${ip}?`, 'Requests from this address will have to log in again.', 'Remove IP',
            () => act({ action: 'delete_ip', ip }, `${ip} removed.`)) }, 'Remove')),
      ]), 'No IPs are allowed yet.'),
      state.ips.length > 1 && h('div', { class: 'actions' }, h('button', { class: 'danger', onclick: confirmThen('Remove every IP?',
        `All ${state.ips.length} addresses will have to log in again.`, 'Remove all IPs', () => act({ action: 'clear_ips' }, 'All IPs removed.')) }, 'Remove all IPs'))),
  ];
}

/* ---------- Routing ---------- */

const VIEWS = { overview, log: accessLog, users, ips };
let renderId = 0;

async function render() {
  const id = ++renderId;
  const [name, query] = location.hash.slice(1).split('?');
  const view = VIEWS[name] ? name : 'overview';
  for (const link of document.querySelectorAll('nav a')) {
    if (link.hash === `#${view}`) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  main.setAttribute('aria-busy', 'true');
  $('#tooltip').hidden = true;
  window.onresize = null;
  try {
    const content = await VIEWS[view](new URLSearchParams(query));
    if (id === renderId) main.replaceChildren(...content.filter(Boolean));
  } catch (error) {
    if (id === renderId) notify(error.message, true);
  } finally {
    if (id === renderId) main.setAttribute('aria-busy', 'false');
  }
}

addEventListener('hashchange', () => { notify(''); render(); });
render();
