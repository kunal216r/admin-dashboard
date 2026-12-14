/* ============================================================
   Admin Dashboard — front-end application
   All mutations go through the server with CSRF protection.
   ============================================================ */
(() => {
  'use strict';

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  const state = {
    user: null,
    csrfToken: null,
    analytics: null,
    users: [],
    appData: [],
    currentView: 'overview',
    modal: { type: null, id: null },
    confirmCallback: null,
    searchTimer: null,
    lastSearch: '',
  };

  const VIEW_META = {
    overview: ['Overview', 'Dashboard'],
    analytics: ['Insights', 'Analytics'],
    users: ['Management', 'Users'],
    data: ['Management', 'Application Data'],
    security: ['Protection', 'Security Center'],
    settings: ['Account', 'Settings'],
  };

  const EVENT_ICONS = {
    login: '<path d="M10 17l5-5-5-5M15 12H3M14 3h5a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-5"/>',
    failed_login: '<path d="M12 8v5M12 16h.01M10.3 3.9L2.5 18a2 2 0 0 0 1.7 3h15.6a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/>',
    lockout: '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 7.5-2M16 15v2"/>',
  };

  /* ---------- Utilities ---------- */
  const escapeHtml = (value) =>
    String(value ?? '').replace(/[&<>"']/g, (c) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[c]));

  const number = (value) => new Intl.NumberFormat('en-US').format(Number(value) || 0);
  const money = (value) => '$' + number(Math.round(Number(value) || 0));
  const initials = (name) =>
    String(name || 'AD').split(/\s+/).slice(0, 2).map((w) => w[0] || '').join('').toUpperCase();

  function formatDate(value) {
    if (!value) return 'Never';
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? 'Unknown' : d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  }

  function timeAgo(value) {
    if (!value) return '—';
    const diff = Date.now() - new Date(value).getTime();
    const mins = Math.floor(diff / 60000);
    if (mins < 1) return 'Just now';
    if (mins < 60) return `${mins}m ago`;
    const hours = Math.floor(mins / 60);
    if (hours < 24) return `${hours}h ago`;
    const days = Math.floor(hours / 24);
    return days < 30 ? `${days}d ago` : formatDate(value);
  }

  function changeLabel(value) {
    const n = Number(value) || 0;
    const cls = n >= 0 ? 'up' : 'down';
    const arrow = n >= 0 ? '↑' : '↓';
    return `<small class="${cls}">${arrow} ${Math.abs(n)}% vs previous period</small>`;
  }

  function toast(message, type = 'info') {
    const area = $('#toast-area');
    if (!area) return;
    const icon = type === 'success'
      ? '<path d="M20 6L9 17l-5-5"/>'
      : type === 'error'
        ? '<path d="M12 8v5M12 16h.01M12 3l10 18H2z"/>'
        : '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>';
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.innerHTML = `<svg viewBox="0 0 24 24">${icon}</svg><span>${escapeHtml(message)}</span><button type="button" aria-label="Dismiss">&times;</button>`;
    $('button', el).addEventListener('click', () => el.remove());
    area.appendChild(el);
    setTimeout(() => { el.style.opacity = '0'; el.style.transform = 'translateX(16px)'; setTimeout(() => el.remove(), 220); }, 4200);
  }

  function setButtonLoading(button, loading, label) {
    if (!button) return;
    button.disabled = loading;
    if (loading) {
      button.dataset.original = button.innerHTML;
      button.innerHTML = `<span class="spin" style="display:inline-grid;place-items:center;width:16px;height:16px;border:2px solid rgba(255,255,255,.4);border-top-color:#fff;border-radius:50%"></span> Working...`;
    } else if (button.dataset.original) {
      button.innerHTML = label || button.dataset.original;
      delete button.dataset.original;
    }
  }

  function clearFieldErrors(form) {
    $$('.field-error', form).forEach((el) => { el.textContent = ''; });
    $$('input, select', form).forEach((el) => el.classList.remove('invalid'));
  }

  function showFieldErrors(form, errors) {
    clearFieldErrors(form);
    (errors || []).forEach(({ field, message }) => {
      const target = $(`[data-error-for="${field}"]`, form) || $(`[data-error-for="${field}"]`);
      if (target) target.textContent = message;
      const input = $(`[name="${field}"]`, form) || $(`#${field}`);
      if (input) input.classList.add('invalid');
    });
  }

  function showAlert(container, message, type = 'error') {
    if (!container) return;
    container.className = `alert alert-${type}`;
    container.textContent = message;
    container.hidden = false;
  }

  function hideAlert(container) {
    if (!container) return;
    container.hidden = true;
    container.textContent = '';
  }

  /* ---------- API ---------- */
  async function api(path, options = {}) {
    const method = options.method || 'GET';
    const headers = {};
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    if (state.csrfToken && !['GET', 'HEAD'].includes(method)) headers['X-CSRF-Token'] = state.csrfToken;
    let response;
    try {
      response = await fetch(path, {
        method,
        headers,
        credentials: 'same-origin',
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      });
    } catch (err) {
      throw { message: 'Unable to reach the server. Check your connection and try again.' };
    }
    let data = {};
    try { data = await response.json(); } catch (_) { /* empty response */ }
    if (!response.ok) {
      if (response.status === 401 && !path.includes('/auth/login')) {
        showLogin();
        toast('Your session expired. Please sign in again.', 'error');
      }
      throw { status: response.status, message: data.message || 'Request failed.', errors: data.errors || [] };
    }
    return data;
  }

  /* ---------- Auth screens ---------- */
  function showLogin() {
    $('#app').hidden = true;
    $('#login-screen').hidden = false;
    document.title = 'Sign in — Admin Dashboard';
  }

  function showApp() {
    $('#login-screen').hidden = true;
    $('#app').hidden = false;
    document.title = 'Admin Dashboard';
    const user = state.user || {};
    $('#header-name').textContent = user.name || 'Administrator';
    $('#header-role').textContent = user.role || 'user';
    $('#header-avatar').textContent = initials(user.name);
    $('#settings-avatar').textContent = initials(user.name);
    $('#welcome-title').textContent = `Good to see you, ${String(user.name || 'Admin').split(' ')[0]}`;
    const hash = location.hash.replace('#', '');
    navigate(VIEW_META[hash] ? hash : 'overview');
    loadAll();
  }

  async function checkSession() {
    try {
      const result = await api('/api/auth/session');
      if (result.authenticated) {
        state.user = result.user;
        state.csrfToken = result.csrfToken;
        showApp();
      } else {
        showLogin();
      }
    } catch (err) {
      showLogin();
    }
  }

  /* ---------- Navigation ---------- */
  function navigate(view) {
    if (!VIEW_META[view]) view = 'overview';
    state.currentView = view;
    $$('.view').forEach((section) => { section.hidden = section.id !== `view-${view}`; });
    $$('.nav-item').forEach((link) => link.classList.toggle('active', link.dataset.view === view));
    const [kicker, title] = VIEW_META[view];
    $('#page-kicker').textContent = kicker;
    $('#page-title').textContent = title;
    $('#user-dropdown').hidden = true;
    closeSidebar();
    if (location.hash !== `#${view}`) history.replaceState(null, '', `#${view}`);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function openSidebar() { $('#sidebar').classList.add('open'); $('#sidebar-backdrop').classList.add('show'); }
  function closeSidebar() { $('#sidebar').classList.remove('open'); $('#sidebar-backdrop').classList.remove('show'); }

  /* ---------- Data loading ---------- */
  async function loadAll() {
    try {
      await Promise.all([loadAnalytics(), loadUsers(), loadAppData()]);
      renderOverview();
      toast('Dashboard data refreshed.', 'success');
    } catch (err) {
      toast(err.message || 'Could not load dashboard data.', 'error');
    }
  }

  async function loadAnalytics() {
    const data = await api('/api/analytics');
    state.analytics = data;
    renderOverview();
    renderAnalytics();
    renderSecurity();
  }

  async function loadUsers() {
    const role = $('#user-role-filter')?.value || '';
    const status = $('#user-status-filter')?.value || '';
    const q = state.lastSearch;
    const params = new URLSearchParams();
    if (q) params.set('q', q);
    if (role) params.set('role', role);
    if (status) params.set('status', status);
    const qs = params.toString();
    state.users = await api('/api/users' + (qs ? `?${qs}` : ''));
    renderUsers();
  }

  async function loadAppData() {
    state.appData = await api('/api/app-data');
    renderData();
  }

  /* ---------- Rendering ---------- */
  function statusBadge(status) {
    const map = {
      active: ['badge-green', 'Active'],
      suspended: ['badge-red', 'Suspended'],
      maintenance: ['badge-orange', 'Maintenance'],
      disabled: ['badge-gray', 'Disabled'],
    };
    const [cls, label] = map[status] || ['badge-gray', status];
    return `<span class="badge ${cls}">${label}</span>`;
  }

  function roleBadge(role) {
    const cls = role === 'admin' ? 'badge-blue' : role === 'manager' ? 'badge-purple' : 'badge-gray';
    return `<span class="badge ${cls}" style="text-transform:capitalize">${escapeHtml(role)}</span>`;
  }

  function renderOverview() {
    const data = state.analytics;
    if (!data) return;
    const s = data.stats;
    $('#stat-users').textContent = number(s.users);
    $('#stat-users-sub').textContent = `${s.activeUsers} active accounts`;
    $('#stat-visitors').textContent = number(s.visitors);
    $('#stat-visitors-sub').outerHTML = changeLabel(s.visitorsChange).replace('<small', '<small id="stat-visitors-sub"');
    $('#stat-revenue').textContent = money(s.revenue);
    $('#stat-revenue-sub').outerHTML = changeLabel(s.revenueChange).replace('<small', '<small id="stat-revenue-sub"');
    $('#stat-failed').textContent = number(s.failedLogins);
    $('#stat-failed-sub').textContent = `${data.loginAttempts} tracked source(s)`;

    $('#overview-events').innerHTML = renderEvents(data.events.slice(0, 6));

    const tbody = $('#overview-users-table tbody');
    const users = state.users.slice(0, 5);
    tbody.innerHTML = users.length
      ? users.map((u) => `<tr>
          <td><div class="user-cell"><span class="avatar">${escapeHtml(initials(u.name))}</span><span><strong>${escapeHtml(u.name)}</strong><small>${escapeHtml(u.email)}</small></span></div></td>
          <td>${roleBadge(u.role)}</td><td>${statusBadge(u.status)}</td><td>${formatDate(u.createdAt)}</td>
        </tr>`).join('')
      : '<tr><td colspan="4" class="empty">No users found.</td></tr>';
    renderChart('visitor-chart', data.series, 'visitors', null);
  }

  function renderAnalytics() {
    const data = state.analytics;
    if (!data) return;
    const s = data.stats;
    $('#a-visitors').textContent = number(s.visitors);
    $('#a-visitors-sub').outerHTML = changeLabel(s.visitorsChange).replace('<small', '<small id="a-visitors-sub"');
    $('#a-signups').textContent = number(s.signups);
    $('#a-signups-sub').outerHTML = changeLabel(s.signupsChange).replace('<small', '<small id="a-signups-sub"');
    $('#a-revenue').textContent = money(s.revenue);
    $('#a-revenue-sub').outerHTML = changeLabel(s.revenueChange).replace('<small', '<small id="a-revenue-sub"');
    $('#a-conversion').textContent = `${s.visitors ? ((s.signups / s.visitors) * 100).toFixed(1) : '0.0'}%`;

    const tbody = $('#analytics-table tbody');
    tbody.innerHTML = data.series.slice().reverse().map((d) => {
      const conv = d.visitors ? ((d.signups / d.visitors) * 100).toFixed(1) : '0.0';
      return `<tr><td><strong>${formatDate(d.date)}</strong></td><td>${number(d.visitors)}</td><td>${number(d.signups)}</td><td>${money(d.revenue)}</td><td>${conv}%</td></tr>`;
    }).join('');
    renderChart('main-chart', data.series, 'visitors', 'signups');
  }

  function renderUsers() {
    const canDelete = state.user && state.user.role === 'admin';
    const tbody = $('#users-table tbody');
    if (!state.users.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty">No users match your filters.</td></tr>';
      $('#users-count').textContent = '0 users';
      return;
    }
    tbody.innerHTML = state.users.map((u) => {
      const locked = u.lockedUntil && new Date(u.lockedUntil) > new Date();
      const actions = `
        ${locked ? `<button class="icon-action" data-action="unlock" data-id="${u.id}" title="Unlock account"><svg viewBox="0 0 24 24"><path d="M7 11V8a5 5 0 0 1 9.6-2M4 11h12v10H4z"/></svg></button>` : ''}
        <button class="icon-action" data-action="edit-user" data-id="${u.id}" title="Edit user"><svg viewBox="0 0 24 24"><path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg></button>
        ${canDelete ? `<button class="icon-action delete" data-action="delete-user" data-id="${u.id}" title="Delete user"><svg viewBox="0 0 24 24"><path d="M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6M10 11v5M14 11v5"/></svg></button>` : ''}`;
      return `<tr>
        <td><div class="user-cell"><span class="avatar">${escapeHtml(initials(u.name))}</span><span><strong>${escapeHtml(u.name)}</strong><small>${escapeHtml(u.email)}</small></span></div></td>
        <td>${roleBadge(u.role)}</td><td>${statusBadge(u.status)}</td><td>${timeAgo(u.lastLogin)}</td>
        <td class="actions-col"><div class="row-actions">${actions}</div></td>
      </tr>`;
    }).join('');
    $('#users-count').textContent = `${state.users.length} user${state.users.length === 1 ? '' : 's'} shown`;
  }

  function renderData() {
    const canDelete = state.user && state.user.role === 'admin';
    const tbody = $('#data-table tbody');
    if (!state.appData.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty">No application records yet.</td></tr>';
      return;
    }
    tbody.innerHTML = state.appData.map((item) => {
      const actions = `<button class="icon-action" data-action="edit-data" data-id="${item.id}" title="Edit record"><svg viewBox="0 0 24 24"><path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg></button>
        ${canDelete ? `<button class="icon-action delete" data-action="delete-data" data-id="${item.id}" title="Delete record"><svg viewBox="0 0 24 24"><path d="M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6M10 11v5M14 11v5"/></svg></button>` : ''}`;
      return `<tr>
        <td class="mono">${escapeHtml(item.key)}</td><td><strong>${escapeHtml(item.label)}</strong></td>
        <td>${statusBadge(item.status)}</td><td>${number(item.value)}</td><td>${timeAgo(item.updatedAt)}</td>
        <td class="actions-col"><div class="row-actions">${actions}</div></td>
      </tr>`;
    }).join('');
  }

  function renderEvents(events) {
    if (!events || !events.length) return '<div class="empty">No activity recorded yet.</div>';
    return events.map((event) => {
      const cls = EVENT_ICONS[event.type] ? event.type : 'other';
      const icon = EVENT_ICONS[event.type] || '<path d="M12 8v5M12 16h.01M12 3l10 18H2z"/>';
      return `<div class="event">
        <span class="event-icon ${cls}"><svg viewBox="0 0 24 24">${icon}</svg></span>
        <div class="event-body"><strong>${escapeHtml(event.message)}</strong><span>${escapeHtml(event.type.replace(/_/g, ' '))}</span></div>
        <time>${timeAgo(event.createdAt)}</time>
      </div>`;
    }).join('');
  }

  function renderSecurity() {
    const data = state.analytics;
    if (!data) return;
    $('#security-events').innerHTML = renderEvents(data.events);
    $('#sec-failed').textContent = number(data.stats.failedLogins);
    $('#sec-locked').textContent = number(data.loginAttempts);
  }

  function renderSettings() {
    const u = state.user;
    if (!u) return;
    $('#settings-name').textContent = u.name;
    $('#settings-email').textContent = u.email;
    $('#settings-role').textContent = u.role;
    $('#settings-status').innerHTML = statusBadge(u.status);
    $('#settings-lastlogin').textContent = formatDate(u.lastLogin);
    $('#settings-created').textContent = formatDate(u.createdAt);
  }

  /* ---------- Charts (dependency-free SVG) ---------- */
  function renderChart(containerId, series, key1, key2) {
    const container = document.getElementById(containerId);
    if (!container || !series || !series.length) return;
    const w = 720, h = containerId === 'main-chart' ? 280 : 210;
    const pad = { l: 42, r: 14, t: 14, b: 28 };
    const values = series.flatMap((d) => [d[key1], ...(key2 ? [d[key2]] : [])]);
    const max = Math.max(...values, 1) * 1.12;
    const x = (i) => pad.l + (i * (w - pad.l - pad.r)) / Math.max(1, series.length - 1);
    const y = (v) => h - pad.b - (v / max) * (h - pad.t - pad.b);
    const line = (key) => series.map((d, i) => `${i === 0 ? 'M' : 'L'}${x(i).toFixed(1)} ${y(d[key]).toFixed(1)}`).join(' ');
    const area = `${line(key1)} L${x(series.length - 1).toFixed(1)} ${h - pad.b} L${x(0).toFixed(1)} ${h - pad.b} Z`;
    const gradientId = `grad-${containerId}`;
    const grid = [0, 1, 2, 3, 4].map((i) => {
      const gy = pad.t + (i * (h - pad.t - pad.b)) / 4;
      const label = Math.round(max * (1 - i / 4));
      return `<line class="grid-line" x1="${pad.l}" y1="${gy}" x2="${w - pad.r}" y2="${gy}"/><text class="axis-label" x="${pad.l - 8}" y="${gy + 3}" text-anchor="end">${label >= 1000 ? (label / 1000).toFixed(1) + 'k' : label}</text>`;
    }).join('');
    const step = Math.max(1, Math.ceil(series.length / 6));
    const xLabels = series.map((d, i) => i % step === 0 || i === series.length - 1
      ? `<text class="axis-label" x="${x(i)}" y="${h - 8}" text-anchor="middle">${escapeHtml(String(d.date).slice(5))}</text>` : '').join('');
    const points = series.map((d, i) => i % step === 0 || i === series.length - 1
      ? `<circle class="point" cx="${x(i)}" cy="${y(d[key1])}" r="3.2"/>` : '').join('');
    container.innerHTML = `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" role="img" aria-label="${key2 ? 'Visitors and signups' : 'Visitors'} over time">
      <defs><linearGradient id="${gradientId}" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#6366f1" stop-opacity=".28"/><stop offset="100%" stop-color="#6366f1" stop-opacity="0"/></linearGradient></defs>
      ${grid}
      <path class="area" fill="url(#${gradientId})" d="${area}"/>
      <path class="line" d="${line(key1)}"/>
      ${key2 ? `<path class="line-2" d="${line(key2)}"/>` : ''}
      ${points}${xLabels}
    </svg>`;
  }

  /* ---------- Modals ---------- */
  const selectOptions = (options, current) => options.map(([value, label]) =>
    `<option value="${value}" ${value === current ? 'selected' : ''}>${label}</option>`).join('');

  function openModal(html, title, submitLabel) {
    $('#modal-title').textContent = title;
    $('#modal-submit').textContent = submitLabel;
    $('#modal-fields').innerHTML = html;
    hideAlert($('#modal-alert'));
    $('#modal-backdrop').hidden = false;
    setTimeout(() => { const first = $('input, select', $('#modal-form')); if (first) first.focus(); }, 40);
  }

  function closeModal() {
    $('#modal-backdrop').hidden = true;
    $('#modal-fields').innerHTML = '';
    state.modal = { type: null, id: null };
  }

  function openUserModal(mode, id) {
    const user = mode === 'edit' ? state.users.find((u) => u.id === id) : null;
    if (mode === 'edit' && !user) return toast('User not found.', 'error');
    state.modal = { type: 'user-' + mode, id: mode === 'edit' ? id : null };
    const html = `
      <label class="field"><span>Full name</span><input name="name" value="${escapeHtml(user?.name || '')}" autocomplete="name" /><small class="field-error" data-error-for="name"></small></label>
      <label class="field"><span>Email address</span><input name="email" type="email" value="${escapeHtml(user?.email || '')}" autocomplete="email" /><small class="field-error" data-error-for="email"></small></label>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:14px">
        <label class="field"><span>Role</span><select name="role">${selectOptions([['user', 'User'], ['manager', 'Manager'], ['admin', 'Admin']], user?.role || 'user')}</select><small class="field-error" data-error-for="role"></small></label>
        <label class="field"><span>Status</span><select name="status">${selectOptions([['active', 'Active'], ['suspended', 'Suspended']], user?.status || 'active')}</select><small class="field-error" data-error-for="status"></small></label>
      </div>
      <label class="field"><span>${mode === 'edit' ? 'New password (optional)' : 'Password'}</span><input name="password" type="password" autocomplete="new-password" placeholder="${mode === 'edit' ? 'Leave blank to keep current password' : 'At least 8 characters'}" /><small class="field-error" data-error-for="password"></small></label>`;
    openModal(html, mode === 'edit' ? 'Edit user' : 'Add user', mode === 'edit' ? 'Save changes' : 'Create user');
  }

  function openDataModal(mode, id) {
    const item = mode === 'edit' ? state.appData.find((x) => x.id === id) : null;
    if (mode === 'edit' && !item) return toast('Record not found.', 'error');
    state.modal = { type: 'data-' + mode, id: mode === 'edit' ? id : null };
    const html = `
      <label class="field"><span>Key</span><input name="key" value="${escapeHtml(item?.key || '')}" ${mode === 'edit' ? 'disabled' : ''} placeholder="e.g. web" /><small class="field-error" data-error-for="key"></small></label>
      <label class="field"><span>Label</span><input name="label" value="${escapeHtml(item?.label || '')}" placeholder="e.g. Website Traffic" /><small class="field-error" data-error-for="label"></small></label>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:14px">
        <label class="field"><span>Status</span><select name="status">${selectOptions([['active', 'Active'], ['maintenance', 'Maintenance'], ['disabled', 'Disabled']], item?.status || 'active')}</select><small class="field-error" data-error-for="status"></small></label>
        <label class="field"><span>Value</span><input name="value" type="number" min="0" value="${item?.value ?? 0}" /><small class="field-error" data-error-for="value"></small></label>
      </div>`;
    openModal(html, mode === 'edit' ? 'Edit record' : 'Add record', mode === 'edit' ? 'Save changes' : 'Create record');
  }

  async function submitModal(event) {
    event.preventDefault();
    const form = $('#modal-form');
    const data = Object.fromEntries(new FormData(form).entries());
    // Disabled fields are not included by FormData.
    if (state.modal.type === 'data-edit') data.key = ($('[name="key"]', form)?.value || '');
    hideAlert($('#modal-alert'));
    clearFieldErrors(form);
    const submit = $('#modal-submit');
    setButtonLoading(submit, true);
    try {
      let result;
      if (state.modal.type === 'user-create') {
        result = await api('/api/users', { method: 'POST', body: data });
      } else if (state.modal.type === 'user-edit') {
        result = await api(`/api/users/${state.modal.id}`, { method: 'PUT', body: data });
      } else if (state.modal.type === 'data-create') {
        result = await api('/api/app-data', { method: 'POST', body: data });
      } else {
        result = await api(`/api/app-data/${state.modal.id}`, { method: 'PUT', body: data });
      }
      closeModal();
      toast(result && result.message ? result.message : 'Saved successfully.', 'success');
      await Promise.all([loadUsers(), loadAppData(), loadAnalytics()]);
    } catch (err) {
      showAlert($('#modal-alert'), err.message);
      showFieldErrors(form, err.errors);
    } finally {
      setButtonLoading(submit, false);
    }
  }

  function askConfirm(message, callback, buttonLabel = 'Delete') {
    $('#confirm-message').textContent = message;
    $('#confirm-ok').textContent = buttonLabel;
    state.confirmCallback = callback;
    $('#confirm-backdrop').hidden = false;
  }

  async function executeConfirm() {
    const callback = state.confirmCallback;
    state.confirmCallback = null;
    $('#confirm-backdrop').hidden = true;
    if (typeof callback === 'function') await callback();
  }

  /* ---------- Event wiring ---------- */
  function bindEvents() {
    // Login
    $('#login-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      const body = {
        email: $('#login-email').value.trim(),
        password: $('#login-password').value,
        remember: $('#remember').checked,
      };
      const clientErrors = [];
      if (!body.email) clientErrors.push({ field: 'email', message: 'Email is required.' });
      else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.email)) clientErrors.push({ field: 'email', message: 'Enter a valid email address.' });
      if (!body.password) clientErrors.push({ field: 'password', message: 'Password is required.' });
      hideAlert($('#login-alert'));
      clearFieldErrors(form);
      if (clientErrors.length) { showFieldErrors(form, clientErrors); return; }
      const submit = $('#login-submit');
      setButtonLoading(submit, true, 'Sign in securely');
      try {
        const result = await api('/api/auth/login', { method: 'POST', body });
        state.user = result.user;
        state.csrfToken = result.csrfToken;
        $('#login-password').value = '';
        showApp();
        toast(`Signed in as ${result.user.name}.`, 'success');
      } catch (err) {
        showAlert($('#login-alert'), err.message);
        showFieldErrors(form, err.errors);
      } finally {
        setButtonLoading(submit, false, 'Sign in securely');
      }
    });

    $$('.toggle-password').forEach((btn) => btn.addEventListener('click', () => {
      const input = btn.parentElement.querySelector('input');
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.textContent = show ? 'Hide' : 'Show';
    }));

    $('#fill-demo').addEventListener('click', () => {
      $('#login-email').value = 'admin@admindashboard.local';
      $('#login-password').value = 'Admin@123';
      hideAlert($('#login-alert'));
      clearFieldErrors($('#login-form'));
    });

    $('#forgot-btn').addEventListener('click', () =>
      toast('Password resets are handled by your administrator. For this demo, use the credentials below.', 'info'));

    // Navigation
    $$('[data-view]').forEach((el) => el.addEventListener('click', (event) => {
      event.preventDefault();
      navigate(el.dataset.view);
      if (el.dataset.view === 'settings') renderSettings();
    }));
    $('#menu-btn').addEventListener('click', openSidebar);
    $('#close-sidebar').addEventListener('click', closeSidebar);
    $('#sidebar-backdrop').addEventListener('click', closeSidebar);
    window.addEventListener('hashchange', () => {
      const view = location.hash.replace('#', '');
      if (VIEW_META[view] && view !== state.currentView) navigate(view);
    });

    // Topbar
    $('#user-chip').addEventListener('click', (event) => {
      event.stopPropagation();
      $('#user-dropdown').hidden = !$('#user-dropdown').hidden;
      renderSettings();
    });
    document.addEventListener('click', (event) => {
      if (!event.target.closest('.user-menu-wrap')) $('#user-dropdown').hidden = true;
    });
    $('#logout-btn').addEventListener('click', async () => {
      try { await api('/api/auth/logout', { method: 'POST', body: {} }); } catch (_) { /* ignore */ }
      state.user = null;
      state.csrfToken = null;
      showLogin();
      $('#login-form').reset();
      toast('You have been signed out.', 'success');
    });
    $('#refresh-btn').addEventListener('click', loadAll);
    $('#global-search').addEventListener('input', (event) => {
      const value = event.target.value.trim();
      clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(() => {
        if (state.currentView !== 'users') navigate('users');
        $('#user-search').value = value;
        state.lastSearch = value;
        loadUsers().catch((err) => toast(err.message, 'error'));
      }, 300);
    });

    // Filters
    ['user-role-filter', 'user-status-filter'].forEach((id) =>
      $('#' + id).addEventListener('change', () => loadUsers().catch((err) => toast(err.message, 'error'))));
    $('#user-search').addEventListener('input', (event) => {
      clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(() => {
        state.lastSearch = event.target.value.trim();
        loadUsers().catch((err) => toast(err.message, 'error'));
      }, 300);
    });
    $('#clear-filters').addEventListener('click', () => {
      $('#user-search').value = '';
      $('#global-search').value = '';
      $('#user-role-filter').value = '';
      $('#user-status-filter').value = '';
      state.lastSearch = '';
      loadUsers().catch((err) => toast(err.message, 'error'));
    });

    // Table actions (delegated)
    document.addEventListener('click', (event) => {
      const button = event.target.closest('[data-action]');
      if (!button) return;
      const { action, id } = button.dataset;
      if (action === 'edit-user') openUserModal('edit', id);
      if (action === 'edit-data') openDataModal('edit', id);
      if (action === 'unlock') {
        api(`/api/users/${id}/unlock`, { method: 'POST', body: {} })
          .then(() => { toast('Account unlocked.', 'success'); loadUsers(); loadAnalytics(); })
          .catch((err) => toast(err.message, 'error'));
      }
      if (action === 'delete-user') {
        const user = state.users.find((u) => u.id === id);
        askConfirm(`Delete ${user?.email || 'this user'}? This cannot be undone.`, async () => {
          try {
            await api(`/api/users/${id}`, { method: 'DELETE' });
            toast('User deleted.', 'success');
            await Promise.all([loadUsers(), loadAnalytics()]);
          } catch (err) { toast(err.message, 'error'); }
        });
      }
      if (action === 'delete-data') {
        const item = state.appData.find((x) => x.id === id);
        askConfirm(`Remove ${item?.label || 'this record'} from the registry?`, async () => {
          try {
            await api(`/api/app-data/${id}`, { method: 'DELETE' });
            toast('Record removed.', 'success');
            await Promise.all([loadAppData(), loadAnalytics()]);
          } catch (err) { toast(err.message, 'error'); }
        });
      }
    });

    // Add buttons
    $('#add-user-btn').addEventListener('click', () => openUserModal('create'));
    $('#add-data-btn').addEventListener('click', () => openDataModal('create'));

    // Modal
    $('#modal-form').addEventListener('submit', submitModal);
    $('#modal-close').addEventListener('click', closeModal);
    $('#modal-cancel').addEventListener('click', closeModal);
    $('#modal-backdrop').addEventListener('click', (event) => { if (event.target.id === 'modal-backdrop') closeModal(); });
    $('#confirm-cancel').addEventListener('click', () => { state.confirmCallback = null; $('#confirm-backdrop').hidden = true; });
    $('#confirm-ok').addEventListener('click', executeConfirm);
    $('#confirm-backdrop').addEventListener('click', (event) => {
      if (event.target.id === 'confirm-backdrop') { state.confirmCallback = null; $('#confirm-backdrop').hidden = true; }
    });
    document.addEventListener('keydown', (event) => {
      if (event.key !== 'Escape') return;
      if (!$('#confirm-backdrop').hidden) { state.confirmCallback = null; $('#confirm-backdrop').hidden = true; }
      else if (!$('#modal-backdrop').hidden) closeModal();
      else $('#user-dropdown').hidden = true;
    });

    // Password change
    $('#password-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      const data = Object.fromEntries(new FormData(form).entries());
      clearFieldErrors(form);
      if (data.newPassword !== data.confirmPassword) {
        showFieldErrors(form, [{ field: 'confirmPassword', message: 'Passwords do not match.' }]);
        return;
      }
      const submit = $('[type="submit"]', form);
      setButtonLoading(submit, true);
      try {
        const result = await api('/api/account/password', { method: 'POST', body: data });
        form.reset();
        toast(result.message || 'Password updated.', 'success');
      } catch (err) {
        showFieldErrors(form, err.errors);
        toast(err.message, 'error');
      } finally {
        setButtonLoading(submit, false, 'Update password');
      }
    });

    $('#help-btn').addEventListener('click', () =>
      toast('Security guide: use unique strong passwords, review sign-in events weekly and keep sessions short.', 'info'));
  }

  /* ---------- Boot ---------- */
  bindEvents();
  checkSession();
})();
