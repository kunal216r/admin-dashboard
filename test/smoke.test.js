const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const PORT = 3199;
const BASE = `http://127.0.0.1:${PORT}`;
const PROJECT = path.join(__dirname, '..');

let child;
let tempDir;
let cookie = '';
let csrf = '';

async function waitForServer() {
  for (let i = 0; i < 80; i++) {
    try {
      const res = await fetch(`${BASE}/api/auth/session`);
      if (res.ok) return;
    } catch (_) { /* not ready */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('Server did not start in time');
}

function cookiesFrom(res) {
  const raw = res.headers.getSetCookie ? res.headers.getSetCookie() : [res.headers.get('set-cookie') || ''];
  return raw.map((c) => c.split(';')[0]).filter(Boolean).join('; ');
}

async function request(urlPath, { method = 'GET', body, authenticated = true, withCsrf = true } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (authenticated && cookie) headers.Cookie = cookie;
  if (authenticated && withCsrf && csrf) headers['X-CSRF-Token'] = csrf;
  const res = await fetch(BASE + urlPath, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    redirect: 'manual',
  });
  let data = {};
  try { data = await res.json(); } catch (_) { /* non-json */ }
  return { status: res.status, data, res };
}

before(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'admin-dashboard-test-'));
  child = spawn(process.execPath, ['server.js'], {
    cwd: PROJECT,
    env: { ...process.env, PORT: String(PORT), DATA_DIR: tempDir, SESSION_SECRET: 'test-only-secret' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stderr.on('data', (chunk) => process.stderr.write(`[server] ${chunk}`));
  await waitForServer();
});

after(() => {
  if (child && !child.killed) child.kill();
  if (tempDir) fs.rmSync(tempDir, { recursive: true, force: true });
});

test('protected routes require authentication', async () => {
  const { status, data } = await request('/api/users', { authenticated: false });
  assert.equal(status, 401);
  assert.match(data.message, /session has expired|sign in/i);
});

test('invalid login returns a helpful error and never discloses which field was wrong', async () => {
  const { status, data } = await request('/api/auth/login', {
    method: 'POST',
    authenticated: false,
    body: { email: 'admin@admindashboard.local', password: 'wrong-password' },
  });
  assert.equal(status, 401);
  assert.match(data.message, /invalid email or password|attempt\(s\) remaining/i);
});

test('valid login creates a session and exposes a CSRF token', async () => {
  const { status, data, res } = await request('/api/auth/login', {
    method: 'POST',
    authenticated: false,
    body: { email: 'admin@admindashboard.local', password: 'Admin@123' },
  });
  assert.equal(status, 200);
  assert.equal(data.user.email, 'admin@admindashboard.local');
  assert.equal(data.user.passwordHash, undefined);
  assert.ok(data.csrfToken);
  cookie = cookiesFrom(res);
  csrf = data.csrfToken;
  assert.match(cookie, /admin_sid=/);

  const session = await request('/api/auth/session');
  assert.equal(session.data.authenticated, true);
  assert.equal(session.data.csrfToken, csrf);
});

test('server-side validation rejects weak passwords and invalid emails', async () => {
  const weak = await request('/api/users', {
    method: 'POST',
    body: { name: 'Test User', email: 'test@example.com', role: 'user', status: 'active', password: 'weak' },
  });
  assert.equal(weak.status, 400);
  assert.ok(weak.data.errors.some((e) => e.field === 'password'));

  const badEmail = await request('/api/users', {
    method: 'POST',
    body: { name: 'Test User', email: 'not-an-email', role: 'user', status: 'active', password: 'Strong@123' },
  });
  assert.equal(badEmail.status, 400);
  assert.ok(badEmail.data.errors.some((e) => e.field === 'email'));
});

test('state changes require a CSRF token', async () => {
  const { status } = await request('/api/users', {
    method: 'POST',
    withCsrf: false,
    body: { name: 'No Token', email: 'nocsrf@example.com', role: 'user', status: 'active', password: 'Strong@123' },
  });
  assert.equal(status, 403);
});

test('create user works with valid data and duplicate emails are rejected', async () => {
  const payload = { name: 'Smoke Tester', email: 'smoke@example.com', role: 'manager', status: 'active', password: 'Strong@123' };
  const created = await request('/api/users', { method: 'POST', body: payload });
  assert.equal(created.status, 201);
  assert.equal(created.data.email, payload.email);
  assert.equal(created.data.passwordHash, undefined);

  const duplicate = await request('/api/users', { method: 'POST', body: payload });
  assert.equal(duplicate.status, 409);
});

test('analytics returns stats and a 30-day series', async () => {
  const { status, data } = await request('/api/analytics');
  assert.equal(status, 200);
  assert.equal(data.series.length, 30);
  assert.ok(data.stats.users >= 13);
});

test('password change verifies the current password and enforces the policy', async () => {
  const wrong = await request('/api/account/password', {
    method: 'POST',
    body: { currentPassword: 'nope', newPassword: 'NewStrong@123' },
  });
  assert.equal(wrong.status, 401);

  const weak = await request('/api/account/password', {
    method: 'POST',
    body: { currentPassword: 'Admin@123', newPassword: 'weak' },
  });
  assert.equal(weak.status, 400);
});

test('repeated failed logins trigger a temporary lockout', async () => {
  let last;
  for (let i = 0; i < 5; i++) {
    last = await request('/api/auth/login', {
      method: 'POST',
      authenticated: false,
      body: { email: 'attacker@example.com', password: 'Guess@123' },
    });
  }
  assert.equal(last.status, 429);
  assert.match(last.data.message, /too many failed attempts/i);
});

test('logout ends the session', async () => {
  const { status } = await request('/api/auth/logout', { method: 'POST', body: {} });
  assert.equal(status, 200);
  cookie = '';
  csrf = '';
  const session = await request('/api/auth/session', { authenticated: false });
  assert.equal(session.data.authenticated, false);
});
