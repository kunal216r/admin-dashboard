const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const crypto = require('crypto');
const path = require('path');
const { readDb, updateDb, logEvent, now } = require('./lib/store');
const { validator, validate, required } = require('./lib/validation');

const app = express();
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || 'dev-only-secret-change-me-in-production';
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', 12);

app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"],
        fontSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
      },
    },
    referrerPolicy: { policy: 'same-origin' },
    crossOriginEmbedderPolicy: false,
  })
);
app.use(express.json({ limit: '32kb' }));
app.use(
  session({
    name: 'admin_sid',
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      maxAge: 1000 * 60 * 60 * 2,
    },
  })
);

// ---- Helpers -------------------------------------------------------------
function cleanUser(user) {
  const { passwordHash, ...safe } = user;
  return safe;
}

function clientIp(req) {
  return (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || 'unknown';
}

function fail(res, status, message, errors = []) {
  return res.status(status).json({ ok: false, message, errors });
}

function requireAuth(req, res, next) {
  if (!req.session.userId) return fail(res, 401, 'Your session has expired. Please sign in again.');
  const user = readDb().users.find((u) => u.id === req.session.userId);
  if (!user || user.status !== 'active') {
    req.session.destroy(() => {});
    return fail(res, 401, 'This account is no longer active. Please contact an administrator.');
  }
  req.currentUser = user;
  next();
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.currentUser.role)) {
      return fail(res, 403, 'You do not have permission to perform this action.');
    }
    next();
  };
}

function isLocked(entry) {
  return entry && entry.lockedUntil && new Date(entry.lockedUntil) > new Date();
}

function lockFor(db, user, key) {
  const settings = db.settings;
  user.failedLogins += 1;
  const attempts = user.failedLogins;
  if (attempts >= settings.maxLoginAttempts) {
    const until = new Date(Date.now() + settings.lockoutMinutes * 60000).toISOString();
    user.lockedUntil = until;
    const entry = db.loginAttempts[key] || { count: 0, lockedUntil: null };
    entry.lockedUntil = until;
    entry.count = 0;
    db.loginAttempts[key] = entry;
    logEvent(db, 'lockout', `${user.email} was locked after ${attempts} failed sign-in attempts.`);
    return { locked: true, until };
  }
  const entry = db.loginAttempts[key] || { count: 0, lockedUntil: null };
  entry.count = (entry.count || 0) + 1;
  db.loginAttempts[key] = entry;
  logEvent(db, 'failed_login', `Failed sign-in for ${user.email} from ${key}.`);
  return { locked: false, remaining: settings.maxLoginAttempts - attempts };
}

// ---- Auth routes ---------------------------------------------------------
app.get('/api/auth/session', (req, res) => {
  if (!req.session.userId) return res.json({ authenticated: false });
  const user = readDb().users.find((u) => u.id === req.session.userId);
  if (!user || user.status !== 'active') {
    req.session.destroy(() => {});
    return res.json({ authenticated: false });
  }
  res.json({ authenticated: true, user: cleanUser(user), csrfToken: req.session.csrfToken });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  const errors = validate(
    {
      email: [required('Email'), validator.email],
      password: [required('Password')],
    },
    { email, password }
  );
  if (errors.length) return fail(res, 400, 'Please correct the highlighted fields.', errors);

  const ip = clientIp(req);
  const key = `${ip}:${String(email).toLowerCase()}`;

  const result = updateDb((db) => {
    const entry = db.loginAttempts[key];
    if (isLocked(entry)) {
      return { tooMany: true, until: entry.lockedUntil };
    }
    const user = db.users.find((u) => u.email.toLowerCase() === String(email).toLowerCase().trim());
    // Always run a hash comparison to reduce user enumeration via timing.
    const valid = awaitBcryptCompare(String(password), user ? user.passwordHash : DUMMY_HASH);
    if (!user || !valid) {
      if (user) return { invalid: true, ...lockFor(db, user, key) };
      const attempts = (entry?.count || 0) + 1;
      db.loginAttempts[key] = { count: attempts, lockedUntil: entry?.lockedUntil || null };
      logEvent(db, 'failed_login', `Failed sign-in for unknown email from ${ip}.`);
      if (attempts >= db.settings.maxLoginAttempts) {
        const until = new Date(Date.now() + db.settings.lockoutMinutes * 60000).toISOString();
        db.loginAttempts[key] = { count: 0, lockedUntil: until };
        return { tooMany: true, until };
      }
      return { invalid: true, remaining: db.settings.maxLoginAttempts - attempts };
    }
    if (user.status !== 'active') {
      return { inactive: true };
    }
    if (isLocked(user.lockedUntil ? { lockedUntil: user.lockedUntil } : null)) {
      return { tooMany: true, until: user.lockedUntil };
    }
    user.failedLogins = 0;
    user.lockedUntil = null;
    user.lastLogin = now();
    delete db.loginAttempts[key];
    logEvent(db, 'login', `${user.name} signed in from ${ip}.`);
    return { user: cleanUser(user) };
  });

  if (result.tooMany) {
    const mins = Math.max(1, Math.ceil((new Date(result.until) - Date.now()) / 60000));
    return fail(res, 429, `Too many failed attempts. Try again in ${mins} minute(s).`);
  }
  if (result.inactive) {
    return fail(res, 403, 'This account is suspended. Please contact an administrator.');
  }
  if (result.invalid) {
    const msg = result.locked
      ? 'Account temporarily locked due to too many failed attempts.'
      : result.remaining <= 3
        ? `Invalid email or password. ${result.remaining} attempt(s) remaining.`
        : 'Invalid email or password.';
    return fail(res, 401, msg);
  }

  req.session.userId = result.user.id;
  req.session.csrfToken = crypto.randomBytes(24).toString('hex');
  req.session.cookie.maxAge = req.body && req.body.remember
    ? 1000 * 60 * 60 * 24 * 7
    : 1000 * 60 * 60 * 2;
  res.json({ ok: true, user: result.user, csrfToken: req.session.csrfToken });
});

// CSRF protection for state-changing API calls (header must match session token).
app.use('/api', (req, res, next) => {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
  if (!req.session.userId) return next(); // login handles its own validation
  const token = req.headers['x-csrf-token'];
  if (!token || token !== req.session.csrfToken) {
    return fail(res, 403, 'Security token mismatch. Refresh the page and try again.');
  }
  next();
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('admin_sid');
    res.json({ ok: true });
  });
});

function awaitBcryptCompare(plain, hash) {
  return bcrypt.compareSync(plain, hash);
}

// ---- Users ---------------------------------------------------------------
app.get('/api/users', requireAuth, (req, res) => {
  const { q = '', role = '', status = '' } = req.query;
  let users = readDb().users.map(cleanUser);
  if (q) {
    const term = String(q).toLowerCase();
    users = users.filter((u) => u.name.toLowerCase().includes(term) || u.email.toLowerCase().includes(term));
  }
  if (role) users = users.filter((u) => u.role === role);
  if (status) users = users.filter((u) => u.status === status);
  res.json(users);
});

app.post('/api/users', requireAuth, requireRole('admin', 'manager'), (req, res) => {
  const body = req.body || {};
  const errors = validate(
    {
      name: [required('Name'), validator.name],
      email: [required('Email'), validator.email],
      role: [required('Role'), validator.role],
      status: [required('Status'), validator.status],
      password: [required('Password'), validator.password],
    },
    body
  );
  if (errors.length) return fail(res, 400, 'Please correct the highlighted fields.', errors);

  const email = String(body.email).toLowerCase().trim();
  const created = updateDb((db) => {
    if (db.users.some((u) => u.email.toLowerCase() === email)) {
      return { conflict: true };
    }
    const user = {
      id: crypto.randomUUID(),
      name: String(body.name).trim(),
      email,
      passwordHash: bcrypt.hashSync(String(body.password), 12),
      role: body.role,
      status: body.status,
      createdAt: now(),
      lastLogin: null,
      failedLogins: 0,
      lockedUntil: null,
    };
    db.users.unshift(user);
    logEvent(db, 'user_created', `${user.name} was added by ${req.currentUser.name}.`);
    return cleanUser(user);
  });
  if (created.conflict) return fail(res, 409, 'A user with this email already exists.', [{ field: 'email', message: 'Email already in use.' }]);
  res.status(201).json(created);
});

app.put('/api/users/:id', requireAuth, requireRole('admin', 'manager'), (req, res) => {
  const body = req.body || {};
  const errors = validate(
    {
      name: [required('Name'), validator.name],
      email: [required('Email'), validator.email],
      role: [required('Role'), validator.role],
      status: [required('Status'), validator.status],
    },
    body
  );
  if (body.password && body.password.trim()) {
    const passwordError = validator.password(body.password);
    if (passwordError) errors.push({ field: 'password', message: passwordError });
  }
  if (errors.length) return fail(res, 400, 'Please correct the highlighted fields.', errors);

  const email = String(body.email).toLowerCase().trim();
  const result = updateDb((db) => {
    const user = db.users.find((u) => u.id === req.params.id);
    if (!user) return { missing: true };
    if (db.users.some((u) => u.id !== user.id && u.email.toLowerCase() === email)) {
      return { conflict: true };
    }
    user.name = String(body.name).trim();
    user.email = email;
    user.role = body.role;
    user.status = body.status;
    if (body.password && body.password.trim()) {
      user.passwordHash = bcrypt.hashSync(String(body.password), 12);
      logEvent(db, 'password_changed', `Password for ${user.email} was reset by ${req.currentUser.name}.`);
    }
    if (user.status === 'active') user.lockedUntil = null;
    logEvent(db, 'user_updated', `${user.name} was updated by ${req.currentUser.name}.`);
    return cleanUser(user);
  });
  if (result.missing) return fail(res, 404, 'User not found.');
  if (result.conflict) return fail(res, 409, 'A user with this email already exists.', [{ field: 'email', message: 'Email already in use.' }]);
  res.json(result);
});

app.delete('/api/users/:id', requireAuth, requireRole('admin'), (req, res) => {
  const result = updateDb((db) => {
    if (req.params.id === req.currentUser.id) return { self: true };
    const index = db.users.findIndex((u) => u.id === req.params.id);
    if (index === -1) return { missing: true };
    const [removed] = db.users.splice(index, 1);
    logEvent(db, 'user_deleted', `${removed.email} was deleted by ${req.currentUser.name}.`);
    return { ok: true };
  });
  if (result.self) return fail(res, 400, 'You cannot delete your own account.');
  if (result.missing) return fail(res, 404, 'User not found.');
  res.json({ ok: true });
});

app.post('/api/users/:id/unlock', requireAuth, requireRole('admin', 'manager'), (req, res) => {
  const result = updateDb((db) => {
    const user = db.users.find((u) => u.id === req.params.id);
    if (!user) return { missing: true };
    user.failedLogins = 0;
    user.lockedUntil = null;
    for (const key of Object.keys(db.loginAttempts)) {
      if (key.toLowerCase().endsWith(`:${user.email.toLowerCase()}`)) delete db.loginAttempts[key];
    }
    logEvent(db, 'unlock', `${user.email} was unlocked by ${req.currentUser.name}.`);
    return cleanUser(user);
  });
  if (result.missing) return fail(res, 404, 'User not found.');
  res.json(result);
});

app.post('/api/account/password', requireAuth, (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  const errors = [];
  if (!currentPassword) errors.push({ field: 'currentPassword', message: 'Current password is required.' });
  const passwordError = validator.password(newPassword);
  if (passwordError) errors.push({ field: 'newPassword', message: passwordError });
  if (errors.length) return fail(res, 400, 'Please correct the highlighted fields.', errors);

  const user = readDb().users.find((u) => u.id === req.currentUser.id);
  if (!bcrypt.compareSync(String(currentPassword), user.passwordHash)) {
    return fail(res, 401, 'Current password is incorrect.', [{ field: 'currentPassword', message: 'Incorrect password.' }]);
  }
  updateDb((db) => {
    const u = db.users.find((x) => x.id === req.currentUser.id);
    u.passwordHash = bcrypt.hashSync(String(newPassword), 12);
    logEvent(db, 'password_changed', `${u.email} changed their own password.`);
  });
  res.json({ ok: true, message: 'Password updated successfully.' });
});

// ---- Analytics & app data ------------------------------------------------
app.get('/api/analytics', requireAuth, (req, res) => {
  const db = readDb();
  const series = db.analytics.slice(-30);
  const previous = series.slice(-14, -7);
  const recent = series.slice(-7);
  const sum = (arr, key) => arr.reduce((a, b) => a + b[key], 0);
  const pct = (a, b) => (b ? Math.round(((a - b) / b) * 1000) / 10 : 0);
  const stats = {
    users: db.users.length,
    activeUsers: db.users.filter((u) => u.status === 'active').length,
    visitors: sum(recent, 'visitors'),
    visitorsChange: pct(sum(recent, 'visitors'), sum(previous, 'visitors')),
    signups: sum(recent, 'signups'),
    signupsChange: pct(sum(recent, 'signups'), sum(previous, 'signups')),
    revenue: sum(recent, 'revenue'),
    revenueChange: pct(sum(recent, 'revenue'), sum(previous, 'revenue')),
    failedLogins: db.events.filter((e) => e.type === 'failed_login').length,
  };
  res.json({ stats, series, events: db.events.slice(0, 8), loginAttempts: Object.keys(db.loginAttempts).length });
});

app.get('/api/app-data', requireAuth, (req, res) => {
  res.json(readDb().appData);
});

app.put('/api/app-data/:id', requireAuth, requireRole('admin', 'manager'), (req, res) => {
  const body = req.body || {};
  const errors = validate(
    {
      label: [required('Label'), validator.label],
      status: [(v) => (['active', 'maintenance', 'disabled'].includes(v) ? null : 'Select a valid status.')],
      value: [(v) => (!Number.isFinite(Number(v)) || Number(v) < 0 ? 'Value must be a positive number.' : null)],
    },
    body
  );
  if (errors.length) return fail(res, 400, 'Please correct the highlighted fields.', errors);
  const result = updateDb((db) => {
    const item = db.appData.find((x) => x.id === req.params.id);
    if (!item) return { missing: true };
    item.label = String(body.label).trim();
    item.status = body.status;
    item.value = Number(body.value);
    item.updatedAt = now();
    logEvent(db, 'app_data_updated', `${item.label} settings updated by ${req.currentUser.name}.`);
    return item;
  });
  if (result.missing) return fail(res, 404, 'Record not found.');
  res.json(result);
});

app.post('/api/app-data', requireAuth, requireRole('admin'), (req, res) => {
  const body = req.body || {};
  const errors = validate(
    {
      key: [required('Key'), validator.key],
      label: [required('Label'), validator.label],
      status: [(v) => (['active', 'maintenance', 'disabled'].includes(v) ? null : 'Select a valid status.')],
    },
    body
  );
  if (errors.length) return fail(res, 400, 'Please correct the highlighted fields.', errors);
  const created = updateDb((db) => {
    const key = String(body.key).toLowerCase().trim();
    if (db.appData.some((x) => x.key === key)) return { conflict: true };
    const item = {
      id: crypto.randomUUID(),
      key,
      label: String(body.label).trim(),
      status: body.status,
      value: 0,
      updatedAt: now(),
    };
    db.appData.push(item);
    logEvent(db, 'app_data_created', `${item.label} was added by ${req.currentUser.name}.`);
    return item;
  });
  if (created.conflict) return fail(res, 409, 'A record with this key already exists.');
  res.status(201).json(created);
});

app.delete('/api/app-data/:id', requireAuth, requireRole('admin'), (req, res) => {
  const result = updateDb((db) => {
    const index = db.appData.findIndex((x) => x.id === req.params.id);
    if (index === -1) return { missing: true };
    const [removed] = db.appData.splice(index, 1);
    logEvent(db, 'app_data_deleted', `${removed.label} was removed by ${req.currentUser.name}.`);
    return { ok: true };
  });
  if (result.missing) return fail(res, 404, 'Record not found.');
  res.json({ ok: true });
});

// ---- Static --------------------------------------------------------------
app.use(express.static(path.join(__dirname, 'public'), { index: false, maxAge: '1h' }));
app.use((req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

app.use((err, req, res, next) => {
  console.error(err);
  if (res.headersSent) return next(err);
  fail(res, 500, 'Something went wrong on our end. Please try again.');
});

app.listen(PORT, () => {
  console.log(`Admin Dashboard running at http://localhost:${PORT}`);
  console.log('Demo login: admin@admindashboard.local / Admin@123');
});
