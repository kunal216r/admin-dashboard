const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');

function now() {
  return new Date().toISOString();
}

function defaultDb() {
  return {
    users: [],
    appData: [],
    analytics: [],
    events: [],
    loginAttempts: {},
    settings: {
      siteName: 'Admin Dashboard',
      maxLoginAttempts: 5,
      lockoutMinutes: 15,
    },
  };
}

function readDb() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DB_FILE)) {
    const seed = defaultDb();
    const hash = bcrypt.hashSync('Admin@123', 12);
    seed.users.push({
      id: crypto.randomUUID(),
      name: 'Alex Morgan',
      email: 'admin@admindashboard.local',
      passwordHash: hash,
      role: 'admin',
      status: 'active',
      createdAt: now(),
      lastLogin: null,
      failedLogins: 0,
      lockedUntil: null,
    });
    const names = [
      ['Ava Thompson', 'ava@example.com'],
      ['Noah Williams', 'noah@example.com'],
      ['Mia Chen', 'mia@example.com'],
      ['Liam Patel', 'liam@example.com'],
      ['Zoe Martinez', 'zoe@example.com'],
      ['Ethan Brooks', 'ethan@example.com'],
      ['Isabella Davis', 'bella@example.com'],
      ['Lucas Moore', 'lucas@example.com'],
      ['Amelia Wilson', 'amelia@example.com'],
      ['Oliver Taylor', 'oliver@example.com'],
      ['Sophia Brown', 'sophia@example.com'],
      ['James Anderson', 'james@example.com'],
    ];
    names.forEach(([name, email], i) => {
      seed.users.push({
        id: crypto.randomUUID(),
        name,
        email,
        passwordHash: bcrypt.hashSync('User@123', 10),
        role: i === 0 ? 'manager' : 'user',
        status: i === 11 ? 'suspended' : 'active',
        createdAt: new Date(Date.now() - (40 - i) * 86400000).toISOString(),
        lastLogin: new Date(Date.now() - i * 3600000).toISOString(),
        failedLogins: 0,
        lockedUntil: null,
      });
    });

    const keys = [
      ['web', 'Website Traffic', 'active'],
      ['api', 'Public API', 'active'],
      ['mobile', 'Mobile App', 'active'],
      ['billing', 'Billing Service', 'maintenance'],
      ['mail', 'Notification Service', 'active'],
      ['storage', 'File Storage', 'active'],
      ['analytics', 'Analytics Engine', 'active'],
      ['auth', 'Auth Service', 'active'],
    ];
    keys.forEach(([key, label, status], i) => {
      seed.appData.push({
        id: crypto.randomUUID(),
        key,
        label,
        status,
        value: Math.floor(1200 + Math.random() * 8800),
        updatedAt: new Date(Date.now() - i * 7200000).toISOString(),
      });
    });

    for (let i = 29; i >= 0; i--) {
      const d = new Date();
      d.setDate(d.getDate() - i);
      seed.analytics.push({
        date: d.toISOString().slice(0, 10),
        visitors: Math.floor(1200 + Math.random() * 2600),
        signups: Math.floor(40 + Math.random() * 140),
        revenue: Math.floor(2200 + Math.random() * 5800),
      });
    }
    writeDb(seed);
    return seed;
  }
  try {
    return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
  } catch (err) {
    console.error('Failed to read data store:', err.message);
    return defaultDb();
  }
}

function writeDb(db) {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_FILE);
}

function updateDb(mutator) {
  const db = readDb();
  const result = mutator(db);
  writeDb(db);
  return result === undefined ? db : result;
}

function logEvent(db, type, message, meta = {}) {
  db.events.unshift({
    id: crypto.randomUUID(),
    type,
    message,
    meta,
    createdAt: now(),
  });
  db.events = db.events.slice(0, 100);
}

module.exports = { readDb, writeDb, updateDb, logEvent, now, defaultDb };
