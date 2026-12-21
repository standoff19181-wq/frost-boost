require('express-async-errors');
const express = require('express');
const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');
const crypto = require('crypto');
const { promisify } = require('util');
const scryptAsync = promisify(crypto.scrypt);

const app = express();
app.set('trust proxy', 1);

const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
if (!process.env.DATABASE_URL) {
  console.error('[FATAL] DATABASE_URL is required. Configure Neon PostgreSQL in Render Environment.');
  process.exit(1);
}
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSLMODE === 'disable' ? false : { rejectUnauthorized: false },
  max: Number(process.env.PG_POOL_MAX || 5),
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
  statement_timeout: 15000
});
let cachedData = null;
let writeQueue = Promise.resolve();
let lastEventId = 0;
let eventPoller = null;

const adminTokens = new Map();
const adminTokenProfiles = new Map();
const loginAttempts = new Map();
const reviewAttempts = new Map();
const authAttempts = new Map();
const streamTicketAttempts = new Map();
const streamTickets = new Map();
const liveStreams = new Set();
const STREAM_TICKET_TTL = 15 * 60 * 1000;
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_ADMIN_ATTEMPTS = 5;
const MAX_REVIEWS_PER_WINDOW = 3;
const MAX_AUTH_ATTEMPTS = 10;
const WINDOW_MS = 15 * 60 * 1000;
const ALLOWED_FEATURES = ['format', 'order', 'reviews', 'calc', 'gallery', 'ranks', 'faq'];

const defaultData = {
  settings: {
    brandTitle: 'FROST BOOST',
    ownerHandle: 'Uninp',
    channelHandle: 'relallskyy1488',
    maintenanceMode: false,
    maintenanceTitle: 'Техническое обслуживание',
    maintenanceMessage: 'Сайт временно обновляется. Скоро вернёмся.',
    featureMaintenance: {}
  },
  reviews: [],
  orders: [],
  users: [],
  admins: [],
  tickets: [],
  announcements: [],
  activity: [],
  bannedDevices: [],
  sessionSecret: crypto.randomBytes(32).toString('hex')
};

function normalizeData(data) {
  data = data && typeof data === 'object' ? data : {};
  data.settings = { ...defaultData.settings, ...(data.settings || {}) };
  if (!data.settings.featureMaintenance || typeof data.settings.featureMaintenance !== 'object') data.settings.featureMaintenance = {};
  for (const key of ['reviews','orders','users','admins','tickets','announcements','activity','bannedDevices']) {
    data[key] = Array.isArray(data[key]) ? data[key] : [];
  }
  if (data.settings.ownerHandle === 'Uninp84') data.settings.ownerHandle = 'Uninp';
  if (!data.sessionSecret) data.sessionSecret = crypto.randomBytes(32).toString('hex');
  return data;
}
function readData() {
  if (!cachedData) throw new Error('Database state has not finished loading');
  return cachedData;
}
function writeData(data) {
  cachedData = normalizeData(data);
  const snapshot = JSON.stringify(cachedData);
  writeQueue = writeQueue.catch(() => {}).then(() => pool.query(
    'UPDATE app_state SET data = $1::jsonb, updated_at = NOW() WHERE id = 1',
    [snapshot]
  )).catch((error) => {
    console.error('[DB] Failed to persist application state:', error.message);
    throw error;
  });
  return writeQueue;
}
async function initializeDatabase() {
  await pool.query('SELECT 1');
  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_state (
      id SMALLINT PRIMARY KEY CHECK (id = 1),
      data JSONB NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS schema_migrations (
      name TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      details JSONB NOT NULL DEFAULT '{}'::jsonb
    );
    CREATE TABLE IF NOT EXISTS app_events (
      id BIGSERIAL PRIMARY KEY,
      event_type TEXT NOT NULL,
      payload JSONB NOT NULL,
      audience TEXT NOT NULL DEFAULT 'all',
      target_user_id TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS app_events_created_at_idx ON app_events(created_at);
  `);
  const existing = await pool.query('SELECT data FROM app_state WHERE id = 1');
  if (existing.rowCount) {
    cachedData = normalizeData(existing.rows[0].data);
    console.log('[DB] Existing Neon application state loaded.');
    return;
  }
  let legacy = null;
  let migrationSource = 'defaults';
  if (fs.existsSync(DATA_FILE)) {
    try {
      legacy = normalizeData(JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')));
      migrationSource = 'legacy-json';
      console.log(`[MIGRATION] Found legacy JSON data at ${DATA_FILE}; importing without deleting source.`);
    } catch (error) {
      throw new Error(`Legacy DATA_FILE exists but cannot be parsed; refusing to initialize empty data: ${error.message}`);
    }
  }
  const initial = legacy || normalizeData(JSON.parse(JSON.stringify(defaultData)));
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock(73492017)');
    const check = await client.query('SELECT data FROM app_state WHERE id = 1 FOR UPDATE');
    if (!check.rowCount) {
      await client.query('INSERT INTO app_state (id, data) VALUES (1, $1::jsonb)', [JSON.stringify(initial)]);
      await client.query(
        `INSERT INTO schema_migrations(name, details) VALUES ('001_import_legacy_json', $1::jsonb)
         ON CONFLICT (name) DO NOTHING`,
        [JSON.stringify({ source: migrationSource, importedAt: new Date().toISOString(), counts: {
          users: initial.users.length, admins: initial.admins.length, tickets: initial.tickets.length,
          reviews: initial.reviews.length, orders: initial.orders.length
        } })]
      );
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally { client.release(); }
  const loaded = await pool.query('SELECT data FROM app_state WHERE id = 1');
  cachedData = normalizeData(loaded.rows[0].data);
  console.log(`[MIGRATION] Initial state created from ${migrationSource}; legacy source retained.`);
}

function getClientIp(req) {
  return String(req.ip || req.socket.remoteAddress || 'unknown');
}

function safeEqualPassword(input, expected) {
  const a = crypto.createHash('sha256').update(String(input || '')).digest();
  const b = crypto.createHash('sha256').update(String(expected || '')).digest();
  return crypto.timingSafeEqual(a, b);
}

function cleanupExpiredAdminTokens() {
  const now = Date.now();
  for (const [token, createdAt] of adminTokens.entries()) {
    if (now - createdAt > TOKEN_TTL_MS) { adminTokens.delete(token); adminTokenProfiles.delete(token); }
  }
}

function isAdminTokenValid(token) {
  cleanupExpiredAdminTokens();
  return Boolean(token && adminTokens.has(token));
}
function deliverLive(type, data = {}, audience = 'all', targetUserId = null) {
  const packet = JSON.stringify({ type, data, at: new Date().toISOString() });
  for (const client of liveStreams) {
    if (audience === 'admin' && client.role !== 'admin') continue;
    if (audience === 'user' && client.userId !== targetUserId) continue;
    if (audience === 'public' && client.role === 'admin') continue;
    try { client.res.write(`event: update\ndata: ${packet}\n\n`); } catch (_) {}
  }
}
function publishLive(type, data = {}, audience = 'all', targetUserId = null) {
  pool.query(
    'INSERT INTO app_events(event_type, payload, audience, target_user_id) VALUES ($1, $2::jsonb, $3, $4)',
    [type, JSON.stringify(data), audience, targetUserId]
  ).catch((error) => console.error('[SSE] Event publish failed:', error.message));
}
async function pollDatabaseEvents() {
  try {
    const result = await pool.query(
      'SELECT id, event_type, payload, audience, target_user_id FROM app_events WHERE id > $1 ORDER BY id ASC LIMIT 500',
      [lastEventId]
    );
    for (const row of result.rows) {
      lastEventId = Number(row.id);
      deliverLive(row.event_type, row.payload || {}, row.audience, row.target_user_id);
    }
  } catch (error) {
    console.error('[SSE] Event polling failed:', error.message);
  }
}
function currentOnlineCount() {
  return Array.from(liveStreams).filter((client) => client.role !== 'admin').length;
}
function publishPresence() {
  publishLive('presence', { online: currentOnlineCount() }, 'admin');
}
function cleanStreamTickets() {
  const now = Date.now();
  for (const [ticket, value] of streamTickets.entries()) if (value.expiresAt <= now) streamTickets.delete(ticket);
}
async function recordActivity(type, text, details = {}) {
  const data = readData();
  data.activity.unshift({ id: crypto.randomUUID(), type, text: String(text || '').slice(0, 180), details, at: new Date().toISOString() });
  data.activity = data.activity.slice(0, 100);
  await writeData(data);
}

function requireAdmin(req, res, next) {
  const token = req.headers['x-admin-token'];
  if (!isAdminTokenValid(token)) return res.status(401).json({ error: 'Unauthorized' });
  req.adminProfile = adminTokenProfiles.get(token) || { id: 'legacy-owner', name: 'Владелец', tag: 'OWNER', role: 'owner' };
  next();
}

function getSessionSecret() {
  const data = readData();
  return process.env.SESSION_SECRET || data.sessionSecret;
}

function issueUserToken(user) {
  const payload = Buffer.from(JSON.stringify({
    sub: user.id,
    ver: Number(user.authVersion || 0),
    exp: Date.now() + 30 * 24 * 60 * 60 * 1000
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', getSessionSecret()).update(payload).digest('base64url');
  return `${payload}.${signature}`;
}

function getUserFromToken(token, allowRevokedBanned = false) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length !== 2) return null;
    const [payload, signature] = parts;
    const expected = crypto.createHmac('sha256', getSessionSecret()).update(payload).digest();
    const actual = Buffer.from(signature, 'base64url');
    if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return null;
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!decoded.sub || !decoded.exp || decoded.exp < Date.now()) return null;
    const data = readData();
    const user = data.users.find((item) => item.id === decoded.sub);
    if (!user) return null;
    if (Number(user.authVersion || 0) !== Number(decoded.ver || 0) && !(allowRevokedBanned && user.isBanned)) return null;
    return user;
  } catch (_) {
    return null;
  }
}

function requestUserToken(req) {
  const auth = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  return auth || req.headers['x-user-token'] || '';
}

function hashDeviceId(value) {
  const id = String(value || '').trim();
  if (id.length < 16 || id.length > 200) return '';
  return crypto.createHash('sha256').update(id).digest('hex');
}
function deviceIsBanned(deviceId) {
  const hash = hashDeviceId(deviceId);
  if (!hash) return false;
  return readData().bannedDevices.some((entry) => entry.hash === hash && (!entry.until || new Date(entry.until).getTime() > Date.now()));
}
function recordUserDevice(user, deviceId) {
  const hash = hashDeviceId(deviceId);
  if (hash) user.deviceHash = hash;
}
async function banExpired(user) {
  if (user.isBanned && user.banUntil && new Date(user.banUntil).getTime() <= Date.now()) {
    const data = readData();
    const stored = data.users.find((item) => item.id === user.id);
    if (stored) { stored.isBanned = false; stored.banReason = ''; stored.banUntil = null; stored.bannedBy = ''; stored.authVersion = Number(stored.authVersion || 0) + 1; Object.assign(user, stored); await writeData(data); }
    return true;
  }
  return false;
}

async function requireUser(req, res, next) {
  if (deviceIsBanned(req.headers['x-device-id'])) return res.status(403).json({ error: 'Это устройство заблокировано администрацией FROST BOOST', banned: true, deviceBanned: true });
  const user = getUserFromToken(requestUserToken(req), true);
  if (!user) return res.status(401).json({ error: 'Необходимо войти в аккаунт' });
  if (user.isBanned) {
    if (await banExpired(user)) return res.status(401).json({ error: 'Срок блокировки истёк. Войдите снова.' });
    return res.status(403).json({ error: 'Аккаунт заблокирован', banned: true, reason: user.banReason || '', bannedBy: user.bannedBy || 'Администрация FROST BOOST', banUntil: user.banUntil || null });
  }
  req.account = user;
  next();
}

function publicUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    picture: user.picture || '',
    provider: user.provider || 'password',
    createdAt: user.createdAt,
    isBanned: Boolean(user.isBanned),
    banReason: user.banReason || '',
    bannedBy: user.bannedBy || '',
    banUntil: user.banUntil || null,
    deviceBanned: Boolean(user.deviceBanned)
  };
}

function publicAdmin(admin) {
  return {
    id: admin.id,
    name: admin.name,
    tag: admin.tag,
    role: admin.role,
    bio: admin.bio || '',
    picture: admin.picture || '',
    createdAt: admin.createdAt
  };
}

function loginLimiter(map, req, maximum) {
  const ip = getClientIp(req);
  const now = Date.now();
  let entry = map.get(ip);
  if (!entry || now >= entry.resetAt) {
    entry = { count: 0, resetAt: now + WINDOW_MS };
    map.set(ip, entry);
  }
  if (entry.count >= maximum) return false;
  entry.count += 1;
  return true;
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = await scryptAsync(password, salt, 64);
  return `scrypt$${salt}$${Buffer.from(derived).toString('hex')}`;
}

async function verifyPassword(password, stored) {
  try {
    const parts = String(stored || '').split('$');
    if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
    const derived = Buffer.from(await scryptAsync(password, parts[1], 64));
    const expected = Buffer.from(parts[2], 'hex');
    return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
  } catch (_) {
    return false;
  }
}

function getMaintenanceState() {
  const settings = readData().settings;
  return {
    global: Boolean(settings.maintenanceMode),
    features: settings.featureMaintenance || {}
  };
}

function isFeatureOffline(feature) {
  const state = getMaintenanceState();
  return state.global || Boolean(state.features[feature]);
}

if (!ADMIN_PASSWORD) {
  console.warn('[WARN] ADMIN_PASSWORD is not set in Environment Variables. Admin login is disabled until configured.');
}

app.use(express.json({ limit: '1mb' }));
app.use((req, res, next) => {
  const requested = path.basename(String(req.path || '').toLowerCase());
  if (requested === 'data.json' || requested === '.env' || requested === 'server.js') {
    return res.status(404).end();
  }
  next();
});
app.use(express.static(__dirname));

// EventSource cannot send custom headers, so issue a short-lived opaque stream ticket first.
app.post('/api/events/ticket', async (req, res) => {
  cleanStreamTickets();
  if (!loginLimiter(streamTicketAttempts, req, 120)) return res.status(429).json({ error: 'Слишком много запросов на live-подключение.' });
  const adminToken = req.headers['x-admin-token'];
  let auth;
  if (isAdminTokenValid(adminToken)) auth = { role: 'admin', adminToken };
  else {
    const user = getUserFromToken(requestUserToken(req), true);
    if (user) {
      if (user.isBanned) {
        if (await banExpired(user)) return res.status(401).json({ error: 'Срок блокировки истёк. Войдите снова.' });
        return res.status(403).json({ error: 'Аккаунт заблокирован', banned: true, reason: user.banReason || '', bannedBy: user.bannedBy || 'Администрация FROST BOOST', banUntil: user.banUntil || null });
      }
      auth = { role: 'user', userId: user.id };
    } else auth = { role: 'visitor' };
  }
  const ticket = crypto.randomBytes(32).toString('hex');
  streamTickets.set(ticket, { ...auth, expiresAt: Date.now() + STREAM_TICKET_TTL });
  res.json({ ticket, expiresIn: STREAM_TICKET_TTL });
});

app.get('/api/events', (req, res) => {
  cleanStreamTickets();
  const auth = streamTickets.get(String(req.query.ticket || ''));
  if (!auth || auth.expiresAt <= Date.now()) return res.status(401).end();
  if (auth.role === 'admin' && !isAdminTokenValid(auth.adminToken)) return res.status(401).end();
  if (auth.role === 'user') {
    const account = readData().users.find((item) => item.id === auth.userId);
    if (!account || account.isBanned) return res.status(403).end();
  }
  res.status(200);
  res.set({ 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache, no-transform', 'Connection': 'keep-alive', 'X-Accel-Buffering': 'no' });
  if (typeof res.flushHeaders === 'function') res.flushHeaders();
  const client = { res, role: auth.role, userId: auth.userId || null, adminToken: auth.adminToken || null };
  liveStreams.add(client);
  res.write(`event: update\ndata: ${JSON.stringify({ type: 'connected', data: { online: currentOnlineCount() }, at: new Date().toISOString() })}\n\n`);
  publishPresence();
  const heartbeat = setInterval(() => {
    if (client.role === 'admin' && !isAdminTokenValid(client.adminToken)) {
      try { res.write(`event: update\ndata: ${JSON.stringify({ type: 'admin_session_expired', data: {}, at: new Date().toISOString() })}\n\n`); res.end(); } catch (_) {}
      clearInterval(heartbeat);
      return;
    }
    try { res.write(`: heartbeat ${Date.now()}\n\n`); } catch (_) {}
  }, 25000);
  req.on('close', () => { clearInterval(heartbeat); liveStreams.delete(client); publishPresence(); });
});

// Public state: settings and approved reviews only.
app.get('/api/state', (req, res) => {
  const data = readData();
  const approvedReviews = data.reviews.filter((review) => review.status === 'approved' && !String(review.meta || '').includes('Демо'));
  res.json({ settings: data.settings, reviews: approvedReviews, announcements: data.announcements.filter((a) => a.active !== false).slice(0, 5), googleClientId: GOOGLE_CLIENT_ID || '' });
});

// Email + password registration.
app.post('/api/auth/register', async (req, res) => {
  if (!loginLimiter(authAttempts, req, MAX_AUTH_ATTEMPTS)) return res.status(429).json({ error: 'Слишком много попыток. Попробуйте через 15 минут.' });
  const name = String(req.body?.name || '').trim().slice(0, 40);
  const email = String(req.body?.email || '').trim().toLowerCase().slice(0, 120);
  const password = String(req.body?.password || '');
  if (name.length < 2) return res.status(400).json({ error: 'Имя должно содержать минимум 2 символа' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Введите корректную почту' });
  if (password.length < 8 || password.length > 128) return res.status(400).json({ error: 'Пароль должен содержать от 8 до 128 символов' });
  const deviceId = req.headers['x-device-id'] || req.body?.deviceId;
  if (deviceIsBanned(deviceId)) return res.status(403).json({ error: 'Это устройство заблокировано администрацией FROST BOOST', banned: true, deviceBanned: true });
  const data = readData();
  if (data.users.some((user) => user.email === email)) return res.status(409).json({ error: 'Аккаунт с такой почтой уже существует' });
  const user = {
    id: crypto.randomUUID(), name, email, picture: '', provider: 'password',
    passwordHash: await hashPassword(password), createdAt: new Date().toISOString(),
    isBanned: false, banReason: '', banUntil: null, bannedBy: '', deviceBanned: false, authVersion: 0
  };
  recordUserDevice(user, deviceId);
  data.users.push(user);
  await writeData(data);
  await recordActivity('user', `Новая регистрация: ${user.name}`);
  publishLive('user_registered', { user: publicUser(user) }, 'admin');
  res.status(201).json({ token: issueUserToken(user), user: publicUser(user) });
});

// Email + password login.
app.post('/api/auth/login', async (req, res) => {
  if (!loginLimiter(authAttempts, req, MAX_AUTH_ATTEMPTS)) return res.status(429).json({ error: 'Слишком много попыток. Попробуйте через 15 минут.' });
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const data = readData();
  const deviceId = req.headers['x-device-id'] || req.body?.deviceId;
  if (deviceIsBanned(deviceId)) return res.status(403).json({ error: 'Это устройство заблокировано администрацией FROST BOOST', banned: true, deviceBanned: true });
  const user = data.users.find((item) => item.email === email);
  if (!user || !user.passwordHash || !(await verifyPassword(password, user.passwordHash))) {
    return res.status(401).json({ error: 'Неверная почта или пароль' });
  }
  if (user.isBanned && !(await banExpired(user))) return res.status(403).json({ error: 'Аккаунт заблокирован', banned: true, reason: user.banReason || '', bannedBy: user.bannedBy || 'Администрация FROST BOOST', banUntil: user.banUntil || null });
  recordUserDevice(user, deviceId); await writeData(data);
  res.json({ token: issueUserToken(user), user: publicUser(user) });
});

app.get('/api/auth/me', requireUser, (req, res) => res.json({ user: publicUser(req.account) }));

app.patch('/api/auth/profile', requireUser, async (req, res) => {
  const data = readData();
  const user = data.users.find((item) => item.id === req.account.id);
  if (!user) return res.status(404).json({ error: 'Аккаунт не найден' });
  const name = String(req.body?.name || '').trim().slice(0, 40);
  const email = String(req.body?.email || '').trim().toLowerCase().slice(0, 120);
  const currentPassword = String(req.body?.currentPassword || '');
  if (name.length < 2) return res.status(400).json({ error: 'Имя должно содержать минимум 2 символа' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Введите корректную почту' });
  const googleOnly = !user.passwordHash && String(user.provider || '').toLowerCase().includes('google');
  if (googleOnly) {
    if (email !== user.email) return res.status(403).json({ error: 'Для Google-аккаунта изменение почты требует отдельного подтверждения нового адреса. Имя можно изменить без смены почты.' });
  } else if (!user.passwordHash || !(await verifyPassword(currentPassword, user.passwordHash))) {
    return res.status(403).json({ error: 'Подтвердите текущий пароль для изменения профиля.' });
  }
  if (data.users.some((item) => item.id !== user.id && item.email === email)) return res.status(409).json({ error: 'Эта почта уже используется' });
  user.name = name;
  user.email = email;
  user.authVersion = Number(user.authVersion || 0) + 1;
  await writeData(data);
  publishLive('profile_updated', { user: publicUser(user) }, 'user', user.id);
  res.json({ ok: true, user: publicUser(user), token: issueUserToken(user) });
});

app.post('/api/auth/password', requireUser, async (req, res) => {
  const data = readData();
  const user = data.users.find((item) => item.id === req.account.id);
  if (!user) return res.status(404).json({ error: 'Аккаунт не найден' });
  const currentPassword = String(req.body?.currentPassword || '');
  const newPassword = String(req.body?.newPassword || '');
  if (user.passwordHash && !(await verifyPassword(currentPassword, user.passwordHash))) return res.status(403).json({ error: 'Текущий пароль не подходит.' });
  if (newPassword.length < 8 || newPassword.length > 128) return res.status(400).json({ error: 'Новый пароль должен содержать от 8 до 128 символов' });
  user.passwordHash = await hashPassword(newPassword);
  user.authVersion = Number(user.authVersion || 0) + 1;
  await writeData(data);
  res.json({ ok: true, token: issueUserToken(user) });
});


// Google Identity Services: verify the ID token and persist the account.
app.post('/api/auth/google', async (req, res) => {
  if (!GOOGLE_CLIENT_ID) return res.status(503).json({ error: 'GOOGLE_CLIENT_ID is not configured on the server' });
  if (!loginLimiter(authAttempts, req, MAX_AUTH_ATTEMPTS)) return res.status(429).json({ error: 'Слишком много попыток. Попробуйте позже.' });
  const credential = req.body && req.body.credential;
  if (!credential) return res.status(400).json({ error: 'Missing credential' });
  try {
    const verifyRes = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(credential)}`);
    if (!verifyRes.ok) return res.status(401).json({ error: 'Invalid Google token' });
    const payload = await verifyRes.json();
    if (payload.aud !== GOOGLE_CLIENT_ID || !payload.email || String(payload.email_verified) !== 'true') {
      return res.status(401).json({ error: 'Google account is not verified for this application' });
    }
    const data = readData();
    const deviceId = req.headers['x-device-id'] || req.body?.deviceId;
    if (deviceIsBanned(deviceId)) return res.status(403).json({ error: 'Это устройство заблокировано администрацией FROST BOOST', banned: true, deviceBanned: true });
    const email = String(payload.email).trim().toLowerCase().slice(0, 120);
    let user = data.users.find((item) => item.email === email);
    const isNewUser = !user;
    if (!user) {
      user = {
        id: crypto.randomUUID(), name: String(payload.name || payload.given_name || 'Пользователь').slice(0, 40),
        email, picture: String(payload.picture || '').slice(0, 500), provider: 'google',
        createdAt: new Date().toISOString(), isBanned: false, banReason: '', banUntil: null, bannedBy: '', deviceBanned: false, authVersion: 0
      };
      recordUserDevice(user, deviceId);
      data.users.push(user);
    } else {
      user.picture = String(payload.picture || user.picture || '').slice(0, 500);
      if (!user.name || user.provider === 'google') user.name = String(payload.name || user.name || 'Пользователь').slice(0, 40);
      if (user.provider !== 'google') user.provider = 'password + Google';
    }
    recordUserDevice(user, deviceId);
    await writeData(data);
    if (isNewUser) { await recordActivity('user', `Новая регистрация через Google: ${user.name}`); publishLive('user_registered', { user: publicUser(user) }, 'admin'); }
    if (user.isBanned && !(await banExpired(user))) return res.status(403).json({ error: 'Аккаунт заблокирован', banned: true, reason: user.banReason || '', bannedBy: user.bannedBy || 'Администрация FROST BOOST', banUntil: user.banUntil || null });
    res.json({ token: issueUserToken(user), user: publicUser(user) });
  } catch (error) {
    console.error('[AUTH] Google verification failed:', error.message);
    res.status(500).json({ error: 'Failed to verify Google token' });
  }
});

// Public review submission; authenticated users are linked to their persistent accounts.
app.post('/api/reviews/submit', async (req, res) => {
  if (isFeatureOffline('reviews')) return res.status(503).json({ error: 'Раздел отзывов временно на техническом обслуживании' });
  if (!loginLimiter(reviewAttempts, req, MAX_REVIEWS_PER_WINDOW)) return res.status(429).json({ error: 'Too many reviews submitted recently' });
  const text = String(req.body?.text || '').trim().slice(0, 500);
  if (text.length < 5) return res.status(400).json({ error: 'Review text too short' });
  const stars = Math.max(1, Math.min(5, parseInt(req.body?.stars, 10) || 5));
  const format = String(req.body?.format || 'Буст').trim().slice(0, 40);
  const user = getUserFromToken(requestUserToken(req));
  if (user?.isBanned) return res.status(403).json({ error: 'Аккаунт заблокирован', banned: true, reason: user.banReason || '' });
  const author = user ? user.name : (String(req.body?.author || '').trim().slice(0, 40) || 'Клиент');
  const data = readData();
  const review = {
    id: Date.now(), stars, text,
    meta: `${author} • ${format} • ${new Date().toLocaleDateString('ru-RU')}`,
    status: 'pending', reply: '', verifiedGoogle: Boolean(user && String(user.provider).includes('Google'))
  };
  data.reviews.unshift(review);
  data.reviews = data.reviews.slice(0, 300);
  await writeData(data);
  res.json({ ok: true, id: review.id });
});

// Per-administrator login. The first successful legacy ADMIN_PASSWORD login bootstraps the OWNER account.
app.post('/api/login', async (req, res) => {
  const ip = getClientIp(req);
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (entry && now < entry.resetAt && entry.count >= MAX_ADMIN_ATTEMPTS) return res.status(429).json({ error: 'Too many attempts' });
  if (!entry || now >= entry.resetAt) loginAttempts.set(ip, { count: 0, resetAt: now + WINDOW_MS });
  const username = String(req.body?.username || 'owner').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const data = readData();
  if (!data.admins.length && ADMIN_PASSWORD && username === 'owner' && safeEqualPassword(password, ADMIN_PASSWORD)) {
    data.admins.push({
      id: crypto.randomUUID(), username: 'owner', name: 'Владелец FROST BOOST',
      tag: 'OWNER', role: 'owner', bio: 'Управляю проектом FROST BOOST',
      picture: '', passwordHash: await hashPassword(password), createdAt: new Date().toISOString()
    });
    await writeData(data);
  }
  const admin = data.admins.find((item) => item.username === username);
  if (!admin || !(await verifyPassword(password, admin.passwordHash))) {
    loginAttempts.get(ip).count += 1;
    return res.status(403).json({ error: 'Неверный логин или пароль администратора' });
  }
  loginAttempts.delete(ip);
  cleanupExpiredAdminTokens();
  const token = crypto.randomBytes(32).toString('hex');
  adminTokens.set(token, now);
  adminTokenProfiles.set(token, publicAdmin(admin));
  res.json({
    token, admin: publicAdmin(admin), settings: data.settings, reviews: data.reviews, orders: data.orders,
    users: data.users.map(publicUser), userCount: data.users.length
  });
});

// Public directory of administrators: no email, username, password hash or private settings.
app.get('/api/admins', (req, res) => {
  const admins = readData().admins.map(publicAdmin);
  res.json({ admins });
});
app.get('/api/admins/:tag', (req, res) => {
  const tag = String(req.params.tag || '').replace(/^#/, '').toUpperCase();
  const admin = readData().admins.find((item) => String(item.tag).toUpperCase() === tag);
  if (!admin) return res.status(404).json({ error: 'Профиль администратора не найден' });
  res.json({ admin: publicAdmin(admin) });
});

// Owner-only management of individual administrator accounts.
app.get('/api/admin/accounts', requireAdmin, (req, res) => {
  if (req.adminProfile.role !== 'owner') return res.status(403).json({ error: 'Только владелец может управлять администраторами' });
  res.json({ admins: readData().admins.map((a) => ({ ...publicAdmin(a), username: a.username })) });
});
app.post('/api/admin/accounts', requireAdmin, async (req, res) => {
  if (req.adminProfile.role !== 'owner') return res.status(403).json({ error: 'Только владелец может создавать администраторов' });
  const username = String(req.body?.username || '').trim().toLowerCase();
  const name = String(req.body?.name || '').trim().slice(0, 50);
  const tag = String(req.body?.tag || '').trim().replace(/^#/, '').toUpperCase().slice(0, 20);
  const role = String(req.body?.role || 'admin').toLowerCase() === 'moderator' ? 'moderator' : 'admin';
  const password = String(req.body?.password || '');
  const data = readData();
  if (!/^[a-z0-9._-]{3,24}$/.test(username)) return res.status(400).json({ error: 'Логин: 3–24 символа, латиница и цифры' });
  if (name.length < 2 || !/^[A-Z0-9_-]{2,20}$/.test(tag)) return res.status(400).json({ error: 'Проверьте имя и уникальный тег' });
  if (password.length < 10 || password.length > 128) return res.status(400).json({ error: 'Пароль должен содержать от 10 до 128 символов' });
  if (data.admins.some((a) => a.username === username || String(a.tag).toUpperCase() === tag)) return res.status(409).json({ error: 'Такой логин или тег уже существует' });
  const admin = { id: crypto.randomUUID(), username, name, tag, role, bio: String(req.body?.bio || '').trim().slice(0, 180), picture: '', passwordHash: await hashPassword(password), createdAt: new Date().toISOString() };
  data.admins.push(admin); await writeData(data);
  await recordActivity('admin', `Создан профиль администратора #${tag}`);
  publishLive('admins_updated', {}, 'all');
  res.status(201).json({ ok: true, admin: publicAdmin(admin) });
});
app.patch('/api/admin/accounts/:id', requireAdmin, async (req, res) => {
  if (req.adminProfile.role !== 'owner') return res.status(403).json({ error: 'Только владелец может управлять администраторами' });
  const data = readData();
  const admin = data.admins.find((a) => a.id === req.params.id);
  if (!admin) return res.status(404).json({ error: 'Администратор не найден' });
  if (req.body?.password) {
    const password = String(req.body.password);
    if (password.length < 10 || password.length > 128) return res.status(400).json({ error: 'Пароль должен содержать от 10 до 128 символов' });
    admin.passwordHash = await hashPassword(password);
    for (const [token, profile] of adminTokenProfiles.entries()) if (profile.id === admin.id) { adminTokens.delete(token); adminTokenProfiles.delete(token); }
  }
  if (typeof req.body?.bio === 'string') admin.bio = req.body.bio.trim().slice(0, 180);
  if (typeof req.body?.name === 'string' && req.body.name.trim().length >= 2) admin.name = req.body.name.trim().slice(0, 50);
  await writeData(data); publishLive('admins_updated', {}, 'all');
  res.json({ ok: true, admin: publicAdmin(admin) });
});

app.post('/api/logout', (req, res) => {
  const token = req.headers['x-admin-token'];
  if (token) { adminTokens.delete(token); adminTokenProfiles.delete(token); }
  res.json({ ok: true });
});

// Public order submission.
app.post('/api/orders', async (req, res) => {
  if (isFeatureOffline('order')) return res.status(503).json({ error: 'Приём заказов временно на техническом обслуживании' });
  const data = readData();
  const time = String(req.body?.time || new Date().toLocaleString('ru-RU')).slice(0, 64);
  const text = String(req.body?.text || '').slice(0, 2000);
  if (!text.trim()) return res.status(400).json({ error: 'Empty order' });
  data.orders.unshift({ id: Date.now(), time, text });
  data.orders = data.orders.slice(0, 200);
  await writeData(data);
  await recordActivity('order', 'Поступила новая заявка');
  publishLive('order_created', { order: data.orders[0] }, 'admin');
  res.json({ ok: true });
});

// Protected admin endpoints.
app.put('/api/orders', requireAdmin, async (req, res) => {
  const data = readData();
  data.orders = Array.isArray(req.body.orders) ? req.body.orders.slice(0, 500) : [];
  await writeData(data);
  publishLive('orders_updated', {}, 'admin');
  res.json({ ok: true });
});

app.put('/api/settings', requireAdmin, async (req, res) => {
  const data = readData();
  const body = req.body || {};
  const next = { ...data.settings };
  for (const key of ['brandTitle', 'ownerHandle', 'channelHandle', 'maintenanceTitle', 'maintenanceMessage']) {
    if (typeof body[key] === 'string') next[key] = body[key].trim().slice(0, key === 'maintenanceMessage' ? 500 : 100);
  }
  if (typeof body.maintenanceMode === 'boolean') next.maintenanceMode = body.maintenanceMode;
  if (body.featureMaintenance && typeof body.featureMaintenance === 'object') {
    next.featureMaintenance = { ...(next.featureMaintenance || {}) };
    for (const key of ALLOWED_FEATURES) {
      if (typeof body.featureMaintenance[key] === 'boolean') next.featureMaintenance[key] = body.featureMaintenance[key];
    }
  }
  data.settings = next;
  await writeData(data);
  await recordActivity('settings', 'Настройки сайта обновлены');
  publishLive('settings_updated', { settings: data.settings }, 'all');
  res.json({ ok: true, settings: data.settings });
});

app.get('/api/admin/overview', requireAdmin, (req, res) => {
  const data = readData();
  res.json({ admin: req.adminProfile, users: data.users.map(publicUser), orders: data.orders, reviews: data.reviews, tickets: data.tickets, activity: data.activity.slice(0, 30), online: currentOnlineCount() });
});

app.get('/api/admin/users', requireAdmin, (req, res) => {
  const data = readData();
  res.json({ users: data.users.map(publicUser), total: data.users.length });
});

app.patch('/api/admin/users/:id/ban', requireAdmin, async (req, res) => {
  const data = readData();
  const user = data.users.find((item) => item.id === req.params.id);
  if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
  const banned = Boolean(req.body?.banned);
  user.isBanned = banned;
  user.banReason = banned ? String(req.body?.reason || 'Нарушение правил').trim().slice(0, 200) : '';
  user.bannedBy = banned ? (req.adminProfile?.name || 'Администрация FROST BOOST') : '';
  const hours = Math.max(0, Math.min(8760, Number(req.body?.durationHours) || 0));
  user.banUntil = banned && hours ? new Date(Date.now() + hours * 3600000).toISOString() : null;
  user.bannedAt = banned ? new Date().toISOString() : null;
  user.deviceBanned = Boolean(banned && req.body?.banDevice && user.deviceHash);
  if (user.deviceBanned) {
    data.bannedDevices = data.bannedDevices.filter((entry) => entry.hash !== user.deviceHash);
    data.bannedDevices.push({ hash: user.deviceHash, userId: user.id, reason: user.banReason, until: user.banUntil, createdAt: new Date().toISOString() });
  } else if (!banned && user.deviceHash) {
    data.bannedDevices = data.bannedDevices.filter((entry) => entry.hash !== user.deviceHash);
  }
  user.authVersion = Number(user.authVersion || 0) + 1;
  await writeData(data);
  const userView = publicUser(user);
  await recordActivity('ban', `${banned ? 'Заблокирован' : 'Разблокирован'} аккаунт: ${user.name || user.email}`);
  publishLive('users_changed', { user: userView, action: banned ? 'banned' : 'unbanned' }, 'admin');
  publishLive(banned ? 'account_banned' : 'account_unbanned', { reason: user.banReason || '', bannedBy: user.bannedBy || 'Администрация FROST BOOST', banUntil: user.banUntil || null, deviceBanned: Boolean(user.deviceBanned) }, 'user', user.id);
  res.json({ ok: true, user: userView });
});

// User support tickets. Only authenticated accounts can create their own ticket.
app.post('/api/tickets', requireUser, async (req, res) => {
  const subject = String(req.body?.subject || '').trim().slice(0, 100);
  const message = String(req.body?.message || '').trim().slice(0, 2000);
  if (subject.length < 3 || message.length < 5) return res.status(400).json({ error: 'Заполните тему и сообщение.' });
  const data = readData();
  const ticket = { id: crypto.randomUUID(), userId: req.account.id, userName: req.account.name, userEmail: req.account.email, subject, messages: [{ from: 'user', text: message, at: new Date().toISOString() }], status: 'open', createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() };
  data.tickets.unshift(ticket); data.tickets = data.tickets.slice(0, 300); await writeData(data);
  await recordActivity('ticket', `Новый тикет: ${ticket.subject}`);
  publishLive('ticket_created', { ticket: { id: ticket.id, subject: ticket.subject, userName: ticket.userName, userEmail: ticket.userEmail } }, 'admin');
  res.status(201).json({ ok: true, ticket: { id: ticket.id, subject: ticket.subject, status: ticket.status, createdAt: ticket.createdAt } });
});
app.get('/api/tickets/mine', requireUser, (req, res) => {
  const data = readData();
  res.json({ tickets: data.tickets.filter((t) => t.userId === req.account.id).map((t) => ({ id:t.id, subject:t.subject, messages:t.messages, status:t.status, createdAt:t.createdAt, updatedAt:t.updatedAt })) });
});
app.post('/api/tickets/:id/messages', requireUser, async (req, res) => {
  const message = String(req.body?.message || '').trim().slice(0, 2000);
  if (message.length < 2) return res.status(400).json({ error: 'Сообщение слишком короткое.' });
  const data = readData();
  const ticket = data.tickets.find((item) => item.id === req.params.id && item.userId === req.account.id);
  if (!ticket) return res.status(404).json({ error: 'Тикет не найден.' });
  if (ticket.status === 'closed') return res.status(409).json({ error: 'Тикет закрыт. Создайте новое обращение.' });
  if (!Array.isArray(ticket.messages)) ticket.messages = [];
  ticket.messages.push({ from: 'user', text: message, at: new Date().toISOString() });
  ticket.status = 'open';
  ticket.updatedAt = new Date().toISOString();
  await writeData(data);
  await recordActivity('ticket', `Новое сообщение в тикете: ${ticket.subject}`);
  publishLive('ticket_updated', { ticketId: ticket.id, status: ticket.status, newMessage: true }, 'admin');
  res.status(201).json({ ok: true });
});
app.get('/api/admin/tickets', requireAdmin, (req, res) => res.json({ tickets: readData().tickets }));
app.patch('/api/admin/tickets/:id', requireAdmin, async (req, res) => {
  const data = readData(), ticket = data.tickets.find((t) => t.id === req.params.id);
  if (!ticket) return res.status(404).json({ error: 'Тикет не найден' });
  const reply = String(req.body?.reply || '').trim().slice(0, 2000);
  if (reply) ticket.messages.push({ from: 'admin', text: reply, at: new Date().toISOString() });
  if (['open','answered','closed'].includes(req.body?.status)) ticket.status = req.body.status;
  ticket.updatedAt = new Date().toISOString(); await writeData(data);
  await recordActivity('ticket', `Обновлён тикет: ${ticket.subject}`);
  publishLive('ticket_updated', { ticketId: ticket.id, status: ticket.status }, 'admin');
  publishLive('ticket_updated', { ticketId: ticket.id, status: ticket.status }, 'user', ticket.userId);
  res.json({ ok:true, ticket });
});
app.post('/api/admin/announcements', requireAdmin, async (req, res) => {
  const text = String(req.body?.text || '').trim().slice(0, 500);
  if (text.length < 2) return res.status(400).json({ error: 'Введите текст объявления.' });
  const data = readData(); const item = { id: crypto.randomUUID(), text, active: true, createdAt: new Date().toISOString() };
  data.announcements.unshift(item); data.announcements = data.announcements.slice(0, 20); await writeData(data);
  await recordActivity('announcement', 'Опубликовано объявление');
  publishLive('announcements_updated', { action: 'created' }, 'all');
  res.status(201).json({ ok:true, announcement:item });
});
app.delete('/api/admin/announcements/:id', requireAdmin, async (req, res) => {
  const data = readData(); data.announcements = data.announcements.filter((a) => a.id !== req.params.id); await writeData(data);
  publishLive('announcements_updated', { action: 'deleted' }, 'all');
  res.json({ok:true});
});

app.post('/api/reviews', requireAdmin, async (req, res) => {
  const data = readData();
  data.reviews.unshift(req.body);
  await writeData(data);
  publishLive('reviews_updated', {}, 'all');
  res.json({ ok: true });
});

app.put('/api/reviews/:id', requireAdmin, async (req, res) => {
  const data = readData();
  const id = Number(req.params.id);
  const index = data.reviews.findIndex((review) => Number(review.id) === id);
  if (index === -1) return res.status(404).json({ error: 'Not found' });
  data.reviews[index] = req.body;
  await writeData(data);
  publishLive('reviews_updated', {}, 'all');
  res.json({ ok: true });
});

app.delete('/api/reviews/:id', requireAdmin, async (req, res) => {
  const data = readData();
  const id = Number(req.params.id);
  data.reviews = data.reviews.filter((review) => Number(review.id) !== id);
  await writeData(data);
  publishLive('reviews_updated', {}, 'all');
  res.json({ ok: true });
});


app.use((error, req, res, next) => {
  console.error('[API] Unhandled request error:', error && error.message ? error.message : error);
  if (res.headersSent) return next(error);
  res.status(500).json({ error: 'Внутренняя ошибка сервера. Попробуйте позже.' });
});

async function startServer() {
  try {
    await initializeDatabase();
    lastEventId = Number((await pool.query('SELECT COALESCE(MAX(id), 0)::bigint AS id FROM app_events')).rows[0].id);
    eventPoller = setInterval(pollDatabaseEvents, 500);
    eventPoller.unref?.();
    app.listen(PORT, () => console.log(`FROST BOOST server running on port ${PORT} (Neon PostgreSQL)`));
  } catch (error) {
    console.error('[FATAL] Database initialization failed:', error);
    process.exit(1);
  }
}
startServer();

process.on('SIGTERM', async () => {
  if (eventPoller) clearInterval(eventPoller);
  try { await writeQueue; await pool.end(); } catch (_) {}
  process.exit(0);
});
process.on('SIGINT', async () => {
  if (eventPoller) clearInterval(eventPoller);
  try { await writeQueue; await pool.end(); } catch (_) {}
  process.exit(0);
});
