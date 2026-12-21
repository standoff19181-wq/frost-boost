const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { promisify } = require('util');
const scryptAsync = promisify(crypto.scrypt);

const app = express();
app.set('trust proxy', 1);

const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });

const adminTokens = new Map();
const loginAttempts = new Map();
const reviewAttempts = new Map();
const authAttempts = new Map();
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_ADMIN_ATTEMPTS = 5;
const MAX_REVIEWS_PER_WINDOW = 3;
const MAX_AUTH_ATTEMPTS = 10;
const WINDOW_MS = 15 * 60 * 1000;
const ALLOWED_FEATURES = ['format', 'order', 'reviews', 'calc', 'gallery', 'ranks', 'faq'];
const VALID_THEMES = ['frost-glass', 'arctic-neon', 'obsidian-ice', 'aurora-mint', 'crimson-zero'];
const ADMIN_PATH_RAW = String(process.env.ADMIN_PATH || '/gate-fb-9x7k2q').trim();
const ADMIN_PATH = ADMIN_PATH_RAW.startsWith('/') ? ADMIN_PATH_RAW : `/${ADMIN_PATH_RAW}`;
const chatClients = new Set();
const chatAttempts = new Map();
const MAX_CHAT_PER_WINDOW = 20;

function maskEmail(email) {
  const str = String(email || '').trim();
  const at = str.indexOf('@');
  if (at <= 0) return '•••@•••';
  return `${str.slice(0, 1)}•••${str.slice(at)}`;
}

function slugifyAdmin(value) {
  return String(value || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9а-яё_-]+/gi, '-')
    .replace(/^-+|-+$/g, '') || `admin-${Date.now()}`;
}

function publicAdmin(admin) {
  return {
    id: admin.id,
    slug: admin.slug,
    name: admin.name,
    role: admin.role || 'admin',
    accessLevel: admin.role === 'superadmin' ? 5 : 3,
    tag: admin.tag || 'STAFF',
    tagColor: admin.tagColor || '#38bdf8',
    bio: admin.bio || '',
    theme: VALID_THEMES.includes(admin.theme) ? admin.theme : 'frost-glass',
    isOnline: Boolean(admin.isOnline),
    actionsCount: Number(admin.actionsCount || 0),
    createdAt: admin.createdAt || new Date().toISOString()
  };
}

function privateAdmin(admin) {
  return {
    ...publicAdmin(admin),
    email: admin.email || '',
    maskedEmail: maskEmail(admin.email || '')
  };
}

function broadcastChat(event, payload) {
  const frame = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of chatClients) {
    try { res.write(frame); } catch (_) { chatClients.delete(res); }
  }
}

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
  tickets: [],
  announcements: [],
  bannedDevices: [],
  admins: [],
  adminSessions: {},
  chatMessages: [],
  sessionSecret: crypto.randomBytes(32).toString('hex')
};

function readData() {
  let data;
  if (!fs.existsSync(DATA_FILE)) {
    data = JSON.parse(JSON.stringify(defaultData));
    writeData(data);
    return data;
  }
  data = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  data.settings = { ...defaultData.settings, ...(data.settings || {}) };
  if (!data.settings.featureMaintenance || typeof data.settings.featureMaintenance !== 'object') data.settings.featureMaintenance = {};
  data.reviews = Array.isArray(data.reviews) ? data.reviews : [];
  data.orders = Array.isArray(data.orders) ? data.orders : [];
  data.users = Array.isArray(data.users) ? data.users : [];
  data.tickets = Array.isArray(data.tickets) ? data.tickets : [];
  data.announcements = Array.isArray(data.announcements) ? data.announcements : [];
  data.bannedDevices = Array.isArray(data.bannedDevices) ? data.bannedDevices : [];
  data.admins = Array.isArray(data.admins) ? data.admins : [];
  data.chatMessages = Array.isArray(data.chatMessages) ? data.chatMessages : [];
  if (!data.adminSessions || typeof data.adminSessions !== 'object') data.adminSessions = {};
  if (data.settings.ownerHandle === 'Uninp84') data.settings.ownerHandle = 'Uninp';
  if (!data.sessionSecret) data.sessionSecret = defaultData.sessionSecret;
  return data;
}

function writeData(data) {
  const tmp = `${DATA_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmp, DATA_FILE);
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
  for (const [token, entry] of adminTokens.entries()) {
    const created = typeof entry === 'number' ? entry : entry.createdAt;
    if (now - created > TOKEN_TTL_MS) adminTokens.delete(token);
  }
  const data = readData();
  let dirty = false;
  for (const [token, entry] of Object.entries(data.adminSessions || {})) {
    if (!entry || now - Number(entry.createdAt || 0) > TOKEN_TTL_MS) {
      delete data.adminSessions[token];
      dirty = true;
    }
  }
  if (dirty) writeData(data);
}

function resolveAdminFromToken(token) {
  if (!token) return null;
  cleanupExpiredAdminTokens();
  const data = readData();
  const mem = adminTokens.get(token);
  const stored = data.adminSessions[token];
  const entry = stored || (typeof mem === 'object' ? mem : null);
  if (entry && entry.adminId) {
    return data.admins.find((a) => a.id === entry.adminId) || null;
  }
  if (mem) return data.admins[0] || null;
  return null;
}

function requireAdmin(req, res, next) {
  const admin = resolveAdminFromToken(req.headers['x-admin-token']);
  if (!admin) return res.status(401).json({ error: 'Unauthorized' });
  req.admin = admin;
  req.adminToken = req.headers['x-admin-token'];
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

function getUserFromToken(token) {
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
    if (!user || Number(user.authVersion || 0) !== Number(decoded.ver || 0)) return null;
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
function banExpired(user) {
  if (user.isBanned && user.banUntil && new Date(user.banUntil).getTime() <= Date.now()) {
    const data = readData();
    const stored = data.users.find((item) => item.id === user.id);
    if (stored) { stored.isBanned = false; stored.banReason = ''; stored.banUntil = null; stored.bannedBy = ''; stored.authVersion = Number(stored.authVersion || 0) + 1; Object.assign(user, stored); writeData(data); }
    return true;
  }
  return false;
}

function requireUser(req, res, next) {
  if (deviceIsBanned(req.headers['x-device-id'])) return res.status(403).json({ error: 'Это устройство заблокировано администрацией FROST BOOST', banned: true, deviceBanned: true });
  const user = getUserFromToken(requestUserToken(req));
  if (!user) return res.status(401).json({ error: 'Необходимо войти в аккаунт' });
  if (user.isBanned && !banExpired(user)) {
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
    maskedEmail: maskEmail(user.email),
    theme: VALID_THEMES.includes(user.theme) ? user.theme : 'frost-glass',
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
app.get(ADMIN_PATH, (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});
app.use(express.static(__dirname));

// Public state: settings and approved reviews only.
app.get('/api/state', (req, res) => {
  const data = readData();
  const approvedReviews = data.reviews.filter((review) => review.status === 'approved' && !String(review.meta || '').includes('Демо'));
  res.json({ settings: data.settings, reviews: approvedReviews, announcements: data.announcements.filter((a) => a.active !== false).slice(0, 5), admins: data.admins.map(publicAdmin), googleClientId: GOOGLE_CLIENT_ID || '' });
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
  writeData(data);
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
  if (user.isBanned && !banExpired(user)) return res.status(403).json({ error: 'Аккаунт заблокирован', banned: true, reason: user.banReason || '', bannedBy: user.bannedBy || 'Администрация FROST BOOST', banUntil: user.banUntil || null });
  recordUserDevice(user, deviceId); writeData(data);
  res.json({ token: issueUserToken(user), user: publicUser(user) });
});

app.get('/api/auth/me', requireUser, (req, res) => res.json({ user: publicUser(req.account) }));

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
    writeData(data);
    if (user.isBanned && !banExpired(user)) return res.status(403).json({ error: 'Аккаунт заблокирован', banned: true, reason: user.banReason || '', bannedBy: user.bannedBy || 'Администрация FROST BOOST', banUntil: user.banUntil || null });
    res.json({ token: issueUserToken(user), user: publicUser(user) });
  } catch (error) {
    console.error('[AUTH] Google verification failed:', error.message);
    res.status(500).json({ error: 'Failed to verify Google token' });
  }
});

// Public review submission; authenticated users are linked to their persistent accounts.
app.post('/api/reviews/submit', (req, res) => {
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
  writeData(data);
  res.json({ ok: true, id: review.id });
});

async function ensureDefaultAdmins() {
  const data = readData();
  if (data.admins.length === 0 && ADMIN_PASSWORD) {
    data.admins.push({
      id: 'adm_owner',
      slug: slugifyAdmin(data.settings.ownerHandle || 'Uninp'),
      name: data.settings.ownerHandle || 'Uninp',
      email: 'owner@frostboost.local',
      role: 'superadmin',
      tag: 'OWNER',
      tagColor: '#22c55e',
      bio: 'Главный администратор платформы FROST BOOST. По вопросам сотрудничества и поддержки.',
      theme: 'frost-glass',
      isOnline: true,
      actionsCount: 0,
      passwordHash: await hashPassword(ADMIN_PASSWORD),
      createdAt: new Date().toISOString()
    });
    writeData(data);
  }
}

// Check if current URL path is the secret admin gate (never leaks the path itself).
app.get('/api/gate-check', (req, res) => {
  const requested = String(req.query.path || '').trim();
  res.json({ isGate: requested === ADMIN_PATH });
});

// Admin login (per-admin scrypt password + legacy ADMIN_PASSWORD fallback).
app.post('/api/login', async (req, res) => {
  await ensureDefaultAdmins();
  const ip = getClientIp(req);
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (entry && now < entry.resetAt && entry.count >= MAX_ADMIN_ATTEMPTS) return res.status(429).json({ error: 'Too many attempts' });
  if (!entry || now >= entry.resetAt) loginAttempts.set(ip, { count: 0, resetAt: now + WINDOW_MS });

  const data = readData();
  const identifier = String(req.body?.identifier || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  if (!password) return res.status(400).json({ error: 'Введите пароль' });

  let matched = null;
  if (identifier) {
    const candidate = data.admins.find(
      (a) => a.name.toLowerCase() === identifier || a.slug.toLowerCase() === identifier || String(a.email || '').toLowerCase() === identifier
    );
    if (candidate && candidate.passwordHash && (await verifyPassword(password, candidate.passwordHash))) matched = candidate;
    else if (candidate && candidate.role === 'superadmin' && ADMIN_PASSWORD && safeEqualPassword(password, ADMIN_PASSWORD)) matched = candidate;
  } else {
    for (const a of data.admins) {
      if (a.passwordHash && (await verifyPassword(password, a.passwordHash))) { matched = a; break; }
    }
    if (!matched && ADMIN_PASSWORD && safeEqualPassword(password, ADMIN_PASSWORD)) matched = data.admins[0] || null;
  }

  if (!matched) {
    if (!data.admins.length && !ADMIN_PASSWORD) return res.status(503).json({ error: 'ADMIN_PASSWORD is not configured on the server' });
    loginAttempts.get(ip).count += 1;
    return res.status(403).json({ error: 'Неверный логин или пароль' });
  }

  loginAttempts.delete(ip);
  cleanupExpiredAdminTokens();
  const token = crypto.randomBytes(32).toString('hex');
  matched.isOnline = true;
  data.adminSessions[token] = { adminId: matched.id, createdAt: now };
  writeData(data);
  adminTokens.set(token, { adminId: matched.id, createdAt: now });

  res.json({
    token,
    admin: privateAdmin(matched),
    admins: data.admins.map(publicAdmin),
    settings: data.settings,
    reviews: data.reviews,
    orders: data.orders,
    users: data.users.map(publicUser),
    userCount: data.users.length
  });
});

app.post('/api/logout', (req, res) => {
  const token = req.headers['x-admin-token'];
  if (token) {
    adminTokens.delete(token);
    const data = readData();
    if (data.adminSessions && data.adminSessions[token]) {
      delete data.adminSessions[token];
      writeData(data);
    }
  }
  res.json({ ok: true });
});

app.get('/api/admin/me', requireAdmin, (req, res) => {
  const data = readData();
  res.json({
    isAdmin: true,
    admin: privateAdmin(req.admin),
    admins: data.admins.map(publicAdmin),
    settings: data.settings,
    reviews: data.reviews,
    orders: data.orders,
    users: data.users.map(publicUser),
    userCount: data.users.length
  });
});

// Public admin dossiers (no email/password ever returned).
app.get('/api/admins', async (req, res) => {
  await ensureDefaultAdmins();
  res.json({ admins: readData().admins.map(publicAdmin) });
});

app.get('/api/admins/:slug/profile', async (req, res) => {
  await ensureDefaultAdmins();
  const data = readData();
  const slug = String(req.params.slug || '').toLowerCase();
  const admin = data.admins.find((a) => a.slug.toLowerCase() === slug || a.name.toLowerCase() === slug);
  if (!admin) return res.status(404).json({ error: 'Администратор не найден' });
  const caller = resolveAdminFromToken(req.headers['x-admin-token']);
  const canPrivate = Boolean(caller && (caller.id === admin.id || caller.role === 'superadmin'));
  res.json({ admin: canPrivate ? privateAdmin(admin) : publicAdmin(admin) });
});

app.patch('/api/admin/me/profile', requireAdmin, async (req, res) => {
  const data = readData();
  const admin = data.admins.find((a) => a.id === req.admin.id);
  if (!admin) return res.status(404).json({ error: 'Админ не найден' });
  const { name, email, bio, tag, tagColor, theme, currentPassword, newPassword } = req.body || {};
  if (typeof name === 'string' && name.trim().length >= 2) admin.name = name.trim().slice(0, 32);
  if (typeof email === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) admin.email = email.trim().toLowerCase().slice(0, 120);
  if (typeof bio === 'string') admin.bio = bio.trim().slice(0, 280);
  if (typeof tag === 'string' && tag.trim()) admin.tag = tag.trim().toUpperCase().slice(0, 16);
  if (typeof tagColor === 'string' && /^#[0-9a-f]{6}$/i.test(tagColor.trim())) admin.tagColor = tagColor.trim();
  if (VALID_THEMES.includes(theme)) admin.theme = theme;
  if (newPassword) {
    if (String(newPassword).length < 6) return res.status(400).json({ error: 'Новый пароль минимум 6 символов' });
    const okCurr = (admin.passwordHash && (await verifyPassword(currentPassword || '', admin.passwordHash)))
      || (admin.role === 'superadmin' && ADMIN_PASSWORD && safeEqualPassword(currentPassword || '', ADMIN_PASSWORD));
    if (!okCurr) return res.status(403).json({ error: 'Текущий пароль указан неверно' });
    admin.passwordHash = await hashPassword(String(newPassword));
  }
  admin.actionsCount = Number(admin.actionsCount || 0) + 1;
  writeData(data);
  res.json({ ok: true, admin: privateAdmin(admin), admins: data.admins.map(publicAdmin) });
});

app.get('/api/admin/staff', requireAdmin, (req, res) => {
  const data = readData();
  const isOwner = req.admin.role === 'superadmin';
  res.json({ admins: data.admins.map((a) => (isOwner || a.id === req.admin.id ? privateAdmin(a) : publicAdmin(a))) });
});

app.post('/api/admin/staff', requireAdmin, async (req, res) => {
  if (req.admin.role !== 'superadmin') return res.status(403).json({ error: 'Добавлять админов может только OWNER' });
  const { name, email, password, tag, tagColor, bio, role } = req.body || {};
  const cleanName = String(name || '').trim().slice(0, 32);
  if (cleanName.length < 2) return res.status(400).json({ error: 'Введите имя администратора' });
  if (!password || String(password).length < 6) return res.status(400).json({ error: 'Пароль минимум 6 символов' });
  const data = readData();
  const slug = slugifyAdmin(cleanName);
  if (data.admins.some((a) => a.slug === slug || a.name.toLowerCase() === cleanName.toLowerCase())) {
    return res.status(409).json({ error: 'Администратор с таким именем уже существует' });
  }
  const created = {
    id: crypto.randomUUID(),
    slug,
    name: cleanName,
    email: String(email || `${slug}@frostboost.local`).trim().toLowerCase().slice(0, 120),
    role: role === 'superadmin' ? 'superadmin' : 'admin',
    tag: String(tag || 'MOD').trim().toUpperCase().slice(0, 16),
    tagColor: /^#[0-9a-f]{6}$/i.test(String(tagColor || '').trim()) ? String(tagColor).trim() : '#38bdf8',
    bio: String(bio || 'Сотрудник команды FROST BOOST.').trim().slice(0, 280),
    theme: 'frost-glass',
    isOnline: false,
    actionsCount: 0,
    passwordHash: await hashPassword(String(password)),
    createdAt: new Date().toISOString()
  };
  data.admins.push(created);
  writeData(data);
  res.status(201).json({ ok: true, admin: privateAdmin(created), admins: data.admins.map(publicAdmin) });
});

// User profile updates (name, email, password, custom theme).
app.patch('/api/profile', requireUser, async (req, res) => {
  const data = readData();
  const user = data.users.find((u) => u.id === req.account.id);
  if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
  const { name, email, theme, currentPassword, newPassword } = req.body || {};
  if (typeof name === 'string') {
    const clean = name.trim().slice(0, 40);
    if (clean.length < 2) return res.status(400).json({ error: 'Имя минимум 2 символа' });
    user.name = clean;
  }
  if (typeof email === 'string') {
    const cleanEmail = email.trim().toLowerCase().slice(0, 120);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) return res.status(400).json({ error: 'Некорректная почта' });
    if (data.users.some((u) => u.email === cleanEmail && u.id !== user.id)) return res.status(409).json({ error: 'Эта почта уже занята' });
    user.email = cleanEmail;
  }
  if (VALID_THEMES.includes(theme)) user.theme = theme;
  if (newPassword) {
    if (String(newPassword).length < 8) return res.status(400).json({ error: 'Новый пароль минимум 8 символов' });
    if (user.passwordHash && !(await verifyPassword(currentPassword || '', user.passwordHash))) {
      return res.status(403).json({ error: 'Текущий пароль указан неверно' });
    }
    user.passwordHash = await hashPassword(String(newPassword));
    user.authVersion = Number(user.authVersion || 0) + 1;
  }
  writeData(data);
  res.json({ ok: true, token: issueUserToken(user), user: publicUser(user) });
});

// Real-time General Chat (SSE + persistence).
app.get('/api/chat/messages', (req, res) => {
  const data = readData();
  res.json({ messages: data.chatMessages.slice(-80) });
});

app.get('/api/chat/stream', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders && res.flushHeaders();
  res.write('event: connected\ndata: {"ok":true}\n\n');
  chatClients.add(res);
  const keepAlive = setInterval(() => {
    try { res.write(': ping\n\n'); } catch (_) {}
  }, 25000);
  req.on('close', () => {
    clearInterval(keepAlive);
    chatClients.delete(res);
  });
});

app.post('/api/chat/messages', (req, res) => {
  if (!loginLimiter(chatAttempts, req, MAX_CHAT_PER_WINDOW)) {
    return res.status(429).json({ error: 'Слишком много сообщений. Подождите немного.' });
  }
  if (deviceIsBanned(req.headers['x-device-id'])) {
    return res.status(403).json({ error: 'Устройство заблокировано' });
  }
  const text = String(req.body?.text || '').trim().slice(0, 400);
  if (!text) return res.status(400).json({ error: 'Введите сообщение' });

  const admin = resolveAdminFromToken(req.headers['x-admin-token']);
  const user = !admin ? getUserFromToken(requestUserToken(req)) : null;
  if (user && user.isBanned && !banExpired(user)) {
    return res.status(403).json({ error: 'Аккаунт заблокирован' });
  }

  const author = admin
    ? admin.name
    : user
      ? user.name
      : String(req.body?.author || 'Гость').trim().slice(0, 28) || 'Гость';

  const msg = {
    id: crypto.randomUUID(),
    author,
    text,
    isAdmin: Boolean(admin),
    adminSlug: admin ? admin.slug : '',
    tag: admin ? admin.tag : '',
    tagColor: admin ? admin.tagColor : '',
    createdAt: new Date().toISOString()
  };
  const data = readData();
  data.chatMessages.push(msg);
  if (data.chatMessages.length > 120) data.chatMessages = data.chatMessages.slice(-120);
  writeData(data);
  broadcastChat('message', msg);
  res.status(201).json({ ok: true, message: msg });
});

app.delete('/api/admin/chat/:id', requireAdmin, (req, res) => {
  const data = readData();
  const id = String(req.params.id || '');
  data.chatMessages = data.chatMessages.filter((m) => m.id !== id);
  writeData(data);
  broadcastChat('delete', { id });
  res.json({ ok: true });
});

// Public order submission.
app.post('/api/orders', (req, res) => {
  if (isFeatureOffline('order')) return res.status(503).json({ error: 'Приём заказов временно на техническом обслуживании' });
  const data = readData();
  const time = String(req.body?.time || new Date().toLocaleString('ru-RU')).slice(0, 64);
  const text = String(req.body?.text || '').slice(0, 2000);
  if (!text.trim()) return res.status(400).json({ error: 'Empty order' });
  data.orders.unshift({ id: Date.now(), time, text });
  data.orders = data.orders.slice(0, 200);
  writeData(data);
  res.json({ ok: true });
});

// Protected admin endpoints.
app.put('/api/orders', requireAdmin, (req, res) => {
  const data = readData();
  data.orders = Array.isArray(req.body.orders) ? req.body.orders.slice(0, 500) : [];
  writeData(data);
  res.json({ ok: true });
});

app.put('/api/settings', requireAdmin, (req, res) => {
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
  writeData(data);
  res.json({ ok: true, settings: data.settings });
});

app.get('/api/admin/users', requireAdmin, (req, res) => {
  const data = readData();
  res.json({ users: data.users.map(publicUser), total: data.users.length });
});

app.patch('/api/admin/users/:id/ban', requireAdmin, (req, res) => {
  const data = readData();
  const user = data.users.find((item) => item.id === req.params.id);
  if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
  const banned = Boolean(req.body?.banned);
  user.isBanned = banned;
  user.banReason = banned ? String(req.body?.reason || 'Нарушение правил').trim().slice(0, 200) : '';
  user.bannedBy = banned ? 'Администрация FROST BOOST' : '';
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
  writeData(data);
  res.json({ ok: true, user: publicUser(user) });
});

// User support tickets. Only authenticated accounts can create their own ticket.
app.post('/api/tickets', requireUser, (req, res) => {
  const subject = String(req.body?.subject || '').trim().slice(0, 100);
  const message = String(req.body?.message || '').trim().slice(0, 2000);
  if (subject.length < 3 || message.length < 5) return res.status(400).json({ error: 'Заполните тему и сообщение.' });
  const data = readData();
  const ticket = { id: crypto.randomUUID(), userId: req.account.id, userName: req.account.name, userEmail: req.account.email, subject, messages: [{ from: 'user', text: message, at: new Date().toISOString() }], status: 'open', createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() };
  data.tickets.unshift(ticket); data.tickets = data.tickets.slice(0, 300); writeData(data);
  res.status(201).json({ ok: true, ticket: { id: ticket.id, subject: ticket.subject, status: ticket.status, createdAt: ticket.createdAt } });
});
app.get('/api/tickets/mine', requireUser, (req, res) => {
  const data = readData();
  res.json({ tickets: data.tickets.filter((t) => t.userId === req.account.id).map((t) => ({ id:t.id, subject:t.subject, messages:t.messages, status:t.status, createdAt:t.createdAt, updatedAt:t.updatedAt })) });
});
app.get('/api/admin/tickets', requireAdmin, (req, res) => res.json({ tickets: readData().tickets }));
app.patch('/api/admin/tickets/:id', requireAdmin, (req, res) => {
  const data = readData(), ticket = data.tickets.find((t) => t.id === req.params.id);
  if (!ticket) return res.status(404).json({ error: 'Тикет не найден' });
  const reply = String(req.body?.reply || '').trim().slice(0, 2000);
  if (reply) ticket.messages.push({ from: 'admin', text: reply, at: new Date().toISOString() });
  if (['open','answered','closed'].includes(req.body?.status)) ticket.status = req.body.status;
  ticket.updatedAt = new Date().toISOString(); writeData(data); res.json({ ok:true, ticket });
});
app.post('/api/admin/announcements', requireAdmin, (req, res) => {
  const text = String(req.body?.text || '').trim().slice(0, 500);
  if (text.length < 2) return res.status(400).json({ error: 'Введите текст объявления.' });
  const data = readData(); const item = { id: crypto.randomUUID(), text, active: true, createdAt: new Date().toISOString() };
  data.announcements.unshift(item); data.announcements = data.announcements.slice(0, 20); writeData(data); res.status(201).json({ ok:true, announcement:item });
});
app.delete('/api/admin/announcements/:id', requireAdmin, (req, res) => {
  const data = readData(); data.announcements = data.announcements.filter((a) => a.id !== req.params.id); writeData(data); res.json({ok:true});
});

app.post('/api/reviews', requireAdmin, (req, res) => {
  const data = readData();
  data.reviews.unshift(req.body);
  writeData(data);
  res.json({ ok: true });
});

app.put('/api/reviews/:id', requireAdmin, (req, res) => {
  const data = readData();
  const id = Number(req.params.id);
  const index = data.reviews.findIndex((review) => Number(review.id) === id);
  if (index === -1) return res.status(404).json({ error: 'Not found' });
  data.reviews[index] = req.body;
  writeData(data);
  res.json({ ok: true });
});

app.delete('/api/reviews/:id', requireAdmin, (req, res) => {
  const data = readData();
  const id = Number(req.params.id);
  data.reviews = data.reviews.filter((review) => Number(review.id) !== id);
  writeData(data);
  res.json({ ok: true });
});

ensureDefaultAdmins().then(() => app.listen(PORT, () => console.log(`FROST BOOST v1.5 running on http://localhost:${PORT} | Secret admin gate: http://localhost:${PORT}${ADMIN_PATH}`)));
