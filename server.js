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
const OWNER_EMAIL = String(process.env.OWNER_EMAIL || 'pisynbobrika1488@gmail.com').trim().toLowerCase();
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });

const adminTokens = new Map();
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

const ROLE_LEVELS = { owner: 100, admin: 70, moderator: 50, support: 30 };
const ALL_PERMISSIONS = [
  'users.view', 'users.ban', 'orders.view', 'orders.manage',
  'tickets.manage', 'reviews.manage', 'announcements.manage',
  'visitors.view', 'settings.basic', 'audit.view'
];
const ROLE_DEFAULT_PERMS = {
  owner: ['*'],
  admin: ['users.view', 'users.ban', 'orders.view', 'orders.manage', 'tickets.manage', 'reviews.manage', 'announcements.manage', 'visitors.view', 'settings.basic', 'audit.view'],
  moderator: ['users.view', 'users.ban', 'tickets.manage', 'reviews.manage', 'visitors.view'],
  support: ['users.view', 'tickets.manage', 'orders.view', 'visitors.view']
};
const ROLE_LABELS = { owner: 'OWNER', admin: 'ADMIN', moderator: 'MOD', support: 'SUPPORT' };
const ROLE_COLORS = { owner: '#f59e0b', admin: '#38bdf8', moderator: '#a855f7', support: '#22c55e' };
const STAFF_PROMO_ORDER = ['support', 'moderator', 'admin'];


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
  activity: [],
  visitors: [],
  staff: [],
  auditLog: [],
  security: { registrationEnabled: true, readOnlyMode: false },
  bannedDevices: [],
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
  data.activity = Array.isArray(data.activity) ? data.activity : [];
  data.visitors = Array.isArray(data.visitors) ? data.visitors : [];
  data.staff = Array.isArray(data.staff) ? data.staff : [];
  data.auditLog = Array.isArray(data.auditLog) ? data.auditLog : [];
  if (!data.security || typeof data.security !== 'object') data.security = { registrationEnabled: true, readOnlyMode: false };
  if (typeof data.security.registrationEnabled !== 'boolean') data.security.registrationEnabled = true;
  if (typeof data.security.readOnlyMode !== 'boolean') data.security.readOnlyMode = false;
  data.bannedDevices = Array.isArray(data.bannedDevices) ? data.bannedDevices : [];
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
    const createdAt = typeof entry === 'number' ? entry : Number(entry.createdAt || 0);
    if (now - createdAt > TOKEN_TTL_MS) adminTokens.delete(token);
  }
}

function isAdminTokenValid(token) {
  cleanupExpiredAdminTokens();
  return Boolean(token && adminTokens.has(token));
}
function publishLive(type, data = {}, audience = 'all', targetUserId = null) {
  const packet = JSON.stringify({ type, data, at: new Date().toISOString() });
  for (const client of liveStreams) {
    if (audience === 'admin' && client.role !== 'admin') continue;
    if (audience === 'user' && client.userId !== targetUserId) continue;
    if (audience === 'public' && client.role === 'admin') continue;
    try { client.res.write(`event: update\ndata: ${packet}\n\n`); } catch (_) {}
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
function recordActivity(type, text, details = {}) {
  const data = readData();
  data.activity.unshift({ id: crypto.randomUUID(), type, text: String(text || '').slice(0, 180), details, at: new Date().toISOString() });
  data.activity = data.activity.slice(0, 100);
  writeData(data);
}

function issueOwnerToken(ownerName, email, userId = null) {
  cleanupExpiredAdminTokens();
  const token = crypto.randomBytes(32).toString('hex');
  const sessionObj = {
    createdAt: Date.now(),
    role: 'owner',
    name: ownerName || 'Owner',
    email: email || OWNER_EMAIL,
    userId,
    staffId: 'owner',
    tag: 'OWNER',
    tagColor: '#f59e0b',
    permissions: ['*']
  };
  adminTokens.set(token, sessionObj);
  return { token, sessionObj };
}

function getAdminSession(token) {
  cleanupExpiredAdminTokens();
  if (!token || !adminTokens.has(token)) return null;
  const raw = adminTokens.get(token);
  if (typeof raw === 'number') {
    return { token, createdAt: raw, role: 'owner', name: 'Owner', userId: null, staffId: 'owner', tag: 'OWNER', tagColor: '#f59e0b', permissions: ['*'] };
  }
  if (raw.staffId && raw.staffId !== 'owner') {
    const s = readData().staff.find((x) => x.id === raw.staffId);
    if (!s || s.suspended) {
      adminTokens.delete(token);
      return null;
    }
    return {
      token,
      createdAt: raw.createdAt,
      role: s.role,
      name: s.name,
      userId: s.userId,
      staffId: s.id,
      tag: s.tag || ROLE_LABELS[s.role] || 'STAFF',
      tagColor: s.tagColor || ROLE_COLORS[s.role] || '#38bdf8',
      permissions: Array.isArray(s.permissions) ? s.permissions : (ROLE_DEFAULT_PERMS[s.role] || [])
    };
  }
  return { token, ...raw };
}

function hasPermission(session, perm) {
  if (!session) return false;
  if (session.role === 'owner') return true;
  const perms = session.permissions || [];
  return perms.includes('*') || perms.includes(perm);
}

function requireAdmin(req, res, next) {
  const session = getAdminSession(req.headers['x-admin-token']);
  if (!session) return res.status(401).json({ error: 'Unauthorized' });
  req.adminSession = session;
  next();
}

function requireOwner(req, res, next) {
  const session = getAdminSession(req.headers['x-admin-token']);
  if (!session) return res.status(401).json({ error: 'Unauthorized' });
  if (session.role !== 'owner') return res.status(403).json({ error: 'Доступно только владельцу (Owner)' });
  req.adminSession = session;
  next();
}

function requirePerm(perm) {
  return (req, res, next) => {
    const session = getAdminSession(req.headers['x-admin-token']);
    if (!session) return res.status(401).json({ error: 'Unauthorized' });
    if (!hasPermission(session, perm)) return res.status(403).json({ error: `Недостаточно прав (${perm})` });
    req.adminSession = session;
    next();
  };
}

function writeAudit(session, action, target = '', details = '') {
  try {
  const data = readData();
  const entry = {
    id: crypto.randomUUID(),
    actor: session ? session.name : 'System',
    actorRole: session ? session.role : 'system',
    action: String(action || '').slice(0, 120),
    target: String(target || '').slice(0, 120),
    details: String(details || '').slice(0, 260),
    at: new Date().toISOString()
  };
  data.auditLog.unshift(entry);
  data.auditLog = data.auditLog.slice(0, 500);
  writeData(data);
  publishLive('audit_added', { entry }, 'admin');
  return entry;
  } catch (_) { return null; }
}

function publicStaff(s) {
  return {
    id: s.id,
    userId: s.userId,
    name: s.name,
    email: s.email || '',
    role: s.role,
    level: ROLE_LEVELS[s.role] || 10,
    tag: s.tag || ROLE_LABELS[s.role] || 'STAFF',
    tagColor: s.tagColor || ROLE_COLORS[s.role] || '#38bdf8',
    permissions: Array.isArray(s.permissions) ? s.permissions : (ROLE_DEFAULT_PERMS[s.role] || []),
    suspended: Boolean(s.suspended),
    assignedBy: s.assignedBy || 'Owner',
    assignedAt: s.assignedAt || s.createdAt || new Date().toISOString(),
    hasPassword: Boolean(s.passwordHash)
  };
}

function disconnectAdminSessionsForStaff(staffId) {
  for (const [tok, entry] of adminTokens.entries()) {
    if (typeof entry === 'object' && entry.staffId === staffId) {
      adminTokens.delete(tok);
      for (const client of liveStreams) {
        if (client.adminToken === tok) {
          try {
            client.res.write(`event: update\ndata: ${JSON.stringify({ type: 'admin_session_expired', data: { reason: 'Права изменены или сняты Owner' }, at: new Date().toISOString() })}\n\n`);
            client.res.end();
          } catch (_) {}
          liveStreams.delete(client);
        }
      }
    }
  }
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
  const user = getUserFromToken(requestUserToken(req), true);
  if (!user) return res.status(401).json({ error: 'Необходимо войти в аккаунт' });
  if (user.isBanned) {
    if (banExpired(user)) return res.status(401).json({ error: 'Срок блокировки истёк. Войдите снова.' });
    return res.status(403).json({ error: 'Аккаунт заблокирован', banned: true, reason: user.banReason || '', bannedBy: user.bannedBy || 'Администрация FROST BOOST', banUntil: user.banUntil || null });
  }
  req.account = user;
  next();
}

function summarizeDevice(ua) {
  const s = String(ua || '');
  let os = 'Другое';
  if (/Android/i.test(s)) os = 'Android';
  else if (/iPhone|iPad|iPod/i.test(s)) os = 'iOS';
  else if (/Windows/i.test(s)) os = 'Windows';
  else if (/Mac OS X|Macintosh/i.test(s)) os = 'macOS';
  else if (/Linux/i.test(s)) os = 'Linux';
  let br = 'Браузер';
  if (/Edg\//i.test(s)) br = 'Edge';
  else if (/OPR\/|Opera/i.test(s)) br = 'Opera';
  else if (/YaBrowser/i.test(s)) br = 'Yandex';
  else if (/Chrome\//i.test(s) && !/Edg\//i.test(s)) br = 'Chrome';
  else if (/Firefox\//i.test(s)) br = 'Firefox';
  else if (/Safari\//i.test(s) && !/Chrome\//i.test(s)) br = 'Safari';
  return `${os} • ${br}`;
}

function getVisitorsSnapshot() {
  const data = readData();
  const activeCounts = new Map();
  for (const c of liveStreams) {
    if (!c.visitorKey) continue;
    activeCounts.set(c.visitorKey, (activeCounts.get(c.visitorKey) || 0) + 1);
  }
  const list = data.visitors.map((v) => {
    const tabs = activeCounts.get(v.key) || 0;
    return { ...v, online: tabs > 0, tabs };
  });
  list.sort((a, b) => {
    if (a.online !== b.online) return a.online ? -1 : 1;
    return new Date(b.lastSeen || 0).getTime() - new Date(a.lastSeen || 0).getTime();
  });
  return list.slice(0, 200);
}

function upsertVisitor({ key, role, name, email, deviceShort, deviceLabel, countVisit }) {
  if (!key) return;
  const data = readData();
  const now = new Date().toISOString();
  let rec = data.visitors.find((v) => v.key === key);
  if (!rec) {
    rec = {
      key,
      role: role || 'visitor',
      name: name || (deviceShort ? `Гость #${deviceShort}` : 'Гость'),
      email: email || '',
      deviceShort: deviceShort || '',
      deviceLabel: deviceLabel || 'Браузер',
      visitsCount: 1,
      firstSeen: now,
      lastSeen: now
    };
    data.visitors.unshift(rec);
  } else {
    if (role && (role === 'admin' || role === 'user' || rec.role === 'visitor')) rec.role = role;
    if (name) rec.name = name;
    if (email) rec.email = email;
    if (deviceShort) rec.deviceShort = deviceShort;
    if (deviceLabel) rec.deviceLabel = deviceLabel;
    if (countVisit) rec.visitsCount = Number(rec.visitsCount || 0) + 1;
    rec.lastSeen = now;
  }
  data.visitors = data.visitors.slice(0, 300);
  writeData(data);
}

function publishVisitors() {
  publishLive('visitors_updated', { visitors: getVisitorsSnapshot() }, 'admin');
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
    deviceBanned: Boolean(user.deviceBanned),
    isOwner: String(user.email || '').trim().toLowerCase() === OWNER_EMAIL,
    role: String(user.email || '').trim().toLowerCase() === OWNER_EMAIL ? 'owner' : (user.role || 'user')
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
app.use(express.static(__dirname));

// EventSource cannot send custom headers, so issue a short-lived opaque stream ticket first.
app.post('/api/events/ticket', (req, res) => {
  cleanStreamTickets();
  if (!loginLimiter(streamTicketAttempts, req, 120)) return res.status(429).json({ error: 'Слишком много запросов на live-подключение.' });
  const adminToken = req.headers['x-admin-token'];
  let auth;
  if (isAdminTokenValid(adminToken)) auth = { role: 'admin', adminToken };
  else {
    const user = getUserFromToken(requestUserToken(req), true);
    if (user) {
      if (user.isBanned) {
        if (banExpired(user)) return res.status(401).json({ error: 'Срок блокировки истёк. Войдите снова.' });
        return res.status(403).json({ error: 'Аккаунт заблокирован', banned: true, reason: user.banReason || '', bannedBy: user.bannedBy || 'Администрация FROST BOOST', banUntil: user.banUntil || null });
      }
      auth = { role: 'user', userId: user.id };
    } else auth = { role: 'visitor' };
  }
  const ticket = crypto.randomBytes(32).toString('hex');
  const rawDev = req.headers['x-device-id'] || (req.body && req.body.deviceId) || '';
  const devHash = hashDeviceId(rawDev);
  const deviceShort = devHash ? devHash.slice(0, 6) : crypto.createHash('sha256').update(getClientIp(req) + String(req.headers['user-agent'] || '')).digest('hex').slice(0, 6);
  const deviceLabel = summarizeDevice(req.headers['user-agent']);
  const visitorKey = auth.role === 'admin' ? `admin:${deviceShort}` : auth.role === 'user' ? `user:${auth.userId}` : `guest:${deviceShort}`;
  streamTickets.set(ticket, { ...auth, visitorKey, deviceShort, deviceLabel, expiresAt: Date.now() + STREAM_TICKET_TTL });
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
  const client = { res, role: auth.role, userId: auth.userId || null, adminToken: auth.adminToken || null, visitorKey: auth.visitorKey || '' };
  let visitorName = auth.role === 'admin' ? 'Администратор' : `Гость #${auth.deviceShort || 'web'}`;
  let visitorEmail = '';
  if (auth.role === 'user' && auth.userId) {
    const acc = readData().users.find((item) => item.id === auth.userId);
    if (acc) { visitorName = acc.name; visitorEmail = acc.email; }
  }
  upsertVisitor({ key: client.visitorKey, role: auth.role, name: visitorName, email: visitorEmail, deviceShort: auth.deviceShort, deviceLabel: auth.deviceLabel, countVisit: true });
  liveStreams.add(client);
  res.write(`event: update\ndata: ${JSON.stringify({ type: 'connected', data: { online: currentOnlineCount() }, at: new Date().toISOString() })}\n\n`);
  publishPresence();
  publishVisitors();
  const heartbeat = setInterval(() => {
    if (client.role === 'admin' && !isAdminTokenValid(client.adminToken)) {
      try { res.write(`event: update\ndata: ${JSON.stringify({ type: 'admin_session_expired', data: {}, at: new Date().toISOString() })}\n\n`); res.end(); } catch (_) {}
      clearInterval(heartbeat);
      return;
    }
    try { res.write(`: heartbeat ${Date.now()}\n\n`); } catch (_) {}
  }, 25000);
  req.on('close', () => { clearInterval(heartbeat); liveStreams.delete(client); upsertVisitor({ key: client.visitorKey, countVisit: false }); publishPresence(); publishVisitors(); });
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
  if (readData().security && readData().security.registrationEnabled === false) {
    return res.status(403).json({ error: 'Регистрация временно закрыта владельцем.' });
  }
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
  recordActivity('user', `Новая регистрация: ${user.name}`);
  publishLive('user_registered', { user: publicUser(user) }, 'admin');
  const extra = {};
  if (email === OWNER_EMAIL && ADMIN_PASSWORD && safeEqualPassword(password, ADMIN_PASSWORD)) {
    const o = issueOwnerToken(user.name, user.email, user.id);
    extra.adminToken = o.token;
    extra.adminSession = { role: 'owner', name: user.name, tag: 'OWNER', tagColor: '#f59e0b', permissions: ['*'] };
  }
  res.status(201).json({ token: issueUserToken(user), user: publicUser(user), ...extra });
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
  const extra = {};
  if (email === OWNER_EMAIL) {
    const o = issueOwnerToken(user.name, user.email, user.id);
    extra.adminToken = o.token;
    extra.adminSession = { role: 'owner', name: user.name, tag: 'OWNER', tagColor: '#f59e0b', permissions: ['*'] };
  }
  res.json({ token: issueUserToken(user), user: publicUser(user), ...extra });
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
    writeData(data);
    if (isNewUser) { recordActivity('user', `Новая регистрация через Google: ${user.name}`); publishLive('user_registered', { user: publicUser(user) }, 'admin'); }
    if (user.isBanned && !banExpired(user)) return res.status(403).json({ error: 'Аккаунт заблокирован', banned: true, reason: user.banReason || '', bannedBy: user.bannedBy || 'Администрация FROST BOOST', banUntil: user.banUntil || null });
    const extraG = {};
    if (email === OWNER_EMAIL) {
      const o = issueOwnerToken(user.name, user.email, user.id);
      extraG.adminToken = o.token;
      extraG.adminSession = { role: 'owner', name: user.name, tag: 'OWNER', tagColor: '#f59e0b', permissions: ['*'] };
    }
    res.json({ token: issueUserToken(user), user: publicUser(user), ...extraG });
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

// Admin & Owner login (supports Owner ADMIN_PASSWORD or assigned admin identifier + scrypt password).
app.post('/api/login', async (req, res) => {
  const ip = getClientIp(req);
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (entry && now < entry.resetAt && entry.count >= MAX_ADMIN_ATTEMPTS) return res.status(429).json({ error: 'Too many attempts' });
  if (!entry || now >= entry.resetAt) loginAttempts.set(ip, { count: 0, resetAt: now + WINDOW_MS });

  const identifier = String(req.body?.identifier || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  if (!password) return res.status(400).json({ error: 'Введите пароль' });

  const data = readData();
  let sessionObj = null;

  if ((!identifier || identifier === OWNER_EMAIL || identifier === String(data.settings.ownerHandle || 'uninp').toLowerCase()) && ADMIN_PASSWORD && safeEqualPassword(password, ADMIN_PASSWORD)) {
    sessionObj = {
      createdAt: now,
      role: 'owner',
      name: data.settings.ownerHandle || 'Owner',
      userId: null,
      staffId: 'owner',
      tag: 'OWNER',
      tagColor: '#f59e0b',
      permissions: ['*']
    };
  } else {
    const candidate = data.staff.find((s) =>
      !s.suspended && s.passwordHash && (
        !identifier ||
        String(s.email || '').toLowerCase() === identifier ||
        String(s.name || '').toLowerCase() === identifier
      )
    );
    if (identifier && candidate && (await verifyPassword(password, candidate.passwordHash))) {
      sessionObj = {
        createdAt: now,
        role: candidate.role,
        name: candidate.name,
        userId: candidate.userId,
        staffId: candidate.id,
        tag: candidate.tag || ROLE_LABELS[candidate.role] || 'STAFF',
        tagColor: candidate.tagColor || ROLE_COLORS[candidate.role] || '#38bdf8',
        permissions: Array.isArray(candidate.permissions) ? candidate.permissions : (ROLE_DEFAULT_PERMS[candidate.role] || [])
      };
    } else if (!identifier) {
      for (const s of data.staff) {
        if (!s.suspended && s.passwordHash && (await verifyPassword(password, s.passwordHash))) {
          sessionObj = {
            createdAt: now,
            role: s.role,
            name: s.name,
            userId: s.userId,
            staffId: s.id,
            tag: s.tag || ROLE_LABELS[s.role] || 'STAFF',
            tagColor: s.tagColor || ROLE_COLORS[s.role] || '#38bdf8',
            permissions: Array.isArray(s.permissions) ? s.permissions : (ROLE_DEFAULT_PERMS[s.role] || [])
          };
          break;
        }
      }
    }
    if (!sessionObj && ADMIN_PASSWORD && safeEqualPassword(password, ADMIN_PASSWORD)) {
      sessionObj = {
        createdAt: now,
        role: 'owner',
        name: data.settings.ownerHandle || 'Owner',
        userId: null,
        staffId: 'owner',
        tag: 'OWNER',
        tagColor: '#f59e0b',
        permissions: ['*']
      };
    }
  }

  if (!sessionObj) {
    if (!ADMIN_PASSWORD && data.staff.length === 0) return res.status(503).json({ error: 'ADMIN_PASSWORD is not configured on the server' });
    loginAttempts.get(ip).count += 1;
    return res.status(403).json({ error: 'Неверный логин или пароль' });
  }

  loginAttempts.delete(ip);
  cleanupExpiredAdminTokens();
  const token = crypto.randomBytes(32).toString('hex');
  adminTokens.set(token, sessionObj);
  writeAudit(sessionObj, 'Вход в панель', sessionObj.role.toUpperCase());

  res.json({
    token,
    session: { role: sessionObj.role, name: sessionObj.name, tag: sessionObj.tag, tagColor: sessionObj.tagColor, permissions: sessionObj.permissions },
    settings: data.settings,
    security: data.security,
    reviews: data.reviews,
    orders: data.orders,
    users: data.users.map(publicUser),
    userCount: data.users.length
  });
});

app.post('/api/logout', (req, res) => {
  const token = req.headers['x-admin-token'];
  if (token) adminTokens.delete(token);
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
  recordActivity('order', 'Поступила новая заявка');
  publishLive('order_created', { order: data.orders[0] }, 'admin');
  res.json({ ok: true });
});

// Protected admin endpoints.
app.put('/api/orders', requirePerm('orders.manage'), (req, res) => {
  const data = readData();
  data.orders = Array.isArray(req.body.orders) ? req.body.orders.slice(0, 500) : [];
  writeData(data);
  publishLive('orders_updated', {}, 'admin');
  res.json({ ok: true });
});

app.put('/api/settings', requirePerm('settings.basic'), (req, res) => {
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
  recordActivity('settings', 'Настройки сайта обновлены');
  publishLive('settings_updated', { settings: data.settings }, 'all');
  res.json({ ok: true, settings: data.settings });
});

app.get('/api/admin/overview', requireAdmin, (req, res) => {
  const data = readData();
  res.json({ users: data.users.map(publicUser), orders: data.orders, reviews: data.reviews, tickets: data.tickets, activity: data.activity.slice(0, 30), online: currentOnlineCount(), visitors: getVisitorsSnapshot() });
});

app.get('/api/admin/visitors', requireAdmin, (req, res) => {
  const visitors = getVisitorsSnapshot();
  res.json({ visitors, online: visitors.filter((v) => v.online).length, total: visitors.length });
});

app.get('/api/admin/users', requireAdmin, (req, res) => {
  const data = readData();
  res.json({ users: data.users.map(publicUser), total: data.users.length });
});

app.patch('/api/admin/users/:id/ban', requirePerm('users.ban'), (req, res) => {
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
  const userView = publicUser(user);
  recordActivity('ban', `${banned ? 'Заблокирован' : 'Разблокирован'} аккаунт: ${user.name || user.email}`);
  publishLive('users_changed', { user: userView, action: banned ? 'banned' : 'unbanned' }, 'admin');
  publishLive(banned ? 'account_banned' : 'account_unbanned', { reason: user.banReason || '', bannedBy: user.bannedBy || 'Администрация FROST BOOST', banUntil: user.banUntil || null, deviceBanned: Boolean(user.deviceBanned) }, 'user', user.id);
  writeAudit(req.adminSession, banned ? 'Бан пользователя' : 'Разбан пользователя', user.name, user.banReason || '');
  res.json({ ok: true, user: userView });
});

// User support tickets. Only authenticated accounts can create their own ticket.
app.post('/api/tickets', requireUser, (req, res) => {
  const subject = String(req.body?.subject || '').trim().slice(0, 100);
  const message = String(req.body?.message || '').trim().slice(0, 2000);
  if (subject.length < 3 || message.length < 5) return res.status(400).json({ error: 'Заполните тему и сообщение.' });
  const data = readData();
  const ticket = { id: crypto.randomUUID(), userId: req.account.id, userName: req.account.name, userEmail: req.account.email, subject, messages: [{ from: 'user', text: message, at: new Date().toISOString() }], status: 'open', createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() };
  data.tickets.unshift(ticket); data.tickets = data.tickets.slice(0, 300); writeData(data);
  recordActivity('ticket', `Новый тикет: ${ticket.subject}`);
  publishLive('ticket_created', { ticket: { id: ticket.id, subject: ticket.subject, userName: ticket.userName, userEmail: ticket.userEmail } }, 'admin');
  res.status(201).json({ ok: true, ticket: { id: ticket.id, subject: ticket.subject, status: ticket.status, createdAt: ticket.createdAt } });
});
app.get('/api/tickets/mine', requireUser, (req, res) => {
  const data = readData();
  res.json({ tickets: data.tickets.filter((t) => t.userId === req.account.id).map((t) => ({ id:t.id, subject:t.subject, messages:t.messages, status:t.status, createdAt:t.createdAt, updatedAt:t.updatedAt })) });
});
app.get('/api/admin/tickets', requireAdmin, (req, res) => res.json({ tickets: readData().tickets }));
app.patch('/api/admin/tickets/:id', requirePerm('tickets.manage'), (req, res) => {
  const data = readData(), ticket = data.tickets.find((t) => t.id === req.params.id);
  if (!ticket) return res.status(404).json({ error: 'Тикет не найден' });
  const reply = String(req.body?.reply || '').trim().slice(0, 2000);
  if (reply) ticket.messages.push({ from: 'admin', text: reply, at: new Date().toISOString() });
  if (['open','answered','closed'].includes(req.body?.status)) ticket.status = req.body.status;
  ticket.updatedAt = new Date().toISOString(); writeData(data);
  recordActivity('ticket', `Обновлён тикет: ${ticket.subject}`);
  publishLive('ticket_updated', { ticketId: ticket.id, status: ticket.status }, 'admin');
  publishLive('ticket_updated', { ticketId: ticket.id, status: ticket.status }, 'user', ticket.userId);
  res.json({ ok:true, ticket });
});
app.post('/api/admin/announcements', requirePerm('announcements.manage'), (req, res) => {
  const text = String(req.body?.text || '').trim().slice(0, 500);
  if (text.length < 2) return res.status(400).json({ error: 'Введите текст объявления.' });
  const data = readData(); const item = { id: crypto.randomUUID(), text, active: true, createdAt: new Date().toISOString() };
  data.announcements.unshift(item); data.announcements = data.announcements.slice(0, 20); writeData(data);
  recordActivity('announcement', 'Опубликовано объявление');
  publishLive('announcements_updated', { action: 'created' }, 'all');
  res.status(201).json({ ok:true, announcement:item });
});
app.delete('/api/admin/announcements/:id', requirePerm('announcements.manage'), (req, res) => {
  const data = readData(); data.announcements = data.announcements.filter((a) => a.id !== req.params.id); writeData(data);
  publishLive('announcements_updated', { action: 'deleted' }, 'all');
  res.json({ok:true});
});

app.post('/api/reviews', requirePerm('reviews.manage'), (req, res) => {
  const data = readData();
  data.reviews.unshift(req.body);
  writeData(data);
  publishLive('reviews_updated', {}, 'all');
  res.json({ ok: true });
});

app.put('/api/reviews/:id', requirePerm('reviews.manage'), (req, res) => {
  const data = readData();
  const id = Number(req.params.id);
  const index = data.reviews.findIndex((review) => Number(review.id) === id);
  if (index === -1) return res.status(404).json({ error: 'Not found' });
  data.reviews[index] = req.body;
  writeData(data);
  publishLive('reviews_updated', {}, 'all');
  res.json({ ok: true });
});

app.delete('/api/reviews/:id', requirePerm('reviews.manage'), (req, res) => {
  const data = readData();
  const id = Number(req.params.id);
  data.reviews = data.reviews.filter((review) => Number(review.id) !== id);
  writeData(data);
  publishLive('reviews_updated', {}, 'all');
  res.json({ ok: true });
});


// ===========================================================================
// RBAC & Owner Command Suite API (persisted in data.json)
// ===========================================================================
app.get('/api/admin/session', requireAdmin, (req, res) => {
  const s = req.adminSession;
  res.json({
    session: { role: s.role, name: s.name, tag: s.tag, tagColor: s.tagColor, permissions: s.permissions, staffId: s.staffId },
    security: readData().security
  });
});

app.get('/api/owner/roles', requireAdmin, (req, res) => {
  res.json({
    roles: Object.keys(ROLE_LEVELS).map((id) => ({
      id,
      label: ROLE_LABELS[id],
      level: ROLE_LEVELS[id],
      color: ROLE_COLORS[id],
      defaultPermissions: ROLE_DEFAULT_PERMS[id]
    })),
    allPermissions: ALL_PERMISSIONS
  });
});

app.get('/api/owner/dashboard', requireAdmin, (req, res) => {
  const data = readData();
  const mem = process.memoryUsage();
  let dbSize = 0;
  try { dbSize = fs.statSync(DATA_FILE).size; } catch (_) {}
  const activeAdmins = Array.from(adminTokens.keys()).map((t) => getAdminSession(t)).filter(Boolean);
  res.json({
    uptimeSec: Math.floor(process.uptime()),
    nodeVersion: process.version,
    memoryMb: Math.round(mem.rss / 1024 / 1024),
    dbSizeKb: Math.round(dbSize / 1024),
    storageEngine: 'JSON (data.json)',
    onlineTabs: currentOnlineCount(),
    activeAdminSessions: activeAdmins.length,
    totals: {
      users: data.users.length,
      bannedUsers: data.users.filter((u) => u.isBanned).length,
      staff: data.staff.length,
      orders: data.orders.length,
      reviews: data.reviews.length,
      tickets: data.tickets.length,
      openTickets: data.tickets.filter((t) => t.status === 'open').length,
      visitors: data.visitors.length,
      audit: data.auditLog.length
    },
    security: data.security,
    staff: data.staff.map(publicStaff),
    users: req.adminSession.role === 'owner'
      ? data.users.map((u) => ({ ...publicUser(u), ownerNote: u.ownerNote || '' }))
      : data.users.map(publicUser),
    auditLog: (req.adminSession.role === 'owner' || hasPermission(req.adminSession, 'audit.view'))
      ? data.auditLog.slice(0, 150)
      : []
  });
});

app.get('/api/owner/audit', requirePerm('audit.view'), (req, res) => {
  const data = readData();
  const actor = String(req.query.actor || '').trim().toLowerCase();
  const items = actor
    ? data.auditLog.filter((a) => String(a.actor || '').toLowerCase().includes(actor) || String(a.action || '').toLowerCase().includes(actor) || String(a.target || '').toLowerCase().includes(actor))
    : data.auditLog;
  res.json({ auditLog: items.slice(0, 200) });
});

app.post('/api/owner/admins/assign', requireOwner, async (req, res) => {
  const { userId, role, tag, tagColor, permissions, password } = req.body || {};
  if (!STAFF_PROMO_ORDER.includes(role)) return res.status(400).json({ error: 'Недопустимая роль' });
  const data = readData();
  const user = data.users.find((u) => u.id === userId);
  if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
  if (data.staff.some((s) => s.userId === user.id)) return res.status(409).json({ error: 'Этот пользователь уже назначен администратором' });

  const cleanPerms = Array.isArray(permissions)
    ? permissions.filter((p) => ALL_PERMISSIONS.includes(p))
    : ROLE_DEFAULT_PERMS[role];
  const pwHash = password && String(password).length >= 6
    ? await hashPassword(String(password))
    : (user.passwordHash || null);

  if (!pwHash) return res.status(400).json({ error: 'Задайте пароль (минимум 6 символов) для входа этого админа' });

  const rec = {
    id: crypto.randomUUID(),
    userId: user.id,
    name: user.name,
    email: user.email,
    role,
    tag: String(tag || ROLE_LABELS[role]).trim().toUpperCase().slice(0, 16),
    tagColor: /^#[0-9a-f]{6}$/i.test(String(tagColor || '')) ? String(tagColor) : ROLE_COLORS[role],
    permissions: cleanPerms,
    suspended: false,
    passwordHash: pwHash,
    assignedBy: req.adminSession.name,
    assignedAt: new Date().toISOString()
  };
  data.staff.unshift(rec);
  writeData(data);
  writeAudit(req.adminSession, 'Назначил администратора', user.name, `Роль: ${role.toUpperCase()}, тег: ${rec.tag}`);
  publishLive('staff_updated', { staff: readData().staff.map(publicStaff) }, 'admin');
  res.status(201).json({ ok: true, staff: publicStaff(rec) });
});

app.patch('/api/owner/admins/:userId', requireOwner, async (req, res) => {
  const data = readData();
  const s = data.staff.find((x) => x.userId === req.params.userId || x.id === req.params.userId);
  if (!s) return res.status(404).json({ error: 'Администратор не найден' });
  const { action, role, tag, tagColor, permissions, suspended, newPassword } = req.body || {};
  const changes = [];

  if (action === 'promote') {
    const idx = STAFF_PROMO_ORDER.indexOf(s.role);
    if (idx !== -1 && idx < STAFF_PROMO_ORDER.length - 1) {
      s.role = STAFF_PROMO_ORDER[idx + 1];
      s.permissions = ROLE_DEFAULT_PERMS[s.role];
      s.tag = ROLE_LABELS[s.role];
      s.tagColor = ROLE_COLORS[s.role];
      changes.push(`Повышен до ${s.role.toUpperCase()}`);
    }
  } else if (action === 'demote') {
    const idx = STAFF_PROMO_ORDER.indexOf(s.role);
    if (idx > 0) {
      s.role = STAFF_PROMO_ORDER[idx - 1];
      s.permissions = ROLE_DEFAULT_PERMS[s.role];
      s.tag = ROLE_LABELS[s.role];
      s.tagColor = ROLE_COLORS[s.role];
      changes.push(`Понижен до ${s.role.toUpperCase()}`);
    }
  }

  if (role && STAFF_PROMO_ORDER.includes(role)) {
    s.role = role;
    changes.push(`Роль: ${role.toUpperCase()}`);
  }
  if (Array.isArray(permissions)) {
    s.permissions = permissions.filter((p) => ALL_PERMISSIONS.includes(p));
    changes.push(`Права обновлены (${s.permissions.length})`);
  }
  if (typeof tag === 'string' && tag.trim()) s.tag = tag.trim().toUpperCase().slice(0, 16);
  if (typeof tagColor === 'string' && /^#[0-9a-f]{6}$/i.test(tagColor)) s.tagColor = tagColor;
  if (typeof suspended === 'boolean') {
    s.suspended = suspended;
    changes.push(suspended ? 'Приостановлен' : 'Активирован');
  }
  if (newPassword && String(newPassword).length >= 6) {
    s.passwordHash = await hashPassword(String(newPassword));
    changes.push('Пароль сброшен');
  }

  writeData(data);
  if (s.suspended) disconnectAdminSessionsForStaff(s.id);
  writeAudit(req.adminSession, 'Изменил права админа', s.name, changes.join(', ') || 'Обновлён профиль');
  publishLive('staff_updated', { staff: readData().staff.map(publicStaff) }, 'admin');
  res.json({ ok: true, staff: publicStaff(s) });
});

app.delete('/api/owner/admins/:userId', requireOwner, (req, res) => {
  const data = readData();
  const s = data.staff.find((x) => x.userId === req.params.userId || x.id === req.params.userId);
  if (!s) return res.status(404).json({ error: 'Администратор не найден' });
  data.staff = data.staff.filter((x) => x.id !== s.id);
  writeData(data);
  disconnectAdminSessionsForStaff(s.id);
  writeAudit(req.adminSession, 'Снял права администратора', s.name, `Бывшая роль: ${s.role.toUpperCase()}`);
  publishLive('staff_updated', { staff: readData().staff.map(publicStaff) }, 'admin');
  res.json({ ok: true });
});

app.patch('/api/owner/users/:id/note', requireOwner, (req, res) => {
  const data = readData();
  const user = data.users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
  user.ownerNote = String(req.body?.note || '').slice(0, 300);
  writeData(data);
  writeAudit(req.adminSession, 'Заметка Owner о пользователе', user.name);
  res.json({ ok: true, ownerNote: user.ownerNote });
});

app.post('/api/owner/users/:id/force-logout', requireOwner, (req, res) => {
  const data = readData();
  const user = data.users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
  user.authVersion = Number(user.authVersion || 0) + 1;
  writeData(data);
  for (const client of liveStreams) {
    if (client.role === 'user' && client.userId === user.id) {
      try {
        client.res.write(`event: update\ndata: ${JSON.stringify({ type: 'user_force_logout', data: {}, at: new Date().toISOString() })}\n\n`);
        client.res.end();
      } catch (_) {}
      liveStreams.delete(client);
    }
  }
  writeAudit(req.adminSession, 'Принудительный выход', user.name);
  res.json({ ok: true });
});

app.delete('/api/owner/users/:id', requireOwner, (req, res) => {
  const data = readData();
  const user = data.users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
  data.users = data.users.filter((u) => u.id !== user.id);
  const staffRec = data.staff.find((s) => s.userId === user.id);
  if (staffRec) {
    data.staff = data.staff.filter((s) => s.id !== staffRec.id);
    disconnectAdminSessionsForStaff(staffRec.id);
  }
  writeData(data);
  writeAudit(req.adminSession, 'Удалил аккаунт пользователя', user.name, user.email);
  publishLive('user_deleted', { userId: user.id }, 'admin');
  res.json({ ok: true });
});

app.patch('/api/owner/security/settings', requireOwner, (req, res) => {
  const data = readData();
  if (typeof req.body?.registrationEnabled === 'boolean') data.security.registrationEnabled = req.body.registrationEnabled;
  if (typeof req.body?.readOnlyMode === 'boolean') data.security.readOnlyMode = req.body.readOnlyMode;
  writeData(data);
  writeAudit(req.adminSession, 'Изменил настройки безопасности', '', JSON.stringify(data.security));
  publishLive('security_updated', { security: data.security }, 'all');
  res.json({ ok: true, security: data.security });
});

app.post('/api/owner/security/revoke-all-sessions', requireOwner, (req, res) => {
  const current = req.adminSession.token;
  let revoked = 0;
  for (const tok of Array.from(adminTokens.keys())) {
    if (tok !== current) {
      adminTokens.delete(tok);
      revoked += 1;
    }
  }
  for (const client of Array.from(liveStreams)) {
    if (client.role === 'admin' && client.adminToken !== current) {
      try {
        client.res.write(`event: update\ndata: ${JSON.stringify({ type: 'admin_session_expired', data: { reason: 'Panic Reset выполнен Owner' }, at: new Date().toISOString() })}\n\n`);
        client.res.end();
      } catch (_) {}
      liveStreams.delete(client);
    }
  }
  writeAudit(req.adminSession, 'PANIC: сброс всех админ-сессий', '', `Завершено сессий: ${revoked}`);
  res.json({ ok: true, revoked });
});

app.post('/api/owner/broadcast', requireOwner, (req, res) => {
  const text = String(req.body?.text || '').trim().slice(0, 260);
  const level = ['info', 'success', 'warning'].includes(req.body?.level) ? req.body.level : 'info';
  if (text.length < 2) return res.status(400).json({ error: 'Введите текст уведомления' });
  publishLive('owner_broadcast', { text, level, from: req.adminSession.name }, 'all');
  writeAudit(req.adminSession, 'Broadcast-рассылка всем онлайн', level, text);
  res.json({ ok: true, sentToTabs: currentOnlineCount() });
});

app.get('/api/owner/db/export', requireOwner, (req, res) => {
  const data = readData();
  const safeCopy = {
    exportedAt: new Date().toISOString(),
    settings: data.settings,
    security: data.security,
    users: data.users.map((u) => ({ ...publicUser(u), ownerNote: u.ownerNote || '' })),
    staff: data.staff.map(publicStaff),
    orders: data.orders,
    reviews: data.reviews,
    tickets: data.tickets,
    announcements: data.announcements,
    visitors: data.visitors,
    auditLog: data.auditLog
  };
  writeAudit(req.adminSession, 'Экспорт резервной копии БД', 'data.json');
  res.setHeader('Content-Disposition', `attachment; filename="frost-boost-backup-${Date.now()}.json"`);
  res.json(safeCopy);
});

app.post('/api/owner/db/cleanup', requireOwner, (req, res) => {
  const data = readData();
  const now = Date.now();
  const prevBans = data.bannedDevices.length;
  data.bannedDevices = data.bannedDevices.filter((b) => !b.until || new Date(b.until).getTime() > now);
  const removedBans = prevBans - data.bannedDevices.length;
  const prevAudit = data.auditLog.length;
  data.auditLog = data.auditLog.slice(0, 150);
  const removedAudit = prevAudit - data.auditLog.length;
  const prevVis = data.visitors.length;
  data.visitors = data.visitors.slice(0, 150);
  const removedVis = prevVis - data.visitors.length;
  writeData(data);
  writeAudit(req.adminSession, 'Очистка базы данных', '', `банов: ${removedBans}, логов: ${removedAudit}, визитов: ${removedVis}`);
  res.json({ ok: true, removedBans, removedAudit, removedVis });
});

app.post('/api/owner/orders/clear', requireOwner, (req, res) => {
  const data = readData();
  const count = data.orders.length;
  data.orders = [];
  writeData(data);
  writeAudit(req.adminSession, 'Очистил список заявок', '', `Удалено: ${count}`);
  res.json({ ok: true, cleared: count });
});

app.listen(PORT, () => console.log(`FROST BOOST server running on http://localhost:${PORT}`));
