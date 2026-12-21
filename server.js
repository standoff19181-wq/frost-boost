const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const ADMIN_PASSWORD_ENV = process.env.ADMIN_PASSWORD || 'frost-owner-change-me';
const SESSION_COOKIE = 'fb_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 дней
const VALID_THEMES = new Set(['frost-glass', 'arctic-neon', 'obsidian-ice', 'aurora-mint', 'crimson-zero']);

app.disable('x-powered-by');
app.use(express.json({ limit: '256kb' }));

// --- Безопасность паролей (scrypt) ---
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, originalHex] = storedHash.split(':');
  const candidate = crypto.scryptSync(String(password), salt, 64);
  const original = Buffer.from(originalHex, 'hex');
  if (candidate.length !== original.length) return false;
  return crypto.timingSafeEqual(candidate, original);
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// --- Маскирование почты ---
function maskEmail(email) {
  if (!email || typeof email !== 'string' || !email.includes('@')) return '•••@•••';
  const [local, domain] = email.split('@');
  const visible = local.length <= 2 ? local[0] || '' : local.slice(0, 1);
  return `${visible}•••@${domain}`;
}

function slugify(value) {
  return String(value || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9а-яё_-]+/gi, '-')
    .replace(/^-+|-+$/g, '') || `admin-${Date.now()}`;
}

function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) return cookies;
  cookieHeader.split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx === -1) return;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      cookies[key] = decodeURIComponent(val);
    } catch {
      cookies[key] = val;
    }
  });
  return cookies;
}

function setSessionCookie(res, token) {
  const isProd = process.env.NODE_ENV === 'production';
  const parts = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
  ];
  if (isProd) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
}

// --- Хранилище данных (data.json с очередью и атомарной записью) ---
function createDefaultData() {
  return {
    settings: {
      siteName: 'FROST BOOST',
      maintenanceMode: false,
      announcement: 'Добро пожаловать в обновлённый FROST BOOST v1.5 — выберите свою тему в профиле.',
    },
    admins: [
      {
        id: 'adm_uninp',
        slug: 'uninp',
        username: 'Uninp',
        email: 'owner@frostboost.gg',
        role: 'superadmin',
        accessLevel: 5,
        tag: 'OWNER',
        tagColor: '#22c55e',
        bio: 'Главный администратор платформы FROST BOOST. По вопросам сотрудничества и технической поддержки.',
        theme: 'frost-glass',
        isOnline: true,
        actionsCount: 0,
        passwordHash: hashPassword(ADMIN_PASSWORD_ENV),
        createdAt: new Date().toISOString(),
      },
    ],
    users: [],
    sessions: {},
    orders: [],
    reviews: [
      {
        id: 'rev_1',
        author: 'Kira_V',
        rating: 5,
        text: 'Очень быстрый сервис и приятный интерфейс с темами. Всё чётко!',
        createdAt: new Date().toISOString(),
      },
    ],
    tickets: [],
    bans: {
      users: {},
      devices: {},
    },
    audit: [],
  };
}

let dataCache = null;
let writeQueue = Promise.resolve();

function loadData() {
  if (dataCache) return dataCache;
  if (!fs.existsSync(DATA_FILE)) {
    dataCache = createDefaultData();
    persistDataSync(dataCache);
    return dataCache;
  }
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    dataCache = JSON.parse(raw);
    if (!dataCache.sessions) dataCache.sessions = {};
    if (!dataCache.admins) dataCache.admins = [];
    if (!dataCache.users) dataCache.users = [];
    if (!dataCache.bans) dataCache.bans = { users: {}, devices: {} };
    if (!dataCache.audit) dataCache.audit = [];
    if (!dataCache.orders) dataCache.orders = [];
    if (!dataCache.reviews) dataCache.reviews = [];
    if (!dataCache.tickets) dataCache.tickets = [];
    if (!dataCache.settings) dataCache.settings = createDefaultData().settings;
  } catch {
    dataCache = createDefaultData();
    persistDataSync(dataCache);
  }
  return dataCache;
}

function persistDataSync(data) {
  const dir = path.dirname(DATA_FILE);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  const tmpFile = `${DATA_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpFile, DATA_FILE);
}

function mutateData(fn) {
  writeQueue = writeQueue.then(() => {
    const data = loadData();
    const result = fn(data);
    persistDataSync(data);
    return result;
  });
  return writeQueue;
}

function addAudit(data, actor, action, target = '') {
  data.audit.unshift({
    id: `aud_${crypto.randomBytes(4).toString('hex')}`,
    actor,
    action,
    target,
    at: new Date().toISOString(),
  });
  if (data.audit.length > 300) data.audit.length = 300;
}

// --- Rate-limit в памяти ---
const rateBuckets = new Map();
function checkRateLimit(key, maxHits, windowMs) {
  const now = Date.now();
  const bucket = rateBuckets.get(key) || [];
  const fresh = bucket.filter((ts) => now - ts < windowMs);
  if (fresh.length >= maxHits) {
    rateBuckets.set(key, fresh);
    return false;
  }
  fresh.push(now);
  rateBuckets.set(key, fresh);
  return true;
}

// --- Помощники сессий и прав ---
function getSession(req) {
  const data = loadData();
  const cookies = parseCookies(req.headers.cookie);
  const token = cookies[SESSION_COOKIE] || req.headers['x-session-token'];
  if (!token || !data.sessions[token]) return null;
  const session = data.sessions[token];
  if (Date.now() > session.expiresAt) {
    delete data.sessions[token];
    return null;
  }
  return { token, ...session };
}

function getDeviceId(req) {
  return String(req.headers['x-device-id'] || '').slice(0, 128);
}

function getActiveDeviceBan(data, deviceId) {
  if (!deviceId) return null;
  const ban = data.bans.devices[deviceId];
  if (!ban) return null;
  if (ban.until && Date.now() > new Date(ban.until).getTime()) {
    delete data.bans.devices[deviceId];
    return null;
  }
  return ban;
}

function getActiveUserBan(data, userId) {
  const ban = data.bans.users[userId];
  if (!ban) return null;
  if (ban.until && Date.now() > new Date(ban.until).getTime()) {
    delete data.bans.users[userId];
    return null;
  }
  return ban;
}

function sanitizePublicAdmin(admin) {
  return {
    id: admin.id,
    slug: admin.slug,
    username: admin.username,
    role: admin.role,
    accessLevel: admin.accessLevel || 3,
    tag: admin.tag || 'STAFF',
    tagColor: admin.tagColor || '#38bdf8',
    bio: admin.bio || '',
    theme: admin.theme || 'frost-glass',
    isOnline: Boolean(admin.isOnline),
    actionsCount: admin.actionsCount || 0,
    createdAt: admin.createdAt,
  };
}

function sanitizePrivateAdmin(admin) {
  return {
    ...sanitizePublicAdmin(admin),
    email: admin.email,
    maskedEmail: maskEmail(admin.email),
    hasCustomPassword: true,
  };
}

function sanitizeUser(user) {
  return {
    id: user.id,
    numericId: user.numericId,
    username: user.username,
    email: user.email,
    maskedEmail: maskEmail(user.email),
    theme: user.theme || 'frost-glass',
    role: 'user',
    isOnline: true,
    createdAt: user.createdAt,
  };
}

function requireAdmin(req, res, next) {
  const session = getSession(req);
  if (!session || session.type !== 'admin') {
    return res.status(403).json({ error: 'Доступ запрещён: требуются права администратора.' });
  }
  const data = loadData();
  const admin = data.admins.find((a) => a.id === session.subjectId);
  if (!admin) {
    return res.status(401).json({ error: 'Сессия администратора недействительна.' });
  }
  req.admin = admin;
  req.session = session;
  return next();
}

function requireUser(req, res, next) {
  const session = getSession(req);
  if (!session || session.type !== 'user') {
    return res.status(401).json({ error: 'Требуется вход в аккаунт.' });
  }
  const data = loadData();
  const user = data.users.find((u) => u.id === session.subjectId);
  if (!user) return res.status(401).json({ error: 'Пользователь не найден.' });
  const ban = getActiveUserBan(data, user.id);
  if (ban) {
    return res.status(403).json({ error: `Аккаунт заблокирован: ${ban.reason || 'нарушение правил'}` });
  }
  req.user = user;
  req.session = session;
  return next();
}

function createSessionToken(data, type, subjectId) {
  const token = crypto.randomBytes(32).toString('hex');
  data.sessions[token] = {
    type,
    subjectId,
    createdAt: Date.now(),
    expiresAt: Date.now() + SESSION_TTL_MS,
  };
  return token;
}

// --- Проверка роли и прав (кнопка "Control Site") ---
app.get('/api/auth/me', (req, res) => {
  const data = loadData();
  const deviceBan = getActiveDeviceBan(data, getDeviceId(req));
  const session = getSession(req);

  if (!session) {
    return res.json({
      authenticated: false,
      isAdmin: false,
      role: 'guest',
      user: null,
      admin: null,
      deviceBanned: Boolean(deviceBan),
      banInfo: deviceBan,
    });
  }

  if (session.type === 'admin') {
    const admin = data.admins.find((a) => a.id === session.subjectId);
    if (!admin) {
      clearSessionCookie(res);
      return res.json({ authenticated: false, isAdmin: false, role: 'guest', user: null, admin: null });
    }
    return res.json({
      authenticated: true,
      isAdmin: true,
      role: admin.role,
      user: null,
      admin: sanitizePrivateAdmin(admin),
      deviceBanned: false,
    });
  }

  const user = data.users.find((u) => u.id === session.subjectId);
  if (!user) {
    clearSessionCookie(res);
    return res.json({ authenticated: false, isAdmin: false, role: 'guest', user: null, admin: null });
  }
  const userBan = getActiveUserBan(data, user.id);
  return res.json({
    authenticated: true,
    isAdmin: false,
    role: 'user',
    user: sanitizeUser(user),
    admin: null,
    banned: Boolean(userBan),
    banInfo: userBan,
    deviceBanned: Boolean(deviceBan),
  });
});

// --- Публичное состояние сайта ---
app.get('/api/state', (req, res) => {
  const data = loadData();
  res.json({
    settings: data.settings,
    admins: data.admins.map(sanitizePublicAdmin),
    reviews: data.reviews.slice(0, 50),
  });
});

// --- Публичные профили админов (без почты и пароля) ---
app.get('/api/admins', (req, res) => {
  const data = loadData();
  res.json({ admins: data.admins.map(sanitizePublicAdmin) });
});

app.get('/api/admins/:slug/profile', (req, res) => {
  const data = loadData();
  const slug = String(req.params.slug || '').toLowerCase();
  const admin = data.admins.find((a) => a.slug.toLowerCase() === slug || a.username.toLowerCase() === slug);
  if (!admin) return res.status(404).json({ error: 'Администратор не найден.' });

  const session = getSession(req);
  const isSelfOrOwner =
    session &&
    session.type === 'admin' &&
    (session.subjectId === admin.id ||
      data.admins.find((a) => a.id === session.subjectId)?.role === 'superadmin');

  res.json({
    admin: isSelfOrOwner ? sanitizePrivateAdmin(admin) : sanitizePublicAdmin(admin),
    canEdit: Boolean(session && session.type === 'admin' && session.subjectId === admin.id),
  });
});

// --- Вход админа по индивидуальному паролю ---
app.post('/api/login', async (req, res) => {
  const ip = req.ip || 'local';
  if (!checkRateLimit(`adm_login:${ip}`, 12, 60_000)) {
    return res.status(429).json({ error: 'Слишком много попыток входа. Попробуйте через минуту.' });
  }
  const { identifier, password } = req.body || {};
  if (!identifier || !password) {
    return res.status(400).json({ error: 'Введите логин/почту и пароль администратора.' });
  }

  let result = null;
  await mutateData((data) => {
    const key = String(identifier).trim().toLowerCase();
    const admin = data.admins.find(
      (a) =>
        a.username.toLowerCase() === key ||
        a.slug.toLowerCase() === key ||
        a.email.toLowerCase() === key
    );
    if (!admin || !verifyPassword(password, admin.passwordHash)) {
      result = { status: 401, body: { error: 'Неверный логин или индивидуальный пароль.' } };
      return;
    }
    admin.isOnline = true;
    const token = createSessionToken(data, 'admin', admin.id);
    addAudit(data, admin.username, 'Вход в админ-панель');
    result = { status: 200, token, body: { isAdmin: true, admin: sanitizePrivateAdmin(admin) } };
  });

  if (result.token) setSessionCookie(res, result.token);
  return res.status(result.status).json(result.body);
});

app.post('/api/logout', async (req, res) => {
  const session = getSession(req);
  if (session) {
    await mutateData((data) => {
      delete data.sessions[session.token];
    });
  }
  clearSessionCookie(res);
  res.json({ ok: true });
});

// --- Регистрация и вход пользователей ---
app.post('/api/auth/register', async (req, res) => {
  const ip = req.ip || 'local';
  if (!checkRateLimit(`reg:${ip}`, 8, 60_000)) {
    return res.status(429).json({ error: 'Слишком много регистраций. Подождите минуту.' });
  }
  const { username, email, password } = req.body || {};
  const cleanName = String(username || '').trim();
  const cleanEmail = String(email || '').trim().toLowerCase();
  if (cleanName.length < 2 || cleanName.length > 32) {
    return res.status(400).json({ error: 'Имя должно быть от 2 до 32 символов.' });
  }
  if (!cleanEmail.includes('@') || !cleanEmail.includes('.')) {
    return res.status(400).json({ error: 'Укажите корректную почту.' });
  }
  if (!password || String(password).length < 6) {
    return res.status(400).json({ error: 'Пароль должен быть не короче 6 символов.' });
  }

  let result = null;
  await mutateData((data) => {
    const devBan = getActiveDeviceBan(data, getDeviceId(req));
    if (devBan) {
      result = { status: 403, body: { error: `Устройство заблокировано: ${devBan.reason || ''}` } };
      return;
    }
    if (data.users.some((u) => u.email === cleanEmail)) {
      result = { status: 409, body: { error: 'Аккаунт с такой почтой уже существует.' } };
      return;
    }
    const user = {
      id: `usr_${crypto.randomBytes(6).toString('hex')}`,
      numericId: 100000 + Math.floor(Math.random() * 899999),
      username: cleanName,
      email: cleanEmail,
      passwordHash: hashPassword(password),
      theme: 'frost-glass',
      createdAt: new Date().toISOString(),
    };
    data.users.push(user);
    const token = createSessionToken(data, 'user', user.id);
    result = { status: 201, token, body: { isAdmin: false, user: sanitizeUser(user) } };
  });

  if (result.token) setSessionCookie(res, result.token);
  return res.status(result.status).json(result.body);
});

app.post('/api/auth/login', async (req, res) => {
  const ip = req.ip || 'local';
  if (!checkRateLimit(`usr_login:${ip}`, 15, 60_000)) {
    return res.status(429).json({ error: 'Слишком много попыток входа. Попробуйте позже.' });
  }
  const { email, password } = req.body || {};
  const cleanEmail = String(email || '').trim().toLowerCase();

  let result = null;
  await mutateData((data) => {
    const user = data.users.find((u) => u.email === cleanEmail);
    if (!user || !verifyPassword(password || '', user.passwordHash)) {
      result = { status: 401, body: { error: 'Неверная почта или пароль.' } };
      return;
    }
    const ban = getActiveUserBan(data, user.id);
    if (ban) {
      result = { status: 403, body: { error: `Аккаунт заблокирован: ${ban.reason || 'нарушение правил'}` } };
      return;
    }
    const token = createSessionToken(data, 'user', user.id);
    result = { status: 200, token, body: { isAdmin: false, user: sanitizeUser(user) } };
  });

  if (result.token) setSessionCookie(res, result.token);
  return res.status(result.status).json(result.body);
});

// --- Обновление профиля пользователя (имя, почта, пароль, тема) ---
app.patch('/api/profile', requireUser, async (req, res) => {
  const { username, email, currentPassword, newPassword, theme } = req.body || {};
  let result = null;

  await mutateData((data) => {
    const user = data.users.find((u) => u.id === req.user.id);
    if (!user) {
      result = { status: 404, body: { error: 'Пользователь не найден.' } };
      return;
    }

    if (username !== undefined) {
      const cleanName = String(username).trim();
      if (cleanName.length < 2 || cleanName.length > 32) {
        result = { status: 400, body: { error: 'Имя должно быть от 2 до 32 символов.' } };
        return;
      }
      user.username = cleanName;
    }

    if (theme !== undefined) {
      if (!VALID_THEMES.has(theme)) {
        result = { status: 400, body: { error: 'Неизвестная тема оформления.' } };
        return;
      }
      user.theme = theme;
    }

    if (email !== undefined) {
      const cleanEmail = String(email).trim().toLowerCase();
      if (!cleanEmail.includes('@') || !cleanEmail.includes('.')) {
        result = { status: 400, body: { error: 'Некорректный адрес почты.' } };
        return;
      }
      if (data.users.some((u) => u.email === cleanEmail && u.id !== user.id)) {
        result = { status: 409, body: { error: 'Эта почта уже занята другим аккаунтом.' } };
        return;
      }
      user.email = cleanEmail;
    }

    if (newPassword) {
      if (!verifyPassword(currentPassword || '', user.passwordHash)) {
        result = { status: 400, body: { error: 'Текущий пароль указан неверно.' } };
        return;
      }
      if (String(newPassword).length < 6) {
        result = { status: 400, body: { error: 'Новый пароль должен быть не короче 6 символов.' } };
        return;
      }
      user.passwordHash = hashPassword(newPassword);
    }

    result = { status: 200, body: { user: sanitizeUser(user) } };
  });

  return res.status(result.status).json(result.body);
});

// --- Профиль текущего админа и смена собственного пароля ---
app.patch('/api/admin/me/profile', requireAdmin, async (req, res) => {
  const { email, currentPassword, newPassword, bio, tag, tagColor, theme } = req.body || {};
  let result = null;

  await mutateData((data) => {
    const admin = data.admins.find((a) => a.id === req.admin.id);
    if (!admin) {
      result = { status: 404, body: { error: 'Админ не найден.' } };
      return;
    }

    if (email !== undefined) {
      const cleanEmail = String(email).trim().toLowerCase();
      if (!cleanEmail.includes('@')) {
        result = { status: 400, body: { error: 'Некорректный email.' } };
        return;
      }
      admin.email = cleanEmail;
    }

    if (bio !== undefined) admin.bio = String(bio).slice(0, 260);
    if (tag !== undefined) admin.tag = String(tag).trim().toUpperCase().slice(0, 16) || admin.tag;
    if (tagColor !== undefined && /^#[0-9a-f]{6}$/i.test(tagColor)) admin.tagColor = tagColor;
    if (theme !== undefined && VALID_THEMES.has(theme)) admin.theme = theme;

    if (newPassword) {
      if (!verifyPassword(currentPassword || '', admin.passwordHash)) {
        result = { status: 400, body: { error: 'Текущий пароль админа указан неверно.' } };
        return;
      }
      if (String(newPassword).length < 6) {
        result = { status: 400, body: { error: 'Новый пароль должен быть не короче 6 символов.' } };
        return;
      }
      admin.passwordHash = hashPassword(newPassword);
      addAudit(data, admin.username, 'Сменил свой индивидуальный пароль');
    }

    admin.actionsCount = (admin.actionsCount || 0) + 1;
    result = { status: 200, body: { admin: sanitizePrivateAdmin(admin) } };
  });

  return res.status(result.status).json(result.body);
});

// --- Управление составом админов (только superadmin / OWNER) ---
app.get('/api/admin/staff', requireAdmin, (req, res) => {
  const data = loadData();
  const isOwner = req.admin.role === 'superadmin';
  res.json({
    admins: data.admins.map((a) => (isOwner || a.id === req.admin.id ? sanitizePrivateAdmin(a) : sanitizePublicAdmin(a))),
  });
});

app.post('/api/admin/staff', requireAdmin, async (req, res) => {
  if (req.admin.role !== 'superadmin') {
    return res.status(403).json({ error: 'Создавать новых админов может только OWNER.' });
  }
  const { username, email, password, tag, tagColor, role, bio } = req.body || {};
  if (!username || !password || String(password).length < 6) {
    return res.status(400).json({ error: 'Нужно имя и индивидуальный пароль (минимум 6 символов).' });
  }

  let result = null;
  await mutateData((data) => {
    const slug = slugify(username);
    if (data.admins.some((a) => a.slug === slug || a.username.toLowerCase() === String(username).trim().toLowerCase())) {
      result = { status: 409, body: { error: 'Администратор с таким именем уже существует.' } };
      return;
    }
    const cleanRole = role === 'superadmin' ? 'superadmin' : 'admin';
    const newAdmin = {
      id: `adm_${crypto.randomBytes(4).toString('hex')}`,
      slug,
      username: String(username).trim().slice(0, 28),
      email: String(email || `${slug}@frostboost.gg`).trim().toLowerCase(),
      role: cleanRole,
      accessLevel: cleanRole === 'superadmin' ? 5 : 3,
      tag: String(tag || 'MOD').trim().toUpperCase().slice(0, 16),
      tagColor: /^#[0-9a-f]{6}$/i.test(tagColor || '') ? tagColor : '#38bdf8',
      bio: String(bio || 'Сотрудник команды FROST BOOST.').slice(0, 260),
      theme: 'frost-glass',
      isOnline: false,
      actionsCount: 0,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString(),
    };
    data.admins.push(newAdmin);
    req.admin.actionsCount = (req.admin.actionsCount || 0) + 1;
    addAudit(data, req.admin.username, 'Добавил администратора', `${newAdmin.username} [${newAdmin.tag}]`);
    result = { status: 201, body: { admin: sanitizePrivateAdmin(newAdmin) } };
  });

  return res.status(result.status).json(result.body);
});

// --- Настройки сайта и аудит ---
app.patch('/api/admin/settings', requireAdmin, async (req, res) => {
  const { maintenanceMode, announcement } = req.body || {};
  let settings = null;
  await mutateData((data) => {
    if (maintenanceMode !== undefined) data.settings.maintenanceMode = Boolean(maintenanceMode);
    if (announcement !== undefined) data.settings.announcement = String(announcement).slice(0, 300);
    const adm = data.admins.find((a) => a.id === req.admin.id);
    if (adm) adm.actionsCount = (adm.actionsCount || 0) + 1;
    addAudit(data, req.admin.username, 'Обновил настройки сайта');
    settings = data.settings;
  });
  res.json({ settings });
});

app.get('/api/admin/audit', requireAdmin, (req, res) => {
  const data = loadData();
  res.json({ audit: data.audit.slice(0, 100) });
});

// --- Отзывы ---
app.post('/api/reviews/submit', async (req, res) => {
  const ip = req.ip || 'local';
  if (!checkRateLimit(`rev:${ip}`, 5, 60_000)) {
    return res.status(429).json({ error: 'Слишком много отзывов. Попробуйте позже.' });
  }
  const { author, rating, text } = req.body || {};
  const cleanText = String(text || '').trim();
  if (cleanText.length < 4) return res.status(400).json({ error: 'Отзыв слишком короткий.' });

  let review = null;
  await mutateData((data) => {
    review = {
      id: `rev_${crypto.randomBytes(4).toString('hex')}`,
      author: String(author || 'Гость').trim().slice(0, 32),
      rating: Math.max(1, Math.min(5, Number(rating) || 5)),
      text: cleanText.slice(0, 400),
      createdAt: new Date().toISOString(),
    };
    data.reviews.unshift(review);
  });
  res.status(201).json({ review });
});

app.delete('/api/admin/reviews/:id', requireAdmin, async (req, res) => {
  await mutateData((data) => {
    data.reviews = data.reviews.filter((r) => r.id !== req.params.id);
    addAudit(data, req.admin.username, 'Удалил отзыв', req.params.id);
  });
  res.json({ ok: true });
});

// --- Заказы ---
app.post('/api/orders', async (req, res) => {
  const { service, contact, note } = req.body || {};
  if (!service) return res.status(400).json({ error: 'Укажите услугу.' });
  const session = getSession(req);
  let order = null;
  await mutateData((data) => {
    order = {
      id: `ord_${crypto.randomBytes(4).toString('hex')}`,
      userId: session?.type === 'user' ? session.subjectId : null,
      service: String(service).slice(0, 100),
      contact: String(contact || '').slice(0, 100),
      note: String(note || '').slice(0, 300),
      status: 'new',
      createdAt: new Date().toISOString(),
    };
    data.orders.unshift(order);
  });
  res.status(201).json({ order });
});

app.get('/api/admin/orders', requireAdmin, (req, res) => {
  res.json({ orders: loadData().orders });
});

app.patch('/api/admin/orders/:id', requireAdmin, async (req, res) => {
  const { status } = req.body || {};
  let updated = null;
  await mutateData((data) => {
    const order = data.orders.find((o) => o.id === req.params.id);
    if (!order) return;
    if (['new', 'in_progress', 'done', 'cancelled'].includes(status)) order.status = status;
    addAudit(data, req.admin.username, 'Изменил статус заказа', `${order.id} → ${order.status}`);
    updated = order;
  });
  if (!updated) return res.status(404).json({ error: 'Заказ не найден.' });
  res.json({ order: updated });
});

// --- Тикеты поддержки ---
app.post('/api/tickets', async (req, res) => {
  const { subject, message } = req.body || {};
  if (!subject || !message) return res.status(400).json({ error: 'Заполните тему и сообщение.' });
  const session = getSession(req);
  let ticket = null;
  await mutateData((data) => {
    ticket = {
      id: `tkt_${crypto.randomBytes(4).toString('hex')}`,
      userId: session?.type === 'user' ? session.subjectId : null,
      subject: String(subject).slice(0, 100),
      message: String(message).slice(0, 500),
      status: 'open',
      reply: '',
      createdAt: new Date().toISOString(),
    };
    data.tickets.unshift(ticket);
  });
  res.status(201).json({ ticket });
});

app.get('/api/admin/tickets', requireAdmin, (req, res) => {
  res.json({ tickets: loadData().tickets });
});

app.patch('/api/admin/tickets/:id', requireAdmin, async (req, res) => {
  const { status, reply } = req.body || {};
  let updated = null;
  await mutateData((data) => {
    const ticket = data.tickets.find((t) => t.id === req.params.id);
    if (!ticket) return;
    if (['open', 'answered', 'closed'].includes(status)) ticket.status = status;
    if (reply !== undefined) ticket.reply = String(reply).slice(0, 500);
    addAudit(data, req.admin.username, 'Ответил на тикет', ticket.id);
    updated = ticket;
  });
  if (!updated) return res.status(404).json({ error: 'Тикет не найден.' });
  res.json({ ticket: updated });
});

// --- SPA-страница ---
app.get(['/', '/admin/:slug', '/profile', '/reviews', '/support'], (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.use((err, req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: 'Внутренняя ошибка сервера.' });
});

loadData();
app.listen(PORT, () => {
  console.log(`FROST BOOST v1.5 running at http://localhost:${PORT}`);
});
