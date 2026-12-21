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
const DATA_FILE = path.join(__dirname, 'data.json');

const tokens = new Map(); // admin token -> createdAt ms
const userTokens = new Map(); // temporary review identity cache
const authAttempts = new Map();
const loginAttempts = new Map(); // ip -> { count, resetAt }
const reviewAttempts = new Map(); // ip -> { count, resetAt }

const TOKEN_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const MAX_ATTEMPTS = 5;
const MAX_REVIEWS_PER_WINDOW = 3;
const WINDOW_MS = 15 * 60 * 1000; // 15 minutes

if (!ADMIN_PASSWORD) {
  console.warn('[WARN] ADMIN_PASSWORD is not set in Environment Variables. Admin login is disabled until you set it.');
}

app.use(express.json({ limit: '1mb' }));
app.use(express.static(__dirname));

const defaultData = {
  settings: { brandTitle: 'FROST BOOST', ownerHandle: 'Uninp', channelHandle: 'relallskyy1488' },
  reviews: [],
  orders: [],
  users: [],
  sessionSecret: crypto.randomBytes(32).toString('hex')
};

function readData() {
  if (!fs.existsSync(DATA_FILE)) {
    fs.writeFileSync(DATA_FILE, JSON.stringify(defaultData, null, 2), 'utf8');
    return JSON.parse(JSON.stringify(defaultData));
  }
  const d = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  let migrated = false;
  if (!Array.isArray(d.users)) { d.users = []; migrated = true; }
  if (!d.sessionSecret) { d.sessionSecret = crypto.randomBytes(32).toString('hex'); migrated = true; }
  if (migrated) writeData(d);
  // Auto-fix old owner handle if saved previously
  if (d.settings && d.settings.ownerHandle === 'Uninp84') {
    d.settings.ownerHandle = 'Uninp';
  }
  return d;
}

function writeData(data) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2), 'utf8');
}

function safeEqualPassword(input, expected) {
  const a = crypto.createHash('sha256').update(String(input || '')).digest();
  const b = crypto.createHash('sha256').update(String(expected || '')).digest();
  return crypto.timingSafeEqual(a, b);
}

function cleanupExpiredTokens() {
  const now = Date.now();
  for (const [tok, ts] of tokens.entries()) {
    if (now - ts > TOKEN_TTL_MS) tokens.delete(tok);
  }
  for (const [tok, u] of userTokens.entries()) {
    if (now - u.createdAt > TOKEN_TTL_MS) userTokens.delete(tok);
  }
}

function requireAdmin(req, res, next) {
  cleanupExpiredTokens();
  const token = req.headers['x-admin-token'];
  if (!token || !tokens.has(token)) return res.status(401).json({ error: 'Unauthorized' });
  next();
}

function getClientIp(req) {
  return String(req.ip || req.socket.remoteAddress || 'unknown');
}

function getSessionSecret() { const d = readData(); return process.env.SESSION_SECRET || d.sessionSecret; }
function issueSession(user) {
  const payload = Buffer.from(JSON.stringify({ sub: user.id, exp: Date.now() + 7 * 86400000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', getSessionSecret()).update(payload).digest('base64url');
  return payload + '.' + sig;
}
function verifySession(token) {
  try {
    const [payload, sig] = String(token || '').split('.'); if (!payload || !sig) return null;
    const expected = crypto.createHmac('sha256', getSessionSecret()).update(payload).digest(), actual = Buffer.from(sig, 'base64url');
    if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return null;
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString()); if (!data.sub || data.exp < Date.now()) return null;
    return readData().users.find(u => u.id === data.sub) || null;
  } catch (_) { return null; }
}
function requireUser(req, res, next) {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, '') || req.headers['x-user-token'];
  const user = verifySession(token); if (!user) return res.status(401).json({ error: 'Требуется войти в аккаунт' });
  req.account = user; next();
}
function publicUser(u) { return { id:u.id, name:u.name, email:u.email, picture:u.picture||'', provider:u.provider||'password', createdAt:u.createdAt }; }
async function hashPassword(password) {
  const salt=crypto.randomBytes(16).toString('hex'); const key=await scryptAsync(password,salt,64);
  return `scrypt$${salt}$${Buffer.from(key).toString('hex')}`;
}
async function checkPassword(password, stored) {
  try { const [,salt,hash]=stored.split('$'); const key=Buffer.from(await scryptAsync(password,salt,64)), expected=Buffer.from(hash,'hex');
    return key.length===expected.length && crypto.timingSafeEqual(key,expected); } catch (_) { return false; }
}
function authRateLimited(req,res) {
  const ip=getClientIp(req), now=Date.now(), rec=authAttempts.get(ip);
  if(rec && now<rec.resetAt && rec.count>=10){res.status(429).json({error:'Слишком много попыток. Попробуйте через 15 минут.'});return true;}
  if(!rec || now>=rec.resetAt) authAttempts.set(ip,{count:1,resetAt:now+WINDOW_MS}); else rec.count++;
  return false;
}
app.post('/api/auth/register', async (req,res) => {
  if(authRateLimited(req,res)) return;
  const name=String(req.body?.name||'').trim().slice(0,40), email=String(req.body?.email||'').trim().toLowerCase().slice(0,120), password=String(req.body?.password||'');
  if(name.length<2) return res.status(400).json({error:'Имя должно содержать минимум 2 символа'});
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({error:'Введите корректную почту'});
  if(password.length<8||password.length>128) return res.status(400).json({error:'Пароль должен содержать от 8 до 128 символов'});
  const d=readData(); if(d.users.some(u=>u.email===email)) return res.status(409).json({error:'Аккаунт с такой почтой уже существует'});
  const user={id:crypto.randomUUID(),name,email,picture:'',provider:'password',passwordHash:await hashPassword(password),createdAt:new Date().toISOString()};
  d.users.push(user); writeData(d); res.status(201).json({token:issueSession(user),user:publicUser(user)});
});
app.post('/api/auth/login', async (req,res) => {
  if(authRateLimited(req,res)) return;
  const email=String(req.body?.email||'').trim().toLowerCase(), password=String(req.body?.password||''), d=readData(), user=d.users.find(u=>u.email===email);
  if(!user||!user.passwordHash||!(await checkPassword(password,user.passwordHash))) return res.status(401).json({error:'Неверная почта или пароль'});
  res.json({token:issueSession(user),user:publicUser(user)});
});
app.get('/api/auth/me',requireUser,(req,res)=>res.json({user:publicUser(req.account)}));
app.put('/api/auth/profile',requireUser,(req,res)=>{
  const name=String(req.body?.name||'').trim().slice(0,40); if(name.length<2) return res.status(400).json({error:'Имя должно содержать минимум 2 символа'});
  const d=readData(), user=d.users.find(u=>u.id===req.account.id); user.name=name; writeData(d); res.json({user:publicUser(user)});
});

// Public state (settings + ONLY approved real reviews + optional Google Client ID)
app.get('/api/state', (req, res) => {
  const d = readData();
  const approvedReviews = Array.isArray(d.reviews)
    ? d.reviews.filter((r) => r.status === 'approved' && !String(r.meta || '').includes('Демо'))
    : [];
  res.json({
    settings: d.settings,
    reviews: approvedReviews,
    googleClientId: GOOGLE_CLIENT_ID || ''
  });
});

// Real Google Identity Services ID token verification
app.post('/api/auth/google', async (req, res) => {
  if (!GOOGLE_CLIENT_ID) {
    return res.status(503).json({ error: 'GOOGLE_CLIENT_ID is not configured on the server' });
  }
  const credential = req.body && req.body.credential;
  if (!credential) return res.status(400).json({ error: 'Missing credential' });
  try {
    const verifyRes = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(credential)}`);
    if (!verifyRes.ok) return res.status(401).json({ error: 'Invalid Google token' });
    const payload = await verifyRes.json();
    if (payload.aud !== GOOGLE_CLIENT_ID) {
      return res.status(401).json({ error: 'Token audience mismatch' });
    }
    if (payload.email_verified !== 'true' || !payload.email) return res.status(401).json({ error: 'Google email is not verified' });
    const d = readData(), email = String(payload.email).toLowerCase().slice(0, 120);
    let user = d.users.find(u => u.email === email);
    if (!user) { user = { id: crypto.randomUUID(), name: String(payload.name || payload.given_name || 'Пользователь').slice(0,40), email,
      picture: String(payload.picture || '').slice(0,500), provider:'google', createdAt:new Date().toISOString() }; d.users.push(user); }
    else { user.picture = String(payload.picture || user.picture || '').slice(0,500); if (!user.name) user.name = String(payload.name || 'Пользователь').slice(0,40); }
    writeData(d); const token = issueSession(user);
    userTokens.set(token, { name:user.name, email:user.email, picture:user.picture, createdAt:Date.now() });
    res.json({ token, user:publicUser(user) });
  } catch (e) {
    res.status(500).json({ error: 'Failed to verify Google token' });
  }
});

// Public real review submission -> saved as "pending" until owner approves in #owner
app.post('/api/reviews/submit', (req, res) => {
  const ip = getClientIp(req);
  const now = Date.now();
  const rec = reviewAttempts.get(ip);
  if (rec && now < rec.resetAt && rec.count >= MAX_REVIEWS_PER_WINDOW) {
    return res.status(429).json({ error: 'Too many reviews submitted recently' });
  }
  if (!rec || now >= rec.resetAt) {
    reviewAttempts.set(ip, { count: 0, resetAt: now + WINDOW_MS });
  }

  const text = String((req.body && req.body.text) || '').trim().slice(0, 500);
  if (text.length < 5) return res.status(400).json({ error: 'Review text too short' });

  const stars = Math.max(1, Math.min(5, parseInt(req.body && req.body.stars, 10) || 5));
  const format = String((req.body && req.body.format) || 'Буст').trim().slice(0, 40);

  cleanupExpiredTokens();
  const uTok = req.headers['x-user-token'];
  const gUser = uTok && userTokens.get(uTok);
  const author = gUser
    ? gUser.name
    : (String((req.body && req.body.author) || '').trim().slice(0, 40) || 'Клиент');

  const d = readData();
  const dateStr = new Date().toLocaleDateString('ru-RU');
  const rev = {
    id: Date.now(),
    stars,
    text,
    meta: `${author} • ${format} • ${dateStr}`,
    status: 'pending',
    reply: '',
    verifiedGoogle: Boolean(gUser)
  };
  d.reviews.unshift(rev);
  d.reviews = d.reviews.slice(0, 300);
  writeData(d);

  reviewAttempts.get(ip).count += 1;
  res.json({ ok: true, id: rev.id });
});

// Admin login with rate limit + timing-safe comparison
app.post('/api/login', (req, res) => {
  if (!ADMIN_PASSWORD) {
    return res.status(503).json({ error: 'ADMIN_PASSWORD is not configured on the server' });
  }
  const ip = getClientIp(req);
  const now = Date.now();
  const rec = loginAttempts.get(ip);
  if (rec && now < rec.resetAt && rec.count >= MAX_ATTEMPTS) {
    return res.status(429).json({ error: 'Too many attempts' });
  }
  if (!rec || now >= rec.resetAt) {
    loginAttempts.set(ip, { count: 0, resetAt: now + WINDOW_MS });
  }

  const submitted = req.body && req.body.password;
  if (!safeEqualPassword(submitted, ADMIN_PASSWORD)) {
    const cur = loginAttempts.get(ip);
    cur.count += 1;
    return res.status(403).json({ error: 'Wrong password' });
  }

  loginAttempts.delete(ip);
  cleanupExpiredTokens();
  const token = crypto.randomBytes(32).toString('hex');
  tokens.set(token, now);

  const d = readData();
  res.json({ token, settings: d.settings, reviews: d.reviews, orders: d.orders });
});

// Admin logout
app.post('/api/logout', (req, res) => {
  const token = req.headers['x-admin-token'];
  if (token) tokens.delete(token);
  res.json({ ok: true });
});

// Public order submit
app.post('/api/orders', (req, res) => {
  const d = readData();
  const time = String((req.body && req.body.time) || new Date().toLocaleString('ru-RU')).slice(0, 64);
  const text = String((req.body && req.body.text) || '').slice(0, 2000);
  if (!text.trim()) return res.status(400).json({ error: 'Empty order' });
  d.orders.unshift({ id: Date.now(), time, text });
  d.orders = d.orders.slice(0, 200);
  writeData(d);
  res.json({ ok: true });
});

// Protected admin endpoints
app.put('/api/orders', requireAdmin, (req, res) => {
  const d = readData();
  d.orders = Array.isArray(req.body.orders) ? req.body.orders : [];
  writeData(d);
  res.json({ ok: true });
});

app.put('/api/settings', requireAdmin, (req, res) => {
  const d = readData();
  d.settings = { ...d.settings, ...req.body };
  writeData(d);
  res.json({ ok: true, settings: d.settings });
});

app.post('/api/reviews', requireAdmin, (req, res) => {
  const d = readData();
  d.reviews.unshift(req.body);
  writeData(d);
  res.json({ ok: true });
});

app.put('/api/reviews/:id', requireAdmin, (req, res) => {
  const d = readData();
  const id = Number(req.params.id);
  const idx = d.reviews.findIndex((r) => Number(r.id) === id);
  if (idx === -1) return res.status(404).json({ error: 'Not found' });
  d.reviews[idx] = req.body;
  writeData(d);
  res.json({ ok: true });
});

app.delete('/api/reviews/:id', requireAdmin, (req, res) => {
  const d = readData();
  const id = Number(req.params.id);
  d.reviews = d.reviews.filter((r) => Number(r.id) !== id);
  writeData(d);
  res.json({ ok: true });
});

app.listen(PORT, () => console.log(`FROST BOOST server running on http://localhost:${PORT}`));
