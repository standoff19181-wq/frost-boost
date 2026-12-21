const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
app.set('trust proxy', 1);

const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const DATA_FILE = path.join(__dirname, 'data.json');
const tokens = new Map(); // token -> createdAt ms
const loginAttempts = new Map(); // ip -> { count, resetAt }

const TOKEN_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const MAX_ATTEMPTS = 5;
const WINDOW_MS = 15 * 60 * 1000; // 15 minutes

if (!ADMIN_PASSWORD) {
  console.warn('[WARN] ADMIN_PASSWORD is not set in Environment Variables. Admin login is disabled until you set it.');
}

app.use(express.json({ limit: '1mb' }));
app.use(express.static(__dirname));

const defaultData = {
  settings: { brandTitle: 'FROST BOOST', ownerHandle: 'Uninp84', channelHandle: 'relallskyy1488' },
  reviews: [
    { id: 1, stars: 5, text: 'взял 1 вариант закинул скины на твинк и через часов 5 уже элит был все четко без обмана', meta: 'Вариант 1 • Демо', status: 'approved', reply: '' },
    { id: 2, stars: 4, text: 'ожидал если честно чуть быстрее но доапали нормально потом все равно доволен', meta: 'Вариант 2 • Демо', status: 'approved', reply: 'Спасибо за отзыв! В соло обычно занимает чуть больше времени.' }
  ],
  orders: []
};

function readData() {
  if (!fs.existsSync(DATA_FILE)) {
    fs.writeFileSync(DATA_FILE, JSON.stringify(defaultData, null, 2), 'utf8');
    return JSON.parse(JSON.stringify(defaultData));
  }
  return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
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

// Public state (settings + ONLY approved reviews; orders and pending/flagged reviews stay hidden)
app.get('/api/state', (req, res) => {
  const d = readData();
  const approvedReviews = Array.isArray(d.reviews) ? d.reviews.filter((r) => r.status === 'approved') : [];
  res.json({ settings: d.settings, reviews: approvedReviews });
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
