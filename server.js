const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '2026';
const DATA_FILE = path.join(__dirname, 'data.json');
const tokens = new Set();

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

function requireAdmin(req, res, next) {
  const token = req.headers['x-admin-token'];
  if (!token || !tokens.has(token)) return res.status(401).json({ error: 'Unauthorized' });
  next();
}

// Public state (settings + reviews only)
app.get('/api/state', (req, res) => {
  const d = readData();
  res.json({ settings: d.settings, reviews: d.reviews });
});

// Admin login
app.post('/api/login', (req, res) => {
  if ((req.body && req.body.password) !== ADMIN_PASSWORD) {
    return res.status(403).json({ error: 'Wrong password' });
  }
  const token = crypto.randomBytes(24).toString('hex');
  tokens.add(token);
  const d = readData();
  res.json({ token, orders: d.orders });
});

// Public order submit
app.post('/api/orders', (req, res) => {
  const d = readData();
  d.orders.unshift({ id: Date.now(), time: req.body.time, text: req.body.text });
  d.orders = d.orders.slice(0, 200);
  writeData(d);
  res.json({ ok: true });
});

// Admin endpoints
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
  const idx = d.reviews.findIndex(r => Number(r.id) === id);
  if (idx === -1) return res.status(404).json({ error: 'Not found' });
  d.reviews[idx] = req.body;
  writeData(d);
  res.json({ ok: true });
});

app.delete('/api/reviews/:id', requireAdmin, (req, res) => {
  const d = readData();
  const id = Number(req.params.id);
  d.reviews = d.reviews.filter(r => Number(r.id) !== id);
  writeData(d);
  res.json({ ok: true });
});

app.listen(PORT, () => console.log(`FROST BOOST server running on http://localhost:${PORT}`));
