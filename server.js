require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const Database = require('better-sqlite3');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error('Set JWT_SECRET to a random string of at least 32 characters in .env');
  process.exit(1);
}

const allowedOrigins = (process.env.FRONTEND_ORIGIN || '').split(',').map(x => x.trim()).filter(Boolean);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({ origin(origin, cb) {
  if (!origin || allowedOrigins.length === 0 || allowedOrigins.includes(origin)) return cb(null, true);
  return cb(new Error('Origin is not allowed by CORS'));
} }));
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: false, limit: '20kb' }));

const dbFile = process.env.DB_FILE || path.join(__dirname, 'data', 'pixelforge.sqlite');
require('fs').mkdirSync(path.dirname(dbFile), { recursive: true });
const db = new Database(dbFile);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'member',
  photo TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '',
  birthday TEXT NOT NULL DEFAULT '', email_verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS email_codes (
  email TEXT PRIMARY KEY, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0
);
`);

const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: 'draft-7', legacyHeaders: false,
  message: { ok: false, error: 'Too many attempts. Please try again later.' } });
const contactLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 5, standardHeaders: 'draft-7', legacyHeaders: false,
  message: { ok: false, error: 'Too many messages. Please try again later.' } });
const mailer = process.env.SMTP_HOST ? nodemailer.createTransport({
  host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT || 587),
  secure: String(process.env.SMTP_SECURE || 'false') === 'true',
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
}) : null;
const cleanUser = row => row && ({ id: row.id, name: row.name, email: row.email, role: row.role,
  photo: row.photo || '', phone: row.phone || '', birthday: row.birthday || '',
  emailVerified: !!row.email_verified, created: Date.parse(row.created_at) || Date.now() });
const publicUserById = id => cleanUser(db.prepare('SELECT * FROM users WHERE id = ?').get(id));
const signToken = user => jwt.sign({ sub: user.id }, JWT_SECRET, { expiresIn: '7d', issuer: 'pixelforge' });
function auth(req, res, next) {
  const value = req.headers.authorization || '';
  const token = value.startsWith('Bearer ') ? value.slice(7) : '';
  try {
    const payload = jwt.verify(token, JWT_SECRET, { issuer: 'pixelforge' });
    const user = publicUserById(payload.sub);
    if (!user) return res.status(401).json({ ok: false, error: 'Account not found.' });
    req.user = user; next();
  } catch { return res.status(401).json({ ok: false, error: 'Please log in again.' }); }
}
const validEmail = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const validPassword = p => typeof p === 'string' && p.length >= 8 && /[A-Za-z]/.test(p) && /\d/.test(p);

app.get('/health', (_req, res) => res.json({ ok: true, service: 'PixelForge API' }));

app.post('/auth/register', limiter, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim().replace(/\s+/g, ' ').slice(0, 40);
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = req.body.password;
    if (name.length < 2 || !validEmail(email) || !validPassword(password))
      return res.status(400).json({ ok: false, error: 'Enter a valid name, email, and password (8+ characters with letters and numbers).' });
    const passwordHash = await bcrypt.hash(password, 12);
    const id = require('crypto').randomUUID();
    const create = db.transaction(() => {
      const ownerExists = db.prepare("SELECT 1 FROM users WHERE role = 'owner' LIMIT 1").get();
      const ownerEmail = String(process.env.OWNER_EMAIL || '').trim().toLowerCase();
      const role = (!ownerExists && ownerEmail && email === ownerEmail) ? 'owner' : 'member';
      db.prepare('INSERT INTO users (id,name,email,password_hash,role) VALUES (?,?,?,?,?)').run(id, name, email, passwordHash, role);
      return publicUserById(id);
    });
    const user = create();
    return res.status(201).json({ ok: true, user, token: signToken(user) });
  } catch (err) {
    if (String(err.code).includes('SQLITE_CONSTRAINT')) return res.status(409).json({ ok: false, error: 'An account with this email already exists.' });
    console.error('Register error:', err); return res.status(500).json({ ok: false, error: 'Could not create account.' });
  }
});

app.post('/auth/login', limiter, async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    if (!validEmail(email) || !password) return res.status(400).json({ ok: false, error: 'Enter your email and password.' });
    const row = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    const matches = row ? await bcrypt.compare(password, row.password_hash) : await bcrypt.compare(password, '$2a$12$C6UzMDM.H6dfI/f/IKcEe.6nQ8Q4nF4QYfQw8M7n5dV0X0Y6V5m2K');
    if (!row || !matches) return res.status(401).json({ ok: false, error: 'Incorrect email or password.' });
    const user = cleanUser(row);
    return res.json({ ok: true, user, token: signToken(user) });
  } catch (err) { console.error('Login error:', err); return res.status(500).json({ ok: false, error: 'Could not log in.' }); }
});


app.post('/auth/forgot-password', limiter, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  if (!validEmail(email)) return res.status(400).json({ ok: false, error: 'Enter a valid email address.' });
  if (!mailer) return res.status(503).json({ ok: false, error: 'Email service is not configured.' });
  const row = db.prepare('SELECT id FROM users WHERE email=?').get(email);
  if (row) {
    const code = String(require('crypto').randomInt(0, 1000000)).padStart(6, '0');
    db.prepare('INSERT INTO email_codes(email,code_hash,expires_at,attempts) VALUES(?,?,?,0) ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash, expires_at=excluded.expires_at, attempts=0')
      .run(email, await bcrypt.hash(code, 10), Date.now() + 10 * 60 * 1000);
    await mailer.sendMail({ from: process.env.MAIL_FROM || process.env.SMTP_USER, to: email, subject: 'Reset your PixelForge password', text: `Your password reset code is ${code}. It expires in 10 minutes. If you did not request this, ignore this email.` });
  }
  res.json({ ok: true, message: 'If the account exists, a reset code has been emailed.' });
});
app.post('/auth/reset-password', limiter, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const code = String(req.body.code || '');
  const password = String(req.body.password || '');
  if (!validEmail(email) || !/^\d{6}$/.test(code) || !validPassword(password))
    return res.status(400).json({ ok: false, error: 'Enter a valid email, 6-digit code, and strong new password.' });
  const codeRow = db.prepare('SELECT * FROM email_codes WHERE email=?').get(email);
  const userRow = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!codeRow || !userRow || codeRow.expires_at < Date.now() || codeRow.attempts >= 5)
    return res.status(400).json({ ok: false, error: 'Code expired or invalid. Request a new code.' });
  if (!await bcrypt.compare(code, codeRow.code_hash)) {
    db.prepare('UPDATE email_codes SET attempts=attempts+1 WHERE email=?').run(email);
    return res.status(400).json({ ok: false, error: 'Incorrect verification code.' });
  }
  db.prepare('UPDATE users SET password_hash=? WHERE email=?').run(await bcrypt.hash(password, 12), email);
  db.prepare('DELETE FROM email_codes WHERE email=?').run(email);
  const user = publicUserById(userRow.id);
  res.json({ ok: true, user, token: signToken(user) });
});

app.get('/auth/me', auth, (req, res) => res.json({ ok: true, user: req.user }));
app.post('/auth/logout', (_req, res) => res.json({ ok: true }));
app.patch('/auth/profile', auth, (req, res) => {
  const name = req.body.name === undefined ? req.user.name : String(req.body.name).trim().replace(/\s+/g, ' ').slice(0, 40);
  const photo = req.body.photo === undefined ? req.user.photo : String(req.body.photo).slice(0, 350000);
  const phone = req.body.phone === undefined ? req.user.phone : String(req.body.phone).slice(0, 24);
  const birthday = req.body.birthday === undefined ? req.user.birthday : String(req.body.birthday).slice(0, 10);
  if (name.length < 2) return res.status(400).json({ ok: false, error: 'Name must contain at least 2 characters.' });
  db.prepare('UPDATE users SET name=?, photo=?, phone=?, birthday=? WHERE id=?').run(name, photo, phone, birthday, req.user.id);
  res.json({ ok: true, user: publicUserById(req.user.id) });
});
app.patch('/auth/password', auth, async (req, res) => {
  const current = String(req.body.current || ''), next = String(req.body.next || '');
  if (!validPassword(next)) return res.status(400).json({ ok: false, error: 'New password must be 8+ characters with letters and numbers.' });
  const row = db.prepare('SELECT password_hash FROM users WHERE id=?').get(req.user.id);
  if (!await bcrypt.compare(current, row.password_hash)) return res.status(400).json({ ok: false, error: 'Current password is incorrect.' });
  db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(await bcrypt.hash(next, 12), req.user.id);
  res.json({ ok: true });
});
app.delete('/auth/account', auth, (req, res) => {
  db.prepare('DELETE FROM users WHERE id=?').run(req.user.id);
  res.json({ ok: true });
});

app.post('/contact', contactLimiter, async (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 80);
  const email = String(req.body.email || '').trim().slice(0, 254);
  const message = String(req.body.message || '').trim().slice(0, 3000);
  if (name.length < 2 || !validEmail(email) || message.length < 5)
    return res.status(400).json({ ok: false, error: 'Please provide a valid name, email, and message.' });
  if (!mailer || !process.env.CONTACT_TO) return res.status(503).json({ ok: false, error: 'Email service is not configured on the server yet.' });
  try {
    await mailer.sendMail({
      from: process.env.MAIL_FROM || process.env.SMTP_USER,
      to: process.env.CONTACT_TO,
      replyTo: email,
      subject: `Portfolio inquiry from ${name}`,
      text: `Name: ${name}\nEmail: ${email}\n\nMessage:\n${message}`
    });
    res.json({ ok: true, message: 'Your message has been sent. Thank you!' });
  } catch (err) { console.error('Contact email error:', err); res.status(502).json({ ok: false, error: 'Email could not be sent. Please try again later.' }); }
});

// Email verification endpoints used by the existing account settings UI.
app.post('/send-code', limiter, auth, async (req, res) => {
  if (!mailer || !process.env.CONTACT_TO && !process.env.SMTP_USER) return res.status(503).json({ ok: false, error: 'Email service is not configured.' });
  const code = String(require('crypto').randomInt(0, 1000000)).padStart(6, '0');
  db.prepare('INSERT INTO email_codes(email,code_hash,expires_at,attempts) VALUES(?,?,?,0) ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash, expires_at=excluded.expires_at, attempts=0')
    .run(req.user.email, await bcrypt.hash(code, 10), Date.now() + 10 * 60 * 1000);
  await mailer.sendMail({ from: process.env.MAIL_FROM || process.env.SMTP_USER, to: req.user.email, subject: 'Your PixelForge verification code', text: `Your verification code is ${code}. It expires in 10 minutes.` });
  res.json({ ok: true });
});
app.post('/verify-code', limiter, auth, async (req, res) => {
  const code = String(req.body.code || '');
  const row = db.prepare('SELECT * FROM email_codes WHERE email=?').get(req.user.email);
  if (!row || row.expires_at < Date.now() || row.attempts >= 5) return res.status(400).json({ ok: false, error: 'Code expired. Request a new one.' });
  if (!await bcrypt.compare(code, row.code_hash)) {
    db.prepare('UPDATE email_codes SET attempts=attempts+1 WHERE email=?').run(req.user.email);
    return res.status(400).json({ ok: false, error: 'Incorrect code.' });
  }
  db.prepare('UPDATE users SET email_verified=1 WHERE id=?').run(req.user.id);
  db.prepare('DELETE FROM email_codes WHERE email=?').run(req.user.email);
  res.json({ ok: true });
});

app.use((err, _req, res, _next) => {
  console.error(err.message || err);
  res.status(500).json({ ok: false, error: 'Server error.' });
});
app.listen(PORT, () => console.log(`PixelForge API listening on port ${PORT}`));
