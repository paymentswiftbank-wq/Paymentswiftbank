const { createClient } = require('@libsql/client/web');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const db = createClient({
  url: process.env.TURSO_DATABASE_URL,
  authToken: process.env.TURSO_AUTH_TOKEN
});

const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || 'stevenowen818283@gmail.com';

let schemaReady = false;
async function ensureSchema() {
  if (schemaReady) return;
  await db.batch([
    `CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      full_name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      phone TEXT, dob TEXT, nationality TEXT, gender TEXT, wallet TEXT,
      password_hash TEXT NOT NULL,
      account_number TEXT UNIQUE,
      balance REAL DEFAULT 0,
      status TEXT DEFAULT 'active',
      payment_id TEXT,
      created_at INTEGER
    )`,
    `CREATE TABLE IF NOT EXISTS transactions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      type TEXT NOT NULL,
      amount REAL NOT NULL,
      party TEXT, note TEXT, balance_after REAL, date INTEGER
    )`,
    `CREATE INDEX IF NOT EXISTS idx_tx_user ON transactions(user_id, date DESC)`
  ], 'write');
  const admin = await db.execute({ sql: 'SELECT id FROM users WHERE email = ?', args: [ADMIN_EMAIL] });
  if (!admin.rows.length) {
    const hash = bcrypt.hashSync(process.env.ADMIN_PASS, 10);
    await db.execute({
      sql: `INSERT INTO users (id, full_name, email, password_hash, wallet, account_number, status, created_at)
            VALUES ('admin', 'Bank Administrator', ?, ?, 'PayPal', '1000000000', 'active', ?)`,
      args: [ADMIN_EMAIL, hash, Date.now()]
    });
  }
  schemaReady = true;
}

const hdr = {
  'Content-Type': 'application/json',
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'Access-Control-Allow-Methods': 'GET,POST,OPTIONS'
};
const ok = (body, code = 200) => ({ statusCode: code, headers: hdr, body: JSON.stringify(body) });
const err = (msg, code = 400) => ({ statusCode: code, headers: hdr, body: JSON.stringify({ error: msg }) });

function sign(u) {
  return jwt.sign({ id: u.id, role: u.id === 'admin' ? 'admin' : 'user' }, JWT_SECRET, { expiresIn: '7d' });
}
function authUser(event) {
  const h = event.headers.authorization || event.headers.Authorization || '';
  const t = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!t) return null;
  try { return jwt.verify(t, JWT_SECRET); } catch { return null; }
}
async function newAccountNumber() {
  for (let i = 0; i < 20; i++) {
    const n = String(Math.floor(1000000000 + Math.random() * 9000000000));
    const r = await db.execute({ sql: 'SELECT 1 FROM users WHERE account_number = ?', args: [n] });
    if (!r.rows.length) return n;
  }
  throw new Error('Could not allocate account number');
}
function publicUser(u) {
  return {
    id: u.id, role: u.id === 'admin' ? 'admin' : 'user', fullName: u.full_name,
    email: u.email, phone: u.phone, dob: u.dob, nationality: u.nationality,
    gender: u.gender, wallet: u.wallet, accountNumber: u.account_number,
    balance: u.balance, status: u.status, paymentId: u.payment_id,
    createdAt: u.created_at
  };
}

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 204, headers: hdr, body: '' };
  try { await ensureSchema(); }
  catch (e) { return err('Database unavailable: ' + e.message, 500); }

  const path = (event.path || '').replace(/^\/\.netlify\/functions\/api/, '').replace(/^\/api/, '');
  const method = event.httpMethod;
  let body = {};
  if (event.body) { try { body = JSON.parse(event.body); } catch {} }

  try {
    if (path === '/register' && method === 'POST') {
      const { fullName, email, phone, dob, nationality, gender, wallet, password, paymentId } = body;
      if (!fullName || !email || !password) return err('Missing fields');
      if (!/^PSB-.{9}$/.test(paymentId || '')) return err('Invalid Payment ID');
      const exists = await db.execute({ sql: 'SELECT 1 FROM users WHERE lower(email) = ?', args: [email.toLowerCase()] });
      if (exists.rows.length) return err('Email already exists', 409);
      const hash = await bcrypt.hash(password, 10);
      const id = 'id_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
      const acct = await newAccountNumber();
      await db.execute({
        sql: `INSERT INTO users (id, full_name, email, phone, dob, nationality, gender, wallet, password_hash, account_number, payment_id, created_at)
              VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
        args: [id, fullName, email.toLowerCase(), phone, dob, nationality, gender, wallet, hash, acct, paymentId, Date.now()]
      });
      const u = (await db.execute({ sql: 'SELECT * FROM users WHERE id = ?', args: [id] })).rows[0];
      return ok({ token: sign(u), user: publicUser(u) });
    }

    if (path === '/login' && method === 'POST') {
      const { email, password } = body;
      const r = await db.execute({ sql: 'SELECT * FROM users WHERE lower(email) = ?', args: [(email || '').toLowerCase()] });
      const u = r.rows[0];
      if (!u) return err('Invalid email or password', 401);
      if (u.status === 'frozen') return err('Account frozen', 403);
      const good = await bcrypt.compare(password, u.password_hash);
      if (!good) return err('Invalid email or password', 401);
      return ok({ token: sign(u), user: publicUser(u) });
    }

    if (path === '/me' && method === 'GET') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      const u = (await db.execute({ sql: 'SELECT * FROM users WHERE id = ?', args: [me.id] })).rows[0];
      if (!u) return err('Not found', 404);
      const tx = (await db.execute({
        sql: 'SELECT * FROM transactions WHERE user_id = ? ORDER BY date DESC LIMIT 200',
        args: [u.id]
      })).rows;
      return ok({ user: publicUser(u), transactions: tx });
    }

    if (path === '/send' && method === 'POST') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      const { to, amount, note } = body;
      const amt = parseFloat(amount);
      if (!(amt > 0)) return err('Invalid amount');
      const sender = (await db.execute({ sql: 'SELECT * FROM users WHERE id = ?', args: [me.id] })).rows[0];
      if (sender.balance < amt) return err('Insufficient balance');
      const rec = (await db.execute({
        sql: 'SELECT * FROM users WHERE lower(email) = ? OR account_number = ?',
        args: [(to || '').toLowerCase(), to || '']
      })).rows[0];
      if (!rec || rec.id === sender.id || rec.id === 'admin') return err('Recipient not found', 404);
      if (rec.status === 'frozen') return err('Recipient frozen', 403);

      const stamp = Date.now();
      const txId1 = 't_' + Date.now() + Math.random().toString(36).slice(2);
      const txId2 = 't_' + Date.now() + Math.random().toString(36).slice(2);
      await db.batch([
        { sql: 'UPDATE users SET balance = balance - ? WHERE id = ?', args: [amt, sender.id] },
        { sql: 'UPDATE users SET balance = balance + ? WHERE id = ?', args: [amt, rec.id] },
        { sql: `INSERT INTO transactions (id, user_id, type, amount, party, note, balance_after, date)
                VALUES (?,?, 'sent', ?, ?, ?, ?, ?)`,
          args: [txId1, sender.id, amt, rec.full_name, note, sender.balance - amt, stamp] },
        { sql: `INSERT INTO transactions (id, user_id, type, amount, party, note, balance_after, date)
                VALUES (?,?, 'received', ?, ?, ?, ?, ?)`,
          args: [txId2, rec.id, amt, sender.full_name, note, rec.balance + amt, stamp] }
      ], 'write');
      return ok({ ok: true });
    }

    if (path === '/admin/users' && method === 'GET') {
      const me = authUser(event);
      if (!me || me.role !== 'admin') return err('Admin only', 403);
      const r = await db.execute({ sql: "SELECT * FROM users WHERE id != 'admin' ORDER BY created_at DESC" });
      return ok(r.rows.map(publicUser));
    }

    if (path === '/admin/fund' && method === 'POST') {
      const me = authUser(event);
      if (!me || me.role !== 'admin') return err('Admin only', 403);
      const { userId, amount, note } = body;
      const amt = parseFloat(amount);
      if (!(amt > 0)) return err('Invalid amount');
      const u = (await db.execute({ sql: 'SELECT * FROM users WHERE id = ?', args: [userId] })).rows[0];
      if (!u) return err('User not found', 404);
      await db.batch([
        { sql: 'UPDATE users SET balance = balance + ? WHERE id = ?', args: [amt, userId] },
        { sql: `INSERT INTO transactions (id, user_id, type, amount, party, note, balance_after, date)
                VALUES (?,?, 'credit', ?, 'Paymentswiftbank Admin', ?, ?, ?)`,
          args: ['t_' + Date.now() + Math.random().toString(36).slice(2), userId, amt, note || 'Admin deposit', u.balance + amt, Date.now()] }
      ], 'write');
      return ok({ ok: true });
    }

    if (path === '/admin/toggle' && method === 'POST') {
      const me = authUser(event);
      if (!me || me.role !== 'admin') return err('Admin only', 403);
      const { userId } = body;
      const u = (await db.execute({ sql: 'SELECT * FROM users WHERE id = ?', args: [userId] })).rows[0];
      if (!u) return err('Not found', 404);
      const next = u.status === 'active' ? 'frozen' : 'active';
      await db.execute({ sql: 'UPDATE users SET status = ? WHERE id = ?', args: [next, userId] });
      return ok({ status: next });
    }

    return err('Not found', 404);
  } catch (e) {
    return err('Server error: ' + e.message, 500);
  }
};
