const { getStore, connectLambda } = require('@netlify/blobs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const JWT_SECRET = process.env.JWT_SECRET || 'change-this-secret';
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || 'stevenowen818283@gmail.com';
const ADMIN_PASS = process.env.ADMIN_PASS || 'Blu3Sw1ft!Pengu1n2024';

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
function publicUser(u) {
  return {
    id: u.id, role: u.id === 'admin' ? 'admin' : 'user', fullName: u.fullName,
    email: u.email, phone: u.phone, dob: u.dob, nationality: u.nationality,
    gender: u.gender, wallet: u.wallet, accountNumber: u.accountNumber,
    balance: u.balance, status: u.status, paymentId: u.paymentId,
    createdAt: u.createdAt
  };
}

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 204, headers: hdr, body: '' };
connectLambda(event);
  const path = (event.path || '').replace(/^\/\.netlify\/functions\/api/, '').replace(/^\/api/, '');
  const method = event.httpMethod;
  let body = {};
  if (event.body) { try { body = JSON.parse(event.body); } catch {} }

  try {
    const usersStore = getStore('users');
    const txStore = getStore('transactions');

    // Load all users into memory (small dataset, very fast)
    const { blobs } = await usersStore.list();
    const users = [];
    for (const b of blobs) {
      const u = await usersStore.get(b.key, { type: 'json' });
      if (u) users.push(u);
    }

    // Ensure admin exists
    let admin = users.find(u => u.id === 'admin');
    if (!admin) {
      admin = {
        id: 'admin', role: 'admin', fullName: 'Bank Administrator',
        email: ADMIN_EMAIL, phone: '—', dob: '—', nationality: '—', gender: '—',
        passwordHash: bcrypt.hashSync(ADMIN_PASS, 10),
        wallet: 'PayPal', accountNumber: '1000000000', balance: 0,
        status: 'active', createdAt: Date.now()
      };
      await usersStore.setJSON('admin', admin);
      users.push(admin);
    } else if (admin.email !== ADMIN_EMAIL || !bcrypt.compareSync(ADMIN_PASS, admin.passwordHash || '')) {
      admin.email = ADMIN_EMAIL;
      admin.passwordHash = bcrypt.hashSync(ADMIN_PASS, 10);
      await usersStore.setJSON('admin', admin);
    }

    const saveUser = async (u) => usersStore.setJSON(u.id, u);

    // ---------- REGISTER ----------
    if (path === '/register' && method === 'POST') {
      const { fullName, email, phone, dob, nationality, gender, wallet, password, paymentId } = body;
      if (!fullName || !email || !password) return err('Missing fields');
      if (!/^PSB-.{9}$/.test(paymentId || '')) return err('Invalid Payment ID');
      if (users.some(u => u.email.toLowerCase() === email.toLowerCase())) return err('Email already exists', 409);

      const id = 'id_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
      let acct;
      do { acct = String(Math.floor(1000000000 + Math.random() * 9000000000)); }
      while (users.some(u => u.accountNumber === acct));

      const user = {
        id, role: 'user', fullName, email: email.toLowerCase(), phone, dob,
        nationality, gender, wallet, passwordHash: await bcrypt.hash(password, 10),
        accountNumber: acct, balance: 0, status: 'active', paymentId, createdAt: Date.now()
      };
      await saveUser(user);
      return ok({ token: sign(user), user: publicUser(user) });
    }

    // ---------- LOGIN ----------
    if (path === '/login' && method === 'POST') {
      const { email, password } = body;
      const u = users.find(x => x.email.toLowerCase() === (email || '').toLowerCase());
      if (!u || !(await bcrypt.compare(password, u.passwordHash || ''))) return err('Invalid email or password', 401);
      if (u.status === 'frozen') return err('Account frozen', 403);
      return ok({ token: sign(u), user: publicUser(u) });
    }

    // ---------- ME ----------
    if (path === '/me' && method === 'GET') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      const u = users.find(x => x.id === me.id);
      if (!u) return err('Not found', 404);
      const txList = await txStore.get('tx_' + u.id, { type: 'json' }) || [];
      return ok({ user: publicUser(u), transactions: txList });
    }

    // ---------- SEND ----------
    if (path === '/send' && method === 'POST') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      const { to, amount, note } = body;
      const amt = parseFloat(amount);
      if (!(amt > 0)) return err('Invalid amount');
      const sender = users.find(x => x.id === me.id);
      if (!sender || sender.balance < amt) return err('Insufficient balance');
      const rec = users.find(x => x.role !== 'admin' && (x.email.toLowerCase() === (to || '').toLowerCase() || x.accountNumber === to));
      if (!rec || rec.id === sender.id) return err('Recipient not found', 404);
      if (rec.status === 'frozen') return err('Recipient frozen', 403);

      sender.balance -= amt; rec.balance += amt;
      await saveUser(sender); await saveUser(rec);

      const stamp = Date.now();
      const sTx = await txStore.get('tx_' + sender.id, { type: 'json' }) || [];
      sTx.unshift({ id: 't_' + stamp + Math.random().toString(36).slice(2), type: 'sent', amount: amt, party: rec.fullName, note, date: stamp });
      await txStore.setJSON('tx_' + sender.id, sTx);

      const rTx = await txStore.get('tx_' + rec.id, { type: 'json' }) || [];
      rTx.unshift({ id: 't_' + stamp + Math.random().toString(36).slice(2), type: 'received', amount: amt, party: sender.fullName, note, date: stamp });
      await txStore.setJSON('tx_' + rec.id, rTx);

      return ok({ ok: true });
    }

    // ---------- ADMIN: users ----------
    if (path === '/admin/users' && method === 'GET') {
      const me = authUser(event);
      if (!me || me.role !== 'admin') return err('Admin only', 403);
      return ok(users.filter(u => u.role !== 'admin').sort((a, b) => b.createdAt - a.createdAt).map(publicUser));
    }

    // ---------- ADMIN: fund ----------
    if (path === '/admin/fund' && method === 'POST') {
      const me = authUser(event);
      if (!me || me.role !== 'admin') return err('Admin only', 403);
      const { userId, amount, note } = body;
      const amt = parseFloat(amount);
      if (!(amt > 0)) return err('Invalid amount');
      const u = users.find(x => x.id === userId);
      if (!u) return err('User not found', 404);

      u.balance += amt;
      await saveUser(u);

      const txList = await txStore.get('tx_' + u.id, { type: 'json' }) || [];
      txList.unshift({ id: 't_' + Date.now() + Math.random().toString(36).slice(2), type: 'credit', amount: amt, party: 'Paymentswiftbank Admin', note: note || 'Admin deposit', date: Date.now() });
      await txStore.setJSON('tx_' + u.id, txList);

      return ok({ ok: true });
    }

    // ---------- ADMIN: toggle ----------
    if (path === '/admin/toggle' && method === 'POST') {
      const me = authUser(event);
      if (!me || me.role !== 'admin') return err('Admin only', 403);
      const { userId } = body;
      const u = users.find(x => x.id === userId);
      if (!u) return err('Not found', 404);
      u.status = u.status === 'active' ? 'frozen' : 'active';
      await saveUser(u);
      return ok({ status: u.status });
    }

    return err('Not found', 404);
  } catch (e) {
    return err('Server error: ' + e.message, 500);
  }
};
