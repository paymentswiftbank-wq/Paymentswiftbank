const { getStore, connectLambda } = require('@netlify/blobs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const JWT_SECRET  = process.env.JWT_SECRET  || 'change-this-secret-please';
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || 'stevenowen818283@gmail.com';
const ADMIN_PASS  = process.env.ADMIN_PASS  || 'Blu3Sw1ft!Pengu1n2024';

const hdr = {
  'Content-Type': 'application/json',
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'Access-Control-Allow-Methods': 'GET,POST,OPTIONS'
};
const ok  = (body, code = 200) => ({ statusCode: code, headers: hdr, body: JSON.stringify(body) });
const err = (msg,  code = 400) => ({ statusCode: code, headers: hdr, body: JSON.stringify({ error: msg }) });

function sign(u) {
  const role = (u.role === 'admin' || u.id === 'admin') ? 'admin' : 'user';
  return jwt.sign({ id: u.id, role }, JWT_SECRET, { expiresIn: '7d' });
}
function authUser(event) {
  const h = event.headers.authorization || event.headers.Authorization || '';
  const t = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!t) return null;
  try { return jwt.verify(t, JWT_SECRET); } catch { return null; }
}
function publicUser(u) {
  return {
    id: u.id,
    role: (u.role === 'admin' || u.id === 'admin') ? 'admin' : 'user',
    fullName: u.fullName, email: u.email, phone: u.phone, dob: u.dob,
    nationality: u.nationality, gender: u.gender, wallet: u.wallet,
    accountNumber: u.accountNumber, balance: Number(u.balance || 0),
    status: u.status || 'active', paymentId: u.paymentId,
    createdAt: u.createdAt
  };
}

function makeStores() {
  return {
    usersStore: getStore('users'),
    txStore:    getStore('transactions')
  };
}

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 204, headers: hdr, body: '' };
  try { connectLambda(event); } catch (_) {}

  const path = (event.path || '')
    .replace(/^\/\.netlify\/functions\/api/, '')
    .replace(/^\/api/, '') || '/';

  const method = event.httpMethod;
  let body = {};
  if (event.body) { try { body = JSON.parse(event.body); } catch (_) {} }

  try {
    const { usersStore, txStore } = makeStores();

    const { blobs } = await usersStore.list();
    const users = [];
    for (const b of blobs) {
      const u = await usersStore.get(b.key, { type: 'json' });
      if (u) users.push(u);
    }

    // Ensure admin exists and is up to date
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
    } else {
      let changed = false;
      if (admin.role !== 'admin')  { admin.role = 'admin'; changed = true; }
      if (admin.email !== ADMIN_EMAIL) { admin.email = ADMIN_EMAIL; changed = true; }
      if (!admin.passwordHash || !bcrypt.compareSync(ADMIN_PASS, admin.passwordHash)) {
        admin.passwordHash = bcrypt.hashSync(ADMIN_PASS, 10); changed = true;
      }
      if (changed) await usersStore.setJSON('admin', admin);
    }

    const saveUser = (u) => usersStore.setJSON(u.id, u);
    const getTx    = async (uid) => (await txStore.get('tx_' + uid, { type: 'json' })) || [];
    const saveTx   = (uid, list) => txStore.setJSON('tx_' + uid, list);

    // REGISTER
    if (path === '/register' && method === 'POST') {
      const { fullName, email, phone, dob, nationality, gender, wallet, password, paymentId } = body;
      if (!fullName || !email || !password) return err('Missing fields');
      if (!/^PSB-.{9}$/.test(paymentId || '')) return err('Invalid Payment ID');
      if (users.some(u => u.email && u.email.toLowerCase() === email.toLowerCase()))
        return err('Email already exists', 409);

      const id = 'id_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
      let acct;
      do { acct = String(Math.floor(1000000000 + Math.random() * 9000000000)); }
      while (users.some(u => u.accountNumber === acct));

      const user = {
        id, role: 'user', fullName, email: email.toLowerCase(), phone, dob,
        nationality, gender, wallet,
        passwordHash: await bcrypt.hash(password, 10),
        accountNumber: acct, balance: 0, status: 'active',
        paymentId, createdAt: Date.now()
      };
      await saveUser(user);
      await saveTx(user.id, []);
      return ok({ token: sign(user), user: publicUser(user) });
    }

    // LOGIN
    if (path === '/login' && method === 'POST') {
      const { email, password } = body;
      const u = users.find(x => x.email && x.email.toLowerCase() === (email || '').toLowerCase());
      if (!u) return err('Invalid email or password', 401);
      const good = await bcrypt.compare(password || '', u.passwordHash || '');
      if (!good) return err('Invalid email or password', 401);
      if (u.status === 'frozen') return err('Account frozen', 403);
      return ok({ token: sign(u), user: publicUser(u) });
    }

    // ME
    if (path === '/me' && method === 'GET') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      const u = users.find(x => x.id === me.id);
      if (!u) return err('Not found', 404);
      const transactions = await getTx(u.id);
      return ok({ user: publicUser(u), transactions });
    }

    // CHANGE PASSWORD
    if (path === '/change-password' && method === 'POST') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      const u = users.find(x => x.id === me.id);
      if (!u) return err('Not found', 404);
      const { current, next } = body;
      if (!next || next.length < 6) return err('New password must be at least 6 characters');
      const good = await bcrypt.compare(current || '', u.passwordHash || '');
      if (!good) return err('Current password is incorrect', 403);
      u.passwordHash = await bcrypt.hash(next, 10);
      await saveUser(u);
      return ok({ ok: true });
    }

    // SEND
    if (path === '/send' && method === 'POST') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      const { to, amount, note } = body;
      const amt = parseFloat(amount);
      if (!(amt > 0)) return err('Invalid amount');

      const sender = users.find(x => x.id === me.id);
      if (!sender) return err('Sender not found', 404);
      if (sender.status === 'frozen') return err('Your account is frozen', 403);
      if (Number(sender.balance) < amt) return err('Insufficient balance');

      const rec = users.find(x =>
        x.role !== 'admin' && x.id !== sender.id &&
        (x.email.toLowerCase() === (to || '').toLowerCase() || x.accountNumber === to)
      );
      if (!rec) return err('Recipient not found', 404);
      if (rec.status === 'frozen') return err('Recipient frozen', 403);

      sender.balance = Number(sender.balance) - amt;
      rec.balance    = Number(rec.balance)    + amt;
      await saveUser(sender);
      await saveUser(rec);

      const stamp = Date.now();
      const sTx = await getTx(sender.id);
      sTx.unshift({ id: 't_' + stamp + Math.random().toString(36).slice(2), type: 'sent', amount: amt, party: rec.fullName, note: note || '', date: stamp });
      await saveTx(sender.id, sTx);

      const rTx = await getTx(rec.id);
      rTx.unshift({ id: 't_' + stamp + Math.random().toString(36).slice(2), type: 'received', amount: amt, party: sender.fullName, note: note || '', date: stamp });
      await saveTx(rec.id, rTx);

      return ok({ ok: true });
    }

    // ADMIN: users
    if (path === '/admin/users' && method === 'GET') {
      const me = authUser(event);
      if (!me || me.role !== 'admin') return err('Admin only', 403);
      const list = users
        .filter(u => u.role !== 'admin' && u.id !== 'admin')
        .sort((a, b) => b.createdAt - a.createdAt)
        .map(publicUser);
      return ok(list);
    }

    // ADMIN: all transactions
    if (path === '/admin/transactions' && method === 'GET') {
      const me = authUser(event);
      if (!me || me.role !== 'admin') return err('Admin only', 403);
      const all = [];
      for (const u of users) {
        if (u.role === 'admin' || u.id === 'admin') continue;
        const list = await getTx(u.id);
        for (const t of list) all.push({ ...t, userName: u.fullName, userEmail: u.email });
      }
      all.sort((a, b) => b.date - a.date);
      return ok(all.slice(0, 200));
    }

    // ADMIN: fund
    if (path === '/admin/fund' && method === 'POST') {
      const me = authUser(event);
      if (!me || me.role !== 'admin') return err('Admin only', 403);
      const { userId, amount, note } = body;
      const amt = parseFloat(amount);
      if (!(amt > 0)) return err('Invalid amount');

      const u = users.find(x => x.id === userId);
      if (!u) return err('User not found', 404);

      u.balance = Number(u.balance || 0) + amt;
      await saveUser(u);

      const txList = await getTx(u.id);
      txList.unshift({
        id: 't_' + Date.now() + Math.random().toString(36).slice(2),
        type: 'credit', amount: amt,
        party: 'Paymentswiftbank Admin',
        note: note || 'Admin deposit',
        date: Date.now()
      });
      await saveTx(u.id, txList);

      return ok({ ok: true, newBalance: u.balance });
    }

    // ADMIN: toggle freeze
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

    return err('Not found: ' + path, 404);
  } catch (e) {
    return err('Server error: ' + (e && e.message ? e.message : String(e)), 500);
  }
};
