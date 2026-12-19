const { getStore, connectLambda } = require('@netlify/blobs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const JWT_SECRET  = process.env.JWT_SECRET  || 'change-this-secret-please-prod';
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'stevenowen818283@gmail.com').trim().toLowerCase();
const ADMIN_PASS  = (process.env.ADMIN_PASS  || 'Blu3Sw1ft!Pengu1n2024').trim();

const hdr = {
  'Content-Type': 'application/json',
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS'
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
function rid(prefix = 't_') {
  return prefix + Date.now().toString(36) + Math.random().toString(36).slice(2, 9);
}
function refNum() {
  return 'REF-' + Date.now().toString(36).toUpperCase() + '-' +
         Math.random().toString(36).slice(2, 7).toUpperCase();
}
function publicUser(u) {
  return {
    id: u.id,
    role: (u.role === 'admin' || u.id === 'admin') ? 'admin' : 'user',
    fullName: u.fullName, email: u.email, phone: u.phone, dob: u.dob,
    nationality: u.nationality, gender: u.gender, wallet: u.wallet,
    accountNumber: u.accountNumber, balance: Number(u.balance || 0),
    status: u.status || 'active',
    paymentId: u.paymentId,
    hasPin: !!u.pinHash,
    has2FA: !!u.twoFactorEnabled,
    // NOTE: withdrawalRestricted is intentionally NOT exposed to regular users.
    // Admin endpoints return it for admin views.
    withdrawalRestricted: u.withdrawalRestricted !== false,
    withdrawalLimit: u.withdrawalLimit || 10000,
    avatarUrl: u.avatarUrl || null,
    verified: !!u.verified,
    createdAt: u.createdAt,
    notificationPrefs: u.notificationPrefs || {}
  };
}
/* Public-safe user object for regular users: no withdrawal lock hints */
function publicUserForUser(u) {
  const p = publicUser(u);
  if (p.role === 'user') {
    delete p.withdrawalRestricted;
    delete p.withdrawalLimit;
  }
  return p;
}

function adminObject() {
  return {
    id: 'admin', role: 'admin', fullName: 'Bank Administrator',
    email: ADMIN_EMAIL, phone: '—', dob: '—', nationality: '—', gender: '—',
    wallet: 'PayPal', accountNumber: '1000000000', balance: 0,
    status: 'active', createdAt: 0, withdrawalRestricted: false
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
    const usersStore = getStore('users');
    const txStore    = getStore('transactions');
    const notifStore = getStore('notifications');
    const auditStore = getStore('audit');
    const settingsStore = getStore('settings');
    const sessionsStore = getStore('sessions');

    const { blobs } = await usersStore.list();
    const userList = await Promise.all(blobs.map(b => usersStore.get(b.key, { type: 'json' })));
    const users = userList.filter(Boolean);

    const byId = new Map();
    const byPaymentId = new Map();
    const byEmail = new Map();
    const byAccount = new Map();
    for (const u of users) {
      byId.set(u.id, u);
      if (u.role !== 'admin' && u.id !== 'admin') {
        if (u.paymentId) byPaymentId.set(u.paymentId.toUpperCase(), u);
        if (u.email) byEmail.set(u.email.toLowerCase(), u);
        if (u.accountNumber) byAccount.set(String(u.accountNumber), u);
      }
    }

    const admin = adminObject();
    byId.set('admin', admin);

    const saveUser = (u) => usersStore.setJSON(u.id, u);
    const getTx    = async (uid) => (await txStore.get('tx_' + uid, { type: 'json' })) || [];
    const saveTx   = (uid, list) => txStore.setJSON('tx_' + uid, list);
    const getNotifs = async (uid) => (await notifStore.get('n_' + uid, { type: 'json' })) || [];
    const saveNotifs = (uid, list) => notifStore.setJSON('n_' + uid, list.slice(0, 100));
    const getAudit  = async () => (await auditStore.get('audit_log', { type: 'json' })) || [];
    const addAudit  = async (entry) => {
      const log = await getAudit();
      log.unshift({ ...entry, ts: Date.now() });
      await auditStore.setJSON('audit_log', log.slice(0, 2000));
    };

    const getSettings = async () => (await settingsStore.get('platform', { type: 'json' })) || {
      platformName: 'Paymentswiftbank',
      transferFee: 0, withdrawFee: 0,
      minTransfer: 0.01, maxTransfer: 1000000,
      minWithdraw: 0.01, maxWithdraw: 100000,
      withdrawalRestrictionDefault: true,
      withdrawalMessage: 'Withdrawal requires verification (COC code)',
      supportChannels: [
        { id: 'tg', name: 'Telegram', type: 'link', value: 'https://t.me/paymentswiftbank', enabled: false },
        { id: 'wa', name: 'WhatsApp', type: 'link', value: 'https://wa.me/10000000000', enabled: false },
        { id: 'zg', name: 'Zangi', type: 'text', value: 'paymentswiftbank', enabled: false },
        { id: 'em', name: 'Email', type: 'email', value: 'support@paymentswiftbank.com', enabled: false }
      ]
    };
    const saveSettings = (s) => settingsStore.setJSON('platform', s);
    const settings = await getSettings();

    const publicSettings = {
      platformName: settings.platformName,
      transferFee: Number(settings.transferFee || 0),
      minTransfer: Number(settings.minTransfer || 0.01),
      maxTransfer: Number(settings.maxTransfer || 1000000),
      minWithdraw: Number(settings.minWithdraw || 0.01),
      maxWithdraw: Number(settings.maxWithdraw || 100000),
      // NOTE: withdrawalMessage is intentionally NOT sent to users to avoid lock hints.
      supportChannels: (settings.supportChannels || []).filter(c => c.enabled)
    };

    async function notify(uid, title, message, kind = 'info') {
      const list = await getNotifs(uid);
      list.unshift({ id: rid('n_'), title, message, kind, read: false, ts: Date.now() });
      await saveNotifs(uid, list);
    }
    async function addTx(uid, tx) {
      const list = await getTx(uid);
      list.unshift(tx);
      await saveTx(uid, list.slice(0, 500));
    }

    function resolveRecipient(query) {
      if (!query) return null;
      const q = String(query).trim();
      if (!q) return null;
      return byPaymentId.get(q.toUpperCase())
          || byAccount.get(q)
          || byEmail.get(q.toLowerCase())
          || null;
    }

    if (path === '/settings' && method === 'GET') {
      return ok({ settings: publicSettings });
    }

    // ---------- LOGIN ----------
    if (path === '/login' && method === 'POST') {
      const email = (body.email || '').trim().toLowerCase();
      const password = body.password || '';

      if (email === ADMIN_EMAIL) {
        if (password === ADMIN_PASS) {
          const sess = { id: rid('s_'), userId: 'admin',
            ip: event.headers['x-forwarded-for'] || 'unknown',
            ua: event.headers['user-agent'] || 'unknown', ts: Date.now() };
          const existingSessions = (await sessionsStore.get('u_admin', { type: 'json' })) || [];
          existingSessions.unshift(sess);
          await sessionsStore.setJSON('u_admin', existingSessions.slice(0, 20));
          return ok({ token: sign(admin), user: publicUser(admin) });
        }
        return err('Invalid email or password', 401);
      }

      const u = byEmail.get(email);
      if (!u) return err('Invalid email or password', 401);
      const good = await bcrypt.compare(password, u.passwordHash || '');
      if (!good) return err('Invalid email or password', 401);
      if (u.status === 'frozen') return err('Account suspended. Contact support.', 403);

      const sess = { id: rid('s_'), userId: u.id,
        ip: event.headers['x-forwarded-for'] || 'unknown',
        ua: event.headers['user-agent'] || 'unknown', ts: Date.now() };
      const existingSessions = (await sessionsStore.get('u_' + u.id, { type: 'json' })) || [];
      existingSessions.unshift(sess);
      await sessionsStore.setJSON('u_' + u.id, existingSessions.slice(0, 20));

      return ok({ token: sign(u), user: publicUserForUser(u) });
    }

    // ---------- REGISTER ----------
    if (path === '/register' && method === 'POST') {
      const { fullName, email, phone, dob, nationality, gender, wallet, password, paymentId } = body;
      if (!fullName || !email || !password) return err('Missing fields');
      if (!/^PSB-[A-Z0-9]{9}$/.test(paymentId || '')) return err('Invalid Payment ID');
      const em = email.trim().toLowerCase();
      if (em === ADMIN_EMAIL) return err('Email already exists', 409);
      if (byEmail.has(em)) return err('Email already exists', 409);
      if (byPaymentId.has(paymentId.toUpperCase())) return err('Payment ID already taken', 409);

      const id = 'id_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
      let acct;
      do { acct = String(Math.floor(1000000000 + Math.random() * 9000000000)); }
      while (users.some(u => u.accountNumber === acct));

      const user = {
        id, role: 'user', fullName, email: em, phone, dob,
        nationality, gender, wallet,
        passwordHash: await bcrypt.hash(password, 10),
        accountNumber: acct, balance: 0, status: 'active',
        paymentId,
        // Withdrawal lock applied silently for new accounts.
        withdrawalRestricted: settings.withdrawalRestrictionDefault !== false,
        withdrawalLimit: 10000,
        createdAt: Date.now()
      };
      await saveUser(user);
      await saveTx(user.id, []);
      await notify(user.id, 'Welcome to Paymentswiftbank!', 'Your account is ready. Please set a transaction PIN for security.', 'welcome');
      return ok({ token: sign(user), user: publicUserForUser(user) });
    }

    // ---------- ME ----------
    if (path === '/me' && method === 'GET') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      if (me.role === 'admin') {
        const [transactions, notifications, sessions] = await Promise.all([
          getTx('admin'), getNotifs('admin'),
          sessionsStore.get('u_admin', { type: 'json' }).then(x => x || [])
        ]);
        return ok({ user: publicUser(admin), transactions, notifications, sessions, settings: publicSettings });
      }
      const u = byId.get(me.id);
      if (!u) return err('Not found', 404);
      const [transactions, notifications, sessions] = await Promise.all([
        getTx(u.id), getNotifs(u.id),
        sessionsStore.get('u_' + u.id, { type: 'json' }).then(x => x || [])
      ]);
      return ok({ user: publicUserForUser(u), transactions, notifications, sessions, settings: publicSettings });
    }

    // ---------- SEARCH RECIPIENT ----------
    if (path === '/search-recipient' && method === 'POST') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      const q = body.query || body.paymentId;
      if (!q) return err('Enter a recipient');
      const rec = resolveRecipient(q);
      if (!rec) return err('No user found', 404);
      if (rec.id === me.id) return err('Cannot send to yourself');
      return ok({
        recipient: {
          fullName: rec.fullName, paymentId: rec.paymentId,
          accountNumber: rec.accountNumber, email: rec.email, status: rec.status
        }
      });
    }

    // ---------- SET PIN ----------
    if (path === '/set-pin' && method === 'POST') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      const { pin, password } = body;
      if (!/^\d{4,6}$/.test(pin || '')) return err('PIN must be 4-6 digits');
      const u = byId.get(me.id);
      if (!u) return err('Not found', 404);
      if (!bcrypt.compareSync(password || '', u.passwordHash || '')) return err('Wrong password', 401);
      u.pinHash = bcrypt.hashSync(pin, 10);
      u.pinAttempts = 0;
      await saveUser(u);
      await notify(u.id, 'Transaction PIN set', 'Your transaction PIN has been successfully set.', 'security');
      await addAudit({ action: 'pin_set', userId: u.id, ts: Date.now() });
      return ok({ ok: true });
    }

    function verifyPin(u, pin) {
      if (!u.pinHash) return { ok: false, msg: 'Set your transaction PIN first' };
      if ((u.pinLockedUntil || 0) > Date.now()) return { ok: false, msg: 'PIN locked. Try again later.' };
      const good = bcrypt.compareSync(pin || '', u.pinHash);
      if (!good) {
        u.pinAttempts = (u.pinAttempts || 0) + 1;
        if (u.pinAttempts >= 5) { u.pinLockedUntil = Date.now() + 15 * 60 * 1000; u.pinAttempts = 0; }
        return { ok: false, msg: 'Incorrect PIN' };
      }
      u.pinAttempts = 0;
      return { ok: true };
    }

    // ---------- SEND ----------
    if (path === '/send' && method === 'POST') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      const { to, amount, note, pin } = body;
      const amt = parseFloat(amount);
      if (!(amt > 0)) return err('Invalid amount');
      if (amt < settings.minTransfer) return err('Below minimum transfer');
      if (amt > settings.maxTransfer) return err('Above maximum transfer');

      const sender = byId.get(me.id);
      if (!sender || sender.role === 'admin') return err('Sender not found', 404);
      if (sender.status !== 'active') return err('Account not active', 403);

      const rec = resolveRecipient(to);
      if (!rec) return err('Recipient not found', 404);
      if (rec.id === sender.id) return err('Cannot send to yourself');
      if (rec.status !== 'active') return err('Recipient account not active', 403);

      const fee = Number(settings.transferFee || 0);
      const total = amt + fee;
      if (Number(sender.balance) < total) return err('Insufficient balance');

      const pv = verifyPin(sender, pin);
      if (!pv.ok) { await saveUser(sender); return err(pv.msg, 403); }

      sender.balance = Number(sender.balance) - total;
      rec.balance = Number(rec.balance) + amt;
      await Promise.all([saveUser(sender), saveUser(rec)]);

      const ref = refNum();
      const stamp = Date.now();
      await Promise.all([
        addTx(sender.id, {
          id: rid('t_'), ref, type: 'sent', amount: amt, fee, total,
          party: rec.fullName, partyPaymentId: rec.paymentId,
          senderPaymentId: sender.paymentId, note: note || '', date: stamp, status: 'success'
        }),
        addTx(rec.id, {
          id: rid('t_'), ref, type: 'received', amount: amt, fee: 0, total: amt,
          party: sender.fullName, partyPaymentId: sender.paymentId,
          senderPaymentId: sender.paymentId, note: note || '', date: stamp, status: 'success'
        }),
        notify(sender.id, 'Money sent', `You sent $${amt.toFixed(2)} to ${rec.fullName}`, 'tx'),
        notify(rec.id, 'Money received', `You received $${amt.toFixed(2)} from ${sender.fullName}`, 'tx')
      ]);

      // Return full receipt object for sender's global-standard receipt
      return ok({
        ok: true, ref, fee, total,
        receipt: {
          ref,
          amount: amt,
          fee,
          total,
          party: rec.fullName,
          partyPaymentId: rec.paymentId,
          partyAccount: rec.accountNumber,
          senderName: sender.fullName,
          senderPaymentId: sender.paymentId,
          note: note || '',
          date: stamp,
          status: 'success'
        }
      });
    }

    // ---------- WITHDRAW ----------
    if (path === '/withdraw' && method === 'POST') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      const { amount, dest, pin } = body;
      const amt = parseFloat(amount);
      if (!(amt > 0)) return err('Invalid amount');
      if (amt < Number(settings.minWithdraw || 0)) return err('Below minimum withdrawal');
      if (amt > Number(settings.maxWithdraw || 100000)) return err('Above maximum withdrawal');

      const u = byId.get(me.id);
      if (!u) return err('Not found', 404);
      if (u.status !== 'active') return err('Account not active');
      if (amt > Number(u.balance)) return err('Insufficient balance');

      const pv = verifyPin(u, pin);
      if (!pv.ok) { await saveUser(u); return err(pv.msg, 403); }

      const ref = refNum();
      const stamp = Date.now();

      if (u.withdrawalRestricted !== false) {
        await addTx(u.id, {
          id: rid('t_'), ref, type: 'withdraw_pending', amount: amt,
          party: u.wallet, note: dest || 'Withdrawal request', date: stamp, status: 'pending'
        });
        await notify(u.id, 'Withdrawal submitted', `Your withdrawal request of $${amt.toFixed(2)} is being processed.`, 'tx');
        return ok({ ok: true, status: 'pending', ref });
      }

      u.balance = Number(u.balance) - amt;
      await saveUser(u);
      await addTx(u.id, {
        id: rid('t_'), ref, type: 'withdraw', amount: amt,
        party: u.wallet, note: dest || 'Withdrawal', date: stamp, status: 'success'
      });
      await notify(u.id, 'Withdrawal completed', `$${amt.toFixed(2)} sent to your ${u.wallet}`, 'tx');
      return ok({ ok: true, status: 'success', ref });
    }

    // ---------- CHANGE PASSWORD ----------
    if (path === '/change-password' && method === 'POST') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      const { current, next } = body;
      if (!next || next.length < 6) return err('Password must be 6+ chars');
      const u = byId.get(me.id);
      if (!u) return err('Not found', 404);
      if (!bcrypt.compareSync(current || '', u.passwordHash || '')) return err('Wrong current password', 401);
      u.passwordHash = await bcrypt.hash(next, 10);
      await saveUser(u);
      await notify(u.id, 'Password changed', 'Your password was successfully changed.', 'security');
      return ok({ ok: true });
    }

    // ---------- FORGOT PASSWORD ----------
    if (path === '/forgot-password' && method === 'POST') {
      const { email, paymentId } = body;
      if (!email || !paymentId) return err('Enter email and Payment ID');
      const u = byEmail.get((email || '').toLowerCase());
      if (!u || u.paymentId !== paymentId) return err('No matching account found', 404);
      const otp = String(Math.floor(100000 + Math.random() * 900000));
      u.resetOtp = otp;
      u.resetOtpExpiry = Date.now() + 10 * 60 * 1000;
      await saveUser(u);
      const devMode = process.env.DEV_MODE === 'true';
      return ok({ ok: true, message: 'OTP sent to your email', ...(devMode ? { devOtp: otp } : {}) });
    }

    if (path === '/reset-password' && method === 'POST') {
      const { email, paymentId, otp, newPassword } = body;
      if (!newPassword || newPassword.length < 6) return err('Password must be 6+ chars');
      const u = byEmail.get((email || '').toLowerCase());
      if (!u || u.paymentId !== paymentId) return err('No matching account', 404);
      if (!u.resetOtp || u.resetOtp !== otp) return err('Invalid OTP', 401);
      if ((u.resetOtpExpiry || 0) < Date.now()) return err('OTP expired', 401);
      u.passwordHash = await bcrypt.hash(newPassword, 10);
      delete u.resetOtp; delete u.resetOtpExpiry;
      await saveUser(u);
      await notify(u.id, 'Password reset', 'Your password was reset successfully.', 'security');
      return ok({ ok: true });
    }

    // ---------- UPDATE PROFILE ----------
    if (path === '/update-profile' && method === 'POST') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      const u = byId.get(me.id);
      if (!u) return err('Not found', 404);
      const { fullName, phone, avatarUrl, notificationPrefs } = body;
      if (fullName) u.fullName = fullName;
      if (phone) u.phone = phone;
      if (avatarUrl !== undefined) u.avatarUrl = avatarUrl;
      if (notificationPrefs) u.notificationPrefs = notificationPrefs;
      await saveUser(u);
      return ok({ ok: true, user: publicUserForUser(u) });
    }

    // ---------- NOTIFICATIONS READ ----------
    if (path === '/notifications/read' && method === 'POST') {
      const me = authUser(event);
      if (!me) return err('Unauthorized', 401);
      const { id } = body;
      const list = await getNotifs(me.id);
      if (id === 'all') list.forEach(n => n.read = true);
      else { const n = list.find(x => x.id === id); if (n) n.read = true; }
      await saveNotifs(me.id, list);
      return ok({ ok: true });
    }

    // =====================================================
    // ADMIN ROUTES
    // =====================================================
    const isAdmin = (me) => me && me.role === 'admin';

    if (path === '/admin/users' && method === 'GET') {
      const me = authUser(event);
      if (!isAdmin(me)) return err('Admin only', 403);
      const list = users
        .filter(u => u.role !== 'admin' && u.id !== 'admin')
        .sort((a, b) => b.createdAt - a.createdAt)
        .map(publicUser);
      return ok(list);
    }

    if (path === '/admin/user' && method === 'POST') {
      const me = authUser(event);
      if (!isAdmin(me)) return err('Admin only', 403);
      const { userId, paymentId } = body;
      const u = byId.get(userId) || (paymentId ? byPaymentId.get(paymentId.toUpperCase()) : null);
      if (!u) return err('User not found', 404);
      const transactions = await getTx(u.id);
      return ok({ user: publicUser(u), transactions });
    }

    if (path === '/admin/search' && method === 'POST') {
      const me = authUser(event);
      if (!isAdmin(me)) return err('Admin only', 403);
      const query = (body.q || '').toLowerCase();
      const results = users.filter(u => u.role !== 'admin' && (
        (u.fullName && u.fullName.toLowerCase().includes(query)) ||
        (u.email && u.email.toLowerCase().includes(query)) ||
        (u.paymentId && u.paymentId.toLowerCase().includes(query)) ||
        (u.accountNumber && u.accountNumber.includes(query))
      )).map(publicUser);
      return ok({ results });
    }

    if (path === '/admin/fund' && method === 'POST') {
      const me = authUser(event);
      if (!isAdmin(me)) return err('Admin only', 403);
      const { userId, amount, note } = body;
      const amt = parseFloat(amount);
      if (!(amt > 0)) return err('Invalid amount');
      const u = byId.get(userId);
      if (!u) return err('User not found', 404);
      u.balance = Number(u.balance || 0) + amt;
      await saveUser(u);
      const ref = refNum();
      await addTx(u.id, {
        id: rid('t_'), ref, type: 'credit', amount: amt,
        party: 'Paymentswiftbank Admin', note: note || 'Admin deposit',
        date: Date.now(), status: 'success'
      });
      await notify(u.id, 'Account funded', `Your account has been credited with $${amt.toFixed(2)}`, 'tx');
      await addAudit({ action: 'admin_fund', adminId: me.id, userId: u.id, amount: amt, ref, ts: Date.now() });
      return ok({ ok: true, newBalance: u.balance, ref });
    }

    if (path === '/admin/toggle' && method === 'POST') {
      const me = authUser(event);
      if (!isAdmin(me)) return err('Admin only', 403);
      const u = byId.get(body.userId);
      if (!u) return err('Not found', 404);
      u.status = u.status === 'active' ? 'frozen' : 'active';
      await saveUser(u);
      await notify(u.id, 'Account ' + (u.status === 'active' ? 'reactivated' : 'suspended'),
        'Your account status is now: ' + u.status, 'security');
      await addAudit({ action: 'toggle_status', adminId: me.id, userId: u.id, status: u.status, ts: Date.now() });
      return ok({ status: u.status });
    }

    /* NEW: Admin delete account */
    if (path === '/admin/delete-user' && method === 'POST') {
      const me = authUser(event);
      if (!isAdmin(me)) return err('Admin only', 403);
      const { userId } = body;
      if (!userId || userId === 'admin') return err('Invalid user');
      const u = byId.get(userId);
      if (!u) return err('User not found', 404);
      try { await usersStore.delete(userId); } catch (_) {}
      try { await txStore.delete('tx_' + userId); } catch (_) {}
      try { await notifStore.delete('n_' + userId); } catch (_) {}
      try { await sessionsStore.delete('u_' + userId); } catch (_) {}
      await addAudit({ action: 'delete_user', adminId: me.id, userId: u.id, email: u.email, ts: Date.now() });
      return ok({ ok: true });
    }

    if (path === '/admin/withdrawal-restrict' && method === 'POST') {
      const me = authUser(event);
      if (!isAdmin(me)) return err('Admin only', 403);
      const { userId, restricted } = body;
      const u = byId.get(userId);
      if (!u) return err('Not found', 404);
      u.withdrawalRestricted = !!restricted;
      await saveUser(u);
      // Intentionally no user-facing notification with lock hints.
      await addAudit({ action: 'withdrawal_restrict', adminId: me.id, userId: u.id, restricted: !!restricted, ts: Date.now() });
      return ok({ ok: true });
    }

    if (path === '/admin/withdrawal-action' && method === 'POST') {
      const me = authUser(event);
      if (!isAdmin(me)) return err('Admin only', 403);
      const { userId, txId, action } = body;
      const u = byId.get(userId);
      if (!u) return err('User not found', 404);
      const list = await getTx(u.id);
      const tx = list.find(t => t.id === txId);
      if (!tx || tx.type !== 'withdraw_pending') return err('Transaction not found', 404);
      if (action === 'approve') {
        if (Number(u.balance) < tx.amount) return err('User balance insufficient', 400);
        u.balance = Number(u.balance) - tx.amount;
        tx.type = 'withdraw'; tx.status = 'success';
        await saveUser(u);
        await notify(u.id, 'Withdrawal approved', `Your withdrawal of $${tx.amount.toFixed(2)} was approved.`, 'tx');
      } else if (action === 'reject') {
        tx.type = 'withdraw_rejected'; tx.status = 'failed';
        await notify(u.id, 'Withdrawal rejected', `Your withdrawal of $${tx.amount.toFixed(2)} was rejected.`, 'tx');
      } else return err('Invalid action');
      await saveTx(u.id, list);
      await addAudit({ action: 'withdrawal_' + action, adminId: me.id, userId: u.id, txId, ts: Date.now() });
      return ok({ ok: true });
    }

    if (path === '/admin/stats' && method === 'GET') {
      const me = authUser(event);
      if (!isAdmin(me)) return err('Admin only', 403);
      const realUsers = users.filter(u => u.role !== 'admin' && u.id !== 'admin');
      let totalTransferred = 0, totalCredits = 0, totalWithdrawals = 0;
      let pendingCount = 0, successCount = 0, failedCount = 0, totalTx = 0;
      const txLists = await Promise.all(realUsers.map(u => getTx(u.id)));
      for (const txs of txLists) {
        for (const t of txs) {
          totalTx++;
          if (t.type === 'sent') totalTransferred += Number(t.amount || 0);
          if (t.type === 'credit') totalCredits += Number(t.amount || 0);
          if (t.type === 'withdraw') totalWithdrawals += Number(t.amount || 0);
          if (t.status === 'pending') pendingCount++;
          if (t.status === 'success') successCount++;
          if (t.status === 'failed') failedCount++;
        }
      }
      return ok({
        totalUsers: realUsers.length,
        activeUsers: realUsers.filter(u => u.status === 'active').length,
        frozenUsers: realUsers.filter(u => u.status === 'frozen').length,
        totalBalance: realUsers.reduce((s, u) => s + Number(u.balance || 0), 0),
        totalTransferred, totalCredits, totalWithdrawals,
        totalTx, pendingCount, successCount, failedCount
      });
    }

    if (path === '/admin/transactions' && method === 'GET') {
      const me = authUser(event);
      if (!isAdmin(me)) return err('Admin only', 403);
      const realUsers = users.filter(u => u.role !== 'admin' && u.id !== 'admin');
      const txLists = await Promise.all(realUsers.map(u => getTx(u.id)));
      const all = [];
      realUsers.forEach((u, i) => {
        for (const t of txLists[i]) {
          all.push({ ...t, ownerId: u.id, ownerName: u.fullName, ownerPaymentId: u.paymentId });
        }
      });
      all.sort((a, b) => b.date - a.date);
      return ok(all.slice(0, 500));
    }

    if (path === '/admin/audit' && method === 'GET') {
      const me = authUser(event);
      if (!isAdmin(me)) return err('Admin only', 403);
      return ok(await getAudit());
    }

    if (path === '/admin/settings' && method === 'GET') {
      const me = authUser(event);
      if (!isAdmin(me)) return err('Admin only', 403);
      return ok(settings);
    }

    if (path === '/admin/settings' && method === 'POST') {
      const me = authUser(event);
      if (!isAdmin(me)) return err('Admin only', 403);
      const updated = { ...settings, ...body };
      if (Array.isArray(updated.supportChannels)) {
        updated.supportChannels = updated.supportChannels.map((c, idx) => ({
          id: c.id || ('ch_' + idx),
          name: c.name || 'Channel',
          type: c.type || 'link',
          value: c.value || '',
          enabled: !!c.enabled
        }));
      }
      await saveSettings(updated);
      await addAudit({ action: 'settings_update', adminId: me.id, ts: Date.now() });
      return ok({ ok: true, settings: updated });
    }

    if (path === '/admin/export' && method === 'GET') {
      const me = authUser(event);
      if (!isAdmin(me)) return err('Admin only', 403);
      const realUsers = users.filter(u => u.role !== 'admin' && u.id !== 'admin');
      const txLists = await Promise.all(realUsers.map(u => getTx(u.id)));
      const rows = [['Ref','Date','User','PaymentID','Type','Amount','Status','Party','Note']];
      realUsers.forEach((u, i) => {
        for (const t of txLists[i]) {
          rows.push([t.ref || t.id, new Date(t.date).toISOString(), u.fullName, u.paymentId || '', t.type, t.amount, t.status || '', t.party || '', t.note || '']);
        }
      });
      const csv = rows.map(r => r.map(c => '"' + String(c).replace(/"/g, '""') + '"').join(',')).join('\n');
      return {
        statusCode: 200,
        headers: { ...hdr, 'Content-Type': 'text/csv', 'Content-Disposition': 'attachment; filename="transactions.csv"' },
        body: csv
      };
    }

    return err('Not found: ' + path, 404);
  } catch (e) {
    console.error(e);
    return err('Server error: ' + (e && e.message ? e.message : String(e)), 500);
  }
};
