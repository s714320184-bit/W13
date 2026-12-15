const bcrypt = require('bcryptjs');
const {
  getSql,
  ensureTables,
  signToken,
  verifyToken,
  getCookieToken,
  setSessionCookie,
  clearSessionCookie,
} = require('./_db');

module.exports = async function handler(req, res) {
  try {
    const sql = getSql();
    await ensureTables(sql);

    if (req.method === 'GET') {
      const token = getCookieToken(req);
      const user = verifyToken(token);
      if (!user) {
        return res.status(200).json({ user: null });
      }
      return res.status(200).json({ user: { id: user.id, email: user.email } });
    }

    if (req.method !== 'POST') {
      return res.status(405).json({ error: '不支援的請求方式' });
    }

    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const { action, email, password } = body;

    if (action === 'logout') {
      clearSessionCookie(res);
      return res.status(200).json({ ok: true });
    }

    const cleanEmail = String(email || '').trim().toLowerCase();
    const cleanPassword = String(password || '');

    if (!cleanEmail || !cleanPassword) {
      return res.status(400).json({ error: '請輸入 Email 與密碼' });
    }

    if (action === 'register') {
      if (cleanPassword.length < 6) {
        return res.status(400).json({ error: '密碼長度至少需要 6 個字元' });
      }
      const existing = await sql`SELECT id FROM users WHERE email = ${cleanEmail}`;
      if (existing.length > 0) {
        return res.status(409).json({ error: '此 Email 已經註冊過了' });
      }
      const passwordHash = await bcrypt.hash(cleanPassword, 10);
      const inserted = await sql`
        INSERT INTO users (email, password_hash)
        VALUES (${cleanEmail}, ${passwordHash})
        RETURNING id, email
      `;
      const user = inserted[0];
      const token = signToken({ id: user.id, email: user.email, exp: Date.now() + 7 * 24 * 60 * 60 * 1000 });
      setSessionCookie(res, token);
      return res.status(201).json({ user });
    }

    if (action === 'login') {
      const rows = await sql`SELECT id, email, password_hash FROM users WHERE email = ${cleanEmail}`;
      if (rows.length === 0) {
        return res.status(401).json({ error: 'Email 或密碼錯誤' });
      }
      const user = rows[0];
      const ok = await bcrypt.compare(cleanPassword, user.password_hash);
      if (!ok) {
        return res.status(401).json({ error: 'Email 或密碼錯誤' });
      }
      const token = signToken({ id: user.id, email: user.email, exp: Date.now() + 7 * 24 * 60 * 60 * 1000 });
      setSessionCookie(res, token);
      return res.status(200).json({ user: { id: user.id, email: user.email } });
    }

    return res.status(400).json({ error: '無效的操作' });
  } catch (err) {
    console.error('Auth error:', err);
    return res.status(500).json({ error: '伺服器發生錯誤，請稍後再試', detail: err.message });
  }
};
