/* وارکر آدوان:
   - fetch: سرو فایل‌های استاتیک (public) + APIهای خودمان (آمار، کپچای اثبات‌کار، تماس، خبرنامه)
   - email: دریافت ایمیل‌های support@adwan.ir و ثبت در support_inbox
*/
import PostalMime from 'postal-mime';

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-headers': 'content-type,authorization,apikey',
  'access-control-allow-methods': 'POST,GET,OPTIONS'
};
const j = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json', ...CORS } });

async function sbRest(env, path, opts = {}, key = null) {
  return fetch(env.SB_URL + path, {
    ...opts,
    headers: {
      'apikey': key || env.SB_KEY,
      'authorization': 'Bearer ' + (key || env.SB_KEY),
      'content-type': 'application/json',
      ...(opts.headers || {})
    }
  });
}
async function sha256hex(s) {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
}
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/* ادمین بودن کاربر: با JWT خودش از REST می‌پرسیم؛ RLS فقط سطر خودش را برمی‌گرداند */
async function isAdminUser(req, env) {
  const auth = req.headers.get('authorization') || '';
  if (!auth.startsWith('Bearer ') || auth.length < 30) return false;
  try {
    const r = await sbRest(env, '/rest/v1/profiles?select=id,role', {}, auth.slice(7));
    if (!r.ok) return false;
    const rows = await r.json();
    return Array.isArray(rows) && rows[0] && rows[0].role === 'admin';
  } catch (e) { return false; }
}

/* ---------- کپچای ایرانی: اثبات کار (PoW) — پیداکردن suffixای که sha256 با صفرهای hex شروع شود ---------- */
const POW_DIFF = 4; // ۴ صفر hex ≈ ۱۶ بیت؛ میانگین ~۶۵هزار هش ≈ زیر ۲ ثانیه در موبایل
async function powIssue(req, env) {
  const ip = req.headers.get('cf-connecting-ip') || '';
  const nonce = crypto.randomUUID().replace(/-/g, '') + Date.now().toString(36);
  await sbRest(env, '/rest/v1/pow_challenges', {
    method: 'POST',
    headers: { 'prefer': 'resolution=merge-duplicates' },
    body: JSON.stringify([{ nonce, ip, difficulty: POW_DIFF, used: false }])
  });
  if (Math.random() < 0.06) { // خانه‌تکانی: ~۶٪ صداهای هر درخواست، چالش‌های قدیمی را پاک می‌کنند
    try { await sbRest(env, '/rest/v1/pow_challenges?created_at=lt.' + new Date(Date.now() - 864e5).toISOString(), { method: 'DELETE' }); } catch (e) {}
  }
  return j({ ok: true, nonce, difficulty: POW_DIFF });
}
async function powVerify(env, pow) {
  if (!pow || !pow.nonce || typeof pow.suffix !== 'string' || pow.suffix.length > 64) return 'چالش کپچا نامعتبر است';
  const q = await sbRest(env, `/rest/v1/pow_challenges?nonce=eq.${encodeURIComponent(pow.nonce)}&used=eq.false&select=nonce,difficulty,created_at`);
  if (!q.ok) return 'بررسی کپچا ناموفق بود';
  const rows = await q.json();
  const row = Array.isArray(rows) && rows[0];
  if (!row) return 'چالش کپچا مصرف یا منقضی شده؛ صفحه را تازه کنید و دوباره بفرستید';
  if (Date.now() - Date.parse(row.created_at) > 15 * 60e3) return 'چالش کپچا منقضی شده؛ دوباره تلاش کنید';
  const h = await sha256hex(row.nonce + ':' + pow.suffix);
  if (!h.startsWith('0'.repeat(row.difficulty))) return 'اثبات کار نامعتبر است';
  await sbRest(env, `/rest/v1/pow_challenges?nonce=eq.${encodeURIComponent(row.nonce)}`, { method: 'PATCH', body: JSON.stringify({ used: true }) });
  return null;
}

/* ---------- آمار بازدید: غنی‌سازی با داده‌های جغرافیایی کلادفلر ---------- */
async function track(req, env) {
  try {
    const b = await req.json().catch(() => ({}));
    const cf = req.cf || {};
    let uid = null;
    const auth = req.headers.get('authorization') || '';
    if (auth.startsWith('Bearer ') && auth.length > 30) {
      try {
        const u = await fetch(env.SB_URL + '/auth/v1/user', { headers: { 'apikey': env.SB_KEY, 'authorization': auth } });
        if (u.ok) { const ud = await u.json(); if (ud && ud.id && UUID_RE.test(ud.id)) uid = ud.id; }
      } catch (e) {}
    }
    const row = [{
      path: String(b.path || '/').slice(0, 160),
      ref: String(b.ref || '').slice(0, 200),
      country: String(cf.country || '').slice(0, 8),
      city: String(cf.city || '').slice(0, 80),
      ip: String(req.headers.get('cf-connecting-ip') || '').slice(0, 60),
      ua: String(req.headers.get('user-agent') || '').slice(0, 200),
      uid
    }];
    await sbRest(env, '/rest/v1/visits', { method: 'POST', body: JSON.stringify(row) });
    return j({ ok: true });
  } catch (e) { return j({ ok: true }); }
}

/* ---------- تماس/خبرنامه با گیت کپچا: بعد از اثبات کار به تابع edge خود سوپابیس واگذار می‌شود ---------- */
async function contactProxy(req, env) {
  const b = await req.json().catch(() => null);
  if (!b || !b.type) return j({ error: 'bad_request' }, 400);
  const err = await powVerify(env, b.pow);
  if (err) return j({ error: 'captcha_failed', detail: err }, 403);
  const { pow, ...payload } = b;
  const r = await fetch(env.SB_URL + '/functions/v1/contact', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'apikey': env.SB_KEY, 'authorization': 'Bearer ' + env.SB_KEY },
    body: JSON.stringify(payload)
  });
  let body = null; try { body = await r.json(); } catch (e) {}
  return j(body || { ok: r.ok }, r.status);
}

/* ---------- ارسال خبرنامه از پنل (فقط ادمین) ---------- */
async function newsletterSend(req, env) {
  if (!(await isAdminUser(req, env))) return j({ error: 'forbidden', detail: 'فقط مدیر مجاز است' }, 403);
  const b = await req.json().catch(() => null);
  if (!b || !b.subject || !b.body) return j({ error: 'bad_request', detail: 'موضوع و متن لازم است' }, 400);
  const subject = String(b.subject).slice(0, 120);
  const body = String(b.body).slice(0, 8000);
  const subs = await (await sbRest(env, '/rest/v1/newsletter?select=email&order=created_at.desc')).json();
  const emails = (Array.isArray(subs) ? subs : []).map(s => s.email).filter(Boolean);
  const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const html = `<div dir="rtl" style="font-family:Tahoma,'Segoe UI',sans-serif;line-height:2;color:#1c2333;max-width:560px;margin:0 auto">
    <h2 style="color:#2b6cff">${esc(subject)}</h2><div>${body.split(/\n+/).filter(Boolean).map(p => `<p style="margin:.4em 0">${esc(p)}</p>`).join('')}</div>
    <hr style="border:none;border-top:1px solid #e6e9f2;margin:16px 0"><p style="font-size:12px;color:#8a91a5">این ایمیل از پنل مدیریت آدوان (adwan.ir) ارسال شده است.</p></div>`;
  const key = env.RESEND_API_KEY;
  let sent = 0, failed = 0, status = 'queued', detail = '';
  if (key) {
    status = 'sent';
    for (const to of emails.slice(0, 90)) {
      try {
        const rr = await fetch('https://api.resend.com/emails', {
          method: 'POST',
          headers: { 'authorization': 'Bearer ' + key, 'content-type': 'application/json' },
          body: JSON.stringify({ from: 'آدوان <support@adwan.ir>', to: [to], subject, html })
        });
        if (rr.ok) sent++; else failed++;
      } catch (e) { failed++; }
    }
  } else {
    detail = 'کلید RESEND_API_KEY هنوز ست نشده است؛ خبر در آرشیو ذخیره شد. برای ارسال واقعی، کلید رایگان resend.com را بسازید و wrangler secret put RESEND_API_KEY بزنید.';
  }
  await sbRest(env, '/rest/v1/newsletter_posts', {
    method: 'POST',
    body: JSON.stringify([{ subject, body, recipients: emails.length, status }])
  });
  return j({ ok: true, subscribers: emails.length, sent, failed, status, detail });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    if (url.pathname === '/api/track' && request.method === 'POST') return track(request, env);
    if (url.pathname === '/api/pow/challenge') return powIssue(request, env);
    if (url.pathname === '/api/contact' && request.method === 'POST') return contactProxy(request, env);
    if (url.pathname === '/api/newsletter/send' && request.method === 'POST') return newsletterSend(request, env);
    return env.ASSETS.fetch(request);
  },

  async email(message, env, ctx) {
    try {
      const raw = await new Response(message.raw).arrayBuffer();
      const m = await PostalMime.parse(raw);
      const fromAddr = (m.from && m.from.address) || message.from || '';
      const row = [{
        from_email: String(fromAddr).slice(0, 200),
        from_name: String((m.from && m.from.name) || '').slice(0, 200),
        subject: String(m.subject || '(بدون موضوع)').slice(0, 300),
        body: String(m.text || (m.html ? m.html.replace(/<[^>]+>/g, ' ') : '')).slice(0, 20000),
        read: false
      }];
      ctx.waitUntil((async () => {
        const res = await fetch(env.SB_URL + '/rest/v1/support_inbox', {
          method: 'POST',
          headers: {
            'apikey': env.SB_KEY,
            'authorization': 'Bearer ' + env.SB_KEY,
            'content-type': 'application/json',
            'prefer': 'return=minimal'
          },
          body: JSON.stringify(row)
        });
        if (!res.ok) console.error('support_inbox insert failed:', res.status, (await res.text()).slice(0, 300));
      })());
    } catch (e) {
      console.error('email handler error:', e && e.message);
    }
  }
};
