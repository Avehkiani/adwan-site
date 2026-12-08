/* وارکر آدوان:
   - fetch: سرو فایل‌های استاتیک + APIها (آمار، کپچای PoW، تماس، خبرنامه، دستیار هوشمند LLM)
   - سئو: تزریق متا/JSON-LD از محتوای دیتابیس در صفحهٔ اصلی + sitemap.xml پویا
   - دیتابیس دوم (DB2_URL/DB2_KEY): آینهٔ داده‌های ثانویه (بازدید/پیام/ایمیل/خبرنامه)
   - email: دریافت ایمیل‌های support@adwan.ir و ثبت در support_inbox
*/
import PostalMime from 'postal-mime';

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-headers': 'content-type,authorization,apikey',
  'access-control-allow-methods': 'POST,GET,OPTIONS'
};
const j = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json', ...CORS } });

/* هدرهای امنیتی + CORS مبتنی بر لیست مجاز: به همهٔ پاسخ‌های fetch اضافه می‌شود.
   مبدأهای ناشناس هدر allow-origin نمی‌گیرند (درخواست هم‌مبدأ اصلاً به CORS نیاز ندارد). */
const SEC_HEADERS = {
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'SAMEORIGIN',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()'
};
const ORIGIN_OK = new Set([
  'https://adwan.ir', 'https://www.adwan.ir',
  'https://adwan-site.avehkiani.workers.dev',
  'https://sanja.adwan.ir', 'https://sanja-mhndev.kdns.fr',
  'http://localhost:8082', 'http://127.0.0.1:8082'
]);
function secure(req, res) {
  const h = new Headers(res.headers);
  for (const [k, v] of Object.entries(SEC_HEADERS)) h.set(k, v);
  const o = (req.headers.get('origin') || '').replace(/\/$/, '');
  if (ORIGIN_OK.has(o)) h.set('access-control-allow-origin', o);
  else h.delete('access-control-allow-origin');
  /* صفحات HTML در لبهٔ کلادفلر کش نشوند — وگرنه بعد از هر دیپلوی نسخهٔ قدیمی تا ساعاتی سرو می‌شود */
  const ct = h.get('content-type') || '';
  if (ct.includes('text/html')) h.set('cdn-cache-control', 'no-store');
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}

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

/* ---------- دیتابیس دوم (آینهٔ داده‌های ثانویه) — فقط اگر DB2_URL/DB2_KEY ست شده باشد ---------- */
function db2(env, path, opts = {}) {
  if (!env.DB2_URL || !env.DB2_KEY) return Promise.resolve(null);
  return fetch(env.DB2_URL + path, {
    ...opts,
    headers: { 'apikey': env.DB2_KEY, 'authorization': 'Bearer ' + env.DB2_KEY, 'content-type': 'application/json', ...(opts.headers || {}) }
  }).catch(() => null);
}

/* ---------- کپچای ایرانی: اثبات کار (PoW) ---------- */
const POW_DIFF = 4;
async function powIssue(req, env) {
  const ip = req.headers.get('cf-connecting-ip') || '';
  if (!rateOK(ip, 30)) return j({ error: 'rate_limited', detail: 'درخواست‌های زیاد؛ کمی بعد تلاش کنید.' }, 429);
  const nonce = crypto.randomUUID().replace(/-/g, '') + Date.now().toString(36);
  await sbRest(env, '/rest/v1/pow_challenges', {
    method: 'POST',
    headers: { 'prefer': 'resolution=merge-duplicates' },
    body: JSON.stringify([{ nonce, ip, difficulty: POW_DIFF, used: false }])
  });
  if (Math.random() < 0.06) {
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

/* ---------- آمار بازدید + آینهٔ دیتابیس دوم ---------- */
async function track(req, env, ctx) {
  try {
    /* سقف نرخ برای جلوگیری از پر شدن جدول آمار با درخواست جعلی (پاسخ عمداً ok ساکت است) */
    if (!rateOK(req.headers.get('cf-connecting-ip') || '', 240)) return j({ ok: true });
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
    const row = {
      path: String(b.path || '/').slice(0, 160),
      ref: String(b.ref || '').slice(0, 200),
      country: String(cf.country || '').slice(0, 8),
      city: String(cf.city || '').slice(0, 80),
      ip: String(req.headers.get('cf-connecting-ip') || '').slice(0, 60),
      ua: String(req.headers.get('user-agent') || '').slice(0, 200),
      uid
    };
    const p1 = sbRest(env, '/rest/v1/visits', { method: 'POST', body: JSON.stringify([row]) }).catch(() => {});
    const p2 = db2(env, '/rest/v1/visits', { method: 'POST', body: JSON.stringify([row]) });
    if (ctx) { ctx.waitUntil(p1); ctx.waitUntil(p2); } else { await p1; await p2; }
    return j({ ok: true });
  } catch (e) { return j({ ok: true }); }
}

/* ---------- تماس/خبرنامه با گیت کپچا + آینهٔ دیتابیس دوم ---------- */
async function contactProxy(req, env, ctx) {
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
  if (r.ok) {
    const mirror = payload.type === 'newsletter'
      ? { email: String(payload.email || '').slice(0, 200) }
      : { name: String(payload.name || '').slice(0, 120), contact: String(payload.contact || '').slice(0, 200), subject: String(payload.subject || '').slice(0, 200), message: String(payload.message || '').slice(0, 5000) };
    const p = db2(env, '/rest/v1/' + (payload.type === 'newsletter' ? 'newsletter' : 'messages'), { method: 'POST', body: JSON.stringify([mirror]) });
    if (ctx) ctx.waitUntil(p); else await p;
  }
  return j(body || { ok: r.ok }, r.status);
}

/* ---------- ارسال خبرنامه از پنل (فقط ادمین) + آینه ---------- */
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
    detail = sent + ' ارسال موفق' + (failed ? '، ' + failed + ' ناموفق' : '');
  } else {
    detail = 'کلید RESEND_API_KEY ست نشده است؛ خبر در آرشیو ذخیره شد.';
  }
  const post = { subject, body, recipients: emails.length, status };
  const p1 = sbRest(env, '/rest/v1/newsletter_posts', { method: 'POST', body: JSON.stringify([post]) }).catch(() => {});
  const p2 = db2(env, '/rest/v1/newsletter_posts', { method: 'POST', body: JSON.stringify([post]) });
  await p1; await p2;
  return j({ ok: true, subscribers: emails.length, sent, failed, status, detail });
}

/* ---------- دستیار هوشمند واقعی (LLM) — فقط دربارهٔ آدوان ---------- */
const chatRate = new Map(); // سقف نرخ بر حسب IP (بهترین تلاش در هر isolate)
function rateOK(ip, cap = 12, win = 5 * 60e3) {
  const now = Date.now();
  const arr = (chatRate.get(ip) || []).filter(t => now - t < win);
  if (arr.length >= cap) { chatRate.set(ip, arr); return false; }
  arr.push(now); chatRate.set(ip, arr);
  if (chatRate.size > 5000) chatRate.clear();
  return true;
}
async function fetchSiteContent(env) {
  try {
    const r = await sbRest(env, '/rest/v1/site_content?select=data&id=eq.main');
    if (!r.ok) return null;
    const rows = await r.json();
    return (Array.isArray(rows) && rows[0] && rows[0].data) || null;
  } catch (e) { return null; }
}
const trunc = (s, n) => String(s || '').slice(0, n);
async function apiChat(req, env) {
  const ip = req.headers.get('cf-connecting-ip') || 'x';
  if (!rateOK(ip)) return j({ error: 'rate_limited', detail: 'پیام‌های شما زیاد بوده؛ چند دقیقه بعد تلاش کنید.' }, 429);
  const b = await req.json().catch(() => null);
  if (!b || !b.message) return j({ error: 'bad_request' }, 400);
  const c = await fetchSiteContent(env);
  const products = ((c && c.products) || []).filter(p => p.enabled !== false).slice(0, 10)
    .map(p => ({ name: p.name, cat: p.cat, tagline: p.tagline, desc: trunc(p.desc, 220), features: (p.features || []).slice(0, 6), price: p.price, tags: (p.tags || []).slice(0, 4) }));
  const faqs = ((c && c.faq) || []).filter(f => f.enabled !== false).slice(0, 12).map(f => ({ q: trunc(f.q, 120), a: trunc(f.a, 300) }));
  const contact = (c && c.contact) || {};
  const brand = (c && c.brand) || {};
  const sys = `تو «دستیار آدوان» هستی؛ همکار بخش فروش و پشتیبانی سایت ${brand.name || 'آدوان'} (adwan.ir).
فقط دربارهٔ اطلاعات همین سایت پاسخ بده: محصولات، قیمت‌ها، ویژگی‌ها، تست رایگان/دمو، راه‌های تماس، مقالات بلاگ و سوالات متداول.

دادهٔ به‌روز سایت (فقط از این‌ها استفاده کن؛ چیزی از خودت جعل نکن):
[برند] ${trunc(JSON.stringify({ name: brand.name, tagline: brand.tagline }), 200)}
[تماس] ${trunc(JSON.stringify(contact), 400)}
[محصولات] ${trunc(JSON.stringify(products), 3600)}
[سوالات متداول] ${trunc(JSON.stringify(faqs), 2400)}

قواعد پاسخ:
- فارسی، حرفه‌ای و گرم؛ حداکثر ۵-۶ خط.
- کاربر را بر اساس نیازش به «درست‌ترین محصول از فهرست بالا» راهنمایی کن: اول نیاز را تشخیص بده، بعد بهترین تطبیق را با ذکر دلیل معرفی کن؛ فقط محصولی را پیشنهاد بده که در فهرست هست.
- اگر سؤال خارج از حوزهٔ آدوان بود، مودبانه بگو فقط دربارهٔ آدوان و محصولاتش می‌توانی کمک کنی و یکی از موضوعات بالا را پیشنهاد بده.
- اگر یکی از محصولات بالا مرتبط بود، در پایان خط جدید بنویس: [پیشنهاد: نام دقیق محصول]`;
  const msgs = [{ role: 'system', content: sys }];
  for (const m of (Array.isArray(b.history) ? b.history.slice(-8) : [])) {
    if (m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string') msgs.push({ role: m.role, content: trunc(m.content, 1200) });
  }
  msgs.push({ role: 'user', content: trunc(String(b.message), 1200) });
  /* اولویت: binding هوش مصنوعی خود Workers (بدون نیاز به کلید) → کلید سازگار OpenAI → خطا */
  let aiErr = '';
  if (env.AI) {
    try {
      const aiModel = env.AI_MODEL || '@cf/meta/llama-3.3-70b-instruct-fp8-fast';
      const aiOut = await env.AI.run(aiModel, { messages: msgs, max_tokens: 700, temperature: 0.4 });
      const aiReply = aiOut && (aiOut.response || (Array.isArray(aiOut) && aiOut.map(x => (x && x.response) || '').join('')));
      if (aiReply) return j({ reply: String(aiReply).slice(0, 2500), llm: true, via: 'workers-ai' });
      aiErr = 'پاسخ خالی از مدل';
    } catch (e) { aiErr = String((e && e.message) || e); }
  }
  const key = env.LLM_API_KEY;
  if (!key) return j({ error: 'no_key', detail: 'Workers AI هم پاسخ نداد' + (aiErr ? ': ' + aiErr : '') }, 503);
  const base = (env.LLM_BASE || 'https://open.bigmodel.cn/api/paas/v4').replace(/\/$/, '');
  const model = env.LLM_MODEL || 'glm-4-flash';
  const rr = await fetch(base + '/chat/completions', {
    method: 'POST',
    headers: { 'authorization': 'Bearer ' + key, 'content-type': 'application/json' },
    body: JSON.stringify({ model, messages: msgs, temperature: 0.4, max_tokens: 700 })
  });
  if (!rr.ok) return j({ error: 'llm_error', detail: 'پاسخ از سرویس هوش مصنوعی نیامد (' + rr.status + ')' }, 502);
  const out = await rr.json().catch(() => null);
  const reply = out && out.choices && out.choices[0] && out.choices[0].message && out.choices[0].message.content;
  if (!reply) return j({ error: 'llm_empty' }, 502);
  return j({ reply: String(reply).slice(0, 2500), llm: true });
}

/* ---------- نشست‌های فعال: هر پلتفرم (موبایل/دسکتاپ) فقط یک نشست ----------
   جدول user_sessions با SQL (اسکریپت در پنل) ساخته می‌شود؛ این نقطه با JWT کاربر
   هنگام heartbeat صدا زده می‌شود و اگر نشستِ جدیدتری همان پلتفرم فعال باشد،
   کلاینت قدیمی را «جایگزین‌شده» علامت می‌دهد تا خودش خارج شود. */
function platformFromUA(ua) {
  ua = (ua || '').toLowerCase();
  if (/ipad|tablet/.test(ua)) return 'tablet';
  if (/iphone|ipod|android.*mobile|mobile|phone/.test(ua)) return 'mobile';
  return 'desktop';
}
async function sessionHeartbeat(req, env) {
  const auth = req.headers.get('authorization') || '';
  if (!auth.startsWith('Bearer ')) return j({ error: 'unauthorized' }, 401);
  let payload = null;
  try { payload = JSON.parse(atob(auth.slice(7).split('.')[1].replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(auth.slice(7).split('.')[1].length / 4) * 4, '='))); } catch (e) {}
  const ur = await fetch(env.SB_URL + '/auth/v1/user', { headers: { 'apikey': env.SB_KEY, 'authorization': auth } });
  if (!ur.ok) return j({ error: 'unauthorized' }, 401);
  const user = await ur.json().catch(() => null);
  if (!user || !user.id) return j({ error: 'unauthorized' }, 401);
  const sid = (payload && payload.session_id) || ('legacy:' + user.id + ':' + platformFromUA(req.headers.get('user-agent')));
  const platform = platformFromUA(req.headers.get('user-agent'));
  const device = trunc((req.headers.get('user-agent') || '').replace(/\s+/g, ' '), 110);
  const now = new Date().toISOString();
  /* اگر ردیف نشست موجود است فقط last_seen به‌روز شود (created_at ثابت بماند) */
  const ex = await sbRest(env, '/rest/v1/user_sessions?session_id=eq.' + encodeURIComponent(sid) + '&select=session_id,created_at,killed');
  const exRows = ex.ok ? await ex.json().catch(() => []) : [];
  let ok;
  if (ex.ok && exRows.length) {
    /* نشست پایان‌داده‌شده از حساب کاربر نباید دوباره زنده شود */
    if (exRows[0].killed) return j({ ok: true, superseded: false, killed: true, platform });
    /* PATCH همیشه با فیلتر user_id — ردیف کاربر دیگر نباید لمس شود */
    ok = await sbRest(env, '/rest/v1/user_sessions?session_id=eq.' + encodeURIComponent(sid) + '&user_id=eq.' + encodeURIComponent(user.id), { method: 'PATCH', body: JSON.stringify({ last_seen: now }) });
  } else {
    ok = await sbRest(env, '/rest/v1/user_sessions', { method: 'POST', headers: { prefer: 'return=minimal' }, body: JSON.stringify({ session_id: sid, user_id: user.id, email: user.email || '', platform, device, created_at: now, last_seen: now }) });
  }
  if (!ok.ok) {
    const t = await ok.text().catch(() => '');
    if (/PGRST205|42P01|does not exist/i.test(t)) return j({ ok: false, needSql: true, detail: 'جدول user_sessions ساخته نشده است — اسکریپت SQL در تب تنظیمات پنل موجود است.' });
    return j({ ok: false, detail: t.slice(0, 160) });
  }
  /* newest created_at همان پلتفرم برنده است؛ اگر نشست فعالِ جدیدتری هست، این نشست بیرون می‌رود */
  const all = await sbRest(env, '/rest/v1/user_sessions?user_id=eq.' + user.id + '&platform=eq.' + platform + '&killed=eq.false&order=created_at.desc&limit=10&select=session_id,created_at,last_seen');
  const rows = all.ok ? await all.json().catch(() => []) : [];
  const newest = rows[0];
  const superseded = !!(newest && newest.session_id !== sid && newest.last_seen && Date.parse(newest.last_seen) > Date.now() - 90e3);
  return j({ ok: true, superseded, platform });
}
/* نشست‌های خود کاربر برای نمایش در پنجرهٔ شخصی‌سازی */
async function mySessions(req, env) {
  const auth = req.headers.get('authorization') || '';
  if (!auth.startsWith('Bearer ')) return j({ error: 'unauthorized' }, 401);
  const ur = await fetch(env.SB_URL + '/auth/v1/user', { headers: { 'apikey': env.SB_KEY, 'authorization': auth } });
  if (!ur.ok) return j({ error: 'unauthorized' }, 401);
  const user = await ur.json().catch(() => null);
  if (!user || !user.id) return j({ error: 'unauthorized' }, 401);
  const r = await sbRest(env, '/rest/v1/user_sessions?user_id=eq.' + user.id + '&killed=eq.false&order=last_seen.desc&limit=30&select=session_id,platform,device,created_at,last_seen');
  if (!r.ok) {
    const t = await r.text().catch(() => '');
    if (/PGRST205|42P01|does not exist/i.test(t)) return j({ needSql: true, sessions: [] });
    return j({ error: 'upstream', sessions: [] });
  }
  return j({ sessions: await r.json().catch(() => []) });
}
/* پایان دادن به یک نشست از سمت خود کاربر: فلگ killed=true → heartbeat همان دستگاه بیرون می‌آید */
async function mySessionKill(req, env) {
  const auth = req.headers.get('authorization') || '';
  if (!auth.startsWith('Bearer ')) return j({ error: 'unauthorized' }, 401);
  const ur = await fetch(env.SB_URL + '/auth/v1/user', { headers: { 'apikey': env.SB_KEY, 'authorization': auth } });
  if (!ur.ok) return j({ error: 'unauthorized' }, 401);
  const user = await ur.json().catch(() => null);
  if (!user || !user.id) return j({ error: 'unauthorized' }, 401);
  const b = await req.json().catch(() => null);
  if (!b || !b.session_id) return j({ error: 'bad_request' }, 400);
  const r = await sbRest(env, '/rest/v1/user_sessions?session_id=eq.' + encodeURIComponent(b.session_id) + '&user_id=eq.' + user.id, { method: 'PATCH', body: JSON.stringify({ killed: true }) });
  if (!r.ok) return j({ ok: false, detail: 'پایان نشست ناموفق بود' }, 502);
  return j({ ok: true });
}
/* فهرست نشست‌ها برای مدیر: دستگاه، پلتفرم، آخرین حضور */
async function apiSessions(req, env) {
  if (!(await isAdminUser(req, env))) return j({ error: 'forbidden' }, 403);
  const u = new URL(req.url);
  const email = u.searchParams.get('email');
  let path = '/rest/v1/user_sessions?order=last_seen.desc&limit=300&select=session_id,user_id,email,platform,device,created_at,last_seen';
  if (email) path += '&email=ilike.' + encodeURIComponent(email);
  const r = await sbRest(env, path);
  if (!r.ok) {
    const t = await r.text().catch(() => '');
    if (/PGRST205|42P01|does not exist/i.test(t)) return j({ needSql: true, sessions: [] });
    return j({ error: 'upstream', detail: t.slice(0, 160), sessions: [] });
  }
  return j({ sessions: await r.json().catch(() => []) });
}
/* نقطهٔ تأیید مستقل کپچای PoW (برای ورود/ثبت‌نام پنل) */
async function powVerifyEndpoint(req, env) {
  const b = await req.json().catch(() => null);
  const err = await powVerify(env, b && b.pow);
  return j({ ok: !err, error: err || '' });
}

/* ---------- سئو: خواندن متا از محتوا + تزریق در HTML + JSON-LD + sitemap پویا ---------- */
function seoData(c) {
  const brand = (c && c.brand) || {}, hero = (c && c.hero) || {}, seo = (c && c.seo) || {};
  const site = 'https://adwan.ir';
  const title = seo.title || `${brand.name || 'آدوان'} | ${brand.tagline || 'مسیر شما به سوی آیندهٔ دیجیتال'}`;
  let desc = seo.description || hero.lead || '';
  if (!desc && c && c.products && c.products.length) desc = c.products.slice(0, 3).map(p => p.tagline).join('؛ ');
  desc = trunc(desc.replace(/\s+/g, ' ').trim(), 165);
  const keywords = seo.keywords || '';
  return { site, title, desc, keywords, brand, hero, c: c || {} };
}
function jsonLd(s) {
  const prods = (s.c.products || []).filter(p => p.enabled !== false);
  const faqs = (s.c.faq || []).filter(f => f.enabled !== false).slice(0, 14);
  const ct = s.c.contact || {};
  const graph = [
    {
      '@type': 'Organization', '@id': s.site + '/#org', name: s.brand.name || 'آدوان', alternateName: 'Advan',
      url: s.site, logo: s.site + '/og.jpg',
      email: ct.email || 'support@adwan.ir', telephone: ct.phone || '+982191008800',
      address: { '@type': 'PostalAddress', addressCountry: 'IR', addressLocality: 'تهران', streetAddress: ct.address || 'خیابان ولیعصر، برج فناوری آدوان، طبقهٔ ۹' },
      description: trunc(s.desc, 160)
    },
    { '@type': 'WebSite', '@id': s.site + '/#site', url: s.site, name: s.brand.name || 'آدوان', inLanguage: 'fa-IR', publisher: { '@id': s.site + '/#org' } },
    { '@type': 'ItemList', '@id': s.site + '/#products', name: 'محصولات آدوان', itemListElement: prods.slice(0, 12).map((p, i) => ({ '@type': 'ListItem', position: i + 1, item: { '@type': 'Product', name: p.name, description: trunc(p.desc || p.tagline || '', 200), url: s.site + '/#products' } })) }
  ];
  if (faqs.length) graph.push({ '@type': 'FAQPage', '@id': s.site + '/#faq', mainEntity: faqs.map(f => ({ '@type': 'Question', name: trunc(f.q, 140), acceptedAnswer: { '@type': 'Answer', text: trunc(f.a, 500) } })) });
  return { '@context': 'https://schema.org', '@graph': graph };
}
/* ---------- مسدودسازی در سطح سامانه‌ها: استعلام وضعیت برای محصولات ----------
   محصولات با دیتابیس خودشان کار می‌کنند؛ برای اعمال مسدودی، بک‌اند هر محصول
   هنگام ورود/نشست این نقطه را صدا می‌زند:
     GET /api/access?email=user@x.com[&product=product-id]
   یا با هدر Authorization: Bearer <JWT کاربر> (بدون ایمیل، خودش حل می‌شود)
   پاسخ: {allowed, until, reason, message, products[]} */
async function apiAccess(req, env) {
  const u = new URL(req.url);
  let email = (u.searchParams.get('email') || '').trim().toLowerCase();
  const product = u.searchParams.get('product') || '';
  if (!email) {
    const auth = req.headers.get('authorization') || '';
    if (auth.startsWith('Bearer ') && auth.length > 30) {
      try {
        const r = await fetch(env.SB_URL + '/auth/v1/user', { headers: { 'apikey': env.SB_KEY, 'authorization': auth } });
        if (r.ok) { const ud = await r.json(); email = String(ud.email || '').toLowerCase(); }
      } catch (e) {}
    }
  }
  if (!email || !email.includes('@')) return j({ error: 'bad_request', detail: 'email یا JWT لازم است' }, 400);
  const q = await sbRest(env, '/rest/v1/profiles?email=ilike.' + encodeURIComponent(email) + '&select=email,blocked_until,blocked_reason,blocked_message,blocked_products');
  if (!q.ok) return j({ error: 'upstream', detail: 'خواندن پروفایل ناموفق بود' }, 502);
  const rows = await q.json().catch(() => []);
  const row = Array.isArray(rows) && rows[0];
  if (!row) return j({ allowed: true, email, note: 'پروفایلی با این ایمیل نیست' });
  const until = row.blocked_until ? Date.parse(row.blocked_until) : 0;
  const active = until && until > Date.now();
  const prods = Array.isArray(row.blocked_products) ? row.blocked_products : [];
  const info = { until: active ? row.blocked_until : null, reason: row.blocked_reason || '', message: row.blocked_message || '', products: active ? prods : [] };
  if (active && prods.length && product) {
    return j({ allowed: !prods.includes(product), product, email, ...info });
  }
  return j({ allowed: !active, email, ...info });
}
/* وب‌هوک مسدودی: پنل با JWT مدیر صدا می‌زند؛ وارکر URL را از تنظیمات می‌خواند
   و از سمت سرور POST می‌کند (بدون مشکل CORS برای سامانهٔ مقصد) */
async function apiBlockWebhook(req, env) {
  if (!(await isAdminUser(req, env))) return j({ error: 'forbidden', detail: 'فقط مدیر مجاز است' }, 403);
  const b = await req.json().catch(() => null);
  if (!b || !b.event) return j({ error: 'bad_request' }, 400);
  const c = await fetchSiteContent(env);
  const url = c && c.settings && c.settings.blockWebhook ? String(c.settings.blockWebhook).trim() : '';
  if (!url) return j({ sent: false, detail: 'آدرس وب‌هوک در تنظیمات ست نشده است' });
  try {
    const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) });
    return j({ sent: r.ok, status: r.status });
  } catch (e) { return j({ sent: false, detail: String(e && e.message || e) }); }
}

/* ---------- اینماد: تأیید مالکیت ----------
   تأیید انجام شد و کد رسمی نماد (trustseal id=9134982) صادر شده است؛ بنابراین
   عنوان موقت و متاتگ اینماد برگردانده شد و عنوان عادی سئو سرو می‌شود.
   فایل 27885200.txt در ریشه برای هر بررسی بعدی باقی مانده است. */
const ENAMAD_CODE = '';

async function htmlWithSEO(request, env, ctx) {
  const res = await env.ASSETS.fetch(new Request(new URL('/index.html', request.url)));
  let html = await res.text();
  /* عنوان موقت اینماد — قبل از هر چیز، تا حتی اگر خواندن دیتابیس خطا داد هم موجود باشد */
  if (ENAMAD_CODE) html = html.replace(/<title>[\s\S]*?<\/title>/, `<title>${ENAMAD_CODE}</title>`);
  try {
    const c = await fetchSiteContent(env);
    const s = seoData(c);
    /* متن‌های دیتابیس قبل از تزریق در HTML escape می‌شوند (نویسهٔ " ساختار متا را نمی‌شکند) */
    const hE = x => String(x || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    /* عنوان عادی سایت فقط وقتی حالت اینماد فعال نیست */
    if (!ENAMAD_CODE) html = html.replace(/<title>[\s\S]*?<\/title>/, `<title>${hE(s.title)}</title>`);
    html = html.replace(/<meta name="description" content="[^"]*">/, `<meta name="description" content="${hE(s.desc)}">`);
    if (s.keywords) html = html.replace(/<meta name="robots"/, `<meta name="keywords" content="${hE(s.keywords)}">\n<meta name="robots"`);
    html = html.replace(/<meta property="og:title" content="[^"]*">/, `<meta property="og:title" content="${hE(s.title)}">`);
    html = html.replace(/<meta property="og:description" content="[^"]*">/, `<meta property="og:description" content="${hE(s.desc)}">`);
    /* متاتگ اینماد: اگر در استاتیک موجود است همان را به‌روز کن، وگرنه در head اضافه کن */
    const enamadMeta = ENAMAD_CODE ? `<meta name="enamad" content="${ENAMAD_CODE}" />` : '';
    html = /<meta name="enamad"[^>]*>/.test(html)
      ? html.replace(/<meta name="enamad"[^>]*>/, enamadMeta)
      : html.replace('</head>', enamadMeta + '\n</head>');
    const ld = `<script type="application/ld+json">${JSON.stringify(jsonLd(s))}<\/script>`;
    html = html.replace('</head>', ld + '\n</head>');
    const out = new Response(html, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'public, max-age=120' } });
    return out;
  } catch (e) {
    return new Response(html, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } });
  }
}
async function sitemapXML(env) {
  const c = await fetchSiteContent(env);
  const s = seoData(c);
  const lastmod = new Date().toISOString().slice(0, 10);
  const urls = ['/', '/#about', '/#products', '/#blog', '/#faq', '/#contact'];
  return new Response(`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.map(u => `  <url><loc>${s.site}${u}</loc><lastmod>${lastmod}</lastmod><changefreq>weekly</changefreq><priority>${u === '/' ? '1.0' : '0.7'}</priority></url>`).join('\n')}
</urlset>`, { headers: { 'content-type': 'application/xml; charset=utf-8', 'cache-control': 'public, max-age=3600' } });
}

async function handle(request, env, ctx) {
  const url = new URL(request.url);
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  if (url.pathname === '/api/track' && request.method === 'POST') return track(request, env, ctx);
  if (url.pathname === '/api/pow/challenge') return powIssue(request, env);
  if (url.pathname === '/api/contact' && request.method === 'POST') return contactProxy(request, env, ctx);
  if (url.pathname === '/api/newsletter/send' && request.method === 'POST') return newsletterSend(request, env);
  if (url.pathname === '/api/chat' && request.method === 'POST') return apiChat(request, env);
  if (url.pathname === '/api/chat') return j({ llm: !!(env.AI || env.LLM_API_KEY) });
  if (url.pathname === '/api/access') return apiAccess(request, env);
  if (url.pathname === '/api/block-webhook' && request.method === 'POST') return apiBlockWebhook(request, env);
  if (url.pathname === '/api/session/heartbeat' && request.method === 'POST') return sessionHeartbeat(request, env);
  if (url.pathname === '/api/sessions') return apiSessions(request, env);
  if (url.pathname === '/api/my/sessions') return mySessions(request, env);
  if (url.pathname === '/api/my/sessions/kill' && request.method === 'POST') return mySessionKill(request, env);
  if (url.pathname === '/api/pow/verify' && request.method === 'POST') return powVerifyEndpoint(request, env);
  if (url.pathname === '/sitemap.xml') return sitemapXML(env);
  /* صفحهٔ اصلی: HTML با متای به‌روز از دیتابیس — بدون شرط accept تا هر کلاینتی
     (از جمله بررسی‌کنندهٔ اینماد) همان نسخهٔ تزریق‌شده را بگیرد */
  const isPage = (url.pathname === '/' || url.pathname === '/index.html') &&
    (request.method === 'GET' || request.method === 'HEAD');
  if (isPage) return htmlWithSEO(request, env, ctx);
  return env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env, ctx) {
    /* همهٔ پاسخ‌ها (API، HTML سئو، فایل استاتیک) از لایهٔ هدرهای امنیتی + CORS می‌گذرند */
    try {
      return secure(request, await handle(request, env, ctx));
    } catch (e) {
      return secure(request, j({ error: 'internal', detail: 'خطای داخلی وارکر' }, 500));
    }
  },

  async email(message, env, ctx) {
    try {
      const raw = await new Response(message.raw).arrayBuffer();
      const m = await PostalMime.parse(raw);
      const fromAddr = (m.from && m.from.address) || message.from || '';
      const row = {
        from_email: String(fromAddr).slice(0, 200),
        from_name: String((m.from && m.from.name) || '').slice(0, 200),
        subject: String(m.subject || '(بدون موضوع)').slice(0, 300),
        body: String(m.text || (m.html ? m.html.replace(/<[^>]+>/g, ' ') : '')).slice(0, 20000),
        read: false
      };
      const p1 = sbRest(env, '/rest/v1/support_inbox', { method: 'POST', body: JSON.stringify([row]) })
        .then(r => { if (!r.ok) console.error('support_inbox insert failed:', r.status); })
        .catch(() => {});
      const p2 = db2(env, '/rest/v1/support_inbox', { method: 'POST', body: JSON.stringify([row]) });
      ctx.waitUntil(p1);
      ctx.waitUntil(p2);
    } catch (e) {
      console.error('email handler error:', e && e.message);
    }
  }
};
