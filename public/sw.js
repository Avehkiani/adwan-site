/* سرویس‌ورکر آدوان: کش اولویت‌دار فایل‌های استاتیک؛ محتوای پویا (API/سوپابیس) همیشه از شبکه */
const CACHE = 'adwan-v6';
const CORE = [
  '/',
  '/index.html',
  '/manifest.json',
  '/icons/icon-192.png',
  '/icons/icon-512.png'
];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(CORE)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET') return;
  /* APIها و سوپابیس: همیشه شبکه */
  if (url.pathname.startsWith('/api/') || url.hostname.includes('supabase')) return;
  /* اسکریم‌شوت‌کلودفلر و منابع خارجی: شبکه */
  if (url.hostname !== location.hostname) return;
  /* اسناد HTML: شبکه-اول با پشتیبان کش (آفلاین هم آخرین نسخه را دارد) */
  if (e.request.headers.get('accept') && e.request.headers.get('accept').includes('text/html')) {
    e.respondWith(
      fetch(e.request).then(r => {
        const cp = r.clone(); caches.open(CACHE).then(c => c.put(e.request, cp));
        return r;
      }).catch(() => caches.match(e.request).then(m => m || caches.match('/')))
    );
    return;
  }
  /* بقیهٔ فایل‌ها: کش-اول */
  e.respondWith(
    caches.match(e.request).then(m => m || fetch(e.request).then(r => {
      const cp = r.clone(); caches.open(CACHE).then(c => c.put(e.request, cp));
      return r;
    }))
  );
});
