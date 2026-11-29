/* وارکر آدوان:
   - fetch: سرو فایل‌های استاتیک (public)
   - email: دریافت ایمیل‌های support@adwan.ir و ثبت در جدول support_inbox سوپابیس
   مسیر ایمیل: Cloudflare Email Routing → قاعدهٔ «Send to Worker» → همین هندلر
*/
import PostalMime from 'postal-mime';

export default {
  async fetch(request, env) {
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
