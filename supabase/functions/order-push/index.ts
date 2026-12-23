// Sends a phone notification to a store's owner (and its order staff) when a customer places an order.
import { createClient } from 'npm:@supabase/supabase-js@2';
import webpush from 'npm:web-push@3.6.7';

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { ...cors, 'Content-Type': 'application/json' } });
function secretKey(): string {
  const keys = Deno.env.get('SUPABASE_SECRET_KEYS');
  if (keys) { try { const k = JSON.parse(keys)['default']; if (k) return k; } catch (_) { /* fall back */ } }
  return Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
}
const db = createClient(Deno.env.get('SUPABASE_URL')!, secretKey(), { auth: { persistSession: false } });
const secret = async (k: string) => (await db.from('rw_private').select('v').eq('k', k).maybeSingle()).data?.v as string | undefined;

// The signing keys are made here once and stay in a table only this function can read.
async function vapid(): Promise<{ publicKey: string; privateKey: string }> {
  let v = await secret('vapid');
  if (!v) {
    await db.from('rw_private').upsert({ k: 'vapid', v: JSON.stringify(webpush.generateVAPIDKeys()) }, { onConflict: 'k', ignoreDuplicates: true });
    v = await secret('vapid');
  }
  return JSON.parse(v!);
}

async function send(users: string[], msg: Record<string, unknown>) {
  const { data: subs } = await db.from('push_subs').select('endpoint,p256dh,auth').in('user_id', users);
  if (!subs?.length) return 0;
  const keys = await vapid();
  let sent = 0;
  await Promise.all(subs.map(async (s) => {
    try {
      const d = webpush.generateRequestDetails({ endpoint: s.endpoint, keys: { p256dh: s.p256dh, auth: s.auth } }, JSON.stringify(msg),
        { vapidDetails: { subject: 'https://sitecontrol.online', ...keys }, TTL: 86400, urgency: 'high' });
      const headers = { ...d.headers } as Record<string, string>;
      delete headers['Content-Length'];
      const r = await fetch(d.endpoint, { method: 'POST', headers, body: d.body, redirect: 'manual', signal: AbortSignal.timeout(10000) });
      await r.body?.cancel();
      if (r.ok) sent++;
      else if (r.status === 404 || r.status === 410) await db.from('push_subs').delete().eq('endpoint', s.endpoint);
      else console.error('push', r.status, new URL(s.endpoint).host);
    } catch (e) { console.error('push failed', (e as Error).message); }
  }));
  return sent;
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors });
  if (req.method !== 'POST') return json({ error: 'METHOD' }, 405);
  let b: { action?: string; store?: string; order?: string };
  try { b = await req.json(); } catch (_) { return json({ error: 'BAD_JSON' }, 400); }

  if (b.action === 'key') return json({ key: (await vapid()).publicKey });

  if (b.action === 'test') {
    const token = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
    const { data: who } = await db.auth.getUser(token);
    if (!who?.user) return json({ error: 'UNAUTHENTICATED' }, 401);
    return json({ sent: await send([who.user.id], { title: 'الإشعارات شغالة ✅', body: 'من يوصلك طلب جديد، يجيك إشعار مثل هذا.', tag: 'test' }) });
  }

  if (b.action === 'order') {
    const hook = await secret('push_hook');
    if (!hook || req.headers.get('x-hook') !== hook) return json({ error: 'FORBIDDEN' }, 403);
    const { data: st } = await db.from('stores').select('id,owner_id,data').eq('id', b.store).maybeSingle();
    const o = (st?.data?.orders || []).find((x: { id: string }) => x.id === b.order);
    if (!st || !o) return json({ error: 'NOT_FOUND' }, 404);
    const { data: staff } = await db.from('store_members').select('user_id').eq('store_id', st.id).in('role', ['manager', 'orders']); // null until staff accounts exist
    const total = (o.items || []).reduce((s: number, i: { price: number; qty: number }) => s + Number(i.price) * Number(i.qty), 0) - Number(o.discount || 0) + Number(o.delivery || 0);
    const sent = await send([st.owner_id, ...(staff || []).map((m: { user_id: string }) => m.user_id)], {
      title: `طلب جديد #${o.no} 🛍️`,
      body: `${o.customer?.name || ''} · ${o.customer?.city || ''}\n${total.toLocaleString('en-US')} د.ع`,
      tag: `order-${o.id}`,
    });
    return json({ sent });
  }
  return json({ error: 'BAD_ACTION' }, 400);
});
