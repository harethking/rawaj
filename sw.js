/* Rawaj: phone notifications only. Nothing is cached, so the site is always the latest version. */
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('push', (e) => {
  let d = {};
  try { d = e.data.json(); } catch (err) { /* show the default text */ }
  e.waitUntil((async () => {
    await self.registration.showNotification(d.title || 'رواج', { body: d.body || 'وصلك طلب جديد', tag: d.tag || 'rawaj', icon: 'icon-192.png', badge: 'badge-96.png', dir: 'rtl', lang: 'ar', vibrate: [200, 100, 200] });
    for (const c of await self.clients.matchAll({ type: 'window' })) c.postMessage({ type: 'new-order' });
  })());
});
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  e.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    const w = wins.find((c) => !new URL(c.url).hash || new URL(c.url).hash === '#') || null;
    if (w) { await w.focus(); w.postMessage({ type: 'open-orders' }); return; }
    await self.clients.openWindow('./?go=orders');
  })());
});
