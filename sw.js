/* RxStore v12 Service Worker: app shell cache + Web Push. Never cache Supabase/Auth/API. */
const CACHE = 'rxstore-v12-2026-12-15-table-icon-10';
const SHELL = ['./', './index.html', './manifest.webmanifest', './icon-192.png', './icon-512.png', './apple-touch-icon.png'];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  const isApi = url.hostname.endsWith('.supabase.co') || url.pathname.includes('/rest/v1/') || url.pathname.includes('/auth/v1/') || url.pathname.includes('/functions/v1/');
  if (isApi) return; // network only; never cache data/auth/push responses

  const isShell = url.origin === self.location.origin && (
    url.pathname.endsWith('/') || url.pathname.endsWith('/index.html') ||
    url.pathname.endsWith('/manifest.webmanifest') || /\.(png|ico|svg|webp)$/i.test(url.pathname)
  );
  if (!isShell) return;

  // Network-first for HTML/manifest so updates arrive; cache is offline fallback.
  event.respondWith(
    fetch(req).then((res) => {
      const copy = res.clone();
      caches.open(CACHE).then((cache) => cache.put(req, copy)).catch(() => {});
      return res;
    }).catch(() => caches.match(req).then((hit) => hit || caches.match('./index.html')))
  );
});

self.addEventListener('push', (event) => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch (_) {
    try { data = { title: 'RxStore', body: event.data ? event.data.text() : '' }; } catch (_) {}
  }
  const title = data.title || 'RxStore';
  const options = {
    body: data.body || '',
    icon: data.icon || './icon-192.png',
    badge: data.badge || './icon-192.png',
    tag: data.tag || data.id || 'rxstore',
    renotify: true,
    dir: 'rtl',
    lang: 'ar',
    data: { id: data.id || null, url: data.url || './', sig: data.sig || null },
    actions: [{ action: 'open', title: 'فتح' }, { action: 'read', title: 'تمت القراءة' }],
  };
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const data = event.notification.data || {};
  const target = new URL(data.url || './', self.registration.scope).href;
  event.waitUntil((async () => {
    const clients = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of clients) {
      if ('focus' in client) {
        await client.focus();
        client.postMessage({ type: event.action === 'read' ? 'notification-read' : 'notification-click', id: data.id, url: target });
        if (event.action !== 'read' && 'navigate' in client) {
          try { await client.navigate(target); } catch (_) {}
        }
        return;
      }
    }
    if (self.clients.openWindow) await self.clients.openWindow(target);
  })());
});

self.addEventListener('pushsubscriptionchange', (event) => {
  // Browser may rotate subscription; page re-subscribes/saves on next open/enable.
  event.waitUntil(Promise.resolve());
});
