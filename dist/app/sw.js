/* PcapTriage service worker: offline app shell, on-demand samples, share target. */
const VERSION = '2.4.0-cde202ed8d';
const SHELL_CACHE = 'pt-shell-' + VERSION;
const RUNTIME_CACHE = 'pt-runtime';
const SHELL = ["./", "./index.html", "./manifest.webmanifest", "./icons/icon.svg", "./icons/icon-192.png", "./icons/icon-512.png", "./icons/maskable-512.png", "./icons/apple-touch-icon.png", "./icons/favicon-32.png"];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(SHELL_CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k.startsWith('pt-shell-') && k !== SHELL_CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  const url = new URL(req.url);
  // Share target: store the shared capture, then open the app on it.
  if (req.method === 'POST' && url.pathname.endsWith('/share-target')) {
    e.respondWith((async () => {
      try {
        const form = await req.formData();
        const file = form.get('capture');
        if (file) {
          const c = await caches.open('pt-share');
          await c.put('shared-capture', new Response(file, { headers: { 'x-name': file.name || 'shared.pcapng' } }));
        }
      } catch (err) { /* ignore */ }
      return Response.redirect(new URL('./?shared=1', self.registration.scope).href, 303);
    })());
    return;
  }
  if (req.method !== 'GET' || url.origin !== self.location.origin) return;
  // App shell: cache first, refresh in the background.
  if (req.mode === 'navigate' || SHELL.some((p) => url.pathname.endsWith(p.replace('./', '/')) && p !== './')) {
    e.respondWith((async () => {
      const cache = await caches.open(SHELL_CACHE);
      const hit = await cache.match(req, { ignoreSearch: true }) || await cache.match('./index.html');
      const net = fetch(req).then((r) => { if (r.ok) cache.put(req.mode === 'navigate' ? './index.html' : req, r.clone()); return r; }).catch(() => null);
      return hit || (await net) || new Response('Offline', { status: 503 });
    })());
    return;
  }
  // Samples and anything else: network first, cache for offline use.
  e.respondWith((async () => {
    const cache = await caches.open(RUNTIME_CACHE);
    try {
      const r = await fetch(req);
      if (r.ok) cache.put(req, r.clone());
      return r;
    } catch (err) {
      return (await cache.match(req)) || new Response('Offline', { status: 503 });
    }
  })());
});
