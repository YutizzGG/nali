/* Nali - service worker
   - App shell em cache para abrir rápido e funcionar sem conexão (a fila em si precisa de internet).
   - HTML e JS do próprio site: rede primeiro, cache como reserva (deploys chegam na hora).
   - SDK do Firebase e fontes: cache. Firestore/Auth (APIs) NUNCA passam pelo cache.
   Para forçar a renovação de todo o cache, aumente VERSION. */
const VERSION = 'nali-v5';
const SHELL = VERSION + '-shell';
const RUNTIME = VERSION + '-runtime';

const SHELL_FILES = [
  './',
  './index.html',
  './privacidade.html',
  './termos.html',
  './firebase-config.js',
  './manifest.webmanifest',
  './favicon.ico',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/maskable-192.png',
  './icons/maskable-512.png',
  './icons/apple-touch-icon.png',
  './icons/favicon.svg',
  './icons/favicon-32.png'
];
const FIREBASE = 'https://www.gstatic.com/firebasejs/10.12.2/';
const WARM_REMOTE = [FIREBASE + 'firebase-app.js', FIREBASE + 'firebase-auth.js', FIREBASE + 'firebase-firestore.js'];

self.addEventListener('install', event => {
  event.waitUntil((async () => {
    const shell = await caches.open(SHELL);
    await shell.addAll(SHELL_FILES);
    const runtime = await caches.open(RUNTIME);
    // melhor esforço: não impede a instalação se a rede falhar
    await Promise.allSettled(WARM_REMOTE.map(u => runtime.add(new Request(u, { mode: 'cors' }))));
  })());
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    const keep = [SHELL, RUNTIME];
    const names = await caches.keys();
    await Promise.all(names.filter(n => !keep.includes(n)).map(n => caches.delete(n)));
    await self.clients.claim();
  })());
});

self.addEventListener('message', event => {
  if (event.data && event.data.type === 'SKIP_WAITING') self.skipWaiting();
});

const cacheable = res => res && (res.ok || res.type === 'opaque');

async function networkFirst(req, cacheName, fallbackKey) {
  const cache = await caches.open(cacheName);
  try {
    const res = await fetch(req);
    if (cacheable(res)) cache.put(fallbackKey || req, res.clone());
    return res;
  } catch (err) {
    const hit = await cache.match(fallbackKey || req, { ignoreSearch: true });
    if (hit) return hit;
    throw err;
  }
}

async function cacheFirst(req, cacheName) {
  const cache = await caches.open(cacheName);
  const hit = await cache.match(req);
  if (hit) return hit;
  const res = await fetch(req);
  if (cacheable(res)) cache.put(req, res.clone());
  return res;
}

async function staleWhileRevalidate(req, cacheName) {
  const cache = await caches.open(cacheName);
  const hit = await cache.match(req);
  const refresh = fetch(req).then(res => { if (cacheable(res)) cache.put(req, res.clone()); return res; }).catch(() => null);
  return hit || (await refresh) || Response.error();
}

self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);

  // Painel administrativo: nunca passa pelo cache do app (evita servir o admin no lugar do index offline)
  if (url.origin === self.location.origin && /\/admin(\.html)?$/.test(url.pathname)) return;

  // Páginas: rede primeiro; offline cai no index em cache
  if (req.mode === 'navigate') {
    event.respondWith(
      networkFirst(req, SHELL, './index.html').catch(async () => (await caches.match('./index.html')) || Response.error())
    );
    return;
  }

  if (url.origin === self.location.origin) {
    if (url.pathname === '/sw.js' || url.pathname.endsWith('/sw.js')) return;
    if (/\.(?:js|json|html|webmanifest)$/.test(url.pathname)) {
      event.respondWith(networkFirst(req, SHELL));
    } else {
      event.respondWith(staleWhileRevalidate(req, SHELL));
    }
    return;
  }

  // SDK do Firebase (URL com versão fixa) e fontes
  if (url.hostname === 'www.gstatic.com' && url.pathname.startsWith('/firebasejs/')) {
    event.respondWith(cacheFirst(req, RUNTIME));
  } else if (url.hostname === 'fonts.googleapis.com') {
    event.respondWith(staleWhileRevalidate(req, RUNTIME));
  } else if (url.hostname === 'fonts.gstatic.com') {
    event.respondWith(cacheFirst(req, RUNTIME));
  }
  // qualquer outra origem (Firestore, Auth, etc.): segue direto para a rede
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  event.waitUntil((async () => {
    const list = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const c of list) { if ('focus' in c) return c.focus(); }
    return self.clients.openWindow('./');
  })());
});
