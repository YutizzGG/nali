/* NALI — Service Worker
 * - Pré-cache do "app shell" (index, config, manifest, ícones).
 * - Navegação: rede primeiro (você sempre recebe a versão nova), cache como reserva offline.
 * - SDK do Firebase e fontes (CDN): cache após o primeiro uso, para o app abrir offline.
 * - NUNCA intercepta Firestore/Auth (outros domínios): dados sempre vêm do servidor.
 * Para forçar atualização do cache após mudar arquivos, aumente CACHE_VERSION. */
const CACHE_VERSION = "nali-v1";
const SHELL = ["./", "index.html", "firebase-config.js", "manifest.json",
  "icons/icon-192.png", "icons/icon-512.png", "icons/apple-touch-icon.png"];
const CDN_HOSTS = ["www.gstatic.com", "fonts.googleapis.com", "fonts.gstatic.com"];

self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE_VERSION).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE_VERSION).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", e => {
  const req = e.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);

  // Páginas (inclui ?p=... e ?s=...): rede primeiro, reserva offline = index.html em cache
  if (req.mode === "navigate" && url.origin === location.origin) {
    e.respondWith(fetch(req).then(res => { const copy = res.clone(); caches.open(CACHE_VERSION).then(c => c.put("index.html", copy)); return res; })
      .catch(() => caches.match("index.html", { ignoreSearch: true })));
    return;
  }
  // Arquivos do próprio site: rede primeiro, cache como reserva
  if (url.origin === location.origin) {
    e.respondWith(fetch(req).then(res => { if (res.ok) { const copy = res.clone(); caches.open(CACHE_VERSION).then(c => c.put(req, copy)); } return res; })
      .catch(() => caches.match(req, { ignoreSearch: true })));
    return;
  }
  // SDK do Firebase (JS) e fontes: cache primeiro
  if (CDN_HOSTS.includes(url.hostname)) {
    e.respondWith(caches.match(req).then(hit => hit || fetch(req).then(res => { if (res.ok) { const copy = res.clone(); caches.open(CACHE_VERSION).then(c => c.put(req, copy)); } return res; })));
  }
  // qualquer outro domínio (Firestore, Auth...) passa direto, sem cache
});
