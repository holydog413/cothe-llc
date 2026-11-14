// Minimal offline cache so the PWA opens in the field without signal.
// v2: network-first for the page so updates are not stuck behind the old cache.
const C = "gpr-live-v2";
const FILES = ["./manifest.webmanifest"];
self.addEventListener("install", e => e.waitUntil(
  caches.open(C).then(c => c.addAll(FILES)).then(() => self.skipWaiting())
));
self.addEventListener("activate", e => e.waitUntil(
  caches.keys().then(keys => Promise.all(keys.filter(k => k !== C).map(k => caches.delete(k)))).then(() => self.clients.claim())
));
self.addEventListener("fetch", e => {
  const url = new URL(e.request.url);
  const page = e.request.mode === "navigate" || /(?:\/|\/index\.html)$/.test(url.pathname);
  if (page) {
    e.respondWith(
      fetch(e.request).then(r => {
        const copy = r.clone();
        caches.open(C).then(c => c.put(e.request, copy)).catch(() => {});
        return r;
      }).catch(() => caches.match(e.request).then(r => r || caches.match("./index.html")))
    );
    return;
  }
  e.respondWith(caches.match(e.request).then(r => r || fetch(e.request)));
});
