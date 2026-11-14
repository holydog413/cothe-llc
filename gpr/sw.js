// Minimal offline cache so the PWA opens in the field without signal.
const C = "gpr-live-v1", FILES = ["./", "./index.html", "./manifest.webmanifest"];
self.addEventListener("install", e => e.waitUntil(caches.open(C).then(c => c.addAll(FILES))));
self.addEventListener("fetch", e => e.respondWith(caches.match(e.request).then(r => r || fetch(e.request))));
