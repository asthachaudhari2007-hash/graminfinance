const C = "gf-v1", FILES = ["/", "/index.html", "/coop.html"];
self.addEventListener("install", e => e.waitUntil(caches.open(C).then(c => c.addAll(FILES))));
self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.pathname.startsWith("/api/")) return;
  e.respondWith(caches.match(e.request).then(r => r || fetch(e.request)));
});
