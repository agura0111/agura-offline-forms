/*
 * offline-forms/sw.js — あ蔵 書類（オフライン）
 * 2026-12-15: サーバーが止まっていても動くよう、アプリの全ファイルを端末に持ち、常に端末の分から返す(cache first)。
 *   サーバーがエラー画面を返しても、つながらなくても、端末の分で動く。
 *   新しい版は、このファイルの VERSION を変えて置き直したときだけ入れ替わる。
 *   respondWith には必ず Response を渡す(admin/touch-sw.js の事故の再発防止)。scope は /offline-forms/ だけ。
 */
'use strict';
const VERSION = 'agura-offline-forms-2026-12-15.11';
const FILES = ['./', './index.html', './app.css', './app.js', './manifest.webmanifest', './icon-192.png', './icon-512.png', './backup-viewer.html'];

self.addEventListener('install', event => {
  event.waitUntil(caches.open(VERSION).then(cache => cache.addAll(FILES)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', event => {
  event.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k.startsWith('agura-offline-forms-') && k !== VERSION).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', event => {
  const req = event.request;
  const url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== self.location.origin || !url.pathname.startsWith(new URL('./', self.registration.scope).pathname)) return;
  event.respondWith((async () => {
    const cache = await caches.open(VERSION);
    const hit = await cache.match(req, {ignoreSearch: true});
    if (hit) return hit;
    if (req.mode === 'navigate') {
      const page = await cache.match('./index.html');
      if (page) return page;
    }
    try {
      return await fetch(req);
    } catch (e) {
      return new Response('オフラインのため読み込めません。', {status: 504, headers: {'Content-Type': 'text/plain; charset=utf-8'}});
    }
  })());
});
