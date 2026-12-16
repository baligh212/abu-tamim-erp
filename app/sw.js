/**
 * Service Worker — منصة إدارة متاجر وصيانة هواتف ERP v17.0.0
 *
 * يخزّن مؤقتاً ملفات الواجهة الثابتة فقط (الصفحة والبيان والأيقونات)
 * ليعمل التطبيق كـ PWA عند الاستضافة عبر http/https.
 *
 * لا يخزّن أبداً: ردود API (/api/...)، ولا أي بيانات مستخدم، ولا
 * طلبات POST/PUT/PATCH/DELETE، ولا موارد من نطاقات أخرى. كل ما عدا
 * ملفات الواجهة المذكورة يمر إلى الشبكة مباشرة دون تخزين.
 */
'use strict';

const CACHE_NAME = 'erp-pwa-v17.0.0';

// ملفات الواجهة فقط — لا تضف هنا أي نقطة API أو بيانات
const SHELL_ASSETS = [
  './',
  './index.html',
  './customer.html',
  './admin.html',
  './manifest.json',
  './customer-manifest.json',
  './admin-manifest.json',
  './assets/icons/icon-192.png',
  './assets/icons/icon-512.png',
  './assets/icons/icon-maskable-512.png',
  './assets/icons/apple-touch-icon.png',
  './assets/logo.png',
  './assets/logo.webp',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL_ASSETS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key))
      ))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;

  // الكتابات لا تُخزّن ولا تُعترض
  if (request.method !== 'GET') return;

  const url = new URL(request.url);

  // موارد النطاقات الأخرى تمر كما هي
  if (url.origin !== self.location.origin) return;

  // ردود API وبيانات المستخدم: شبكة فقط، دون أي تخزين مؤقت
  if (url.pathname.startsWith('/api/') || url.pathname === '/health') {
    event.respondWith(fetch(request));
    return;
  }

  // التنقل بين الصفحات: الشبكة أولاً، والنسخة المخزنة عند انقطاعها
  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request).catch(() => caches.match('./index.html'))
    );
    return;
  }

  // ملفات الواجهة الثابتة فقط: المخزن أولاً مع تحديث في الخلفية
  const shellPaths = new Set(
    SHELL_ASSETS.map((asset) => new URL(asset, self.registration.scope).pathname)
  );
  if (shellPaths.has(url.pathname)) {
    event.respondWith(
      caches.match(request).then((cached) => {
        const network = fetch(request)
          .then((response) => {
            if (response && response.ok) {
              const copy = response.clone();
              caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
            }
            return response;
          })
          .catch(() => cached);
        return cached || network;
      })
    );
  }
  // أي طلب آخر: يمر إلى الشبكة افتراضياً دون تخزين
});
