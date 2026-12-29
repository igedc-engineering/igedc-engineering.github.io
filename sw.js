/* Service Worker — داشبورد عملکرد معاونت مهندسی */
'use strict';

const CACHE_NAME = 'engkpi-shell-v63';
const SHELL_ASSETS = [
  './',
  './index.html',
  './style.css?v=department-capacity57',
  './management.css?v=hint24',
  './industry.css?v=hint24',
  './dashboard-design.css?v=design35',
  './igedc-station.webp',
  './assets/gas-compressor-station.webp',
  './report-pickers.css?v=entry-methods63',
  './footer-verse.css?v=feedback42',
  './footer-verse.js?v=poets45',
  './admin-feedback.js',
  './admin-feedback.css',
  './birthday-greeting.css?v=monthly-birthday-compact62',
  './birthday-greeting.js?v=monthly-birthday61',
  './admin-mobile.css',
  './document-matrix.css',
  './document-matrix.js?v=expert-hours-privacy60',
  './app.js?v=entry-methods63',
  './monthly-backup-word.js?v=hint24',
  './config.js?v=hint24',
  './manifest.webmanifest',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/icon-maskable-512.png',
  './icons/icon.svg'
];

self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(cache => cache.addAll(SHELL_ASSETS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  // درخواست‌های Supabase، احراز هویت و API هرگز کش نمی‌شوند
  if (url.hostname.endsWith('.supabase.co') ||
      url.pathname.includes('/rest/v1/') ||
      url.pathname.includes('/auth/v1/')) {
    return;
  }

  // فقط فایل‌های هم‌دامنه (App Shell) با راهبرد Network-First
  if (url.origin !== self.location.origin) return;

  event.respondWith(
    fetch(req)
      .then(res => {
        if (res && res.status === 200 && res.type === 'basic') {
          const copy = res.clone();
          caches.open(CACHE_NAME).then(cache => cache.put(req, copy)).catch(() => {});
        }
        return res;
      })
      .catch(() => caches.match(req, { ignoreSearch: false }).then(hit => hit || caches.match('./index.html')))
  );
});
