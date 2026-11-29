"use strict";

var CACHE_NAME = "bubba-beats-v6-2";
var ASSETS = [
  "./",
  "./index.html",
  "./pro_license.js",
  "./manifest.webmanifest",
  "./icon.svg",
  "./previews/preview_01_90bpm_concrete_groove.wav",
  "./previews/preview_02_90bpm_golden_nonce.wav",
  "./previews/preview_03_92bpm_dusty_rhodes.wav"
];

self.addEventListener("install", function (ev) {
  ev.waitUntil(
    caches.open(CACHE_NAME).then(function (cache) {
      return cache.addAll(ASSETS);
    }).then(function () {
      return self.skipWaiting();
    })
  );
});

self.addEventListener("activate", function (ev) {
  ev.waitUntil(
    caches.keys().then(function (names) {
      return Promise.all(
        names.filter(function (n) { return n !== CACHE_NAME; }).map(function (n) {
          return caches.delete(n);
        })
      );
    }).then(function () {
      return self.clients.claim();
    })
  );
});

self.addEventListener("fetch", function (ev) {
  if (ev.request.method !== "GET") return;
  ev.respondWith(
    caches.match(ev.request).then(function (cached) {
      return cached || fetch(ev.request).then(function (resp) {
        if (resp && resp.status === 200 && resp.type === "basic") {
          var copy = resp.clone();
          caches.open(CACHE_NAME).then(function (cache) {
            cache.put(ev.request, copy);
          });
        }
        return resp;
      });
    })
  );
});
