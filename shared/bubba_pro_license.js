/* Bubba's Backyard — Offline ECDSA P-256 Pro License Engine & Hybrid Upgrade Modal
 * Zero external dependencies. Works identically on file://, WebView APK, PWA, Chrome, Safari, and Node.js.
 */
(function (root) {
  "use strict";

  var KEY_PREFIX = "BUBBA-PRO-";
  var PUB_X_HEX = "5869b386e31691ce78c3273274985831158af1f5c973bcc214cdc1a1c802768b";
  var PUB_Y_HEX = "7b054b94f0003a3757ed44701031325847f34e314a8a52bb748a60ef7f1d388f";

  /* PAYMENT_CONFIG_START */
  var PAYMENT_CONFIG = {
    "gumroadTradieUrl": "",
    "gumroadBeatsUrl": "",
    "stripeTradieUrl": "",
    "stripeBeatsUrl": "",
    "stripeBundleUrl": "",
    "stripeYardUrl": "",
    "payId": "bubbasbackyard@outlook.com",
    "contactEmail": "bubbasbackyard@outlook.com",
    "contactPhone": "0434 601 125",
    "tradiePriceAud": 29,
    "beatsPriceAud": 29,
    "bundlePriceAud": 49,
    "abn": "41 562 706 269",
    "businessName": "Bubba's Backyard"
  };
  /* PAYMENT_CONFIG_END */

  // NIST P-256 (SECP256R1) FIPS 186-4 Domain Constants
  var P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
  var P256_A = P256_P - 3n;
  var P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
  var P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  var P256_GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
  var P256_GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;

  var SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function sha256Bytes(bytes) {
    var len = bytes.length;
    var bitLenHi = Math.floor((len * 8) / 0x100000000);
    var bitLenLo = (len * 8) >>> 0;
    var paddedLen = Math.ceil((len + 9) / 64) * 64;
    var buf = new Uint8Array(paddedLen);
    buf.set(bytes, 0);
    buf[len] = 0x80;
    var dv = new DataView(buf.buffer);
    dv.setUint32(paddedLen - 8, bitLenHi, false);
    dv.setUint32(paddedLen - 4, bitLenLo, false);

    var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    var w = new Uint32Array(64);

    for (var offset = 0; offset < paddedLen; offset += 64) {
      for (var i = 0; i < 16; i += 1) {
        w[i] = dv.getUint32(offset + i * 4, false);
      }
      for (var j = 16; j < 64; j += 1) {
        var s0 = rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >>> 3);
        var s1 = rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
      }

      var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (var r = 0; r < 64; r += 1) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ ((~e) & g);
        var temp1 = (h + S1 + ch + SHA256_K[r] + w[r]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var temp2 = (S0 + maj) >>> 0;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }

      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
      h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0;
      h7 = (h7 + h) >>> 0;
    }

    var out = new Uint8Array(32);
    var outDv = new DataView(out.buffer);
    outDv.setUint32(0, h0, false);
    outDv.setUint32(4, h1, false);
    outDv.setUint32(8, h2, false);
    outDv.setUint32(12, h3, false);
    outDv.setUint32(16, h4, false);
    outDv.setUint32(20, h5, false);
    outDv.setUint32(24, h6, false);
    outDv.setUint32(28, h7, false);
    return out;
  }

  function mod(a, m) {
    var r = a % m;
    return r >= 0n ? r : r + m;
  }

  function modInv(a, m) {
    var lm = 1n, hm = 0n;
    var low = mod(a, m), high = m;
    if (low === 0n) return 0n;
    while (low > 1n) {
      var ratio = high / low;
      var nm = hm - lm * ratio;
      var n = high - low * ratio;
      hm = lm;
      lm = nm;
      high = low;
      low = n;
    }
    return mod(lm, m);
  }

  function isOnCurve(pt) {
    if (!pt) return false;
    var x = pt[0], y = pt[1];
    if (x < 0n || x >= P256_P || y < 0n || y >= P256_P) return false;
    var lhs = mod(y * y, P256_P);
    var rhs = mod(x * x * x + P256_A * x + P256_B, P256_P);
    return lhs === rhs;
  }

  function pointAdd(p1, p2) {
    if (p1 === null) return p2;
    if (p2 === null) return p1;
    var x1 = p1[0], y1 = p1[1];
    var x2 = p2[0], y2 = p2[1];
    var lam;
    if (x1 === x2) {
      if (mod(y1 + y2, P256_P) === 0n) return null;
      var denomDouble = mod(2n * y1, P256_P);
      if (denomDouble === 0n) return null;
      lam = mod((3n * x1 * x1 + P256_A) * modInv(denomDouble, P256_P), P256_P);
    } else {
      lam = mod((y2 - y1) * modInv(x2 - x1, P256_P), P256_P);
    }
    var x3 = mod(lam * lam - x1 - x2, P256_P);
    var y3 = mod(lam * (x1 - x3) - y1, P256_P);
    return [x3, y3];
  }

  function scalarMult(k, point) {
    var scalar = mod(k, P256_N);
    if (scalar === 0n || point === null) return null;
    var result = null;
    var addend = point;
    while (scalar > 0n) {
      if ((scalar & 1n) === 1n) {
        result = pointAdd(result, addend);
      }
      addend = pointAdd(addend, addend);
      scalar >>= 1n;
    }
    return result;
  }

  function bytesToBigInt(bytes) {
    var hex = "";
    for (var i = 0; i < bytes.length; i += 1) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    return BigInt("0x" + (hex || "0"));
  }

  function b64urlDecode(str) {
    if (typeof str !== "string" || !/^[A-Za-z0-9_-]+$/.test(str)) {
      throw new Error("Invalid base64url characters");
    }
    var b64 = str.replace(/-/g, "+").replace(/_/g, "/");
    while (b64.length % 4 !== 0) {
      b64 += "=";
    }
    if (typeof atob === "function") {
      var bin = atob(b64);
      var arr = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i += 1) {
        arr[i] = bin.charCodeAt(i);
      }
      return arr;
    }
    if (typeof Buffer !== "undefined") {
      return new Uint8Array(Buffer.from(b64, "base64"));
    }
    throw new Error("No base64 decoder available");
  }

  function decodeUtf8(bytes) {
    if (typeof TextDecoder !== "undefined") {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    }
    if (typeof Buffer !== "undefined") {
      return Buffer.from(bytes).toString("utf8");
    }
    var out = "";
    for (var i = 0; i < bytes.length; i += 1) {
      out += String.fromCharCode(bytes[i]);
    }
    return out;
  }

  function verifyKey(rawKey, expectedProduct) {
    if (typeof rawKey !== "string") {
      return { valid: false, reason: "License key must be text", payload: null };
    }
    var cleaned = rawKey.replace(/\s+/g, "");
    if (cleaned.indexOf(KEY_PREFIX) !== 0) {
      return { valid: false, reason: "Key must start with " + KEY_PREFIX, payload: null };
    }
    var rest = cleaned.slice(KEY_PREFIX.length);
    var parts = rest.split(".");
    if (parts.length !== 2 || !parts[0] || !parts[1]) {
      return { valid: false, reason: "Malformed license key format", payload: null };
    }

    var payloadBytes;
    var sigBytes;
    try {
      payloadBytes = b64urlDecode(parts[0]);
      sigBytes = b64urlDecode(parts[1]);
    } catch (err) {
      return { valid: false, reason: "Corrupted key encoding", payload: null };
    }

    if (sigBytes.length !== 64) {
      return { valid: false, reason: "Invalid signature length", payload: null };
    }

    var r = bytesToBigInt(sigBytes.subarray(0, 32));
    var s = bytesToBigInt(sigBytes.subarray(32, 64));
    if (r < 1n || r >= P256_N || s < 1n || s >= P256_N) {
      return { valid: false, reason: "Signature scalars out of range", payload: null };
    }

    var pubPt = [BigInt("0x" + PUB_X_HEX), BigInt("0x" + PUB_Y_HEX)];
    if (!isOnCurve(pubPt)) {
      return { valid: false, reason: "Embedded verification key invalid", payload: null };
    }

    var z = bytesToBigInt(sha256Bytes(payloadBytes));
    var w = modInv(s, P256_N);
    var u1 = mod(z * w, P256_N);
    var u2 = mod(r * w, P256_N);
    var R = pointAdd(scalarMult(u1, [P256_GX, P256_GY]), scalarMult(u2, pubPt));
    if (R === null || mod(R[0], P256_N) !== r) {
      return { valid: false, reason: "Invalid license signature", payload: null };
    }

    var payload;
    try {
      payload = JSON.parse(decodeUtf8(payloadBytes));
    } catch (_err) {
      return { valid: false, reason: "Malformed license payload", payload: null };
    }

    if (!payload || payload.v !== 1 || typeof payload.p !== "string") {
      return { valid: false, reason: "Unsupported license version", payload: null };
    }

    var scope = payload.p;
    if (scope !== "tradie" && scope !== "beats" && scope !== "bundle") {
      return { valid: false, reason: "Unknown product scope", payload: null };
    }

    if (expectedProduct) {
      if (expectedProduct === "bundle" && scope !== "bundle") {
        return { valid: false, reason: "Key does not cover bundle", payload: payload };
      }
      if ((expectedProduct === "tradie" || expectedProduct === "beats") && scope !== expectedProduct && scope !== "bundle") {
        return { valid: false, reason: "Key is valid for " + scope + ", not " + expectedProduct, payload: payload };
      }
    }

    return { valid: true, reason: "OK", payload: payload };
  }

  function storageKey(product) {
    return "bubba_pro_key_v1_" + String(product || "tradie");
  }

  function payRefStorageKey(product) {
    return "bubba_pro_payref_v1_" + String(product || "tradie");
  }

  function safeGetStorage(key) {
    try {
      return root.localStorage ? root.localStorage.getItem(key) : null;
    } catch (_err) {
      return null;
    }
  }

  function safeSetStorage(key, val) {
    try {
      if (root.localStorage) root.localStorage.setItem(key, val);
    } catch (_err) {
      // Ignore storage quota or private browsing errors
    }
  }

  function safeRemoveStorage(key) {
    try {
      if (root.localStorage) root.localStorage.removeItem(key);
    } catch (_err) {
      // Ignore storage errors
    }
  }

  function getStatus(expectedProduct) {
    var stored = safeGetStorage(storageKey(expectedProduct));
    if (!stored) {
      return { unlocked: false, valid: false, key: null, payload: null, reason: "Free Edition" };
    }
    var check = verifyKey(stored, expectedProduct);
    if (!check.valid) {
      return { unlocked: false, valid: false, key: null, payload: null, reason: check.reason };
    }
    return {
      unlocked: true,
      valid: true,
      key: stored,
      payload: check.payload,
      reason: "Pro Unlocked"
    };
  }

  function activate(rawKey, expectedProduct) {
    var check = verifyKey(rawKey, expectedProduct);
    if (!check.valid) {
      return { unlocked: false, valid: false, key: null, payload: null, reason: check.reason };
    }
    var normalized = String(rawKey).replace(/\s+/g, "");
    safeSetStorage(storageKey(expectedProduct), normalized);
    return {
      unlocked: true,
      valid: true,
      key: normalized,
      payload: check.payload,
      reason: "Pro Unlocked"
    };
  }

  function deactivate(expectedProduct) {
    safeRemoveStorage(storageKey(expectedProduct));
    return getStatus(expectedProduct);
  }

  function getOrCreatePayRef(expectedProduct) {
    var sKey = payRefStorageKey(expectedProduct);
    var existing = safeGetStorage(sKey);
    if (existing) return existing;
    var prefix = expectedProduct === "beats" ? "BUBBA-BTS-" : "BUBBA-TRD-";
    var chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    var code = "";
    for (var i = 0; i < 4; i += 1) {
      code += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    var ref = prefix + code;
    safeSetStorage(sKey, ref);
    return ref;
  }

  function getConfig() {
    var copy = {};
    for (var k in PAYMENT_CONFIG) {
      if (Object.prototype.hasOwnProperty.call(PAYMENT_CONFIG, k)) {
        copy[k] = PAYMENT_CONFIG[k];
      }
    }
    if (root.BUBBA_PRO_CONFIG_OVERRIDE && typeof root.BUBBA_PRO_CONFIG_OVERRIDE === "object") {
      for (var ov in root.BUBBA_PRO_CONFIG_OVERRIDE) {
        if (Object.prototype.hasOwnProperty.call(root.BUBBA_PRO_CONFIG_OVERRIDE, ov)) {
          copy[ov] = root.BUBBA_PRO_CONFIG_OVERRIDE[ov];
        }
      }
    }
    return copy;
  }

  function escHtml(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function copyToClipboard(text) {
    if (typeof navigator !== "undefined" && navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).then(function () { return true; }).catch(function () { return false; });
    }
    try {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return Promise.resolve(Boolean(ok));
    } catch (_err) {
      return Promise.resolve(false);
    }
  }

  var modalRoot = null;
  var activeOpts = {};

  function ensureModalStyles() {
    if (typeof document === "undefined" || document.getElementById("bubba-pro-modal-style")) return;
    var st = document.createElement("style");
    st.id = "bubba-pro-modal-style";
    st.textContent = [
      ".bp-backdrop{position:fixed;inset:0;background:rgba(2,6,23,.82);backdrop-filter:blur(6px);z-index:9999;display:none;align-items:center;justify-content:center;padding:1rem;}",
      ".bp-backdrop.open{display:flex;}",
      ".bp-modal{width:100%;max-width:560px;max-height:92vh;overflow-y:auto;background:#0f172a;color:#f1f5f9;border:1px solid #10b981;border-radius:16px;padding:1.25rem;box-shadow:0 24px 60px rgba(0,0,0,.65);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;}",
      ".bp-head{display:flex;justify-content:space-between;align-items:flex-start;gap:.75rem;border-bottom:1px solid #1e293b;padding-bottom:.85rem;margin-bottom:.9rem;}",
      ".bp-title{margin:0;font-size:1.12rem;font-weight:800;color:#ffffff;}",
      ".bp-sub{margin:.25rem 0 0 0;font-size:.82rem;color:#94a3b8;}",
      ".bp-close{background:#1e293b;color:#e2e8f0;border:1px solid #334155;border-radius:8px;padding:.35rem .65rem;font-weight:700;cursor:pointer;}",
      ".bp-feats{margin:0 0 .95rem 0;padding:.7rem .9rem;background:rgba(16,185,129,.09);border:1px solid rgba(16,185,129,.28);border-radius:10px;list-style:none;}",
      ".bp-feats li{font-size:.84rem;color:#d1fae5;margin:.25rem 0;}",
      ".bp-card{background:#111827;border:1px solid #334155;border-radius:12px;padding:.85rem;margin-bottom:.75rem;}",
      ".bp-card h4{margin:0 0 .45rem 0;font-size:.88rem;color:#f8fafc;display:flex;justify-content:space-between;align-items:center;gap:.5rem;}",
      ".bp-tag{font-size:.7rem;padding:.15rem .45rem;border-radius:999px;background:#1e293b;color:#38bdf8;font-weight:700;}",
      ".bp-tag.zero{color:#34d399;background:rgba(16,185,129,.15);}",
      ".bp-note{font-size:.8rem;color:#94a3b8;margin:.2rem 0 .6rem 0;line-height:1.45;}",
      ".bp-row{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;}",
      ".bp-btn{display:inline-flex;align-items:center;justify-content:center;gap:.35rem;border-radius:8px;padding:.55rem .85rem;font-size:.83rem;font-weight:700;cursor:pointer;text-decoration:none;border:1px solid #334155;background:#1e293b;color:#f1f5f9;}",
      ".bp-btn.primary{background:#10b981;border-color:#059669;color:#052e16;}",
      ".bp-btn.amber{background:#f59e0b;border-color:#d97706;color:#111827;}",
      ".bp-btn.danger{background:#4c1d24;border-color:#fb7185;color:#fecdd3;}",
      ".bp-input{width:100%;background:#020617;color:#f8fafc;border:1px solid #334155;border-radius:8px;padding:.6rem .75rem;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.8rem;margin-bottom:.55rem;}",
      ".bp-status{font-size:.8rem;margin-top:.45rem;min-height:1.15rem;}",
      ".bp-status.ok{color:#34d399;}",
      ".bp-status.err{color:#fb7185;}",
      ".bp-refbox{background:#020617;border:1px dashed #475569;border-radius:8px;padding:.55rem .7rem;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.78rem;color:#cbd5e1;margin-bottom:.55rem;word-break:break-word;}"
    ].join("");
    document.head.appendChild(st);
  }

  function closeUpgradeModal() {
    if (modalRoot) modalRoot.classList.remove("open");
  }

  function openUpgradeModal(opts) {
    if (typeof document === "undefined") return;
    activeOpts = opts || {};
    var product = activeOpts.product === "beats" ? "beats" : "tradie";
    var cfg = getConfig();
    var priceAud = product === "beats" ? cfg.beatsPriceAud : cfg.tradiePriceAud;
    var prodLabel = activeOpts.title || (product === "beats" ? "Bubba's Beats SP-1200 Studio Pro" : "Aussie Tradie GST & NDIS Pro");
    var isHttpsUrl = function (u) {
      return typeof u === "string" && /^https:\/\/[^\s]+$/i.test(u.trim());
    };
    var stripeUrl = product === "beats" ? cfg.stripeBeatsUrl : cfg.stripeTradieUrl;
    var bundleUrl = cfg.stripeBundleUrl;
    var gumroadUrl = product === "beats" ? cfg.gumroadBeatsUrl : cfg.gumroadTradieUrl;
    var hasStripe = isHttpsUrl(stripeUrl);
    var hasBundle = isHttpsUrl(bundleUrl);
    var hasGumroad = isHttpsUrl(gumroadUrl);
    var payRef = getOrCreatePayRef(product);
    var status = getStatus(product);

    ensureModalStyles();
    if (!modalRoot) {
      modalRoot = document.createElement("div");
      modalRoot.id = "bubba-pro-modal-backdrop";
      modalRoot.className = "bp-backdrop";
      modalRoot.setAttribute("role", "dialog");
      modalRoot.setAttribute("aria-modal", "true");
      modalRoot.addEventListener("click", function (ev) {
        if (ev.target === modalRoot) closeUpgradeModal();
      });
      document.body.appendChild(modalRoot);
    }

    var feats = Array.isArray(activeOpts.features) && activeOpts.features.length ? activeOpts.features : (
      product === "beats"
        ? [
            "Export custom 16-step SP-1200 beats as 16-bit WAV audio",
            "Save & reload unlimited custom drum/chord patterns locally",
            "Unlock full Pro Studio Tracklist & Commercial Sync License Certificate"
          ]
        : [
            "Clean watermark-free ATO Tax Invoice & NDIS PDF printing",
            "Drag-and-drop Bank CSV GST credit scanner & CSV BAS export",
            "All 6 live-substituted SMS/FB/NDIS pitches & A4 Flyer downloads"
          ]
    );

    var payIdText = cfg.payId
      ? ("PayID: " + cfg.payId)
      : ("ABN " + cfg.abn + " (Configure PayID or send payment receipt below for instant key)");

    var cardButtons = [];
    if (hasStripe) {
      cardButtons.push('<a class="bp-btn primary" href="' + escHtml(stripeUrl.trim()) + '" target="_blank" rel="noopener">Pay by Card / Apple Pay (Stripe) &mdash; A$' + escHtml(priceAud) + '</a>');
    }
    if (hasBundle) {
      cardButtons.push('<a class="bp-btn amber" href="' + escHtml(bundleUrl.trim()) + '" target="_blank" rel="noopener">All-Access Bundle (Both Apps) &mdash; A$' + escHtml(cfg.bundlePriceAud) + '</a>');
    }
    if (hasGumroad) {
      cardButtons.push('<a class="bp-btn amber" href="' + escHtml(gumroadUrl.trim()) + '" target="_blank" rel="noopener">Checkout on Gumroad &mdash; A$' + escHtml(priceAud) + '</a>');
    }
    var hasCardCheckout = cardButtons.length > 0;
    var cardSectionHtml = hasCardCheckout
      ? ('<div class="bp-card">' +
          '<h4><span>1. Instant Card / Apple Pay / Google Pay</span><span class="bp-tag">Global</span></h4>' +
          '<div class="bp-row">' + cardButtons.join("") + '</div>' +
        '</div>')
      : "";
    var payIdStepNum = hasCardCheckout ? "2" : "1";
    var keyStepNum = hasCardCheckout ? "3" : "2";

    var unlockBanner = status.unlocked && status.payload
      ? '<div class="bp-card" style="border-color:#10b981;background:rgba(16,185,129,.12);">' +
          '<h4><span>Pro Edition Active</span><span class="bp-tag zero">' + escHtml(status.payload.id || "VERIFIED") + '</span></h4>' +
          '<div class="bp-note" style="color:#d1fae5;margin-bottom:.5rem;">Licensed to <strong>' + escHtml(status.payload.to || "Owner") + '</strong> · Scope: <code>' + escHtml(status.payload.p) + '</code></div>' +
          '<button type="button" class="bp-btn danger" id="bpDeactivateBtn">Remove Stored Key</button>' +
        '</div>'
      : "";

    modalRoot.innerHTML =
      '<div class="bp-modal">' +
        '<div class="bp-head">' +
          '<div>' +
            '<h3 class="bp-title">' + escHtml(prodLabel) + '</h3>' +
            '<p class="bp-sub">One-time unlock (A$' + escHtml(priceAud) + ' single app · A$' + escHtml(cfg.bundlePriceAud) + ' both apps) · Works 100% offline</p>' +
          '</div>' +
          '<button type="button" class="bp-close" id="bpCloseBtn">Close</button>' +
        '</div>' +
        unlockBanner +
        '<ul class="bp-feats">' + feats.map(function (f) { return "<li>&#10003; " + escHtml(f) + "</li>"; }).join("") + '</ul>' +
        cardSectionHtml +
        '<div class="bp-card">' +
          '<h4><span>' + payIdStepNum + '. Direct Aussie PayID (Instant Bank Transfer)</span><span class="bp-tag zero">0% Fee</span></h4>' +
          '<div class="bp-refbox">' +
            'Business: ' + escHtml(cfg.businessName) + ' (ABN ' + escHtml(cfg.abn) + ')<br>' +
            escHtml(payIdText) + '<br>' +
            'Amount: A$' + escHtml(priceAud) + ' (or A$' + escHtml(cfg.bundlePriceAud) + ' Bundle)<br>' +
            'Reference: <strong>' + escHtml(payRef) + '</strong>' +
          '</div>' +
          '<div class="bp-row">' +
            '<button type="button" class="bp-btn" id="bpCopyPayBtn">Copy Payment Details</button>' +
            '<button type="button" class="bp-btn" id="bpReceiptBtn">Send Receipt for Pro Key</button>' +
          '</div>' +
          '<div class="bp-status" id="bpPayFeedback"></div>' +
        '</div>' +
        '<div class="bp-card" style="margin-bottom:0;">' +
          '<h4><span>' + keyStepNum + '. Activate Offline Pro License Key</span><span class="bp-tag zero">ECDSA P-256</span></h4>' +
          '<div class="bp-note">Paste your <code>BUBBA-PRO-...</code> license key below. Verified cryptographically inside your browser — zero tracking, zero subscriptions.</div>' +
          '<input class="bp-input" id="bpKeyInput" type="text" autocomplete="off" spellcheck="false" placeholder="BUBBA-PRO-..." value="' + escHtml(status.key || "") + '" />' +
          '<div class="bp-row">' +
            '<button type="button" class="bp-btn primary" id="bpActivateBtn">Unlock Pro Now</button>' +
          '</div>' +
          '<div class="bp-status" id="bpKeyStatus"></div>' +
        '</div>' +
      '</div>';

    modalRoot.classList.add("open");

    document.getElementById("bpCloseBtn").addEventListener("click", closeUpgradeModal);

    var deactivateBtn = document.getElementById("bpDeactivateBtn");
    if (deactivateBtn) {
      deactivateBtn.addEventListener("click", function () {
        var nextStatus = deactivate(product);
        if (typeof activeOpts.onDeactivate === "function") activeOpts.onDeactivate(nextStatus);
        openUpgradeModal(activeOpts);
      });
    }

    document.getElementById("bpCopyPayBtn").addEventListener("click", function () {
      var details = [
        "Product: " + prodLabel + " (A$" + priceAud + " AUD / A$" + cfg.bundlePriceAud + " Bundle)",
        "Business: " + cfg.businessName + " (ABN " + cfg.abn + ")",
        cfg.payId ? ("PayID: " + cfg.payId) : "PayID: Request PayID on receipt message",
        "Reference: " + payRef
      ].join("\n");
      var fb = document.getElementById("bpPayFeedback");
      copyToClipboard(details).then(function (ok) {
        fb.className = ok ? "bp-status ok" : "bp-status err";
        fb.textContent = ok ? ("Copied payment details & reference " + payRef) : "Copy failed — copy reference manually: " + payRef;
      });
    });

    document.getElementById("bpReceiptBtn").addEventListener("click", function () {
      var subject = "Pro Key Request — " + prodLabel + " (" + payRef + ")";
      var body = [
        "Hi " + cfg.businessName + ",",
        "",
        "I paid A$" + priceAud + " for " + prodLabel + ".",
        "Payment Reference: " + payRef,
        "Please reply with my BUBBA-PRO-* license key (receipt attached)."
      ].join("\n");
      var fb = document.getElementById("bpPayFeedback");
      if (cfg.contactEmail) {
        root.location.href = "mailto:" + encodeURIComponent(cfg.contactEmail) + "?subject=" + encodeURIComponent(subject) + "&body=" + encodeURIComponent(body);
        fb.className = "bp-status ok";
        fb.textContent = "Opening email composer for " + cfg.contactEmail;
      } else {
        copyToClipboard(subject + "\n\n" + body).then(function () {
          fb.className = "bp-status ok";
          fb.textContent = "Receipt message copied! Paste it with your transfer reference (" + payRef + ") when requesting your key.";
        });
      }
    });

    function submitKey() {
      var raw = document.getElementById("bpKeyInput").value;
      var stEl = document.getElementById("bpKeyStatus");
      var res = activate(raw, product);
      if (!res.unlocked) {
        stEl.className = "bp-status err";
        stEl.textContent = "Activation failed: " + res.reason;
        return;
      }
      stEl.className = "bp-status ok";
      stEl.textContent = "Pro Edition unlocked (" + (res.payload.id || "verified") + ")!";
      if (typeof activeOpts.onUnlock === "function") activeOpts.onUnlock(res);
      setTimeout(closeUpgradeModal, 700);
    }

    document.getElementById("bpActivateBtn").addEventListener("click", submitKey);
    document.getElementById("bpKeyInput").addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") {
        ev.preventDefault();
        submitKey();
      }
    });
  }

  function handleLaunchParams(opts) {
    if (typeof root.location === "undefined") return getStatus((opts && opts.product) || "tradie");
    var o = opts || {};
    var product = o.product === "beats" ? "beats" : "tradie";
    try {
      var params = new URLSearchParams(root.location.search || "");
      var keyParam = params.get("key");
      if (keyParam) {
        var res = activate(keyParam, product);
        params.delete("key");
        var cleanUrl = root.location.pathname + (params.toString() ? "?" + params.toString() : "") + (root.location.hash || "");
        if (root.history && typeof root.history.replaceState === "function") {
          root.history.replaceState(null, "", cleanUrl);
        }
        if (res.unlocked && typeof o.onUnlock === "function") {
          o.onUnlock(res);
        }
      }
    } catch (_err) {
      // Ignore query parse failures
    }
    if (root.location.hash === "#upgrade") {
      setTimeout(function () { openUpgradeModal(o); }, 80);
    }
    return getStatus(product);
  }

  var api = {
    verifyKey: verifyKey,
    activate: activate,
    getStatus: getStatus,
    deactivate: deactivate,
    getOrCreatePayRef: getOrCreatePayRef,
    getConfig: getConfig,
    openUpgradeModal: openUpgradeModal,
    closeUpgradeModal: closeUpgradeModal,
    handleLaunchParams: handleLaunchParams,
    _sha256Bytes: sha256Bytes,
    _pubKeyHex: { x: PUB_X_HEX, y: PUB_Y_HEX }
  };

  root.BubbaProLicense = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
