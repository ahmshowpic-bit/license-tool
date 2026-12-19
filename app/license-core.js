"use strict";
/*
 * LicenseCore — pure license/data logic shared by the Electron UI
 * (app/license-tool.html, loaded via a plain <script> tag over file://)
 * and the Node test-suite (tests/, via require). No DOM, no storage.
 *
 * License formats (ECDSA P-256, SHA-256, raw r||s signature, base64url):
 *   LIC1.<payload>.<sig>  payload {v:1,d,n,i,e,k}
 *                         signature is over the ASCII payload segment only.
 *   LIC2.<payload>.<sig>  payload {v:2,d,n,i,e,k,t,x,nonce,p,pl[,hw][,f[,fv]]}
 *                         signature is over ASCII "LIC2." + payload segment
 *                         (domain separation: a v2 payload can never be
 *                         replayed under another prefix).
 *                         LIC2 codes issued before plans existed carry no
 *                         pl/hw and still verify as implicit term plans.
 *   d device code (canonical XXXX-XXXX-XXXX-XXXX-XXXX hex), n owner name,
 *   i issued date, e expiry date (local YYYY-MM-DD), k activation sequence,
 *   t issued-at epoch ms, x epoch ms of the start of the expiry day (local),
 *   nonce 16 random bytes base64url, p previous sequence (k-1, or 0),
 *   pl plan: "term" (fixed duration) or "lifetime" (مدى الحياة),
 *   hw optional hardware-fingerprint hash string copied from the customer
 *      device-code info; when present the license is bound to that hardware,
 *   f  signed feature list: exactly the features open for this customer, a
 *      duplicate-free subset of FEATURES (all 11 app features) in canonical
 *      order; [] means every gated feature is locked.
 *   fv feature-schema version, always 2 in codes issued now, signed with f.
 *      It disambiguates the two f meanings that would otherwise collide:
 *      a legacy code (f, no fv) gated only sync/reports/shortages, so the
 *      eight newer features stay open for that customer; a current code
 *      (f + fv:2) is exact over all 11. Codes issued before any feature
 *      gating carry no f at all: they keep every feature
 *      (featuresOf -> null, hasFeature -> true), never lose any.
 *   A lifetime license carries the far-future sentinel expiry
 *   LIFETIME_EXPIRY ("9999-12-31") in e, with x = start of that day, so t/x
 *   stay mutually consistent and older verifiers simply see a distant date.
 *   A term license must never carry the sentinel, and a lifetime license
 *   must carry exactly it — either mismatch is rejected even if signed.
 *
 * Private-key wrap formats (AES-256-GCM over the private JWK JSON):
 *   v1 (legacy): {s,i,d}                PBKDF2-SHA-256, 250000 iterations.
 *   v2:          {v:2,kdf,iter,s,i,d}   PBKDF2-SHA-256, 600000 iterations,
 *                                       AAD "license-tool-wrap-v2".
 * A v1 wrap is re-wrapped as v2 on the first successful unlock.
 *
 * Data file / backup wrapper:
 *   {format:"license-tool-data", version:2, checksum:<sha256 hex>, data:{...}}
 *   checksum = SHA-256 of the canonical JSON of {format, version, data}.
 *   This detects corruption/tampering of the file contents; it is NOT a MAC
 *   (anyone can recompute a checksum), so it does not stop a deliberate edit.
 *   A legacy file (the bare state object, no wrapper) is accepted once and
 *   upgraded to the wrapper on the next save.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.LicenseCore = api;
})(typeof self !== "undefined" ? self : this, function () {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const subtle = () => globalThis.crypto.subtle;

  const PBKDF2_ITERATIONS_V1 = 250000;
  const PBKDF2_ITERATIONS_V2 = 600000;
  const WRAP_VERSION = 2;
  const DATA_FORMAT = "license-tool-data";
  const DATA_VERSION = 2;
  const WRAP_AAD = "license-tool-wrap-v2";
  const MAX_LICENSE_CHARS = 4096;
  const PLANS = ["term", "lifetime"];
  const LIFETIME_EXPIRY = "9999-12-31"; // sentinel e/x for lifetime licenses
  // Canonical f order: every gated app feature, in the order the owner
  // sees the toggles at activation time.
  const FEATURES = ["sync", "reports", "shortages", "inventory", "customers",
                    "suppliers", "repairs", "treasury", "backup", "whatsapp",
                    "export"];
  const LEGACY_FEATURES = ["sync", "reports", "shortages"]; // pre-expansion f
  const FEATURE_VERSION = 2; // fv value signed into every new code
  const DUR_UNITS = ["day", "week", "month", "year"];

  function fail(code, message) {
    const e = new Error(message || code);
    e.code = code;
    return e;
  }

  /* ---------- base64url (strict, canonical: no padding) ---------- */
  function b64u(buf) {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function unb64u(str) {
    if (typeof str !== "string" || !/^[A-Za-z0-9_-]+$/.test(str) || str.length % 4 === 1) {
      throw fail("encoding", "ترميز غير صالح");
    }
    let b64 = str.replace(/-/g, "+").replace(/_/g, "/");
    while (b64.length % 4) b64 += "=";
    let bin;
    try { bin = atob(b64); } catch (e) { throw fail("encoding", "ترميز غير صالح"); }
    const out = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    if (b64u(out) !== str) throw fail("encoding", "ترميز غير قياسي"); // rejects padded / non-canonical forms
    return out;
  }

  /* ---------- device codes ---------- */
  const normDevice = (s) => String(s ?? "").replace(/\s+/g, "").toUpperCase();
  const DEVICE_RE = /^[0-9A-F]{4}(-[0-9A-F]{4}){4}$/;
  const isCanonicalDevice = (s) => typeof s === "string" && DEVICE_RE.test(s);
  // Accepts the code with or without hyphens/spaces; returns canonical or null.
  function canonicalDevice(s) {
    const hex = normDevice(s).replace(/-/g, "");
    if (!/^[0-9A-F]{20}$/.test(hex)) return null;
    return hex.match(/.{4}/g).join("-");
  }

  /* ---------- plan + hardware fingerprint ---------- */
  // hw is an opaque fingerprint hash string as shown in the customer device
  // code info (hex / base64url style). Whitespace from pasting is stripped;
  // case is preserved (base64 hashes are case-sensitive). Anything else —
  // too short, too long, or characters a hash cannot contain — is refused
  // at issue time and rejected at verify time, even when correctly signed.
  const HW_RE = /^[A-Za-z0-9][A-Za-z0-9._:\-]{7,127}$/;
  function normalizeHw(s) {
    if (s === undefined || s === null) return null;
    const t = String(s).replace(/\s+/g, "");
    return t === "" ? null : t;
  }
  const isValidHw = (s) => typeof s === "string" && HW_RE.test(s);
  // Plan of a payload / client record / activation record. Records and
  // LIC2 codes from before plans existed have no pl and mean "term".
  function planOf(o) {
    if (!o || typeof o !== "object") return "term";
    const pl = o.pl ?? o.plan;
    return pl === "lifetime" ? "lifetime" : "term";
  }
  const isLifetime = (o) => planOf(o) === "lifetime";

  /* ---------- feature gating (f/fv) + configurable default plans ---------- */
  // Returns the canonical feature list, or null for invalid input. Input may
  // be any order / contain duplicates (toggle state); output never does.
  function normalizeFeatures(input) {
    if (!Array.isArray(input)) return null;
    if (input.some((f) => !FEATURES.includes(f))) return null;
    return FEATURES.filter((f) => input.includes(f));
  }
  // Strict check for a signed payload / stored record: exact canonical form.
  // Legacy lists (no fv) may name only the three features that existed then.
  function isValidFeatures(f, fv) {
    if (fv !== undefined && fv !== null && fv !== FEATURE_VERSION) return false;
    if (!Array.isArray(f)) return false;
    const allowed = fv === FEATURE_VERSION ? FEATURES : LEGACY_FEATURES;
    if (f.some((x) => !allowed.includes(x))) return false;
    const n = allowed.filter((x) => f.includes(x));
    return n.length === f.length && n.every((v, i) => v === f[i]);
  }
  /*
   * Effective open-feature list for a stored/signed f, or null when f is
   * absent (issued before gating: everything stays open). A legacy f
   * (no fv) locked only sync/reports/shortages, so every newer feature is
   * open; a current f (fv:2) is exact. Invalid input fails closed ([]).
   */
  function effectiveFeatures(f, fv) {
    if (f === undefined || f === null) return null;
    if (!isValidFeatures(f, fv)) return [];
    if (fv === FEATURE_VERSION) return f.slice();
    return FEATURES.filter((x) => !LEGACY_FEATURES.includes(x) || f.includes(x));
  }
  // Features of a payload / client / activation record. null = issued before
  // feature gating (no f recorded): every feature stays available.
  function featuresOf(o) {
    if (!o || typeof o !== "object") return null;
    return effectiveFeatures(o.f ?? o.features, o.fv ?? o.featureVersion);
  }
  function hasFeature(o, feature) {
    if (!FEATURES.includes(feature)) return false;
    const f = featuresOf(o);
    return f === null ? true : f.includes(feature);
  }
  /*
   * Configurable default plans: editable presets (plan + duration + feature
   * toggles) the owner applies at activation time, then may still adjust
   * per customer. They carry no price field; the free promo is limited by
   * duration and features, not by a price. Every preset is a starting
   * point the owner can edit or delete.
   */
  function seedDefaultPlans() {
    const all = FEATURES.slice();
    return [
      { id: "free-limited-promo", name: "عرض مجاني محدود: شهر واحد",
        plan: "term", n: 1, unit: "month", fv: FEATURE_VERSION,
        features: ["inventory", "customers", "repairs"] },
      { id: "example-3m-no-sync", name: "مثال قابل للتعديل: 3 أشهر دون مزامنة",
        plan: "term", n: 3, unit: "month", fv: FEATURE_VERSION,
        features: all.filter((f) => f !== "sync") },
      { id: "full-12m", name: "الكامل: سنة بكل المزايا",
        plan: "term", n: 12, unit: "month", fv: FEATURE_VERSION, features: all },
      { id: "lifetime-full", name: "مدى الحياة: كل المزايا",
        plan: "lifetime", n: null, unit: null, fv: FEATURE_VERSION,
        features: FEATURES.slice() },
    ];
  }
  function isValidDefaultPlan(p) {
    if (!p || typeof p !== "object" || Array.isArray(p)) return false;
    if (typeof p.name !== "string" || !p.name.trim() || p.name.length > 120) return false;
    if (!PLANS.includes(p.plan)) return false;
    if (!isValidFeatures(p.features, p.fv)) return false;
    if (p.plan === "lifetime") return true;
    return Number.isInteger(p.n) && p.n >= 1 && p.n <= 999 && DUR_UNITS.includes(p.unit);
  }
  // Sanitises a stored list; returns null when the shape is not trustworthy
  // (caller then refuses the file / falls back to the seed, never guesses).
  // A legacy preset (no fv) is migrated to its effective feature list, so
  // applying it never locks the eight newer features by accident; a current
  // preset (fv:2) keeps its exact toggles.
  function normalizeDefaultPlans(list) {
    if (!Array.isArray(list) || list.length > 50) return null;
    const out = [];
    for (const p of list) {
      if (!isValidDefaultPlan(p)) return null;
      out.push({ id: typeof p.id === "string" && p.id ? p.id : "plan-" + (out.length + 1),
                 name: p.name.trim(), plan: p.plan,
                 n: p.plan === "lifetime" ? null : p.n,
                 unit: p.plan === "lifetime" ? null : p.unit,
                 fv: FEATURE_VERSION,
                 features: effectiveFeatures(p.features, p.fv) });
    }
    return out;
  }

  /* ---------- local dates (YYYY-MM-DD) ---------- */
  const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
  function fmtDate(d) {
    return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
  }
  function parseDateStrict(s) {
    if (typeof s !== "string" || !DATE_RE.test(s)) return null;
    const [y, m, d] = s.split("-").map(Number);
    const dt = new Date(y, m - 1, d);
    if (dt.getFullYear() !== y || dt.getMonth() !== m - 1 || dt.getDate() !== d) return null;
    return dt;
  }
  const isValidDateStr = (s) => parseDateStrict(s) !== null;
  function startOfDayMs(dateStr) {
    const dt = parseDateStrict(dateStr);
    return dt ? dt.getTime() : null;
  }
  const localDateStr = (ms) => fmtDate(new Date(ms));

  /* ---------- payload build / validate ---------- */
  function buildPayloadV2(input) {
    const device = canonicalDevice(input.device);
    if (!device) throw fail("device-format", "صيغة كود الجهاز غير صحيحة");
    const name = String(input.name ?? "").trim();
    if (!name || name.length > 200) throw fail("name", "اسم صاحب الترخيص غير صالح");
    const issuedMs = input.issuedMs ?? Date.now();
    if (!Number.isInteger(issuedMs) || issuedMs <= 0) throw fail("issued-ms", "وقت الإصدار غير صالح");
    const issuedDate = input.issuedDate ?? localDateStr(issuedMs);
    if (!isValidDateStr(issuedDate) || localDateStr(issuedMs) !== issuedDate) {
      throw fail("issued-date", "تاريخ الإصدار لا يطابق وقت الإصدار");
    }
    const plan = input.plan ?? input.pl ?? "term";
    if (!PLANS.includes(plan)) throw fail("plan", "خطة الترخيص غير صالحة");
    const hw = normalizeHw(input.hw);
    if (hw !== null && !isValidHw(hw)) {
      throw fail("hardware", "بصمة العتاد غير صالحة. انسخها كما تظهر في معلومات كود جهاز العميل.");
    }
    // Feature gating is always signed into new codes. Unspecified means the
    // full set (previous behaviour); an explicit list, even empty, is exact.
    const features = normalizeFeatures(input.features ?? input.f ?? FEATURES);
    if (features === null) throw fail("features", "قائمة المزايا غير صالحة");
    // Lifetime always carries the sentinel expiry, whatever date was passed;
    // a term license must carry a real expiry and never the sentinel.
    const expiryDate = plan === "lifetime" ? LIFETIME_EXPIRY : input.expiryDate;
    if (!isValidDateStr(expiryDate) || expiryDate <= issuedDate) {
      throw fail("expiry-date", "تاريخ الانتهاء غير صالح");
    }
    if (plan === "term" && expiryDate >= LIFETIME_EXPIRY) {
      throw fail("expiry-date", "تاريخ انتهاء الاشتراك محدد المدة غير صالح");
    }
    const k = input.seq, p = input.prevK ?? 0;
    if (!Number.isInteger(k) || k < 1 || !Number.isInteger(p) || p !== k - 1) {
      throw fail("sequence", "تسلسل التفعيل غير صالح");
    }
    const nonce = input.nonceBytes ? new Uint8Array(input.nonceBytes) : globalThis.crypto.getRandomValues(new Uint8Array(16));
    if (nonce.length !== 16) throw fail("nonce", "قيمة عشوائية غير صالحة");
    const payload = {
      v: 2, d: device, n: name, i: issuedDate, e: expiryDate, k,
      t: issuedMs, x: startOfDayMs(expiryDate), nonce: b64u(nonce), p, pl: plan,
    };
    if (hw !== null) payload.hw = hw; // optional: absent, never null/empty
    payload.f = features;
    payload.fv = FEATURE_VERSION; // f is exact over all 11 features
    return payload;
  }

  // Returns a list of consistency error codes; empty means consistent.
  function validatePayload(o, prefixVersion) {
    const errs = [];
    if (!o || typeof o !== "object" || Array.isArray(o)) return ["payload"];
    // LIC2 field sets: pre-plan codes (no pl/hw/f, implicit term, all
    // features), plan codes (pl, hw optional), legacy gated codes (pl+f,
    // f over the old three features), and current codes (pl+f+fv, f exact
    // over all 11). hw/f/fv without pl, fv without f, or any other field,
    // is invalid.
    const v2Base = ["v", "d", "n", "i", "e", "k", "t", "x", "nonce", "p"];
    const expectedSets = prefixVersion === 2
      ? [v2Base, [...v2Base, "pl"], [...v2Base, "pl", "hw"],
         [...v2Base, "pl", "f"], [...v2Base, "pl", "hw", "f"],
         [...v2Base, "pl", "f", "fv"], [...v2Base, "pl", "hw", "f", "fv"]]
      : [["v", "d", "n", "i", "e", "k"]];
    const keys = Object.keys(o).sort();
    const fieldsOk = expectedSets.some((set) => {
      const sorted = set.slice().sort();
      return keys.length === sorted.length && keys.every((key, idx) => key === sorted[idx]);
    });
    if (!fieldsOk) errs.push("fields");
    if (o.v !== prefixVersion) errs.push("version");
    if (typeof o.d !== "string" || !o.d || o.d.length > 128 || /\s/.test(o.d)) errs.push("device");
    else if (prefixVersion === 2 && !isCanonicalDevice(o.d)) errs.push("device-format");
    if (typeof o.n !== "string" || !o.n.trim() || o.n.length > 200) errs.push("name");
    if (!isValidDateStr(o.i)) errs.push("issued-date");
    if (!isValidDateStr(o.e)) errs.push("expiry-date");
    if (isValidDateStr(o.i) && isValidDateStr(o.e) && o.e <= o.i) errs.push("expiry-date");
    if (!Number.isInteger(o.k) || o.k < 1) errs.push("sequence");
    if (prefixVersion === 2) {
      if (!Number.isInteger(o.t) || o.t <= 0) errs.push("issued-ms");
      else if (isValidDateStr(o.i) && localDateStr(o.t) !== o.i) errs.push("issued-ms-mismatch");
      if (!Number.isInteger(o.x) || o.x <= 0) errs.push("expiry-ms");
      else if (isValidDateStr(o.e) && o.x !== startOfDayMs(o.e)) errs.push("expiry-ms-mismatch");
      if (Number.isInteger(o.t) && Number.isInteger(o.x) && o.x <= o.t) errs.push("expiry-ms-mismatch");
      if (!Number.isInteger(o.p) || o.p !== o.k - 1) errs.push("prev-sequence");
      try { if (unb64u(o.nonce).length !== 16) errs.push("nonce"); }
      catch (e) { errs.push("nonce"); }
      // Plan / hardware / sentinel-expiry consistency. Absent pl means a
      // pre-plan code and is treated as term; it must not carry the
      // lifetime sentinel either.
      if (o.pl !== undefined && !PLANS.includes(o.pl)) errs.push("plan");
      if (o.hw !== undefined && !isValidHw(o.hw)) errs.push("hardware");
      if (o.f !== undefined && !isValidFeatures(o.f, o.fv)) errs.push("features");
      if (o.fv !== undefined && o.fv !== FEATURE_VERSION) errs.push("features");
      if (isValidDateStr(o.e)) {
        if (o.pl === "lifetime" && o.e !== LIFETIME_EXPIRY) errs.push("plan-expiry");
        if (o.pl !== "lifetime" && o.e >= LIFETIME_EXPIRY) errs.push("plan-expiry");
      }
    }
    return [...new Set(errs)];
  }

  /* ---------- sign / verify ---------- */
  const signingInput = (version, payloadSegment) =>
    enc.encode(version === 2 ? "LIC2." + payloadSegment : payloadSegment);

  async function signLicense(payload, privateKey) {
    const version = payload && payload.v;
    if (version !== 1 && version !== 2) throw fail("version", "إصدار ترخيص غير مدعوم");
    const errs = validatePayload(payload, version);
    if (errs.length) throw fail("inconsistent", "بيانات الترخيص غير متسقة: " + errs.join(","));
    const segment = b64u(enc.encode(JSON.stringify(payload)));
    const sig = await subtle().sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, signingInput(version, segment));
    return "LIC" + version + "." + segment + "." + b64u(sig);
  }

  // Extract a license from pasted text (e.g. a whole WhatsApp message).
  function extractLicense(text) {
    const m = /LIC[12]\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/.exec(String(text ?? "").replace(/\s+/g, ""));
    return m ? m[0] : null;
  }

  /*
   * verifyLicense(text, publicJwk, {expectedDevice, expectedHw, nowMs})
   * -> {ok:true, version, payload, warnings[]}
   *  | {ok:false, version?, payload?, reason, errors?}
   * reason: format | signature | inconsistent | device-mismatch
   *       | hardware-mismatch
   * warnings may include "lifetime" and "hardware-bound": a lifetime
   * license is bound to one hardware unit; changed hardware makes it
   * invalid and the customer must subscribe again.
   */
  async function verifyLicense(text, publicJwk, opts) {
    opts = opts || {};
    const clean = extractLicense(text);
    if (!clean || clean.length > MAX_LICENSE_CHARS) return { ok: false, reason: "format" };
    const [prefix, segment, sigSegment] = clean.split(".");
    const version = prefix === "LIC2" ? 2 : 1;
    let sig, payloadBytes;
    try {
      sig = unb64u(sigSegment);
      payloadBytes = unb64u(segment);
    } catch (e) { return { ok: false, version, reason: "format" }; }
    if (sig.length !== 64 || payloadBytes.length > 2048) return { ok: false, version, reason: "format" };
    let pub;
    try {
      pub = await subtle().importKey("jwk", publicJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    } catch (e) { return { ok: false, version, reason: "format" }; }
    const good = await subtle().verify({ name: "ECDSA", hash: "SHA-256" }, pub, sig, signingInput(version, segment));
    if (!good) return { ok: false, version, reason: "signature" };
    let payload;
    try { payload = JSON.parse(dec.decode(payloadBytes)); }
    catch (e) { return { ok: false, version, reason: "format" }; }
    const errors = validatePayload(payload, version);
    if (errors.length) return { ok: false, version, payload, reason: "inconsistent", errors };
    const warnings = [];
    if (version === 1 && !isCanonicalDevice(payload.d)) warnings.push("device-format");
    const nowMs = opts.nowMs ?? Date.now();
    if (version === 2 && payload.t > nowMs + 24 * 3600e3) warnings.push("issued-in-future");
    if (!isLifetime(payload) && payload.e <= localDateStr(nowMs)) warnings.push("expired");
    if (isLifetime(payload)) warnings.push("lifetime");
    if (payload.hw) warnings.push("hardware-bound");
    if (opts.expectedDevice) {
      const want = canonicalDevice(opts.expectedDevice) || normDevice(opts.expectedDevice);
      const got = canonicalDevice(payload.d) || normDevice(payload.d);
      if (want !== got) return { ok: false, version, payload, reason: "device-mismatch", warnings };
    }
    const expectedHw = normalizeHw(opts.expectedHw);
    if (expectedHw !== null && payload.hw && expectedHw !== payload.hw) {
      return { ok: false, version, payload, reason: "hardware-mismatch", warnings };
    }
    return { ok: true, version, payload, warnings };
  }

  /* ---------- private-key wrap (PBKDF2 + AES-GCM) ---------- */
  async function deriveWrapKey(password, salt, iterations) {
    const km = await subtle().importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
    return subtle().deriveKey(
      { name: "PBKDF2", salt, iterations, hash: "SHA-256" }, km,
      { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }

  function wrapParams(wrapped) {
    if (!wrapped || typeof wrapped !== "object") throw fail("wrap", "بيانات المفتاح غير صالحة");
    if (wrapped.v === undefined) {
      return { version: 1, iterations: PBKDF2_ITERATIONS_V1, needsMigration: true };
    }
    if (wrapped.v !== WRAP_VERSION || wrapped.kdf !== "PBKDF2-SHA-256") {
      throw fail("wrap-version", "إصدار حماية المفتاح غير مدعوم");
    }
    // Bounds stop a tampered iteration count from hanging unlock (DoS) or
    // silently weakening the KDF below the legacy strength.
    if (!Number.isInteger(wrapped.iter) || wrapped.iter < PBKDF2_ITERATIONS_V1 || wrapped.iter > 2000000) {
      throw fail("wrap-iterations", "معاملات حماية المفتاح غير صالحة");
    }
    return { version: 2, iterations: wrapped.iter, needsMigration: wrapped.iter < PBKDF2_ITERATIONS_V2 };
  }

  async function wrapPrivateJwk(privateJwk, password) {
    if (!privateJwk || privateJwk.kty !== "EC" || privateJwk.crv !== "P-256" || typeof privateJwk.d !== "string") {
      throw fail("wrap", "المفتاح غير صالح");
    }
    const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveWrapKey(password, salt, PBKDF2_ITERATIONS_V2);
    const ct = await subtle().encrypt(
      { name: "AES-GCM", iv, additionalData: enc.encode(WRAP_AAD) }, key,
      enc.encode(JSON.stringify(privateJwk)));
    return { v: WRAP_VERSION, kdf: "PBKDF2-SHA-256", iter: PBKDF2_ITERATIONS_V2, s: b64u(salt), i: b64u(iv), d: b64u(ct) };
  }

  // Throws on wrong password / corrupt wrap. Returns the JWK plus migration info.
  async function unwrapPrivateJwk(wrapped, password) {
    const params = wrapParams(wrapped);
    const salt = unb64u(wrapped.s), iv = unb64u(wrapped.i), ct = unb64u(wrapped.d);
    if (salt.length < 16 || salt.length > 32 || iv.length !== 12 || ct.length < 32) {
      throw fail("wrap", "بيانات المفتاح غير صالحة");
    }
    const key = await deriveWrapKey(password, salt, params.iterations);
    const algo = { name: "AES-GCM", iv };
    if (params.version === 2) algo.additionalData = enc.encode(WRAP_AAD);
    const pt = await subtle().decrypt(algo, key, ct); // throws on wrong password
    const jwk = JSON.parse(dec.decode(pt));
    if (!jwk || jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.d !== "string") {
      throw fail("wrap", "المفتاح المسترجع غير صالح");
    }
    return { jwk, version: params.version, iterations: params.iterations, needsMigration: params.needsMigration };
  }

  /*
   * Fail-closed key vault. The private key exists in memory only while the
   * vault is unlocked. Any integrity failure (checksum mismatch, corrupt
   * data/backup), wrong-password lockout, idle timeout, or manual lock must
   * call lock(), which drops the key reference; sign() then refuses until a
   * correct password unlocks again. Locking never touches stored records or
   * the wrapped key blob — it only clears memory.
   */
  function createVault() {
    let key = null;
    let locked = true;
    let lockReason = "initial";
    return {
      get locked() { return locked; },
      get lockReason() { return lockReason; },
      get hasKey() { return key !== null; },
      unlock(privateKey) {
        if (!privateKey) throw fail("vault", "لا يوجد مفتاح للفتح");
        key = privateKey;
        locked = false;
        lockReason = null;
      },
      lock(reason) {
        key = null;
        locked = true;
        lockReason = reason || "manual";
      },
      async sign(payload) {
        if (locked || !key) throw fail("vault-locked", "الأداة مقفولة. اكتب كلمة السر أولًا.");
        return signLicense(payload, key);
      },
    };
  }

  /* ---------- wrong-password throttling (persisted in state.auth) ---------- */
  const LOCKOUT_AFTER = 3;
  const LOCKOUT_BASE_MS = 30000;
  const LOCKOUT_MAX_MS = 15 * 60e3;
  function normalizeAuth(auth, nowMs) {
    const a = auth && typeof auth === "object" ? auth : {};
    const fails = Number.isInteger(a.fails) && a.fails > 0 ? a.fails : 0;
    let lockUntil = Number.isFinite(a.lockUntil) ? a.lockUntil : 0;
    const now = nowMs ?? Date.now();
    if (lockUntil > now + LOCKOUT_MAX_MS) lockUntil = now + LOCKOUT_MAX_MS; // clock moved backwards
    return { fails, lockUntil };
  }
  function checkLockout(auth, nowMs) {
    const a = normalizeAuth(auth, nowMs);
    const remainingMs = Math.max(0, a.lockUntil - (nowMs ?? Date.now()));
    return { locked: remainingMs > 0, remainingMs, fails: a.fails };
  }
  function registerFailure(auth, nowMs) {
    const now = nowMs ?? Date.now();
    const a = normalizeAuth(auth, now);
    a.fails += 1;
    const delayMs = a.fails < LOCKOUT_AFTER
      ? 0
      : Math.min(LOCKOUT_BASE_MS * Math.pow(2, a.fails - LOCKOUT_AFTER), LOCKOUT_MAX_MS);
    a.lockUntil = delayMs ? now + delayMs : 0;
    return { auth: a, fails: a.fails, delayMs, lockUntil: a.lockUntil };
  }
  const registerSuccess = () => ({ fails: 0, lockUntil: 0 });

  /* ---------- client records: revoke / chain / duplicates ---------- */
  const isRevoked = (client) => !!(client && client.revoked && client.revoked.at);
  function canIssue(client) {
    if (isRevoked(client)) return { ok: false, reason: "revoked" };
    return { ok: true };
  }
  function nextChain(client) {
    const acts = client && Array.isArray(client.acts) ? client.acts : [];
    let max = 0;
    acts.forEach((a, idx) => {
      const seq = a && Number.isInteger(a.seq) ? a.seq : idx + 1;
      if (seq > max) max = seq;
    });
    return { seq: max + 1, prevK: max };
  }
  function duplicateDevices(clients) {
    const groups = new Map();
    for (const c of clients || []) {
      if (!c || typeof c.device !== "string") continue;
      const key = canonicalDevice(c.device) || normDevice(c.device);
      if (!key) continue;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(c);
    }
    return [...groups.entries()]
      .filter(([, list]) => list.length > 1)
      .map(([device, list]) => ({ device, clients: list }));
  }

  /* ---------- data-file wrapper with checksum ---------- */
  function canonicalJson(value) {
    if (value === null || typeof value !== "object") return JSON.stringify(value);
    if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
  }
  async function sha256Hex(text) {
    const digest = await subtle().digest("SHA-256", enc.encode(text));
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  function validateStateShape(state) {
    if (!state || typeof state !== "object" || Array.isArray(state)) return false;
    const pub = state.pub;
    if (!pub || pub.kty !== "EC" || pub.crv !== "P-256" || typeof pub.x !== "string" || typeof pub.y !== "string") return false;
    const w = state.wrapped;
    if (!w || typeof w.s !== "string" || typeof w.i !== "string" || typeof w.d !== "string") return false;
    if (!Array.isArray(state.clients)) return false;
    if (state.defaultPlans !== undefined && normalizeDefaultPlans(state.defaultPlans) === null) return false;
    return state.clients.every((c) => c && typeof c === "object" && typeof c.device === "string" && typeof c.name === "string"
      && (c.plan === undefined || PLANS.includes(c.plan))
      && (c.hw === undefined || c.hw === null || isValidHw(c.hw))
      && (c.features === undefined || c.features === null || isValidFeatures(c.features, c.fv))
      && (c.fv === undefined || c.fv === null || c.fv === FEATURE_VERSION));
  }
  async function wrapDataFile(state) {
    if (!validateStateShape(state)) throw fail("state", "بيانات الأداة غير صالحة");
    const body = { format: DATA_FORMAT, version: DATA_VERSION, data: state };
    const checksum = await sha256Hex(canonicalJson(body));
    return { format: DATA_FORMAT, version: DATA_VERSION, checksum, data: state };
  }
  /*
   * unwrapDataFile(parsed) -> {state, legacy, version}
   * Throws code "corrupt" (checksum mismatch), "unsupported" (newer wrapper),
   * or "invalid" (not a data file / backup at all).
   */
  async function unwrapDataFile(parsed) {
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw fail("invalid", "الملف ليس نسخة احتياطية صالحة");
    }
    if (parsed.format === DATA_FORMAT) {
      if (parsed.version !== DATA_VERSION) throw fail("unsupported", "إصدار ملف البيانات غير مدعوم");
      if (typeof parsed.checksum !== "string" || !/^[0-9a-f]{64}$/.test(parsed.checksum)) {
        throw fail("corrupt", "بصمة التحقق مفقودة أو تالفة");
      }
      const expected = await sha256Hex(canonicalJson({ format: parsed.format, version: parsed.version, data: parsed.data }));
      let diff = 0;
      for (let i = 0; i < 64; i++) diff |= expected.charCodeAt(i) ^ parsed.checksum.charCodeAt(i);
      if (diff !== 0) throw fail("corrupt", "بصمة التحقق لا تطابق محتوى الملف");
      if (!validateStateShape(parsed.data)) throw fail("invalid", "محتوى ملف البيانات غير صالح");
      return { state: parsed.data, legacy: false, version: parsed.version };
    }
    if (validateStateShape(parsed)) return { state: parsed, legacy: true, version: 1 };
    throw fail("invalid", "الملف ليس نسخة احتياطية صالحة");
  }

  return {
    PBKDF2_ITERATIONS_V1, PBKDF2_ITERATIONS_V2, WRAP_VERSION,
    DATA_FORMAT, DATA_VERSION, LOCKOUT_AFTER, LOCKOUT_MAX_MS,
    PLANS, LIFETIME_EXPIRY, FEATURES, LEGACY_FEATURES, FEATURE_VERSION, DUR_UNITS,
    b64u, unb64u,
    normDevice, canonicalDevice, isCanonicalDevice,
    normalizeHw, isValidHw, planOf, isLifetime,
    normalizeFeatures, isValidFeatures, effectiveFeatures, featuresOf, hasFeature,
    seedDefaultPlans, isValidDefaultPlan, normalizeDefaultPlans,
    fmtDate, parseDateStrict, isValidDateStr, startOfDayMs, localDateStr,
    buildPayloadV2, validatePayload, signLicense, extractLicense, verifyLicense,
    deriveWrapKey, wrapParams, wrapPrivateJwk, unwrapPrivateJwk, createVault,
    normalizeAuth, checkLockout, registerFailure, registerSuccess,
    isRevoked, canIssue, nextChain, duplicateDevices,
    canonicalJson, sha256Hex, validateStateShape, wrapDataFile, unwrapDataFile,
  };
});
