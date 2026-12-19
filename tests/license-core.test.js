"use strict";
/* Adversarial tests for app/license-core.js. Run: npm test (node --test tests/) */
const test = require("node:test");
const assert = require("node:assert/strict");
const core = require("../app/license-core.js");

const enc = new TextEncoder();
const DEVICE = "0123-4567-89AB-CDEF-0123";
const OTHER_DEVICE = "FEDC-BA98-7654-3210-FEDC";

let kp, pubJwk, privJwk;
test.before(async () => {
  kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const pub = await crypto.subtle.exportKey("jwk", kp.publicKey);
  pubJwk = { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y };
  privJwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
});

function v2Payload(overrides) {
  const issuedMs = new Date(2026, 0, 15, 10, 30, 0).getTime(); // local
  return core.buildPayloadV2(Object.assign({
    device: DEVICE, name: "عميل اختبار", issuedMs,
    expiryDate: "2027-01-15", seq: 3, prevK: 2,
  }, overrides || {}));
}
// Sign an arbitrary (possibly inconsistent) payload the way the tool would,
// to prove consistency checks reject even correctly-signed bad payloads.
async function signRaw(payload, version) {
  const segment = core.b64u(enc.encode(JSON.stringify(payload)));
  const input = enc.encode(version === 2 ? "LIC2." + segment : segment);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, input);
  return "LIC" + version + "." + segment + "." + core.b64u(sig);
}

test("LIC2 round-trip: fields, nonce, expiry-ms, chain", async () => {
  const p = v2Payload();
  assert.equal(p.v, 2);
  assert.equal(p.d, DEVICE);
  assert.equal(p.i, "2026-01-15");
  assert.equal(p.x, new Date(2027, 0, 15).getTime()); // start of expiry day, local
  assert.equal(core.unb64u(p.nonce).length, 16);
  assert.equal(p.p, 2);
  const lic = await core.signLicense(p, kp.privateKey);
  assert.match(lic, /^LIC2\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  const r = await core.verifyLicense(lic, pubJwk, { expectedDevice: DEVICE, nowMs: p.t });
  assert.equal(r.ok, true);
  assert.equal(r.version, 2);
  assert.deepEqual(r.payload, p);
  // Nonces differ between issues of otherwise identical payloads.
  assert.notEqual(v2Payload().nonce, v2Payload().nonce);
  // Pasted inside a WhatsApp message, the license is still found.
  const pasted = await core.verifyLicense("أهلًا\nكود التفعيل:\n" + lic + "\nشكرًا", pubJwk, { nowMs: p.t });
  assert.equal(pasted.ok, true);
});

test("edited payload fails signature (expiry, name, sequence)", async () => {
  const lic = await core.signLicense(v2Payload(), kp.privateKey);
  const [, segment, sig] = lic.split(".");
  const payload = JSON.parse(new TextDecoder().decode(core.unb64u(segment)));
  for (const edit of [{ e: "2030-01-15" }, { n: "اسم آخر" }, { k: 99, p: 98 }, { d: OTHER_DEVICE }]) {
    const forged = "LIC2." + core.b64u(enc.encode(JSON.stringify({ ...payload, ...edit }))) + "." + sig;
    const r = await core.verifyLicense(forged, pubJwk);
    assert.equal(r.ok, false, JSON.stringify(edit));
    assert.equal(r.reason, "signature");
  }
  // Flipped signature character, truncated code, wrong prefix.
  const badSig = "LIC2." + segment + "." + (sig[0] === "A" ? "B" : "A") + sig.slice(1);
  assert.equal((await core.verifyLicense(badSig, pubJwk)).ok, false);
  assert.equal((await core.verifyLicense(lic.slice(0, -4), pubJwk)).ok, false);
  assert.equal((await core.verifyLicense(lic.replace("LIC2", "LIC1"), pubJwk)).ok, false);
  assert.equal((await core.verifyLicense("ليس ترخيصًا", pubJwk)).reason, "format");
});

test("wrong device is rejected; device format enforced for LIC2", async () => {
  const lic = await core.signLicense(v2Payload(), kp.privateKey);
  const r = await core.verifyLicense(lic, pubJwk, { expectedDevice: OTHER_DEVICE });
  assert.equal(r.ok, false);
  assert.equal(r.reason, "device-mismatch");
  // Same device typed without hyphens / lowercase still matches.
  const ok = await core.verifyLicense(lic, pubJwk, { expectedDevice: DEVICE.replace(/-/g, "").toLowerCase() });
  assert.equal(ok.ok, true);
  // Correctly signed but non-canonical device in a v2 payload: rejected.
  const bad = { ...v2Payload(), d: "not-a-device" };
  const r2 = await core.verifyLicense(await signRaw(bad, 2), pubJwk);
  assert.equal(r2.ok, false);
  assert.equal(r2.reason, "inconsistent");
  assert.ok(r2.errors.includes("device-format"));
  assert.equal(core.canonicalDevice("0123456789abcdef0123"), DEVICE);
  assert.equal(core.canonicalDevice("0123 4567 89ab cdef 0123"), DEVICE);
  assert.equal(core.canonicalDevice("XYZ"), null);
});

test("LIC1 compatibility: legacy codes still verify", async () => {
  const v1 = { v: 1, d: DEVICE, n: "عميل قديم", i: "2025-06-01", e: "2026-06-01", k: 1 };
  const lic = await signRaw(v1, 1);
  const r = await core.verifyLicense(lic, pubJwk, { expectedDevice: DEVICE, nowMs: new Date(2025, 6, 1).getTime() });
  assert.equal(r.ok, true);
  assert.equal(r.version, 1);
  assert.deepEqual(r.payload, v1);
  // Tampered v1 fails; v1 payload under LIC2 prefix fails.
  const [, segment, sig] = lic.split(".");
  const forged = "LIC1." + core.b64u(enc.encode(JSON.stringify({ ...v1, e: "2030-06-01" }))) + "." + sig;
  assert.equal((await core.verifyLicense(forged, pubJwk)).reason, "signature");
  assert.equal((await core.verifyLicense("LIC2." + segment + "." + sig, pubJwk)).ok, false);
  // Legacy code with a non-canonical device (typed by hand years ago):
  // authentic, but flagged with a warning instead of rejected.
  const legacyOdd = await signRaw({ ...v1, d: "OLDDEVICE1" }, 1);
  const r2 = await core.verifyLicense(legacyOdd, pubJwk, { nowMs: new Date(2025, 6, 1).getTime() });
  assert.equal(r2.ok, true);
  assert.ok(r2.warnings.includes("device-format"));
});

test("LIC2 consistency tampering is rejected even when signed", async () => {
  const base = v2Payload();
  const cases = [
    [{ x: base.x + 864e5 }, "expiry-ms-mismatch"],          // expiry ms moved a day
    [{ x: base.x + 3600e3 }, "expiry-ms-mismatch"],         // expiry ms not start-of-day
    [{ t: base.t + 864e5 }, "issued-ms-mismatch"],          // issued ms vs issued date
    [{ e: "2026-01-15" }, "expiry-date"],                   // expiry not after issue
    [{ p: 0 }, "prev-sequence"],                            // chain broken
    [{ p: 3 }, "prev-sequence"],
    [{ k: 0, p: -1 }, "sequence"],
    [{ nonce: core.b64u(new Uint8Array(8)) }, "nonce"],     // short nonce
    [{ extra: 1 }, "fields"],                               // unexpected field
    [{ i: "2026-02-30" }, "issued-date"],                   // impossible calendar date
  ];
  for (const [edit, code] of cases) {
    const lic = await signRaw({ ...base, ...edit }, 2);
    const r = await core.verifyLicense(lic, pubJwk);
    assert.equal(r.ok, false, JSON.stringify(edit));
    assert.equal(r.reason, "inconsistent", JSON.stringify(edit));
    assert.ok(r.errors.includes(code), JSON.stringify(edit) + " -> " + r.errors.join(","));
  }
  const missing = { ...base }; delete missing.nonce;
  const r = await core.verifyLicense(await signRaw(missing, 2), pubJwk);
  assert.equal(r.ok, false);
  assert.ok(r.errors.includes("fields"));
});

test("backup wrapper: checksum detects corruption, legacy accepted", async () => {
  const state = {
    v: 2, pub: pubJwk,
    wrapped: { v: 2, kdf: "PBKDF2-SHA-256", iter: 600000, s: "AAAA", i: "AAAA", d: "AAAA" },
    clients: [{ id: "c1", device: DEVICE, name: "عميل", phone: "", acts: [] }],
    lastBackup: null, dirty: false,
  };
  const wrappedFile = await core.wrapDataFile(state);
  assert.equal(wrappedFile.format, "license-tool-data");
  assert.match(wrappedFile.checksum, /^[0-9a-f]{64}$/);
  const ok = await core.unwrapDataFile(JSON.parse(JSON.stringify(wrappedFile)));
  assert.equal(ok.legacy, false);
  assert.deepEqual(ok.state.clients, state.clients);

  // Key order in the file does not matter (canonical JSON).
  const reordered = JSON.parse(JSON.stringify(wrappedFile));
  reordered.data = Object.fromEntries(Object.entries(reordered.data).reverse());
  assert.equal((await core.unwrapDataFile(reordered)).legacy, false);

  // Any content edit without a new checksum is refused as corrupt.
  for (const mutate of [
    (f) => { f.data.clients[0].name = "معدّل"; },
    (f) => { f.data.clients.push({ id: "x", device: OTHER_DEVICE, name: "مزيف", acts: [] }); },
    (f) => { f.data.wrapped.d = "BBBB"; },
    (f) => { f.version = 3; },
    (f) => { delete f.checksum; },
  ]) {
    const f = JSON.parse(JSON.stringify(wrappedFile));
    mutate(f);
    await assert.rejects(core.unwrapDataFile(f), (e) => e.code === "corrupt" || e.code === "unsupported");
  }
  // Legacy bare state (pre-wrapper data.json / backup) is accepted once.
  const legacy = await core.unwrapDataFile(JSON.parse(JSON.stringify(state)));
  assert.equal(legacy.legacy, true);
  assert.deepEqual(legacy.state.clients, state.clients);
  // Garbage is neither.
  await assert.rejects(core.unwrapDataFile({ hello: 1 }), (e) => e.code === "invalid");
  await assert.rejects(core.unwrapDataFile(null), (e) => e.code === "invalid");
});

test("revoke-local blocks issuing until unrevoked; chain + duplicates", () => {
  const client = { id: "c1", device: DEVICE, name: "عميل", acts: [{ seq: 1 }, { seq: 2 }] };
  assert.deepEqual(core.nextChain(client), { seq: 3, prevK: 2 });
  assert.deepEqual(core.nextChain({ acts: [] }), { seq: 1, prevK: 0 });
  assert.deepEqual(core.nextChain(null), { seq: 1, prevK: 0 });
  assert.equal(core.canIssue(client).ok, true);
  assert.equal(core.canIssue(null).ok, true); // brand-new client
  client.revoked = { at: "2026-01-20", reason: "عدم السداد" };
  assert.equal(core.isRevoked(client), true);
  assert.deepEqual(core.canIssue(client), { ok: false, reason: "revoked" });
  client.revoked = null;
  assert.equal(core.canIssue(client).ok, true);

  const dupes = core.duplicateDevices([
    { id: "a", device: DEVICE, name: "أ" },
    { id: "b", device: DEVICE.replace(/-/g, "").toLowerCase(), name: "ب" },
    { id: "c", device: OTHER_DEVICE, name: "ج" },
  ]);
  assert.equal(dupes.length, 1);
  assert.equal(dupes[0].device, DEVICE);
  assert.equal(dupes[0].clients.length, 2);
});

test("KDF: legacy wrap migrates to v2 params, key preserved", async () => {
  const password = "كلمة-سر-اختبار-123";
  // Build a legacy v1 wrap exactly as the old tool did (250k, no AAD, {s,i,d}).
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const legacyKey = await core.deriveWrapKey(password, salt, core.PBKDF2_ITERATIONS_V1);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, legacyKey, enc.encode(JSON.stringify(privJwk)));
  const legacyWrap = { s: core.b64u(salt), i: core.b64u(iv), d: core.b64u(ct) };

  assert.deepEqual(core.wrapParams(legacyWrap),
    { version: 1, iterations: 250000, needsMigration: true });
  const opened = await core.unwrapPrivateJwk(legacyWrap, password);
  assert.equal(opened.needsMigration, true);
  assert.equal(opened.jwk.x, privJwk.x);
  assert.equal(opened.jwk.y, privJwk.y);

  // Migration re-wrap: versioned format, stronger KDF, same key inside.
  const migrated = await core.wrapPrivateJwk(opened.jwk, password);
  assert.equal(migrated.v, 2);
  assert.equal(migrated.kdf, "PBKDF2-SHA-256");
  assert.equal(migrated.iter, 600000);
  assert.ok(migrated.iter > core.PBKDF2_ITERATIONS_V1);
  assert.deepEqual(core.wrapParams(migrated),
    { version: 2, iterations: 600000, needsMigration: false });
  const reopened = await core.unwrapPrivateJwk(migrated, password);
  assert.equal(reopened.jwk.x, privJwk.x);
  assert.equal(reopened.needsMigration, false);

  // Wrong password fails on both formats; tampered params are refused.
  await assert.rejects(core.unwrapPrivateJwk(legacyWrap, "wrong-password"));
  await assert.rejects(core.unwrapPrivateJwk(migrated, "wrong-password"));
  assert.throws(() => core.wrapParams({ ...migrated, iter: 99999999 }), /معاملات/);
  assert.throws(() => core.wrapParams({ ...migrated, iter: 1000 }), /معاملات/);
  assert.throws(() => core.wrapParams({ ...migrated, v: 9 }), /غير مدعوم/);
  const tamperedCt = { ...migrated, d: (migrated.d[0] === "A" ? "B" : "A") + migrated.d.slice(1) };
  await assert.rejects(core.unwrapPrivateJwk(tamperedCt, password));
});

test("wrong-password throttling: lockout grows, success resets", () => {
  const t0 = 1_700_000_000_000;
  let auth = core.normalizeAuth(null, t0);
  let r = core.registerFailure(auth, t0); auth = r.auth;
  assert.equal(r.delayMs, 0);
  r = core.registerFailure(auth, t0); auth = r.auth;
  assert.equal(r.delayMs, 0);
  r = core.registerFailure(auth, t0); auth = r.auth;      // 3rd failure locks
  assert.equal(r.delayMs, 30000);
  assert.equal(core.checkLockout(auth, t0 + 1000).locked, true);
  assert.equal(core.checkLockout(auth, t0 + 31000).locked, false);
  r = core.registerFailure(auth, t0 + 31000); auth = r.auth;
  assert.equal(r.delayMs, 60000);                          // doubles
  for (let i = 0; i < 10; i++) { r = core.registerFailure(auth, t0); auth = r.auth; }
  assert.equal(r.delayMs, core.LOCKOUT_MAX_MS);            // capped at 15 min
  auth = core.registerSuccess();
  assert.deepEqual(auth, { fails: 0, lockUntil: 0 });
  // A lockUntil far in the future (clock moved) is capped, not permanent.
  const capped = core.normalizeAuth({ fails: 5, lockUntil: t0 + 365 * 864e5 }, t0);
  assert.ok(capped.lockUntil <= t0 + core.LOCKOUT_MAX_MS);
});

test("full migration: legacy data + legacy wrap -> upgraded, nothing lost", async () => {
  const password = "migration-password";
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const legacyKey = await core.deriveWrapKey(password, salt, core.PBKDF2_ITERATIONS_V1);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, legacyKey, enc.encode(JSON.stringify(privJwk)));
  const legacyState = {
    v: 1, pub: pubJwk,
    wrapped: { s: core.b64u(salt), i: core.b64u(iv), d: core.b64u(ct) },
    clients: [{ id: "c1", device: DEVICE, name: "عميل قديم", phone: "01000000000",
                acts: [{ date: "2025-06-01", start: "2025-06-01", exp: "2026-06-01", n: 12, unit: "month", seq: 1, kind: "جديد", lic: "LIC1.old.code" }] }],
    lastBackup: 123, dirty: true,
  };
  // 1) Legacy file accepted once, then upgraded to the checksum wrapper.
  const loaded = await core.unwrapDataFile(JSON.parse(JSON.stringify(legacyState)));
  assert.equal(loaded.legacy, true);
  const upgradedFile = await core.wrapDataFile(loaded.state);
  const reloaded = await core.unwrapDataFile(JSON.parse(JSON.stringify(upgradedFile)));
  assert.equal(reloaded.legacy, false);
  assert.deepEqual(reloaded.state.clients, legacyState.clients);
  assert.deepEqual(reloaded.state.wrapped, legacyState.wrapped);
  // 2) Unlock migrates the wrap; same key signs LIC2 that the same pub verifies,
  //    and the renewal chain continues from the legacy record (k=2, p=1).
  const opened = await core.unwrapPrivateJwk(reloaded.state.wrapped, password);
  assert.equal(opened.needsMigration, true);
  const state2 = { ...reloaded.state, wrapped: await core.wrapPrivateJwk(opened.jwk, password) };
  const vault = core.createVault();
  vault.unlock(await crypto.subtle.importKey("jwk", opened.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]));
  const chain = core.nextChain(state2.clients[0]);
  assert.deepEqual(chain, { seq: 2, prevK: 1 });
  const lic = await vault.sign(core.buildPayloadV2({
    device: DEVICE, name: "عميل قديم", issuedMs: new Date(2026, 5, 1, 9).getTime(),
    expiryDate: "2027-06-01", seq: chain.seq, prevK: chain.prevK,
  }));
  const r = await core.verifyLicense(lic, pubJwk, { expectedDevice: DEVICE });
  assert.equal(r.ok, true);
  assert.equal(r.payload.p, 1);
  // 3) Upgraded state still round-trips through the wrapper with clients intact.
  const final = await core.unwrapDataFile(JSON.parse(JSON.stringify(await core.wrapDataFile(state2))));
  assert.deepEqual(final.state.clients, legacyState.clients);
  assert.equal(final.state.wrapped.v, 2);
});

/* ---------- lifetime plan (pl / hw) ---------- */
const HW = "9f2ac41bd807e6a35c19f04d72b8e650";
const HW_OTHER = "1b7e03d5a94c62f08d31b6e47a59c208";

test("lifetime round-trip: sentinel expiry, consistent t/x, plan + hw stored", async () => {
  const p = v2Payload({ plan: "lifetime", hw: HW, expiryDate: "2027-01-15" });
  assert.equal(p.pl, "lifetime");
  assert.equal(p.hw, HW);
  assert.equal(p.e, core.LIFETIME_EXPIRY);               // passed date ignored
  assert.equal(p.e, "9999-12-31");
  assert.equal(p.x, core.startOfDayMs(core.LIFETIME_EXPIRY)); // x = start of e
  assert.ok(p.x > p.t);
  assert.deepEqual(core.validatePayload(p, 2), []);
  const lic = await core.signLicense(p, kp.privateKey);
  const r = await core.verifyLicense(lic, pubJwk, {
    expectedDevice: DEVICE, expectedHw: HW,
    nowMs: new Date(2100, 0, 1).getTime(),               // far future: not expired
  });
  assert.equal(r.ok, true);
  assert.deepEqual(r.payload, p);
  assert.ok(r.warnings.includes("lifetime"));
  assert.ok(r.warnings.includes("hardware-bound"));
  assert.ok(!r.warnings.includes("expired"));
  // hw is optional; whitespace from pasting is stripped, case preserved.
  const noHw = v2Payload({ plan: "lifetime" });
  assert.equal("hw" in noHw, false);
  assert.equal(v2Payload({ plan: "lifetime", hw: "  " + HW + " " }).hw, HW);
  assert.equal((await core.verifyLicense(await core.signLicense(noHw, kp.privateKey), pubJwk)).ok, true);
});

test("term plan carries pl; hw optional; pre-plan LIC2 still verifies as term", async () => {
  const p = v2Payload();                                  // default plan
  assert.equal(p.pl, "term");
  assert.equal("hw" in p, false);
  assert.equal(p.e, "2027-01-15");
  const withHw = v2Payload({ plan: "term", hw: HW });
  assert.equal(withHw.hw, HW);
  assert.equal((await core.verifyLicense(await core.signLicense(withHw, kp.privateKey), pubJwk,
    { expectedHw: HW })).ok, true);
  // A LIC2 issued before plans existed (no pl/hw) remains valid.
  const legacy = v2Payload(); delete legacy.pl; delete legacy.f; delete legacy.fv;
  const r = await core.verifyLicense(await signRaw(legacy, 2), pubJwk, { expectedDevice: DEVICE });
  assert.equal(r.ok, true);
  assert.equal(core.planOf(r.payload), "term");
  assert.ok(!r.warnings.includes("lifetime"));
});

test("lifetime tampering fails signature (plan, hw, expiry, device)", async () => {
  const lic = await core.signLicense(v2Payload({ plan: "lifetime", hw: HW }), kp.privateKey);
  const [, segment, sig] = lic.split(".");
  const payload = JSON.parse(new TextDecoder().decode(core.unb64u(segment)));
  const edits = [
    { pl: "term" },                                      // downgrade plan
    { hw: HW_OTHER },                                    // move to other hardware
    { e: "2030-01-15" },                                 // move expiry
    { x: payload.x - 864e5 },                            // move expiry-ms
    { d: OTHER_DEVICE },
  ];
  for (const edit of edits) {
    const forged = "LIC2." + core.b64u(enc.encode(JSON.stringify({ ...payload, ...edit }))) + "." + sig;
    const r = await core.verifyLicense(forged, pubJwk);
    assert.equal(r.ok, false, JSON.stringify(edit));
    assert.equal(r.reason, "signature", JSON.stringify(edit));
  }
  // Term -> lifetime upgrade by editing pl (and even fixing e/x) also fails.
  const termLic = await core.signLicense(v2Payload({ hw: HW }), kp.privateKey);
  const [, tSeg, tSig] = termLic.split(".");
  const tPayload = JSON.parse(new TextDecoder().decode(core.unb64u(tSeg)));
  const upgraded = { ...tPayload, pl: "lifetime", e: core.LIFETIME_EXPIRY,
                     x: core.startOfDayMs(core.LIFETIME_EXPIRY) };
  const forged = "LIC2." + core.b64u(enc.encode(JSON.stringify(upgraded))) + "." + tSig;
  assert.equal((await core.verifyLicense(forged, pubJwk)).reason, "signature");
  // Dropping hw from a hardware-bound lifetime code fails too.
  const dropped = { ...payload }; delete dropped.hw;
  const forged2 = "LIC2." + core.b64u(enc.encode(JSON.stringify(dropped))) + "." + sig;
  assert.equal((await core.verifyLicense(forged2, pubJwk)).reason, "signature");
});

test("signed but plan-inconsistent payloads are rejected", async () => {
  const life = v2Payload({ plan: "lifetime", hw: HW });
  const term = v2Payload({ hw: HW });
  const cases = [
    // Lifetime without the sentinel (x kept consistent with the fake e).
    [{ ...life, e: "2030-01-15", x: core.startOfDayMs("2030-01-15") }, "plan-expiry"],
    // Term (or pre-plan) carrying the lifetime sentinel.
    [{ ...term, e: core.LIFETIME_EXPIRY, x: core.startOfDayMs(core.LIFETIME_EXPIRY) }, "plan-expiry"],
    [{ ...term, pl: undefined, f: undefined, fv: undefined, e: core.LIFETIME_EXPIRY, x: core.startOfDayMs(core.LIFETIME_EXPIRY) }, "plan-expiry"],
    // Lifetime sentinel date but x moved off its start-of-day.
    [{ ...life, x: life.x + 3600e3 }, "expiry-ms-mismatch"],
    [{ ...life, pl: "forever" }, "plan"],
    [{ ...life, pl: "LIFETIME" }, "plan"],
    [{ ...life, hw: "short" }, "hardware"],
    [{ ...life, hw: "has spaces in it ok?" }, "hardware"],
    [{ ...life, hw: "" }, "hardware"],
    [{ ...life, hw: 12345678 }, "hardware"],
    [{ ...life, hw: "a".repeat(200) }, "hardware"],
  ];
  for (const [payload, code] of cases) {
    const clean = JSON.parse(JSON.stringify(payload));   // drop undefined pl
    const r = await core.verifyLicense(await signRaw(clean, 2), pubJwk);
    assert.equal(r.ok, false, JSON.stringify(clean));
    assert.equal(r.reason, "inconsistent", JSON.stringify(clean));
    assert.ok(r.errors.includes(code), code + " in " + r.errors.join(","));
  }
  // hw without pl is not a valid field set, even signed.
  const hwOnly = v2Payload({ hw: HW }); delete hwOnly.pl; delete hwOnly.f; delete hwOnly.fv;
  const r = await core.verifyLicense(await signRaw(hwOnly, 2), pubJwk);
  assert.equal(r.ok, false);
  assert.ok(r.errors.includes("fields"));
  // Builder refuses bad plan / hw / sentinel term expiry up front.
  assert.throws(() => v2Payload({ plan: "forever" }), (e) => e.code === "plan");
  assert.throws(() => v2Payload({ plan: "lifetime", hw: "no!" }), (e) => e.code === "hardware");
  assert.throws(() => v2Payload({ expiryDate: core.LIFETIME_EXPIRY }), (e) => e.code === "expiry-date");
});

test("hardware binding: mismatch rejected, revoke still blocks lifetime", async () => {
  const lic = await core.signLicense(v2Payload({ plan: "lifetime", hw: HW }), kp.privateKey);
  const wrong = await core.verifyLicense(lic, pubJwk, { expectedHw: HW_OTHER });
  assert.equal(wrong.ok, false);
  assert.equal(wrong.reason, "hardware-mismatch");
  assert.equal((await core.verifyLicense(lic, pubJwk, { expectedHw: " " + HW + " " })).ok, true);
  // Local revoke blocks issuing/renewing a lifetime client exactly as term.
  const client = { id: "c9", device: DEVICE, name: "عميل", plan: "lifetime", hw: HW,
                   acts: [{ seq: 1, plan: "lifetime", hw: HW, exp: core.LIFETIME_EXPIRY }] };
  assert.equal(core.canIssue(client).ok, true);
  client.revoked = { at: "2026-02-01", reason: "عدم السداد" };
  assert.deepEqual(core.canIssue(client), { ok: false, reason: "revoked" });
  assert.deepEqual(core.nextChain(client), { seq: 2, prevK: 1 });
});

test("backup keeps plan+hw; tampering with them breaks checksum; vault stays fail-closed", async () => {
  const state = {
    v: 2, pub: pubJwk,
    wrapped: { v: 2, kdf: "PBKDF2-SHA-256", iter: 600000, s: "AAAA", i: "AAAA", d: "AAAA" },
    clients: [{ id: "c1", device: DEVICE, name: "عميل", phone: "", plan: "lifetime", hw: HW,
                acts: [{ seq: 1, plan: "lifetime", hw: HW, exp: core.LIFETIME_EXPIRY }] }],
    lastBackup: null, dirty: false,
  };
  const file = await core.wrapDataFile(state);
  const ok = await core.unwrapDataFile(JSON.parse(JSON.stringify(file)));
  assert.equal(ok.state.clients[0].plan, "lifetime");
  assert.equal(ok.state.clients[0].hw, HW);
  for (const mutate of [
    (f) => { f.data.clients[0].plan = "term"; },
    (f) => { f.data.clients[0].hw = HW_OTHER; },
    (f) => { f.data.clients[0].acts[0].exp = "2030-01-15"; },
  ]) {
    const f = JSON.parse(JSON.stringify(file));
    mutate(f);
    await assert.rejects(core.unwrapDataFile(f), (e) => e.code === "corrupt");
  }
  // A record with an invalid plan/hw shape is not a valid data file at all.
  await assert.rejects(core.wrapDataFile({ ...state,
    clients: [{ ...state.clients[0], plan: "forever" }] }), (e) => e.code === "state");
  // Vault: lifetime payload signs only while unlocked.
  const vault = core.createVault();
  const p = v2Payload({ plan: "lifetime", hw: HW });
  await assert.rejects(vault.sign(p), (e) => e.code === "vault-locked");
  vault.unlock(kp.privateKey);
  assert.equal((await core.verifyLicense(await vault.sign(p), pubJwk)).ok, true);
  vault.lock("integrity");
  await assert.rejects(vault.sign(p), (e) => e.code === "vault-locked");
});

/* ---------- feature gating (f) + configurable default plans ---------- */
const ALL_FEATURES = ["sync", "reports", "shortages", "inventory", "customers",
  "suppliers", "repairs", "treasury", "backup", "whatsapp", "export"];

test("features signed into payload: subset, empty, canonical order, lifetime", async () => {
  assert.deepEqual(core.FEATURES, ALL_FEATURES);                // all 11, canonical
  const p = v2Payload({ features: ["export", "shortages", "reports", "repairs"] });
  assert.deepEqual(p.f, ["reports", "shortages", "repairs", "export"]); // canonical order
  assert.equal(p.fv, 2);
  for (const f of ALL_FEATURES)
    assert.equal(core.hasFeature(p, f), p.f.includes(f), f);
  const lic = await core.signLicense(p, kp.privateKey);
  const r = await core.verifyLicense(lic, pubJwk);
  assert.equal(r.ok, true);
  assert.deepEqual(r.payload.f, ["reports", "shortages", "repairs", "export"]);
  assert.equal(r.payload.fv, 2);
  // Unspecified = full set (previous behaviour); explicit [] = none open.
  assert.deepEqual(v2Payload().f, ALL_FEATURES);
  const none = v2Payload({ features: [] });
  assert.deepEqual(none.f, []);
  for (const f of ALL_FEATURES) assert.equal(core.hasFeature(none, f), false, f);
  assert.equal((await core.verifyLicense(await core.signLicense(none, kp.privateKey), pubJwk)).ok, true);
  // Lifetime carries gating too, duplicates in input collapse.
  const life = v2Payload({ plan: "lifetime", hw: HW, features: ["whatsapp", "sync", "sync"] });
  assert.deepEqual(life.f, ["sync", "whatsapp"]);
  assert.equal((await core.verifyLicense(await core.signLicense(life, kp.privateKey), pubJwk)).ok, true);
  assert.throws(() => v2Payload({ features: ["sync", "everything"] }), (e) => e.code === "features");
  assert.throws(() => v2Payload({ features: "sync" }), (e) => e.code === "features");
});

test("feature tampering fails signature; signed bad f rejected; legacy keeps all", async () => {
  const lic = await core.signLicense(v2Payload({ features: ["reports", "shortages"] }), kp.privateKey);
  const [, segment, sig] = lic.split(".");
  const payload = JSON.parse(new TextDecoder().decode(core.unb64u(segment)));
  for (const edit of [
    { f: ALL_FEATURES },                       // grant everything
    { f: ["sync", "reports", "shortages"] },   // grant sync
    { f: ["reports", "shortages", "treasury"] },
    { f: ["sync"] },
    { f: [] },
    { fv: 1 }, { fv: 3 },                      // rewrite the schema marker
  ]) {
    const forged = "LIC2." + core.b64u(enc.encode(JSON.stringify({ ...payload, ...edit }))) + "." + sig;
    const r = await core.verifyLicense(forged, pubJwk);
    assert.equal(r.ok, false, JSON.stringify(edit));
    assert.equal(r.reason, "signature", JSON.stringify(edit));
  }
  const dropped = { ...payload }; delete dropped.f; delete dropped.fv; // legacy claim
  const forged = "LIC2." + core.b64u(enc.encode(JSON.stringify(dropped))) + "." + sig;
  assert.equal((await core.verifyLicense(forged, pubJwk)).reason, "signature");
  const droppedFv = { ...payload }; delete droppedFv.fv;  // exact -> legacy claim
  const forgedFv = "LIC2." + core.b64u(enc.encode(JSON.stringify(droppedFv))) + "." + sig;
  assert.equal((await core.verifyLicense(forgedFv, pubJwk)).reason, "signature");
  // Correctly signed but invalid f values are inconsistent, never honoured.
  for (const f of [["everything"], ["sync", "sync"], ["export", "sync"], ["repairs", "customers"],
                   ["Sync"], ["sync\u200b"], ["__proto__"], ["constructor"],
                   "sync", [1], null, ["sync", null]]) {
    const bad = { ...v2Payload(), f };
    const r = await core.verifyLicense(await signRaw(bad, 2), pubJwk);
    assert.equal(r.ok, false, JSON.stringify(f));
    assert.equal(r.reason, "inconsistent", JSON.stringify(f));
    assert.ok(r.errors.includes("features"), JSON.stringify(f) + " -> " + r.errors.join(","));
  }
  // f (or fv) without pl, and fv without f, are not valid field sets.
  for (const mutate of [
    (o) => { delete o.pl; },
    (o) => { delete o.f; },
    (o) => { o.fv = 1; }, (o) => { o.fv = 3; }, (o) => { o.fv = "2"; },
  ]) {
    const bad = v2Payload({ features: ["sync", "inventory"] }); mutate(bad);
    const rr = await core.verifyLicense(await signRaw(bad, 2), pubJwk);
    assert.equal(rr.ok, false, JSON.stringify(bad));
    assert.equal(rr.reason, "inconsistent", JSON.stringify(bad));
  }
  // A legacy-shaped code (no fv) naming a newer feature is inconsistent:
  // only fv:2 codes may gate the eight newer features.
  const legacyNew = v2Payload({ features: ["sync", "inventory"] }); delete legacyNew.fv;
  const rLegacyNew = await core.verifyLicense(await signRaw(legacyNew, 2), pubJwk);
  assert.equal(rLegacyNew.ok, false);
  assert.ok(rLegacyNew.errors.includes("features"));
  // Pre-gating codes (pl present, no f; and fully legacy) keep every feature.
  const preGate = v2Payload(); delete preGate.f; delete preGate.fv;
  const r3 = await core.verifyLicense(await signRaw(preGate, 2), pubJwk);
  assert.equal(r3.ok, true);
  assert.equal(core.featuresOf(r3.payload), null);
  for (const f of ALL_FEATURES) assert.equal(core.hasFeature(r3.payload, f), true, f);
  assert.equal(core.hasFeature(r3.payload, "everything"), false);
});

test("plan presets: free limited promo + full/lifetime, editable, backup integrity", async () => {
  const seed = core.seedDefaultPlans();
  assert.deepEqual(seed.map((x) => x.id),
    ["free-limited-promo", "example-3m-no-sync", "full-12m", "lifetime-full"]);
  const promo = seed[0];
  assert.match(promo.name, /مجاني/);
  assert.deepEqual(
    { plan: promo.plan, n: promo.n, unit: promo.unit, fv: promo.fv, features: promo.features },
    { plan: "term", n: 1, unit: "month", fv: 2,
      features: ["inventory", "customers", "repairs"] });   // limited, basic only
  for (const locked of ["sync", "reports", "shortages", "suppliers",
                        "treasury", "backup", "whatsapp", "export"])
    assert.equal(promo.features.includes(locked), false, locked);
  assert.deepEqual(seed[1].features, ALL_FEATURES.filter((f) => f !== "sync")); // no sync only
  assert.deepEqual(seed[2].features, ALL_FEATURES);
  assert.equal(seed[3].plan, "lifetime");
  assert.deepEqual(seed[3].features, ALL_FEATURES);
  for (const preset of seed) assert.equal("price" in preset, false);
  assert.deepEqual(core.normalizeDefaultPlans(seed), seed);
  assert.deepEqual(core.normalizeDefaultPlans([]), []);        // owner may delete all
  // Every preset applies cleanly at activation: signed f is its exact toggles.
  for (const preset of seed) {
    const payload = v2Payload({ plan: preset.plan, features: preset.features,
                                expiryDate: "2027-01-15" });
    const r = await core.verifyLicense(await core.signLicense(payload, kp.privateKey), pubJwk);
    assert.equal(r.ok, true, preset.id);
    assert.deepEqual(r.payload.f, preset.features, preset.id);
    assert.equal(r.payload.fv, 2, preset.id);
  }
  // A legacy preset (no fv, old three features) migrates to its effective
  // list; a current exact preset with the same names does not expand.
  const legacyPreset = core.normalizeDefaultPlans(
    [{ id: "old", name: "قديمة", plan: "term", n: 3, unit: "month",
       features: ["reports", "shortages"] }]);
  assert.deepEqual(legacyPreset[0].features, ALL_FEATURES.filter((f) => f !== "sync"));
  assert.equal(legacyPreset[0].fv, 2);
  const exactPreset = core.normalizeDefaultPlans(
    [{ id: "new", name: "جديدة", plan: "term", n: 3, unit: "month", fv: 2,
       features: ["reports", "shortages"] }]);
  assert.deepEqual(exactPreset[0].features, ["reports", "shortages"]);
  for (const bad of [
    [{ name: "", plan: "term", n: 3, unit: "month", fv: 2, features: [] }],
    [{ name: "x", plan: "forever", n: 3, unit: "month", fv: 2, features: [] }],
    [{ name: "x", plan: "term", n: 0, unit: "month", fv: 2, features: [] }],
    [{ name: "x", plan: "term", n: 3, unit: "decade", fv: 2, features: [] }],
    [{ name: "x", plan: "term", n: 3, unit: "month", fv: 2, features: ["everything"] }],
    [{ name: "x", plan: "term", n: 3, unit: "month", features: ["inventory"] }], // legacy + new
    [{ name: "x", plan: "term", n: 3, unit: "month", fv: 1, features: [] }],
    [{ name: "x", plan: "lifetime", fv: 2, features: ["sync", "sync"] }],
    "not-a-list",
  ]) assert.equal(core.normalizeDefaultPlans(bad), null, JSON.stringify(bad));
  // Stored in state: round-trips through backup; tampering breaks checksum.
  const state = {
    v: 2, pub: pubJwk,
    wrapped: { v: 2, kdf: "PBKDF2-SHA-256", iter: 600000, s: "AAAA", i: "AAAA", d: "AAAA" },
    clients: [{ id: "c1", device: DEVICE, name: "عميل", phone: "", plan: "term", hw: null,
                fv: 2, features: ["inventory", "customers", "repairs"],
                acts: [{ seq: 1, fv: 2, features: ["inventory", "customers", "repairs"] }] }],
    defaultPlans: seed, lastBackup: null, dirty: false,
  };
  const file = await core.wrapDataFile(state);
  const ok = await core.unwrapDataFile(JSON.parse(JSON.stringify(file)));
  assert.deepEqual(ok.state.defaultPlans, seed);
  assert.deepEqual(ok.state.clients[0].features, ["inventory", "customers", "repairs"]);
  assert.equal(ok.state.clients[0].fv, 2);
  for (const mutate of [
    (f) => { f.data.defaultPlans[0].features = ALL_FEATURES; },       // promo -> full
    (f) => { f.data.defaultPlans[0].n = 36; },
    (f) => { delete f.data.defaultPlans[0].fv; },
    (f) => { f.data.clients[0].features = ALL_FEATURES; },
    (f) => { f.data.clients[0].fv = 1; },
    (f) => { f.data.clients[0].acts[0].features = ALL_FEATURES; },
  ]) {
    const f = JSON.parse(JSON.stringify(file));
    mutate(f);
    await assert.rejects(core.unwrapDataFile(f), (e) => e.code === "corrupt");
  }
  // Invalid stored shapes are refused as a data file, not silently repaired.
  await assert.rejects(core.wrapDataFile({ ...state,
    defaultPlans: [{ name: "x", plan: "term", n: 3, unit: "month", fv: 2, features: ["nope"] }] }),
    (e) => e.code === "state");
  await assert.rejects(core.wrapDataFile({ ...state,
    clients: [{ ...state.clients[0], features: ["nope"] }] }), (e) => e.code === "state");
  await assert.rejects(core.wrapDataFile({ ...state,
    clients: [{ ...state.clients[0], fv: 9 }] }), (e) => e.code === "state");
  // A legacy client record (old f, no fv) is still a valid data file.
  const legacyState = { ...state, clients: [{ ...state.clients[0],
    features: ["reports", "shortages"], fv: undefined, acts: [] }] };
  delete legacyState.clients[0].fv;
  assert.equal((await core.unwrapDataFile(
    JSON.parse(JSON.stringify(await core.wrapDataFile(legacyState))))).legacy, false);
});

test("all 2048 feature combinations build, validate and gate exactly", () => {
  for (let mask = 0; mask < (1 << ALL_FEATURES.length); mask++) {
    const chosen = ALL_FEATURES.filter((_, i) => mask & (1 << i));
    // Feed toggles in reverse order, as a UI might collect them.
    const p = v2Payload({ features: chosen.slice().reverse() });
    assert.deepEqual(p.f, chosen, "mask " + mask);
    assert.equal(p.fv, 2);
    assert.deepEqual(core.validatePayload(p, 2), [], "mask " + mask);
    assert.deepEqual(core.featuresOf(p), chosen, "mask " + mask);
    for (const f of ALL_FEATURES)
      assert.equal(core.hasFeature(p, f), chosen.includes(f), "mask " + mask + " " + f);
  }
});

test("signed combinations verify: none, all, each single, each all-but-one, promo", async () => {
  const combos = [[], ALL_FEATURES,
    ...ALL_FEATURES.map((f) => [f]),
    ...ALL_FEATURES.map((f) => ALL_FEATURES.filter((x) => x !== f)),
    ["inventory", "customers", "repairs"],                    // free promo
    ["sync", "shortages", "customers", "treasury", "export"]]; // alternating
  for (const features of combos) {
    for (const plan of ["term", "lifetime"]) {
      const p = v2Payload({ plan, hw: HW, features });
      const lic = await core.signLicense(p, kp.privateKey);
      assert.ok(lic.length < 1024, "code stays pasteable: " + lic.length);
      const r = await core.verifyLicense(lic, pubJwk,
        { expectedDevice: DEVICE, expectedHw: HW });
      assert.equal(r.ok, true, plan + " " + features.join(","));
      assert.deepEqual(r.payload.f, features);
      for (const f of ALL_FEATURES)
        assert.equal(core.hasFeature(r.payload, f), features.includes(f), f);
    }
  }
});

test("per-feature tampering: granting or revoking any one feature fails signature", async () => {
  const base = ["inventory", "customers", "repairs"];         // free promo shape
  const lic = await core.signLicense(v2Payload({ features: base }), kp.privateKey);
  const [, segment, sig] = lic.split(".");
  const payload = JSON.parse(new TextDecoder().decode(core.unb64u(segment)));
  const variants = [
    ...ALL_FEATURES.filter((f) => !base.includes(f))
      .map((f) => ALL_FEATURES.filter((x) => base.includes(x) || x === f)), // grant one
    ...base.map((f) => base.filter((x) => x !== f)),                          // revoke one
    ALL_FEATURES, [], base.slice().reverse(),                                 // reorder
  ];
  for (const f of variants) {
    const forged = "LIC2." + core.b64u(enc.encode(JSON.stringify({ ...payload, f }))) + "." + sig;
    const r = await core.verifyLicense(forged, pubJwk);
    assert.equal(r.ok, false, JSON.stringify(f));
    assert.equal(r.reason, "signature", JSON.stringify(f));
  }
});

test("legacy 3-feature codes keep the eight newer features open", async () => {
  const legacy = ["sync", "reports", "shortages"];
  for (let mask = 0; mask < 8; mask++) {
    const chosen = legacy.filter((_, i) => mask & (1 << i));
    const p = v2Payload({ features: chosen }); delete p.fv;   // as issued then
    const r = await core.verifyLicense(await signRaw(p, 2), pubJwk);
    assert.equal(r.ok, true, chosen.join(","));
    assert.deepEqual(core.featuresOf(r.payload),
      ALL_FEATURES.filter((f) => !legacy.includes(f) || chosen.includes(f)));
    for (const f of ALL_FEATURES)
      assert.equal(core.hasFeature(r.payload, f),
        !legacy.includes(f) || chosen.includes(f), f);
  }
  // The same names with fv:2 are exact: newer features are locked.
  const exact = v2Payload({ features: ["reports", "shortages"] });
  assert.deepEqual(core.featuresOf(exact), ["reports", "shortages"]);
  assert.equal(core.hasFeature(exact, "inventory"), false);
  // Invalid stored shapes fail closed, never open everything.
  assert.deepEqual(core.effectiveFeatures(["nope"], 2), []);
  assert.deepEqual(core.effectiveFeatures(["inventory"], undefined), []);
  assert.equal(core.hasFeature({ f: ["nope"], fv: 2 }, "sync"), false);
});

test("UI contract: 11 toggles in canonical order, labels, preset wiring", () => {
  const html = require("node:fs").readFileSync(
    require("node:path").join(__dirname, "..", "app", "license-tool.html"), "utf8");
  const toggles = [...html.matchAll(/data-feat="([a-z]+)"/g)].map((m) => m[1]);
  assert.deepEqual(toggles, ALL_FEATURES);              // every feature, canonical
  for (const label of ["المزامنة", "التقارير", "النواقص", "المخزون", "العملاء",
                       "الموردون", "الصيانة", "الخزينة", "النسخ الاحتياطي",
                       "واتساب", "التصدير"])
    assert.ok(html.includes(label), label);
  for (const id of ["featAll", "featNone", "featCount", "dpAddPresets", "preset"])
    assert.ok(html.includes('id="' + id + '"'), id);
  // Preset identity survives draft re-reads (no duplicate built-in presets),
  // legacy records migrate through effectiveFeatures, and new activations
  // store the fv marker alongside the exact toggles.
  assert.ok(html.includes("data-dp-id"));
  assert.ok(html.includes("row.dataset.dpId"));
  assert.ok(html.includes("Core.effectiveFeatures(c.features, c.fv)"));
  assert.ok(html.includes("fv:Core.FEATURE_VERSION"));
});
