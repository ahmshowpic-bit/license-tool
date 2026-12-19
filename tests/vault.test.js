"use strict";
/* Fail-closed vault tests: integrity failure / lockout / idle lock must
 * clear the private key from memory and refuse signing until a correct
 * unlock, without destroying client records or the wrapped key blob. */
const test = require("node:test");
const assert = require("node:assert/strict");
const core = require("../app/license-core.js");

const DEVICE = "0123-4567-89AB-CDEF-0123";
let kp, pubJwk, privJwk, state;

test.before(async () => {
  kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const pub = await crypto.subtle.exportKey("jwk", kp.publicKey);
  pubJwk = { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y };
  privJwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
  state = {
    v: 2, pub: pubJwk,
    wrapped: await core.wrapPrivateJwk(privJwk, "correct-password"),
    clients: [{ id: "c1", device: DEVICE, name: "عميل", phone: "", acts: [{ seq: 1 }] }],
    lastBackup: null, dirty: false, auth: { fails: 0, lockUntil: 0 },
  };
});

const payload = () => core.buildPayloadV2({
  device: DEVICE, name: "عميل", issuedMs: new Date(2026, 0, 15, 10).getTime(),
  expiryDate: "2027-01-15", seq: 2, prevK: 1,
});
async function unlockVault(vault, password) {
  const opened = await core.unwrapPrivateJwk(state.wrapped, password);
  const key = await crypto.subtle.importKey("jwk", opened.jwk,
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  vault.unlock(key);
}

test("vault starts locked and refuses to sign", async () => {
  const vault = core.createVault();
  assert.equal(vault.locked, true);
  assert.equal(vault.hasKey, false);
  await assert.rejects(vault.sign(payload()), (e) => e.code === "vault-locked");
});

test("correct unlock signs; every lock reason clears the key", async () => {
  const vault = core.createVault();
  await unlockVault(vault, "correct-password");
  const lic = await vault.sign(payload());
  assert.equal((await core.verifyLicense(lic, pubJwk)).ok, true);
  for (const reason of ["manual", "idle", "integrity", "lockout", "auth", "restore"]) {
    await unlockVault(vault, "correct-password");
    assert.equal(vault.hasKey, true);
    vault.lock(reason);
    assert.equal(vault.locked, true);
    assert.equal(vault.hasKey, false);
    assert.equal(vault.lockReason, reason);
    await assert.rejects(vault.sign(payload()), (e) => e.code === "vault-locked");
  }
});

test("wrong-password lockout: key cleared, signing refused, records intact", async () => {
  const vault = core.createVault();
  await unlockVault(vault, "correct-password");
  const snapshot = JSON.stringify(state);
  // Simulate the UI flow: failed attempts register + lock the vault.
  let auth = state.auth;
  for (let i = 0; i < 3; i++) {
    await assert.rejects(core.unwrapPrivateJwk(state.wrapped, "wrong-password"));
    vault.lock("auth");
    const r = core.registerFailure(auth);
    auth = r.auth;
    if (r.delayMs) vault.lock("lockout");
  }
  assert.equal(core.checkLockout(auth).locked, true);
  assert.equal(vault.hasKey, false);
  await assert.rejects(vault.sign(payload()), (e) => e.code === "vault-locked");
  // Nothing stored was destroyed: clients and wrapped blob unchanged.
  assert.equal(JSON.stringify(state), snapshot);
  // After the lockout window, the correct password unlocks and signs again.
  assert.equal(core.checkLockout(auth, Date.now() + core.LOCKOUT_MAX_MS + 1).locked, false);
  await unlockVault(vault, "correct-password");
  assert.match(await vault.sign(payload()), /^LIC2\./);
});

test("corrupt data/backup refused; existing state and backups preserved", async () => {
  const vault = core.createVault();
  await unlockVault(vault, "correct-password");
  const goodFile = await core.wrapDataFile(state);
  const goodJson = JSON.stringify(goodFile);
  const stateSnapshot = JSON.stringify(state);

  const corrupt = JSON.parse(goodJson);
  corrupt.data.clients[0].name = "عبث";
  // UI flow on checksum failure: lock vault, refuse file, keep current state.
  await assert.rejects(core.unwrapDataFile(corrupt), (e) => e.code === "corrupt");
  vault.lock("integrity");
  assert.equal(vault.hasKey, false);
  await assert.rejects(vault.sign(payload()), (e) => e.code === "vault-locked");
  assert.equal(JSON.stringify(state), stateSnapshot);       // records + wrapped blob intact
  assert.equal(JSON.stringify(goodFile), goodJson);          // good backup untouched
  const restored = await core.unwrapDataFile(JSON.parse(goodJson));
  assert.deepEqual(restored.state.clients, state.clients);   // backup still restorable

  // Truncated / garbage files are refused the same way, never partially applied.
  assert.throws(() => JSON.parse(goodJson.slice(0, 40))); // UI treats parse failure as corrupt
  await assert.rejects(core.unwrapDataFile({ format: "license-tool-data", version: 2 }), (e) => e.code === "corrupt");
});
