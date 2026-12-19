import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { webcrypto } from 'node:crypto';
import vm from 'node:vm';

const html = await readFile(new URL('../index.html', import.meta.url), 'utf8');
const start = '/* === OFFROOM CORE START === */';
const end = '/* === OFFROOM CORE END === */';
const startAt = html.indexOf(start);
const endAt = html.indexOf(end, startAt + start.length);
assert.ok(startAt >= 0 && endAt > startAt, 'core markers must exist in index.html');
const core = html.slice(startAt + start.length, endAt);
const context = vm.createContext({
  crypto: webcrypto,
  TextEncoder,
  TextDecoder,
  Uint8Array,
  Uint32Array,
  DataView,
  ArrayBuffer,
  BigInt,
  Math,
  Number,
  String,
  Object,
  Array,
  Set,
  Map,
  JSON,
  Error,
  Promise,
});
vm.runInContext(`${core}\nglobalThis.__offroomTest = {
  sha256, webCryptoHkdf, schnorrVerify, safeJsonParse, validateP256PublicRaw,
  validatePresencePacket, createGenerationGate, createCancelableTimerTask,
  encoder, hexToBytes, bytesToHex
};`, context, { timeout: 5000 });
const api = context.__offroomTest;
const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');

// These tests cover selected cryptographic/input checks and focused privacy-lifecycle regressions.
// They do not exercise complete handshakes, live relays, or full browser state transitions.
test('SHA-256 matches the empty-message known-answer vector', () => {
  assert.equal(hex(api.sha256(new Uint8Array())), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});

test('SHA-256 matches the abc known-answer vector', () => {
  assert.equal(hex(api.sha256(api.encoder.encode('abc'))), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('HKDF-SHA-256 matches RFC 5869 test case 1', async () => {
  const ikm = new Uint8Array(22).fill(0x0b);
  const salt = Uint8Array.from({ length: 13 }, (_, i) => i);
  const info = Uint8Array.from({ length: 10 }, (_, i) => 0xf0 + i);
  const okm = await api.webCryptoHkdf(ikm, salt, info, 42);
  assert.equal(hex(okm), '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');
});

test('BIP-340 official verification vector 0 is accepted', () => {
  const pub = 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9';
  const sig = 'e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215' +
    '25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0';
  assert.equal(api.schnorrVerify(sig, new Uint8Array(32), pub), true);
});

test('safe JSON parser rejects prototype-pollution keys', () => {
  assert.equal(api.safeJsonParse('{"__proto__":{"polluted":true}}', 1024), null);
  assert.equal(api.safeJsonParse('{"nested":{"constructor":{}}}', 1024), null);
  const parsed = api.safeJsonParse('{"ok":true,"n":3}', 1024);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.n, 3);
  assert.equal(Object.getPrototypeOf(parsed), null);
});

test('P-256 public-point validation rejects an invalid all-zero point', () => {
  const invalid = new Uint8Array(65);
  invalid[0] = 0x04;
  assert.equal(api.validateP256PublicRaw(invalid), false);
});


test('Presence generation invalidation cancels a queued local send without changing the peer gate', () => {
  const senderGate = api.createGenerationGate();
  const receiverGate = api.createGenerationGate();
  const queuedGeneration = senderGate.capture();
  assert.equal(senderGate.isCurrent(queuedGeneration), true);
  senderGate.invalidate(); // sender turns Presence Off
  assert.equal(senderGate.isCurrent(queuedGeneration), false);
  assert.equal(receiverGate.isCurrent(receiverGate.capture()), true);
  assert.equal(api.validatePresencePacket({ type: 'presence', state: 'away' }), true);
  assert.match(html, /appendPresenceNotice\(data\.state\);/);
  assert.doesNotMatch(html, /if\s*\(session\.presenceEnabled\)\s*appendPresenceNotice/);
  const noticeStart = html.indexOf('function appendPresenceNotice(state)');
  const noticeEnd = html.indexOf('function formatDeviceTime(ts)', noticeStart);
  assert.doesNotMatch(html.slice(noticeStart, noticeEnd), /presenceEnabled/);
});

test('Presence Off detaches and clears its debounce timer; stale queued sends are guarded', () => {
  const start = html.indexOf('function detachPresenceListener()');
  const end = html.indexOf('function handlePresenceVisibilityChange()', start);
  assert.ok(start >= 0 && end > start);
  const detach = html.slice(start, end);
  assert.match(detach, /document\.removeEventListener\("visibilitychange", handlePresenceVisibilityChange\)/);
  assert.match(detach, /clearRoomTimeout\(session\.presenceDebounceTimer\)/);
  assert.match(html, /session\.presenceGate\.invalidate\(\)/);
  assert.match(html, /broadcastPacket\(\{ type: "presence", state: state \}, true, false, allowed\)/);
});

test('Presence labels explain independent per-user sending and receiving', () => {
  assert.match(html, /Presence \(send my activity\): Off/);
  assert.match(html, /Presence is per-user: On sends your focus\/visibility changes to the peer/);
  assert.match(html, /does not control whether you see the peer.s notices/);
});

test('Cover timer task cancels pending callbacks and leaves no registered timer', () => {
  let nextId = 0;
  const pending = new Map();
  const task = api.createCancelableTimerTask((callback) => {
    const id = ++nextId;
    pending.set(id, callback);
    return id;
  }, (id) => pending.delete(id));
  let sends = 0;
  task.schedule(100, () => { sends += 1; }, () => true);
  assert.equal(task.isPending(), true);
  assert.equal(pending.size, 1);
  const stale = pending.values().next().value;
  task.stop();
  assert.equal(task.isPending(), false);
  assert.equal(pending.size, 0);
  stale(); // even a callback already dequeued by the host is invalidated
  assert.equal(sends, 0);
});

test('Cover traffic is a local loop; mode 0x02 sends wait for the confirmed session ratchet', () => {
  const toggleStart = html.indexOf('function togglePrivacySetting(setting)');
  const toggleEnd = html.indexOf('function broadcastPresenceState(state)', toggleStart);
  const toggle = html.slice(toggleStart, toggleEnd);
  assert.match(toggle, /if \(session\.active\) scheduleCoverTraffic\(\)/);
  const schedulerStart = html.indexOf('function scheduleCoverTraffic()');
  const schedulerEnd = html.indexOf('function connectNetwork()', schedulerStart);
  const scheduler = html.slice(schedulerStart, schedulerEnd);
  assert.match(scheduler, /session\.keyConfirmed && session\.ratchet/);
  assert.match(scheduler, /broadcastCoverPacket\(generation\)/);
  assert.doesNotMatch(scheduler, /peerCover|peerPresence|lockedPeer.*cover/i);
  const senderStart = html.indexOf('function broadcastCoverPacket(generation)');
  const senderEnd = html.indexOf('function sendHelloPacket()', senderStart);
  const sender = html.slice(senderStart, senderEnd);
  assert.match(sender, /encryptCover\(/);
  assert.match(sender, /gate\.isCurrent\(captured\)/);
  assert.match(sender, /!allowed\(\)/);
});

test('Cover Off and Destroy invalidate in-flight sends and stop the timer before async teardown', () => {
  const stopStart = html.indexOf('function stopCoverTraffic()');
  const stopEnd = html.indexOf('function scheduleCoverTraffic()', stopStart);
  assert.match(html.slice(stopStart, stopEnd), /session\.coverTask\.stop\(\)/);
  const destroyStart = html.indexOf('async function destroyRoom(reason, immediate)');
  const destroyEnd = html.indexOf('async function handleSendMessage()', destroyStart);
  const destroy = html.slice(destroyStart, destroyEnd);
  assert.ok(destroy.indexOf('session.coverGate.invalidate()') < destroy.indexOf('await broadcastPacket('));
  assert.ok(destroy.indexOf('stopCoverTraffic()') < destroy.indexOf('await broadcastPacket('));
  assert.ok(destroy.indexOf('clearRoomTimerFields()') < destroy.indexOf('await broadcastPacket('));
  assert.match(html, /session\.coverGate\.invalidate\(\)/);
});


test('An already-started ratchet packet is dispatched atomically rather than dropping a committed chain step', () => {
  const start = html.indexOf('async function performBroadcast(');
  const end = html.indexOf('function broadcastPacket(', start);
  const send = html.slice(start, end);
  const encryptAt = send.indexOf('await ratchet.encrypt(payloadObj');
  const atomicGuardAt = send.indexOf('if (!roomIdentityCurrent(roomOwner, true)) return;', encryptAt);
  assert.ok(encryptAt >= 0 && atomicGuardAt > encryptAt);
  assert.match(send.slice(encryptAt, atomicGuardAt), /finish dispatching this one/);
  assert.match(send, /dispatchEventToTransports\(ev, roomOwner, allowDestroying \|\| canFinishRatchetSend\)/);
});


test('Presence tracks both visibility and window focus, and removes all listeners on Off', () => {
  const start = html.indexOf('function attachPresenceListener()');
  const end = html.indexOf('function handlePresenceVisibilityChange()', start);
  const listeners = html.slice(start, end);
  assert.match(listeners, /document\.addEventListener\("visibilitychange"/);
  assert.match(listeners, /window\.addEventListener\("blur"/);
  assert.match(listeners, /window\.addEventListener\("focus"/);
  assert.match(listeners, /window\.removeEventListener\("blur"/);
  assert.match(listeners, /window\.removeEventListener\("focus"/);
  assert.match(html, /document\.hasFocus\(\)/);
});
