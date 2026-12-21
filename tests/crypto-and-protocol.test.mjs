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
  validatePresencePacket, acceptPresenceNotice, createPresenceStateMachine,
  validatePacketData, acceptTypingSequence, createGenerationGate, createCancelableTimerTask,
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
  assert.match(detach, /session\.presenceMachine\.stop\(\)/);
  assert.match(html, /session\.presenceGate\.invalidate\(\)/);
  assert.match(html, /broadcastPacket\(\{ type: "presence", state: state, seq: seq \}, true, false, allowed\)/);
});

test('Presence labels explain independent per-user sending and receiving', () => {
  assert.match(html, /Presence: Off/);
  assert.match(html, /Presence and Cover traffic work independently per user after E2EE connects\./);
  assert.doesNotMatch(html, /Presence \(send my activity\)/);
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


test('Presence debounce coalesces blur and visibility bursts into the final settled state', () => {
  let state = 'active';
  let nextId = 0;
  const pending = new Map();
  const sent = [];
  const machine = api.createPresenceStateMachine((fn) => {
    const id = ++nextId;
    pending.set(id, fn);
    return id;
  }, (id) => pending.delete(id), () => state,
  (value, seq) => sent.push({ state: value, seq }), 220);
  const fireLatest = () => {
    const entries = [...pending.entries()];
    pending.clear();
    for (const [, callback] of entries) callback();
  };

  state = 'away';
  machine.start();                 // initial blur
  machine.notify();                // visibilitychange hidden
  state = 'active';
  machine.notify();                // focus/pageshow wins before debounce settles
  assert.equal(pending.size, 1);
  fireLatest();
  assert.deepEqual(sent, [{ state: 'active', seq: 1 }]);

  state = 'away';
  machine.notify();                // rapid blur + visibilitychange
  machine.notify();
  fireLatest();
  assert.deepEqual(sent, [
    { state: 'active', seq: 1 },
    { state: 'away', seq: 2 },
  ]);
  assert.equal(machine.getSequence(), 2);
});

test('Presence state machine deduplicates settled states and cancels on Off', () => {
  let state = 'active';
  let nextId = 0;
  const pending = new Map();
  const sent = [];
  const machine = api.createPresenceStateMachine((fn) => {
    const id = ++nextId;
    pending.set(id, fn);
    return id;
  }, (id) => pending.delete(id), () => state,
  (value, seq) => sent.push({ state: value, seq }), 200);
  const flush = () => {
    const callbacks = [...pending.values()];
    pending.clear();
    callbacks.forEach((callback) => callback());
  };
  machine.start();
  flush();
  machine.notify();
  flush();
  assert.deepEqual(sent, [{ state: 'active', seq: 1 }]);
  state = 'away';
  machine.notify();
  assert.equal(machine.isPending(), true);
  machine.stop();
  assert.equal(machine.isPending(), false);
  assert.equal(pending.size, 0);
  flush();
  assert.deepEqual(sent, [{ state: 'active', seq: 1 }]);
});

test('Presence receiver rejects stale, duplicate, and out-of-order sequence numbers', () => {
  const receiver = { lastSeq: 0, lastState: '' };
  assert.equal(api.validatePresencePacket({ type: 'presence', state: 'away', seq: 5 }), true);
  assert.equal(api.validatePresencePacket({ type: 'presence', state: 'away', seq: 0 }), false);
  assert.equal(api.validatePresencePacket({ type: 'presence', state: 'away', seq: 1.5 }), false);
  assert.equal(api.acceptPresenceNotice({ type: 'presence', state: 'away', seq: 5 }, receiver), true);
  assert.equal(api.acceptPresenceNotice({ type: 'presence', state: 'active', seq: 4 }, receiver), false);
  assert.equal(api.acceptPresenceNotice({ type: 'presence', state: 'away', seq: 5 }, receiver), false);
  assert.equal(api.acceptPresenceNotice({ type: 'presence', state: 'away', seq: 6 }, receiver), false);
  assert.equal(receiver.lastSeq, 6);
  assert.equal(api.acceptPresenceNotice({ type: 'presence', state: 'active', seq: 7 }, receiver), true);
  assert.equal(receiver.lastState, 'active');
  assert.equal(api.acceptPresenceNotice({ type: 'presence', state: 'away' }, receiver), false);
  const legacy = { lastSeq: 0, lastState: '' };
  assert.equal(api.acceptPresenceNotice({ type: 'presence', state: 'away' }, legacy), true);
  assert.equal(api.acceptPresenceNotice({ type: 'presence', state: 'active', seq: 1 }, legacy), true);
  assert.equal(api.acceptPresenceNotice({ type: 'presence', state: 'away' }, legacy), false);
});

test('Presence receive is independent of the receiver local toggle and sequence state is per session', () => {
  const receiveStart = html.indexOf('if (validatePresencePacket(data))');
  const receiveEnd = html.indexOf('if (!validatePacketData(data, session.sessionId))', receiveStart);
  const receive = html.slice(receiveStart, receiveEnd);
  assert.match(receive, /acceptPresenceNotice\(data, session\.peerPresenceState\)/);
  assert.match(receive, /appendPresenceNotice\(data\.state\)/);
  assert.doesNotMatch(receive, /presenceEnabled/);
  assert.match(html, /peerPresenceState: \{ lastSeq: 0, lastState: "" \}/);
});

test('Presence sender sequence and generation guards preserve ratchet-safe dispatch ordering', () => {
  assert.match(html, /broadcastPacket\(\{ type: "presence", state: state, seq: seq \}, true, false, allowed\)/);
  assert.match(html, /session\.presenceGate\.invalidate\(\);[\s\S]{0,180}const generation = gate\.capture\(\)/);
  const sendStart = html.indexOf('async function performBroadcast(');
  const sendEnd = html.indexOf('function broadcastPacket(', sendStart);
  const send = html.slice(sendStart, sendEnd);
  assert.match(send, /finish dispatching this one/);
  assert.match(html, /window\.addEventListener\("pageshow", wakeNetworkAndPresence\)/);
  assert.match(html, /window\.addEventListener\("pagehide"/);
});

test('Typing debounce sends explicit stop and clears local and peer timers', () => {
  const stopStart = html.indexOf('function stopLocalTyping(sendStop)');
  const stopEnd = html.indexOf('function scheduleLocalTyping()', stopStart);
  const stop = html.slice(stopStart, stopEnd);
  assert.match(stop, /clearLocalTypingTimers\(\)/);
  assert.match(stop, /TYPING_STOP/);
  const scheduleStart = html.indexOf('function scheduleLocalTyping()');
  const scheduleEnd = html.indexOf('function showTypingIndicator()', scheduleStart);
  const schedule = html.slice(scheduleStart, scheduleEnd);
  assert.match(schedule, /setRoomTimeout\(/);
  assert.match(schedule, /document\.hidden/);
  assert.match(schedule, /document\.hasFocus\(\)/);
  const hideStart = html.indexOf('function hideTypingIndicator()');
  const hideEnd = html.indexOf('function clearMessageDom()', hideStart);
  assert.match(html.slice(hideStart, hideEnd), /clearRoomTimeout\(session\.peerTypingTimer\)/);
  assert.match(html, /window\.addEventListener\("blur", function \(\) \{ stopLocalTyping\(true\); \}\)/);
  assert.match(html, /data\.t === "TYPING_STOP"/);
});

test('v2.2.1 privacy and footer text remain concise and match release requirements', () => {
  assert.match(html, /Presence: Off/);
  assert.match(html, /Presence and Cover traffic work independently per user after E2EE connects\./);
  assert.doesNotMatch(html, /Presence \(send my activity\)/);
  const footerStart = html.indexOf('<footer class="zr-footer">');
  const footerEnd = html.indexOf('</footer>', footerStart);
  const footer = html.slice(footerStart, footerEnd);
  assert.match(footer, /SHA-256:/);
  assert.doesNotMatch(footer, /Live SHA-256|Compare with the published release checksum/);
  assert.match(footer, /For lawful private communication only/);
  assert.match(footer, /a zero-trace production/);
});


test('TYPING_STOP is an allowlisted authenticated session packet', () => {
  const peerSid = 'a'.repeat(16);
  const localSid = 'b'.repeat(16);
  assert.equal(api.validatePacketData({ t: 'TYPING_STOP', sid: peerSid }, localSid), true);
  assert.equal(api.validatePacketData({ t: 'TYPING_STOP', sid: peerSid, extra: true }, localSid), false);
  assert.equal(api.validatePacketData({ t: 'TYPING_STOP', sid: localSid }, localSid), false);
  assert.equal(api.validatePacketData({ t: 'TYPING', sid: peerSid, seq: 3 }, localSid), true);
  assert.equal(api.validatePacketData({ t: 'TYPING_STOP', sid: peerSid, seq: 0 }, localSid), false);
});

test('Typing cleanup also runs on relay transport loss and after sending a message', () => {
  const reconnectStart = html.indexOf('const scheduleReconnect = function ()');
  const reconnectEnd = html.indexOf('ws.onclose = scheduleReconnect', reconnectStart);
  const reconnect = html.slice(reconnectStart, reconnectEnd);
  assert.match(reconnect, /!hasOpenRelayTransport\(\)/);
  assert.match(reconnect, /session\.presenceMachine\.stop\(\)/);
  assert.match(reconnect, /stopLocalTyping\(false\)/);
  assert.match(reconnect, /hideTypingIndicator\(\)/);
  assert.match(html, /if \(session\.presenceEnabled && session\.keyConfirmed && session\.presenceMachine\) \{\s*session\.presenceMachine\.start\(\);/);
  assert.match(html, /function hasOpenRelayTransport\(\)/);
  const presenceSendStart = html.indexOf('function broadcastPresenceState(state, seq)');
  const presenceSendEnd = html.indexOf('function attachPresenceListener()', presenceSendStart);
  assert.match(html.slice(presenceSendStart, presenceSendEnd), /if \(!hasOpenRelayTransport\(\)\) \{\s*if \(session\.presenceMachine\) session\.presenceMachine\.stop\(\)/);
  const sendStart = html.indexOf('async function handleSendMessage()');
  const sendEnd = html.indexOf('function initBrandIcons()', sendStart);
  assert.match(html.slice(sendStart, sendEnd), /msgInput\.value = "";[\s\S]{0,100}stopLocalTyping\(true\)/);
});

test('Footer digest is computed from the served document bytes, not a previous release hash', () => {
  const hashStart = html.indexOf('async function initLiveSha256()');
  const hashEnd = html.indexOf('function syncChatViewport()', hashStart);
  const hashCode = html.slice(hashStart, hashEnd);
  assert.match(hashCode, /fetch\(window\.location\.href/);
  assert.match(hashCode, /crypto\.subtle\.digest\("SHA-256", buffer\)/);
  assert.match(hashCode, /hashEl\.textContent = "SHA-256: " \+ hex/);
  assert.doesNotMatch(hashCode, /5dfccbdac3abd944688c8b52df8b87c113fd09a86517624fda2842c3fc495fd0/);
});


test('Typing sequence rejects a delayed start after a newer stop', () => {
  const receiver = { lastSeq: 0 };
  assert.equal(api.acceptTypingSequence({ t: 'TYPING', seq: 8 }, receiver), true);
  assert.equal(api.acceptTypingSequence({ t: 'TYPING_STOP', seq: 10 }, receiver), true);
  assert.equal(api.acceptTypingSequence({ t: 'TYPING', seq: 9 }, receiver), false);
  assert.equal(api.acceptTypingSequence({ t: 'TYPING_STOP', seq: 10 }, receiver), false);
  assert.equal(api.acceptTypingSequence({ t: 'TYPING', seq: 11 }, receiver), true);
  const legacy = { lastSeq: 0 };
  assert.equal(api.acceptTypingSequence({ t: 'TYPING' }, legacy), true);
  assert.equal(api.acceptTypingSequence({ t: 'TYPING_STOP', seq: 1 }, legacy), true);
  assert.equal(api.acceptTypingSequence({ t: 'TYPING' }, legacy), false);
});

test('v2.2.1 uses one global fixed-bottom toast for both views', () => {
  const toastMatches = html.match(/<div\b[^>]*\bid="toast"[^>]*>/g) || [];
  assert.equal(toastMatches.length, 1);
  assert.match(toastMatches[0], /class="toast-banner"/);
  assert.match(toastMatches[0], /role="status"/);
  assert.match(toastMatches[0], /aria-live="polite"/);
  const cssStart = html.indexOf('.toast-banner {');
  const cssEnd = html.indexOf('.toast-banner.visible', cssStart);
  const toastCss = html.slice(cssStart, cssEnd);
  assert.match(toastCss, /position:\s*fixed/);
  assert.match(toastCss, /left:\s*50%/);
  assert.match(toastCss, /bottom:\s*calc\(14px \+ env\(safe-area-inset-bottom/);
  assert.match(toastCss, /pointer-events:\s*none/);
  assert.match(toastCss, /z-index:\s*9999/);
  assert.match(toastCss, /transform:\s*translate\(-50%/);
  assert.match(toastCss, /body\.mode-chat \.toast-banner[\s\S]*bottom:\s*calc\(210px \+ env\(safe-area-inset-bottom/);
  assert.doesNotMatch(toastCss, /right:\s*14px|top:\s*54px/);
});

test('Copy Link, Safety Code, and SHA-256 report actual clipboard success or failure through showToast', () => {
  const copyStart = html.indexOf('async function copyToClipboard(text)');
  const copyEnd = html.indexOf('function fallbackCopy(text)', copyStart);
  assert.match(html.slice(copyStart, copyEnd), /await navigator\.clipboard\.writeText\(text\)/);
  assert.match(html.slice(copyStart, copyEnd), /return true/);
  assert.match(html.slice(copyStart, copyEnd), /return fallbackCopy\(text\)/);
  const fallbackStart = html.indexOf('function fallbackCopy(text)');
  const fallbackEnd = html.indexOf('async function initLiveSha256()', fallbackStart);
  assert.match(html.slice(fallbackStart, fallbackEnd), /return false/);

  const linkStart = html.indexOf('copyLinkBtn.addEventListener("click"');
  const linkEnd = html.indexOf('destroyBtn.addEventListener("click"', linkStart);
  assert.match(html.slice(linkStart, linkEnd), /await copyToClipboard\(url\)/);
  assert.match(html.slice(linkStart, linkEnd), /showToast\(copied \? "Link copied!" : "Link copy failed"\)/);

  const pinStart = html.indexOf('async function copySafetyCode()');
  const pinEnd = html.indexOf('function updatePrivacyControlsUi()', pinStart);
  assert.match(html.slice(pinStart, pinEnd), /await copyToClipboard\(session\.safetyCode\)/);
  assert.match(html.slice(pinStart, pinEnd), /showToast\(copied \? "Safety Code copied!" : "Safety Code copy failed"\)/);

  const hashStart = html.indexOf('async function initLiveSha256()');
  const hashEnd = html.indexOf('function syncChatViewport()', hashStart);
  assert.match(html.slice(hashStart, hashEnd), /await copyToClipboard\(hex\)/);
  assert.match(html.slice(hashStart, hashEnd), /showToast\(copied \? "SHA-256 copied!" : "SHA-256 copy failed"\)/);
});

test('Destroy confirmation and completion feedback use the shared toast helper', () => {
  const destroyStart = html.indexOf('destroyBtn.addEventListener("click"');
  const destroyEnd = html.indexOf('sendBtn.addEventListener("click"', destroyStart);
  const destroyHandler = html.slice(destroyStart, destroyEnd);
  assert.match(destroyHandler, /showToast\("Press Destroy again to confirm", 3000\)/);
  assert.match(destroyHandler, /showToast\("Destroying room…"\)/);
  const wipeStart = html.indexOf('function performWipe(reason)');
  const wipeEnd = html.indexOf('function clearRoomTimerFields()', wipeStart);
  assert.match(html.slice(wipeStart, wipeEnd), /showToast\("Room destroyed by peer"\)/);
  assert.match(html.slice(wipeStart, wipeEnd), /showToast\("Room destroyed"\)/);
});

test('Global toast replaces the prior message and resets its single hide timer', () => {
  const toastStart = html.indexOf('function showToast(text, duration)');
  const toastEnd = html.indexOf('async function copyToClipboard(text)', toastStart);
  const helper = html.slice(toastStart, toastEnd);
  assert.match(helper, /if \(toastTimer !== null\)\s*\{\s*clearTimeout\(toastTimer\)/);
  assert.match(helper, /toastEl\.textContent = String\(text\)/);
  assert.match(helper, /toastTimer = setTimeout\(/);
  assert.match(helper, /toastTimer = null/);
});

test('v2.2.1 preserves strict markup and executable-sink constraints', () => {
  const markup = html
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, '')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style\s*>/gi, '');
  assert.doesNotMatch(markup, /<[a-z][\w:-]*\b[^>]*\s(?:style|on[a-z][\w:-]*)\s*=/i);
  const scriptMatch = html.match(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/i);
  assert.ok(scriptMatch);
  assert.doesNotMatch(scriptMatch[1], /\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b|document\.write|\beval\s*\(|new\s+Function\b/);
  assert.match(html, /<span class="zr-version">v2\.2\.1<\/span>/);
});
