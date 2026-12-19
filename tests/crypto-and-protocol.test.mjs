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
vm.runInContext(`${core}\nglobalThis.__offroomTest = { sha256, webCryptoHkdf, schnorrVerify, safeJsonParse, validateP256PublicRaw, encoder, hexToBytes, bytesToHex };`, context, { timeout: 5000 });
const api = context.__offroomTest;
const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');

// These tests cover selected cryptographic and input-validation checks.
// They do not exercise complete handshakes, relay behavior, or ratchet state transitions.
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
