#!/usr/bin/env node
// Verify the inline script and stylesheet hashes in both CSP policies.
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const htmlPath = resolve(root, 'index.html');
const headersPath = resolve(root, '_headers');

function fail(message) {
  console.error(`FAIL: ${message}`);
  process.exitCode = 1;
}
function hash(text) {
  return `sha256-${createHash('sha256').update(text, 'utf8').digest('base64')}`;
}
function extractExactlyOne(source, pattern, label) {
  const matches = [...source.matchAll(pattern)];
  if (matches.length !== 1) throw new Error(`expected exactly one ${label}; found ${matches.length}`);
  return matches[0][1];
}

try {
  const [html, headers] = await Promise.all([
    readFile(htmlPath, 'utf8'),
    readFile(headersPath, 'utf8'),
  ]);
  const script = extractExactlyOne(html, /<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi, 'inline script');
  const style = extractExactlyOne(html, /<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi, 'inline stylesheet');
  const meta = extractExactlyOne(html, /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]*)"[^>]*>/gi, 'CSP meta policy');
  const headerMatch = headers.match(/^\s*Content-Security-Policy:\s*(.+)$/im);
  if (!headerMatch) throw new Error('missing Content-Security-Policy in _headers');
  const edge = headerMatch[1].trim();
  const scriptHash = hash(script);
  const styleHash = hash(style);
  for (const [name, policy] of [['HTML meta', meta], ['_headers', edge]]) {
    if (!policy.includes(`script-src '${scriptHash}'`)) fail(`${name} script-src hash does not match index.html (${scriptHash})`);
    if (!policy.includes(`style-src '${styleHash}'`)) fail(`${name} style-src hash does not match index.html (${styleHash})`);
  }
  if (!edge.includes("frame-ancestors 'none'")) fail('_headers must retain frame-ancestors none (not enforceable from a meta CSP)');
  if (process.exitCode) throw new Error('CSP verification failed');
  console.log('PASS: exactly one inline script and stylesheet found');
  console.log(`PASS: script-src ${scriptHash}`);
  console.log(`PASS: style-src  ${styleHash}`);
  console.log('PASS: both CSPs contain the computed hashes; _headers retains frame-ancestors');
  console.log('PASS: read-only check; no files modified');
} catch (error) {
  fail(error.message);
}
