#!/usr/bin/env node
// Recompute and verify the inline script/style hashes; --update writes both CSP policies.
import { readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const htmlPath = resolve(root, 'index.html');
const headersPath = resolve(root, '_headers');
const update = process.argv.includes('--update');
const check = process.argv.includes('--check') || !update;

function hash(text) {
  return `sha256-${createHash('sha256').update(text, 'utf8').digest('base64')}`;
}
function exactlyOne(source, pattern, label) {
  const matches = [...source.matchAll(pattern)];
  if (matches.length !== 1) throw new Error(`expected exactly one ${label}; found ${matches.length}`);
  return matches[0];
}
function replaceDirective(policy, directive, digest) {
  const pattern = new RegExp(`(^|;\\s*)${directive}\\s+[^;]+`, 'i');
  const matches = [...policy.matchAll(new RegExp(pattern.source, 'g'))];
  if (matches.length !== 1) throw new Error(`expected exactly one ${directive} directive`);
  return policy.replace(pattern, (_whole, prefix) => `${prefix}${directive} '${digest}'`);
}

try {
  let [html, headers] = await Promise.all([
    readFile(htmlPath, 'utf8'),
    readFile(headersPath, 'utf8'),
  ]);
  const script = exactlyOne(html, /<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi, 'inline script')[1];
  const style = exactlyOne(html, /<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi, 'inline stylesheet')[1];
  const metaMatch = exactlyOne(html, /(<meta\s+http-equiv="Content-Security-Policy"\s+content=")([^"]*)("[^>]*>)/gi, 'CSP meta policy');
  const headerMatch = exactlyOne(headers, /(^\s*Content-Security-Policy:\s*)(.+)$/gim, 'CSP header');
  const scriptHash = hash(script);
  const styleHash = hash(style);
  const markup = html
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, '')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style\s*>/gi, '');
  if (/<[a-z][\w:-]*\b[^>]*\s(?:style|on[a-z][\w:-]*)\s*=/i.test(markup)) {
    throw new Error('inline style/event-handler HTML attributes are not permitted');
  }
  if (/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b|document\.write|\beval\s*\(|new\s+Function\b/.test(script)) {
    throw new Error('forbidden executable DOM/code sink found in inline script');
  }
  const oldMeta = metaMatch[2];
  const oldHeader = headerMatch[2].trim();
  const newMeta = replaceDirective(replaceDirective(oldMeta, 'script-src', scriptHash), 'style-src', styleHash);
  const newHeader = replaceDirective(replaceDirective(oldHeader, 'script-src', scriptHash), 'style-src', styleHash);
  const required = ["default-src 'none'", "base-uri 'none'", "object-src 'none'", "frame-src 'none'", "trusted-types 'none'", "require-trusted-types-for 'script'"];
  for (const policy of [newMeta, newHeader]) {
    for (const directive of required) {
      if (!policy.includes(directive)) throw new Error(`CSP missing required directive: ${directive}`);
    }
    if (/\b(?:unsafe-inline|unsafe-eval)\b/.test(policy)) throw new Error('unsafe CSP source expression found');
  }
  if (!newHeader.includes("frame-ancestors 'none'")) {
    throw new Error("_headers must retain frame-ancestors 'none'");
  }
  if (update) {
    html = html.replace(metaMatch[0], `${metaMatch[1]}${newMeta}${metaMatch[3]}`);
    headers = headers.replace(headerMatch[0], `${headerMatch[1]}${newHeader}`);
    await writeFile(htmlPath, html);
    await writeFile(headersPath, headers);
    console.log('UPDATED: inline script/style hashes in index.html and _headers');
  } else if (check) {
    if (oldMeta !== newMeta) throw new Error('HTML meta CSP hashes do not match index.html; run with --update');
    if (oldHeader !== newHeader) throw new Error('_headers CSP hashes do not match index.html; run with --update');
  }
  console.log('PASS: exactly one inline script and stylesheet found');
  console.log(`script-src ${scriptHash}`);
  console.log(`style-src  ${styleHash}`);
  console.log("PASS: meta CSP and _headers match; required directives and frame-ancestors 'none' are present");
  console.log('PASS: no inline style/event-handler attributes or forbidden DOM/code sinks found');
  if (!update) console.log('PASS: read-only check; no files modified');
} catch (error) {
  console.error(`FAIL: ${error.message}`);
  process.exitCode = 1;
}
