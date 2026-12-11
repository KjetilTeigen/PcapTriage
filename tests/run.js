#!/usr/bin/env node
'use strict';
// Regression test: runs the engine on the synthetic samples and checks that every expected finding is reported.
// Usage: python3 build/build.py && node tests/run.js
const fs = require('fs'), path = require('path'), zlib = require('zlib');
const root = path.join(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'dist', 'PcapTriage.html'), 'utf8');
const src = /<script id="engine-src" type="text\/plain">([\s\S]*?)<\/script>/.exec(html)[1];
const PT = new Function('module', 'require', src + '\nreturn PcapTriage;')({}, require);
const expected = JSON.parse(fs.readFileSync(path.join(__dirname, 'expected.json'), 'utf8'));
let failed = 0;
for (const [file, want] of Object.entries(expected)) {
  let buf = fs.readFileSync(path.join(root, 'assets', 'samples', file));
  if (buf[0] === 0x1f) buf = zlib.gunzipSync(buf);
  const t0 = Date.now();
  const r = PT.analyze(new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength), { name: file });
  const titles = r.findings.map((f) => f.title);
  const missing = want.filter((w) => !titles.some((t) => t.includes(w)));
  console.log(`${missing.length ? 'FAIL' : 'ok  '} ${file}: ${r.findings.length} findings in ${Date.now() - t0} ms${missing.length ? ', missing: ' + missing.join(' | ') : ''}`);
  failed += missing.length;
}
process.exitCode = failed ? 1 : 0;
