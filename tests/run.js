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
const options = expected._options || {};
// extra captures generated at test time: node tests/run.js /tmp/hop.pcapng
const extra = {};
for (const a of process.argv.slice(2)) if (expected['_generated'] && expected['_generated'][path.basename(a)]) extra[path.resolve(a)] = expected['_generated'][path.basename(a)];
for (const [file, want] of Object.entries(Object.assign({}, expected, extra))) {
  if (file.startsWith('_')) continue;
  const fp = file.startsWith('/') ? file : path.join(root, 'assets', 'samples', file);
  if (!fs.existsSync(fp)) { console.log(`skip ${file}: not found`); continue; }
  let buf = fs.readFileSync(fp);
  if (buf[0] === 0x1f) buf = zlib.gunzipSync(buf);
  const t0 = Date.now();
  const r = PT.analyze(new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength), Object.assign({ name: file }, options[file] || {}));
  const titles = r.findings.map((f) => f.title);
  const missing = want.filter((w) => !titles.some((t) => t.includes(w)));
  console.log(`${missing.length ? 'FAIL' : 'ok  '} ${file}: ${r.findings.length} findings in ${Date.now() - t0} ms${missing.length ? ', missing: ' + missing.join(' | ') : ''}`);
  failed += missing.length;
}
process.exitCode = failed ? 1 : 0;
