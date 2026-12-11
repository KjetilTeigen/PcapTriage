#!/usr/bin/env node
'use strict';
// Sanitizer regression: the sanitized samples must give the same findings (severity and area) as the
// originals, and must not contain the original identifiers listed below.
const fs = require('fs'), path = require('path'), zlib = require('zlib');
const html = fs.readFileSync(path.join(__dirname, '..', 'dist', 'PcapTriage.html'), 'utf8');
const src = /<script id="engine-src" type="text\/plain">([\s\S]*?)<\/script>/.exec(html)[1];
const PT = new Function('module', 'require', src + '\nreturn PcapTriage;')({}, require);
const SECRETS = {
  'office-network-sample.pcapng.gz': ['corp.example', 'intranet', 'example.org', '10.20.30.', 'b8:27:eb:de:ad:01'],
  'wifi-roaming-sample.pcapng.gz': ['ExampleIoT', 'ExampleCorp', '02:3c:a4:00:00:0a'],
};
(async () => {
  let failed = 0;
  for (const [file, secrets] of Object.entries(SECRETS)) {
    const raw = zlib.gunzipSync(fs.readFileSync(path.join(__dirname, '..', 'assets', 'samples', file)));
    const u8 = new Uint8Array(raw.buffer, raw.byteOffset, raw.length);
    let done = false;
    const res = await PT.sanitizeStream(async () => (done ? { done: true } : ((done = true), { done: false, value: u8 })), { seed: 'test' });
    const out = Buffer.concat(res.parts.map((p) => Buffer.from(p.buffer, p.byteOffset, p.length)));
    const a = PT.analyze(u8, {}), b = PT.analyze(new Uint8Array(out.buffer, out.byteOffset, out.length), {});
    const mix = (R) => R.findings.map((f) => f.sev + '|' + f.area).sort().join(',');
    const lower = out.toString('latin1').toLowerCase();
    const leaks = secrets.filter((s) => (/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(s) ? out.includes(Buffer.from(s.replace(/:/g, ''), 'hex')) : lower.includes(s.toLowerCase())));
    const ok = mix(a) === mix(b) && !leaks.length;
    if (!ok) failed++;
    console.log(`${ok ? 'ok  ' : 'FAIL'} ${file}: ${a.findings.length} -> ${b.findings.length} findings${mix(a) === mix(b) ? '' : ' (different)'}${leaks.length ? ', leaked: ' + leaks.join(', ') : ''}`);
  }
  process.exit(failed ? 1 : 0);
})();
