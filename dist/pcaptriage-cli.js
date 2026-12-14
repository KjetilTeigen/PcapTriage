#!/usr/bin/env node
'use strict';
// PcapTriage command line: analyses a capture with the same engine as PcapTriage.html
// and writes a self-contained HTML report (and optionally JSON or Markdown summary).
// Needs Node.js 16 or later and PcapTriage.html in the same folder.
const fs = require('fs'), path = require('path'), zlib = require('zlib');

function usage() {
  console.log('Usage: node pcaptriage-cli.js <capture.pcap|pcapng|gz> [--out report.html] [--json report.json] [--quiet] [--fail-on high|medium] [--psk passphrase[:ssid]]...\n       node pcaptriage-cli.js <capture> --sanitize out.pcapng [--keep-oui] [--no-names] [--strip-payload] [--keep-comments] [--map mapping.json] [--seed text]');
  process.exit(1);
}
const args = process.argv.slice(2);
if (!args.length || args.includes('-h') || args.includes('--help')) usage();
const opt = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : null; };
const valued = ['--out', '--json', '--fail-on', '--sanitize', '--map', '--seed', '--psk'];
const psk = args.map((a, i) => (a === '--psk' ? args[i + 1] : null)).filter(Boolean);
const input = args.find((a, i) => !a.startsWith('--') && (i === 0 || !valued.includes(args[i - 1])));
if (!input) usage();
const htmlPath = path.join(__dirname, 'PcapTriage.html');
if (!fs.existsSync(htmlPath)) { console.error('PcapTriage.html must be in the same folder as this script'); process.exit(2); }
const template = fs.readFileSync(htmlPath, 'utf8');
const m = /<script id="engine-src" type="text\/plain">([\s\S]*?)<\/script>/.exec(template);
const PT = new Function('module', 'require', m[1] + '\nreturn PcapTriage;')({}, require);

(async () => {
// stream the file so captures of any size work; gzip is decompressed on the fly
const fd = fs.openSync(input, 'r'), head = Buffer.alloc(2); fs.readSync(fd, head, 0, 2, 0); fs.closeSync(fd);
const size = fs.statSync(input).size, gz = head[0] === 0x1f && head[1] === 0x8b;
const stream = gz ? fs.createReadStream(input, { highWaterMark: 4 << 20 }).pipe(zlib.createGunzip({ chunkSize: 1 << 20 })) : fs.createReadStream(input, { highWaterMark: 4 << 20 });
const it = stream[Symbol.asyncIterator]();
const readNext = async () => { const x = await it.next(); return x.done ? { done: true } : { done: false, value: new Uint8Array(x.value.buffer, x.value.byteOffset, x.value.length) }; };
if (opt('--sanitize')) {
  const outFile = opt('--sanitize');
  const res = await PT.sanitizeStream(readNext, { keepOui: args.includes('--keep-oui'), names: !args.includes('--no-names'), stripPayload: args.includes('--strip-payload'), keepComments: args.includes('--keep-comments'), seed: opt('--seed') || null });
  const fd2 = fs.openSync(outFile, 'w'); for (const p of res.parts) fs.writeSync(fd2, p); fs.closeSync(fd2);
  if (opt('--map')) fs.writeFileSync(opt('--map'), JSON.stringify(res.mapping, null, 1));
  console.log(`Sanitized ${res.frames.toLocaleString()} frames -> ${outFile}${opt('--map') ? ' (mapping: ' + opt('--map') + ', keep it private)' : ''}`);
  return;
}
const t0 = Date.now();
const r = await PT.analyzeStream(readNext, gz ? size * 3 : size, { name: path.basename(input), wpa: psk.length ? psk : null });
const ms = Date.now() - t0;

const base = path.basename(input).replace(/\.gz$/i, '').replace(/\.(pcapng|pcap|cap)$/i, '');
const out = opt('--out') || base + '_report.html';
const data = JSON.stringify({ name: path.basename(input), result: r }).replace(/</g, '\\u003c');
fs.writeFileSync(out, template.replace('<script id="preloaded" type="application/json"></script>', '<script id="preloaded" type="application/json">' + data + '</script>'));
if (opt('--json')) fs.writeFileSync(opt('--json'), JSON.stringify(r, null, 1));

if (!args.includes('--quiet')) {
  const c = r.counts;
  console.log(`${r.file.name}: ${r.summary.frames} frames, ${r.summary.duration.toFixed(1)} s, analysed in ${ms} ms`);
  console.log(`Verdict: ${r.verdict} (health ${r.score}/100)  HIGH ${c.HIGH}  MEDIUM ${c.MEDIUM}  LOW ${c.LOW}  INFO ${c.INFO}`);
  if (r.wifi) console.log(`Wi-Fi: ${r.wifi.clients.length} clients, ${r.wifi.aps.length} BSSIDs, ${r.wifi.roams.length} roams`);
  for (const f of r.findings) if (f.sev !== 'INFO') console.log(`  ${f.id.padEnd(4)} ${f.sev.padEnd(6)} ${f.title}`);
  console.log(`Report: ${out}`);
}
const failOn = (opt('--fail-on') || '').toLowerCase();
if ((failOn === 'high' && r.counts.HIGH) || (failOn === 'medium' && (r.counts.HIGH || r.counts.MEDIUM))) process.exitCode = 3;
})().catch((e) => { console.error('PcapTriage: ' + (e && e.message || e)); process.exit(1); });
