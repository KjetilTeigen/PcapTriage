// Regression on public captures: node tests/public-captures.js <expectations.json> <capture directory>
// Each expected capture must produce a finding whose title contains the listed phrase.
// The captures are not part of this repository; download and extract them first (see the "source" field).
const fs = require('fs'), path = require('path'), zlib = require('zlib');
const [, , expFile, dir] = process.argv;
if (!expFile || !dir) { console.error('usage: node tests/public-captures.js <expectations.json> <capture directory>'); process.exit(2); }
const E = JSON.parse(fs.readFileSync(expFile, 'utf8'));
const html = fs.readFileSync(path.join(__dirname, '..', 'dist', 'PcapTriage.html'), 'utf8');
const src = /<script id="engine-src" type="text\/plain">([\s\S]*?)<\/script>/.exec(html)[1];
const { analyze } = new Function('module', 'require', src + '\nreturn PcapTriage;')({}, require);
const files = new Map();
(function walk(d) { for (const f of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, f.name); if (f.isDirectory()) { if (f.name !== '__MACOSX') walk(p); } else if (!files.has(f.name)) files.set(f.name, p); } })(dir);
let ok = 0, bad = 0, missing = 0;
for (const [name, phrase] of Object.entries(E.expect)) {
  const p = files.get(name); if (!p) { missing++; continue; }
  let b = fs.readFileSync(p); if (b[0] === 0x1f && b[1] === 0x8b) b = zlib.gunzipSync(b);
  const R = analyze(new Uint8Array(b.buffer, b.byteOffset, b.length), {});
  if (R.findings.some((f) => f.title.includes(phrase))) ok++; else { bad++; console.log('MISS', name, '-', phrase, '| got:', R.findings.slice(0, 2).map((f) => f.title).join(' || ')); }
}
console.log(`public captures: ${ok} ok, ${bad} missed, ${missing} not found locally`);
process.exit(bad ? 1 : 0);
