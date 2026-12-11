// Builds assets/oui.txt.gz from the IEEE registry in the npm package oui-data (BSD-2-Clause, IEEE data).
// Usage: npm pack oui-data && tar xzf oui-data-*.tgz && node tools/make_oui.js package/index.json
const fs = require('fs'), zlib = require('zlib'), path = require('path');
const src = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const SUFFIX = /[,.]?\s+(co\.?,?\s*ltd\.?|company limited|co\.?\s*limited|corporation|corp\.?|incorporated|inc\.?|limited|ltd\.?|llc|l\.l\.c\.|gmbh(\s*&\s*co\.?\s*kg)?|ag|s\.?a\.?s?\.?|s\.?r\.?l\.?|b\.?v\.?|oy|ab|a\/s|as|pty\.?|plc|k\.?k\.?|technology co|technologies co|electronics co)\.?$/i;
const out = [];
for (const [k, v] of Object.entries(src)) {
  let n = String(v).split('\n')[0].trim().replace(/\s+/g, ' ');
  if (!n || /^private$/i.test(n)) continue;
  for (let i = 0; i < 3; i++) n = n.replace(SUFFIX, '').replace(/[,.\s]*\bco\.?,?\s*ltd\.?$/i, '').replace(/[,.\s]+(inc|ltd|llc|corp)\.?$/i, '').trim();
  n = n.replace(/[,.\s]+$/, '');
  if (n === n.toUpperCase() && n.length > 4) n = n.toLowerCase().replace(/\b([a-z])/g, (m) => m.toUpperCase());
  out.push(k.toLowerCase() + '\t' + n.slice(0, 40));
}
out.sort();
const txt = out.join('\n');
const gz = zlib.gzipSync(Buffer.from(txt), { level: 9 });
fs.writeFileSync(path.join(__dirname, '..', 'assets', 'oui.txt.gz'), gz);
console.log(out.length, 'entries,', txt.length, 'bytes raw,', gz.length, 'bytes gzip');
