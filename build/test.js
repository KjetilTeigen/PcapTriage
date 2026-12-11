const fs=require('fs'); const E=require('./engine.js');
const f=process.argv[2]; const t0=Date.now();
const r=E.analyze(new Uint8Array(fs.readFileSync(f)),{name:f});
console.log('time',Date.now()-t0,'ms frames',r.summary.frames,'verdict',r.verdict,r.score,JSON.stringify(r.counts), 'gw',JSON.stringify(r.summary.gateway),'lan',r.summary.lan,'cp',r.summary.capturePoint);
for(const x of r.findings) console.log(x.sev.padEnd(6),x.area.padEnd(9),x.title);
if(process.argv[3]) fs.writeFileSync(process.argv[3], JSON.stringify(r,null,1));
