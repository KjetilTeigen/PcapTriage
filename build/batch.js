const fs=require('fs'),path=require('path'),zlib=require('zlib');const E=require('./engine.js');
const files=process.argv.slice(2); let fails=0, ok=0, skipped=0;
for(const f of files){ let b; try{ b=fs.readFileSync(f); if(b[0]===0x1f&&b[1]===0x8b) b=zlib.gunzipSync(b);}catch(e){skipped++;continue;}
  const m=b.length>=4?b.readUInt32BE(0):0; if(![0xa1b2c3d4,0xd4c3b2a1,0xa1b23c4d,0x4d3cb2a1,0x0a0d0d0a].includes(m)){skipped++;continue;}
  const t=Date.now(); try{ const r=E.analyze(new Uint8Array(b.buffer,b.byteOffset,b.byteLength),{name:path.basename(f)}); ok++;
    const fs2=r.findings.filter(x=>x.sev!=='INFO'); console.log(`${path.basename(f)}\t${r.summary.frames}\t${Date.now()-t}ms\t${r.verdict}\t`+fs2.map(x=>x.sev[0]+':'+x.title).join(' || ').slice(0,600)); }
  catch(e){ const msg=String(e.message); if(/Not a pcap|no packets|too small/.test(msg)){skipped++;continue;} fails++; console.log('FAIL', path.basename(f), (e.stack||'').split('\n').slice(0,3).join(' | ')); } }
console.error('ok',ok,'fail',fails,'skipped',skipped);
