'use strict';
/* PcapTriage engine: capture readers, frame decoders and shared helpers.
   Plain JavaScript, no dependencies; runs in a browser worker and in Node. */

const VERSION = '2.4.1';

// ------------------------------------------------------------------ byte helpers
const u16 = (b, o) => (b[o] << 8) | b[o + 1];
const u32 = (b, o) => ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];
const hex2 = (x) => (x < 16 ? '0' : '') + x.toString(16);

function ip4(b, o) { return b[o] + '.' + b[o + 1] + '.' + b[o + 2] + '.' + b[o + 3]; }

function ip6(b, o) {
  const g = [];
  for (let i = 0; i < 8; i++) g.push(u16(b, o + 2 * i));
  let bs = -1, bl = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i; while (j < 8 && g[j] === 0) j++;
    if (j - i > bl && j - i > 1) { bs = i; bl = j - i; }
    i = j;
  }
  const h = g.map((x) => x.toString(16));
  if (bs < 0) return h.join(':');
  return h.slice(0, bs).join(':') + '::' + h.slice(bs + bl).join(':');
}

function mac(b, o) {
  return hex2(b[o]) + ':' + hex2(b[o + 1]) + ':' + hex2(b[o + 2]) + ':' + hex2(b[o + 3]) + ':' + hex2(b[o + 4]) + ':' + hex2(b[o + 5]);
}

function ip4num(s) { const p = s.split('.'); return ((+p[0] << 24) >>> 0) + (+p[1] << 16) + (+p[2] << 8) + (+p[3]); }
function isIPv4(s) { return typeof s === 'string' && /^\d+\.\d+\.\d+\.\d+$/.test(s); }
function isPrivate4(s) {
  if (!isIPv4(s)) return false;
  const n = ip4num(s);
  return (n >>> 24) === 10 || (n >>> 20) === (172 << 4 | 1) || (n >>> 16) === (192 << 8 | 168) || (n >>> 22) === ((100 << 2) | 1);
}
function isMulticastIP(s) {
  if (isIPv4(s)) { const f = +s.split('.')[0]; return f >= 224 && f <= 239; }
  return s.startsWith('ff');
}
function isBroadcastIP(s) { return s === '255.255.255.255' || / *\.255$/.test(s); }

function ascii(b, o, n) {
  let s = '';
  const e = Math.min(b.length, o + n);
  for (let i = o; i < e; i++) s += String.fromCharCode(b[i]);
  return s;
}

function quantile(arr, q) {
  if (!arr.length) return null;
  const a = arr.slice().sort((x, y) => x - y);
  const i = Math.min(a.length - 1, Math.max(0, Math.ceil(q * a.length) - 1));
  return a[i];
}
function median(arr) { return quantile(arr, 0.5); }
function mode(map) { let best = null, bc = -1; for (const [k, v] of map) if (v > bc) { best = k; bc = v; } return best; }
function fmtMs(s) { return s == null ? '-' : (s * 1000 >= 100 ? Math.round(s * 1000) : (s * 1000).toFixed(1)) + ' ms'; }
function fmtS(s) { return s >= 10 ? s.toFixed(0) + ' s' : s.toFixed(1) + ' s'; }
function pct(x) { return (x * 100 >= 10 ? (x * 100).toFixed(0) : (x * 100).toFixed(1)) + '%'; }
function plural(n, w, ws) { return n + ' ' + (n === 1 ? w : (ws || w + 's')); }
function inc(map, k, d = 1) { map.set(k, (map.get(k) || 0) + d); }
function getOr(map, k, f) { let v = map.get(k); if (v === undefined) { v = f(); map.set(k, v); } return v; }
function uniq(a) { return Array.from(new Set(a)); }
function listShort(a, n = 6) { a = uniq(a); return a.length <= n ? a.join(', ') : a.slice(0, n).join(', ') + ' and ' + (a.length - n) + ' more'; }

// Small offline OUI table, only for readability of the host list.
const OUI = {
  '00:1b:54': 'Cisco', '00:1e:13': 'Cisco', '00:0c:29': 'VMware', '00:50:56': 'VMware', '00:04:f2': 'Polycom',
  '64:16:7f': 'Polycom', '00:0b:82': 'Grandstream', '80:5e:c0': 'Yealink', '24:9a:d8': 'Yealink', 'b8:27:eb': 'Raspberry Pi',
  'dc:a6:32': 'Raspberry Pi', 'e4:5f:01': 'Raspberry Pi', '14:18:77': 'Dell', 'f8:b4:6a': 'HP', '3c:52:82': 'HP',
  '00:21:cc': 'Lenovo', '00:15:5d': 'Microsoft Hyper-V', '00:1c:42': 'Parallels', '08:00:27': 'VirtualBox',
  '00:00:0c': 'Cisco', '70:b3:d5': 'IEEE registered', 'a4:4c:c8': 'Dell', '00:1a:1e': 'Aruba', '00:0b:86': 'Aruba',
  '94:b4:0f': 'Aruba', 'f0:9f:c2': 'Ubiquiti', '74:83:c2': 'Ubiquiti', 'cc:46:d6': 'Cisco', '00:26:cb': 'Cisco',
  '3c:22:fb': 'Apple', 'f0:18:98': 'Apple', 'a4:83:e7': 'Apple', '00:1f:5b': 'Apple', '28:cf:e9': 'Apple',
  '00:09:0f': 'Fortinet', '00:1b:17': 'Palo Alto Networks', '00:0d:b9': 'PC Engines', '00:e0:4c': 'Realtek',
  '00:00:5e': 'IANA VRRP', '00:05:73': 'Cisco HSRP'
};
// Full IEEE registry (MA-L, MA-M, MA-S), gzip + base64, filled in by the build from assets/oui.txt.gz.
const OUI_GZ = '__OUI_GZ__';
let OUI_FULL = null;
function ouiParse(txt) { const m = new Map(); for (const ln of txt.split('\n')) { const i = ln.indexOf('\t'); if (i > 0) m.set(ln.slice(0, i), ln.slice(i + 1)); } return m; }
function ouiLoadSync() {
  if (OUI_FULL || OUI_GZ.startsWith('__')) return;
  try { if (typeof require === 'function') OUI_FULL = ouiParse(require('zlib').gunzipSync(Buffer.from(OUI_GZ, 'base64')).toString('utf8')); } catch (e) { /* no vendor names */ }
}
async function ouiReady() {
  if (OUI_FULL || OUI_GZ.startsWith('__')) return;
  try {
    if (typeof DecompressionStream === 'undefined') return ouiLoadSync();
    const bin = Uint8Array.from(atob(OUI_GZ), (c) => c.charCodeAt(0));
    OUI_FULL = ouiParse(await new Response(new Blob([bin]).stream().pipeThrough(new DecompressionStream('gzip'))).text());
  } catch (e) { ouiLoadSync(); }
}
function vendor(m) {
  if (!m) return '';
  if (/^00:00:5e:00:0[12]:/.test(m)) return 'VRRP virtual MAC';
  if (/^00:00:0c:07:ac|^00:00:0c:9f:f/.test(m)) return 'HSRP virtual MAC';
  if (/^00:07:b4:/.test(m)) return 'GLBP virtual MAC';
  if (OUI_FULL) { const h = m.replace(/[:.-]/g, ''); const v = OUI_FULL.get(h.slice(0, 9)) || OUI_FULL.get(h.slice(0, 7)) || OUI_FULL.get(h.slice(0, 6)); if (v) return v; }
  const v = OUI[m.slice(0, 8)];
  if (v) return v;
  const first = parseInt(m.slice(0, 2), 16);
  if (first & 2) return 'locally administered';
  return '';
}

// ------------------------------------------------------------------ capture readers
// Resumable capture reader: push() buffers of any size; records cut at a buffer edge wait for the next push.
class CaptureStream {
  constructor(onFrame, info) { this.onFrame = onFrame; this.info = info; this.carry = null; this.kind = null; this.st = {}; this.cur = null; this.fed = 0; }
  push(chunk, final) {
    let u8 = chunk;
    if (this.carry && this.carry.length) { const m = new Uint8Array(this.carry.length + chunk.length); m.set(this.carry); m.set(chunk, this.carry.length); u8 = m; }
    this.carry = null;
    if (!this.kind) {
      if (u8.length < 24) { if (final) throw new Error(this.fed + u8.length ? 'File too small to be a capture' : 'The capture contains no packets'); this.carry = u8.slice(); return; }
      const m0 = (u8[0] << 24 | u8[1] << 16 | u8[2] << 8 | u8[3]) >>> 0;
      if (m0 === 0xa1b2c3d4 || m0 === 0xd4c3b2a1 || m0 === 0xa1b23c4d || m0 === 0x4d3cb2a1) this.kind = 'pcap';
      else if (m0 === 0x0a0d0d0a) this.kind = 'pcapng';
      else throw new Error('Not a pcap or pcapng file (unknown magic 0x' + m0.toString(16) + ')');
      this.st.magic = m0;
    }
    this.cur = u8;
    const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    const used = this.kind === 'pcap' ? readPcap(u8, dv, this.st, this.onFrame, this.info, final) : readPcapng(u8, dv, this.st, this.onFrame, this.info, final);
    this.fed += used;
    if (!final && used < u8.length) this.carry = u8.slice(used);
  }
}
function readCapture(u8, onFrame, info) {
  if (u8.length < 24) throw new Error('File too small to be a capture');
  new CaptureStream(onFrame, info).push(u8, true);
}

function readPcap(u8, dv, st, onFrame, info, final) {
  let off = 0;
  if (!st.hdr) {
    const m = st.magic;
    st.le = m === 0xd4c3b2a1 || m === 0x4d3cb2a1;
    st.nano = m === 0xa1b23c4d || m === 0x4d3cb2a1;
    st.lt = dv.getUint32(20, st.le) & 0x0fffffff;
    info.format = 'pcap' + (st.nano ? ' (ns)' : '');
    info.interfaces = [{ linktype: st.lt, name: '' }];
    st.hdr = true; off = 24;
  }
  const le = st.le, lt = st.lt, div = st.nano ? 1e9 : 1e6;
  while (off + 16 <= u8.length) {
    const sec = dv.getUint32(off, le), frac = dv.getUint32(off + 4, le);
    const incl = dv.getUint32(off + 8, le), orig = dv.getUint32(off + 12, le);
    if (incl > 0x4000000) { info.truncatedFile = true; return u8.length; }
    if (off + 16 + incl > u8.length) { if (final) info.truncatedFile = true; return off; }
    onFrame(sec + frac / div, u8.subarray(off + 16, off + 16 + incl), orig, lt, 0);
    off += 16 + incl;
  }
  if (final && off < u8.length) info.truncatedFile = true;
  return off;
}

function readPcapng(u8, dv, st, onFrame, info, final) {
  if (!st.init) { info.format = 'pcapng'; info.interfaces = []; info.comments = []; st.le = true; st.ifs = []; st.lastTs = 0; st.init = true; }
  let off = 0, le = st.le, ifs = st.ifs, lastTs = st.lastTs;
  const optStr = (o, l) => new TextDecoder().decode(u8.subarray(o, o + l)).replace(/\0+$/, '');
  const opts = (start, end, cb) => {
    let p = start;
    while (p + 4 <= end) {
      const code = dv.getUint16(p, le), l = dv.getUint16(p + 2, le);
      if (code === 0) break;
      cb(code, p + 4, l);
      p += 4 + ((l + 3) & ~3);
    }
  };
  const save = () => { st.le = le; st.ifs = ifs; st.lastTs = lastTs; };
  while (off + 12 <= u8.length) {
    let type = dv.getUint32(off, le);
    if (type === 0x0a0d0d0a) {
      const bom = dv.getUint32(off + 8, true);
      const le2 = bom === 0x1a2b3c4d;
      const len = dv.getUint32(off + 4, le2);
      if (off + len > u8.length) { if (final) info.truncatedFile = true; save(); return off; }
      le = le2; ifs = [];
      opts(off + 24, off + len - 4, (c, p, l) => {
        if (c === 1) info.comments.push(optStr(p, l));
        if (c === 2) info.hardware = optStr(p, l);
        if (c === 3) info.os = optStr(p, l);
        if (c === 4) info.application = optStr(p, l);
      });
      off += len;
      continue;
    }
    const len = dv.getUint32(off + 4, le);
    if (len < 12) { info.truncatedFile = true; save(); return u8.length; }
    if (off + len > u8.length) { if (final) info.truncatedFile = true; save(); return off; }
    if (type === 1) {
      const itf = { linktype: dv.getUint16(off + 8, le), res: 1e6, tsoff: 0, name: '', desc: '' };
      opts(off + 16, off + len - 4, (c, p, l) => {
        if (c === 2) itf.name = optStr(p, l);
        if (c === 3) itf.desc = optStr(p, l);
        if (c === 15) itf.hw = optStr(p, l);
        if (c === 12) itf.os = optStr(p, l);
        if (c === 9) { const v = u8[p]; itf.res = (v & 0x80) ? Math.pow(2, v & 0x7f) : Math.pow(10, v); }
        if (c === 14) itf.tsoff = Number(dv.getBigInt64(p, le));
      });
      ifs.push(itf);
      info.interfaces.push({ linktype: itf.linktype, name: itf.name, desc: itf.desc, hardware: itf.hw || '', os: itf.os || '' });
    } else if (type === 6 || type === 2) {
      const iface = type === 6 ? dv.getUint32(off + 8, le) : dv.getUint16(off + 8, le);
      const th = dv.getUint32(off + 12, le), tl = dv.getUint32(off + 16, le);
      const cap = dv.getUint32(off + 20, le), orig = dv.getUint32(off + 24, le);
      const itf = ifs[iface] || { linktype: 1, res: 1e6, tsoff: 0 };
      let ts;
      if (itf.res <= 1e6) ts = (th * 4294967296 + tl) / itf.res;
      else {
        const big = (BigInt(th) << 32n) | BigInt(tl), r = BigInt(Math.round(itf.res));
        ts = Number(big / r) + Number(big % r) / itf.res;
      }
      ts += itf.tsoff;
      lastTs = ts;
      let com = null;
      if (type === 6) opts(off + 28 + ((cap + 3) & ~3), off + len - 4, (c, p, l) => { if (c === 1 && com === null) com = optStr(p, l); });
      onFrame(ts, u8.subarray(off + 28, off + 28 + Math.min(cap, len - 32)), orig, itf.linktype, iface, com);
    } else if (type === 3) {
      const orig = dv.getUint32(off + 8, le);
      const itf = ifs[0] || { linktype: 1 };
      onFrame(lastTs, u8.subarray(off + 12, off + 12 + Math.min(orig, len - 16)), orig, itf.linktype, 0);
    } else if (type === 5) {
      opts(off + 20, off + len - 4, (c, p, l) => {
        if (c === 5 && l >= 8) info.ifDrops = (info.ifDrops || 0) + Number(dv.getBigUint64(p, le));
      });
    }
    off += len;
  }
  if (final && off < u8.length) info.truncatedFile = true;
  save();
  return off;
}

// ------------------------------------------------------------------ frame decoder
const LT_NAMES = { 0: 'BSD loopback', 1: 'Ethernet', 12: 'Raw IP', 14: 'Raw IP', 101: 'Raw IP', 105: '802.11', 108: 'OpenBSD loopback',
  113: 'Linux cooked (SLL)', 127: '802.11 radiotap', 228: 'Raw IPv4', 229: 'Raw IPv6', 276: 'Linux cooked v2 (SLL2)' };

function decodeFrame(d, lt, p) {
  // p: preallocated packet object filled in place. Returns false if nothing decodable.
  let off = 0, etype = -1;
  p.smac = null; p.dmac = null; p.vlan = -1; p.wlanProtected = false; p.wlan = lt === 127 || lt === 105;
  if (lt === 1) {
    if (d.length < 14) return false;
    p.dmac = mac(d, 0); p.smac = mac(d, 6);
    etype = u16(d, 12); off = 14;
    while ((etype === 0x8100 || etype === 0x88a8 || etype === 0x9100) && off + 4 <= d.length) {
      if (p.vlan < 0) p.vlan = u16(d, off) & 0xfff;
      etype = u16(d, off + 2); off += 4;
    }
  } else if (lt === 113) {
    if (d.length < 16) return false;
    if (u16(d, 4) === 6) p.smac = mac(d, 6);
    etype = u16(d, 14); off = 16;
  } else if (lt === 276) {
    if (d.length < 20) return false;
    if (d[11] === 6) p.smac = mac(d, 12);
    etype = u16(d, 0); off = 20;
  } else if (lt === 101 || lt === 12 || lt === 14 || lt === 228 || lt === 229) {
    if (!d.length) return false;
    etype = (d[0] >> 4) === 6 ? 0x86dd : 0x0800;
  } else if (lt === 0 || lt === 108) {
    if (d.length < 4) return false;
    const fam = d[0] !== 0 ? d[0] : (lt === 108 ? u32(d, 0) : d[3]);
    etype = fam === 2 ? 0x0800 : 0x86dd; off = 4;
  } else if (lt === 127 || lt === 105) {
    let rl = 0, fcs = false;
    if (lt === 127) {
      if (d.length < 8) return false;
      rl = d[2] | (d[3] << 8);
      const present = d[4] | (d[5] << 8) | (d[6] << 16) | (d[7] << 24);
      if (present & 2) { // flags field follows TSFT (8 bytes, 8-aligned) if present
        let fo = 8;
        let pr = present, q = 4;
        while (pr & 0x80000000) { pr = d[q + 4] | (d[q + 5] << 8) | (d[q + 6] << 16) | (d[q + 7] << 24); q += 4; fo += 4; }
        if (present & 1) { fo = (fo + 7) & ~7; fo += 8; }
        if (fo < rl && (d[fo] & 0x10)) fcs = true;
      }
    }
    const w = d.subarray(rl, fcs ? d.length - 4 : d.length);
    if (w.length < 24) return false;
    const fc0 = w[0], fc1 = w[1];
    const ftype = (fc0 >> 2) & 3, sub = fc0 >> 4;
    if (ftype !== 2) { p.wlanMgmt = true; return false; }
    if (sub & 4) return false; // null data
    const toDS = fc1 & 1, fromDS = fc1 & 2;
    let hl = 24 + (toDS && fromDS ? 6 : 0);
    if (sub & 8) { hl += 2; if (fc1 & 0x80) hl += 4; }
    if (fc1 & 0x40) { p.wlanProtected = true; return false; }
    const a1 = mac(w, 4), a2 = mac(w, 10), a3 = mac(w, 16);
    if (toDS && !fromDS) { p.smac = a2; p.dmac = a3; } else if (!toDS && fromDS) { p.smac = a3; p.dmac = a1; } else { p.smac = a2; p.dmac = a1; }
    if (w.length < hl + 8 || w[hl] !== 0xaa || w[hl + 1] !== 0xaa) return false;
    etype = u16(w, hl + 6);
    d = w; off = hl + 8;
  } else {
    return false;
  }
  p.etype = etype;
  p.d = d;
  p.l2off = off;
  p.ipv = 0; p.proto = -1; p.l4 = -1; p.pl = -1; p.plen = 0; p.sport = -1; p.dport = -1;
  p.frag = false; p.fragFirst = true; p.tcpFlags = 0; p.arp = null; p.icmp = null;
  p.l4csumBad = false; p.l4csumChecked = false;
  if (etype === 0x0806) {
    if (d.length < off + 28) return true;
    p.arp = { op: u16(d, off + 6), sha: mac(d, off + 8), spa: ip4(d, off + 14), tha: mac(d, off + 18), tpa: ip4(d, off + 24) };
    return true;
  }
  let end = d.length;
  if (etype === 0x0800) {
    if (d.length < off + 20 || (d[off] >> 4) !== 4) return true;
    const ihl = (d[off] & 15) * 4;
    const tot = u16(d, off + 2);
    p.ipv = 4;
    p.ipid = u16(d, off + 4);
    const ff = u16(d, off + 6);
    p.df = (ff & 0x4000) !== 0;
    const mf = (ff & 0x2000) !== 0, fo = (ff & 0x1fff) * 8;
    p.frag = mf || fo > 0; p.fragFirst = fo === 0;
    p.ttl = d[off + 8]; p.proto = d[off + 9];
    p.src = ip4(d, off + 12); p.dst = ip4(d, off + 16);
    p.ipOff = off; p.ipTot = tot;
    if (tot >= ihl && off + tot <= d.length) end = off + tot;
    p.ipTrunc = off + tot > d.length && tot >= ihl;
    off += ihl;
    if (!p.fragFirst) return true;
  } else if (etype === 0x86dd) {
    if (d.length < off + 40) return true;
    p.ipv = 6;
    const plen = u16(d, off + 4);
    let nh = d[off + 6];
    p.ttl = d[off + 7]; p.ipid = -1; p.df = true;
    p.src = ip6(d, off + 8); p.dst = ip6(d, off + 24);
    p.ipOff = off; p.ipTot = 40 + plen;
    if (plen && off + 40 + plen <= d.length) end = off + 40 + plen;
    p.ipTrunc = plen && off + 40 + plen > d.length;
    let q = off + 40, guard = 0;
    while (guard++ < 8 && q + 8 <= end) {
      if (nh === 0 || nh === 43 || nh === 60) { const n2 = d[q]; q += (d[q + 1] + 1) * 8; nh = n2; }
      else if (nh === 44) { const n2 = d[q]; const fo = u16(d, q + 2) >> 3; p.frag = true; p.fragFirst = fo === 0; q += 8; nh = n2; if (fo) return true; }
      else if (nh === 51) { const n2 = d[q]; q += (d[q + 1] + 2) * 4; nh = n2; }
      else break;
    }
    p.proto = nh; off = q;
  } else {
    return true;
  }
  p.l4 = off; p.l4end = end;
  if (p.proto === 6 && off + 20 <= end) {
    p.sport = u16(d, off); p.dport = u16(d, off + 2);
    p.seq = u32(d, off + 4); p.ack = u32(d, off + 8);
    const doff = (d[off + 12] >> 4) * 4;
    p.tcpFlags = d[off + 13] | ((d[off + 12] & 1) << 8);
    p.win = u16(d, off + 14);
    p.csum = u16(d, off + 16);
    p.mss = -1; p.ws = -1; p.sackOk = false; p.sack = null; p.tsval = -1; p.md5 = false;
    let q = off + 20;
    const oe = Math.min(off + doff, end);
    while (q < oe) {
      const k = d[q];
      if (k === 0) break;
      if (k === 1) { q++; continue; }
      const l = d[q + 1];
      if (l < 2) break;
      if (k === 2 && l === 4) p.mss = u16(d, q + 2);
      else if (k === 3 && l === 3) p.ws = d[q + 2];
      else if (k === 4) p.sackOk = true;
      else if (k === 5) { p.sack = []; for (let i = q + 2; i + 8 <= q + l; i += 8) p.sack.push([u32(d, i), u32(d, i + 4)]); }
      else if (k === 8 && l === 10) p.tsval = u32(d, q + 2);
      else if (k === 19) p.md5 = true;
      q += l;
    }
    p.pl = off + doff; p.plen = Math.max(0, end - p.pl);
  } else if (p.proto === 17 && off + 8 <= end) {
    p.sport = u16(d, off); p.dport = u16(d, off + 2);
    const ul = u16(d, off + 4);
    p.csum = u16(d, off + 6);
    p.pl = off + 8; p.plen = Math.max(0, Math.min(end, off + Math.max(ul, 8)) - p.pl);
  } else if ((p.proto === 1 || p.proto === 58) && off + 8 <= end) {
    const t = d[off], c = d[off + 1];
    const ic = { type: t, code: c, v6: p.proto === 58 };
    if (p.proto === 1) {
      if (t === 0 || t === 8) { ic.id = u16(d, off + 4); ic.seq = u16(d, off + 6); }
      if (t === 3 && c === 4) ic.mtu = u16(d, off + 6);
      if ((t === 3 || t === 11 || t === 12 || t === 5) && off + 28 <= end && (d[off + 8] >> 4) === 4) {
        const io = off + 8, ihl = (d[io] & 15) * 4;
        ic.inner = { proto: d[io + 9], src: ip4(d, io + 12), dst: ip4(d, io + 16), ttl: d[io + 8], len: u16(d, io + 2) };
        if (io + ihl + 4 <= end) { ic.inner.sport = u16(d, io + ihl); ic.inner.dport = u16(d, io + ihl + 2); }
        if (io + ihl + 8 <= end && d[io + 9] === 1) { ic.inner.id = u16(d, io + ihl + 4); ic.inner.seq = u16(d, io + ihl + 6); }
      }
    } else {
      if (t === 128 || t === 129) { ic.id = u16(d, off + 4); ic.seq = u16(d, off + 6); }
      if (t === 2) ic.mtu = u32(d, off + 4);
      if ((t === 1 || t === 2 || t === 3) && off + 48 <= end) {
        const io = off + 8;
        ic.inner = { proto: d[io + 6], src: ip6(d, io + 8), dst: ip6(d, io + 24) };
        if (io + 44 <= end) { ic.inner.sport = u16(d, io + 40); ic.inner.dport = u16(d, io + 42); }
      }
      if (t === 134 && off + 16 <= end) {
        const fl = d[off + 5];
        ic.ra = { flags: fl, prf: (fl >> 3) & 3, lifetime: u16(d, off + 6), prefixes: [], mtu: 0, lladdr: null };
        let q = off + 16;
        while (q + 8 <= end) {
          const ot = d[q], ol = d[q + 1] * 8;
          if (!ol) break;
          if (ot === 1 && ol >= 8) ic.ra.lladdr = mac(d, q + 2);
          if (ot === 3 && ol >= 32) ic.ra.prefixes.push(ip6(d, q + 16) + '/' + d[q + 2]);
          if (ot === 5 && ol >= 8) ic.ra.mtu = u32(d, q + 4);
          q += ol;
        }
      }
    }
    p.icmp = ic;
  } else if (p.proto === 50) {
    p.esp = true;
  }
  return true;
}

// TCP/UDP checksum (only for untruncated packets)
function l4Checksum(p) {
  const d = p.d, s = p.l4, e = p.l4end;
  let sum = 0;
  if (p.ipv === 4) {
    const o = p.ipOff;
    sum += u16(d, o + 12) + u16(d, o + 14) + u16(d, o + 16) + u16(d, o + 18);
  } else {
    const o = p.ipOff;
    for (let i = 8; i < 40; i += 2) sum += u16(d, o + i);
  }
  const len = e - s;
  sum += p.proto + len;
  if (p.ipv === 6) sum += 0; // upper-layer length already included (fits 16 bits for normal frames)
  let i = s;
  for (; i + 1 < e; i += 2) sum += (d[i] << 8) | d[i + 1];
  if (i < e) sum += d[i] << 8;
  while (sum > 0xffff) sum = (sum & 0xffff) + Math.floor(sum / 65536);
  return sum === 0xffff;
}

// FNV-1a hash of a frame, used for duplicate detection
function fnv(d) {
  let h = 0x811c9dc5;
  for (let i = 0; i < d.length; i++) { h ^= d[i]; h = Math.imul(h, 16777619); }
  return h >>> 0;
}
function fnv2(d) {
  let h = 0x9747b28c;
  for (let i = d.length - 1; i >= 0; i--) { h ^= d[i]; h = Math.imul(h, 0x5bd1e995); h ^= h >>> 15; }
  return h >>> 0;
}
