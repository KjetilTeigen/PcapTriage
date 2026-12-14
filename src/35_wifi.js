// ------------------------------------------------------------------ 802.11: radiotap, management, roaming
const RT_FIELDS = [[8, 8], [1, 1], [1, 1], [4, 2], [2, 1], [1, 1], [1, 1], [2, 2], [2, 2], [2, 2], [1, 1], [1, 1], [1, 1], [1, 1], [2, 2], [2, 2], [1, 1], [1, 1],
  [8, 4], [3, 1], [8, 4], [12, 2], [12, 8], [12, 2], [12, 2], [6, 2], [1, 1], [4, 2]];
const le16 = (b, o) => b[o] | (b[o + 1] << 8);
const le32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const s8 = (x) => (x > 127 ? x - 256 : x);

const DEAUTH_REASON = { 1: 'unspecified', 2: 'previous authentication no longer valid', 3: 'station is leaving', 4: 'inactivity', 5: 'AP cannot handle all associated stations',
  6: 'class 2 frame from non-authenticated station', 7: 'class 3 frame from non-associated station', 8: 'station left the BSS', 9: 'station not authenticated',
  10: 'power capability unacceptable', 11: 'supported channels unacceptable', 13: 'invalid element', 14: 'MIC failure', 15: '4-way handshake timeout', 16: 'group key handshake timeout',
  17: 'element in 4-way handshake differs', 18: 'invalid group cipher', 19: 'invalid pairwise cipher', 20: 'invalid AKMP', 23: 'IEEE 802.1X authentication failed',
  24: 'cipher suite rejected by policy', 34: 'too many lost frames / poor channel', 39: 'requested by peer (timeout)', 45: 'peer unreachable' };
const ASSOC_STATUS = { 0: 'success', 1: 'unspecified failure', 10: 'capabilities not supported', 11: 'reassociation denied', 12: 'denied for another reason', 13: 'unsupported authentication algorithm', 76: 'anti-clogging token required (SAE)', 77: 'finite cyclic group not supported (SAE)', 126: 'SAE hash-to-element (success)',
  14: 'authentication sequence error', 15: 'challenge failure', 16: 'authentication timeout', 17: 'AP cannot handle more associated stations', 18: 'basic rates not supported',
  30: 'rejected temporarily, try again later (PMF SA query)', 31: 'robust management frame policy violation', 40: 'invalid element', 41: 'invalid group cipher', 42: 'invalid pairwise cipher',
  43: 'invalid AKMP', 45: 'cipher suite rejected by policy', 53: 'invalid PMKID', 54: 'invalid MDE', 55: 'invalid FTE', 72: 'invalid RSNE capabilities', 82: 'rejected with suggested BSS transition',
  93: 'denied, AP is busy (too many stations)' };
const AKM = { 1: '802.1X', 2: 'PSK', 3: 'FT-802.1X', 4: 'FT-PSK', 5: '802.1X-SHA256', 6: 'PSK-SHA256', 8: 'SAE', 9: 'FT-SAE', 11: '802.1X-SuiteB', 12: '802.1X-SuiteB-192', 13: 'FT-802.1X-SHA384',
  18: 'OWE', 24: 'SAE-EXT', 25: 'FT-SAE-EXT' };

function freqToCh(f) {
  if (f === 2484) return 14;
  if (f >= 2412 && f < 2484) return (f - 2407) / 5;
  if (f >= 5955 && f <= 7115) return (f - 5950) / 5;
  if (f >= 5000 && f < 5950) return (f - 5000) / 5;
  return 0;
}
function bandOf(f) { return f >= 5925 ? '6 GHz' : f >= 5000 ? '5 GHz' : f >= 2400 ? '2.4 GHz' : '?'; }

const BPS = [0.5, 1, 1.5, 2, 3, 4, 4.5, 5, 6, 6.667, 7.5, 8.333, 9, 10];
const PHYC = { legacy: 0, ht: 1, vht: 2, he: 3, eht: 4, uhr: 5 }, PHYN = ['legacy', 'ht', 'vht', 'he', 'eht', 'uhr'];
// rates and retries per PHY, spatial streams and MCS; key -> [frames, retried, rateSum]
function mcsAdd(m, c, i) {
  const k = c.dm[i] >= 0 ? (c.dp[i] || 1) * 10000 + c.dn[i] * 100 + c.dm[i] : -Math.round((c.drate[i] || 0) * 10);
  const f = c.df[i] || 0, e = m.get(k); if (e) { e[0]++; e[1] += c.drt[i]; e[2] += c.drate[i] || 0; e[3] += f; } else m.set(k, [1, c.drt[i], c.drate[i] || 0, f]);
}
function mcsList(m) {
  return Array.from(m).map(([k, [n, r, rs, f]]) => (k >= 0 ? { phy: PHYN[Math.floor(k / 10000)], nss: Math.floor(k % 10000 / 100), mcs: k % 100, n, r, retry: +(r / n * 100).toFixed(1), f: f || 0, fail: +((f || 0) / n * 100).toFixed(1), rate: +(rs / n).toFixed(1) }
    : { phy: 'legacy', nss: 0, mcs: -k / 10, n, r, retry: +(r / n * 100).toFixed(1), f: f || 0, fail: +((f || 0) / n * 100).toFixed(1), rate: -k / 10 })).sort((a, b) => a.nss - b.nss || PHYC[a.phy] - PHYC[b.phy] || a.mcs - b.mcs);
}
// retries counted where they happen: failed attempts at the rate of the attempt when the capture holds the attempt chains,
// otherwise the retry flag (which counts a frame at the rate it was resent at, often after a rate fallback)
const rk = (M) => (M && M.attOk ? 'f' : 'r');
function mcsSummary(MC) {
  for (const dir of ['down', 'up']) {
    const L = MC[dir].filter((x) => x.nss > 0), tot = L.reduce((a, x) => a + x.n, 0);
    const byN = {};
    for (const x of L) { const b = byN[x.nss] || (byN[x.nss] = { n: 0, r: 0, f: 0, mcs: [] }); b.n += x.n; b.r += x.r; b.f += x.f || 0; for (let j = 0; j < Math.min(x.n, 500); j++) b.mcs.push(x.mcs); }
    MC[dir + 'Nss'] = Object.fromEntries(Object.entries(byN).map(([k, b]) => [k, { share: tot ? +(b.n / tot * 100).toFixed(1) : 0, retry: +(b.r / b.n * 100).toFixed(1), fail: +(b.f / b.n * 100).toFixed(1), n: b.n, mcsMed: median(b.mcs) }]));
    MC[dir + 'Total'] = tot;
    const all = MC[dir].reduce((a, x) => a + x.n, 0), rr = MC[dir].reduce((a, x) => a + x.r, 0);
    MC[dir + 'Retry'] = all ? +(rr / all * 100).toFixed(1) : null;
    MC[dir + 'Frames'] = all; MC[dir + 'Retried'] = rr;
    const ff = MC[dir].reduce((a, x) => a + (x.f || 0), 0);
    MC[dir + 'Failed'] = ff; MC[dir + 'Fail'] = all ? +(ff / all * 100).toFixed(1) : null;
  }
  return MC;
}
function phyRate(phy, mcs, nss, bw, sgi) {
  if (phy === 'he' || phy === 'eht' || phy === 'uhr') {
    const sc = { 20: 234, 40: 468, 80: 980, 160: 1960, 320: 3920 }[bw] || 234;
    return sc * (BPS[mcs] || 0) * nss / (sgi ? 13.6 : 14.4);
  }
  const sc = { 20: 52, 40: 108, 80: 234, 160: 468 }[bw] || 52;
  return sc * (BPS[mcs] || 0) * nss / (sgi ? 3.6 : 4.0);
}

function parseRadiotap(d, r) {
  const len = le16(d, 2);
  r.uhrUsers = null; r.len = len; r.sig = null; r.noise = null; r.rate = null; r.mcs = -1; r.nss = 1; r.bw = 20; r.phy = 'legacy'; r.freq = 0; r.fcs = false; r.sgi = false;
  if (len < 8 || len > d.length) return false;
  let word = le32(d, 4);
  const present = word;
  let p = 8;
  while (word & 0x80000000) { if (p + 4 > len) return false; word = le32(d, p); p += 4; }
  for (let bit = 0; bit < 28; bit++) {
    if (!(present & (1 << bit))) continue;
    const [sz, al] = RT_FIELDS[bit];
    p = (p + al - 1) & ~(al - 1);
    if (p + sz > len) break;
    switch (bit) {
      case 1: r.fcs = (d[p] & 0x10) !== 0; if (d[p] & 0x40) r.badFcs = true; break;
      case 2: r.rate = d[p] / 2; break;
      case 3: r.freq = le16(d, p); break;
      case 5: r.sig = s8(d[p]); break;
      case 6: r.noise = s8(d[p]); break;
      case 19: { const fl = d[p + 1]; r.mcs = d[p + 2] & 7; r.nss = (d[p + 2] >> 3) + 1; r.bw = (fl & 3) === 1 ? 40 : 20; r.sgi = (fl & 4) !== 0; r.phy = 'ht'; break; }
      case 21: { const bwc = d[p + 3]; const mn = d[p + 4]; r.mcs = mn >> 4; r.nss = (mn & 15) || 1; r.bw = bwc === 0 ? 20 : bwc <= 3 ? 40 : bwc <= 10 ? 80 : 160; r.sgi = (d[p + 2] & 4) !== 0; r.phy = 'vht'; break; }
      case 23: { const d3 = le16(d, p + 4), d5 = le16(d, p + 8), d6 = le16(d, p + 10); r.mcs = (d3 >> 8) & 15; r.nss = (d6 & 15) || 1; r.bw = [20, 40, 80, 160][d5 & 15] || 20; r.phy = 'he'; break; }
      default: break;
    }
    p += sz;
  }
  // radiotap TLVs (present bit 28): U-SIG (type 33) and EHT (type 34) carry the Wi-Fi 7 rate
  if (present & (1 << 28)) {
    let q = (p + 3) & ~3, ehtBw = null;
    for (let g = 0; q + 4 <= len && g < 32; g++) {
      const t = le16(d, q), l = le16(d, q + 2), v = q + 4;
      if (v + l > len) break;
      if (t === 33 && l >= 12) { const com = le32(d, v); if (com & 2) ehtBw = [20, 40, 80, 160, 320, 320][(com >> 15) & 7] || null; }
      if (t === 38 && l >= 48) {
        // UHR (Wi-Fi 8, IEEE P802.11bn draft): known + data words, then (RU, user) pairs; user word: STA-ID 0-10, MCS 11-14, NSS 16-19
        const us = [];
        for (let o = v + 40; o + 8 <= v + l; o += 8) { const ui = le32(d, o + 4); us.push([ui & 0x7ff, (ui >> 11) & 15, ((ui >> 16) & 15) || 1]); }
        if (us.length) { r.phy = 'uhr'; r.mcs = us[0][1]; r.nss = us[0][2]; r.sgi = false; r.uhrUsers = us.length > 1 ? us : null; }
      }
      if (t === 34 && l >= 44) {
        const ui = le32(d, v + 40);
        if (ui & 2) { r.phy = 'eht'; r.mcs = (ui >> 20) & 15; r.nss = ((ui >> 24) & 15) || 1; r.sgi = false; }
      }
      q = v + ((l + 3) & ~3);
    }
    if ((r.phy === 'eht' || r.phy === 'uhr') && ehtBw) r.bw = ehtBw;
  }
  if (r.mcs >= 0) r.rate = phyRate(r.phy, r.mcs, r.nss, r.bw, r.sgi);
  return true;
}

function parseIEs(b, o, end) {
  const ie = { uhr: false, ssid: null, ch: 0, rsn: null, md: false, ft: false, rm: false, btm: false, cu: null, sta: null, ht: 0, vht: 0, he: 0, eht: false, name: null, width: 20, wpa: false };
  let p = o;
  while (p + 2 <= end) {
    const id = b[p], l = b[p + 1], v = p + 2;
    if (v + l > end) break;
    if (id === 0) ie.ssid = l && b[v] ? new TextDecoder().decode(b.subarray(v, v + l)).replace(/\0+$/, '') : (l ? '' : '');
    else if (id === 3 && l >= 1) ie.ch = b[v];
    else if (id === 11 && l >= 5) { ie.sta = le16(b, v); ie.cu = Math.round(b[v + 2] * 100 / 255); }
    else if (id === 48 && l >= 2) {
      const r = { akms: [], pmkid: 0, pmf: false };
      try {
        let q = v + 2 + 4;
        const pc = le16(b, q); q += 2 + 4 * pc;
        const ac = le16(b, q); q += 2;
        for (let i = 0; i < ac && q + 4 <= v + l; i++, q += 4) r.akms.push(b[q + 3]);
        if (q + 2 <= v + l) { r.pmf = (le16(b, q) & 0x80) !== 0; r.pmfReq = (le16(b, q) & 0x40) !== 0; q += 2; }
        if (q + 2 <= v + l) r.pmkid = le16(b, q);
      } catch (e) { /* truncated */ }
      ie.rsn = r;
    } else if (id === 54) ie.md = true;
    else if (id === 55) ie.ft = true;
    else if (id === 70 && l >= 1) ie.rm = (b[v] & 0x02) !== 0;
    else if (id === 127 && l >= 3) ie.btm = (b[v + 2] & 0x08) !== 0;
    else if (id === 45 && l >= 7) { let n = 0; for (let i = 0; i < 4; i++) if (b[v + 3 + i]) n++; ie.ht = n; ie.smps = (le16(b, v) >> 2) & 3; }
    else if (id === 61 && l >= 2) { const so = b[v + 1] & 3; if (so === 1 || so === 3) ie.width = 40; }
    else if (id === 191 && l >= 6) { const m = le16(b, v + 4); let n = 0; for (let s = 0; s < 8; s++) if (((m >> (2 * s)) & 3) !== 3) n = s + 1; ie.vht = n; }
    else if (id === 192 && l >= 1) { if (b[v] >= 1) ie.width = Math.max(ie.width, 80); }
    else if (id === 255 && l >= 1) {
      const ext = b[v];
      if (ext === 35 && l >= 1 + 6 + 11 + 2) { const m = le16(b, v + 18); let n = 0; for (let s = 0; s < 8; s++) if (((m >> (2 * s)) & 3) !== 3) n = s + 1; ie.he = n || 1; }
      if (ext === 108) ie.eht = true;
      if (ext === 151 || ext === 152) ie.uhr = true;
      if (ext === 107 && l >= 10 && (le16(b, v + 1) & 7) === 0) ie.mld = mac(b, v + 4);
    } else if (id === 133 && l >= 26) { const nm = ascii(b, v + 10, 16).replace(/\0.*$/, '').trim(); if (nm) ie.name = nm; }
    else if (id === 221 && l >= 4) {
      if (b[v] === 0x00 && b[v + 1] === 0x0b && b[v + 2] === 0x86 && b[v + 3] === 1 && l > 6 && b[v + 4] === 3) { const nm = ascii(b, v + 6, l - 6).replace(/\0.*$/, '').trim(); if (nm) ie.name = nm; }
      if (b[v] === 0x00 && b[v + 1] === 0x50 && b[v + 2] === 0xf2 && b[v + 3] === 1) ie.wpa = true;
    }
    p = v + l;
  }
  return ie;
}

function secLabel(ie) {
  if (!ie) return '?';
  if (ie.rsn && ie.rsn.akms.length) return ie.rsn.akms.map((a) => AKM[a] || 'AKM' + a).join('/');
  if (ie.wpa) return 'WPA1';
  return 'Open';
}

class WifiAnalyzer {
  constructor(ctx) {
    this.ctx = ctx; this.aps = new Map(); this.clients = new Map(); this.channels = new Map(); this.deauths = []; this.ifaces = new Map();
    // passphrases for local decryption: "pass", "pass:ssid", "wpa-pwd:pass:ssid" (Wireshark style) or "wpa-psk:<64 hex>"
    this.wpa = (ctx.wpa || []).map((x) => { let v = String(x); if (/^wpa-(pwd|psk):/i.test(v)) v = v.replace(/^wpa-(pwd|psk):/i, ''); const hex = /^[0-9a-f]{64}$/i.test(v); const i = hex ? -1 : v.indexOf(':'); return { pass: i >= 0 ? v.slice(0, i) : v, ssid: i >= 0 ? v.slice(i + 1) : null, hex }; }).filter((e) => e.hex || (e.pass.length >= 8 && e.pass.length <= 63));
    if (!this.wpa.length) this.wpa = null;
    this.ptk = new Map(); this.hs = new Map(); this.gtk = new Map(); this.pmkCache = new Map();
    this.dec = { handshakes: 0, badMic: 0, okSsid: new Set(), badSsid: new Set(), frames: 0, noKey: 0, badFrames: 0, gtks: 0, akmOnly: 0, tkip: 0, macDup: 0 };
    this.plain = null; this.macRetry = false;
    this.known = new Map(); this.rtsBy = new Map(); this.lastRts = null;
    this.frames = 0; this.dedup = new Map(); this.dupes = 0; this.perSec = []; this.r = {}; this.bidx = new Map(); this.blist = [];
  }
  ap(bssid) {
    return getOr(this.aps, bssid, () => ({ bssid, ssid: null, ch: 0, freq: 0, name: null, beacons: 0, bt: [], bv: [], cu: [], cut: [], cus: [], sta: null, ie: null, n: 0, data: 0, downRssi: [] }));
  }
  cl(mac) {
    return getOr(this.clients, mac, () => ({ mac, ev: [], dt: [], db: [], dd: [], dr: [], drt: [], dm: [], dn: [], drate: [], dp: [], df: [], att: new Map(), attR: 0, attM: 0, sqMiss: [0, 0], sqSeen: [0, 0], probes: 0, caps: null, ssid: null, frames: 0, retries: 0, first: null, last: 0, nulls: 0 }));
  }
  learnCh(b, ch, src) { if (ch && ch < 200 && !this.known.has(b)) this.known.set(b, { ch, src }); }
  chOf(b) { const a = this.aps.get(b); if (a && a.ch) return a.ch; const k = this.known.get(b); return k ? k.ch : 0; }
  airSec(chs, ts, us) { const k = Math.floor(ts - this.ctx.firstTs); if (k < 0 || k > 200000) return; const A = chs.as || (chs.as = []); while (A.length <= k) A.push(0); A[k] += us; }
  bi(b) { let i = this.bidx.get(b); if (i === undefined) { i = this.blist.length; this.blist.push(b); this.bidx.set(b, i); } return i; }

  blockAck(w, ts) {
    const ra = mac(w, 4), ta = mac(w, 10), ctl = le16(w, 16), typ = (ctl >> 1) & 15;
    if (typ !== 2 && typ !== 0 && typ !== 3) return;
    const bm = w.subarray(20), L = typ === 0 ? 128 : [8, 16, 32, 64, 128].filter((x) => x <= bm.length).pop();
    if (!L) return;
    let set = 0, hi = -1;
    for (let i = 0; i < L * 8; i++) if (bm[i >> 3] & (1 << (i & 7))) { set++; hi = i; }
    if (hi < 0) return;
    const holes = hi + 1 - set;
    // the TA sent the block ack: it is the receiver of the data
    let cl = null, dir = null;
    if (this.aps.has(ta) && !this.aps.has(ra)) { cl = ra; dir = 'up'; } else if (this.aps.has(ra) && !this.aps.has(ta)) { cl = ta; dir = 'down'; }
    if (!cl) return;
    const c = this.clients.get(cl); if (!c) return;
    if (!c.ba) c.ba = { down: [0, 0, 0], up: [0, 0, 0] };
    const B = c.ba[dir]; B[0]++; B[1] += set; B[2] += holes;
  }
  process(d, lt, ts, n, iface) {
    const r = this.r;
    this.plain = null; this.macRetry = false;
    let w, off = 0;
    if (lt === 127) { if (!parseRadiotap(d, r)) return; off = r.len; }
    else { r.sig = null; r.noise = null; r.rate = null; r.mcs = -1; r.freq = 0; r.fcs = false; r.phy = 'legacy'; r.nss = 1; r.bw = 20; }
    w = d.subarray(off, r.fcs ? d.length - 4 : d.length);
    if (w.length < 10 || r.badFcs) { r.badFcs = false; return; }
    const fc0 = w[0], fc1 = w[1], type = (fc0 >> 2) & 3, sub = fc0 >> 4;
    const retry = (fc1 & 8) !== 0, prot = (fc1 & 0x40) !== 0, order = (fc1 & 0x80) !== 0;
    const ch = r.freq ? freqToCh(r.freq) : 0;
    const itf = getOr(this.ifaces, iface, () => ({ id: iface, chs: new Map(), frames: 0, vis: [], sw: 0 }));
    itf.frames++;
    if (ch) {
      inc(itf.chs, ch);
      // listening spans: a span ends when the adapter shows up on another channel or goes quiet for 250 ms
      const V = itf.vis, lv = V.length ? V[V.length - 1] : null;
      if (lv && lv[0] === ch && ts - lv[2] < 0.25) lv[2] = ts;
      else { if (lv && lv[0] !== ch) itf.sw++; if (V.length < 200000) V.push([ch, ts, ts]); else { lv[0] = ch; lv[1] = ts; lv[2] = ts; } }
    }
    // same frame heard by two adapters
    if (w.length >= 24 && type !== 1) {
      const k = fc0 + '|' + fc1 + '|' + mac(w, 10) + '|' + le16(w, 22) + '|' + w.length;
      const pr = this.dedup.get(k);
      if (pr && pr.iface !== iface && ts - pr.ts < 0.002) { this.dupes++; this.macRetry = true; return; }
      this.dedup.set(k, { ts, iface });
      if (this.dedup.size > 20000) { let k = 0; for (const kk of this.dedup.keys()) { this.dedup.delete(kk); if (++k >= 8000) break; } }
    }
    this.frames++;
    const sec = Math.floor(ts - this.ctx.firstTs);
    while (this.perSec.length <= sec && this.perSec.length < 200000) this.perSec.push(0);
    if (sec < this.perSec.length) this.perSec[sec]++;
    const chs = ch ? getOr(this.channels, ch, () => ({ ch, freq: r.freq, frames: 0, retries: 0, mgmt: 0, ctrl: 0, data: 0, beacons: 0, probes: 0, deauth: 0, bytes: 0, bssids: new Set() })) : null;
    if (chs) { chs.frames++; chs.bytes += w.length; if (retry) chs.retries++; if (type === 0) chs.mgmt++; else if (type === 1) chs.ctrl++; else if (type === 2) chs.data++; }
    if (type === 1 && sub === 9 && w.length >= 28) this.blockAck(w, ts);
    if (type === 1 && chs && w.length >= 10) {
      const ra = mac(w, 4);
      if (sub === 11 && w.length >= 16) { const ta = mac(w, 10); chs.rts = (chs.rts || 0) + 1; const T = getOr(this.rtsBy, ta, () => ({ rts: 0, ans: 0, ch: chs.ch, ras: new Map() })); T.rts++; if (T.ras.size < 64 || T.ras.has(ra)) inc(T.ras, ra); this.lastRts = { ta, ts, T }; }
      else if (sub === 12) {
        const L = this.lastRts;
        if (L && L.ta === ra && ts - L.ts < 0.002) { L.T.ans++; chs.rtsAns = (chs.rtsAns || 0) + 1; this.lastRts = null; }
        else { chs.ctsSelf = (chs.ctsSelf || 0) + 1; if (this.aps.has(ra)) chs.ctsSelfAp = (chs.ctsSelfAp || 0) + 1; }
      }
    }
    if (type === 1 || w.length < 24) return;
    const a1 = mac(w, 4), a2 = mac(w, 10), a3 = mac(w, 16);
    const sig = r.sig;
    if ((type === 0 || type === 1) && chs && r.rate) {
      const dsss = r.freq && r.freq < 3000 && [1, 2, 5.5, 11].includes(r.rate);
      const us = (dsss ? 192 : 20) + w.length * 8 / r.rate;
      chs.ovAir = (chs.ovAir || 0) + us; this.airSec(chs, ts, us);
      if (type === 0) { chs.mgmtAir = (chs.mgmtAir || 0) + us; if (dsss) { chs.bAir = (chs.bAir || 0) + us; chs.bFrames = (chs.bFrames || 0) + 1; } if (sub === 8) chs.beaconAir = (chs.beaconAir || 0) + us; }
    }
    if (type === 0) {
      const body = 24 + (order ? 4 : 0);
      if (sub === 8 || sub === 5) {
        const a = this.ap(a2);
        if (!a.n) a.n = n;
        const ie = parseIEs(w, body + 12, w.length);
        if (ie.ssid !== null && (a.ssid === null || ie.ssid)) a.ssid = ie.ssid;
        a.ch = ie.ch || ch || a.ch; a.freq = r.freq || a.freq;
        if (ie.name) a.name = ie.name;
        if (!a.ie || sub === 8) a.ie = ie;
        if (sub === 8) { a.beacons++; const bi = le16(w, body + 8); if (bi >= 10 && bi <= 2000) a.bi = bi; if (a.bFirst === undefined) a.bFirst = ts; a.bLast = ts; }
        if (sig !== null && a.bt.length < 60000) { a.bt.push(ts); a.bv.push(sig); }
        if (ie.cu !== null) { if (a.cu.length < 60000) { a.cu.push(ie.cu); a.cut.push(ts); a.cus.push(ie.sta); } a.sta = ie.sta; }
        if (chs) { if (sub === 8) chs.beacons++; chs.bssids.add(a2); }
        if (sub === 5) { const c = this.cl(a1); c.ev.push({ t: ts, n, k: 'probeResp', b: a2, sig }); }
        return;
      }
      if (sub === 4) { if (chs) chs.probes++; if (!(parseInt(a2.slice(0, 2), 16) & 1)) { const c = this.cl(a2); c.probes++; c.ev.push({ t: ts, n, k: 'probe', sig, ch, ssid: (() => { const L = w[body + 1]; return w[body] === 0 && L ? ascii(w, body + 2, Math.min(L, 32)) : ''; })() }); if (!c.capsRaw || (c.capsRaw.kind === 'probe request' && w.length - body >= c.capsRaw.b.length)) c.capsRaw = { kind: 'probe request', b: w.slice(body), ie: 0, fixed: 0, n, t: ts }; } return; }
      const bssid = a3;
      const fromAp = a2 === bssid;
      const sta = fromAp ? a1 : a2;
      if (parseInt(sta.slice(0, 2), 16) & 1) {
        if (sub === 12 || sub === 10) { this.deauths.push({ t: ts, n, src: a2, dst: a1, bssid, reason: w.length >= body + 2 ? le16(w, body) : 0, sig, dis: sub === 10, bcast: true, ch }); if (chs) chs.deauth++; }
        return;
      }
      const c = this.cl(sta);
      const e = { t: ts, n, b: bssid, sig, rate: r.rate, fromAp };
      if (sub === 11 && w.length >= body + 6) { e.k = fromAp ? 'authResp' : 'authReq'; e.algo = le16(w, body); e.seq = le16(w, body + 2); e.status = le16(w, body + 4); }
      else if ((sub === 0 || sub === 2) && !fromAp) {
        e.k = 'assocReq'; e.re = sub === 2;
        const ie = parseIEs(w, body + (sub === 2 ? 10 : 4), w.length);
        if (sub === 2 && w.length >= body + 10) e.cur = mac(w, body + 4);
        e.ssid = ie.ssid; e.akm = ie.rsn && ie.rsn.akms.length ? ie.rsn.akms[0] : 0; e.pmkid = ie.rsn ? ie.rsn.pmkid : 0; e.wpa = ie.wpa; e.ft = ie.ft || [3, 4, 9, 13, 25].includes(e.akm);
        c.caps = { uhr: ie.uhr, mld: ie.mld || null, smps: ie.smps, k: ie.rm, v: ie.btm, r: ie.md || e.ft, ht: ie.ht, vht: ie.vht, he: ie.he, eht: ie.eht, akm: e.akm, pmf: ie.rsn ? ie.rsn.pmf : false, wpa: ie.wpa };
        if (ie.ssid) c.ssid = ie.ssid;
        c.capsRaw = { kind: sub === 2 ? 'reassociation request' : 'association request', b: w.slice(body), ie: sub === 2 ? 10 : 4, fixed: 0, hasFixed: true, n, t: ts, bssid };
      } else if ((sub === 1 || sub === 3) && fromAp && w.length >= body + 6) { e.k = 'assocResp'; e.re = sub === 3; e.status = le16(w, body + 2); if (!e.status) c.aid = le16(w, body + 4) & 0x3fff; }
      else if (sub === 12 || sub === 10) { e.k = sub === 12 ? 'deauth' : 'disassoc'; e.reason = w.length >= body + 2 ? le16(w, body) : 0; this.deauths.push({ t: ts, n, src: a2, dst: a1, bssid, reason: e.reason, sig, dis: sub === 10, bcast: false, ch, fromAp }); if (chs) chs.deauth++; }
      else if ((sub === 13 || sub === 14) && !prot && w.length >= body + 2) {
        const cat = w[body], act = w[body + 1];
        if (cat === 10 && act === 7) {
          e.k = 'btmReq'; e.mode = w[body + 3]; e.targets = [];
          let q = body + 7 + ((e.mode & 0x04) ? 12 : 0) + ((e.mode & 0x08) ? 0 : 0);
          for (let p2 = body + 7; p2 + 2 <= w.length;) { const id = w[p2], l = w[p2 + 1]; if (id === 52 && l >= 13) { e.targets.push(mac(w, p2 + 2)); this.learnCh(mac(w, p2 + 2), w[p2 + 13], 'BTM candidate list'); } p2 += 2 + l; if (!l) break; }
          void q;
        } else if (cat === 10 && act === 8) { e.k = 'btmResp'; e.status = w[body + 3]; e.target = w.length >= body + 11 ? mac(w, body + 5) : null; }
        else if (cat === 5 && act === 4) e.k = 'nrReq';
        else if (cat === 5 && act === 5) {
          e.k = 'nrResp'; e.targets = [];
          for (let p2 = body + 3; p2 + 2 <= w.length;) { const id = w[p2], l = w[p2 + 1]; if (id === 52 && l >= 13) { e.targets.push(mac(w, p2 + 2)); this.learnCh(mac(w, p2 + 2), w[p2 + 13], '802.11k neighbor report'); } p2 += 2 + l; if (!l) break; }
        }
        else return;
      } else return;
      c.ev.push(e);
      if (sig !== null && fromAp) { const a = this.ap(bssid); a.downRssi.push(sig); }
      return;
    }
    // data frames
    const toDS = fc1 & 1, fromDS = (fc1 & 2) >> 1;
    if (toDS && fromDS) return;
    if (!toDS && !fromDS) return;
    const bssid = toDS ? a1 : a2, sta = toDS ? a2 : a1;
    if (parseInt(sta.slice(0, 2), 16) & 1) {
      if (this.wpa && prot && fromDS && !(sub & 4)) { const hg = 24 + ((sub & 8) ? 2 : 0) + ((sub & 8) && order ? 4 : 0), pt = this.decrypt(w, hg, (sub & 8) ? 24 : -1, sta, bssid, true); if (pt) { this.plain = this.emitPlain(pt, w, hg, (sub & 8) ? 24 : -1, toDS, fromDS); this.plainSta = null; } }
      return;
    }
    const c = this.cl(sta);
    c.frames++; if (retry) c.retries++;
    if (c.first === null) c.first = ts;
    c.last = ts;
    const isNull = (sub & 4) !== 0;
    let hl = 24 + ((sub & 8) ? 2 : 0) + ((sub & 8) && order ? 4 : 0);
    if (!prot && !isNull && w.length >= hl + 8 && w[hl] === 0xaa && w[hl + 1] === 0xaa && w[hl + 6] === 0x88 && w[hl + 7] === 0x8e) {
      const q = hl + 8;
      const et = w[q + 1];
      const e = { t: ts, n, b: bssid, sig, rate: r.rate, fromAp: !!fromDS };
      if (et === 3 && w.length >= q + 4 + 95) {
        const ki = u16(w, q + 5);
        const pairwise = (ki & 0x08) !== 0, ack = (ki & 0x80) !== 0, mic = (ki & 0x100) !== 0, secure = (ki & 0x200) !== 0, install = (ki & 0x40) !== 0;
        const kdl = u16(w, q + 4 + 93);
        let m = 0;
        let zeroNonce = true;
        for (let i = q + 17; i < q + 49; i++) if (w[i]) { zeroNonce = false; break; }
        if (pairwise) m = ack && !mic ? 1 : ack && mic && install ? 3 : !ack && mic ? (zeroNonce || (secure && kdl === 0) ? 4 : 2) : !ack ? 2 : 0;
        else m = ack ? 5 : 6;
        e.k = 'eapol'; e.m = m;
        e.replay = u32(w, q + 4 + 5 + 4);
        if (this.wpa) this.keyMsg(w, q, m, sta, bssid, ki, ts);
      } else if (et === 0 && w.length >= q + 8) { e.k = 'eap'; e.code = w[q + 4]; e.etype = w.length > q + 8 ? w[q + 8] : 0; }
      else if (et === 1) e.k = 'eapolStart';
      else return;
      c.ev.push(e);
      return;
    }
    if (isNull) { c.nulls++; return; }
    if (r.uhrUsers && c.aid) { const u = r.uhrUsers.find((x) => x[0] === c.aid); if (u) { r.mcs = u[1]; r.nss = u[2]; r.rate = phyRate('uhr', r.mcs, r.nss, r.bw, false); } }
    { const pre = r.phy === 'uhr' ? 56 : r.phy === 'eht' ? 52 : r.phy === 'he' ? 48 : r.phy === 'vht' ? 40 : r.phy === 'ht' ? 36 : (r.rate && r.rate <= 11 && r.freq && r.freq < 3000 && [1, 2, 5.5, 11].includes(r.rate) ? 192 : 20); const us = pre + (r.rate ? w.length * 8 / r.rate : 0); if (!c.air) c.air = [0, 0]; c.air[fromDS ? 0 : 1] += us; if (chs) { chs.air = (chs.air || 0) + us; this.airSec(chs, ts, us); } }
    // attempt chains: an attempt failed when the same MPDU (direction, TID, sequence number) is sent again
    {
      const tid = (sub & 8) && w.length >= 26 ? w[24] & 15 : 16, key = (fromDS << 21) | (tid << 16) | (le16(w, 22) >> 4), idx = c.dt.length;
      if (sub & 8) {   // QoS data: sequence numbers the capture never saw = frames the adapter missed
        const k2 = (fromDS << 5) | tid, L = c.sqL || (c.sqL = new Map()), last = L.get(k2), sq = le16(w, 22) >> 4;
        const ahead = last ? (sq - last[0]) & 4095 : 1;
        if (!retry || (ahead > 0 && ahead < 64)) {   // a retry that runs ahead fills the gap of a first attempt the adapter missed
          if (last && ts - last[1] < 0.5 && ahead > 1 && ahead < 64) c.sqMiss[fromDS] += ahead - 1;
          if (!retry) c.sqSeen[fromDS]++;
          L.set(k2, [sq, ts]);
        }
      }
      if (retry) { c.attR++; const pi = c.att.get(key); if (pi !== undefined && ts - c.dt[pi] < 1) { if (!c.df[pi]) { c.df[pi] = 1; } c.attM++; this.macRetry = true; this.dec.macDup++; } c.att.delete(key); }
      c.att.set(key, idx);
      if (c.att.size > 12000) { let k = 0; for (const kk of c.att.keys()) { c.att.delete(kk); if (++k >= 4000) break; } }
      c.df.push(0);
    }
    c.dt.push(ts); c.db.push(this.bi(bssid)); c.dd.push(fromDS); c.dr.push(sig === null ? 0 : sig); c.drt.push(retry ? 1 : 0); c.dm.push(r.mcs); c.dn.push(r.nss); c.drate.push(r.rate || 0); c.dp.push(PHYC[r.phy] || 0);
    if (fromDS && sig !== null) { const a = this.ap(bssid); if (a.downRssi.length < 50000) a.downRssi.push(sig); }
    const a = this.aps.get(bssid); if (a) a.data++;
    // decrypted payload for the IP analysis; an 802.11 retry of a frame already delivered is not passed on twice
    if (this.wpa && prot && !this.macRetry) {
      const qo = (sub & 8) ? 24 : -1, pt = this.decrypt(w, hl, qo, sta, bssid, false);
      if (pt) {
        if (pt.length >= 8 && pt[0] === 0xaa && pt[6] === 0x88 && pt[7] === 0x8e && pt.length >= 8 + 99 && pt[9] === 3) {   // protected EAPOL: group key rekey
          const fw = bcat(w.subarray(0, hl), pt), ki = (fw[hl + 13] << 8) | fw[hl + 14];
          if (!(ki & 0x08)) this.keyMsg(fw, hl + 8, 5, sta, bssid, ki, ts);
        } else { this.plain = this.emitPlain(pt, w, hl, qo, toDS, fromDS); this.plainSta = sta; }
      }
    }
  }
  tcpRetx(sta, ts) { const c = this.clients.get(sta); if (c) { if (!c.tcpRx) c.tcpRx = []; if (c.tcpRx.length < 100000) c.tcpRx.push(ts); } }
  tcpSeg(sta) { const c = this.clients.get(sta); if (c) c.tcpSegs = (c.tcpSegs || 0) + 1; }
  // ---------------------------------------------------------------- local decryption (WPA2-PSK, PSK-SHA256, CCMP-128)
  pmkFor(bssid) {
    const a = this.aps.get(bssid), ssid = a ? a.ssid : null, out = [];
    for (const e of this.wpa) {
      if (e.ssid !== null && ssid !== null && e.ssid !== ssid) continue;
      const s = e.ssid !== null ? e.ssid : ssid; if (s === null && !e.hex) continue;
      const k = e.pass + '\u0000' + s;
      let pmk = this.pmkCache.get(k); if (!pmk) { pmk = wpaPmk(e.pass, s || ''); this.pmkCache.set(k, pmk); }
      out.push({ pmk, ssid: s });
    }
    return out;
  }
  keyMsg(w, q, m, sta, bssid, ki, ts) {
    const D = this.dec, key = sta + '|' + bssid, ver = ki & 7;
    const len = Math.min(w.length - q, 4 + ((w[q + 2] << 8) | w[q + 3])), frame = w.slice(q, q + len);
    const nonce = w.slice(q + 17, q + 49), hs = getOr(this.hs, key, () => ({}));
    const kdl = (w[q + 97] << 8) | w[q + 98], kd = w.slice(q + 99, q + 99 + kdl);
    if (m === 1 || m === 3) { hs.anonce = nonce; hs.an = Array.from(nonce.subarray(0, 8)).join(','); }
    if (m === 2) { hs.snonce = nonce; hs.m2 = frame; }
    const tryDerive = (fr) => {
      if (!hs.anonce || !hs.snonce) return false;
      if (ver !== 2 && ver !== 3) { if (ver === 0) D.akmOnly++; else D.tkip++; return false; }
      const A = macBytes(bssid), Sp = macBytes(sta), lt = (x, y) => { for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return x[i] < y[i]; return false; };
      const data = bcat(lt(A, Sp) ? A : Sp, lt(A, Sp) ? Sp : A, lt(hs.anonce, hs.snonce) ? hs.anonce : hs.snonce, lt(hs.anonce, hs.snonce) ? hs.snonce : hs.anonce);
      const z = fr.slice(); z.fill(0, 81, 97);
      for (const c of this.pmkFor(bssid)) {
        const ptk = ver === 3 ? kdf256(c.pmk, 'Pairwise key expansion', data, 384) : wpaPrf(c.pmk, 'Pairwise key expansion', data, 384);
        const kck = ptk.subarray(0, 16), mic = ver === 3 ? aesCmac(kck, z) : hmac(sha1, kck, z).subarray(0, 16);
        let ok = true; for (let i = 0; i < 16; i++) if (mic[i] !== fr[81 + i]) { ok = false; break; }
        if (ok) {
          const P = getOr(this.ptk, key, () => ({ list: [], checked: 0 }));
          P.list.unshift({ rk: aesKey(ptk.subarray(32, 48)), t: ts }); P.list.length = Math.min(P.list.length, 3); P.kek = ptk.slice(16, 32); P.checked = 0;
          if (hs.done !== hs.an) D.handshakes++; hs.done = hs.an; D.okSsid.add(c.ssid || ''); return true;
        }
      }
      D.badMic++; const a = this.aps.get(bssid); D.badSsid.add(a && a.ssid !== null ? a.ssid : bssid);
      return false;
    };
    if (m === 2 && hs.done !== hs.an) tryDerive(frame);
    if (m === 3 && (!this.ptk.has(key) || hs.done !== hs.an) && hs.snonce) tryDerive(frame);
    // GTK from message 3 or a group key message
    if ((m === 3 || m === 5) && (ki & 0x1000) && kdl >= 24) {
      const P = this.ptk.get(key);
      if (P && P.kek) {
        const kp = aesUnwrap(P.kek, kd);
        if (kp) for (let p = 0; p + 2 <= kp.length;) {
          const t = kp[p], l = kp[p + 1];
          if (t === 0xdd && l >= 6 && kp[p + 2] === 0x00 && kp[p + 3] === 0x0f && kp[p + 4] === 0xac && kp[p + 5] === 1) { getOr(this.gtk, bssid, () => new Map()).set(kp[p + 6] & 3, aesKey(kp.slice(p + 8, p + 8 + 16))); D.gtks++; }
          if (t === 0xdd && l === 0) break;
          p += 2 + l;
        }
      }
    }
  }
  decrypt(w, hl, qo, sta, bssid, group) {
    const D = this.dec;
    if (w.length < hl + 17 || !(w[hl + 3] & 0x20)) { D.noKey++; return null; }
    let rks;
    if (group) { const G = this.gtk.get(bssid), k = G && G.get(w[hl + 3] >> 6); rks = k ? [k] : null; }
    else { const P = this.ptk.get(sta + '|' + bssid); rks = P ? P.list.map((x) => x.rk) : null; }
    if (!rks) { D.noKey++; return null; }
    for (const rk of rks) { const p = ccmpDecrypt(rk, w, hl, qo, true); if (p) { D.frames++; return p; } }
    D.badFrames++; return null;
  }
  emitPlain(pt, w, hl, qo, toDS, fromDS) {
    const a1 = w.subarray(4, 10), a2 = w.subarray(10, 16), a3 = w.subarray(16, 22);
    const da = toDS ? a3 : a1, sa = toDS ? a2 : a3, out = [];
    const eth = (dst, src, llc) => { if (llc.length < 8 || llc[0] !== 0xaa || llc[1] !== 0xaa) return; const f = new Uint8Array(12 + llc.length - 6); f.set(dst, 0); f.set(src, 6); f.set(llc.subarray(6), 12); out.push(f); };
    if (qo >= 0 && (w[qo] & 0x80)) {   // A-MSDU: several MSDUs, each with its own DA, SA and length
      for (let p = 0; p + 14 <= pt.length;) { const l = (pt[p + 12] << 8) | pt[p + 13]; if (p + 14 + l > pt.length) break; eth(pt.subarray(p, p + 6), pt.subarray(p + 6, p + 12), pt.subarray(p + 14, p + 14 + l)); p += (14 + l + 3) & ~3; }
    } else eth(da, sa, pt);
    return out;
  }

  // ---------------------------------------------------------------- helpers
  apLevel(bssid, t0, t1) {
    const a = this.aps.get(bssid);
    if (!a || !a.bt.length) return null;
    let s = 0, k = 0;
    let i = lowerBound(a.bt, t0);
    for (; i < a.bt.length && a.bt[i] <= t1; i++) { s += a.bv[i]; k++; }
    return k ? s / k : null;
  }
  apSeries(bssid, t0, t1, ref) {
    const a = this.aps.get(bssid);
    if (!a) return [];
    const out = [];
    for (let i = lowerBound(a.bt, t0); i < a.bt.length && a.bt[i] <= t1; i++) out.push([+((a.bt[i] - ref) * 1000).toFixed(0), a.bv[i]]);
    return out;
  }
  label(bssid) {
    const a = this.aps.get(bssid);
    if (!a) return bssid;
    return a.name || ((a.ssid || 'hidden') + ' ' + bssid);
  }
  dataIdx(c, t0, t1) { return [lowerBound(c.dt, t0), lowerBound(c.dt, t1)]; }

  finish() {
    const ctx = this.ctx;
    if (!this.frames) return;
    this.ctx.wifiActive = true;
    const W = { aps: [], clients: [], roams: [], channels: [], failures: [], deauthSummary: [] };
    // interfaces
    const monitored = new Set(), steady = new Set(), hopping = [];
    W.ifaces = Array.from(this.ifaces.values()).map((i) => {
      const tot = i.frames || 1;
      const chs = Array.from(i.chs).filter(([, k]) => k / tot >= 0.05).map(([x]) => x).sort((a, b) => a - b);
      const hop = chs.length >= 2;
      chs.forEach((x) => { monitored.add(x); if (!hop) steady.add(x); });
      if (hop) hopping.push({ id: i.id, chs });
      return { id: i.id, ch: i.chs.size ? mode(i.chs) : 0, chs, frames: i.frames, hopping: hop };
    });
    this.monitored = monitored; this.steady = steady; this.hopping = hopping;
    // channel scanning adapters: dwell per channel, cycle, share of time on each channel
    const dur = Math.max(0.001, this.ctx.lastTs - this.ctx.firstTs), chVis = new Map();
    for (const i of this.ifaces.values()) {
      const wi = W.ifaces.find((x) => x.id === i.id); if (!wi || !wi.hopping) continue;
      const dw = [], byCh = new Map();
      i.vis.forEach((v, k) => { if (k > 0 && k < i.vis.length - 1) dw.push((v[2] - v[1]) * 1000); const L = getOr(byCh, v[0], () => []); L.push(v); getOr(chVis, v[0], () => []).push([v[1], v[2]]); });
      const share = {}, cyc = [];
      for (const [cc, L] of byCh) { share[cc] = +(L.reduce((a, v) => a + (v[2] - v[1]), 0) / dur * 100).toFixed(1); for (let k = 1; k < L.length; k++) cyc.push((L[k][1] - L[k - 1][1]) * 1000); }
      wi.scan = { switches: i.sw, perSec: +(i.sw / dur).toFixed(1), dwellMs: dw.length ? Math.round(median(dw)) : null, cycleMs: cyc.length ? Math.round(median(cyc)) : null, share };
    }
    for (const L of chVis.values()) L.sort((a, b) => a[0] - b[0]);
    // share of [t0, t1] during which some adapter listened on channel ch (1 for channels with a fixed adapter)
    this.heard = (cc, t0, t1) => {
      if (!cc || this.steady.has(cc)) return 1;
      const L = chVis.get(cc); if (!L || t1 <= t0) return L ? 1 : 0;
      let h = 0; for (const [a, b] of L) { if (b < t0) continue; if (a > t1) break; h += Math.min(b + 0.05, t1) - Math.max(a, t0); }
      return Math.max(0, Math.min(1, h / (t1 - t0)));
    };
    // ---------- sessions and roams per client
    let roamId = 0;
    const apSsid = (b) => (this.aps.get(b) || {}).ssid;
    for (const c of this.clients.values()) {
      if (!c.ev.length && c.dt.length < 20) continue;
      const steady = this.steady;
      const sessions = [];
      let cur = null, lastAuth = new Map(), lastReq = new Map();
      for (const e of c.ev) {
        if (e.k === 'authReq') lastAuth.set(e.b, e);
        if (e.k === 'assocReq') lastReq.set(e.b, e);
        if (e.k === 'assocResp') {
          if (e.status !== 0) { W.failures.push({ t: e.t, n: e.n, client: c.mac, bssid: e.b, kind: 'assocReject', status: e.status }); continue; }
          const req = lastReq.get(e.b), au = lastAuth.get(e.b);
          cur = { b: e.b, resp: e, req: req && e.t - req.t < 2 ? req : null, auth: au && e.t - au.t < 3 ? au : null, m: [0, 0, 0, 0, 0], mt: [null, null, null, null, null], eap: [], eapFail: null, end: null, endReason: null };
          sessions.push(cur);
          continue;
        }
        if (e.k === 'authResp' && ![0, 76, 126, 127].includes(e.status) && e.algo !== 2) W.failures.push({ t: e.t, n: e.n, client: c.mac, bssid: e.b, kind: 'authReject', status: e.status, algo: e.algo });
        if (!cur || e.b !== cur.b) {
          if ((e.k === 'deauth' || e.k === 'disassoc') && cur && !cur.end) { /* from other bssid: ignore */ }
          continue;
        }
        if (e.k === 'eapol' && e.m >= 1 && e.m <= 4) { cur.m[e.m]++; if (!cur.mt[e.m]) cur.mt[e.m] = e; if (e.m === 4) cur.mt[4] = e; }
        if (e.k === 'eap') { cur.eap.push(e); if (e.code === 4) cur.eapFail = e; }
        if ((e.k === 'deauth' || e.k === 'disassoc') && !cur.end) { cur.end = e.t; cur.endReason = e; cur.endEv = e; }
      }
      // classify sessions
      for (const s of sessions) {
        const akm = s.req ? s.req.akm : (c.caps ? c.caps.akm : 0);
        s.ft = (s.auth && s.auth.algo === 2) || (s.req && s.req.ft && s.req.re && [3, 4, 9, 13, 25].includes(akm));
        s.sae = s.auth && s.auth.algo === 3;
        s.needKeys = (akm !== 0 || (s.req && s.req.wpa) || s.m[1] > 0) && !s.ft;
        s.keysAt = s.ft ? s.resp.t : s.mt[4] ? s.mt[4].t : null;
        s.ok = !s.needKeys || !!s.mt[4];
        s.type = s.ft ? 'FT (802.11r)' : s.sae ? 'SAE' : s.eap.length ? 'Full 802.1X' : s.req && s.req.pmkid && [1, 3, 5].includes(akm) ? 'PMK cache / OKC' : akm ? (AKM[akm] || 'RSN') : s.req && s.req.wpa ? 'WPA1' : s.m[1] ? 'WPA/RSN' : 'Open';
        const [i0] = this.dataIdx(c, (s.keysAt || s.resp.t), Infinity);
        s.firstData = null;
        for (let i = i0; i < c.dt.length && c.dt[i] < (s.end || Infinity) + 0.001; i++) if (this.blist[c.db[i]] === s.b) { s.firstData = c.dt[i]; s.firstDataI = i; break; }
        if (!s.ok) {
          let nextT = Infinity;
          for (const o of sessions) if (o.resp.t > s.resp.t) { nextT = o.resp.t; break; }
          const lim = Math.min(s.end || Infinity, nextT);
          for (let i = lowerBound(c.dt, s.resp.t); i < c.dt.length && c.dt[i] < lim; i++) if (this.blist[c.db[i]] === s.b) { s.ok = true; s.keysInferred = true; s.keysAt = c.dt[i]; s.firstData = c.dt[i]; s.firstDataI = i; break; }
        }
        s.unconfirmed = !s.ok && !this.steady.has(this.chOf(s.b)) && !(s.endReason && [2, 15, 16, 23].includes(s.endReason.reason));
        if (!s.ok) {
          const kind = s.eapFail ? 'eapFail' : s.m[1] >= 1 && s.m[2] >= 1 && !s.m[3] ? 'wrongPsk' : s.m[1] >= 1 && !s.m[2] ? 'noM2' : s.m[3] && !s.m[4] ? 'noM4' : 'noKeys';
          s.failKind = kind;
        }
      }
      // channel coverage for this client: which channels did it use, and were they captured?
      const usedB = new Set(sessions.filter((s) => s.ok).map((s) => s.b));
      for (const e of c.ev) if (e.k === 'assocReq' && e.re && e.cur) usedB.add(e.cur);
      for (const i of new Set(c.db)) usedB.add(this.blist[i]);
      const cov = { used: new Set(), unmon: new Set(), unknown: new Set(), hopOnly: new Set() };
      for (const b of usedB) {
        const ch = this.chOf(b);
        if (!ch) cov.unknown.add(b);
        else { cov.used.add(ch); if (!monitored.has(ch)) cov.unmon.add(ch); else if (!steady.has(ch)) cov.hopOnly.add(ch); }
      }
      cov.complete = !cov.unmon.size && !cov.unknown.size && !cov.hopOnly.size;
      c.cov = cov; c.unseen = []; c.gaps = [];
      // roams: transitions between consecutive sessions
      const okS = sessions.filter((s) => s.ok);
      const roams = [];
      let prevOk = null, pending = [];
      for (const s of sessions) {
        if (!s.ok) { if (prevOk) pending.push(s); else W.failures.push({ t: s.resp.t, n: s.resp.n, client: c.mac, bssid: s.b, kind: s.failKind, m: s.m, end: s.endReason, unconfirmed: s.unconfirmed }); continue; }
        if (prevOk && s.b === prevOk.b && !pending.length && !(s.req && s.req.re && s.req.cur && s.req.cur !== prevOk.b)) { prevOk = s; continue; } // reconnect to the same AP is not a roam
        if (prevOk) {
          const failed = pending.length > 0;
          const attempt = failed ? pending[0] : s;
          const tStart = attempt.auth ? attempt.auth.t : attempt.req ? attempt.req.t : attempt.resp.t;
          // last data frame with the old AP before the attempt
          let lastOld = null, lastOldI = -1;
          for (let i = lowerBound(c.dt, tStart) - 1; i >= 0 && c.dt[i] > tStart - 30; i--) if (this.blist[c.db[i]] === prevOk.b) { lastOld = c.dt[i]; lastOldI = i; break; }
          if (lastOld === null) lastOld = prevOk.end && prevOk.end < tStart ? prevOk.end : tStart;
          const forced = prevOk.endEv && prevOk.end <= tStart + 0.01 && !failed;
          // the reassociation names the AP the client is coming from; if that is not the AP we saw, it roamed through an AP we did not capture
          const curAp = attempt.req && attempt.req.re ? attempt.req.cur : null;
          const via = curAp && curAp !== prevOk.b && (curAp !== attempt.b || s.b === prevOk.b) ? curAp : null;
          if (via) { c.unseen.push({ from: prevOk.b, to: via, t0: lastOld, t1: tStart, kind: 'current AP in reassociation' }); lastOld = tStart; lastOldI = -1; }
          const firstNew = s.firstData;
          let outage = firstNew !== null ? firstNew - lastOld : null;
          if (via) outage = null;
          const chNew = (this.aps.get(s.b) || {}).ch, chOld = (this.aps.get(prevOk.b) || {}).ch;
          const hearNew = outage !== null ? this.heard(chNew, lastOld, firstNew) : 1, hearOld = outage !== null ? this.heard(chOld, lastOld - 0.5, lastOld + 0.5) : 1;
          const uncertain = !via && !failed && outage !== null && ((outage > 3 && !cov.complete) || (outage > 0.15 && (hearNew < 0.7 || hearOld < 0.7)));
          const ref = attempt.req ? attempt.req.t : attempt.resp.t;
          const R = { id: 'R' + (++roamId), client: c.mac, from: via || prevOk.b, viaFrom: via ? prevOk.b : null, partial: !!via, uncertain, heardPct: Math.round(Math.min(hearNew, hearOld) * 100), to: s.b, attemptTo: attempt.b, t: ref, lastOld, firstNew, outage, failed, type: s.type, ft: s.ft, forced: !!forced,
            lastOldI, reconnect: failed || (forced && !(s.req && s.req.re)), failKind: failed ? attempt.failKind : null, failEnd: failed ? attempt.endReason : null, attempt, sess: s, prevSess: prevOk };
          roams.push(R);
        }
        prevOk = s; pending = [];
      }
      if (pending.length && prevOk) {
        const at = pending[0];
        W.failures.push({ t: at.resp.t, n: at.resp.n, client: c.mac, bssid: at.b, kind: at.failKind, m: at.m, end: at.endReason, roamFrom: prevOk.b, unrecovered: true });
      }
      c.sessions = sessions; c.roams = roams;
      {
        const runs = [];
        for (let i = 0; i < c.dt.length; i++) {
          const b = this.blist[c.db[i]], r = runs[runs.length - 1];
          if (r && r.b === b) { r.t1 = c.dt[i]; r.k++; } else runs.push({ b, t0: c.dt[i], t1: c.dt[i], k: 1 });
        }
        const solid = [];
        for (const r of runs) { if (r.k < 3) continue; const l = solid[solid.length - 1]; if (l && l.b === r.b) { l.t1 = r.t1; l.k += r.k; } else solid.push({ ...r }); }
        for (let k = 1; k < solid.length; k++) {
          const A = solid[k - 1], B = solid[k];
          if (A.b === B.b) continue;
          const seen = sessions.some((s) => s.b === B.b && s.resp.t >= A.t1 - 1.5 && s.resp.t <= B.t0 + 0.5) || c.unseen.some((u) => u.to === B.b && Math.abs(u.t1 - B.t0) < 5);
          if (!seen) c.unseen.push({ from: A.b, to: B.b, t0: A.t1, t1: B.t0, kind: 'data moved to another AP without a visible reassociation' });
        }
        for (let i = 1; i < c.dt.length; i++) {
          const gap = c.dt[i] - c.dt[i - 1];
          if (gap < 3 || c.db[i] !== c.db[i - 1]) continue;
          const [j0] = this.dataIdx(c, c.dt[i - 1] - 2, c.dt[i - 1]);
          if (i - j0 < 4) continue;
          if (sessions.some((s) => s.resp.t > c.dt[i - 1] && s.resp.t < c.dt[i])) continue;
          c.gaps.push({ t0: c.dt[i - 1], t1: c.dt[i], b: this.blist[c.db[i]] });
        }
      }
      // per-roam detail
      roams.forEach((R, idx) => {
        const att = R.attempt, s = R.sess;
        const tA = att.auth ? att.auth.t : att.req ? att.req.t : att.resp.t;
        const probesBefore = c.ev.filter((e) => e.k === 'probe' && e.t > R.lastOld - 3 && e.t < tA).length;
        const phases = [];
        const ms = (x) => Math.max(0, Math.round(x * 1000));
        phases.push({ name: R.partial ? 'start not captured' : probesBefore ? 'scan' : 'idle', ms: R.partial ? 0 : ms(tA - R.lastOld) });
        phases.push({ name: 'auth', ms: att.auth && att.req ? ms(att.req.t - att.auth.t) : 0 });
        phases.push({ name: 'reassoc', ms: att.req ? ms(att.resp.t - att.req.t) : 0 });
        if (R.failed) {
          const fEnd = att.end || s.resp.t;
          phases.push({ name: att.eap.length ? '802.1X + keys (failed)' : 'keys (failed)', ms: ms(fEnd - att.resp.t) });
          phases.push({ name: 'reconnect', ms: ms((s.keysAt || s.resp.t) - fEnd) });
        } else phases.push({ name: s.eap.length ? '802.1X + 4-way' : s.ft ? 'keys (FT)' : '4-way', ms: s.keysAt ? ms(s.keysAt - s.resp.t) : 0 });
        phases.push({ name: 'data', ms: R.firstNew !== null && s.keysAt ? ms(R.firstNew - s.keysAt) : 0 });
        R.phases = phases;
        // trigger
        const btm = c.ev.find((e) => e.k === 'btmReq' && e.b === R.from && e.t < tA && e.t > tA - 10);
        const btmR = btm ? c.ev.find((e) => e.k === 'btmResp' && e.t >= btm.t && e.t < tA) : null;
        R.trigger = btm ? (btmR && btmR.status === 0 ? '11v BTM' : '11v BTM (rejected)') : R.forced ? 'deauth by AP' : 'client';
        R.btm = btm ? { t: btm.t, n: btm.n, accepted: !!(btmR && btmR.status === 0), respMs: btmR ? Math.round((btmR.t - btm.t) * 1000) : null } : null;
        R.probes = probesBefore;
        R.prev = idx ? R.t - roams[idx - 1].t : null;
        // late: target AP 6 dB stronger than serving for >= 1 s before the roam (levels at the capture adapter)
        let lateFrom = null;
        for (let x = R.lastOld - 0.25; x > R.lastOld - 8; x -= 0.25) {
          const sv = this.apLevel(R.from, x - 0.5, x), tg = this.apLevel(R.attemptTo, x - 0.5, x);
          if (sv === null || tg === null || tg < sv + 6) break;
          lateFrom = x;
        }
        R.lateBy = lateFrom !== null ? R.lastOld - lateFrom : 0;
        R.servingAtRoam = this.apLevel(R.from, R.lastOld - 1, R.lastOld);
        R.targetAtRoam = this.apLevel(R.attemptTo, R.lastOld - 1, R.lastOld);
        // ping-pong: back to an AP left less than 10 s ago
        R.pingpong = idx > 0 && roams[idx - 1].from === R.to && R.t - roams[idx - 1].t < 10;
        // retries +-2 s
        const [i0, i1] = this.dataIdx(c, R.t - 2, R.t + 2);
        let rr = 0; for (let i = i0; i < i1; i++) rr += c.drt[i];
        R.retryPct = i1 > i0 ? rr / (i1 - i0) * 100 : 0;
        R.framesInGap = 0;
        // verdict
        const flags = [];
        if (R.failed) flags.push('Failed');
        if (R.lateBy >= 1) flags.push('Late');
        if (R.pingpong) flags.push('Ping-pong');
        if (R.outage !== null && R.outage > 1) flags.push('Very slow'); else if (R.outage !== null && R.outage > 0.15) flags.push('Slow');
        R.flags = flags;
        if (!R.failed && (R.partial || R.uncertain)) { const keep = flags.filter((f) => f === 'Late' || f === 'Ping-pong'); flags.length = 0; flags.push(R.partial ? 'Partly captured' : 'Uncertain', ...keep); }
        R.verdict = flags[0] || (R.outage === null ? 'No data seen' : 'Clean');
        R.tone = R.verdict === 'Clean' ? 'good' : ['No data seen', 'Partly captured', 'Uncertain'].includes(R.verdict) ? 'info' : R.verdict === 'Failed' || R.verdict === 'Very slow' ? 'bad' : 'warn';
        // explanation
        const parts = [];
        if (R.failed) {
          const fk = R.failKind;
          parts.push(fk === 'noM2' ? `${att.m[1]}x EAPOL M1 from the AP with no M2 from the client` : fk === 'wrongPsk' ? 'M1 and M2 exchanged but no M3: the AP rejected the client key (MIC)' : fk === 'eapFail' ? '802.1X authentication failed (EAP-Failure)' : fk === 'noM4' ? 'M3 sent, M4 never came' : 'key handshake never completed');
          if (R.failEnd) parts.push(`${R.failEnd.k} reason ${R.failEnd.reason} (${DEAUTH_REASON[R.failEnd.reason] || '?'}) after ${Math.round((R.failEnd.t - att.resp.t) * 1000)} ms`);
          parts.push('then a full reconnect');
        }
        if (R.lateBy >= 1) parts.push(`stayed ${Math.round(R.lateBy * 1000)} ms past an AP ${Math.round((R.targetAtRoam || 0) - (R.servingAtRoam || 0))} dB stronger`);
        if (R.pingpong) parts.push(`back on ${this.label(R.to)} ${fmtS(R.t - roams[idx - 1].t)} after leaving it`);
        if (!R.failed && s.m[1] > 1) parts.push(`EAPOL M1 sent ${s.m[1]} times`);
        if (s.eap.length) parts.push(`full 802.1X (${s.eap.length} EAP frames) took ${phases[3].ms} ms`);
        if (R.btm) parts.push(`steered by an 11v BTM request${R.btm.accepted ? ', accepted in ' + R.btm.respMs + ' ms' : ''}`);
        if (s.ft && !R.failed) parts.push('fast transition (802.11r), no 4-way handshake');
        if (s.type === 'PMK cache / OKC') parts.push('cached PMK, 4-way only');
        if (R.partial) parts.unshift(`came from ${this.label(R.from)}${this.chOf(R.from) ? ' (channel ' + this.chOf(R.from) + ')' : ''}, named as current AP in the reassociation but not captured; it had left ${this.label(R.viaFrom)} earlier, so the outage start cannot be measured`);
        if (R.uncertain) parts.unshift(R.heardPct < 70 ? `the ${fmtS(R.outage)} gap is not measurable: the capture adapter was scanning and listened on the AP channels only ${R.heardPct}% of that time, so the missing frames are expected` : `the ${fmtS(R.outage)} gap may include time on an AP that was not captured (this client also used ${[...cov2(c)].join(', ')})`);
        if (!parts.length) parts.push(R.probes ? `roamed after a ${R.probes}-probe scan` : 'roamed without scanning');
        R.note = parts.join('; ').replace(/^./, (x) => x.toUpperCase()) + '.';
        // charts: levels -2..+2 s around the reassociation request
        R.chart = { serving: this.apSeries(R.from, R.t - 2, R.t + 2, R.t), target: this.apSeries(R.attemptTo, R.t - 2, R.t + 2, R.t), client: [] };
        for (let i = i0; i < i1; i += Math.max(1, Math.floor((i1 - i0) / 80))) if (!c.dd[i] && c.dr[i]) R.chart.client.push([Math.round((c.dt[i] - R.t) * 1000), c.dr[i]]);
        const bins = [];
        for (let k = 0; k < 16; k++) {
          const b0 = R.t - 2 + k * 0.25;
          const [j0, j1] = this.dataIdx(c, b0, b0 + 0.25);
          let q = 0; for (let i = j0; i < j1; i++) q += c.drt[i];
          bins.push({ v: j1 > j0 ? Math.round(q / (j1 - j0) * 100) : null, gap: R.firstNew !== null && b0 + 0.25 > R.lastOld && b0 < R.firstNew });
        }
        R.bins = bins;
        // link before / after (1 s windows)
        const link = (t0, t1, b) => {
          const [j0, j1] = this.dataIdx(c, t0, t1);
          const lv = [], mc = [], rt = []; let rtr = 0, cnt = 0;
          for (let i = j0; i < j1; i++) {
            if (this.blist[c.db[i]] !== b) continue;
            cnt++; rtr += c.drt[i];
            if (c.dd[i]) { if (c.dr[i]) lv.push(c.dr[i]); if (c.dm[i] >= 0) mc.push(c.dm[i]); if (c.drate[i]) rt.push(c.drate[i]); }
          }
          const a = this.aps.get(b) || {};
          return { level: lv.length ? Math.round(median(lv)) : this.apLevel(b, t0, t1) !== null ? Math.round(this.apLevel(b, t0, t1)) : null, mcs: mc.length ? median(mc) : null,
            rate: rt.length ? +median(rt).toFixed(1) : null, retry: cnt ? Math.round(rtr / cnt * 100) : null, cu: a.cu && a.cu.length ? median(a.cu) : null, sta: a.sta, frames: cnt };
        };
        R.link = { before: link(R.lastOld - 1, R.lastOld + 0.001, R.from), after: R.firstNew !== null ? link(R.firstNew, R.firstNew + 1, R.to) : null };
        // key frames
        const fr = [];
        const lab = (b) => this.label(b);
        const add = (e, name, dir, tone) => { if (e) fr.push({ dt: Math.round((e.t - R.t) * 1000), name, dir, sig: e.sig, tone: tone || '', n: e.n }); };
        const firstProbe = c.ev.find((e) => e.k === 'probe' && e.t > R.lastOld - 3 && e.t < tA);
        add(firstProbe, `Probe Request${R.probes > 1 ? ' x' + R.probes : ''}`, 'client -> broadcast');
        if (btm) add(btm, 'BTM Request', `${lab(R.from)} -> client`);
        if (btmR) add(btmR, `BTM Response ${btmR.status === 0 ? 'accept' : 'reject ' + btmR.status}`, `client -> ${lab(R.from)}`, btmR.status === 0 ? 'good' : 'warn');
        if (!R.partial) fr.push({ dt: Math.round((R.lastOld - R.t) * 1000), name: 'Last data', dir: `with ${lab(R.from)}`, sig: R.lastOldI >= 0 ? c.dr[R.lastOldI] : null, tone: '', n: null });
        add(att.auth, `Authentication${att.auth && att.auth.algo === 2 ? ' (FT)' : att.auth && att.auth.algo === 3 ? ' (SAE)' : ''}`, `client -> ${lab(att.b)}`);
        add(att.req, att.req && att.req.re ? 'Reassociation Request' : 'Association Request', `client -> ${lab(att.b)}`);
        add(att.resp, `${att.resp.re ? 'Reassociation' : 'Association'} Response ${att.resp.status}`, `${lab(att.b)} -> client`, 'good');
        const evs = c.ev.filter((e) => e.t >= att.resp.t && e.t <= (R.firstNew || att.resp.t + 5) && (e.b === att.b || e.b === s.b));
        const eaps = evs.filter((e) => e.k === 'eap');
        if (eaps.length) add(eaps[0], `802.1X / EAP (${eaps.length} frames)`, `${lab(att.b)} <-> client`, eaps.some((e) => e.code === 4) ? 'bad' : '');
        const eapOk = eaps.find((e) => e.code === 3), eapNo = eaps.find((e) => e.code === 4);
        if (eapOk) add(eapOk, 'EAP-Success', `${lab(att.b)} -> client`, 'good');
        if (eapNo) add(eapNo, 'EAP-Failure', `${lab(att.b)} -> client`, 'bad');
        for (const m of [1, 2, 3, 4]) {
          const list = evs.filter((e) => e.k === 'eapol' && e.m === m && e.b === att.b);
          if (list.length) add(list[0], `EAPOL M${m}${list.length > 1 ? ' x' + list.length : ''}${R.failed && m === 1 && !att.m[2] ? ', no M2' : ''}`, m % 2 ? `${lab(att.b)} -> client` : `client -> ${lab(att.b)}`, list.length > 1 ? (R.failed ? 'bad' : 'warn') : m === 4 ? 'good' : '');
        }
        if (R.failEnd) add(R.failEnd, `${R.failEnd.k === 'deauth' ? 'Deauthentication' : 'Disassociation'} reason ${R.failEnd.reason}`, `${DEAUTH_REASON[R.failEnd.reason] || ''}`, 'bad');
        if (R.failed) { add(s.auth || s.resp, 'Reconnect: auth + assoc', `client -> ${lab(s.b)}`); if (s.mt[4]) add(s.mt[4], 'EAPOL M4', `client -> ${lab(s.b)}`, 'good'); }
        if (R.firstNew !== null) fr.push({ dt: Math.round((R.firstNew - R.t) * 1000), name: 'First data', dir: `with ${lab(R.to)}`, sig: c.dr[s.firstDataI], tone: 'good', n: null });
        fr.sort((a, b) => a.dt - b.dt);
        R.frames = fr;
      });
    }

    // ---------- tables
    // per-AP data: frames per client and rates per MCS (downlink = AP transmits)
    const apAgg = new Map();
    for (const c of this.clients.values()) {
      for (let i = 0; i < c.dt.length; i++) {
        const b = this.blist[c.db[i]];
        const A = getOr(apAgg, b, () => ({ down: new Map(), up: new Map(), cl: new Map() }));
        mcsAdd(c.dd[i] ? A.down : A.up, c, i);
        const q = A.cl.get(c.mac) || [0, 0]; q[0]++; q[1] += c.drt[i]; A.cl.set(c.mac, q);
      }
    }

    for (const a of this.aps.values()) {
      if (!a.beacons && !a.data && !a.bt.length) continue;
      const ie = a.ie;
      W.aps.push({ vendor: vendor(a.bssid) === 'locally administered' ? '' : vendor(a.bssid), bssid: a.bssid, ssid: a.ssid, name: a.name, label: this.label(a.bssid), ch: a.ch, band: bandOf(a.freq), width: ie ? ie.width : 20, beacons: a.beacons,
        beaconInt: a.bi || null, beaconRx: (() => { if (!a.bi || a.beacons < 20 || a.bLast <= a.bFirst) return null; const span = a.bLast - a.bFirst, h = this.heard(a.ch, a.bFirst, a.bLast), exp = span * h / (a.bi * 0.001024) + 1; return exp >= 30 ? Math.min(100, +(a.beacons / exp * 100).toFixed(1)) : null; })(),
        rssiMed: a.bv.length ? Math.round(median(a.bv)) : null, rssiMax: a.bv.length ? Math.max(...a.bv.slice(0, 50000)) : null, cuMed: a.cu.length ? median(a.cu) : null, cuMax: a.cu.length ? Math.max(...a.cu) : null,
        sta: a.sta, k: ie ? ie.rm : false, v: ie ? ie.btm : false, r: ie ? ie.md : false, security: secLabel(ie), pmf: ie && ie.rsn ? (ie.rsn.pmfReq ? 'required' : ie.rsn.pmf ? 'capable' : 'off') : '-',
        phy: ie ? (ie.uhr ? 'bn' : ie.eht ? 'be' : ie.he ? 'ax' : ie.vht ? 'ac' : ie.ht ? 'n' : 'a/g') : '?', data: a.data, n: a.n,
        nss: ie ? Math.max(ie.he || 0, ie.vht || 0, ie.ht || 0) || null : null,
        ...(() => { const A = apAgg.get(a.bssid); if (!A) return { dataFrames: 0, perClient: [], mcs: null };
          const pc = Array.from(A.cl).map(([mac, v]) => ({ mac, n: v[0], retry: +(v[1] / v[0] * 100).toFixed(1) })).sort((x, y) => y.n - x.n);
          let aR = 0, aM = 0; for (const m of A.cl.keys()) { const cc = this.clients.get(m); if (cc) { aR += cc.attR; aM += cc.attM; } }
          const MS = mcsSummary({ down: mcsList(A.down), up: mcsList(A.up), apNss: ie ? Math.max(ie.he || 0, ie.vht || 0, ie.ht || 0) : 0 });
          MS.attCov = aR ? Math.round(aM / aR * 100) : null; MS.attOk = aR >= 30 && aM / aR >= 0.6;
          return { dataFrames: pc.reduce((t, x) => t + x.n, 0), perClient: pc, mcs: MS }; })() });
    }
    W.aps.sort((x, y) => (y.rssiMed || -999) - (x.rssiMed || -999));
    for (const c of this.clients.values()) {
      const roams = c.roams || [];
      if (!roams.length && c.dt.length < 50 && (c.frames || 0) < 50 && !c.ba && !(c.sessions && c.sessions.length) && !W.failures.some((f) => f.client === c.mac)) continue;
      const up = []; for (let i = 0; i < c.dr.length; i += Math.max(1, Math.floor(c.dr.length / 4000))) if (!c.dd[i] && c.dr[i]) up.push(c.dr[i]);
      const dmcs = []; for (let i = 0; i < c.dm.length; i += Math.max(1, Math.floor(c.dm.length / 4000))) if (c.dd[i] && c.dm[i] >= 0) dmcs.push(c.dm[i]);
      const caps = c.caps || {};
      const outs = roams.filter((r) => r.outage !== null).map((r) => r.outage);
      const aps = uniq(c.db.map((i) => this.blist[i]));
      const dur = Math.max(1, ctx.lastTs - ctx.firstTs), nb = Math.min(120, Math.ceil(dur));
      const act = new Array(nb).fill(0);
      for (let i = 0; i < c.dt.length; i++) act[Math.min(nb - 1, Math.floor((c.dt[i] - ctx.firstTs) / dur * nb))]++;
      if (caps.wpa && !caps.akm) caps.akmLabel = 'WPA1';
      // ---- rates and retries per MCS and spatial streams, per direction
      const mx = { up: new Map(), down: new Map() }, perAp = new Map();
      for (let i = 0; i < c.dt.length; i++) {
        mcsAdd(c.dd[i] ? mx.down : mx.up, c, i);
        const pa = perAp.get(c.db[i]) || [0, 0, 0, 0]; pa[0]++; pa[1] += c.drt[i]; if (c.dd[i]) pa[2]++; else pa[3]++; perAp.set(c.db[i], pa);
      }
      c.perAp = Array.from(perAp).map(([bi, v]) => ({ ap: this.label(this.blist[bi]), bssid: this.blist[bi], n: v[0], retry: +(v[1] / v[0] * 100).toFixed(1), down: v[2], up: v[3] })).sort((x, y) => y.n - x.n);
      // retries per AP and direction, with median MCS and level, for this client
      {
        const pa = new Map();
        for (let i = 0; i < c.dt.length; i++) {
          const A = getOr(pa, c.db[i], () => ({ d: [0, 0, []], u: [0, 0, []], lv: [] }));
          const X = c.dd[i] ? A.d : A.u; X[0]++; X[1] += c.drt[i]; if (c.dm[i] >= 0 && X[2].length < 3000) X[2].push(c.dm[i]);
          if (!c.dd[i] && c.dr[i] && A.lv.length < 3000) A.lv.push(c.dr[i]);
          if (c.dd[i] && c.dr[i]) { if (!A.ld) A.ld = []; if (A.ld.length < 3000) A.ld.push(c.dr[i]); }
        }
        const fx = (X) => ({ n: X[0], retry: X[0] ? +(X[1] / X[0] * 100).toFixed(1) : null, mcs: median(X[2]) });
        c.perApRetry = Array.from(pa).map(([bi, A]) => ({ ap: this.label(this.blist[bi]), bssid: this.blist[bi], down: fx(A.d), up: fx(A.u), cliLvl: A.lv.length ? Math.round(median(A.lv)) : null, apLvl: A.ld && A.ld.length ? Math.round(median(A.ld)) : null })).sort((x, y) => (y.down.n + y.up.n) - (x.down.n + x.up.n));
      }
      // retries over time: buckets across the client's active span
      if (c.dt.length >= 20) {
        const t0 = c.dt[0], t1 = c.dt[c.dt.length - 1], span = Math.max(1, t1 - t0), nb = Math.min(120, Math.max(10, Math.ceil(span))), step = span / nb;
        const B = Array.from({ length: nb }, () => ({ n: 0, r: 0, m: [], lv: [], ap: new Map(), dn: 0, dr: 0, un: 0, ur: 0, df: 0, uf: 0, tcp: 0 }));
        for (let i = 0; i < c.dt.length; i++) {
          const k = Math.min(nb - 1, Math.floor((c.dt[i] - t0) / step)), b = B[k];
          b.n++; b.r += c.drt[i]; if (c.dm[i] >= 0 && b.m.length < 400) b.m.push(c.dm[i]);
          if (!c.dd[i] && c.dr[i] && b.lv.length < 400) b.lv.push(c.dr[i]);
          if (c.dd[i]) { b.dn++; b.dr += c.drt[i]; b.df += c.df[i] || 0; } else { b.un++; b.ur += c.drt[i]; b.uf += c.df[i] || 0; }
          inc(b.ap, c.db[i]);
        }
        for (const t of c.tcpRx || []) { const k = Math.floor((t - t0) / step); if (k >= 0 && k < nb) B[k].tcp++; }
        c.timeline = { t0: +(t0 - this.ctx.firstTs).toFixed(3), step: +step.toFixed(3), b: B.map((b) => ({ n: b.n, retry: b.n ? +(b.r / b.n * 100).toFixed(1) : null, down: b.dn ? +(b.dr / b.dn * 100).toFixed(1) : null, up: b.un ? +(b.ur / b.un * 100).toFixed(1) : null, mcs: median(b.m), lvl: b.lv.length ? Math.round(median(b.lv)) : null, ap: b.ap.size ? this.blist[mode(b.ap)] : null, dn: b.dn, un: b.un, fd: b.dn ? +(b.df / b.dn * 100).toFixed(1) : null, fu: b.un ? +(b.uf / b.un * 100).toFixed(1) : null, tcp: c.tcpSegs ? b.tcp : null })) };
      }
      const servAp = aps.length ? this.aps.get(aps[0]) : null;
      const apNss = servAp && servAp.ie ? Math.max(servAp.ie.he || 0, servAp.ie.vht || 0, servAp.ie.ht || 0) : 0;
      const capNss = (c.caps && (c.caps.he || c.caps.vht || c.caps.ht)) || 0;
      const MC = mcsSummary({ down: mcsList(mx.down), up: mcsList(mx.up), capNss, apNss, expected: capNss && apNss ? Math.min(capNss, apNss) : capNss || apNss || 0,
        smps: c.caps && c.caps.smps !== undefined ? ['static', 'dynamic', 'reserved', 'disabled'][c.caps.smps] : null });
      // share of retried frames whose earlier attempt is in the capture: failed-attempt counts are reliable when most are
      MC.attCov = c.attR ? Math.round(c.attM / c.attR * 100) : null; MC.attOk = c.attR >= 30 && c.attM / c.attR >= 0.6;
      c.att = null;
      c.mcsInfo = MC;
      // ---- how this client roams
      const seenR = roams.filter((r) => !r.partial && !r.forced && !r.failed);
      const lvs = seenR.map((r) => r.servingAtRoam).filter((x) => x !== null);
      const gains = seenR.filter((r) => r.servingAtRoam !== null && r.targetAtRoam !== null).map((r) => r.targetAtRoam - r.servingAtRoam);
      const probesMed = roams.length ? median(roams.map((r) => r.probes)) : null;
      const nrq = c.ev.filter((e) => e.k === 'nrReq').length;
      const btmReq = c.ev.filter((e) => e.k === 'btmReq').length, btmAcc = c.ev.filter((e) => e.k === 'btmResp' && e.status === 0).length, btmRej = c.ev.filter((e) => e.k === 'btmResp' && e.status !== 0).length;
      const types = new Map(); roams.forEach((r) => inc(types, r.type));
      const ps = c.nulls / Math.max(1, c.frames + c.nulls);
      const tsr = roams.map((r) => r.t).sort((a, b) => a - b);
      const dwell = tsr.length > 1 ? median(tsr.slice(1).map((x, i) => x - tsr[i])) : null;
      const okOut = roams.filter((r) => !r.failed && r.outage !== null && !r.uncertain).map((r) => r.outage);
      const B = { trigger: lvs.length ? Math.round(median(lvs)) : null, triggerRange: lvs.length ? [Math.round(Math.min(...lvs)), Math.round(Math.max(...lvs))] : null, gain: gains.length ? Math.round(median(gains)) : null,
        probes: probesMed, nrReq: nrq, btm: { req: btmReq, acc: btmAcc, rej: btmRej }, types: Object.fromEntries(types), powerSave: +(ps * 100).toFixed(1), dwell: dwell !== null ? +dwell.toFixed(1) : null,
        outage: okOut.length ? Math.round(median(okOut) * 1000) : null, text: [] };
      if (B.trigger !== null) B.text.push(`Roams when the serving AP is at about ${B.trigger} dBm${lvs.length > 1 ? ` (${B.triggerRange[0]} to ${B.triggerRange[1]})` : ''}${B.gain !== null ? ` and moves to an AP about ${B.gain} dB stronger` : ''} (levels at the capture adapter).`);
      if (roams.length) B.text.push(probesMed > 0 ? `Scans actively before roaming (median ${probesMed} probe requests in the 3 s before).` : 'Sends no probe requests before roaming: it uses passive scanning, an 802.11k neighbor list or cached scan results.');
      if (nrq) B.text.push(`Asks the AP for 802.11k neighbor reports (${nrq}x).`); else if (caps.k) B.text.push('Supports 802.11k but did not request a neighbor report in this capture.');
      if (btmReq) B.text.push(`Received ${btmReq} 802.11v BTM request${btmReq > 1 ? 's' : ''}: accepted ${btmAcc}, rejected ${btmRej}.`); else B.text.push(caps.v ? 'Supports 802.11v BTM; the network did not steer it in this capture.' : 'Does not support 802.11v, so the network cannot steer it.');
      if (types.size) B.text.push('Roam methods: ' + Array.from(types).map(([k, v]) => k + ' x' + v).join(', ') + (caps.r ? '' : '; no 802.11r support') + '.');
      if (B.outage !== null) B.text.push(`Typical outage ${B.outage} ms${B.dwell !== null ? `, about ${B.dwell} s between roams` : ''}.`);
      if (ps > 0.01) B.text.push(`Uses power save (${B.powerSave}% of its frames are null frames).`);
      const cv = c.cov || { used: new Set(), unmon: new Set(), unknown: new Set(), hopOnly: new Set(), complete: true };
      B.text.push(cv.complete ? `All ${plural(cv.used.size, 'channel')} this client used (${[...cv.used].sort((a, b) => a - b).join(', ') || '-'}) were captured, so every roam is visible.` : `Not fully captured: ${cov2(c).join('; ')}${(c.unseen || []).length ? `; ${plural(c.unseen.length, 'roam')} happened out of sight` : ''}.`);
      W.clients.push({ mac: c.mac, vendor: vendor(c.mac) === 'locally administered' ? 'randomized MAC' : vendor(c.mac), hostname: this.ctx.hostnames.get(c.mac) || null,
        ssid: c.ssid || (aps[0] ? apSsid(aps[0]) : null), akm: caps.akm ? AKM[caps.akm] || 'AKM' + caps.akm : caps.akmLabel || '-', pmf: !!caps.pmf,
        phy: caps.uhr ? 'bn' : caps.eht ? 'be' : caps.he ? 'ax' : caps.vht ? 'ac' : caps.ht ? 'n' : '-', nss: caps.he || caps.vht || caps.ht || null, k: !!caps.k, v: !!caps.v, r: !!caps.r,
        roams: roams.length, good: roams.filter((r) => r.tone === 'good').length, warn: roams.filter((r) => r.tone === 'warn').length, bad: roams.filter((r) => r.tone === 'bad').length,
        median: outs.length ? Math.round(median(outs) * 1000) : null, worst: outs.length ? Math.round(Math.max(...outs) * 1000) : null,
        frames: c.frames, retryPct: c.frames ? +(c.retries / c.frames * 100).toFixed(1) : 0, upRssi: up.length ? Math.round(median(up)) : null, mcs: dmcs.length ? median(dmcs) : null,
        aps: aps.map((b) => this.label(b)), probes: c.probes, first: c.first !== null ? +(c.first - ctx.firstTs).toFixed(2) : null, last: c.last ? +(c.last - ctx.firstTs).toFixed(2) : null, band: aps[0] && this.aps.get(aps[0]) ? bandOf(this.aps.get(aps[0]).freq) : null,
        ch: aps[0] && this.aps.get(aps[0]) ? this.aps.get(aps[0]).ch : null, activity: act, behaviour: B,
        airtime: c.air ? { down: +(c.air[0] / 1000).toFixed(1), up: +(c.air[1] / 1000).toFixed(1) } : null,
        ba: c.ba ? Object.fromEntries(['down', 'up'].map((k) => [k, c.ba[k][0] ? { n: c.ba[k][0], acked: c.ba[k][1], holes: c.ba[k][2], loss: +(c.ba[k][2] / Math.max(1, c.ba[k][1] + c.ba[k][2]) * 100).toFixed(1) } : null])) : null,
        mld: caps.mld || null,
        tcp: c.tcpSegs ? (() => {
          const rx = c.tcpRx || [], rs = c.roams || [], T = c.timeline;
          let roam = 0, rf = 0, clean = 0;
          for (const t of rx) {
            if (rs.some((r) => r.lastOld !== null && t >= r.lastOld - 0.3 && t <= (r.firstNew || r.lastOld) + 1)) { roam++; continue; }
            let bad = false;
            if (T) { const k = Math.floor((t - ctx.firstTs - T.t0) / T.step), b = T.b[k]; if (b) { const v = c.mcsInfo && c.mcsInfo.attOk ? Math.max(b.fd || 0, b.fu || 0) : b.retry || 0; bad = v >= 25; } }
            if (bad) rf++; else clean++;
          }
          return { segments: c.tcpSegs, retrans: rx.length, pct: +(rx.length / c.tcpSegs * 100).toFixed(2), duringRoams: roam, duringWifiRetries: rf, whileWifiClean: clean };
        })() : null,
        capLoss: (() => { const f = (k) => (c.sqSeen[k] >= 200 ? +(c.sqMiss[k] / (c.sqSeen[k] + c.sqMiss[k]) * 100).toFixed(1) : null); return { down: f(1), up: f(0) }; })(),
        probeScan: (() => {
          const P = c.ev.filter((e) => e.k === 'probe'); if (!P.length) return null;
          const byCh = new Map(); for (const e of P) { const x = getOr(byCh, e.ch || 0, () => ({ ch: e.ch || 0, n: 0, first: e.t, last: e.t, ssids: new Set() })); x.n++; x.last = e.t; if (e.ssid) x.ssids.add(e.ssid); }
          const bursts = []; let cur = null;
          for (const e of P) { if (cur && e.t - cur.t1 < 1.5) { cur.t1 = e.t; cur.n++; cur.chs.add(e.ch || 0); } else { cur = { t0: e.t, t1: e.t, n: 1, chs: new Set([e.ch || 0]) }; bursts.push(cur); } }
          const gapsB = bursts.slice(1).map((b, i) => b.t0 - bursts[i].t0);
          return { total: P.length, channels: Array.from(byCh.values()).sort((a, b) => a.ch - b.ch).map((x) => ({ ch: x.ch, n: x.n, first: +(x.first - ctx.firstTs).toFixed(2), last: +(x.last - ctx.firstTs).toFixed(2), ssids: Array.from(x.ssids).slice(0, 8) })),
            bursts: bursts.length, every: gapsB.length ? +median(gapsB).toFixed(1) : null, points: P.slice(0, 3000).map((e) => [+(e.t - ctx.firstTs).toFixed(3), e.ch || 0, e.sig ?? null]),
            burstList: bursts.slice(0, 400).map((b) => ({ t: +(b.t0 - ctx.firstTs).toFixed(2), dur: Math.round((b.t1 - b.t0) * 1000), n: b.n, chs: Array.from(b.chs).sort((x, y) => x - y) })) };
        })(),
        capsDetail: (() => { const X = c.capsRaw; if (!X) return null; try { const d = decodeCaps(X.b, X.ie, X.b.length, X.hasFixed ? 0 : null); d.source = X.kind; d.frame = X.n; d.time = +(X.t - this.ctx.firstTs).toFixed(3); if (X.bssid) d.bssid = X.bssid; const apx = X.bssid ? this.aps.get(X.bssid) : null; d.summary = capsSummary(d, apx && apx.ie ? { nss: Math.max(apx.ie.he || 0, apx.ie.vht || 0, apx.ie.ht || 0), width: apx.ie.width } : null); return d; } catch (e) { return null; } })(),
        mcs: c.mcsInfo, perAp: c.perAp || [], perApRetry: c.perApRetry || [], timeline: c.timeline || null, cov: { used: [...cv.used].sort((a, b) => a - b), unmon: [...cv.unmon].sort((a, b) => a - b), hopOnly: [...cv.hopOnly], unknown: [...cv.unknown].map((b) => this.label(b)), complete: cv.complete },
        unseen: (c.unseen || []).length, gaps: (c.gaps || []).map((g) => ({ t0: +(g.t0 - ctx.firstTs).toFixed(2), t1: +(g.t1 - ctx.firstTs).toFixed(2), ap: this.label(g.b) })) });
    }
    W.clients.sort((x, y) => y.roams - x.roams || y.frames - x.frames);
    for (const ch of this.channels.values()) {
      const cus = W.aps.filter((a) => a.ch === ch.ch && a.cuMed !== null).map((a) => a.cuMed);
      const durS = Math.max(1, this.ctx.lastTs - this.ctx.firstTs), pctAir = (us) => (us ? +(us / 1e4 / durS).toFixed(1) : 0);
      W.channels.push({ rts: ch.rts || 0, rtsAns: ch.rtsAns || 0, ctsSelf: ch.ctsSelf || 0, ctsSelfAp: ch.ctsSelfAp || 0, mgmtAirPct: pctAir(ch.mgmtAir), bAirPct: pctAir(ch.bAir), beaconAirPct: pctAir(ch.beaconAir), bFrames: ch.bFrames || 0, dataAirPct: ch.air ? +(ch.air / 1e4 / Math.max(1, (this.ctx.lastTs - this.ctx.firstTs))).toFixed(1) : null, ch: ch.ch, band: bandOf(ch.freq), frames: ch.frames, retryPct: ch.frames ? +(ch.retries / ch.frames * 100).toFixed(1) : 0, mgmtPct: ch.frames ? +(ch.mgmt / ch.frames * 100).toFixed(1) : 0,
        dataPct: ch.frames ? +(ch.data / ch.frames * 100).toFixed(1) : 0, beacons: ch.beacons, probes: ch.probes, deauth: ch.deauth, bssids: ch.bssids.size, cuMed: cus.length ? Math.max(...cus) : null, mb: +(ch.bytes / 1e6).toFixed(2) });
    }
    W.channels.sort((a, b) => a.ch - b.ch);
    W.roams = [].concat(...Array.from(this.clients.values()).map((c) => c.roams || [])).sort((a, b) => a.t - b.t).map((R) => ({
      id: R.id, client: R.client, t: +(R.t - ctx.firstTs).toFixed(3), from: { bssid: R.from, label: this.label(R.from), ch: (this.aps.get(R.from) || {}).ch, level: R.servingAtRoam !== null ? Math.round(R.servingAtRoam) : null },
      to: { bssid: R.to, label: this.label(R.to), ch: (this.aps.get(R.to) || {}).ch, level: R.targetAtRoam !== null ? Math.round(R.targetAtRoam) : null },
      attemptTo: R.attemptTo !== R.to ? this.label(R.attemptTo) : null, verdict: R.verdict, flags: R.flags, tone: R.tone, note: R.note, outage: R.outage !== null ? Math.round(R.outage * 1000) : null,
      phases: R.phases, lateBy: Math.round(R.lateBy * 1000), retryPct: Math.round(R.retryPct), probes: R.probes, trigger: R.trigger, type: R.type, prev: R.prev !== null ? +R.prev.toFixed(1) : null,
      chart: R.chart, bins: R.bins, link: R.link, frames: R.frames, n: R.attempt.req ? R.attempt.req.n : R.attempt.resp.n, partial: R.partial, uncertain: R.uncertain, heardPct: R.heardPct, viaFrom: R.viaFrom ? this.label(R.viaFrom) : null }));
    // roams that happened out of sight of the capture
    for (const c of this.clients.values()) for (const u of (c.unseen || [])) {
      const chT = this.chOf(u.to), chF = this.chOf(u.from);
      const why = !chT ? 'the target AP was never heard, so it is on a channel no adapter covered' : !this.monitored.has(chT) ? `channel ${chT} was not monitored` : !this.steady.has(chT) ? `channel ${chT} was only covered by a hopping adapter` : 'the management frames were not captured (missed by the adapter)';
      W.roams.push({ id: 'U' + (++roamId), client: c.mac, t: +(((u.kind.startsWith('current') ? u.t0 + 0.001 : u.t1)) - ctx.firstTs).toFixed(3), unseen: true,
        from: { bssid: u.from, label: this.label(u.from), ch: chF || null, level: null }, to: { bssid: u.to, label: this.label(u.to), ch: chT || null, level: null },
        attemptTo: null, verdict: 'Not captured', flags: [], tone: 'info', note: `The client moved from ${this.label(u.from)} to ${this.label(u.to)} between t=${(u.t0 - ctx.firstTs).toFixed(2)} s and t=${(u.t1 - ctx.firstTs).toFixed(2)} s, but the (re)association was not in the capture: ${why}. Evidence: ${u.kind}.`,
        outage: null, phases: [], lateBy: 0, retryPct: 0, probes: 0, trigger: '-', type: '-', prev: null, chart: { serving: [], target: [], client: [] }, bins: [], link: { before: null, after: null }, frames: [], n: null, gapMs: Math.round((u.t1 - u.t0) * 1000) });
    }
    W.roams.sort((a, b) => a.t - b.t);
    // capture plan: channels that the roaming clients used, or that APs of their SSIDs use
    const needed = new Set(), ssids = new Set();
    for (const c of this.clients.values()) { if (!(c.roams || []).length && !(c.unseen || []).length) continue; (c.cov ? [...c.cov.used, ...c.cov.unmon] : []).forEach((x) => needed.add(x)); if (c.ssid) ssids.add(c.ssid); }
    for (const a of this.aps.values()) if (ssids.has(a.ssid) && a.ch) needed.add(a.ch);
    for (const [, k] of this.known) needed.add(k.ch);
    if (this.wpa) { const D = this.dec; W.decrypt = { keys: this.wpa.length, handshakes: D.handshakes, frames: D.frames, noKey: D.noKey, badFrames: D.badFrames, gtks: D.gtks, macDup: D.macDup, ok: Array.from(D.okSsid), wrong: Array.from(D.badSsid).filter((x) => !D.okSsid.has(x)), badMic: D.badMic, unsupported: D.akmOnly, tkip: D.tkip }; }
    // per AP over time: QBSS utilisation and stations, airtime measured on its channel, its clients' data, beacon level
    {
      const ft = this.ctx.firstTs, span = Math.max(1, this.ctx.lastTs - ft), nb = Math.min(120, Math.max(10, Math.ceil(span))), step = span / nb;
      const chByNum = new Map(); for (const ch of this.channels.values()) chByNum.set(ch.ch, ch);
      for (const wa of W.aps) {
        const a = this.aps.get(wa.bssid); if (!a) continue;
        const bi = this.bidx.get(wa.bssid);
        if (!a.cu.length && bi === undefined && a.bt.length < 20) continue;
        const B = Array.from({ length: nb }, () => ({ cu: [], st: [], lv: [], n: 0, r: 0, f: 0, dn: 0, un: 0, m: [], cl: new Set() }));
        const at = (t) => Math.min(nb - 1, Math.max(0, Math.floor((t - ft) / step)));
        for (let i = 0; i < a.cut.length; i++) { const b = B[at(a.cut[i])]; if (b.cu.length < 200) { b.cu.push(a.cu[i]); if (a.cus[i] !== null && a.cus[i] !== undefined) b.st.push(a.cus[i]); } }
        for (let i = 0; i < a.bt.length; i++) { const b = B[at(a.bt[i])]; if (b.lv.length < 200) b.lv.push(a.bv[i]); }
        if (bi !== undefined) for (const c of this.clients.values()) {
          if (!c.db || !c.db.length) continue;
          for (let i = 0; i < c.dt.length; i++) {
            if (c.db[i] !== bi) continue;
            const b = B[at(c.dt[i])]; b.n++; b.r += c.drt[i]; b.f += c.df[i] || 0; if (c.dd[i]) b.dn++; else b.un++; if (c.dm[i] >= 0 && b.m.length < 300) b.m.push(c.dm[i]); if (b.cl.size < 500) b.cl.add(c.mac);
          }
        }
        const chs = chByNum.get(a.ch), as = chs && chs.as;
        const attOk = wa.mcs && wa.mcs.attOk;
        wa.timeline = { t0: 0, step: +step.toFixed(3), attOk: !!attOk, b: B.map((b, k) => {
          let air = null;
          if (as) { const s0 = k * step, s1 = s0 + step; let us = 0; for (let sec = Math.floor(s0); sec < Math.ceil(s1) && sec < as.length; sec++) { const ov = Math.min(s1, sec + 1) - Math.max(s0, sec); if (ov > 0) us += as[sec] * ov; } const h = this.heard(a.ch, ft + s0, ft + s1); air = h > 0.05 ? Math.min(100, +(us / 1e6 / (step * h) * 100).toFixed(1)) : null; }
          return { cu: b.cu.length ? Math.round(median(b.cu)) : null, sta: b.st.length ? Math.round(median(b.st)) : null, lvl: b.lv.length ? Math.round(median(b.lv)) : null, air,
            n: b.n, retry: b.n ? +(b.r / b.n * 100).toFixed(1) : null, fail: b.n && attOk ? +(b.f / b.n * 100).toFixed(1) : null, dn: b.dn, un: b.un, mcs: b.m.length ? median(b.m) : null, clients: b.cl.size };
        }) };
      }
    }
    // per channel over time: airtime measured from the captured frames, highest QBSS utilisation reported by its APs
    {
      const ft = this.ctx.firstTs, span = Math.max(1, this.ctx.lastTs - ft), nb = Math.min(120, Math.max(10, Math.ceil(span))), step = span / nb;
      for (const wc of W.channels) {
        const chs = Array.from(this.channels.values()).find((x) => x.ch === wc.ch); if (!chs) continue;
        const aps = W.aps.filter((x) => x.ch === wc.ch && x.timeline);
        wc.timeline = { t0: 0, step: +step.toFixed(3), b: Array.from({ length: nb }, (_, k) => {
          const s0 = k * step, s1 = s0 + step; let us = 0;
          if (chs.as) for (let sec = Math.floor(s0); sec < Math.ceil(s1) && sec < chs.as.length; sec++) { const ov = Math.min(s1, sec + 1) - Math.max(s0, sec); if (ov > 0) us += chs.as[sec] * ov; }
          const h = this.heard(wc.ch, ft + s0, ft + s1), cus = aps.map((x) => x.timeline.b[k] && x.timeline.b[k].cu).filter((v) => v !== null && v !== undefined);
          const top = aps.map((x) => ({ l: x.label, cu: x.timeline.b[k] && x.timeline.b[k].cu })).filter((x) => x.cu !== null && x.cu !== undefined).sort((p, q) => q.cu - p.cu)[0];
          return { air: h > 0.05 ? Math.min(100, +(us / 1e6 / (step * h) * 100).toFixed(1)) : null, cu: cus.length ? Math.max(...cus) : null, cuAp: top ? top.l : null, heard: Math.round(h * 100) };
        }) };
      }
    }
    W.coverage = { monitored: [...this.monitored].sort((a, b) => a - b), steady: [...this.steady].sort((a, b) => a - b), hopping: this.hopping, needed: [...needed].sort((a, b) => a - b),
      missing: [...needed].filter((x) => !this.steady.has(x)).sort((a, b) => a - b),
      unknownAps: uniq([].concat(...Array.from(this.clients.values()).filter((c) => (c.roams || []).length || (c.unseen || []).length).map((c) => (c.cov ? [...c.cov.unknown] : []).map((b) => this.label(b))))), knownFrom: Array.from(this.known).map(([b, k]) => ({ ap: this.label(b), ch: k.ch, src: k.src })) };
    { const k = Math.max(1, Math.ceil(this.perSec.length / 20000)); if (k === 1) W.series = this.perSec; else { W.series = []; for (let a = 0; a < this.perSec.length; a += k) { let t = 0; for (let b = a; b < Math.min(this.perSec.length, a + k); b++) t += this.perSec[b]; W.series.push(Math.round(t / k)); } } W.seriesStep = k; }
    W.dupes = this.dupes;
    W.frames = this.frames;
    this.W = W;
    ctx.stats.wifi = { frames: this.frames, aps: W.aps.length, clients: W.clients.length, roams: W.roams.length, failures: W.failures.length, deauths: this.deauths.length };
    this.findings(W);
  }

  findings(W) {
    const ctx = this.ctx, lab = (b) => this.label(b);
    const cname = (m) => m + (ctx.hostnames.get(m) ? ' (' + ctx.hostnames.get(m) + ')' : '');
    const T = (x) => ctx.t(x);
    // failed roams
    for (const c of this.clients.values()) {
      const m = c.mac, rs = c.roams || [], caps = c.caps || {};
      if (!rs.length && !(c.sessions || []).length) continue;
      const failed = rs.filter((r) => r.failed);
      if (failed.length) {
        const r = failed[0];
        const fk = r.failKind, unc = !!(r.attempt && r.attempt.unconfirmed);
        ctx.add({
          sev: unc ? 'MEDIUM' : 'HIGH', area: 'roam', domain: fk === 'wrongPsk' || fk === 'eapFail' ? 'Wi-Fi security' : 'Wi-Fi client', owner: fk === 'noM2' ? 'Endpoint / Wi-Fi team' : 'Wi-Fi team',
          title: `Failed roam${failed.length > 1 ? 's' : ''} for ${cname(m)}: ${fk === 'noM2' ? 'client never answers EAPOL M1' : fk === 'wrongPsk' ? 'key rejected after M2' : fk === 'eapFail' ? '802.1X fails on the new AP' : 'key handshake does not complete'} (${failed.length} of ${rs.length} roams, worst outage ${fmtS(Math.max(...failed.map((x) => x.outage || 0)))})`,
          summary: `${r.note}${unc ? ' Unconfirmed: the new AP channel was only covered by a scanning adapter and no deauthentication with a key-handshake reason was seen, so the missing messages may simply not have been captured.' : ''}`,
          affected: [m, r.from, r.attemptTo],
          evidence: failed.slice(0, 5).map((x) => `${T(x.t)}: ${lab(x.from)} -> ${lab(x.attemptTo)}, reassociation frame ${x.attempt.req ? x.attempt.req.n : x.attempt.resp.n}, M1 x${x.attempt.m[1]}, M2 x${x.attempt.m[2]}${x.failEnd ? ', ' + x.failEnd.k + ' reason ' + x.failEnd.reason + ' (' + (DEAUTH_REASON[x.failEnd.reason] || '?') + ') in frame ' + x.failEnd.n : ''}, outage ${x.outage !== null ? Math.round(x.outage * 1000) + ' ms' : 'not recovered'}`),
          cause: fk === 'noM2' ? 'The client associated to the new AP but ignored the first message of the 4-way handshake. Typical causes: the client driver is still busy with the old AP or scanning, it is in power save and missed M1, it holds a stale PMK/PTK state, or a firmware bug in its roaming code. The AP gives up after its retries and deauthenticates with reason 15, forcing a full reconnect.' :
            fk === 'wrongPsk' ? 'The client answered M1 but the AP did not continue with M3: the MIC in M2 did not verify, which means the client derived a different key (wrong passphrase, or a PSK mismatch for this BSSID such as per-device PSK / iPSK).' :
              fk === 'eapFail' ? 'The RADIUS server rejected the client on the new AP.' : 'The key handshake started but never completed.',
          fix: fk === 'noM2' ? ['Update the client Wi-Fi driver and firmware.', 'Enable 802.11r (FT) or OKC where the client supports it so roams skip the 4-way handshake dependency.', 'Check the EAPOL key timeout and retry settings on the controller (raising them gives slow clients more time).', 'Check client power-save behaviour during roaming.'] :
            ['Verify the passphrase / per-device key for this client on every AP group.', 'Check controller logs for MIC failures for this MAC.'],
          verify: ['show wireless client mac-address ' + m + ' detail   (Cisco 9800)', 'Capture another roam of the same client and check that M2 follows M1 within a few milliseconds.'],
          filter: `wlan.addr==${m} && (eapol || wlan.fc.type_subtype in {0x02 0x03 0x0c})`, times: failed.map((x) => x.t), rank: 200 + failed.length,
        });
      }
      const ok = rs.filter((r) => !r.failed && r.outage !== null && !r.uncertain);
      const slow = ok.filter((r) => r.outage > 0.15);
      if (slow.length) {
        const full = slow.filter((r) => r.sess.eap.length);
        const med = median(ok.map((r) => r.outage));
        const ssid = c.ssid;
        const ftSsid = W.aps.some((a) => a.ssid === ssid && a.r);
        ctx.add({
          sev: Math.max(...slow.map((r) => r.outage)) > 1 || full.length >= 2 ? 'MEDIUM' : 'LOW', area: 'roam', domain: 'Wi-Fi roaming', owner: 'Wi-Fi team',
          title: `Slow roams for ${cname(m)}: ${slow.length} of ${ok.length} over 150 ms${full.length ? ', full 802.1X on every roam' : ''} (median ${fmtMs(med)}, worst ${fmtMs(Math.max(...slow.map((r) => r.outage)))})`,
          summary: full.length ? `The client runs a complete EAP authentication against RADIUS each time it roams, which costs ${fmtMs(median(full.map((r) => r.outage)))} per roam.` : 'Roams take longer than voice and real-time traffic tolerate (about 150 ms).',
          affected: [m],
          evidence: slow.slice(0, 6).map((r) => `${T(r.t)}: ${lab(r.from)} -> ${lab(r.to)} ${Math.round(r.outage * 1000)} ms (${r.phases.filter((p) => p.ms).map((p) => p.name + ' ' + p.ms).join(', ')}), type ${r.type}`)
            .concat([`Client capabilities: 11k ${caps.k ? 'yes' : 'no'}, 11v ${caps.v ? 'yes' : 'no'}, 11r ${caps.r ? 'yes' : 'no'}, AKM ${AKM[caps.akm] || caps.akm || '-'}; SSID ${ssid || '?'} advertises 11r: ${ftSsid ? 'yes' : 'no'}`]),
          cause: full.length ? 'Without 802.11r or PMK caching (OKC / sticky key caching), WPA2/WPA3-Enterprise clients must repeat the whole 802.1X exchange with RADIUS on every AP. Each round trip to the RADIUS server adds to the outage.' : 'Time is spent scanning, in the key handshake, or waiting for data to resume; the phase breakdown shows which.',
          fix: full.length ? ['Enable 802.11r (FT, adaptive or mixed mode) on the SSID if the clients support it.', 'Otherwise enable OKC / PMK caching on the controller.', 'Make sure RADIUS servers are close and fast.'] : ['Look at the longest phase: scanning (tune roaming thresholds, enable 11k neighbor lists), keys (enable FT), data (client-side delay).'],
          verify: ['show wlan name <ssid> | include FT|802.11r|PMK   (Cisco 9800)'], filter: `wlan.addr==${m} && (eap || eapol || wlan.fc.type_subtype==0x02)`,
          times: slow.map((r) => r.t), rank: med * 100,
        });
      }
      const late = rs.filter((r) => r.lateBy >= 1);
      if (late.length) {
        ctx.add({
          sev: 'MEDIUM', area: 'roam', domain: 'Wi-Fi client', owner: 'Endpoint / Wi-Fi team',
          title: `${cname(m)} roams late: stays up to ${fmtS(Math.max(...late.map((r) => r.lateBy)))} on a weaker AP (${plural(late.length, 'roam')})`,
          summary: 'A clearly stronger AP was available but the client kept its old connection, with falling data rates and rising retries until it finally moved.',
          affected: [m], evidence: late.map((r) => `${T(r.t)}: ${lab(r.from)} at ${Math.round(r.servingAtRoam)} dBm while ${lab(r.attemptTo)} was ${Math.round(r.targetAtRoam)} dBm for ${Math.round(r.lateBy * 1000)} ms; retries ${Math.round(r.retryPct)}% around the roam`)
            .concat(['Levels are measured at the capture adapter; they represent the client only when the capture rig moves with it.']),
          cause: 'Roaming decisions belong to the client. A high roaming threshold (or a "roaming aggressiveness: lowest" setting), missing 802.11k neighbor reports, or a driver that only scans when the link is almost lost makes the client sticky.',
          fix: ['Raise the client roaming aggressiveness or lower its roam trigger threshold (for example -70 dBm).', 'Enable 802.11k neighbor reports and 802.11v BTM on the SSID so the infrastructure can suggest better APs.', 'Check that transmit power on adjacent APs is balanced (no coverage holes, no very hot APs).'],
          verify: ['Repeat the walk and compare the roam point with the crossover of the two AP levels.'], filter: `wlan.addr==${m}`, times: late.map((r) => r.t), rank: Math.max(...late.map((r) => r.lateBy)),
        });
      }
      const pp = rs.filter((r) => r.pingpong);
      if (pp.length) {
        const pair = uniq(pp.map((r) => [lab(r.from), lab(r.to)].sort().join(' <-> ')));
        ctx.add({
          sev: 'MEDIUM', area: 'roam', domain: 'Wi-Fi roaming', owner: 'Wi-Fi team',
          title: `${cname(m)} ping-pongs between ${pair.join(', ')} (${plural(pp.length, 'return')} within 10 s)`,
          summary: 'The client keeps moving back and forth between two APs of nearly equal strength; every hop costs an outage.',
          affected: [m], evidence: pp.map((r) => `${T(r.t)}: back to ${lab(r.to)} ${fmtS(r.prev || 0)} after leaving it (outage ${r.outage !== null ? Math.round(r.outage * 1000) + ' ms' : '-'})`),
          cause: 'Overlapping cells with almost the same level at this spot and a client roaming algorithm without enough hysteresis.',
          fix: ['Adjust AP power or placement so one AP clearly dominates in this area.', 'Increase the client roaming hysteresis (roam delta) if configurable.', 'Use 11v BTM to steer the client consistently.'],
          verify: [], filter: `wlan.addr==${m} && wlan.fc.type_subtype==0x02`, times: pp.map((r) => r.t), rank: pp.length,
        });
      }
      // sticky client: long session, low MCS, high retries, no roam
      for (const s of (c.sessions || []).filter((x) => x.ok)) {
        const end = s.end || c.last;
        if (end - s.resp.t < 20 || rs.some((r) => r.prevSess === s)) continue;
        const [i0, i1] = this.dataIdx(c, s.resp.t, end);
        const mc = [], lv = []; let rt = 0, k = 0;
        for (let i = i0; i < i1; i++) { if (this.blist[c.db[i]] !== s.b) continue; k++; rt += c.drt[i]; if (c.dd[i] && c.dm[i] >= 0) mc.push(c.dm[i]); if (!c.dd[i] && c.dr[i]) lv.push(c.dr[i]); }
        if (k < 200) continue;
        const retry = rt / k, mcs = median(mc);
        if (retry < 0.2 || mcs === null || mcs > 2) continue;
        const ssid = (this.aps.get(s.b) || {}).ssid;
        const better = W.aps.filter((a) => a.ssid === ssid && a.bssid !== s.b && a.rssiMed !== null).sort((a, b) => b.rssiMed - a.rssiMed)[0];
        const serv = W.aps.find((a) => a.bssid === s.b);
        ctx.add({
          sev: 'MEDIUM', area: 'roam', domain: 'Wi-Fi client', owner: 'Endpoint / Wi-Fi team',
          title: `Sticky client ${cname(m)}: ${fmtS(end - s.resp.t)} on ${lab(s.b)} at MCS ${mcs} with ${Math.round(retry * 100)}% retries, never roams`,
          summary: 'The client holds on to a poor connection; the AP has to use the lowest data rates and retransmit a third of the frames, which also burns airtime for everyone on the channel.',
          affected: [m, s.b], evidence: [`${k} data frames on ${lab(s.b)} from ${T(s.resp.t)}, downlink MCS median ${mcs}, retries ${Math.round(retry * 100)}%, client level at the adapter ${lv.length ? Math.round(median(lv)) + ' dBm' : '-'}`,
            better && serv && serv.rssiMed !== null ? `${better.label} (same SSID) was heard ${Math.round(better.rssiMed - serv.rssiMed)} dB stronger than ${serv.label} at the capture adapter on median` : 'No other AP of the SSID was measured.',
            `Client capabilities: 11k ${(caps.k ? 'yes' : 'no')}, 11v ${(caps.v ? 'yes' : 'no')}, 11r ${(caps.r ? 'yes' : 'no')}, PHY ${caps.he ? 'ax' : caps.vht ? 'ac' : caps.ht ? 'n' : 'legacy'}`],
          cause: 'Legacy or conservatively configured clients roam only when the link breaks. Without 11k/11v support the infrastructure cannot help them.',
          fix: ['Tune the client roaming threshold, or update its driver.', 'Consider a minimum RSSI / optimized roaming policy on the controller to disconnect clients below a level (test first).', 'Check AP coverage at the client position.'],
          verify: [], filter: `wlan.addr==${m}`, times: [s.resp.t], rank: retry * 100,
        });
      }
    }
    // aggregated frames lost: holes in Block Ack bitmaps
    for (const c of this.clients.values()) {
      if (!c.ba) continue;
      for (const dir of ['down', 'up']) {
        const [n, acked, holes] = c.ba[dir]; if (n < 30) continue;
        const loss = holes / Math.max(1, acked + holes) * 100; if (loss < 10) continue;
        const nm = cname(c.mac);
        ctx.add({ sev: loss >= 25 ? 'HIGH' : 'MEDIUM', area: 'air', domain: 'Wi-Fi RF', owner: 'Wi-Fi team', title: `${nm}: ${loss.toFixed(1)}% of aggregated ${dir === 'down' ? 'downlink' : 'uplink'} frames not received (Block Ack holes)`,
          summary: `With frame aggregation (A-MPDU) the receiver acknowledges many frames at once in a Block Ack bitmap. Gaps in the bitmap are frames the ${dir === 'down' ? 'client' : 'AP'} did not receive; the retry flag alone undercounts this loss.`,
          affected: [c.mac], evidence: [`${n} Block Acks from the ${dir === 'down' ? 'client' : 'AP'}: ${acked.toLocaleString()} frames acknowledged, ${holes.toLocaleString()} missing inside the acknowledged window`],
          cause: 'Interference or collisions during long aggregates, a weak link, or a receiver problem on that side.', fix: ['Check interference and channel utilisation on the serving channel.', 'Compare with the retries per MCS for this client.'], verify: ['Capture again and compare the Block Ack loss.'],
          filter: `wlan.fc.type_subtype==0x19 && wlan.addr==${c.mac}`, times: [], rank: holes });
      }
    }
    // airtime: clients that take a large share of the channel, especially at low rates
    {
      const dur = Math.max(1, this.ctx.lastTs - this.ctx.firstTs);
      for (const c of this.clients.values()) {
        if (!c.air) continue;
        const ms = (c.air[0] + c.air[1]) / 1000, share = ms / 1000 / dur * 100;
        const rates = c.drate.filter((x) => x > 0), mr = rates.length ? median(rates) : null;
        const slow = mr !== null && mr < 30;
        if (slow ? share < 10 : share < 30) continue;
        ctx.add({ sev: slow ? 'MEDIUM' : 'LOW', area: 'air', domain: 'Wi-Fi RF', owner: 'Wi-Fi team', title: `${cname(c.mac)} uses about ${share.toFixed(0)}% of the airtime${slow ? ` at a median rate of only ${mr.toFixed(0)} Mb/s` : ''}`,
          summary: slow ? 'A client sending at low rates occupies the channel far longer per byte, leaving less airtime for every other station on the channel.' : 'One client accounts for a large share of the channel time.',
          affected: [c.mac], evidence: [`Estimated data airtime: ${ms.toFixed(0)} ms downlink + uplink over ${dur.toFixed(0)} s (${(c.air[0] / 1000).toFixed(0)} ms down, ${(c.air[1] / 1000).toFixed(0)} ms up)`, `Median data rate ${mr !== null ? mr.toFixed(1) + ' Mb/s' : '-'}`, 'Estimate: preamble plus frame length divided by the rate, without contention, ACK or Block Ack time.'],
          cause: slow ? 'Weak signal, an old client, or a high minimum data rate missing.' : 'Heavy traffic from this client.', fix: slow ? ['Improve coverage where the client operates, or move it to a better AP.', 'Consider raising the minimum data rate (test first).'] : ['Check whether the traffic is expected.'], verify: [],
          filter: `wlan.addr==${c.mac} && wlan.fc.type==2`, times: [], rank: ms });
      }
    }
    // high MCS failing downlink only (the client cannot demodulate: client antennas, MIMO placement, cable loss, SWR) or both ways
    const hiBoth = new Set();
    const hiStat = (c) => { const M = c.mcsInfo; if (!M) return null; const K = rk(M);
      const part = (L, f) => { const x = (L || []).filter(f), n = x.reduce((a, b) => a + b.n, 0), r = x.reduce((a, b) => a + b[K], 0); return { n, p: n ? r / n * 100 : null }; };
      return { dH: part(M.down, (b) => b.nss > 0 && b.mcs >= 6), uH: part(M.up, (b) => b.nss > 0 && b.mcs >= 6) }; };
    const apHi = new Map();   // AP -> [eligible clients, clients failing downlink high MCS]
    for (const c of this.clients.values()) {
      const st = hiStat(c), ap = c.perAp && c.perAp[0] ? c.perAp[0].bssid : null;
      if (!st || !ap || st.dH.n < 60) continue;
      const a = apHi.get(ap) || [0, 0]; a[0]++; if (st.dH.p >= 25) a[1]++; apHi.set(ap, a);
    }
    for (const c of this.clients.values()) {
      const M = c.mcsInfo; if (!M) continue; const K = rk(M);
      const part = (L, f) => { const x = (L || []).filter(f), n = x.reduce((a, b) => a + b.n, 0), r = x.reduce((a, b) => a + b[K], 0); return { n, p: n ? r / n * 100 : null }; };
      const dH = part(M.down, (b) => b.nss > 0 && b.mcs >= 6), uH = part(M.up, (b) => b.nss > 0 && b.mcs >= 6), dL = part(M.down, (b) => b.nss === 0 || b.mcs <= 3), uL = part(M.up, (b) => b.nss === 0 || b.mcs <= 3);
      if (dH.n < 60 || uH.n < 60) continue;
      const nm = cname(c.mac), ap = c.perAp && c.perAp[0] ? c.perAp[0] : null;
      const loOk = (x) => x.p === null || x.n < 20 || x.p < 12;
      const wd = K === 'f' ? 'failed attempts' : 'retried';
      const ev = [`Downlink at MCS 6 and above: ${dH.p.toFixed(1)}% ${wd} of ${dH.n.toLocaleString()} frames; at MCS 0-3: ${dL.p !== null ? dL.p.toFixed(1) + '% of ' + dL.n.toLocaleString() : 'no frames'}`, `Uplink at MCS 6 and above: ${uH.p.toFixed(1)}% ${wd} of ${uH.n.toLocaleString()} frames; at MCS 0-3: ${uL.p !== null ? uL.p.toFixed(1) + '% of ' + uL.n.toLocaleString() : 'no frames'}`].concat(ap ? [`Mostly on ${ap.ap}`] : []).concat(K === 'f' ? ['Counted per attempt: an attempt failed when the same frame was sent again, at the rate of that attempt'] : []);
      const peers = ap && apHi.get(ap.bssid), apWide = !!(peers && peers[0] >= 3 && peers[1] - 1 >= 2 && peers[1] / peers[0] >= 0.5);
      if (peers && peers[0] > 1) ev.push(`Clients on this AP with the same downlink pattern: ${peers[1]} of ${peers[0]}`);
      if (dH.p >= 25 && uH.p < 12 && dH.p - uH.p >= 15 && loOk(dL) && hiBoth.add(c.mac)) ctx.add({ sev: 'MEDIUM', area: 'air', domain: 'Wi-Fi RF', owner: 'Wi-Fi team', title: `${nm}: high MCS fails in the downlink (${dH.p.toFixed(0)}% ${K === 'f' ? 'failed' : 'retried'}) while the uplink works (${uH.p.toFixed(0)}%)`,
        summary: apWide
          ? 'The client receives low MCS frames fine but cannot demodulate many high MCS frames from the AP, while its own high MCS frames reach the AP. Several clients on the same AP show the same pattern, so the AP transmit side (antennas, cabling, feed) is also a suspect.'
          : 'The client receives low MCS frames fine but cannot demodulate many high MCS frames from the AP, while its own high MCS frames reach the AP. The client is the receiver in the downlink, so its receive chain is the first suspect: the AP usually has more antennas and better receive sensitivity, which is why the uplink still works.',
        affected: [c.mac].concat(ap ? [ap.bssid] : []), evidence: ev, cause: 'A missing, loose or wrong antenna on the client, MIMO antennas mounted too far apart, shadowed or badly oriented so the chains see very different SNR, cable or connector loss, a poor SWR on the client antenna feed, or interference near the client only.' + (apWide ? ' With several clients affected on one AP, also check the AP antennas and cabling.' : ''),
        fix: ['Check the client antennas: all ports connected, correct model and band, connectors tight, pigtails and cables undamaged.', 'Check MIMO antenna placement on the client (spacing, orientation, metal nearby) and compare signal per chain if the client shows it.', 'Measure the client antenna feed (SWR/return loss) if external antennas are used.', 'Compare with other clients on the same AP: if many show the same pattern, check the AP antennas and cabling.'], verify: ['Capture again after the fix and compare the downlink retries at MCS 6 and above.'], filter: `wlan.addr==${c.mac} && wlan.fc.type==2 && wlan.fc.retry==1`, times: [], rank: dH.n });
      else if (dH.p >= 25 && uH.p >= 25 && loOk(dL) && loOk(uL) && hiBoth.add(c.mac)) ctx.add({ sev: 'MEDIUM', area: 'air', domain: 'Wi-Fi RF', owner: 'Wi-Fi team', title: `${nm}: high MCS fails in both directions (down ${dH.p.toFixed(0)}%, up ${uH.p.toFixed(0)}% ${K === 'f' ? 'failed' : 'retried'}) while low MCS works`,
        summary: 'Both sides lose high MCS frames but not low MCS frames. The link margin is too small for the rates in use: the client antenna chain is badly degraded (very poor SWR, a missing antenna, heavy cable loss) so even the AP cannot decode its high MCS frames, or the link is near its range limit.',
        affected: [c.mac].concat(ap ? [ap.bssid] : []), evidence: ev, cause: 'Very poor SWR or heavy cable loss on the client antenna feed, missing or damaged client antennas, or the client near the edge of coverage; aggressive rate control makes it worse.' + (apWide ? ' Several clients on this AP fail high MCS downlink too, so check the AP antennas and cabling as well.' : ''),
        fix: ['Inspect and measure the client antenna feed (antennas, SWR/return loss, connectors, cable).', 'Check coverage at the client position.', 'Compare with other clients on the same AP to rule out the AP side.', 'Limit the highest MCS if they never succeed.'], verify: ['Capture again and compare retries at MCS 6 and above in both directions.'], filter: `wlan.addr==${c.mac} && wlan.fc.type==2`, times: [], rank: dH.n + uH.n });
    }
    // heavy retries per client, classified by where in the MCS ladder they happen
    {
      const hits = [];
      for (const c of this.clients.values()) {
        const M = c.mcsInfo;
        if (!M) continue;
        for (const dir of ['down', 'up']) {
          const L = M[dir], tot = M[dir + 'Frames'], rr = M[dir + 'Retried'];
          if (!L || tot < 300) continue;
          const R = rr / tot * 100;
          if (R < 20) continue;
          const lo = L.filter((b) => b.nss === 0 || b.mcs <= 3), hi = L.filter((b) => b.nss > 0 && b.mcs >= 6), K = rk(M);
          const sumN = (x) => x.reduce((a, b) => a + b.n, 0), sumR = (x) => x.reduce((a, b) => a + b[K], 0), sumF = (x) => x.reduce((a, b) => a + b.r, 0);
          const loN = sumN(lo), hiN = sumN(hi), loR = loN ? sumR(lo) / loN * 100 : null, hiR = hiN ? sumR(hi) / hiN * 100 : null;
          const loFlag = loN ? sumF(lo) / loN * 100 : null, fallback = K === 'f' && loFlag !== null && loN >= 50 && loFlag >= 40 && loR < 12;
          const mcsAll = []; for (const b of L) if (b.nss > 0) for (let j = 0; j < Math.min(b.n, 300); j++) mcsAll.push(b.mcs);
          const mMed = median(mcsAll);
          const lvl = [];
          for (let i = 0; i < c.dt.length; i += Math.max(1, Math.floor(c.dt.length / 4000))) if (!!c.dd[i] === (dir === 'down') && c.dr[i]) lvl.push(c.dr[i]);
          // level of the transmitter at the adapter: downlink frames carry the AP level, uplink frames the client level
          const lv = lvl.length ? Math.round(median(lvl)) : null;
          let pattern;
          if (loN >= 50 && loR >= 20) pattern = 'flat';
          else if (hiN >= 50 && hiR >= 25 && (loR === null || loR < 12)) pattern = 'high';
          else if (mMed !== null && mMed <= 2) pattern = 'weak';
          else pattern = 'mixed';
          hits.push({ c, dir, R: +R.toFixed(1), tot, rr, loR, hiR, loN, hiN, mMed, lv, pattern, L, K, loFlag, fallback });
        }
      }
      hits.sort((a, b) => b.rr - a.rr);
      const TXT = {
        flat: 'Retries stay high even at the most robust rates (MCS 0-3 and legacy), so a lower rate does not help: this points at interference, collisions with hidden stations, or a receiver problem, not at distance alone.',
        high: 'Retries come almost only from the high MCS values while low MCS frames get through: rate adaptation keeps trying rates the link cannot carry, or the signal-to-noise ratio is marginal for them.',
        weak: 'Most frames already use the lowest MCS values and many still fail: the link is too weak (distance, obstruction, or the client stays on a far AP).',
        mixed: 'Retries are spread across the MCS values in use.',
      };
      const shown = hits.slice(0, 12);
      for (const h of shown) {
        if (h.pattern === 'high' && hiBoth.has(h.c.mac)) continue;
        const nm = cname(h.c.mac), dl = h.dir === 'down' ? 'downlink (AP to client)' : 'uplink (client to AP)';
        const worst = h.L.filter((b) => b.r > 0).sort((a, b) => b.r - a.r).slice(0, 6);
        const rn = (b) => (b.nss === 0 ? `${b.mcs} Mb/s` : b.phy === 'ht' ? `HT MCS ${(b.nss - 1) * 8 + b.mcs}` : `${b.nss}SS MCS ${b.mcs}`);
        const ap = h.c.perAp && h.c.perAp[0] ? h.c.perAp[0] : null;
        ctx.add({
          sev: h.R >= 40 ? 'HIGH' : 'MEDIUM', area: 'air', domain: 'Wi-Fi RF', owner: 'Wi-Fi team',
          title: `${nm}: ${h.R}% of ${h.dir === 'down' ? 'downlink' : 'uplink'} frames retried (${h.rr.toLocaleString()} of ${h.tot.toLocaleString()})${h.pattern === 'flat' ? ', also at the lowest MCS' : h.pattern === 'high' ? ', mainly at high MCS' : h.pattern === 'weak' ? ', at low MCS' : ''}`,
          summary: `Every retried frame is sent again and takes airtime from all stations on the channel. ${TXT[h.pattern]}${h.fallback ? ' The retries seen at low MCS are fallbacks: rate control resends the failed frame at a lower rate, where it gets through.' : ''}`,
          affected: [h.c.mac].concat(ap ? [ap.bssid] : []),
          evidence: [`${dl}: ${h.tot.toLocaleString()} data frames, ${h.rr.toLocaleString()} retried (${h.R}%)`,
            `${h.K === 'f' ? 'Failed attempts (counted at the rate of each attempt)' : 'Retries'} at MCS 0-3 and legacy rates: ${h.loR !== null ? h.loR.toFixed(1) + '% of ' + h.loN.toLocaleString() + ' frames' : 'no frames'}; at MCS 6 and above: ${h.hiR !== null ? h.hiR.toFixed(1) + '% of ' + h.hiN.toLocaleString() + ' frames' : 'no frames'}; median MCS ${h.mMed ?? '-'}`,
            ...(h.fallback ? [`${h.loFlag.toFixed(0)}% of the frames at MCS 0-3 carry the retry flag but only ${h.loR.toFixed(0)}% of those attempts failed: they are rate fallbacks of frames that failed at a higher MCS, not a low-MCS problem`] : []),
            `Most retried rates: ${worst.map((b) => `${rn(b)} ${b.r.toLocaleString()} of ${b.n.toLocaleString()} (${b.retry}%)`).join(', ') || '-'}`,
            `Transmitter level at the capture adapter: ${h.lv !== null ? h.lv + ' dBm' : 'not measured'}${ap ? `; mostly on ${ap.ap}` : ''}`],
          cause: h.pattern === 'flat' ? 'When even the most robust rates fail, the receiver does not get a clean frame regardless of modulation: co-channel or non-Wi-Fi interference, hidden stations transmitting at the same time, a busy channel, or a faulty antenna, cable or radio on the receiving side.'
            : h.pattern === 'high' ? 'Rate adaptation probes and holds high MCS values that fail and only slowly steps down. Common with marginal SNR, fast-changing links (moving clients, AGVs, doors) or aggressive rate control.'
            : h.pattern === 'weak' ? 'The received level is too low for reliable delivery even at the lowest rates: the client is far from the AP, behind obstacles, or sticks to a distant AP.'
            : 'A mix of marginal signal, interference and rate adaptation; the per-MCS chart shows where the retries concentrate.',
          fix: h.pattern === 'flat' ? ['Check the channel for interference with a spectrum analyser at the client position and at the AP.', 'Look for hidden stations: clients far apart on the same channel, or a second network on the channel.', 'Check antennas and cables on the receiving side (AP for uplink, client for downlink).', 'Consider another channel or narrower channel width.']
            : h.pattern === 'high' ? ['Review the data rate settings and rate adaptation on the AP or client; disable the highest MCS values if they never succeed.', 'Improve the signal margin at the client position (AP placement, antenna orientation).', 'For moving clients, check coverage overlap along the path.']
            : h.pattern === 'weak' ? ['Improve coverage where the client operates.', 'Tune client roaming so it moves to a closer AP.', 'Raise the minimum data rate to push weak clients off distant APs (test first).']
            : ['Open the client page and read the per-MCS chart to see which rates fail.', 'Check channel utilisation and interference on the serving channel.'],
          verify: ['Capture again and compare the retry rate per MCS for this client.'], filter: `wlan.addr==${h.c.mac} && wlan.fc.type==2 && wlan.fc.retry==1`,
          times: h.c.dt.length ? [h.c.dt[0]] : [], rank: h.rr,
        });
      }
      if (hits.length > shown.length) {
        ctx.add({ sev: 'LOW', area: 'air', domain: 'Wi-Fi RF', owner: 'Wi-Fi team', title: `${hits.length - shown.length} more clients with 20% or more retries`,
          summary: 'Only the clients with the most retried frames get their own finding; the retry heatmap on the Wi-Fi summary lists all of them.',
          affected: hits.slice(shown.length).map((h) => h.c.mac), evidence: hits.slice(shown.length, shown.length + 20).map((h) => `${cname(h.c.mac)}: ${h.dir} ${h.R}% of ${h.tot} frames`),
          cause: 'See the individual findings above.', fix: ['Open the Wi-Fi summary retry heatmap.'], verify: [], filter: 'wlan.fc.retry==1', times: [], rank: 0 });
      }
    }
    // MIMO / antenna / cable diagnostics from rates and retries per MCS
    for (const c of this.clients.values()) {
      const M = c.mcsInfo;
      if (!M) continue;
      const nm = cname(c.mac);
      const ev = [], why = [], kinds = new Set();
      let sev = null;
      const KF = M.attOk ? 'fail' : 'retry', kw = M.attOk ? 'failed attempts' : 'retries';
      const fmtN = (o) => Object.entries(o || {}).map(([k, v]) => `${k}SS ${v.share}% of frames (${kw} ${v[KF]}%, median MCS ${v.mcsMed})`).join(', ');
      for (const dir of ['down', 'up']) {
        const N = M[dir + 'Nss'] || {}, tot = M[dir + 'Total'];
        if (tot < 300 || M.expected < 2) continue;
        const one = N[1];
        const dl = dir === 'down' ? 'downlink (AP to client)' : 'uplink (client to AP)';
        if (one && one.share >= 80 && one.mcsMed >= 5 && M.smps !== 'static') {
          sev = 'MEDIUM'; kinds.add('fallback');
          why.push(`${one.share}% of ${dl} frames use a single spatial stream at a high MCS (median ${one.mcsMed}), although both sides support ${M.expected} streams: the signal is strong enough, so the second stream fails for another reason`);
          ev.push(`${dl}: ${fmtN(N)}`);
        }
        const multi = Object.entries(N).filter(([k]) => +k >= 2);
        const mN = multi.reduce((a, [, v]) => a + v.n, 0), mR = multi.reduce((a, [, v]) => a + v.n * v[KF] / 100, 0);
        if (one && one.n >= 50 && mN >= 50 && mR / mN * 100 - one[KF] >= 15) {
          sev = 'MEDIUM'; kinds.add('multi');
          why.push(`multi-stream ${dl} frames ${M.attOk ? 'fail' : 'are retried'} ${(mR / mN * 100).toFixed(0)}% of the time against ${one[KF]}% for single-stream frames`);
          if (!ev.some((x) => x.startsWith(dl))) ev.push(`${dl}: ${fmtN(N)}`);
        }
      }
      if (M.downFrames >= 300 && M.upFrames >= 300 && M.upRetry !== null && M.downRetry !== null && Math.abs(M.upRetry - M.downRetry) >= 15 && !hiBoth.has(c.mac)) {
        sev = sev || 'LOW'; kinds.add('asym');
        const upWorse = M.upRetry > M.downRetry;
        why.push(upWorse ? `uplink frames are retried ${M.upRetry}% against ${M.downRetry}% downlink: the AP struggles to hear the client` : `downlink frames are retried ${M.downRetry}% against ${M.upRetry}% uplink: the client struggles to hear the AP`);
        ev.push(`Retries: uplink ${M.upRetry}% of ${M.upFrames} frames, downlink ${M.downRetry}% of ${M.downFrames} frames`);
      }
      if (!sev) continue;
      ev.push(`Spatial streams: client supports ${M.capNss || '?'}, AP supports ${M.apNss || '?'}${M.smps ? `, client SM power save ${M.smps}` : ''}`);
      ctx.add({
        sev, area: 'air', domain: 'Wi-Fi RF / hardware', owner: 'Wi-Fi team / endpoint team',
        title: kinds.has('fallback') ? `${nm}: falls back to 1 spatial stream despite a strong signal, suspect an antenna chain (antenna, cable, connector)` : kinds.has('multi') ? `${nm}: multi-stream frames fail far more often than single-stream frames, suspect an antenna chain` : `${nm}: ${M.upRetry > M.downRetry ? 'uplink' : 'downlink'} retries much higher than ${M.upRetry > M.downRetry ? 'downlink' : 'uplink'} (${Math.max(M.upRetry, M.downRetry)}% vs ${Math.min(M.upRetry, M.downRetry)}%)`,
        summary: why.map((x) => x.replace(/^./, (y) => y.toUpperCase())).join('. ') + '.',
        affected: [c.mac], evidence: ev.concat(['See the per-MCS chart for this client in the Roams view.']),
        cause: 'MIMO needs every antenna chain to work. When one chain is weak (broken or loose antenna, damaged or wrong-length cable, bad connector, antenna blocked by metal, or antennas with the wrong polarisation or spacing), rate adaptation falls back to one stream even with a strong signal, and multi-stream frames fail more often. A one-sided retry problem points at the side that receives badly: high uplink retries mean the AP hears the client poorly (client transmit power, client antenna or cable, or interference at the AP); high downlink retries mean the client hears the AP poorly.',
        fix: ['Inspect the client antennas, pigtails, cables and connectors on every chain; swap antennas between chains to see if the problem follows.', 'Measure the antennas and cables (VSWR / return loss) if a VNA is available.', 'Check the AP antenna configuration (external antennas connected to the right ports, correct antenna gain set).', 'Compare with an identical client at the same spot.'],
        verify: ['Capture again after the fix and check that multi-stream MCS appear and retries fall in the per-MCS chart.'], filter: `wlan.addr==${c.mac} && wlan.fc.type==2`,
        times: c.dt.length ? [c.dt[0]] : [], rank: 50,
      });
    }
    // join failures (not roams)
    const fail = new Map();
    for (const f of W.failures) if (!f.roamFrom) getOr(fail, f.client + '|' + f.kind, () => []).push(f);
    for (const [k, list] of fail) {
      const [m, kind] = k.split('|'), f = list[0];
      const unconf = list.every((x) => x.unconfirmed);
      const msg = {
        assocReject: [`association rejected with status ${f.status} (${ASSOC_STATUS[f.status] || '?'})`, f.status === 17 || f.status === 93 ? 'The AP has reached its client limit (or load balancing / band steering rejects the client).' : f.status === 43 || f.status === 42 || f.status === 41 ? 'The client asked for a security suite the SSID does not offer: profile mismatch.' : f.status === 53 ? 'The client offered a PMKID the AP does not know (stale cache): it should fall back to full authentication.' : f.status === 31 || f.status === 30 ? 'Protected Management Frames policy mismatch or SA query in progress.' : 'The AP refused the association.', 'MEDIUM'],
        authReject: [`authentication rejected with status ${f.status} (${ASSOC_STATUS[f.status] || '?'})`, f.algo === 3 ? 'SAE (WPA3) authentication failed: wrong password or SAE group mismatch.' : 'The AP refused authentication.', 'MEDIUM'],
        eapFail: ['802.1X authentication fails (EAP-Failure)', 'The RADIUS server rejects the client: wrong or expired credentials, untrusted certificate, or a policy that denies this device.', 'HIGH'],
        wrongPsk: ['wrong passphrase pattern: M1 and M2 repeat, no M3', 'The AP cannot verify the MIC in M2, so the client uses a different key than the AP: wrong passphrase (or wrong per-device PSK).', 'HIGH'],
        noM2: ['client never answers EAPOL M1', 'The client does not respond to the 4-way handshake: driver problem, stale state or power save.', 'MEDIUM'],
        noM4: ['M4 missing', 'The client did not confirm the keys.', 'MEDIUM'], noKeys: ['key handshake never started', 'The AP never started the 4-way handshake.', 'MEDIUM'],
      }[kind] || [kind, '', 'MEDIUM'];
      ctx.add({
        sev: unconf ? 'LOW' : msg[2], area: 'wifi', domain: kind === 'assocReject' ? 'Wi-Fi infrastructure' : 'Wi-Fi security', owner: kind === 'assocReject' ? 'Wi-Fi team' : 'Wi-Fi / identity team',
        title: `${cname(m)} cannot join ${lab(f.bssid)}: ${msg[0]} (${plural(list.length, 'attempt')})${unconf ? ', unconfirmed' : ''}`,
        summary: msg[1] + (unconf ? ' Unconfirmed: this channel was only partly captured, so handshake frames may simply have been missed.' : ''), affected: [m, f.bssid],
        evidence: list.slice(0, 5).map((x) => `${T(x.t)} (frame ${x.n}) at ${lab(x.bssid)}${x.m ? `: M1 x${x.m[1]}, M2 x${x.m[2]}, M3 x${x.m[3]}` : ''}${x.end ? `, then ${x.end.k} reason ${x.end.reason} (${DEAUTH_REASON[x.end.reason] || '?'})` : ''}`),
        cause: msg[1],
        fix: kind === 'eapFail' ? ['Check the RADIUS / NPS log for this MAC at these times; the reject reason is logged there.', 'Check the client certificate trust and credentials.'] : kind === 'wrongPsk' ? ['Re-enter the passphrase on the client, or check its per-device PSK.'] : kind === 'assocReject' ? ['Check the client limit, load balancing and band steering settings on the AP or WLAN.', 'Check the client security profile against the SSID.'] : ['Check the controller client debug for this MAC.'],
        verify: ['show wireless client mac-address ' + m + ' detail'], filter: `wlan.addr==${m} && (eapol || eap || wlan.fc.type==0)`, times: list.map((x) => x.t), rank: list.length * 10,
      });
    }
    // deauth floods and reasons
    const floods = new Map();
    for (const d of this.deauths) {
      const k = d.src + '|' + Math.floor(d.t);
      getOr(floods, k, () => []).push(d);
    }
    const flagged = new Set();
    for (const [k, list] of floods) {
      if (list.length < 30) continue;
      const src = k.split('|')[0];
      if (flagged.has(src)) continue;
      flagged.add(src);
      const all = this.deauths.filter((d) => d.src === src && Math.abs(d.t - list[0].t) < 10);
      const fsig = median(all.map((d) => d.sig).filter((x) => x !== null));
      const normal = this.apLevel(src, list[0].t - 5, list[0].t - 0.5);
      const spoof = fsig !== null && normal !== null && Math.abs(fsig - normal) >= 10;
      ctx.add({
        sev: 'HIGH', area: 'wifi', domain: 'Security', owner: 'Security / Wi-Fi team',
        title: `Deauthentication flood: ${all.length} ${list[0].dis ? 'disassociation' : 'deauthentication'} frames from ${lab(src)} in ${fmtS(all[all.length - 1].t - all[0].t + 0.001)}${spoof ? ', spoofed' : ''}`,
        summary: `Clients of ${lab(src)} are kicked off repeatedly${list.some((d) => d.bcast) ? ' with broadcast deauths' : ''}.${spoof ? ` The frames arrive at ${Math.round(fsig)} dBm while the real AP is heard at ${Math.round(normal)} dBm: they come from another transmitter.` : ''}`,
        affected: [src].concat(uniq(all.map((d) => d.dst)).slice(0, 10)),
        evidence: [`First frame ${list[0].n} at ${T(list[0].t)}, reason ${list[0].reason} (${DEAUTH_REASON[list[0].reason] || '?'}), ${uniq(all.map((d) => d.dst)).length} destinations`, `Signal of the flood ${fsig !== null ? Math.round(fsig) + ' dBm' : '-'}, normal level of ${lab(src)} ${normal !== null ? Math.round(normal) + ' dBm' : 'unknown'}`],
        cause: spoof ? 'A deauthentication attack: a device forges management frames with the AP address to disconnect clients (denial of service, or to capture handshakes). Without Protected Management Frames (802.11w), clients obey these frames.' : 'Either the AP is mass-disconnecting clients (reboot, radio reset, policy) or the frames are forged.',
        fix: ['Enable Protected Management Frames (PMF/802.11w) as required or optional on the SSID; WPA3 mandates it.', 'Use the WIPS / rogue detection on the controller to locate the transmitter.', 'Check controller logs for AP radio resets at this time.'],
        verify: ['show wireless wps rogue ap summary   (Cisco 9800)', 'show wlan name <ssid> | include PMF'], filter: `wlan.fc.type_subtype==0x0c && wlan.sa==${src}`,
        times: all.filter((_, i) => i % 3 === 0).map((d) => d.t), rank: 300,
      });
    }
    // busy channels
    for (const a of W.aps) {
      if (a.cuMed === null || a.cuMed < 60) continue;
      const others = W.aps.filter((x) => x.ch === a.ch && x.bssid !== a.bssid && x.cuMed !== null);
      if (others.some((x) => x.cuMed >= 60 && x.bssid < a.bssid)) continue;
      const chs = W.channels.find((c) => c.ch === a.ch);
      // compare with what the capture decoded: a busy channel with little decodable traffic points at non-Wi-Fi energy or weak transmitters
      const raw = Array.from(this.channels.values()).find((x) => x.ch === a.ch), dur = Math.max(1, this.ctx.lastTs - this.ctx.firstTs);
      const capAir = raw && this.steady.has(a.ch) ? +(((raw.air || 0) + (raw.ovAir || 0)) / 1e6 / dur * 100).toFixed(1) : null;
      const gap = capAir !== null && a.rssiMed !== null && a.rssiMed >= -75 && capAir < a.cuMed / 3;
      ctx.add({
        sev: a.cuMed >= 70 ? 'MEDIUM' : 'LOW', area: 'air', domain: 'Wi-Fi RF', owner: 'Wi-Fi team',
        title: `Channel ${a.ch} is busy: ${a.label} reports ${a.cuMed}% channel utilisation (max ${a.cuMax}%)`,
        summary: 'Above about 60% utilisation every client on the channel waits longer to transmit, latency rises and roaming into this cell gets slower.',
        affected: [a.bssid], evidence: [`QBSS load element in beacons of ${a.label}: median ${a.cuMed}%, ${a.sta !== null ? a.sta + ' associated stations' : ''}`].concat(chs ? [`Channel ${a.ch}: ${chs.bssids} BSSIDs heard, ${chs.retryPct}% retries, ${chs.mgmtPct}% management frames`] : [],
          capAir !== null ? [`The frames the capture decoded on channel ${a.ch} use about ${capAir}% of the airtime${gap ? `, far less than the ${a.cuMed}% the AP reports: most of the busy time is not decodable Wi-Fi traffic` : ''}`] : []),
        cause: gap ? 'The AP counts the channel as busy while the capture, which hears this AP well, decodes little Wi-Fi traffic: non-Wi-Fi interference (microwave ovens, video senders, wireless cameras, Bluetooth on 2.4 GHz, radar or other licensed users on 5 GHz) or Wi-Fi transmissions too weak to decode (neighbours far away, but close enough for the AP to defer to them).' : 'Too many clients or too much traffic on the channel, co-channel APs, legacy clients at low data rates, or non-Wi-Fi interference (counted as busy by the AP).',
        fix: ['Check the channel plan: move this AP or a co-channel neighbour to a quieter channel.', 'Disable the lowest data rates to reduce airtime of management frames and slow clients.', 'Check for non-Wi-Fi interference with a spectrum analyser.'],
        verify: ['show ap dot11 5ghz load-info   (Cisco 9800)'], filter: `wlan.bssid==${a.bssid} && wlan.fc.type_subtype==0x08`, times: [], rank: a.cuMed,
      });
    }
    // RTS frames without a CTS, per transmitter
    for (const [ta, T] of this.rtsBy) {
      if (T.rts < 200) continue;
      const miss = T.rts - T.ans, pct = miss / T.rts * 100; if (pct < 10) continue;
      const nm = this.aps.has(ta) ? this.label(ta) : cname(ta);
      const raTop = T.ras ? Array.from(T.ras).sort((a, b) => b[1] - a[1])[0] : null, raM = raTop ? raTop[0] : null;
      const raLv = raM ? (this.aps.has(raM) ? (W.aps.find((a) => a.bssid === raM) || {}).rssiMed : (W.clients.find((c) => c.mac === raM) || {}).upRssi) : null;
      const raLoss = raM ? (W.clients.find((c) => c.mac === raM) || {}).capLoss : null;
      const weak = (raLv !== null && raLv !== undefined && raLv < -78) || (raLoss && Math.max(raLoss.down || 0, raLoss.up || 0) >= 10) || !this.steady.has(T.ch);
      ctx.add({ sev: weak ? 'LOW' : pct >= 25 ? 'MEDIUM' : 'LOW', area: 'air', domain: 'Wi-Fi RF', owner: 'Wi-Fi team', title: `${pct.toFixed(0)}% of RTS frames from ${nm} get no CTS (${miss.toLocaleString()} of ${T.rts.toLocaleString()}, channel ${T.ch})`,
        summary: 'An RTS without a CTS means the receiver did not hear the RTS or could not answer: a collision, a hidden station, a weak link or a busy receiver. Each attempt costs airtime and delays the data.',
        affected: [ta], evidence: [`${T.rts.toLocaleString()} RTS sent, ${T.ans.toLocaleString()} answered by a CTS within 2 ms`].concat(raM ? [`Most RTS go to ${this.aps.has(raM) ? this.label(raM) : cname(raM)}${raLv !== null && raLv !== undefined ? `, heard at ${raLv} dBm by the capture adapter` : ''}`] : [],
          weak ? ['The station that should answer is weak, partly missed or on a scanned channel at the capture adapter: part of the missing CTS frames can simply be CTS the adapter did not hear'] : []), cause: 'Collisions with hidden stations or co-channel neighbours, interference, or the receiver being out of range.',
        fix: ['Check co-channel neighbours and hidden stations on this channel.', 'Review the RTS threshold: RTS for every frame adds overhead when the channel is clean.'], verify: [], filter: `wlan.fc.type_subtype==0x1b && wlan.ta==${ta}`, times: [], rank: miss });
    }
    for (const ch of W.channels) {
      // management overhead and 802.11b rates
      if (ch.mgmtAirPct >= 5) ctx.add({ sev: ch.mgmtAirPct >= 15 ? 'MEDIUM' : 'LOW', area: 'air', domain: 'Wi-Fi RF', owner: 'Wi-Fi team', title: `Management frames use about ${ch.mgmtAirPct}% of the airtime on channel ${ch.ch}${ch.bAirPct ? ` (${ch.bAirPct}% at 802.11b rates)` : ''}`,
        summary: 'Beacons, probe responses and other management frames are sent at the lowest basic rate. With many SSIDs or BSSIDs, or 802.11b rates still enabled, they take a large share of the channel before any data is sent.',
        affected: [], evidence: [`${ch.bssids} BSSIDs on channel ${ch.ch}; beacons ${ch.beaconAirPct}% of airtime`, `${ch.bFrames.toLocaleString()} management frames at 1, 2, 5.5 or 11 Mb/s`, 'Estimate: preamble plus frame length over the rate.'],
        cause: 'Too many SSIDs or co-channel BSSIDs, and low basic rates (802.11b) enabled.', fix: ['Disable 802.11b rates (1, 2, 5.5 and 11 Mb/s) where no 802.11b clients remain; raise the lowest basic rate.', 'Reduce the number of SSIDs, and co-channel APs on 2.4 GHz.'], verify: [], filter: `wlan.fc.type==0 && wlan_radio.channel==${ch.ch}`, times: [], rank: ch.mgmtAirPct });
      if (ch.ctsSelfAp >= 50 && ch.ch <= 14) ctx.add({ sev: 'LOW', area: 'air', domain: 'Wi-Fi RF', owner: 'Wi-Fi team', title: `Protection active on channel ${ch.ch}: ${ch.ctsSelfAp.toLocaleString()} CTS-to-self frames from APs`,
        summary: 'APs send CTS-to-self before their frames to keep older stations quiet, typically because an 802.11b station or neighbour was heard. Protection adds overhead to every protected frame.',
        affected: [], evidence: [`${ch.ctsSelf.toLocaleString()} CTS without a matching RTS on channel ${ch.ch}, ${ch.ctsSelfAp.toLocaleString()} addressed to an AP (CTS-to-self)`], cause: '802.11b clients or neighbours present, or protection forced on.', fix: ['Find and retire 802.11b devices, or move them to a separate SSID/band.'], verify: [], filter: 'wlan.fc.type_subtype==0x1c', times: [], rank: ch.ctsSelfAp });
    }
    // high retries per channel
    for (const ch of W.channels) {
      if (ch.frames < 1000 || ch.retryPct < 15) continue;
      ctx.add({
        sev: ch.retryPct >= 25 ? 'MEDIUM' : 'LOW', area: 'air', domain: 'Wi-Fi RF', owner: 'Wi-Fi team',
        title: `High retry rate on channel ${ch.ch}: ${ch.retryPct}% of frames are retransmissions`, summary: 'Retries waste airtime and add latency.',
        affected: [], evidence: [`${ch.frames} frames on channel ${ch.ch}, ${ch.bssids} BSSIDs, ${ch.deauth} deauth/disassoc frames`, `Clients with most retries: ${W.clients.filter((c) => c.ch === ch.ch && c.frames > 100).sort((a, b) => b.retryPct - a.retryPct).slice(0, 3).map((c) => c.mac + ' ' + c.retryPct + '%').join(', ') || '-'}`],
        cause: 'Weak clients far from their AP, interference, hidden nodes or a congested channel.', fix: ['Start with the clients that retry most (see the client list).', 'Check the channel for interference.'],
        verify: [], filter: `wlan.fc.retry==1 && wlan_radio.channel==${ch.ch}`, times: [], rank: ch.retryPct,
      });
    }
    // capability summary
    const roamers = W.clients.filter((c) => c.roams >= 1);
    const lacking = roamers.filter((c) => !(c.k && c.v && c.r));
    if (lacking.length && roamers.length) {
      ctx.add({
        sev: 'INFO', area: 'roam', domain: 'Wi-Fi client', owner: 'Endpoint / Wi-Fi team',
        title: `${lacking.length} of ${roamers.length} roaming clients lack 802.11k/v/r support`, summary: 'Clients without these amendments cannot use neighbor reports, BSS transition steering or fast transition.',
        affected: lacking.map((c) => c.mac), evidence: lacking.map((c) => `${c.mac}: 11k ${c.k ? 'yes' : 'no'}, 11v ${c.v ? 'yes' : 'no'}, 11r ${c.r ? 'yes' : 'no'} (${c.phy}, ${c.akm})`),
        cause: 'Capabilities are read from the association request of each client.', fix: ['Prefer devices or drivers that support 11k/v/r for roaming use cases.'], verify: [], filter: 'wlan.fc.type_subtype in {0x00 0x02}', times: [], rank: 0,
      });
    }
    // channel coverage
    const cov = W.coverage;
    for (const h of cov.hopping) {
      const wi = W.ifaces.find((x) => x.id === h.id) || {}, sc = wi.scan || {}, itf = (this.ctx.ifaceInfo || [])[h.id] || {};
      const shares = Object.entries(sc.share || {}).sort((a, b) => b[1] - a[1]);
      const unc = W.roams.filter((r) => r.uncertain && r.heardPct < 70).length;
      ctx.add({ sev: 'LOW', area: 'capture', domain: 'Capture setup', owner: 'Whoever made the capture',
        title: `Capture adapter ${h.id} was scanning ${h.chs.length} channels${sc.dwellMs ? ` (about ${sc.dwellMs} ms per channel)` : ''}: frames sent while it listened elsewhere are missing`,
        summary: `A scanning (channel hopping) adapter hears one channel at a time, so it misses everything sent on the other channels while it is away. Gaps, unanswered frames and incomplete handshakes on those channels are expected and are not network faults. PcapTriage marks roam outages it could not measure as uncertain${unc ? ` (${plural(unc, 'roam')} here)` : ''} and counts retries and capture loss only from the frames that were heard.`,
        affected: [], evidence: [`Interface ${h.id}${itf.name ? ` (${itf.name}${itf.desc ? ', ' + itf.desc : ''})` : ''} captured on channels ${h.chs.join(', ')}`,
          sc.switches ? `${sc.switches.toLocaleString()} channel switches, ${sc.perSec} per second${sc.cycleMs ? `, back on the same channel about every ${sc.cycleMs} ms` : ''}` : null,
          shares.length ? `Time spent listening per channel: ${shares.slice(0, 12).map(([c, p]) => `ch ${c} ${p}%`).join(', ')}` : null].filter(Boolean),
        cause: 'The adapter was in scan or hopping mode instead of on a fixed channel (common with Kismet, airodump-ng, Airtool or Wireshark channel hopping).',
        fix: ['For roaming, retry and outage analysis, lock one adapter to each channel the clients use (see the capture plan) and merge the captures into one pcapng.', 'Keep a scanning capture for discovery only: which APs, clients and channels exist.'],
        verify: [], filter: `frame.interface_id==${h.id}`, times: [], rank: 1 });
    }
    // clients that scan often while connected: every off-channel scan pauses data for tens to hundreds of ms
    for (const c of W.clients) {
      const P = c.probeScan; if (!P || P.bursts < 6 || !c.frames || c.frames < 300) continue;
      const span = (c.last ?? 0) - (c.first ?? 0); if (span < 60) continue;
      const busy = P.burstList.filter((b) => b.t >= (c.first ?? 0) && b.t <= (c.last ?? 0));
      const per = busy.length / (span / 60); if (busy.length < 6 || per < 2) continue;
      const chs = Array.from(new Set(busy.flatMap((b) => b.chs))).filter(Boolean).sort((a, b) => a - b);
      ctx.add({ sev: per >= 6 ? 'MEDIUM' : 'LOW', area: 'roam', domain: 'Wi-Fi client', owner: 'Endpoint team',
        title: `${cname(c.mac)} scans while connected: ${busy.length} probe bursts in ${Math.round(span / 60)} min (about ${per.toFixed(1)} per minute)`,
        summary: 'A client that sends probe requests while it is associated leaves its channel to listen on others. Data to and from it stops for the time it is away, which shows up as jitter, retries and short outages for real-time traffic (voice, AGV control, telemetry). Frequent scanning usually means the client is unhappy with its current AP or is configured to scan in the background.',
        affected: [c.mac], evidence: [`Probe bursts every ${P.every ?? '-'} s on median, ${P.total.toLocaleString()} probe requests in total`, chs.length ? `Probes captured on channels ${chs.join(', ')} (only channels the capture covered are visible)` : 'Probes seen on the captured channels only',
          `Level at the capture adapter ${c.upRssi ?? '-'} dBm, ${c.retryPct}% retries`],
        cause: 'Weak or fluctuating signal near the roaming threshold, an aggressive roaming or background-scan setting in the driver, missing 802.11k neighbor reports (so the client has to scan to find candidates), or an application asking for scans (location services, Wi-Fi lists).',
        fix: ['Check the signal at the client position: a client between two cells scans constantly.', 'Offer 802.11k neighbor reports so the client can scan only the right channels.', 'Lower the roaming aggressiveness or background scan interval in the client driver for fixed or real-time devices (AGVs, scanners, phones on calls).', 'Use a capture adapter on each channel to see probes on all channels.'],
        verify: [], filter: `wlan.fc.type_subtype==0x04 && wlan.sa==${c.mac}`, times: busy.slice(0, 20).map((b) => b.t + ctx.firstTs), rank: per });
    }
    // local decryption
    if (W.decrypt) {
      const D = W.decrypt;
      if (D.wrong.length) ctx.add({ sev: 'LOW', area: 'capture', domain: 'Capture setup', owner: 'Whoever made the capture', title: `The passphrase does not match ${D.wrong.slice(0, 4).join(', ')}${D.wrong.length > 4 ? ' and more' : ''}`,
        summary: 'The key derived from the passphrase did not reproduce the integrity code (MIC) of the 4-way handshake, so the passphrase or the SSID it was combined with is wrong for these networks. Nothing was decrypted for them.',
        affected: [], evidence: [`${plural(D.badMic, 'handshake message')} checked without a match`], cause: 'Wrong passphrase, a passphrase given for another SSID, or a network that uses SAE (WPA3), FT-PSK or 802.1X.', fix: ['Enter the passphrase as pass or pass:SSID; for several networks enter one per line.'], verify: [], filter: 'eapol', times: [], rank: 1 });
      ctx.add({ sev: 'INFO', area: 'capture', domain: 'Capture setup', owner: 'Whoever made the capture', title: D.frames ? `Decrypted ${D.frames.toLocaleString()} 802.11 data frames on this device (${plural(D.handshakes, 'handshake')}${D.ok.length ? ', ' + D.ok.join(', ') : ''})` : 'No 802.11 data frames could be decrypted',
        summary: D.frames ? 'The passphrase was checked against the integrity code of each 4-way handshake before it was used. Decrypted frames are analysed like a wired capture (TCP, DNS, DHCP, VoIP and so on), and 802.11 retries of a frame that was already delivered are counted once, so TCP retransmissions are real end-to-end retransmissions.' : 'Decryption needs the passphrase and the 4-way handshake of each client in the capture: start the capture before the client connects, or reconnect it while capturing.',
        affected: [], evidence: [`${D.frames.toLocaleString()} frames decrypted, ${D.noKey.toLocaleString()} encrypted frames without a key (handshake not captured)`, D.gtks ? `${plural(D.gtks, 'group key')} recovered for broadcast and multicast frames` : 'No group key recovered (message 3 of the handshake not captured)', `${D.macDup.toLocaleString()} 802.11 retries of frames already delivered were not passed to the IP analysis`]
          .concat(D.unsupported ? [`${plural(D.unsupported, 'handshake')} with an AKM-defined key (SAE, OWE or FT) cannot be decrypted from a passphrase`] : []).concat(D.tkip ? [`${plural(D.tkip, 'handshake')} use TKIP (WPA1), not supported`] : []),
        cause: '', fix: [], verify: [], filter: '', times: [], rank: 0 });
    }
    // TCP retransmissions against what Wi-Fi was doing at that moment (decrypted captures)
    for (const c of W.clients) {
      const T = c.tcp; if (!T || T.retrans < 20 || T.pct < 0.5) continue;
      const parts = [['during roams', T.duringRoams], ['while 802.11 retries were high', T.duringWifiRetries], ['while Wi-Fi was clean', T.whileWifiClean]].sort((a, b) => b[1] - a[1]);
      const top = parts[0][0], share = (x) => Math.round(x / T.retrans * 100);
      ctx.add({ sev: T.pct >= 3 ? 'MEDIUM' : 'LOW', area: 'wifi', domain: top === 'while Wi-Fi was clean' ? 'Network' : 'Wi-Fi RF', owner: top === 'while Wi-Fi was clean' ? 'Network team / application owner' : 'Wi-Fi team',
        title: `${cname(c.mac)}: ${T.retrans.toLocaleString()} TCP retransmissions (${T.pct}% of segments), mostly ${top}`,
        summary: top === 'during roams' ? 'TCP lost segments while the client changed AP: the roam outage was long enough for TCP to time out and resend.' : top === 'while 802.11 retries were high' ? 'TCP retransmissions line up with periods of heavy 802.11 retries: frames were dropped after the 802.11 retry limit, or delayed so long that TCP resent them.' : 'Wi-Fi delivered these frames without trouble when TCP resent them, so the loss is not on the radio link: look beyond the AP (switching, WAN, firewall, server) or at the client and server stacks.',
        affected: [c.mac], evidence: parts.map(([k, v]) => `${v.toLocaleString()} (${share(v)}%) ${k}`).concat([`${T.segments.toLocaleString()} decrypted TCP segments for this client`]),
        cause: top === 'during roams' ? 'Slow roams (full 802.1X, scanning, missing 802.11r/OKC) or failed roams.' : top === 'while 802.11 retries were high' ? 'Interference, weak signal, a client antenna problem or aggressive rate control on this link.' : 'Packet loss or congestion upstream of the AP, or a slow or overloaded server.',
        fix: top === 'while Wi-Fi was clean' ? ['Capture on the wired side of the AP at the same time to find where segments are lost.', 'Check interface errors and drops on the AP uplink and the path to the server.'] : ['See the roaming and retry findings for this client.', 'Compare the retry timeline with these retransmissions (hover the chart).'],
        verify: [], filter: `tcp.analysis.retransmission && wlan.addr==${c.mac}`, times: [], rank: T.retrans });
    }
    // frames the capture adapter missed (beacons that should have been there, sequence numbers that never showed up)
    {
      const apMiss = W.aps.filter((a) => a.beaconRx !== null && a.beaconRx < 85 && this.steady.has(a.ch));
      const clMiss = W.clients.filter((c) => c.capLoss && Math.max(c.capLoss.down || 0, c.capLoss.up || 0) >= 10);
      if (apMiss.length || clMiss.length) {
        ctx.add({ sev: 'LOW', area: 'capture', domain: 'Capture setup', owner: 'Whoever made the capture',
          title: `The capture adapter missed frames: ${[apMiss.length ? plural(apMiss.length, 'AP') + ' with under 85% of beacons heard' : '', clMiss.length ? plural(clMiss.length, 'client') + ' with 10% or more frames missing' : ''].filter(Boolean).join(', ')}`,
          summary: 'Beacons arrive at a fixed interval and data frames carry sequence numbers, so the frames a capture should contain can be counted. Frames the adapter did not hear are a property of the capture, not of the network: they were usually received fine by the AP or client. Missing frames make gaps, unanswered RTS and handshake messages look worse than they were.',
          affected: apMiss.map((a) => a.bssid).concat(clMiss.map((c) => c.mac)).slice(0, 40),
          evidence: apMiss.slice(0, 8).map((a) => `${a.label} (ch ${a.ch}): ${a.beaconRx}% of beacons heard, median level ${a.rssiMed ?? '-'} dBm at the adapter`)
            .concat(clMiss.slice(0, 8).map((c) => `${cname(c.mac)}: about ${c.capLoss.down ?? '-'}% of downlink and ${c.capLoss.up ?? '-'}% of uplink data frames never seen, level ${c.upRssi ?? '-'} dBm at the adapter`)),
          cause: 'The adapter is far from these stations or behind an obstacle, its antenna or monitor-mode driver is weak, it is overloaded (USB 2 hubs, busy capture host), it hears a stronger overlapping transmission, or it was scanning.',
          fix: ['Place the capture adapter near the client or AP under test, on a fixed channel.', 'Use a monitor-mode adapter with good receive sensitivity and USB 3, and avoid power saving on the capture host.', 'Treat outages, unanswered frames and Block Ack holes for these stations as uncertain.'],
          verify: [], filter: '', times: [], rank: 1 });
      }
    }
    for (const c of this.clients.values()) {
      if (!c.cov || c.cov.complete) continue;
      const rs = c.roams || [], un = c.unseen || [];
      const part = rs.filter((r) => r.partial || r.uncertain).length;
      if (!un.length && !part && !c.cov.unmon.size) continue;
      ctx.add({
        sev: 'LOW', area: 'capture', domain: 'Capture coverage', owner: 'Whoever made the capture',
        title: `Roaming of ${cname(c.mac)} is only partly captured: ${cov2(c).join(', ')}`,
        summary: `${un.length ? plural(un.length, 'roam') + ' happened out of sight' : 'No roams were missed outright'}${part ? `, ${plural(part, 'roam')} could only be partly measured` : ''}. Outages that start or end on an uncaptured channel are not reported as slow roams.`,
        affected: [c.mac], evidence: [`Monitored channels: ${cov.steady.join(', ') || '-'}${cov.hopping.length ? '; hopping: ' + cov.hopping.map((h) => h.chs.join('/')).join(', ') : ''}`, `Channels this client used: ${[...c.cov.used].sort((a, b) => a - b).join(', ') || '-'}${c.cov.unknown.size ? '; APs never heard: ' + [...c.cov.unknown].map((b) => this.label(b)).join(', ') : ''}`]
          .concat(un.slice(0, 5).map((u) => `Out of sight: ${this.label(u.from)} -> ${this.label(u.to)} around ${T(u.t1)} (${u.kind})`)),
        cause: 'A monitor-mode capture only sees the channels its adapters are tuned to. When a client roams to an AP on another channel, its reassociation, key handshake and data there are invisible; the capture shows it leaving and, later, coming back.',
        fix: [`Capture again with adapters on channels ${cov.needed.join(', ')} (one adapter per channel, fixed, not hopping).`, 'Keep the capture rig close to the client so the signal levels represent what the client hears.'],
        verify: [], filter: `wlan.addr==${c.mac}`, times: un.map((u) => u.t1), rank: un.length + part,
      });
    }
    cov.complete = !cov.missing.length && !cov.unknownAps.length && !cov.hopping.length;
    if (W.roams.length) ctx.add({ sev: 'INFO', area: 'capture', domain: 'Capture coverage', owner: 'Nobody (information)',
      title: cov.complete ? `Channel coverage complete: all ${cov.needed.length} channels used by the roaming clients and their SSIDs were captured`
        : `Capture plan: monitor channels ${cov.needed.join(', ')}${cov.missing.length ? ` (missing now: ${cov.missing.join(', ')})` : ''}${cov.unknownAps.length ? `, plus the channel of ${plural(cov.unknownAps.length, 'AP')} never heard (${cov.unknownAps.slice(0, 3).join(', ')})` : ''}`,
      summary: !cov.complete ? 'The channel list combines the channels the roaming clients used, the channels of the APs of their SSIDs, and channels learned from 802.11k neighbor reports and BTM candidate lists.' : 'Every roam of the roaming clients is visible in this capture.',
      affected: [], evidence: [`Monitored (fixed): ${cov.steady.join(', ') || '-'}`, `Needed: ${cov.needed.join(', ') || '-'}`].concat(cov.knownFrom.slice(0, 6).map((k) => `${k.ap} is on channel ${k.ch} (from ${k.src})`)),
      cause: 'Derived from the capture itself.', fix: [], verify: [], filter: '', times: [], rank: 0 });
    // unencrypted data captured / monitor info
    if (this.dupes) ctx.add({ sev: 'INFO', area: 'capture', domain: 'Capture artefact', owner: 'Nobody (benign)', title: `${this.dupes} 802.11 frames were heard by more than one adapter`, summary: 'They were counted once.', affected: [], evidence: [], cause: 'Several monitor interfaces on the same channel.', fix: [], verify: [], filter: '', times: [], rank: 0 });
  }
}

function cov2(c) {
  const out = [];
  if (c.cov.unmon.size) out.push('channel ' + [...c.cov.unmon].sort((a, b) => a - b).join(', ') + ' (not monitored)');
  if (c.cov.hopOnly.size) out.push('channel ' + [...c.cov.hopOnly].sort((a, b) => a - b).join(', ') + ' (only by a hopping adapter)');
  if (c.cov.unknown.size) out.push(plural(c.cov.unknown.size, 'AP') + ' never heard (' + [...c.cov.unknown].slice(0, 3).join(', ') + '), so ' + (c.cov.unknown.size === 1 ? 'its' : 'their') + ' channel was not captured');
  return out;
}
function lowerBound(a, x) { let lo = 0, hi = a.length; while (lo < hi) { const m = (lo + hi) >> 1; if (a[m] < x) lo = m + 1; else hi = m; } return lo; }
