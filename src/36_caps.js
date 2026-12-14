// ---------------------------------------------------------------- client capabilities
// Full decode of the elements a station sends in its (re)association request, or in a probe request when no
// association was captured. Output is plain JSON for the client page and the capabilities download.

const CIPHER = { 1: 'WEP-40', 2: 'TKIP', 4: 'CCMP-128', 5: 'WEP-104', 6: 'BIP-CMAC-128', 8: 'GCMP-128', 9: 'GCMP-256', 10: 'CCMP-256', 11: 'BIP-GMAC-128', 12: 'BIP-GMAC-256', 13: 'BIP-CMAC-256' };
const VENDOR_IE = { '00:17:f2': 'Apple', '00:10:18': 'Broadcom', '00:90:4c': 'Broadcom (Epigram)', '00:03:7f': 'Qualcomm Atheros', '8c:fd:f0': 'Qualcomm', '00:17:35': 'Intel', '00:0c:e7': 'MediaTek', '00:0c:43': 'Ralink / MediaTek',
  '00:e0:4c': 'Realtek', '00:40:96': 'Cisco', '00:0b:86': 'Aruba', '00:26:86': 'Quantenna', '00:00:f0': 'Samsung', '00:13:92': 'Ruckus', '00:50:f2': 'Microsoft (WMM/WPS)', '50:6f:9a': 'Wi-Fi Alliance' };
const EXTCAP = { 2: 'Extended channel switching', 19: 'BSS transition (802.11v)', 31: 'Interworking (802.11u)', 32: 'QoS Map', 46: 'WNM notification', 62: 'Operating mode notification', 70: 'FTM responder', 71: 'FTM initiator', 77: 'TWT requester', 78: 'TWT responder' };
const bitAt = (b, o, k) => (b[o + (k >> 3)] >> (k & 7)) & 1;
const oui3 = (b, o) => [b[o], b[o + 1], b[o + 2]].map((x) => x.toString(16).padStart(2, '0')).join(':');
function mcsMapStreams(m, kind) {
  const out = [];
  for (let s = 0; s < 8; s++) {
    const v = (m >> (2 * s)) & 3;
    if (v === 3) continue;
    out.push({ ss: s + 1, maxMcs: kind === 'he' ? [7, 9, 11][v] : [7, 8, 9][v] });
  }
  return out;
}
function bandsOfOpClass(c) { return c >= 81 && c <= 84 ? '2.4 GHz' : c >= 115 && c <= 130 ? '5 GHz' : c >= 131 && c <= 137 ? '6 GHz' : c === 180 ? '60 GHz' : null; }

function decodeCaps(b, o, end, fixed) {
  const d = { vendors: [] };
  if (fixed) {
    const ci = le16(b, fixed);
    d.capInfo = { privacy: !!(ci & 0x10), shortPreamble: !!(ci & 0x20), spectrumMgmt: !!(ci & 0x100), qos: !!(ci & 0x200), shortSlot: !!(ci & 0x400), radioMeasurement: !!(ci & 0x1000) };
    d.listenInterval = le16(b, fixed + 2);
  }
  const vend = new Set();
  let p = o;
  while (p + 2 <= end) {
    const id = b[p], l = b[p + 1], v = p + 2;
    if (v + l > end) break;
    try {
      if (id === 0) d.ssid = l ? new TextDecoder().decode(b.subarray(v, v + l)).replace(/\0+$/, '') : '';
      else if (id === 1 || id === 50) {
        if (!d.rates) d.rates = { supported: [], basic: [] };
        for (let i = 0; i < l; i++) { const x = b[v + i], r = (x & 0x7f) / 2; if ((x & 0x7f) === 127) continue; d.rates.supported.push(r); if (x & 0x80) d.rates.basic.push(r); }
      } else if (id === 33 && l >= 2) d.power = { minDbm: (b[v] << 24) >> 24, maxDbm: (b[v + 1] << 24) >> 24 };
      else if (id === 36) { d.channels = []; for (let i = 0; i + 1 < l; i += 2) d.channels.push(b[v + i + 1] > 1 ? `${b[v + i]}-${b[v + i] + (b[v + i] > 14 ? 4 : 1) * (b[v + i + 1] - 1)}` : String(b[v + i])); }
      else if (id === 59 && l >= 1) { const cl = []; for (let i = 0; i < l; i++) { if (b[v + i] === 130 || b[v + i] === 0) break; cl.push(b[v + i]); } d.opClasses = cl; d.bands = Array.from(new Set(cl.map(bandsOfOpClass).filter(Boolean))); }
      else if (id === 45 && l >= 26) {
        const ci = le16(b, v); let n = 0; for (let i = 0; i < 4; i++) if (b[v + 3 + i]) n++;
        d.ht = { streams: n, width40: !!(ci & 2), sgi20: !!(ci & 0x20), sgi40: !!(ci & 0x40), ldpc: !!(ci & 1), txStbc: !!(ci & 0x80), rxStbc: (ci >> 8) & 3, smps: ['static', 'dynamic', 'reserved', 'disabled'][(ci >> 2) & 3], maxAmsdu: ci & 0x800 ? 7935 : 3839, ampduMaxKB: Math.round((1 << (13 + (b[v + 2] & 3))) / 1024) };
      } else if (id === 191 && l >= 12) {
        const ci = b[v] | (b[v + 1] << 8) | (b[v + 2] << 16) | (b[v + 3] << 24);
        const ss = mcsMapStreams(le16(b, v + 4), 'vht');
        d.vht = { streams: ss.length, rxMcs: ss, widths: ['80 MHz', '160 MHz', '160 and 80+80 MHz', 'reserved'][(ci >> 2) & 3], maxMpdu: [3895, 7991, 11454, 0][ci & 3], ldpc: !!(ci & 0x10), sgi80: !!(ci & 0x20), sgi160: !!(ci & 0x40), txStbc: !!(ci & 0x80),
          suBeamformer: !!(ci & 0x800), suBeamformee: !!(ci & 0x1000), beamformeeSts: ((ci >> 13) & 7) + 1, soundingDims: ((ci >> 16) & 7) + 1, muBeamformer: !!(ci & 0x80000), muBeamformee: !!(ci & 0x100000) };
      } else if (id === 54 && l >= 3) d.ft = { mdid: le16(b, v).toString(16).padStart(4, '0'), overDs: !!(b[v + 2] & 1) };
      else if (id === 70 && l >= 2) d.rm = { linkMeasurement: !!(b[v] & 1), neighborReport: !!(b[v] & 2), beaconPassive: !!(b[v] & 0x10), beaconActive: !!(b[v] & 0x20), beaconTable: !!(b[v] & 0x40), channelLoad: !!(b[v + 1] & 2), lci: !!(b[v + 1] & 0x10) };
      else if (id === 127) { d.ext = []; for (const k of Object.keys(EXTCAP)) if (+k < l * 8 && bitAt(b, v, +k)) d.ext.push(EXTCAP[k]); }
      else if (id === 48 && l >= 2) {
        const r = { version: le16(b, v), pairwise: [], akm: [] }; let q = v + 2; const e = v + l;
        if (q + 4 <= e) { r.group = b[q + 3] in CIPHER && oui3(b, q) === '00:0f:ac' ? CIPHER[b[q + 3]] : oui3(b, q) + '-' + b[q + 3]; q += 4; }
        if (q + 2 <= e) { const n = le16(b, q); q += 2; for (let i = 0; i < n && q + 4 <= e; i++, q += 4) r.pairwise.push(CIPHER[b[q + 3]] || 'type ' + b[q + 3]); }
        if (q + 2 <= e) { const n = le16(b, q); q += 2; for (let i = 0; i < n && q + 4 <= e; i++, q += 4) r.akm.push(oui3(b, q) === '00:0f:ac' ? AKM[b[q + 3]] || 'AKM ' + b[q + 3] : oui3(b, q) + '-' + b[q + 3]); }
        if (q + 2 <= e) { const c = le16(b, q); r.pmfCapable = !!(c & 0x80); r.pmfRequired = !!(c & 0x40); r.preauth = !!(c & 1); q += 2; }
        if (q + 2 <= e) { r.pmkids = le16(b, q); q += 2 + 16 * r.pmkids; }
        if (q + 4 <= e) r.groupMgmt = CIPHER[b[q + 3]] || 'type ' + b[q + 3];
        d.rsn = r;
      } else if (id === 255 && l >= 1) {
        const ext = b[v];
        if (ext === 35 && l >= 20) {
          const P = v + 7, ss = mcsMapStreams(le16(b, v + 18), 'he'), ws = [];
          if (bitAt(b, P, 1)) ws.push('40 MHz in 2.4 GHz'); if (bitAt(b, P, 2)) ws.push('40 and 80 MHz in 5/6 GHz'); if (bitAt(b, P, 3)) ws.push('160 MHz in 5/6 GHz'); if (bitAt(b, P, 4)) ws.push('80+80 MHz');
          if (!ws.length) ws.push('20 MHz only');
          d.he = { streams: ss.length, rxMcs: ss, widths: ws, ldpc: !!bitAt(b, P, 13), fullBwUlMuMimo: !!bitAt(b, P, 22), suBeamformer: !!bitAt(b, P, 31), suBeamformee: !!bitAt(b, P, 32), muBeamformer: !!bitAt(b, P, 33),
            twtRequester: !!bitAt(b, v + 1, 1), twtResponder: !!bitAt(b, v + 1, 2), broadcastTwt: !!bitAt(b, v + 1, 20), omControl: !!bitAt(b, v + 1, 25) };
        } else if (ext === 59) d.he6g = true;
        else if (ext === 108 && l >= 12) { const P = v + 3; d.eht = { w320: !!bitAt(b, P, 1), suBeamformer: !!bitAt(b, P, 5), suBeamformee: !!bitAt(b, P, 6) }; }
        else if (ext === 152 || ext === 151) d.uhr = true;
        else if (ext === 107 && l >= 10 && (le16(b, v + 1) & 7) === 0) {
          const ciLen = b[v + 3], links = [];
          for (let q = v + 3 + ciLen; q + 2 <= v + l;) { const sid = b[q], sl = b[q + 1]; if (sid === 0 && sl >= 2) links.push(le16(b, q + 2) & 15); q += 2 + sl; }
          d.mlo = { mldAddress: mac(b, v + 4), links: links.length, linkIds: links };
        }
      } else if (id === 221 && l >= 4) {
        const ou = oui3(b, v), t = b[v + 3];
        if (ou === '00:50:f2' && t === 2 && l >= 7 && b[v + 4] === 0) { const q = b[v + 6]; d.wmm = { uapsd: ['VO', 'VI', 'BK', 'BE'].filter((x, i) => q & (1 << i)) }; }
        else if (ou === '00:50:f2' && t === 4) {
          const w = {};
          for (let q = v + 4; q + 4 <= v + l;) { const ty = (b[q] << 8) | b[q + 1], ln = (b[q + 2] << 8) | b[q + 3], val = () => ascii(b, q + 4, Math.min(ln, v + l - q - 4)).replace(/\0.*$/, '').trim(); if (ty === 0x1011) w.deviceName = val(); else if (ty === 0x1021) w.manufacturer = val(); else if (ty === 0x1023) w.model = val(); else if (ty === 0x1024) w.modelNumber = val(); q += 4 + ln; }
          if (Object.keys(w).length) d.wps = w;
        } else if (ou === '50:6f:9a' && t === 0x16) {
          const m = { cellular: null, oce: false };
          for (let q = v + 4; q + 2 <= v + l;) { const ai = b[q], al = b[q + 1]; if (ai === 3 && al >= 1) m.cellular = { 1: 'available', 2: 'not available', 3: 'not capable' }[b[q + 2]] || null; if (ai === 101) m.oce = true; q += 2 + al; }
          d.mbo = m;
        } else if (ou === '50:6f:9a' && t === 0x10 && l >= 5) d.hs20 = { release: ((b[v + 4] >> 4) & 15) + 1 };
        if (VENDOR_IE[ou] && ou !== '00:50:f2' && ou !== '50:6f:9a') vend.add(VENDOR_IE[ou]); else if (!VENDOR_IE[ou]) vend.add(vendor(ou + ':00:00:00') || ou);
      }
    } catch (e) { /* truncated element */ }
    p = v + l;
  }
  d.vendors = Array.from(vend).filter((x) => x && x !== 'unknown' && x !== 'locally administered');
  return d;
}

// one-line summaries per area, also used by the text download
function capsSummary(d, ap) {
  const L = [];
  const gen = d.uhr ? 'Wi-Fi 8 (802.11bn draft)' : d.eht ? 'Wi-Fi 7 (802.11be)' : d.he ? 'Wi-Fi 6' + (d.he6g ? 'E' : '') + ' (802.11ax)' : d.vht ? 'Wi-Fi 5 (802.11ac)' : d.ht ? 'Wi-Fi 4 (802.11n)' : 'legacy (802.11a/b/g)';
  const ss = Math.max(d.he ? d.he.streams : 0, d.vht ? d.vht.streams : 0, d.ht ? d.ht.streams : 0) || 1;
  L.push(['Generation', gen]);
  L.push(['Spatial streams', String(ss)]);
  const wv = Math.max(20, d.ht && d.ht.width40 ? 40 : 20, d.vht ? (/160/.test(d.vht.widths) ? 160 : 80) : 0,
    d.he ? Math.max(...d.he.widths.map((x) => (/160/.test(x) ? 160 : /80/.test(x) ? 80 : /40/.test(x) ? 40 : 20))) : 0, d.eht && d.eht.w320 ? 320 : 0);
  const w = wv + ' MHz';
  L.push(['Widest channel', w]);
  if (d.bands && d.bands.length) L.push(['Bands', d.bands.join(', ')]);
  if (ap) {
    const apSs = ap.nss || 1, apW = ap.width || 20, cw = parseInt(w, 10);
    L.push(['With this AP', `${Math.min(ss, apSs)} stream${Math.min(ss, apSs) > 1 ? 's' : ''} at up to ${Math.min(apW, cw)} MHz (AP: ${apSs} streams, ${apW} MHz)`]);
  }
  return L;
}
