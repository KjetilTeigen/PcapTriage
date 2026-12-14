// Capture sanitizer: rewrites identifiers so a capture can be shown or shared in a demo.
// MACs, IPv4/IPv6 addresses, SSIDs, DHCP host names, DNS names and TLS server names (SNI) are
// replaced consistently (same input, same output within one run) with a secret random key.
// Lengths never change, checksums and the 802.11 FCS are recomputed, capture metadata is dropped.

const CRC_T = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function crc32(b, s, e) { let c = 0xffffffff; for (let i = s; i < e; i++) c = CRC_T[(c ^ b[i]) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }
function csum16(b, s, e, init) { let sum = init || 0; for (let i = s; i + 1 < e; i += 2) sum += (b[i] << 8) | b[i + 1]; if ((e - s) & 1) sum += b[e - 1] << 8; while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16); return sum; }

function sanitizer(opts) {
  opts = opts || {};
  const keepOui = !!opts.keepOui, doNames = opts.names !== false, strip = !!opts.stripPayload, keepComments = !!opts.keepComments;
  let key = opts.seed ? Array.from(String(opts.seed)).reduce((h, ch) => Math.imul(h ^ ch.charCodeAt(0), 16777619) >>> 0, 0x811c9dc5) : 0;
  const k32 = new Uint32Array(4);
  if (opts.seed) { for (let i = 0; i < 4; i++) { key = Math.imul(key ^ (key >>> 15), 0x2c1b3c6d) >>> 0; k32[i] = key; } }
  else if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(k32);
  else for (let i = 0; i < 4; i++) k32[i] = (Math.random() * 4294967296) >>> 0;
  // keyed mixing of a byte string into n pseudo-random bytes
  const mix = (bytes, n, tag) => {
    const out = new Uint8Array(n);
    for (let blk = 0; blk * 4 < n; blk++) {
      let h = (k32[blk & 3] ^ Math.imul(tag + 1, 0x9e3779b1) ^ blk) >>> 0;
      for (let i = 0; i < bytes.length; i++) { h = Math.imul(h ^ bytes[i], 0x01000193) >>> 0; h ^= h >>> 13; }
      h = Math.imul(h ^ k32[(blk + 1) & 3], 0x85ebca6b) >>> 0; h ^= h >>> 16; h = Math.imul(h, 0xc2b2ae35) >>> 0; h ^= h >>> 15;
      for (let j = 0; j < 4 && blk * 4 + j < n; j++) out[blk * 4 + j] = (h >>> (8 * j)) & 255;
    }
    return out;
  };
  const maps = { mac: new Map(), ip: new Map(), name: new Map() };
  const hex = (b, s, n, sep) => Array.from(b.subarray(s, s + n)).map((x) => x.toString(16).padStart(2, '0')).join(sep);
  const isZero = (b, s, n) => { for (let i = 0; i < n; i++) if (b[s + i]) return false; return true; };
  // ---- MAC: keep group addresses; keep OUI if asked, otherwise a locally administered address
  function mapMac(b, o) {
    if (o + 6 > b.length || (b[o] & 1) || isZero(b, o, 6)) return;
    const k = hex(b, o, 6, ':');
    let v = maps.mac.get(k);
    if (!v) {
      const h = mix(b.subarray(o, o + 6), 6, 1);
      v = keepOui && !(b[o] & 2) ? [b[o], b[o + 1], b[o + 2], h[3], h[4], h[5]] : [((h[0] & 0xfc) | 0x02), h[1], h[2], h[3], h[4], h[5]];
      maps.mac.set(k, v);
    }
    for (let i = 0; i < 6; i++) b[o + i] = v[i];
  }
  // ---- IPv4: keep special ranges, keep the last octet, map each /24 consistently
  function mapIp4(b, o) {
    if (o + 4 > b.length) return;
    const a = b[o], c = b[o + 1];
    if (a === 0 || a === 127 || a >= 224) return;
    const k = b[o] + '.' + b[o + 1] + '.' + b[o + 2];
    let v = maps.ip.get(k);
    if (!v) {
      const priv = a === 10 || (a === 172 && c >= 16 && c <= 31) || (a === 192 && c === 168) || (a === 100 && c >= 64 && c <= 127) || (a === 169 && c === 254);
      const h = mix(b.subarray(o, o + 3), 3, 2);
      v = a === 169 && c === 254 ? [169, 254, h[2]] : priv ? [10, h[0], h[1]] : [198, 18 + (h[0] & 1), h[1]];
      maps.ip.set(k, v);
    }
    b[o] = v[0]; b[o + 1] = v[1]; b[o + 2] = v[2];
  }
  // ---- IPv6: keep multicast and unspecified/loopback; link-local keeps fe80::/64; others get a ULA prefix
  function mapIp6(b, o) {
    if (o + 16 > b.length || b[o] === 0xff || isZero(b, o, 15)) return;
    const k = hex(b, o, 16, '');
    let v = maps.ip.get(k);
    if (!v) {
      const ll = b[o] === 0xfe && (b[o + 1] & 0xc0) === 0x80;
      const p = ll ? [0xfe, 0x80, 0, 0, 0, 0, 0, 0] : [0xfd, ...mix(b.subarray(o, o + 8), 7, 3)];
      v = [...p, ...mix(b.subarray(o, o + 16), 8, 4)];
      maps.ip.set(k, v);
    }
    for (let i = 0; i < 16; i++) b[o + i] = v[i];
  }
  // ---- names: same length, letters and digits only, consistent per original
  const AL = 'abcdefghijklmnopqrstuvwxyz0123456789';
  function mapName(b, o, n, kind) {
    if (!doNames || n <= 0 || o + n > b.length || isZero(b, o, n)) return;
    const orig = b.subarray(o, o + n), k = kind + ':' + ascii(b, o, n);
    let v = maps.name.get(k);
    if (!v) {
      const h = mix(orig, Math.max(n, 4), 5 + kind.length);
      const prefix = kind === 'ssid' ? 'SSID' : kind === 'host' ? 'host' : '';
      const s = (prefix && n >= prefix.length + 3 ? prefix + '-' : '') + Array.from(h).map((x) => AL[x % 36]).join('');
      v = Array.from(s.slice(0, n)).map((ch) => ch.charCodeAt(0));
      maps.name.set(k, v);
    }
    for (let i = 0; i < n; i++) b[o + i] = v[i];
  }
  const fullNames = new Map();   // original dotted name -> sanitized (same length), for HTTP Host, certificates, SIP
  function mapDnsName(b, o, end, base) {
    const start = o, origLabels = [];
    const res = mapDnsNameInner(b, o, end, base, origLabels);
    if (origLabels.length >= 2 && fullNames.size < 400) {
      const orig = origLabels.map((x) => x[0]).join('.'), now = origLabels.map((x) => ascii(b, x[1], x[2])).join('.');
      if (orig !== now && orig.length >= 6) {
        fullNames.set(orig.toLowerCase(), now);
        // parent domains too (corp.example from portal.corp.example), so certificates and Host headers match
        for (let i = 1; i < origLabels.length - 1; i++) { const o2 = origLabels.slice(i).map((x) => x[0]).join('.').toLowerCase(), n2 = now.split('.').slice(i).join('.'); if (o2.length >= 6 && !fullNames.has(o2) && fullNames.size < 400) fullNames.set(o2, n2); }
      }
    }
    return res;
  }
  function mapDnsNameInner(b, o, end, base, labels) {
    for (let g = 0; o < end && g < 128; g++) {
      const l = b[o];
      if (l === 0) return o + 1;
      if ((l & 0xc0) === 0xc0) return o + 2;
      if (o + 1 + l > end) return end;
      // keep the top-level label and in-addr.arpa / ip6.arpa so the name stays recognisable as a name
      const isLast = b[o + 1 + l] === 0;
      const lab = ascii(b, o + 1, l).toLowerCase();
      labels.push([ascii(b, o + 1, l), o + 1, l]);
      if (!isLast && lab !== 'in-addr' && lab !== 'ip6' && lab !== 'arpa' && lab !== '_tcp' && lab !== '_udp' && lab !== 'local') mapName(b, o + 1, l, 'dns');
      o += 1 + l;
    }
    return o;
  }
  function dns(b, o, end) {
    if (o + 12 > end) return;
    const qd = u16(b, o + 4), an = u16(b, o + 6) + u16(b, o + 8) + u16(b, o + 10);
    let q = o + 12;
    for (let i = 0; i < qd && q < end; i++) { q = mapDnsName(b, q, end, o); q += 4; }
    for (let i = 0; i < an && q < end; i++) {
      q = mapDnsName(b, q, end, o);
      if (q + 10 > end) return;
      const type = u16(b, q), rdl = u16(b, q + 8), rd = q + 10;
      if (type === 1 && rdl === 4) mapIp4(b, rd);
      else if (type === 28 && rdl === 16) mapIp6(b, rd);
      else if (type === 5 || type === 2 || type === 12) mapDnsName(b, rd, Math.min(end, rd + rdl), o);
      q = rd + rdl;
    }
  }
  function mapDotted(b, s, n) {
    // a dotted name as text (DHCP domain, certificates): same label mapping as DNS, top-level label kept
    let start = s;
    const labels = [];
    for (let i = s; i <= s + n; i++) if (i === s + n || b[i] === 0x2e) { labels.push([start, i - start]); start = i + 1; }
    labels.slice(0, -1).forEach(([o, l]) => { const lab = ascii(b, o, l).toLowerCase(); if (l && lab !== 'local') mapName(b, o, l, 'dns'); });
  }
  function dhcp(b, o, end) {
    if (o + 240 > end) return;
    for (const off of [12, 16, 20, 24]) mapIp4(b, o + off);
    if (b[o + 1] === 1 && b[o + 2] === 6) mapMac(b, o + 28);
    for (let q = o + 240; q + 2 <= end;) {
      const t = b[q]; if (t === 255) break; if (t === 0) { q++; continue; }
      const l = b[q + 1], v = q + 2;
      if (t === 50 || t === 54 || t === 28) mapIp4(b, v);
      else if (t === 3 || t === 6 || t === 42 || t === 44) for (let i = 0; i + 4 <= l; i += 4) mapIp4(b, v + i);
      else if (t === 12) mapName(b, v, l, 'host');
      else if (t === 15) mapDotted(b, v, l);
      else if (t === 81 && l > 3) mapName(b, v + 3, l - 3, 'host');
      else if (t === 61 && l === 7 && b[v] === 1) mapMac(b, v + 1);
      q = v + l;
    }
  }
  function tlsSni(b, o, end) {
    // ClientHello: record header 5, handshake 4, version 2, random 32, session id, cipher suites, compression, extensions
    if (o + 43 > end || b[o] !== 0x16 || b[o + 5] !== 1) return;
    let q = o + 43; q += 1 + b[q]; if (q + 2 > end) return; q += 2 + u16(b, q); if (q + 1 > end) return; q += 1 + b[q]; if (q + 2 > end) return;
    const ee = Math.min(end, q + 2 + u16(b, q)); q += 2;
    while (q + 4 <= ee) {
      const t = u16(b, q), l = u16(b, q + 2);
      if (t === 0 && q + 9 <= ee) { const nl = Math.min(u16(b, q + 7), ee - q - 9), o0 = ascii(b, q + 9, nl); const known = fullNames.get(o0.toLowerCase()); if (known) for (let i = 0; i < nl; i++) b[q + 9 + i] = known.charCodeAt(i); else { mapName(b, q + 9, nl, 'dns'); if (fullNames.size < 400) fullNames.set(o0.toLowerCase(), ascii(b, q + 9, nl)); } }
      q += 4 + l;
    }
  }
  function payloadNames(b, s, e) {
    if (!doNames || !fullNames.size || e <= s) return;
    const n = Math.min(e, s + 16384), txt = ascii(b, s, n - s).toLowerCase();
    for (const [o, v] of fullNames) { let i = txt.indexOf(o); while (i >= 0) { for (let j = 0; j < v.length; j++) b[s + i + j] = v.charCodeAt(j); i = txt.indexOf(o, i + o.length); } }
  }
  function macsAnywhere(b, s, e) {
    // any byte run equal to an already mapped MAC (ND options, client IDs, vendor fields)
    if (!maps.mac.size || maps.mac.size > 20000) return;
    for (let i = s; i + 6 <= e; i++) {
      if (b[i] & 1) continue;
      const k = hex(b, i, 6, ':'), v = maps.mac.get(k);
      if (v) { for (let j = 0; j < 6; j++) b[i + j] = v[j]; i += 5; }
    }
  }
  const RX4 = /(^|[^0-9.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![0-9.])/g;
  function sipText(b, s, e) {
    // returns a new payload with dotted IPv4 addresses mapped (lengths may change) and Content-Length fixed, or null
    const txt = ascii(b, s, e - s);
    const isSip = /^(INVITE|ACK|BYE|CANCEL|OPTIONS|REGISTER|PRACK|UPDATE|INFO|NOTIFY|SUBSCRIBE|REFER|MESSAGE|SIP\/2\.0) /.test(txt);
    if (!isSip) { let pr = 0; for (let i = 0; i < txt.length; i++) { const c = txt.charCodeAt(i); if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13) pr++; } if (txt.length < 8 || pr / txt.length < 0.9 || !RX4.test(txt)) { RX4.lastIndex = 0; return null; } RX4.lastIndex = 0; }
    const conv = (str) => str.replace(RX4, (m, pre, ip) => { const a = ip.split('.').map(Number), t = new Uint8Array(a); mapIp4(t, 0); return pre + Array.from(t).join('.'); });
    const cut = txt.indexOf('\r\n\r\n');
    let head = cut >= 0 ? txt.slice(0, cut) : txt, body = cut >= 0 ? txt.slice(cut + 4) : '';
    head = conv(head); body = conv(body);
    if (cut >= 0 && isSip) head = head.replace(/^(Content-Length|l)\s*:\s*\d+/im, (m) => m.replace(/\d+$/, String(body.length)));
    const out = cut >= 0 ? head + '\r\n\r\n' + body : head;
    return Uint8Array.from(out, (c) => c.charCodeAt(0) & 255);
  }
  // ---- per-frame rewrite; returns the number of bytes to keep (payload stripping shortens the frame)
  const P = {};
  function ipLayer(b, base, lt) {
    // b is a copy of the frame; decodeFrame fills offsets relative to P.d (a view on b)
    if (!decodeFrame(b, lt, P)) return -1;
    const d = P.d, rel = d.byteOffset - b.byteOffset;
    if (P.arp) { const a = P.l2off; mapMac(d, a + 8); mapIp4(d, a + 14); mapMac(d, a + 18); mapIp4(d, a + 24); return -1; }
    if (!P.ipv) return -1;
    const ip = P.ipOff;
    // remember whether the original checksums were valid: invalid ones (offload artefacts) stay invalid
    const ipBad = P.ipv === 4 && csum16(d, ip, ip + (d[ip] & 15) * 4) !== 0xffff;
    let l4Bad = false, l4Orig = -1;
    if ((P.proto === 6 || P.proto === 17) && !P.frag && P.l4end <= d.length) {
      const co = P.l4 + (P.proto === 6 ? 16 : 6); l4Orig = u16(d, co);
      if (!(P.proto === 17 && P.ipv === 4 && l4Orig === 0)) {
        let ps = P.ipv === 4 ? csum16(d, ip + 12, ip + 20, 0) : csum16(d, ip + 8, ip + 40, 0); ps += P.proto + (P.l4end - P.l4); while (ps >> 16) ps = (ps & 0xffff) + (ps >> 16);
        l4Bad = csum16(d, P.l4, P.l4end, ps) !== 0xffff;
      }
    }
    if (P.ipv === 4) { mapIp4(d, ip + 12); mapIp4(d, ip + 16); } else { mapIp6(d, ip + 8); mapIp6(d, ip + 24); }
    if (P.proto === 58 && P.l4 + 8 <= d.length) {
      const t = d[P.l4], end6 = Math.min(d.length, P.l4end || d.length);
      if (t === 135 || t === 136) mapIp6(d, P.l4 + 8);
      const o0 = t === 133 ? 8 : t === 134 ? 16 : t === 135 || t === 136 ? 24 : t === 137 ? 40 : -1;
      for (let q = P.l4 + o0; o0 >= 0 && q + 8 <= end6;) { const ot = d[q], ol = d[q + 1] * 8; if (!ol) break; if ((ot === 1 || ot === 2) && ol >= 8) mapMac(d, q + 2); if (ot === 3 && ol >= 32) mapIp6(d, q + 16); q += ol; }
    }
    let keep = -1;
    if (P.pl > 0 && !P.frag) {
      const end = Math.min(d.length, P.l4end || d.length);
      const ports = [P.sport, P.dport];
      if (P.proto === 17 && (ports.includes(53) || ports.includes(5353) || ports.includes(5355))) dns(d, P.pl, end);
      else if (P.proto === 17 && (ports.includes(67) || ports.includes(68))) dhcp(d, P.pl, end);
      else if (P.proto === 6 && P.plen > 0) { tlsSni(d, P.pl, end); payloadNames(d, P.pl, end); macsAnywhere(d, P.pl, end); if (strip) keep = rel + P.pl; }
      else if (P.proto === 17 && !strip && P.plen > 0) { payloadNames(d, P.pl, end); macsAnywhere(d, P.pl, end); }
      else if (P.proto === 17 && strip && P.plen > 0) keep = rel + P.pl;
    }
    // checksums (only when the whole datagram is present and not stripped)
    if (P.ipv === 4 && !ipBad) { d[ip + 10] = 0; d[ip + 11] = 0; const c = (~csum16(d, ip, ip + (d[ip] & 15) * 4)) & 0xffff; d[ip + 10] = c >> 8; d[ip + 11] = c & 255; }
    if ((P.proto === 6 || P.proto === 17) && !P.frag && P.l4end <= d.length && keep < 0 && !l4Bad) {
      const co = P.l4 + (P.proto === 6 ? 16 : 6), l4len = P.l4end - P.l4;
      if (!(P.proto === 17 && P.ipv === 4 && u16(d, co) === 0)) {
        d[co] = 0; d[co + 1] = 0;
        let ps = 0;
        if (P.ipv === 4) ps = csum16(d, ip + 12, ip + 20, 0); else ps = csum16(d, ip + 8, ip + 40, 0);
        ps += P.proto + l4len; while (ps >> 16) ps = (ps & 0xffff) + (ps >> 16);
        let c = (~csum16(d, P.l4, P.l4end, ps)) & 0xffff; if (P.proto === 17 && c === 0) c = 0xffff;
        d[co] = c >> 8; d[co + 1] = c & 255;
      }
    }
    return keep;
  }
  function wlan(b, lt) {
    let rl = 0, fcs = false, fcsAt = -1;
    if (lt === 127) {
      if (b.length < 8) return b.length;
      rl = b[2] | (b[3] << 8);
      const present = (b[4] | (b[5] << 8) | (b[6] << 16) | (b[7] << 24)) >>> 0;
      if (present & 2) { let fo = 8, pr = present, q = 4; while (pr & 0x80000000) { pr = (b[q + 4] | (b[q + 5] << 8) | (b[q + 6] << 16) | (b[q + 7] << 24)) >>> 0; q += 4; fo += 4; } if (present & 1) { fo = (fo + 7) & ~7; fo += 8; } if (fo < rl && (b[fo] & 0x10)) { fcs = true; fcsAt = fo; } }
    }
    const end = fcs ? b.length - 4 : b.length, w = rl;
    if (end - w < 10) return b.length;
    const fc0 = b[w], fc1 = b[w + 1], type = (fc0 >> 2) & 3, sub = fc0 >> 4;
    mapMac(b, w + 4);
    if (type === 1) { if (end - w >= 16 && sub !== 12 && sub !== 13) mapMac(b, w + 10); }
    else if (end - w >= 24) {
      mapMac(b, w + 10); mapMac(b, w + 16);
      if (type === 2 && (fc1 & 3) === 3 && end - w >= 30) mapMac(b, w + 24);
      if (type === 0 && !(fc1 & 0x40)) {
        const body = w + 24 + ((fc1 & 0x80) ? 4 : 0);
        const ies = sub === 8 || sub === 5 ? body + 12 : sub === 4 ? body : sub === 0 ? body + 4 : sub === 2 ? body + 10 : sub === 1 || sub === 3 ? body + 6 : -1;
        for (let q = ies; ies >= 0 && q + 2 <= end;) {
          const id = b[q], l = b[q + 1]; if (q + 2 + l > end) break;
          if (id === 0) mapName(b, q + 2, l, 'ssid');
          else if (id === 52) for (let r = q + 2; r + 13 <= q + 2 + l;) { mapMac(b, r + 2); r += 2 + b[r + 1]; }
          else if (id === 133 && l >= 26) mapName(b, q + 12, 15, 'host');
          else if (id === 255 && l >= 11 && b[q + 2] === 107 && (b[q + 3] & 7) === 0) mapMac(b, q + 6);   // multi-link: MLD address
          else if (id === 221 && l >= 4 && b[q + 2] === 0x00 && b[q + 3] === 0x50 && b[q + 4] === 0xf2 && b[q + 5] === 4) {
            // WPS: the device name is often the owner's name; serial numbers and UUIDs identify the device
            for (let a = q + 6; a + 4 <= q + 2 + l;) {
              const ty = (b[a] << 8) | b[a + 1], ln = Math.min((b[a + 2] << 8) | b[a + 3], q + 2 + l - a - 4), v = a + 4;
              if (ty === 0x1011 && ln) mapName(b, v, ln, 'host');
              else if (ty === 0x1042) for (let i = 0; i < ln; i++) b[v + i] = 0x30;
              else if (ty === 0x1047 || ty === 0x1048) for (let i = 0; i < ln; i++) b[v + i] = ((key >>> ((i & 3) * 8)) ^ 0x5a ^ i) & 255;
              a += 4 + ln;
            }
          }
          q += 2 + l;
        }
        if (sub === 2 && body + 10 <= end) mapMac(b, body + 4);
      }
    }
    let keep = b.length;
    if (type === 2 && !(fc1 & 0x40)) { const k = ipLayer(b, 0, lt); if (k >= 0) keep = k; }
    if (fcs && keep < b.length) b[fcsAt] &= ~0x10;
    if (fcs && keep === b.length) { const c = crc32(b, rl, end); b[end] = c & 255; b[end + 1] = (c >>> 8) & 255; b[end + 2] = (c >>> 16) & 255; b[end + 3] = c >>> 24; }
    return keep;
  }
  const P2 = {};
  function sumsValid(buf, lt) {
    if (!decodeFrame(buf, lt, P2) || !P2.ipv) return { ip: true, l4: true };
    const d = P2.d, ip = P2.ipOff, r = { ip: P2.ipv !== 4 || csum16(d, ip, ip + (d[ip] & 15) * 4) === 0xffff, l4: true };
    if ((P2.proto === 6 || P2.proto === 17) && !P2.frag && P2.l4end <= d.length) {
      const co = P2.l4 + (P2.proto === 6 ? 16 : 6);
      if (!(P2.proto === 17 && P2.ipv === 4 && u16(d, co) === 0)) { let ps = P2.ipv === 4 ? csum16(d, ip + 12, ip + 20, 0) : csum16(d, ip + 8, ip + 40, 0); ps += P2.proto + (P2.l4end - P2.l4); while (ps >> 16) ps = (ps & 0xffff) + (ps >> 16); r.l4 = csum16(d, P2.l4, P2.l4end, ps) === 0xffff; }
    }
    return r;
  }
  function fixSums(buf, lt, want) {
    if (!decodeFrame(buf, lt, P2) || !P2.ipv) return;
    const d = P2.d, ip = P2.ipOff;
    if (P2.ipv === 4 && want.ip) { d[ip + 10] = 0; d[ip + 11] = 0; const c = (~csum16(d, ip, ip + (d[ip] & 15) * 4)) & 0xffff; d[ip + 10] = c >> 8; d[ip + 11] = c & 255; }
    if ((P2.proto === 6 || P2.proto === 17) && want.l4 && P2.l4end <= d.length) {
      const co = P2.l4 + (P2.proto === 6 ? 16 : 6);
      d[co] = 0; d[co + 1] = 0; let ps = P2.ipv === 4 ? csum16(d, ip + 12, ip + 20, 0) : csum16(d, ip + 8, ip + 40, 0); ps += P2.proto + (P2.l4end - P2.l4); while (ps >> 16) ps = (ps & 0xffff) + (ps >> 16);
      let c = (~csum16(d, P2.l4, P2.l4end, ps)) & 0xffff; if (P2.proto === 17 && c === 0) c = 0xffff; d[co] = c >> 8; d[co + 1] = c & 255;
    }
  }
  function sipRebuild(b, lt) {
    if (lt === 127 || lt === 105 || !decodeFrame(b, lt, P) || P.proto !== 17 || P.frag || !P.ipv || P.pl < 0 || P.d !== b) return null;
    if ([53, 5353, 5355, 67, 68, 123, 161, 162, 500, 4500, 1812, 1813].some((x) => x === P.sport || x === P.dport) || P.plen <= 0) return null;
    const end = Math.min(b.length, P.l4end || b.length), np = sipText(b, P.pl, end);
    if (!np) return null;
    const out = new Uint8Array(P.pl + np.length + (b.length - end)); out.set(b.subarray(0, P.pl)); out.set(np, P.pl); out.set(b.subarray(end), P.pl + np.length);
    const ip = P.ipOff, ul = 8 + np.length;
    out[P.l4 + 4] = ul >> 8; out[P.l4 + 5] = ul & 255;
    if (P.ipv === 4) { const tl = (out[ip] & 15) * 4 + ul; out[ip + 2] = tl >> 8; out[ip + 3] = tl & 255; } else { out[ip + 4] = ul >> 8; out[ip + 5] = ul & 255; }
    fixSums(out, lt, sumsValid(b, lt));
    return out;
  }
  let rebuilt = false;
  function rewrite(d, lt) {
    let b = d.slice();
    rebuilt = false;
    { const r = sipRebuild(b, lt); if (r) { b = r; rebuilt = true; } }
    let keep = b.length;
    try {
      if (lt === 127 || lt === 105) keep = wlan(b, lt);
      else {
        if (lt === 1 && b.length >= 14) { mapMac(b, 0); mapMac(b, 6); }
        else if (lt === 113 && b.length >= 16 && u16(b, 4) === 6) mapMac(b, 6);
        else if (lt === 276 && b.length >= 20 && b[11] === 6) mapMac(b, 12);
        const k = ipLayer(b, 0, lt); if (k >= 0) keep = k;
      }
    } catch (e) { /* leave the frame as rewritten so far */ }
    return keep < b.length ? b.subarray(0, keep) : b;
  }
  // ---- pcapng writer
  const out = [], ifs = new Map();
  const blk = (type, body) => { const len = 12 + body.length; const a = new Uint8Array(len), v = new DataView(a.buffer); v.setUint32(0, type, true); v.setUint32(4, len, true); a.set(body, 8); v.setUint32(len - 4, len, true); return a; };
  const optB = (code, bytes) => { const l = bytes.length, pad = (4 - (l % 4)) % 4, a = new Uint8Array(4 + l + pad), v = new DataView(a.buffer); v.setUint16(0, code, true); v.setUint16(2, l, true); a.set(bytes, 4); return a; };
  const cat = (arr) => { const n = arr.reduce((s, x) => s + x.length, 0), a = new Uint8Array(n); let o = 0; for (const x of arr) { a.set(x, o); o += x.length; } return a; };
  { const h = new Uint8Array(16), v = new DataView(h.buffer); v.setUint32(0, 0x1a2b3c4d, true); v.setUint16(4, 1, true); v.setUint16(6, 0, true); v.setInt32(8, -1, true); v.setInt32(12, -1, true);
    out.push(blk(0x0a0d0d0a, cat([h, optB(4, new TextEncoder().encode('PcapTriage sanitizer')), new Uint8Array(4)]))); }
  let frames = 0, bytes = 0;
  const onFrame = (ts, d, orig, lt, iface, com) => {
    let id = ifs.get(iface + ':' + lt);
    if (id === undefined) {
      id = ifs.size; ifs.set(iface + ':' + lt, id);
      const h = new Uint8Array(8), v = new DataView(h.buffer); v.setUint16(0, lt, true); v.setUint32(4, 262144, true);
      out.push(blk(1, cat([h, optB(9, new Uint8Array([9])), new Uint8Array(4)])));
    }
    const pkt = rewrite(d, lt);
    // a text rewrite changed the frame length: the original length follows it (stripping keeps the original length)
    if (rebuilt && orig === d.length) orig = pkt.length; else if (rebuilt) orig += pkt.length - d.length;
    const ns = BigInt(Math.round(ts * 1e6)) * 1000n;
    const h = new Uint8Array(20), v = new DataView(h.buffer);
    v.setUint32(0, id, true); v.setUint32(4, Number(ns >> 32n), true); v.setUint32(8, Number(ns & 0xffffffffn), true); v.setUint32(12, pkt.length, true); v.setUint32(16, orig, true);
    const pad = new Uint8Array((4 - (pkt.length % 4)) % 4);
    const parts = [h, pkt, pad];
    if (keepComments && com) parts.push(optB(1, new TextEncoder().encode(com)), new Uint8Array(4));
    out.push(blk(6, cat(parts)));
    frames++; bytes += pkt.length;
  };
  const info = {};
  const reader = new CaptureStream(onFrame, info);
  return {
    push: (chunk, final) => reader.push(chunk, final),
    finish: () => ({
      parts: out, frames, bytes,
      mapping: { note: 'Original to sanitized values. Keep this file private: it reverses the sanitizing.', mac: Object.fromEntries(Array.from(maps.mac).map(([k, v]) => [k, v.map((x) => x.toString(16).padStart(2, '0')).join(':')])),
        ipv4_24: Object.fromEntries(Array.from(maps.ip).filter(([k]) => k.includes('.')).map(([k, v]) => [k + '.x', v.join('.') + '.x'])), names: Object.fromEntries(Array.from(maps.name).map(([k, v]) => [k, String.fromCharCode(...v)])) },
    }),
  };
}

async function sanitizeStream(read, opts, progress, total) {
  const S = sanitizer(opts);
  let fed = 0;
  let parts = [], size = 0;
  const flush = (final) => { const m = new Uint8Array(size); let o = 0; for (const x of parts) { m.set(x, o); o += x.length; } parts = []; size = 0; S.push(m, final); };
  for (;;) { const { done, value } = await read(); if (done) break; parts.push(value); size += value.length; fed += value.length; if (size >= 16 << 20) { flush(false); if (progress && total) progress(Math.min(0.99, fed / total)); } }
  flush(true);
  return S.finish();
}
