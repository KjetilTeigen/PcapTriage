// Control plane, gateway redundancy, spanning tree, authentication and application error replies.
// Every parser is bounds-checked; a malformed packet is skipped, never fatal.

const BGP_ERR = {
  1: ['Message header error', { 1: 'connection not synchronised', 2: 'bad message length', 3: 'bad message type' }],
  2: ['OPEN message error', { 1: 'unsupported version number', 2: 'bad peer AS', 3: 'bad BGP identifier', 4: 'unsupported optional parameter', 6: 'unacceptable hold time', 7: 'unsupported capability', 11: 'role mismatch' }],
  3: ['UPDATE message error', { 1: 'malformed attribute list', 2: 'unrecognised well-known attribute', 3: 'missing well-known attribute', 4: 'attribute flags error', 5: 'attribute length error', 6: 'invalid ORIGIN', 8: 'invalid NEXT_HOP', 9: 'optional attribute error', 10: 'invalid network field', 11: 'malformed AS_PATH' }],
  4: ['Hold timer expired', {}], 5: ['Finite state machine error', {}], 6: ['Cease', { 1: 'maximum number of prefixes reached', 2: 'administrative shutdown', 3: 'peer de-configured', 4: 'administrative reset', 5: 'connection rejected', 6: 'other configuration change', 7: 'connection collision resolution', 8: 'out of resources', 9: 'hard reset' }],
  7: ['ROUTE-REFRESH message error', {}],
};
const BFD_DIAG = { 0: 'no diagnostic', 1: 'control detection time expired', 2: 'echo function failed', 3: 'neighbor signaled session down', 4: 'forwarding plane reset', 5: 'path down', 6: 'concatenated path down', 7: 'administratively down', 8: 'reverse concatenated path down', 9: 'mis-connectivity defect' };
const EAP_TYPES = { 1: 'Identity', 4: 'EAP-MD5', 6: 'GTC', 13: 'EAP-TLS', 17: 'LEAP', 21: 'EAP-TTLS', 25: 'PEAP', 26: 'EAP-MSCHAPv2', 43: 'EAP-FAST', 52: 'EAP-PWD' };
const SMB_ERR = {
  0xC000006D: ['STATUS_LOGON_FAILURE', 'auth'], 0xC000006A: ['STATUS_WRONG_PASSWORD', 'auth'], 0xC0000064: ['STATUS_NO_SUCH_USER', 'auth'], 0xC0000072: ['STATUS_ACCOUNT_DISABLED', 'auth'],
  0xC0000234: ['STATUS_ACCOUNT_LOCKED_OUT', 'auth'], 0xC0000071: ['STATUS_PASSWORD_EXPIRED', 'auth'], 0xC000015B: ['STATUS_LOGON_TYPE_NOT_GRANTED', 'auth'], 0xC000006E: ['STATUS_ACCOUNT_RESTRICTION', 'auth'],
  0xC0000022: ['STATUS_ACCESS_DENIED', 'deny'], 0xC00000CC: ['STATUS_BAD_NETWORK_NAME', 'err'], 0xC0000043: ['STATUS_SHARING_VIOLATION', 'err'], 0xC000007F: ['STATUS_DISK_FULL', 'err'],
};
const L2TP_STOP = { 1: 'general request to clear the tunnel', 2: 'general error', 3: 'control channel already exists', 4: 'requester is not authorized', 5: 'protocol version not supported', 6: 'requester is being shut down', 7: 'finite state machine error' };
const L2TP_CDN = { 1: 'lost carrier', 2: 'general error', 3: 'administrative reasons', 4: 'temporary lack of facilities', 5: 'permanent lack of facilities', 6: 'invalid destination', 7: 'no carrier', 8: 'busy', 9: 'no dial tone', 10: 'timeout', 11: 'invalid framing', 13: 'session not found', 14: 'administrative reasons' };
const LDP_ST = { 2: 'bad LDP identifier', 3: 'bad protocol version', 4: 'bad PDU length', 5: 'unknown message type', 6: 'bad message length', 7: 'unknown TLV', 8: 'bad TLV length', 9: 'malformed TLV value', 10: 'hold timer expired', 11: 'shutdown', 12: 'loop detected', 13: 'unknown FEC', 14: 'no route', 15: 'no label resources', 17: 'session rejected: no hello', 18: 'session rejected: advertisement mode', 19: 'session rejected: max PDU length', 20: 'session rejected: label range', 21: 'keepalive timer expired' };
const NFS_ERR = { 1: 'NFS3ERR_PERM', 13: 'NFS3ERR_ACCES', 2: 'NFS3ERR_NOENT', 70: 'NFS3ERR_STALE', 28: 'NFS3ERR_NOSPC', 30: 'NFS3ERR_ROFS' };
const RPC_AUTH = { 1: 'bad credentials', 2: 'client must begin a new session', 3: 'bad verifier', 4: 'verifier expired', 5: 'rejected for security reasons', 6: 'too weak', 13: 'RPCSEC_GSS credential problem', 14: 'RPCSEC_GSS context problem' };

class CtrlAnalyzer {
  constructor(ctx) {
    this.ctx = ctx;
    this.seen = { routing: 0, redund: 0, auth: 0, apperr: 0 };
    this.ospf = new Map(); this.ospfDbd = new Map();
    this.eigrp = new Map();
    this.bgp = new Map(); this.bgpBuf = new Map(); this.bgpSyn = new Map(); this.bgpPfx = new Map();
    this.bfd = new Map();
    this.fhrp = new Map();
    this.stp = new Map(); this.stpTc = 0; this.stpTcn = 0;
    this.rip = new Map();
    this.ldp = []; this.ldpBuf = new Map();
    this.eap = new Map();
    this.radius = new Map(); this.radReq = new Map();
    this.ppp = { chapFail: 0, chapOk: 0, papNak: 0, papAck: 0, lcpRejAuth: 0, lcpNakAuth: 0, term: 0, first: null, msgs: [] };
    this.l2tp = [];
    this.app = new Map();
    this.drops = [];
    this.isis = new Map();
  }
  safe(fn) { try { fn(); } catch (e) { /* malformed packet: skip */ } }

  // ---------------------------------------------------------------- raw link types (PPP)
  raw(d, lt, ts, n) {
    if (lt !== 9 && lt !== 50 && lt !== 204) return;
    this.safe(() => {
      let o = lt === 204 ? 1 : 0;
      if (d[o] === 0xff && d[o + 1] === 0x03) o += 2;
      let proto = d[o]; if (!(proto & 1)) { proto = u16(d, o); o += 2; } else o += 1;
      this.pppCtl(proto, d, o, ts, n);
    });
  }
  pppCtl(proto, d, o, ts, n) {
    if (proto !== 0xc223 && proto !== 0xc023 && proto !== 0xc021) return;
    const P = this.ppp, code = d[o];
    this.seen.auth++;
    if (P.first === null) P.first = ts;
    if (proto === 0xc223) {
      if (code === 4) { P.chapFail++; const len = u16(d, o + 2); P.msgs.push(['CHAP Failure', ascii(d, o + 4, Math.max(0, Math.min(len - 4, 80))), ts, n]); }
      else if (code === 3) P.chapOk++;
    } else if (proto === 0xc023) {
      if (code === 3) { P.papNak++; const ml = d[o + 4]; P.msgs.push(['PAP Authenticate-Nak', ascii(d, o + 5, Math.min(ml || 0, 80)), ts, n]); }
      else if (code === 2) P.papAck++;
    } else if (proto === 0xc021) {
      if (code === 3 || code === 4) {
        const len = u16(d, o + 2);
        for (let q = o + 4; q + 2 <= o + len && q + 2 <= d.length;) {
          const t = d[q], l = d[q + 1]; if (l < 2) break;
          if (t === 3) { if (code === 4) P.lcpRejAuth++; else P.lcpNakAuth++; P.msgs.push([code === 4 ? 'LCP Configure-Reject of the authentication protocol' : 'LCP Configure-Nak of the authentication protocol', '', ts, n]); }
          q += l;
        }
      } else if (code === 5) P.term++;
    }
  }

  // ---------------------------------------------------------------- non-IP frames
  l2(p, ts, n) {
    const d = p.d, o = p.l2off;
    this.safe(() => {
      if (p.etype === 0x888e) { if (!p.wlan) this.eapol(p, d, o, ts, n); }
      else if (p.etype === 0x8864) { const pl = o + 6; this.pppCtl(u16(d, pl), d, pl + 2, ts, n); }
      else if (p.etype <= 1500 && o + 3 <= d.length) {
        const dsap = d[o], ssap = d[o + 1];
        if (dsap === 0x42 && ssap === 0x42) this.bpdu(p, d, o + 3, ts, n, -1);
        else if (dsap === 0xaa && d[o + 2] === 0x03 && d[o + 3] === 0x00 && d[o + 4] === 0x00 && d[o + 5] === 0x0c && u16(d, o + 6) === 0x010b) this.bpdu(p, d, o + 8, ts, n, p.vlan);
        else if (dsap === 0xfe && ssap === 0xfe) this.isisPdu(p, d, o + 3, ts, n);
      }
    });
  }
  eapol(p, d, o, ts, n) {
    if (d[o + 1] !== 0 || o + 8 > d.length) return;
    this.seen.auth++;
    const code = d[o + 4], type = d[o + 8];
    const grp = p.dmac && (parseInt(p.dmac.slice(0, 2), 16) & 1);
    if (code === 2) this.lastSup = p.smac;
    const sup = code === 2 ? p.smac : grp ? (this.lastSup || p.dmac) : p.dmac;
    const E = getOr(this.eap, sup, () => ({ mac: sup, fail: 0, ok: 0, types: new Map(), auth: null, ts: [], n: [] }));
    if (code === 1 || code === 2) { if (type && type !== 1 && type !== 3) inc(E.types, EAP_TYPES[type] || 'EAP type ' + type); if (code === 1) E.auth = p.smac; }
    else if (code === 3) E.ok++;
    else if (code === 4) { E.fail++; E.ts.push(ts); E.n.push(n); }
  }
  bpdu(p, d, o, ts, n, vlan) {
    if (u16(d, o) !== 0) return;
    this.seen.redund++;
    const type = d[o + 3];
    if (type === 0x80) { this.stpTcn++; return; }
    if (o + 35 > d.length) return;
    const flags = d[o + 4];
    const rootPri = u16(d, o + 5), root = (rootPri >> 12) * 4096 + ' / ' + mac(d, o + 7);
    const bridge = mac(d, o + 19);
    const key = vlan >= 0 ? 'VLAN ' + vlan : p.vlan >= 0 ? 'VLAN ' + p.vlan : 'CST';
    const S = getOr(this.stp, key, () => ({ key, roots: [], tc: 0, bridges: new Set(), ver: d[o + 2] }));
    S.bridges.add(bridge);
    if (flags & 1) { S.tc++; this.stpTc++; }
    const rid = rootPri + ' ' + mac(d, o + 7);
    if (!S.roots.length || S.roots[S.roots.length - 1].id !== rid) S.roots.push({ id: rid, label: root, ts, n, from: p.smac });
  }
  isisPdu(p, d, o, ts, n) {
    if (d[o] !== 0x83) return;
    this.seen.routing++;
    const hl = d[o + 1], type = d[o + 4] & 0x1f;
    if (type !== 15 && type !== 16 && type !== 17) return;
    const sys = mac(d, o + 9).replace(/:/g, '');
    const I = getOr(this.isis, sys + '|' + type, () => ({ sys, type, areas: new Set(), smac: p.smac, n: 0, ts }));
    I.n++;
    for (let q = o + hl; q + 2 <= d.length;) {
      const t = d[q], l = d[q + 1];
      if (t === 1) for (let a = q + 2; a < q + 2 + l;) { const al = d[a]; I.areas.add(Array.from(d.subarray(a + 1, a + 1 + al)).map((x) => x.toString(16).padStart(2, '0')).join('')); a += al + 1; }
      q += l + 2;
    }
  }

  // ---------------------------------------------------------------- IP packets (non-TCP payload parsing)
  ip(p, ts, n) {
    const d = p.d, o = p.l4;
    this.safe(() => {
      if (p.proto === 89) this.ospfPkt(p, d, o, ts, n);
      else if (p.proto === 88) this.eigrpPkt(p, d, o, ts, n);
      else if (p.proto === 112) this.vrrp(p, d, o, ts, n);
      else if (p.proto === 115) { if (u32(d, o) === 0) this.l2tpCtl(p, d, o + 4, ts, n, 3); }
      else if (p.proto === 17 && p.pl > 0) {
        const pl = p.pl, sp = p.sport, dp = p.dport;
        if (dp === 3784 || dp === 4784) this.bfdPkt(p, d, pl, ts, n);
        else if (dp === 1985 || dp === 2029) this.hsrp(p, d, pl, ts, n);
        else if (dp === 3222) { this.seen.redund++; }
        else if (sp === 520 || sp === 521) this.ripPkt(p, d, pl, ts, n);
        else if (dp === 1812 || dp === 1645 || sp === 1812 || sp === 1645) this.radiusPkt(p, d, pl, ts, n);
        else if (dp === 1701 || sp === 1701) this.l2tpUdp(p, d, pl, ts, n);
        else if (sp === 2049 || sp === 111) this.rpcReply(p, d, pl, p.plen, ts, n, false);
      }
    });
  }
  ospfPkt(p, d, o, ts, n) {
    const ver = d[o], type = d[o + 1];
    if (ver !== 2 && ver !== 3) return;
    this.seen.routing++;
    const rid = ip4(d, o + 4), area = ip4(d, o + 8);
    const seg = (ver === 3 ? 'v3|' + d[o + 14] + '|' : 'v2|') + (p.vlan >= 0 ? p.vlan : '') + '|' + (ver === 2 && type === 1 ? '' : '');
    if (type === 1) {
      let mask = null, hello, dead, opts, dr, bdr, nb = [], q;
      if (ver === 2) { mask = ip4(d, o + 24); hello = u16(d, o + 28); opts = d[o + 30]; dead = u32(d, o + 32); dr = ip4(d, o + 36); bdr = ip4(d, o + 40); q = o + 44; }
      else { opts = d[o + 21] << 16 | d[o + 22] << 8 | d[o + 23]; hello = u16(d, o + 24); dead = u16(d, o + 26); dr = ip4(d, o + 28); bdr = ip4(d, o + 32); q = o + 36; }
      const end = o + u16(d, o + 2);
      for (; q + 4 <= end && q + 4 <= d.length; q += 4) nb.push(ip4(d, q));
      const segKey = ver === 2 && mask ? 'v2|' + (p.vlan >= 0 ? p.vlan + '|' : '') + ((ip4num(p.src) & ip4num(mask)) >>> 0) + '/' + mask : seg;
      const R = getOr(this.ospf, segKey + '|' + rid, () => ({ areas: new Set(), seg: segKey, ver, rid, src: p.src, area, mask, hello, dead, opts, auth: ver === 2 ? u16(d, o + 14) : null, dr: new Set(), nb: new Set(), first: ts, last: ts, n: 0, firstN: n, dst: p.dst }));
      R.n++; R.last = ts; R.dr.add(dr); R.areas.add(area); for (const x of nb) R.nb.add(x);
      if (R.hello !== hello || R.dead !== dead || R.area !== area || R.mask !== mask) { R.changed = true; R.hello = hello; R.dead = dead; R.area = area; R.mask = mask; }
    } else if (type === 2) {
      const mtu = ver === 2 ? u16(d, o + 24) : u16(d, o + 20);
      const fl = ver === 2 ? d[o + 27] : d[o + 23];
      const D = getOr(this.ospfDbd, rid, () => ({ rid, src: p.src, mtu, init: 0, n: 0, first: ts, firstN: n, ver }));
      D.n++; D.mtu = mtu; if (fl & 4) D.init++;
    }
  }
  eigrpPkt(p, d, o, ts, n) {
    if (d[o] !== 2) return;
    this.seen.routing++;
    const op = d[o + 1], as = u16(d, o + 18);
    const E = getOr(this.eigrp, p.src, () => ({ src: p.src, ver: p.ipv, as: new Set(), k: null, hold: null, auth: null, hello: 0, updates: 0, acks: 0, mc: 0, uc: 0, first: ts, last: ts, firstN: n }));
    E.as.add(as); E.last = ts;
    if (op === 5) {
      E.hello++;
      if (u32(d, o + 12)) E.acks++;
      // unicast hellos with an ack number are acknowledgements, not static-neighbour hellos
      if (isMulticastIP(p.dst)) E.mc++; else if (!u32(d, o + 12)) E.uc++;
    } else if (op === 1 || op === 3 || op === 4) E.updates++;
    for (let q = o + 20; q + 4 <= d.length;) {
      const t = u16(d, q), l = u16(d, q + 2); if (l < 4) break;
      if (t === 1 && l >= 12) { E.k = Array.from(d.subarray(q + 4, q + 10)).join(','); E.hold = u16(d, q + 10); }
      else if (t === 2) E.auth = u16(d, q + 4) === 2 ? 'MD5' : u16(d, q + 4) === 3 ? 'HMAC-SHA-256' : 'type ' + u16(d, q + 4);
      q += l;
    }
  }
  bfdPkt(p, d, o, ts, n) {
    const v = d[o] >> 5; if (v !== 1) return;
    this.seen.routing++;
    const diag = d[o] & 0x1f, st = d[o + 1] >> 6, auth = !!(d[o + 1] & 0x04);
    const key = [p.src, p.dst].sort().join(' <-> ');
    const B = getOr(this.bfd, key, () => ({ key, n: 0, states: new Map(), up: false, auth: new Set(), diags: new Map(), downAfterUp: [], first: ts, firstN: n, lastSt: new Map() }));
    B.n++; inc(B.states, st); if (auth) B.auth.add(p.src);
    if (st === 3) B.up = true;
    if (diag) inc(B.diags, diag);
    const prev = B.lastSt.get(p.src);
    if (prev === 3 && st !== 3 && st !== 0 && diag !== 7) B.downAfterUp.push({ src: p.src, st, diag, ts, n });
    B.lastSt.set(p.src, st);
  }
  hsrp(p, d, o, ts, n) {
    this.seen.redund++;
    let ver, op, state, group, prio, vip;
    if (d[o] === 0 && p.dport === 1985 && p.plen >= 20 && d[o + 3] !== undefined && (d[o + 2] <= 16)) {
      ver = 1; op = d[o + 1]; state = d[o + 2]; prio = d[o + 5]; group = d[o + 6]; vip = ip4(d, o + 16);
    } else if (d[o] === 1) {
      ver = 2; op = d[o + 3]; state = d[o + 4]; group = u16(d, o + 6); prio = u32(d, o + 14); vip = d[o + 5] === 4 ? ip4(d, o + 26) : 'IPv6';
    } else return;
    const key = 'HSRP v' + ver + ' group ' + group;
    this.fhrpObs(key, 'HSRP', p.src, ver === 2 ? state === 6 : state === 16, ts, n, { prio, vip, op });
  }
  vrrp(p, d, o, ts, n) {
    const ver = d[o] >> 4, vrid = d[o + 1], prio = d[o + 2];
    if (ver !== 2 && ver !== 3) return;
    this.seen.redund++;
    this.fhrpObs('VRRP v' + ver + ' VRID ' + vrid, 'VRRP', p.src, prio !== 0, ts, n, { prio, op: prio === 0 ? 2 : 0 });
  }
  fhrpObs(key, kind, src, active, ts, n, x) {
    const F = getOr(this.fhrp, key, () => ({ key, kind, actives: [], speakers: new Map(), resign: 0, coup: 0, vip: x.vip }));
    F.speakers.set(src, x.prio);
    if (x.op === 1) F.coup++;
    if (x.op === 2) F.resign++;
    if (active && (!F.actives.length || F.actives[F.actives.length - 1].src !== src)) F.actives.push({ src, ts, n, prio: x.prio });
  }
  ripPkt(p, d, o, ts, n) {
    const cmd = d[o], ver = d[o + 1];
    if (cmd !== 2) return;
    this.seen.routing++;
    const R = getOr(this.rip, p.src, () => ({ src: p.src, ver: p.sport === 521 ? 'RIPng' : 'RIPv' + ver, unreach: new Map(), resp: 0, first: ts }));
    R.resp++;
    if (p.sport === 521) {
      for (let q = o + 4; q + 20 <= o + p.plen; q += 20) if (d[q + 19] === 16) { const pf = ip6(d, q) + '/' + d[q + 18]; if (!R.unreach.has(pf)) R.unreach.set(pf, { ts, n }); }
    } else {
      for (let q = o + 4; q + 20 <= o + p.plen; q += 20) if (u32(d, q + 16) === 16) { const pf = ip4(d, q + 4) + (ver === 2 ? '/' + maskLen(ip4(d, q + 8)) : ''); if (!R.unreach.has(pf)) R.unreach.set(pf, { ts, n }); }
    }
  }
  radiusPkt(p, d, o, ts, n) {
    const code = d[o], id = d[o + 1], len = u16(d, o + 2);
    if (![1, 2, 3, 11].includes(code) || len < 20) return;
    this.seen.auth++;
    let user = null, msg = null;
    for (let q = o + 20; q + 2 <= o + Math.min(len, p.plen);) { const t = d[q], l = d[q + 1]; if (l < 2) break; if (t === 1) user = ascii(d, q + 2, l - 2); else if (t === 18) msg = ascii(d, q + 2, l - 2); q += l; }
    const srv = code === 1 ? p.dst : p.src, nas = code === 1 ? p.src : p.dst;
    const R = getOr(this.radius, srv, () => ({ srv, req: 0, acc: 0, rej: 0, chal: 0, users: new Map(), nas: new Set(), msgs: new Map(), ts: [], n: [], reqIds: new Map(), answered: new Set() }));
    R.nas.add(nas);
    if (code === 1) { R.req++; const k = nas + ':' + id; R.reqIds.set(k, user); if (user) getOr(R.users, user, () => ({ req: 0, rej: 0 })).req++; }
    else {
      const k = nas + ':' + id; R.answered.add(k);
      const u = R.reqIds.get(k);
      if (code === 2) R.acc++; else if (code === 11) R.chal++;
      else { R.rej++; R.ts.push(ts); R.n.push(n); if (u) getOr(R.users, u, () => ({ req: 0, rej: 0 })).rej++; if (msg) inc(R.msgs, msg); }
    }
  }
  l2tpUdp(p, d, o, ts, n) {
    const fl = u16(d, o);
    if (!(fl & 0x8000)) return;
    const ver = fl & 0x0f;
    let q = o + 2;
    if (fl & 0x4000) q += 2;
    q += ver === 3 ? 4 : 4;
    if (fl & 0x0800) q += 4;
    if (fl & 0x0200) q += 2 + u16(d, q);
    this.l2tpAvps(p, d, q, o + p.plen, ts, n, ver);
  }
  l2tpCtl(p, d, o, ts, n, ver) {
    const fl = u16(d, o); if (!(fl & 0x8000)) return;
    this.l2tpAvps(p, d, o + 12, p.l4end, ts, n, ver);
  }
  l2tpAvps(p, d, q, end, ts, n, ver) {
    this.seen.auth++;
    let mt = null, rc = null, ec = null, emsg = '';
    for (let g = 0; q + 6 <= end && g < 64; g++) {
      const l = u16(d, q) & 0x3ff; if (l < 6) break;
      const vend = u16(d, q + 2), t = u16(d, q + 4);
      if (vend === 0 && t === 0) mt = u16(d, q + 6);
      else if (vend === 0 && t === 1 && l >= 8) { rc = u16(d, q + 6); if (l >= 10) ec = u16(d, q + 8); if (l > 10) emsg = ascii(d, q + 10, Math.min(l - 10, 100)); }
      q += l;
    }
    if (mt === 4 || mt === 14) this.l2tp.push({ ver, type: mt === 4 ? 'StopCCN' : 'CDN', rc, ec, emsg, src: p.src, dst: p.dst, ts, n });
  }

  // ---------------------------------------------------------------- TCP: BGP, LDP and application error replies
  tcpSyn(p, ts, n) {
    if (!(p.sport === 179 || p.dport === 179)) return;
    this.seen.routing++;
    const key = [p.src, p.dst].sort().join(' <-> ');
    const S = getOr(this.bgpSyn, key, () => ({ key, syn: 0, synack: 0, rst: 0, md5: 0, first: ts, firstN: n }));
    const SYN = p.tcpFlags & 2, ACK = p.tcpFlags & 16, RST = p.tcpFlags & 4;
    if (SYN && !ACK) { S.syn++; if (p.md5) S.md5++; } else if (SYN && ACK) S.synack++;
    if (RST) S.rst++;
  }
  onTcpData(c, di, p, ts, n) {
    if (p.plen <= 0) return;
    this.safe(() => {
      if (p.sport === 179 || p.dport === 179) this.bgpData(c, di, p, ts, n);
      else if (p.sport === 646 || p.dport === 646) this.ldpData(c, di, p, ts, n);
      else this.appData(c, di, p, ts, n);
    });
  }
  stream(map, c, di, p) {
    const k = c; let st = map.get(k); if (!st) { st = [null, null]; map.set(k, st); }
    const chunk = p.d.subarray(p.pl, p.pl + p.plen);
    let b = st[di];
    if (b && b.length < 65536) { const m = new Uint8Array(b.length + chunk.length); m.set(b); m.set(chunk, b.length); b = m; } else b = chunk;
    st[di] = b;
    return { buf: b, done: (used) => { st[di] = used >= b.length ? null : b.slice(used); } };
  }
  bgpData(c, di, p, ts, n) {
    this.seen.routing++;
    const { buf, done } = this.stream(this.bgpBuf, c, di, p);
    let q = 0;
    while (q + 19 <= buf.length) {
      if (buf[q] !== 0xff || buf[q + 15] !== 0xff) { q++; continue; }
      const len = u16(buf, q + 16), type = buf[q + 18];
      if (len < 19 || len > 4096) { q++; continue; }
      if (q + len > buf.length) break;
      const key = [p.src, p.dst].sort().join(' <-> ');
      const B = getOr(this.bgp, key, () => ({ key, opens: new Map(), notes: [], updates: 0, keep: 0, first: ts, firstN: n }));
      if (type === 1) {
        let as = u16(buf, q + 20); const hold = u16(buf, q + 22), id = ip4(buf, q + 24);
        for (let r = q + 30, end = q + 29 + 1 + buf[q + 28]; r + 2 <= end;) {
          const pt = buf[r], pl = buf[r + 1];
          if (pt === 2) for (let s = r + 2; s + 2 <= r + 2 + pl;) { const cc = buf[s], cl = buf[s + 1]; if (cc === 65 && cl === 4) as = u32(buf, s + 2); s += cl + 2; }
          r += pl + 2;
        }
        B.opens.set(p.src, { as, hold, id, ts, n });
      } else if (type === 3) {
        B.notes.push({ from: p.src, to: p.dst, code: buf[q + 19], sub: buf[q + 20], ts, n });
      } else if (type === 2) {
        B.updates++;
        const wl = u16(buf, q + 19);
        const wd = this.bgpPrefixes(buf, q + 21, q + 21 + wl, 4);
        const al = u16(buf, q + 21 + wl), a0 = q + 23 + wl, a1 = a0 + al;
        const ann = this.bgpPrefixes(buf, a1, q + len, 4);
        for (let r = a0; r + 3 <= a1;) {
          const fl = buf[r], t = buf[r + 1], ext = fl & 0x10, l = ext ? u16(buf, r + 2) : buf[r + 2], v = r + (ext ? 4 : 3);
          if (t === 14) { const afi = u16(buf, v), nhl = buf[v + 3]; ann.push(...this.bgpPrefixes(buf, v + 4 + nhl + 1, v + l, afi === 2 ? 16 : 4)); }
          if (t === 15) { const afi = u16(buf, v); wd.push(...this.bgpPrefixes(buf, v + 3, v + l, afi === 2 ? 16 : 4)); }
          r = v + l;
        }
        for (const pf of wd) { const P = getOr(this.bgpPfx, pf, () => ({ pf, ann: 0, wd: 0, peers: new Set(), ts: [] })); P.wd++; P.peers.add(p.src); P.ts.push(ts); }
        for (const pf of ann) { const P = getOr(this.bgpPfx, pf, () => ({ pf, ann: 0, wd: 0, peers: new Set(), ts: [] })); P.ann++; P.peers.add(p.src); }
      } else if (type === 4) B.keep++;
      q += len;
    }
    done(q);
  }
  bgpPrefixes(b, s, e, alen) {
    const out = [];
    for (let q = s, g = 0; q < e && g < 4000; g++) {
      const bits = b[q]; const by = Math.ceil(bits / 8);
      if (bits > alen * 8 || q + 1 + by > e) break;
      const a = new Uint8Array(alen); a.set(b.subarray(q + 1, q + 1 + by));
      out.push((alen === 4 ? ip4(a, 0) : ip6(a, 0)) + '/' + bits);
      q += 1 + by;
    }
    return out;
  }
  ldpData(c, di, p, ts, n) {
    this.seen.routing++;
    const { buf, done } = this.stream(this.ldpBuf, c, di, p);
    let q = 0;
    while (q + 10 <= buf.length) {
      if (u16(buf, q) !== 1) { q++; continue; }
      const pl = u16(buf, q + 2); if (q + 4 + pl > buf.length) break;
      const lsr = ip4(buf, q + 4);
      for (let m = q + 10; m + 8 <= q + 4 + pl;) {
        const mt = u16(buf, m) & 0x7fff, ml = u16(buf, m + 2);
        if (mt === 0x0001 || mt === 0x0402 || mt === 0x0403) {
          const ev = { lsr, from: p.src, ts, n, type: mt === 1 ? 'Notification' : mt === 0x0402 ? 'Label Withdraw' : 'Label Release', status: null, pw: null };
          for (let t = m + 8; t + 4 <= m + 4 + ml;) {
            const tt = u16(buf, t) & 0x3fff, tl = u16(buf, t + 2);
            if (tt === 0x0300) { const raw = u32(buf, t + 4); if (raw & 0x80000000) ev.status = raw & 0x3fffffff; }
            if (tt === 0x096a) ev.pw = u32(buf, t + 4);
            t += 4 + tl;
          }
          this.ldp.push(ev);
        }
        m += 4 + ml;
      }
      q += 4 + pl;
    }
    done(q);
  }
  appRec(srv, cli, proto, kind) {
    const k = srv + '|' + proto;
    const A = getOr(this.app, k, () => ({ srv, proto, cli: new Set(), auth: [], deny: [], err: [], destr: [], replies: 0 }));
    if (cli) A.cli.add(cli);
    return A;
  }
  appData(c, di, p, ts, n) {
    const d = p.d, o = p.pl, len = p.plen;
    const fromSrv = c.client !== null ? di !== c.client : p.sport < p.dport;
    const srvPort = fromSrv ? p.sport : p.dport, srv = fromSrv ? p.src : p.dst, cli = fromSrv ? p.dst : p.src;
    const ev = (A, list, text) => { this.seen.apperr++; if (A[list].length < 50) A[list].push({ text: text.slice(0, 140), ts, n, cli }); };
    const line = () => ascii(d, o, Math.min(len, 300)).split(/\r?\n/)[0];
    // HTTP authentication failures on any port
    if (fromSrv && d[o] === 0x48 && d[o + 1] === 0x54 && d[o + 2] === 0x54 && d[o + 3] === 0x50 && d[o + 4] === 0x2f) {
      const m = /^HTTP\/\d\.\d (401|403|407)\b(.*)/.exec(line());
      if (m) ev(this.appRec(srv, cli, 'HTTP'), m[1] === '403' ? 'deny' : 'auth', m[1] + m[2]);
      return;
    }
    // plaintext line protocols
    if ([25, 587, 2525, 465].includes(srvPort) || [21].includes(srvPort)) {
      const proto = srvPort === 21 ? 'FTP' : 'SMTP';
      const A = this.appRec(srv, cli, proto); this.seen.auth++;
      if (!fromSrv) { A.lastCmd = (line().split(' ')[0] || '').toUpperCase(); return; }
      if (fromSrv) {
        for (const ln of ascii(d, o, Math.min(len, 1200)).split(/\r?\n/)) {
          const m = /^([245]\d\d)[ -](.*)/.exec(ln); if (!m) continue;
          A.replies++;
          const code = +m[1];
          const afterLogin = proto === 'FTP' ? ['PASS', 'USER', 'ACCT'].includes(A.lastCmd) : ['AUTH'].includes(A.lastCmd);
          if (code === 535 || (code === 530 && afterLogin) || (proto === 'SMTP' && code === 454 && A.lastCmd === 'AUTH')) ev(A, 'auth', ln);
          else if (code === 530) continue;
          else if (code >= 500 || (code >= 450 && code < 460)) ev(A, 'err', ln);
        }
      }
      return;
    }
    if (srvPort === 110) { const A = this.appRec(srv, cli, 'POP3'); this.seen.auth++; if (fromSrv) { const ln = line(); if (/^-ERR/.test(ln)) { A.replies++; ev(A, /auth|login|password|user|credential/i.test(ln) || A.lastCmd === 'PASS' || A.lastCmd === 'USER' ? 'auth' : 'err', ln); } } else A.lastCmd = (line().split(' ')[0] || '').toUpperCase(); return; }
    if (srvPort === 143) {
      const A = this.appRec(srv, cli, 'IMAP'); this.seen.auth++;
      A.tags = A.tags || new Map();
      if (!fromSrv) { for (const ln of ascii(d, o, Math.min(len, 600)).split(/\r?\n/)) { const m = /^(\S+) (\S+)/.exec(ln); if (m) A.tags.set(m[1], m[2].toUpperCase()); } }
      else for (const ln of ascii(d, o, Math.min(len, 2000)).split(/\r?\n/)) { const m = /^(\S+) (NO|BAD) (.*)/.exec(ln); if (m && m[1] !== '*') { const cmd = A.tags.get(m[1]) || ''; ev(A, cmd === 'LOGIN' || cmd === 'AUTHENTICATE' ? 'auth' : 'err', (cmd ? cmd + ': ' : '') + m[2] + ' ' + m[3]); } }
      return;
    }
    if (srvPort === 6379 && fromSrv) { const ln = line(); if (/^-(WRONGPASS|NOAUTH|ERR invalid password)/.test(ln)) ev(this.appRec(srv, cli, 'Redis'), 'auth', ln); else if (/^-/.test(ln)) ev(this.appRec(srv, cli, 'Redis'), 'err', ln); return; }
    if (srvPort === 514 && fromSrv && d[o] === 1) { ev(this.appRec(srv, cli, 'rsh'), 'deny', ascii(d, o + 1, Math.min(len - 1, 140)).trim()); return; }
    // MySQL
    if (srvPort === 3306) {
      const A = this.appRec(srv, cli, 'MySQL');
      for (let q = o, g = 0; q + 5 <= o + len && g < 20; g++) {
        const pl = d[q] | (d[q + 1] << 8) | (d[q + 2] << 16); const b0 = d[q + 4];
        if (fromSrv && b0 === 0xff && pl >= 3) { const code = d[q + 5] | (d[q + 6] << 8); const msg = ascii(d, q + 7 + (d[q + 7] === 0x23 ? 6 : 0), Math.min(pl - 3, 160)); ev(A, code === 1045 || code === 1044 || code === 1698 ? 'auth' : 'err', `error ${code}: ${msg}`); }
        if (!fromSrv && b0 === 0x03) { const qtxt = ascii(d, q + 5, Math.min(pl - 1, 200)); if (/^\s*(DROP|TRUNCATE)\s+(TABLE|DATABASE|SCHEMA)\b/i.test(qtxt)) ev(A, 'destr', qtxt.trim()); }
        if (!pl) break; q += 4 + pl;
      }
      return;
    }
    // PostgreSQL ErrorResponse
    if (srvPort === 5432 && fromSrv) {
      for (let q = o, g = 0; q + 5 <= o + len && g < 20; g++) {
        const t = d[q], l = u32(d, q + 1); if (l < 4) break;
        if (t === 0x45) { const f = {}; for (let r = q + 5; r < q + 1 + l && d[r];) { const k = String.fromCharCode(d[r]); let e = r + 1; while (e < d.length && d[e]) e++; f[k] = ascii(d, r + 1, e - r - 1); r = e + 1; } const A = this.appRec(srv, cli, 'PostgreSQL'); ev(A, /^28/.test(f.C || '') ? 'auth' : /^42501/.test(f.C || '') ? 'deny' : 'err', `${f.C || ''} ${f.M || ''}`); }
        q += 1 + l;
      }
      return;
    }
    // MongoDB: look for an errmsg string in the reply
    if (srvPort === 27017 && fromSrv) {
      const txt = ascii(d, o, Math.min(len, 4000));
      const i = txt.indexOf('errmsg');
      if (i >= 0) { const msg = txt.slice(i + 12, i + 140).replace(/[^\x20-\x7e]/g, ' ').trim().split('  ')[0]; { const kind = /not authorized|unauthorized/i.test(msg) ? 'deny' : /auth/i.test(msg) ? 'auth' : null; if (kind) ev(this.appRec(srv, cli, 'MongoDB'), kind, msg); } }
      return;
    }
    // SMB2 status codes
    if ((srvPort === 445 || srvPort === 139) && fromSrv) {
      for (let q = o, g = 0; q + 68 <= o + len && g < 10; g++) {
        const nb = (d[q + 1] << 16) | (d[q + 2] << 8) | d[q + 3];
        if (d[q + 4] === 0xfe && d[q + 5] === 0x53 && d[q + 6] === 0x4d && d[q + 7] === 0x42) {
          const st = (d[q + 12] | (d[q + 13] << 8) | (d[q + 14] << 16) | (d[q + 15] << 24)) >>> 0, cmd = d[q + 16];
          const e = SMB_ERR[st];
          if (e) ev(this.appRec(srv, cli, 'SMB'), e[1], `${e[0]} (${['NEGOTIATE', 'SESSION_SETUP', 'LOGOFF', 'TREE_CONNECT', 'TREE_DISCONNECT', 'CREATE', 'CLOSE', 'FLUSH', 'READ', 'WRITE'][cmd] || 'command ' + cmd})`);
        }
        if (!nb) break; q += 4 + nb;
      }
      return;
    }
    // iSCSI login response
    if (srvPort === 3260 && fromSrv && (d[o] & 0x3f) === 0x23 && len >= 48) {
      const cls = d[o + 36], det = d[o + 37];
      if (cls !== 0) ev(this.appRec(srv, cli, 'iSCSI'), cls === 2 && (det === 1 || det === 2) ? 'auth' : 'err', `login rejected: status class ${cls}, detail ${det}${cls === 2 && det === 1 ? ' (authentication failure)' : cls === 2 && det === 2 ? ' (authorization failure)' : ''}`);
      return;
    }
    // ONC RPC / NFS over TCP
    if ((srvPort === 2049 || srvPort === 111) && fromSrv) { this.rpcReply(p, d, o + 4, len - 4, ts, n, true, srv, cli); return; }
  }
  rpcReply(p, d, o, len, ts, n, tcp, srv, cli) {
    if (len < 24 || u32(d, o + 4) !== 1) return;
    srv = srv || p.src; cli = cli || p.dst;
    const A = this.appRec(srv, cli, 'NFS / RPC');
    const ev = (list, text) => { this.seen.apperr++; if (A[list].length < 50) A[list].push({ text, ts, n, cli }); };
    if (u32(d, o + 8) === 1) { const rs = u32(d, o + 12); if (rs === 1) ev('auth', 'RPC call denied: ' + (RPC_AUTH[u32(d, o + 16)] || 'authentication error ' + u32(d, o + 16))); else ev('err', 'RPC call denied: RPC version mismatch'); return; }
    const vl = u32(d, o + 16), as = u32(d, o + 20 + vl);
    if (as !== 0) { ev('err', 'RPC call not accepted: ' + (['', 'program unavailable', 'program version mismatch', 'procedure unavailable', 'garbage arguments', 'system error'][as] || 'accept status ' + as)); return; }
    const st = u32(d, o + 24 + vl);
    if (NFS_ERR[st] && (st === 1 || st === 13)) ev('deny', NFS_ERR[st]);
  }

  // ---------------------------------------------------------------- findings
  finish() {
    const ctx = this.ctx, add = (f) => ctx.add(Object.assign({ verify: ['Capture again after the change and confirm the messages are gone.'], times: [], rank: 0 }, f));
    const nm = (ip) => ctx.nm(ip);
    // OSPF: compare hello parameters between routers on the same segment
    const segs = new Map();
    for (const R of this.ospf.values()) getOr(segs, R.seg, () => []).push(R);
    for (const [seg, rs0] of segs) {
      // a capture across several links (an ABR in more than one area) cannot be compared as one segment
      const multi = rs0.some((r) => r.areas.size > 1);
      if (multi && rs0[0].ver === 3) continue;
      const rs = rs0;
      if (rs.length < 2) continue;
      const v = rs[0].ver === 3 ? 'OSPFv3' : 'OSPFv2';
      const diffs = [];
      for (const [k, lbl] of [['hello', 'hello interval'], ['dead', 'dead interval'], ['area', 'area'], ['mask', 'network mask'], ['auth', 'authentication type']]) {
        const vals = new Set(rs.map((r) => r[k])); if (vals.size > 1) diffs.push(`${lbl}: ${rs.map((r) => `${r.rid} ${k === 'auth' ? ['none', 'simple password', 'MD5', 'SHA'][r[k]] || r[k] : r[k]}`).join(' vs ')}`);
      }
      const e2 = rs[0].ver === 2 ? (r) => (r.opts & 0x02 ? 'E' : '') + (r.opts & 0x08 ? 'N' : '') : (r) => ((r.opts & 0x02) ? 'E' : '') + ((r.opts & 0x08) ? 'N' : '');
      if (new Set(rs.map(e2)).size > 1) diffs.push(`stub area flags (E/N options): ${rs.map((r) => `${r.rid} ${e2(r) || 'none'}`).join(' vs ')}`);
      const twoWay = rs.every((a) => rs.some((b) => b !== a && a.nb.has(b.rid)));
      const noneSee = rs.every((a) => !rs.some((b) => b !== a && a.nb.has(b.rid)));
      if (diffs.length) {
        add({ sev: 'HIGH', area: 'routing', domain: 'Routing / OSPF', owner: 'Network team', title: `${v} routers ${rs.map((r) => r.rid).join(' and ')} cannot form an adjacency: ${diffs[0].split(':')[0]} mismatch`,
          summary: `${v} routers on the same link must agree on hello and dead intervals, area, network mask (on broadcast links), stub flags and authentication. These differ, so the routers ignore each other's hellos.`,
          affected: rs.map((r) => r.src), evidence: diffs.concat(rs.map((r) => `${r.rid} (${r.src}): ${r.n} hellos, lists neighbours ${Array.from(r.nb).join(', ') || 'none'}`)),
          cause: 'Interface or area configuration differs between the two routers.', fix: ['Make the listed OSPF parameters identical on both interfaces (ip ospf hello-interval / dead-interval, area type, mask, authentication).'], filter: 'ospf.msg.hello', times: [rs[0].first] });
      } else if (noneSee && rs.every((r) => r.n >= 3)) {
        add({ sev: 'HIGH', area: 'routing', domain: 'Routing / OSPF', owner: 'Network team', title: `${v} routers ${rs.map((r) => r.rid).join(' and ')} never see each other (no 2-way state)`,
          summary: 'Both routers send hellos on the link, but neither lists the other as a neighbour. The hellos are discarded on receipt: usually an authentication key mismatch, or an ACL or filter in the path.',
          affected: rs.map((r) => r.src), evidence: rs.map((r) => `${r.rid} (${r.src}): ${r.n} hellos, authentication type ${['none', 'simple password', 'MD5', 'SHA'][r.auth] ?? '-'}, neighbours listed: none`),
          cause: 'Authentication key mismatch, or hellos filtered.', fix: ['Compare the OSPF authentication keys and key IDs on both sides.', 'Check ACLs and control-plane policing on the link.'], filter: 'ospf', times: [rs[0].first] });
      }
      // network type mismatch: one side elects a DR, the other never does
      const drUser = rs.filter((r) => Array.from(r.dr).some((x) => x !== '0.0.0.0')), noDr = rs.filter((r) => r.n >= 3 && Array.from(r.dr).every((x) => x === '0.0.0.0'));
      if (twoWay && drUser.length && noDr.length) {
        add({ sev: 'MEDIUM', area: 'routing', domain: 'Routing / OSPF', owner: 'Network team', title: `${v} network type mismatch on the link between ${drUser[0].rid} and ${noDr[0].rid} (broadcast vs point-to-point)`,
          summary: 'One router elects a designated router (broadcast or non-broadcast network type) while the other never does (point-to-point). The adjacency can come up, but the routers describe the link differently and routes through it can be missing.',
          affected: rs.map((r) => r.src), evidence: rs.map((r) => `${r.rid}: DR field ${Array.from(r.dr).join(', ')}`), cause: 'ip ospf network type differs between the two interfaces.', fix: ['Set the same OSPF network type on both interfaces.'], filter: 'ospf.msg.hello', times: [rs[0].first] });
      }
    }
    // OSPF MTU mismatch from DBD packets
    const dbds = Array.from(this.ospfDbd.values());
    for (const ver of [2, 3]) {
      const ds = dbds.filter((x) => x.ver === ver);
      if (ds.length >= 2 && new Set(ds.map((x) => x.mtu)).size > 1) {
        add({ sev: 'HIGH', area: 'routing', domain: 'Routing / OSPF', owner: 'Network team', title: `OSPF${ver === 3 ? 'v3' : ''} adjacency stuck in ExStart/Exchange: interface MTU ${ds.map((x) => x.mtu).join(' vs ')}`,
          summary: 'Database description packets carry the interface MTU. A router rejects DBD packets that advertise a larger MTU than its own, so the database exchange keeps restarting and the adjacency never reaches Full.',
          affected: ds.map((x) => x.src), evidence: ds.map((x) => `${x.rid} (${x.src}): MTU ${x.mtu}, ${x.n} DBD packets, ${x.init} with the Init bit (restarts)`),
          cause: 'Different IP MTU on the two interfaces.', fix: ['Make the IP MTU equal on both interfaces (or use ip ospf mtu-ignore as a temporary workaround).'], filter: 'ospf.msg.dbdesc', times: [ds[0].first] });
      }
    }
    // EIGRP
    const es = Array.from(this.eigrp.values());
    for (const ver of [4, 6]) {
      const e = es.filter((x) => x.ver === ver && x.hello);
      if (e.length < 2) continue;
      const lbl = ver === 6 ? 'EIGRP for IPv6' : 'EIGRP';
      const asSet = new Set(e.map((x) => Array.from(x.as).join('/'))), kSet = new Set(e.map((x) => x.k)), auSet = new Set(e.map((x) => x.auth || 'none'));
      const base = { area: 'routing', domain: 'Routing / EIGRP', owner: 'Network team', affected: e.map((x) => x.src), filter: 'eigrp', times: [e[0].first] };
      const ev = e.map((x) => `${x.src}: AS ${Array.from(x.as).join('/')}, K-values ${x.k || '-'}, hold ${x.hold ?? '-'} s, authentication ${x.auth || 'none'}, ${x.hello} hellos (${x.uc ? x.uc + ' unicast' : 'multicast'}), ${x.updates} update/query/reply packets`);
      if (asSet.size > 1) add({ ...base, sev: 'HIGH', title: `${lbl} AS number mismatch: ${e.map((x) => x.src + ' AS ' + Array.from(x.as).join('/')).join(', ')}`, summary: 'EIGRP neighbours must use the same autonomous system number; routers in different AS numbers ignore each other.', evidence: ev, cause: 'router eigrp <AS> differs.', fix: ['Use the same EIGRP AS number on both routers.'] });
      else if (kSet.size > 1) add({ ...base, sev: 'HIGH', title: `${lbl} K-value mismatch between ${e.map((x) => x.src).join(' and ')}`, summary: 'EIGRP neighbours with different metric weights (K-values) refuse the adjacency ("K-value mismatch").', evidence: ev, cause: 'metric weights configured differently.', fix: ['Use the same metric weights on all EIGRP routers in the AS.'] });
      else if (auSet.size > 1) add({ ...base, sev: 'HIGH', title: `${lbl} authentication differs between ${e.map((x) => x.src).join(' and ')}`, summary: 'One router authenticates its EIGRP packets with a different method, or not at all, so the other drops them.', evidence: ev, cause: 'Authentication mode or key chain differs.', fix: ['Configure the same authentication mode and key chain on both interfaces.'] });
      else if (e.some((x) => x.uc) && e.some((x) => !x.uc)) add({ ...base, sev: 'HIGH', title: `${lbl} static neighbour configured on one side only`, summary: 'One router sends unicast hellos (static neighbor command) while the other sends multicast. A router with a static neighbour on an interface ignores multicast hellos there, so no adjacency forms.', evidence: ev, cause: 'neighbor statement on one router only.', fix: ['Configure the static neighbor on both routers, or on neither.'] });
      else if (e.every((x) => !x.updates && x.hello >= 2) && (e.some((x) => x.auth) || e.every((x) => x.last - x.first > 10))) add({ ...base, sev: 'HIGH', title: `${lbl} routers ${e.map((x) => x.src).join(' and ')} exchange hellos but never routes`, summary: 'Hellos flow both ways, but no update packets are ever exchanged, so the adjacency never completes. With authentication configured this is typically a key mismatch.', evidence: ev, cause: e.some((x) => x.auth) ? 'Authentication key mismatch (both sides authenticate, keys differ).' : 'Adjacency fails during initialisation.', fix: ['Compare the key chains and key IDs on both routers.', 'Check the EIGRP neighbour log on both routers.'] });
    }
    // IS-IS L1 area mismatch
    const l1 = Array.from(this.isis.values()).filter((x) => x.type === 15 || x.type === 17);
    if (l1.length >= 2) { const areas = new Set(l1.map((x) => Array.from(x.areas).sort().join(','))); if (areas.size > 1 && l1.every((a) => l1.every((b) => a === b || !Array.from(a.areas).some((z) => b.areas.has(z))))) add({ sev: 'HIGH', area: 'routing', domain: 'Routing / IS-IS', owner: 'Network team', title: `IS-IS level-1 routers in different areas: ${l1.map((x) => x.sys + ' area ' + Array.from(x.areas).join('/')).join(', ')}`, summary: 'Level-1 adjacencies only form between routers that share an area address. These routers have no area in common, so they cannot become L1 neighbours.', affected: l1.map((x) => x.smac), evidence: l1.map((x) => `system ${x.sys}: area ${Array.from(x.areas).join(', ')}, ${x.n} level-1 hellos`), cause: 'NET area part differs.', fix: ['Correct the NET on one router, or use level-2 between areas.'], filter: 'isis' }); }
    // IS-IS network type mismatch: point-to-point hellos on one side, LAN hellos on the other
    const isAll = Array.from(this.isis.values()), p2p = isAll.filter((x) => x.type === 17), lan = isAll.filter((x) => x.type !== 17);
    if (p2p.length && lan.length && !p2p.some((a) => lan.some((b) => b.sys === a.sys))) add({ sev: 'HIGH', area: 'routing', domain: 'Routing / IS-IS', owner: 'Network team', title: `IS-IS network type mismatch: ${p2p.map((x) => x.sys).join(', ')} sends point-to-point hellos, ${lan.map((x) => x.sys).join(', ')} sends LAN hellos`,
      summary: 'One router runs the link as point-to-point and the other as broadcast. Each ignores the other kind of hello, so no adjacency forms.', affected: isAll.map((x) => x.smac), evidence: isAll.map((x) => `system ${x.sys}: ${x.n} ${x.type === 17 ? 'point-to-point' : x.type === 15 ? 'level-1 LAN' : 'level-2 LAN'} hellos, area ${Array.from(x.areas).join(', ') || '-'}`),
      cause: 'isis network point-to-point configured on one side only.', fix: ['Use the same IS-IS network type on both interfaces.'], filter: 'isis' });
    // BGP
    for (const S of this.bgpSyn.values()) {
      if (S.syn >= 3 && !S.synack) add({ sev: 'HIGH', area: 'routing', domain: 'Routing / BGP', owner: 'Network team', title: `BGP session ${S.key} cannot establish: ${S.syn} TCP connection attempts unanswered${S.md5 ? ' (TCP MD5 signature in use)' : ''}`,
        summary: S.md5 ? 'The SYNs carry a TCP MD5 signature and the peer silently drops them. That is what a router does when the MD5 password differs.' : 'The peer does not answer the TCP connection to port 179: neighbour not configured, ACL, or wrong address.',
        affected: S.key.split(' <-> '), evidence: [`${S.syn} SYN to port 179, ${S.synack} SYN-ACK, ${S.rst} RST`, `${S.md5} SYN carry the TCP MD5 option`], cause: S.md5 ? 'BGP password (TCP MD5) mismatch.' : 'Peer not configured or traffic filtered.', fix: S.md5 ? ['Set the same neighbor password on both routers.'] : ['Check the neighbor statement and ACLs on the peer.'], filter: 'tcp.port==179 && tcp.flags.syn==1', times: [S.first] });
    }
    for (const B of this.bgp.values()) {
      const ops = Array.from(B.opens.entries());
      if (ops.length === 2 && ops[0][1].id === ops[1][1].id) add({ sev: 'HIGH', area: 'routing', domain: 'Routing / BGP', owner: 'Network team', title: `BGP session ${B.key}: both routers use BGP identifier ${ops[0][1].id}`, summary: 'BGP speakers must have unique router IDs; with the same identifier the session is refused.', affected: B.key.split(' <-> '), evidence: ops.map(([ip, o]) => `${ip}: AS ${o.as}, BGP ID ${o.id}, hold ${o.hold} s`), cause: 'Duplicate bgp router-id.', fix: ['Give each router a unique bgp router-id.'], filter: 'bgp.type==1', times: [ops[0][1].ts] });
      const seenNote = new Set();
      for (const no of B.notes) {
        const [cn, subs] = BGP_ERR[no.code] || ['error code ' + no.code, {}]; const sn = subs[no.sub] || (no.sub ? 'subcode ' + no.sub : '');
        const k = no.from + no.code + '/' + no.sub; if (seenNote.has(k)) continue; seenNote.add(k);
        const cnt = B.notes.filter((x) => x.from === no.from && x.code === no.code && x.sub === no.sub).length;
        const benign = no.code === 6 && (no.sub === 2 || no.sub === 4 || no.sub === 7);
        add({ sev: benign ? 'LOW' : 'HIGH', area: 'routing', domain: 'Routing / BGP', owner: 'Network team', title: `BGP ${no.from} closes the session to ${no.to}: ${cn}${sn ? ', ' + sn : ''}${cnt > 1 ? ` (${cnt} times)` : ''}`,
          summary: no.code === 2 && no.sub === 2 ? 'The peer rejects the OPEN because the AS number it received is not the one configured for this neighbour.' : no.code === 4 ? 'No keepalive or update arrived within the hold time, so the session was torn down.' : benign ? 'The session was closed on purpose (administrative shutdown, reset or collision resolution).' : 'The router sent a NOTIFICATION and closed the BGP session.',
          affected: [no.from, no.to], evidence: [`NOTIFICATION code ${no.code} (${cn}), subcode ${no.sub}${sn ? ' (' + sn + ')' : ''} at ${ctx.t(no.ts)}, frame ${no.n}`].concat(ops.map(([ip, o]) => `OPEN from ${ip}: AS ${o.as}, BGP ID ${o.id}, hold ${o.hold} s`)),
          cause: no.code === 2 && no.sub === 2 ? 'remote-as configured wrong on one side.' : no.code === 4 ? 'Keepalives lost: link loss, CPU, or filtering.' : 'See the NOTIFICATION code.', fix: no.code === 2 && no.sub === 2 ? ['Correct the neighbor remote-as on the router that sent the NOTIFICATION, or the local AS on the peer.'] : ['Check the BGP neighbour configuration and logs on both routers.'], filter: 'bgp.type==3', times: [no.ts] });
      }
    }
    const flaps = Array.from(this.bgpPfx.values()).filter((P) => P.wd >= 3 && P.ann >= 3).sort((a, b) => b.wd - a.wd);
    if (flaps.length) add({ sev: 'MEDIUM', area: 'routing', domain: 'Routing / BGP', owner: 'Network team', title: `BGP route flapping: ${flaps.length} prefix${flaps.length > 1 ? 'es' : ''} withdrawn and re-announced repeatedly (${flaps[0].pf} ${flaps[0].wd} times)`,
      summary: 'A prefix that is withdrawn and announced again and again makes every BGP router recompute and can trigger route dampening.', affected: Array.from(new Set([].concat(...flaps.map((f) => Array.from(f.peers))))), evidence: flaps.slice(0, 12).map((f) => `${f.pf}: announced ${f.ann}, withdrawn ${f.wd} times`),
      cause: 'An unstable link or interface at the origin, or a flapping redistribution.', fix: ['Find the origin of the flapping prefix and stabilise the link.', 'Consider route dampening or aggregation at the edge.'], filter: 'bgp.type==2', times: flaps[0].ts.slice(0, 20) });
    // BFD
    for (const B of this.bfd.values()) {
      const diag = Array.from(B.diags.keys()).map((k) => BFD_DIAG[k] || 'diag ' + k).join(', ');
      if (!B.up && (B.n >= 6 || (B.n >= 4 && B.auth.size))) add({ sev: 'HIGH', area: 'routing', domain: 'Routing / BFD', owner: 'Network team', title: `BFD session ${B.key} never comes up${B.auth.size ? ' (authentication in use)' : ''}`, summary: 'BFD control packets flow, but the session never reaches the Up state, so the routing protocols that rely on it get no fast failure detection, or stay down.',
        affected: B.key.split(' <-> '), evidence: [`${B.n} BFD control packets, states seen: ${Array.from(B.states.keys()).map((s) => ['AdminDown', 'Down', 'Init', 'Up'][s]).join(', ')}`, `authentication flag set by: ${Array.from(B.auth).join(', ') || 'nobody'}`, `diagnostics: ${diag || 'none'}`], cause: B.auth.size ? 'Authentication type or key mismatch (or authentication on one side only).' : 'Parameters or reachability.', fix: ['Compare BFD authentication and intervals on both sides.'], filter: 'bfd', times: [B.first] });
      else if ((B.downAfterUp = B.downAfterUp.filter((x) => !(x.diag === 3 && B.states.has(0)))).length) add({ sev: 'MEDIUM', area: 'routing', domain: 'Routing / BFD', owner: 'Network team', title: `BFD session ${B.key} went down ${B.downAfterUp.length} time${B.downAfterUp.length > 1 ? 's' : ''}: ${BFD_DIAG[B.downAfterUp[0].diag] || 'diag ' + B.downAfterUp[0].diag}`, summary: 'The BFD session dropped from Up, which takes down the routing adjacency that uses it.', affected: B.key.split(' <-> '), evidence: B.downAfterUp.slice(0, 8).map((x) => `${x.src} -> ${['AdminDown', 'Down', 'Init', 'Up'][x.st]} at ${ctx.t(x.ts)} (${BFD_DIAG[x.diag] || x.diag})`), cause: 'Link loss, packet loss or a deliberate shutdown.', fix: ['Correlate with interface events on both routers.'], filter: 'bfd', times: B.downAfterUp.map((x) => x.ts) });
    }
    // RIP unreachable routes
    for (const R of this.rip.values()) if (R.unreach.size) add({ sev: 'LOW', area: 'routing', domain: 'Routing / RIP', owner: 'Network team', title: `${R.ver} router ${R.src} marks ${R.unreach.size} route${R.unreach.size > 1 ? 's' : ''} unreachable (metric 16)`, summary: 'A RIP metric of 16 means the route is withdrawn; hosts behind these prefixes lose reachability through this router.', affected: [R.src], evidence: Array.from(R.unreach.entries()).slice(0, 12).map(([pf, x]) => `${pf} at ${ctx.t(x.ts)}`), cause: 'The route was lost upstream (interface down, poisoned route).', fix: ['Check why the prefixes were lost at their origin.'], filter: 'rip.metric==16 || ripng.metric==16', times: Array.from(R.unreach.values()).map((x) => x.ts) });
    // LDP
    const pwBits = (b) => [[1, 'pseudowire not forwarding'], [2, 'attachment circuit receive fault'], [4, 'attachment circuit transmit fault'], [8, 'PSN-facing receive fault'], [16, 'PSN-facing transmit fault']].filter(([m]) => b & m).map(([, t]) => t).join(', ');
    const ldpBad = this.ldp.filter((e) => (e.pw && e.pw !== 0) || (e.status && e.status !== 0));
    if (ldpBad.length) add({ sev: ldpBad.some((e) => e.pw) ? 'MEDIUM' : 'LOW', area: 'routing', domain: 'Routing / MPLS LDP', owner: 'Network team', title: `LDP reports ${ldpBad.some((e) => e.pw) ? 'pseudowire faults' : 'a fatal error'}: ${pwBits(ldpBad.find((e) => e.pw)?.pw || 0) || LDP_ST[ldpBad[0].status] || 'status code ' + (ldpBad[0].status || '')}`, summary: 'LDP notifications carry a pseudowire status or error code: the pseudowire or LSP behind it is not forwarding.', affected: Array.from(new Set(ldpBad.map((e) => e.from))), evidence: ldpBad.slice(0, 10).map((e) => `${e.type} from ${e.lsr} at ${ctx.t(e.ts)}: ${e.pw ? pwBits(e.pw) : ''}${e.status ? ' status ' + (LDP_ST[e.status] || '0x' + e.status.toString(16)) : ''}`), cause: 'Attachment circuit down, or the LSP towards the remote PE is down.', fix: ['Check the attachment circuit interface and the LSP to the remote PE.'], filter: 'ldp.msg.type==0x0001', times: ldpBad.map((e) => e.ts) });
    // FHRP failovers
    for (const F of this.fhrp.values()) {
      if (F.actives.length < 2) continue;
      add({ sev: 'MEDIUM', area: 'redund', domain: 'LAN / gateway redundancy', owner: 'Network team', title: `${F.key}: active gateway changed ${F.actives.length - 1} time${F.actives.length > 2 ? 's' : ''} (${F.actives.map((a) => a.src).join(' -> ')})`,
        summary: 'The default gateway moved between routers. Hosts see a short outage at each change, and repeated changes point at an unstable link, tracking object or preemption setting.', affected: Array.from(F.speakers.keys()),
        evidence: F.actives.map((a) => `${a.src} active from ${ctx.t(a.ts)} (priority ${a.prio}), frame ${a.n}`).concat([`${F.coup} coup and ${F.resign} resign messages`, F.vip ? 'virtual IP ' + F.vip : '']).filter(Boolean),
        cause: 'Router or link failure, interface tracking, or preemption with changing priorities.', fix: ['Check the logs of both routers at the listed times.', 'Review preempt delay and tracked objects.'], filter: F.kind === 'VRRP' ? 'vrrp' : 'hsrp', times: F.actives.slice(1).map((a) => a.ts) });
    }
    // STP
    for (const S of this.stp.values()) {
      if (S.roots.length > 1) add({ sev: 'MEDIUM', area: 'redund', domain: 'LAN / spanning tree', owner: 'Network team', title: `Spanning tree root bridge changed ${S.roots.length - 1} time${S.roots.length > 2 ? 's' : ''} (${S.key})`, summary: 'Every root change recalculates the tree; ports block and relearn MAC addresses, which interrupts traffic for seconds with classic STP.', affected: Array.from(new Set(S.roots.map((r) => r.from))), evidence: S.roots.slice(0, 10).map((r) => `root ${r.label} from ${ctx.t(r.ts)}`), cause: 'Root bridge lost or a switch with a better priority joined (or a misconfigured MST region boundary).', fix: ['Set explicit root and secondary root priorities.', 'Enable root guard on edge-facing ports.'], filter: 'stp', times: S.roots.slice(1).map((r) => r.ts) });
    }
    if (this.stpTc + this.stpTcn >= 5) add({ sev: this.stpTc + this.stpTcn >= 30 ? 'MEDIUM' : 'LOW', area: 'redund', domain: 'LAN / spanning tree', owner: 'Network team', title: `${this.stpTc} BPDUs with the topology change flag and ${this.stpTcn} topology change notifications`, summary: 'Topology changes flush MAC tables on every switch, causing flooding. Frequent changes usually come from a port without portfast/edge flapping.', affected: [], evidence: Array.from(this.stp.values()).map((S) => `${S.key}: ${S.tc} TC BPDUs, ${S.bridges.size} bridges`), cause: 'Flapping access port without edge/portfast, or an unstable link.', fix: ['Enable portfast/edge on access ports.', 'Find the port that keeps going up and down.'], filter: 'stp.flags.tc==1' });
    // 802.1X on wired links
    for (const E of this.eap.values()) {
      if (!E.fail) continue;
      add({ sev: E.ok ? 'MEDIUM' : 'HIGH', area: 'auth', domain: 'Authentication / 802.1X', owner: 'Network team', title: `802.1X authentication fails for ${E.mac}${E.types.size ? ' (' + Array.from(E.types.keys()).join(', ') + ')' : ''}: ${E.fail} EAP-Failure${E.ok ? `, ${E.ok} success` : ', never succeeds'}`,
        summary: 'The authenticator sent EAP-Failure: the RADIUS server rejected the credentials or certificate, or the EAP method is not allowed.', affected: [E.mac].concat(E.auth ? [E.auth] : []), evidence: [`EAP methods offered: ${Array.from(E.types.keys()).join(', ') || '-'}`, `EAP-Failure at ${E.ts.slice(0, 5).map((t) => ctx.t(t)).join(', ')}`], cause: 'Wrong credentials or certificate, method not enabled on the RADIUS server, or the account is not authorised.', fix: ['Check the RADIUS server log for the reject reason.', 'Verify the supplicant EAP method and certificate trust.'], filter: 'eap.code==4', times: E.ts });
    }
    // RADIUS
    for (const R of this.radius.values()) {
      const unans = Array.from(R.reqIds.keys()).filter((k) => !R.answered.has(k)).length;
      if (R.rej) add({ sev: R.acc ? 'MEDIUM' : 'HIGH', area: 'auth', domain: 'Authentication / RADIUS', owner: 'Network team', title: `RADIUS server ${R.srv} rejects ${R.rej} of ${R.req} authentication request${R.req > 1 ? 's' : ''}`, summary: 'Access-Reject means the server refused the user: wrong password, unknown user, or a policy that does not match.', affected: [R.srv].concat(Array.from(R.nas)),
        evidence: Array.from(R.users.entries()).filter(([, u]) => u.rej).slice(0, 10).map(([u, x]) => `user ${u}: ${x.rej} of ${x.req} rejected`).concat(Array.from(R.msgs.keys()).slice(0, 3).map((m) => 'Reply-Message: ' + m)).concat([`clients (NAS): ${Array.from(R.nas).join(', ')}`]), cause: 'Credentials or authorization policy.', fix: ['Read the reject reason in the RADIUS server log.', 'Check the user account and the matching policy.'], filter: 'radius.code==3', times: R.ts });
      if (unans >= 3 && unans >= R.req / 2) add({ sev: 'HIGH', area: 'auth', domain: 'Authentication / RADIUS', owner: 'Network team', title: `RADIUS server ${R.srv} does not answer ${unans} of ${R.req} requests`, summary: 'Unanswered Access-Requests: the server is down, unreachable, or silently drops requests from an unknown client (shared secret or client not defined).', affected: [R.srv].concat(Array.from(R.nas)), evidence: [`${R.req} Access-Request, ${R.acc + R.rej + R.chal} answers`], cause: 'Server down, NAS not defined as a RADIUS client, or wrong shared secret.', fix: ['Check that the NAS is a configured client on the server with the right secret.'], filter: 'radius' });
    }
    // PPP
    const P = this.ppp;
    if (P.chapFail || P.papNak) add({ sev: 'HIGH', area: 'auth', domain: 'Authentication / PPP', owner: 'Network team', title: `PPP ${P.chapFail ? 'CHAP' : 'PAP'} authentication fails (${P.chapFail + P.papNak} failure${P.chapFail + P.papNak > 1 ? 's' : ''})`, summary: 'The peer rejected the PPP credentials, so the link never reaches the network phase.', affected: [], evidence: P.msgs.slice(0, 6).map((m) => `${m[0]}${m[1] ? ': ' + m[1] : ''} at ${ctx.t(m[2])}`).concat([`CHAP success ${P.chapOk}, PAP ack ${P.papAck}`]), cause: 'Wrong username or password (or hostname used as CHAP name).', fix: ['Check the PPP username and password on both ends.'], filter: 'chap.code==4 || pap.code==3' });
    else if (P.lcpRejAuth || P.lcpNakAuth) add({ sev: 'HIGH', area: 'auth', domain: 'Authentication / PPP', owner: 'Network team', title: `PPP peers disagree on the authentication protocol (${P.lcpRejAuth} reject, ${P.lcpNakAuth} nak)`, summary: 'One side asks for an authentication protocol the other refuses, so LCP never completes.', affected: [], evidence: P.msgs.slice(0, 6).map((m) => `${m[0]} at ${ctx.t(m[2])}`), cause: 'ppp authentication chap/pap configured differently, or refuse-chap/refuse-pap on one side.', fix: ['Configure a common authentication protocol on both ends.'], filter: 'lcp' });
    // L2TP
    const ls = this.l2tp.filter((x) => x.rc && x.rc !== 1);
    if (ls.length) add({ sev: 'MEDIUM', area: 'auth', domain: 'VPN / L2TP', owner: 'Network team', title: `L2TP ${ls[0].type} from ${ls[0].src}: ${(ls[0].type === 'StopCCN' ? L2TP_STOP : L2TP_CDN)[ls[0].rc] || 'result code ' + ls[0].rc}`, summary: 'The L2TP peer tore down the control connection or session with an error result.', affected: Array.from(new Set(ls.map((x) => x.src))), evidence: ls.slice(0, 8).map((x) => `${x.type} ${x.src} -> ${x.dst} at ${ctx.t(x.ts)}: result ${x.rc}${x.ec !== null ? ', error ' + x.ec : ''}${x.emsg ? ' "' + x.emsg + '"' : ''}`), cause: 'Authentication, hostname/password or pseudowire configuration differs between the peers.', fix: ['Compare the L2TP class (hostname, password) and pseudowire IDs on both peers.'], filter: 'l2tp', times: ls.map((x) => x.ts) });
    // Application, database and file-service errors
    for (const A of this.app.values()) {
      const nmS = nm(A.srv);
      if (A.proto === 'HTTP' && ctx.findings.some((f) => f.area === 'http' && f.title.includes(A.srv))) continue;
      if (A.auth.length) add({ sev: 'MEDIUM', area: 'auth', domain: `Authentication / ${A.proto}`, owner: 'Application owner', title: `${A.proto} login failures on ${nmS}: ${A.auth.length} rejected`, summary: `The ${A.proto} server rejected the credentials of ${plural(new Set(A.auth.map((x) => x.cli)).size, 'client')}.`, affected: [A.srv].concat(Array.from(new Set(A.auth.map((x) => x.cli)))), evidence: A.auth.slice(0, 8).map((x) => `${x.cli} at ${ctx.t(x.ts)}: ${x.text}`), cause: 'Wrong password, locked or disabled account, or missing permission to log in.', fix: ['Check the account and the server authentication log.'], filter: `ip.addr==${A.srv}`, times: A.auth.map((x) => x.ts) });
      if (A.deny.length) add({ sev: 'LOW', area: 'app', domain: `Application / ${A.proto}`, owner: 'Application owner', title: `${A.proto} access denied on ${nmS}: ${A.deny.length} request${A.deny.length > 1 ? 's' : ''}`, summary: 'The server refused the operation for lack of permission.', affected: [A.srv], evidence: A.deny.slice(0, 8).map((x) => `${x.cli} at ${ctx.t(x.ts)}: ${x.text}`), cause: 'Missing permission on the share, export, table or command.', fix: ['Check the permissions for the account used.'], filter: `ip.addr==${A.srv}`, times: A.deny.map((x) => x.ts) });
      if (A.err.length) add({ sev: 'LOW', area: 'app', domain: `Application / ${A.proto}`, owner: 'Application owner', title: `${A.proto} errors from ${nmS}: ${A.err.length} error repl${A.err.length > 1 ? 'ies' : 'y'}`, summary: `The ${A.proto} server answered with error replies.`, affected: [A.srv], evidence: A.err.slice(0, 8).map((x) => `${x.cli} at ${ctx.t(x.ts)}: ${x.text}`), cause: 'See the error text.', fix: ['Read the error text and correct the request or the server configuration.'], filter: `ip.addr==${A.srv}`, times: A.err.map((x) => x.ts) });
      if (A.destr.length) add({ sev: 'INFO', area: 'app', domain: `Application / ${A.proto}`, owner: 'Application owner', title: `Destructive ${A.proto} command seen on ${nmS}: ${A.destr[0].text.slice(0, 60)}`, summary: 'A DROP or TRUNCATE statement was sent in clear text. Not a fault in itself, worth knowing when data went missing.', affected: [A.srv], evidence: A.destr.slice(0, 6).map((x) => `${x.cli} at ${ctx.t(x.ts)}: ${x.text}`), cause: '-', fix: ['Confirm the statement was intended.'], filter: `ip.addr==${A.srv}`, times: A.destr.map((x) => x.ts) });
    }
    ctx.stats.ctrl = { routing: this.seen.routing, redund: this.seen.redund, auth: this.seen.auth, apperr: this.seen.apperr,
      ospf: this.ospf.size, eigrp: this.eigrp.size, bgp: this.bgp.size + this.bgpSyn.size, bfd: this.bfd.size, fhrp: this.fhrp.size, stp: this.stp.size, radius: this.radius.size, eap: this.eap.size };
  }
}
