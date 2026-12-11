// ------------------------------------------------------------------ SIP + RTP
const STATIC_PT = { 0: ['PCMU', 8000], 3: ['GSM', 8000], 4: ['G723', 8000], 8: ['PCMA', 8000], 9: ['G722', 8000], 13: ['CN', 8000], 18: ['G729', 8000] };
const SIP_FAIL = {
  400: 'malformed request', 403: 'forbidden (not allowed to call this number, or registration/ACL)', 404: 'number or user not found', 408: 'request timeout downstream',
  415: 'unsupported media or body', 480: 'callee temporarily unavailable', 481: 'call leg does not exist', 482: 'loop detected', 483: 'too many hops',
  484: 'incomplete number', 486: 'busy', 488: 'not acceptable here: no common codec or media setting', 500: 'server internal error', 502: 'bad gateway',
  503: 'service unavailable (trunk down or overloaded)', 504: 'downstream timeout', 603: 'declined', 606: 'not acceptable anywhere: codec or media mismatch',
};

function parseSip(b, o, len) {
  const txt = ascii(b, o, Math.min(len, 6000));
  const he = txt.indexOf('\r\n\r\n');
  if (he < 0) return null;
  const head = txt.slice(0, he).split('\r\n');
  let m, req = null, code = null, reason = '';
  if ((m = /^SIP\/2\.0 (\d{3}) ?(.*)$/.exec(head[0]))) { code = +m[1]; reason = m[2]; }
  else if ((m = /^([A-Z]+) (\S+) SIP\/2\.0$/.exec(head[0]))) req = m[1];
  else return null;
  const H = {}, compact = { i: 'call-id', f: 'from', t: 'to', v: 'via', c: 'content-type', l: 'content-length', m: 'contact' };
  for (const line of head.slice(1)) {
    const k = line.indexOf(':');
    if (k < 0) continue;
    let nme = line.slice(0, k).trim().toLowerCase();
    nme = compact[nme] || nme;
    if (!(nme in H)) H[nme] = line.slice(k + 1).trim();
  }
  const cl = parseInt(H['content-length'], 10) || 0;
  return { req, code, reason, uri: req ? head[0].split(' ')[1] : null, callId: H['call-id'], cseq: H['cseq'] || '', from: H['from'] || '', to: H['to'] || '',
    ua: H['user-agent'] || H['server'] || '', warning: H['warning'], reasonHdr: H['reason'], body: cl ? txt.slice(he + 4, he + 4 + cl) : '' };
}
function parseSdp(body) {
  if (!body || !body.startsWith('v=0')) return null;
  let ip = null, port = null, codecs = [], inMedia = false, dir = 'sendrecv';
  const rtpmap = {};
  for (const l of body.split(/\r?\n/)) {
    if (l.startsWith('c=IN IP')) { const a = l.slice(9).trim().split('/')[0]; if (inMedia || !ip) ip = a; }
    if (l.startsWith('m=audio ')) { const p = l.split(' '); port = +p[1]; codecs = p.slice(3).map(Number); inMedia = true; }
    else if (l.startsWith('m=')) inMedia = false;
    const r = /^a=rtpmap:(\d+) ([^/\s]+)\/(\d+)/.exec(l);
    if (r) rtpmap[+r[1]] = [r[2], +r[3]];
    if (/^a=(sendonly|recvonly|inactive|sendrecv)/.test(l)) dir = l.slice(2);
  }
  const names = codecs.map((pt) => (rtpmap[pt] || STATIC_PT[pt] || ['PT' + pt])[0]);
  return { ip, port, codecs, names, rtpmap, dir };
}

class VoipAnalyzer {
  constructor(ctx) { this.ctx = ctx; this.calls = new Map(); this.streams = new Map(); this.sipMsgs = 0; this.regFail = []; }
  isSipStart(b, o) {
    const c = b[o];
    return (c === 0x53 && b[o + 1] === 0x49 && b[o + 2] === 0x50 && b[o + 3] === 0x2f) || /^(INVITE|ACK|BYE|CANCEL|REGISTER|OPTIONS|NOTIFY|SUBSCRIBE|INFO|PRACK|UPDATE|REFER|MESSAGE) /.test(ascii(b, o, 10));
  }
  onTcpData(c, di, p, ts, n) { if (p.plen > 20 && this.isSipStart(p.d, p.pl)) this.sip(p, ts, n); }
  process(p, ts, n) {
    if (p.proto !== 17 || p.plen < 12) return;
    const b = p.d, o = p.pl;
    if (p.plen > 20 && (p.sport === 5060 || p.dport === 5060 || this.isSipStart(b, o))) { if (this.sip(p, ts, n)) return; }
    // RTP candidate
    if ((b[o] & 0xc0) !== 0x80 || p.sport < 1024 || p.dport < 1024) return;
    const pt = b[o + 1] & 0x7f;
    if (!(pt <= 34 || (pt >= 96 && pt <= 127))) return;
    const ssrc = u32(b, o + 8);
    const k = p.src + '|' + p.sport + '|' + p.dst + '|' + p.dport + '|' + ssrc;
    const s = getOr(this.streams, k, () => ({ src: p.src, sport: p.sport, dst: p.dst, dport: p.dport, ssrc, pt, seq: [], rts: [], arr: [], pts: [], n }));
    if (s.seq.length < 400000) { s.seq.push(u16(b, o + 2)); s.rts.push(u32(b, o + 4)); s.arr.push(ts); s.pts.push(pt); }
  }
  sip(p, ts, n) {
    const m = parseSip(p.d, p.pl, p.plen);
    if (!m || !m.callId) return false;
    this.sipMsgs++;
    const method = (m.cseq.split(' ')[1] || '').toUpperCase();
    if (method === 'REGISTER' && m.code && m.code >= 400 && m.code !== 401 && m.code !== 407) this.regFail.push({ ts, n, code: m.code, reason: m.reason, ua: p.dst, srv: p.src });
    if (method !== 'INVITE' && method !== 'ACK' && method !== 'BYE' && method !== 'CANCEL') return true;
    const call = getOr(this.calls, m.callId, () => ({ id: m.callId, invites: [], responses: [], final: null, offer: null, answer: null, caller: null, server: null, bye: null, cancel: null, from: m.from, to: m.to, n, ts, ua: '' }));
    if (m.req === 'INVITE') {
      if (!call.caller) { call.caller = p.src; call.server = p.dst; call.ua = m.ua; }
      call.invites.push({ ts, n, cseq: m.cseq });
      const sdp = parseSdp(m.body);
      if (sdp && !call.offer) call.offer = sdp;
    } else if (m.code && method === 'INVITE') {
      call.responses.push({ code: m.code, reason: m.reason, ts, n, warning: m.warning, reasonHdr: m.reasonHdr });
      if (m.code >= 200) call.final = { code: m.code, reason: m.reason, ts, n, warning: m.warning, reasonHdr: m.reasonHdr };
      const sdp = parseSdp(m.body);
      if (sdp && m.code < 300) call.answer = sdp;
    } else if (m.req === 'BYE' && !call.bye) call.bye = { ts, n, by: p.src };
    else if (m.req === 'CANCEL') call.cancel = { ts, n };
    return true;
  }
  streamStats(s, rate) {
    const N = s.seq.length;
    let ext = [], cyc = 0, last = s.seq[0], maxExt = 0, minExt = Infinity, reord = 0;
    for (let i = 0; i < N; i++) {
      const q = s.seq[i];
      if (i && q < last && last - q > 30000) cyc += 65536;
      else if (i && q > last && q - last > 30000) cyc -= 65536;
      const e = q + cyc;
      if (i && e < maxExt) reord++;
      ext.push(e); maxExt = Math.max(maxExt, e); minExt = Math.min(minExt, e);
      last = q;
    }
    const expected = maxExt - minExt + 1;
    const lost = Math.max(0, expected - new Set(ext).size);
    let J = 0, maxJ = 0, sumJ = 0, maxDelta = 0, burst = 0;
    for (let i = 1; i < N; i++) {
      // telephone-event (DTMF) packets share the sequence space but not the media clock: leave them out of jitter
      if (s.pts.length && (s.pts[i] !== s.pt || s.pts[i - 1] !== s.pt)) continue;
      const dA = s.arr[i] - s.arr[i - 1];
      const dT = ((s.rts[i] - s.rts[i - 1]) | 0) / rate;
      const D = dA - dT;
      J += (Math.abs(D) - J) / 16;
      sumJ += J; if (J > maxJ) maxJ = J;
      if (dA > maxDelta) maxDelta = dA;
    }
    const sorted = Array.from(new Set(ext)).sort((a, b) => a - b);
    for (let i = 1; i < sorted.length; i++) burst = Math.max(burst, sorted[i] - sorted[i - 1] - 1);
    const lossPct = expected ? lost / expected * 100 : 0;
    const meanJ = N > 1 ? sumJ / (N - 1) : 0;
    // ITU-T G.107 E-model, simplified: one-way delay unknown, so only jitter-buffer and packetisation delay are counted.
    const Ta = 20 + 2 * meanJ * 1000 + 10;
    const Id = 0.024 * Ta + (Ta > 177.3 ? 0.11 * (Ta - 177.3) : 0);
    const codecIe = { 0: [0, 25.1], 8: [0, 25.1], 9: [0, 25.1], 18: [10, 19], 3: [20, 10], 4: [15, 16.1] }[s.pt] || [0, 20];
    const IeEff = codecIe[0] + (95 - codecIe[0]) * lossPct / (lossPct + codecIe[1]);
    let R = 93.2 - Id - IeEff;
    R = Math.max(0, Math.min(100, R));
    const mos = 1 + 0.035 * R + 7e-6 * R * (R - 60) * (100 - R);
    return { packets: N, expected, lost, lossPct, reord, meanJ, maxJ, maxDelta, burst, mos, dur: s.arr[N - 1] - s.arr[0] };
  }
  finish() {
    const ctx = this.ctx;
    // keep plausible RTP streams only
    const streams = [];
    for (const s of this.streams.values()) {
      if (s.seq.length < 30) continue;
      let ok = 0;
      for (let i = 1; i < s.seq.length; i++) { const d = (s.seq[i] - s.seq[i - 1] + 65536) % 65536; if (d >= 1 && d <= 5) ok++; }
      if (ok / (s.seq.length - 1) < 0.8) continue;
      streams.push(s);
    }
    const calls = Array.from(this.calls.values());
    const rateFor = (s) => {
      for (const c of calls) for (const sdp of [c.offer, c.answer]) if (sdp && sdp.rtpmap[s.pt] && (sdp.port === s.dport || sdp.port === s.sport)) return sdp.rtpmap[s.pt][1];
      return (STATIC_PT[s.pt] || [0, 8000])[1];
    };
    for (const s of streams) { s.stats = this.streamStats(s, rateFor(s)); s.codec = (STATIC_PT[s.pt] || ['PT' + s.pt])[0]; }
    ctx.stats.voip = { calls: calls.length, sipMessages: this.sipMsgs, rtpStreams: streams.length };
    ctx.rtpStreams = streams.map((s) => ({ src: s.src, sport: s.sport, dst: s.dst, dport: s.dport, ssrc: s.ssrc.toString(16), codec: s.codec, ...s.stats }));
    const callOf = (s) => calls.find((c) => (c.offer && ((c.offer.ip === s.dst && c.offer.port === s.dport) || (c.offer.ip === s.src && c.offer.port === s.sport))) ||
      (c.answer && ((c.answer.ip === s.dst && c.answer.port === s.dport) || (c.answer.ip === s.src && c.answer.port === s.sport))));

    // INVITEs nobody answers
    const silent = new Map();
    for (const c of calls) if (!c.responses.length && c.invites.length >= 2 && ctx.lastTs - c.invites[0].ts > 4) getOr(silent, c.server, () => []).push(c);
    for (const [srv, list] of silent) {
      ctx.add({
        sev: 'HIGH', area: 'voip', domain: 'VoIP / server', owner: 'Telecom / VoIP team',
        title: `SIP server ${ctx.nm(srv)} does not answer INVITEs (${plural(list.length, 'call')}, ${list.reduce((a, c) => a + c.invites.length, 0)} INVITE transmissions)`,
        summary: 'Calls were attempted but not even a 100 Trying came back; the phone retransmits and the call fails after about 32 s (Timer B).',
        affected: [srv].concat(uniq(list.map((c) => c.caller))),
        evidence: list.slice(0, 4).map((c) => `Call ${c.id.slice(0, 24)} from ${c.caller}: INVITE in frame ${c.invites[0].n}, retransmitted at +${c.invites.slice(1).map((x) => (x.ts - c.invites[0].ts).toFixed(1)).join(', +')} s`),
        cause: 'The SIP server, PBX or SBC is down, not listening on this transport/port, or a firewall drops SIP to it. A configured backup server that never answers adds the full timeout to every failover attempt.',
        fix: [`Check that the SIP service on ${srv} is running and reachable on UDP/TCP 5060.`, 'Check firewall rules and any SIP ALG between phones and server.', 'If it is a backup server, fix it or remove it from the phone configuration.'],
        verify: [`sipsak -s sip:ping@${srv}   (OPTIONS ping)`, `nc -vzu ${srv} 5060`], filter: `sip && ip.addr==${srv}`,
        times: [].concat(...list.map((c) => c.invites.map((x) => x.ts))), rank: list.length,
      });
    }
    // failed calls
    const failed = new Map();
    for (const c of calls) {
      const f = c.final;
      if (!f || f.code < 300 || f.code === 401 || f.code === 407 || f.code === 487 || (f.code >= 300 && f.code < 400)) continue;
      getOr(failed, f.code + '|' + c.server, () => []).push(c);
    }
    for (const [k, list] of failed) {
      const code = +k.split('|')[0], srv = k.split('|')[1], c = list[0];
      const codecIssue = code === 488 || code === 606 || code === 415;
      ctx.add({
        sev: codecIssue || code >= 500 || code === 403 || code === 404 ? 'HIGH' : code === 486 || code === 603 ? 'LOW' : 'MEDIUM', area: 'voip', domain: 'VoIP', owner: 'Telecom / VoIP team',
        title: `Calls rejected with SIP ${code} ${c.final.reason} by ${ctx.nm(srv)} (${plural(list.length, 'call')})`,
        summary: `${SIP_FAIL[code] ? 'SIP ' + code + ' means ' + SIP_FAIL[code] + '.' : ''}${codecIssue && c.offer ? ' The phone offered only ' + c.offer.names.join(', ') + '.' : ''}`,
        affected: [srv].concat(uniq(list.map((x) => x.caller))),
        evidence: list.slice(0, 5).map((x) => `${x.caller} -> ${x.to.replace(/;tag=.*/, '')}: INVITE frame ${x.invites[0].n}${x.offer ? ' offering ' + x.offer.names.join('/') : ''}, ${x.final.code} ${x.final.reason} in frame ${x.final.n}${x.final.warning ? ', Warning: ' + x.final.warning : ''}${x.final.reasonHdr ? ', Reason: ' + x.final.reasonHdr : ''}${x.ua ? ', UA ' + x.ua : ''}`),
        cause: codecIssue ? `The offer from the phone and the codecs allowed on the PBX/trunk have nothing in common${c.offer ? ' (offered: ' + c.offer.names.join(', ') + ')' : ''}. Typical after a phone profile or firmware change, or when the trunk only allows G.711/G.729.` : (SIP_FAIL[code] || 'The call was rejected by the server.'),
        fix: codecIssue ? ['Align codec lists: add a codec the PBX accepts (for example PCMA/PCMU) to the phone profile, or allow the offered codec (with transcoding) on the PBX/SBC.'] : ['Check the PBX/SBC log for this call ID and the dial plan or trunk status.'],
        verify: ['Place a test call from the same phone after the change and check that 200 OK arrives.'], filter: `sip.Status-Code==${code}`,
        times: list.map((x) => x.invites[0].ts), rank: list.length * (codecIssue ? 5 : 1),
      });
    }
    // answered calls: media checks (only meaningful if this capture point sees RTP at all)
    for (const c of calls) {
      if (!streams.length) break;
      if (!c.final || c.final.code !== 200 || !c.offer || !c.answer) continue;
      const end = c.bye ? c.bye.ts : ctx.lastTs;
      if (end - c.final.ts < 3) continue;
      const inb = streams.filter((s) => s.dst === c.offer.ip && s.dport === c.offer.port);
      const out = streams.filter((s) => s.src === c.offer.ip && s.sport === c.offer.port);
      if (inb.length && out.length) continue;
      if (!inb.length && !out.length && !streams.some((s) => s.src === c.offer.ip || s.dst === c.offer.ip)) continue;
      const ansIp = c.answer.ip, heard = ctx.seenSrc(ansIp);
      const nat = isPrivate4(ansIp) && !heard;
      ctx.add({
        sev: 'HIGH', area: 'voip', domain: 'VoIP / NAT', owner: 'Telecom / VoIP team',
        title: !inb.length && out.length ? `One-way audio on call from ${ctx.nm(c.caller)}: ${c.offer.ip} sends RTP but receives none` : !inb.length && !out.length ? `No audio at all on answered call from ${ctx.nm(c.caller)}` : `One-way audio on call from ${ctx.nm(c.caller)}: no RTP sent by the phone`,
        summary: `The call was answered (200 OK) and lasted ${fmtS(end - c.final.ts)}, but RTP flowed in only ${inb.length || out.length ? 'one direction' : 'neither direction'}.`,
        affected: [c.caller, ansIp, c.server],
        evidence: [`200 OK in frame ${c.final.n} with SDP answer: media at ${ansIp}:${c.answer.port} (${c.answer.names.join(', ')})`, `Phone media endpoint ${c.offer.ip}:${c.offer.port}`,
          out.length ? `Outbound RTP ${out[0].src}:${out[0].sport} -> ${out[0].dst}:${out[0].dport}: ${out[0].seq.length} packets` : 'No RTP from the phone',
          inb.length ? `Inbound RTP: ${inb[0].seq.length} packets` : `No RTP toward ${c.offer.ip}:${c.offer.port}`,
          nat ? `${ansIp} is a private address that never sent a single packet in this capture` : `${ansIp} ${heard ? 'is seen in the capture' : 'never appears as a source'}`],
        cause: nat ? `The SDP answer tells the phone to send audio to ${ansIp}, a private address that is not reachable from here (NAT/SBC advertises its inside address, or a SIP ALG rewrote the SDP wrongly). The phone sends into the void and the far end never learns where to send audio back.` :
          'Media is blocked in one direction: a firewall or NAT pinhole is missing for the RTP port range, or SDP addresses are rewritten inconsistently.',
        fix: ['Check the media (RTP) IP configured on the PBX/SBC: it must be an address the phones can reach (external/NAT address where relevant).', 'Disable SIP ALG on firewalls/routers in the path, or configure it consistently.', 'Open the RTP port range in both directions.'],
        verify: ['Repeat the call and check the c= line in the 200 OK SDP and that RTP flows both ways.'], filter: `sip.Call-ID == "${c.id}" || (rtp && ip.addr==${c.offer.ip})`,
        times: [c.final.ts], rank: 90,
      });
    }
    // RTP quality
    for (const s of streams) {
      const st = s.stats;
      if (st.packets < 100) continue;
      const bad = st.lossPct >= 1 || st.meanJ > 0.01 || st.maxJ > 0.02 || st.burst >= 10;
      if (!bad) continue;
      const rev = streams.find((x) => x.src === s.dst && x.sport === s.dport && x.dst === s.src && x.dport === s.sport);
      const call = callOf(s);
      const revClean = rev && rev.stats.lossPct < 0.5 && rev.stats.meanJ < 0.005;
      ctx.add({
        sev: st.lossPct >= 3 || st.mos < 3.5 ? 'HIGH' : 'MEDIUM', area: 'voip', domain: ctx.isLocal(s.src) ? 'Network (LAN)' : 'Network / WAN', owner: 'Network team / Telecom',
        title: `Poor call quality on RTP ${s.src}:${s.sport} -> ${s.dst}:${s.dport} (${s.codec}): ${st.lossPct.toFixed(1)}% loss, jitter up to ${fmtMs(st.maxJ)}, MOS ~${st.mos.toFixed(1)}`,
        summary: `${st.lost} of ${st.expected} packets missing${st.burst >= 5 ? ', longest gap ' + st.burst + ' packets (' + (st.burst * 20) + ' ms of silence)' : ''}, mean jitter ${fmtMs(st.meanJ)}, ${st.reord} out of order.${revClean ? ' The reverse direction is clean.' : ''}`,
        affected: [s.src, s.dst],
        evidence: [`Stream SSRC 0x${s.ssrc.toString(16)}, ${st.packets} packets over ${fmtS(st.dur)}, first frame ${s.n}`, `Max inter-arrival gap ${fmtMs(st.maxDelta)}, mean jitter ${fmtMs(st.meanJ)}, max jitter ${fmtMs(st.maxJ)}`]
          .concat(call ? [`Call ${call.id.slice(0, 30)}: ${call.from.replace(/;tag=.*/, '')} -> ${call.to.replace(/;tag=.*/, '')}`] : [])
          .concat(rev ? [`Reverse stream: ${rev.stats.lossPct.toFixed(1)}% loss, mean jitter ${fmtMs(rev.stats.meanJ)}`] : []),
        cause: `${revClean ? `Only the direction from ${s.src} is impaired and it is already damaged when it reaches the capture point, so the problem lies on the path from ${s.src} (media gateway/trunk side, WAN or core) toward the capture point, not on the phone side. ` : ''}Jitter above ~20-30 ms overflows the jitter buffer and loss above ~1% is audible; typical causes are congestion without voice QoS, a busy WAN link or a faulty link.`,
        fix: ['Check that voice is marked EF (DSCP 46) end to end and that queues honour it on every hop from ' + s.src + '.', 'Check utilisation and drops on the links between ' + s.src + ' and the phones.', 'Check the media gateway/trunk itself for CPU or DSP load.'],
        verify: [`mtr -rwc 300 ${s.src}`, 'show policy-map interface <wan-if>   (check EF queue drops)'], filter: `rtp.ssrc==0x${s.ssrc.toString(16)}`,
        times: [s.arr[0]], rank: st.lossPct * 10 + st.maxJ * 1000,
      });
    }
    for (const r of this.regFail.slice(0, 1)) {
      const all = this.regFail;
      ctx.add({ sev: 'MEDIUM', area: 'voip', domain: 'VoIP', owner: 'Telecom / VoIP team', title: `SIP REGISTER failures (${all.length}, e.g. ${r.code} ${r.reason})`,
        summary: 'Phones fail to register, so they cannot receive calls.', affected: uniq(all.map((x) => x.ua)), evidence: all.slice(0, 5).map((x) => `${x.ua}: ${x.code} ${x.reason} (frame ${x.n})`),
        cause: '403: wrong credentials or account disabled; 404: unknown extension; 503: registrar overloaded or down.', fix: ['Check the phone account and the registrar logs.'], verify: [], filter: 'sip.CSeq.method=="REGISTER" && sip.Status-Code>=400', times: all.map((x) => x.ts), rank: all.length });
    }
  }
}

// ------------------------------------------------------------------ VPN: IKE / IPsec, WireGuard, OpenVPN
const IKE_NOTIFY = { 1: 'UNSUPPORTED_CRITICAL_PAYLOAD', 4: 'INVALID_IKE_SPI', 5: 'INVALID_MAJOR_VERSION', 7: 'INVALID_SYNTAX', 9: 'INVALID_MESSAGE_ID', 11: 'INVALID_SPI',
  14: 'NO_PROPOSAL_CHOSEN', 17: 'INVALID_KE_PAYLOAD', 24: 'AUTHENTICATION_FAILED', 34: 'SINGLE_PAIR_REQUIRED', 35: 'NO_ADDITIONAL_SAS', 36: 'INTERNAL_ADDRESS_FAILURE',
  37: 'FAILED_CP_REQUIRED', 38: 'TS_UNACCEPTABLE', 39: 'INVALID_SELECTORS', 43: 'TEMPORARY_FAILURE', 44: 'CHILD_SA_NOT_FOUND' };
const IKE_NOTIFY_CAUSE = {
  14: 'The gateway rejected every proposed algorithm set (encryption, integrity, PRF, DH group). The client profile and the gateway policy have no common proposal.',
  17: 'The client sent a key share for a DH group the gateway does not want; normally the client retries with the requested group.',
  24: 'Authentication failed: wrong pre-shared key, certificate not trusted, or ID mismatch.',
  38: 'The traffic selectors (local/remote subnets) do not match the gateway configuration.',
  36: 'The gateway could not assign an inner address (address pool empty or not configured).',
};
const IKE_TX = { 1: { 3: '3DES', 12: 'AES-CBC', 13: 'AES-CTR', 20: 'AES-GCM-16', 28: 'ChaCha20-Poly1305' }, 2: { 1: 'PRF-MD5', 2: 'PRF-SHA1', 5: 'PRF-SHA2-256', 6: 'PRF-SHA2-384', 7: 'PRF-SHA2-512' },
  3: { 1: 'HMAC-MD5', 2: 'HMAC-SHA1-96', 12: 'HMAC-SHA2-256', 13: 'HMAC-SHA2-384', 14: 'HMAC-SHA2-512' }, 4: { 1: 'MODP-768', 2: 'MODP-1024', 5: 'MODP-1536', 14: 'MODP-2048', 15: 'MODP-3072', 16: 'MODP-4096', 19: 'ECP-256', 20: 'ECP-384', 21: 'ECP-521', 31: 'Curve25519' } };

function parseIke(b, o, end) {
  if (end - o < 28) return null;
  const ver = b[o + 17], major = ver >> 4, ex = b[o + 18], fl = b[o + 19];
  if (major !== 1 && major !== 2) return null;
  if (major === 2 && (ex < 34 || ex > 43)) return null;
  if (major === 1 && ![2, 4, 5, 6, 32].includes(ex)) return null;
  const spiR = u32(b, o + 8) + u32(b, o + 12);
  const r = { major, ex, response: major === 2 ? (fl & 0x20) !== 0 : spiR !== 0, notifies: [], tx: [] };
  let p = o + 28, cur = b[o + 16], guard = 0;
  while (cur && p + 4 <= end && guard++ < 32) {
    const next = b[p], pl = u16(b, p + 2);
    if (pl < 4) break;
    if (major === 2 && cur === 41 && p + 8 <= end) r.notifies.push(u16(b, p + 6));
    if (major === 1 && cur === 11 && p + 12 <= end) r.notifies.push(u16(b, p + 10));
    if (major === 2 && cur === 33) {
      let q = p + 4;
      while (q + 8 <= p + pl) {
        const last = b[q], plen = u16(b, q + 2), spis = b[q + 6], ntr = b[q + 7];
        let t = q + 8 + spis;
        for (let i = 0; i < ntr && t + 8 <= p + pl; i++) {
          const tl = u16(b, t + 2), tt = b[t + 4], tid = u16(b, t + 6);
          let kl = '';
          if (tl >= 12 && u16(b, t + 8) === 0x800e) kl = '-' + u16(b, t + 10);
          r.tx.push(((IKE_TX[tt] || {})[tid] || ('T' + tt + '/' + tid)) + kl);
          t += tl;
        }
        q += plen;
        if (!last || plen < 8) break;
      }
    }
    p += pl; cur = next;
  }
  return r;
}

class VpnAnalyzer {
  constructor(ctx) { this.ctx = ctx; this.ike = new Map(); this.wg = new Map(); this.ovpn = new Map(); this.esp = new Map(); }
  process(p, ts, n) {
    if (p.esp) { inc(this.esp, p.src + '>' + p.dst); return; }
    if (p.proto !== 17) return;
    const b = p.d, o = p.pl, end = p.pl + p.plen;
    if (p.sport === 500 || p.dport === 500 || p.sport === 4500 || p.dport === 4500) {
      let io = o;
      if (p.sport === 4500 || p.dport === 4500) { if (p.plen < 4 || u32(b, o) !== 0) { inc(this.esp, p.src + '>' + p.dst); return; } io = o + 4; }
      const r = parseIke(b, io, end);
      if (!r) return;
      const init = r.response ? p.dst : p.src, resp = r.response ? p.src : p.dst;
      const s = getOr(this.ike, init + '|' + resp, () => ({ init, resp, major: r.major, req: [], rsp: [], notifies: [], tx: [] }));
      if (r.response) { s.rsp.push({ ts, n }); r.notifies.forEach((x) => s.notifies.push({ code: x, ts, n })); }
      else { s.req.push({ ts, n }); if (r.tx.length && !s.tx.length) s.tx = r.tx; }
      return;
    }
    const t = b[o];
    if (p.plen === 148 && t === 1 && !b[o + 1] && !b[o + 2] && !b[o + 3]) { getOr(this.wg, p.src + '|' + p.dst + ':' + p.dport, () => ({ cli: p.src, srv: p.dst, port: p.dport, init: [], resp: 0, data: 0 })).init.push({ ts, n }); return; }
    if (p.plen === 92 && t === 2 && !b[o + 1]) { const w = this.wg.get(p.dst + '|' + p.src + ':' + p.sport); if (w) w.resp++; return; }
    if (t === 4 && !b[o + 1] && p.plen >= 32) { const w = this.wg.get(p.src + '|' + p.dst + ':' + p.dport) || this.wg.get(p.dst + '|' + p.src + ':' + p.sport); if (w) w.data++; return; }
    if (p.dport === 1194 || p.sport === 1194) {
      const op = t >> 3;
      if ((op === 7 || op === 10) && p.dport === 1194) getOr(this.ovpn, p.src + '|' + p.dst, () => ({ cli: p.src, srv: p.dst, resets: [], replies: 0 })).resets.push({ ts, n });
      if (op === 8 && p.sport === 1194) { const v = this.ovpn.get(p.dst + '|' + p.src); if (v) v.replies++; }
    }
  }
  finish() {
    const ctx = this.ctx;
    ctx.stats.vpn = { ike: this.ike.size, wireguard: this.wg.size, openvpn: this.ovpn.size, espFlows: this.esp.size };
    for (const s of this.ike.values()) {
      const errs = s.notifies.filter((x) => x.code < 16384);
      const weak = s.tx.filter((x) => /MODP-768|MODP-1024|MODP-1536|3DES|MD5|SHA1/.test(x));
      if (errs.length) {
        const code = errs[0].code;
        ctx.add({
          sev: 'HIGH', area: 'vpn', domain: 'VPN', owner: 'Network / VPN team',
          title: `IPsec VPN to ${ctx.nm(s.resp)} fails: gateway answers ${IKE_NOTIFY[code] || 'notify ' + code} (${plural(s.req.length, 'attempt')})`,
          summary: `IKEv${s.major} negotiation from ${ctx.nm(s.init)} is rejected by the gateway before the tunnel comes up.`,
          affected: [s.init, s.resp],
          evidence: [`${s.req.length} initiator messages (first frame ${s.req[0] ? s.req[0].n : '-'}), ${s.rsp.length} responses, error notify ${IKE_NOTIFY[code] || code} in frame ${errs[0].n}`]
            .concat(s.tx.length ? [`Client proposal: ${s.tx.join(', ')}`] : []).concat(weak.length ? [`Legacy algorithms in the proposal: ${weak.join(', ')} (disabled on most current gateways)`] : []),
          cause: (IKE_NOTIFY_CAUSE[code] || 'The gateway refused the negotiation.') + (code === 14 && weak.length ? ' The client only proposes legacy algorithms, which the gateway policy no longer accepts.' : ''),
          fix: code === 14 ? ['Update the client VPN profile to a proposal the gateway allows (for example AES-GCM-256, PRF-SHA2-256, DH group 19/20 or 14).', 'Compare with the gateway IKE policy / crypto profile.'] : ['Check the gateway IKE logs for this peer and correct the profile.'],
          verify: ['Gateway: show crypto ikev2 sa / debug crypto ikev2 (Cisco), or the VPN log for the client IP.', 'Client: reconnect and check the IKE log.'],
          filter: `isakmp && ip.addr==${s.resp}`, times: s.req.map((x) => x.ts), rank: 50 + s.req.length,
        });
      } else if (s.req.length >= 3 && !s.rsp.length) {
        ctx.add({
          sev: 'HIGH', area: 'vpn', domain: 'VPN / firewall', owner: 'Network / VPN team', title: `IPsec gateway ${ctx.nm(s.resp)} never answers IKE (${s.req.length} attempts from ${s.init})`,
          summary: 'IKE requests leave the client and nothing comes back.', affected: [s.init, s.resp], evidence: [`First request frame ${s.req[0].n} at ${ctx.t(s.req[0].ts)}`],
          cause: 'UDP 500/4500 blocked on the path (hotel, guest Wi-Fi or local firewall), the gateway is down, or the client targets the wrong address.',
          fix: ['Check that UDP 500 and 4500 are allowed outbound from this network.', 'Check gateway reachability and its IKE listener.'], verify: [`nc -vzu ${s.resp} 500`],
          filter: `isakmp && ip.addr==${s.resp}`, times: s.req.map((x) => x.ts), rank: s.req.length,
        });
      }
    }
    for (const w of this.wg.values()) {
      if (w.init.length < 3 || w.resp) continue;
      ctx.add({
        sev: 'HIGH', area: 'vpn', domain: 'VPN', owner: 'Network / VPN team',
        title: `WireGuard handshake to ${ctx.nm(w.srv)}:${w.port} never answered (${w.init.length} initiations from ${w.cli})`,
        summary: 'The client retries the handshake every few seconds and never gets a response, so the tunnel is down.', affected: [w.cli, w.srv],
        evidence: [`Handshake initiations in frames ${w.init.slice(0, 6).map((x) => x.n).join(', ')}${w.init.length > 6 ? ', ...' : ''}`, `Interval about ${fmtS(median(w.init.slice(1).map((x, i) => x.ts - w.init[i].ts)) || 0)}, no handshake response, no data packets`],
        cause: 'WireGuard silently ignores handshakes it cannot authenticate, so no answer means: UDP to this port is blocked, the server is down, or the server does not know the client public key (peer not configured, wrong key, or wrong endpoint).',
        fix: [`Check that UDP ${w.port} is allowed to ${w.srv}.`, 'On the server, check that the client public key is configured as a peer (wg show).', 'Check the endpoint address and port in the client configuration.'],
        verify: ['wg show   (server: latest handshake for the peer)', `nc -vzu ${w.srv} ${w.port}`], filter: `wg && ip.addr==${w.srv}`, times: w.init.map((x) => x.ts), rank: w.init.length,
      });
    }
    for (const v of this.ovpn.values()) {
      if (v.resets.length < 3 || v.replies) continue;
      ctx.add({ sev: 'HIGH', area: 'vpn', domain: 'VPN', owner: 'Network / VPN team', title: `OpenVPN server ${ctx.nm(v.srv)}:1194 does not answer (${v.resets.length} connection attempts)`,
        summary: 'Hard-reset packets from the client get no reply.', affected: [v.cli, v.srv], evidence: [`First attempt frame ${v.resets[0].n}`],
        cause: 'UDP 1194 blocked, server down, or tls-auth/tls-crypt key mismatch (the server drops packets it cannot authenticate).', fix: ['Check firewall and the OpenVPN server log for the client IP.'],
        verify: [`nc -vzu ${v.srv} 1194`], filter: `openvpn && ip.addr==${v.srv}`, times: v.resets.map((x) => x.ts), rank: v.resets.length });
    }
  }
}
