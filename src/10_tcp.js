// ------------------------------------------------------------------ TCP analysis
const F_FIN = 1, F_SYN = 2, F_RST = 4, F_PSH = 8, F_ACK = 16;

function relSeq(dir, seq) {
  let r = (seq - dir.base) >>> 0;
  if (r > 0x80000000) r -= 0x100000000;
  return r;
}

function newDir(src, sport, dst, dport) {
  return {
    src, sport, dst, dport, base: null, next: null, isn: null, ws: -1, mss: -1, sackOk: false,
    pkts: 0, bytes: 0, dataPkts: 0, dataBytes: 0, newBytes: 0, retrans: 0, retransBytes: 0, fastRetrans: 0, spurious: 0,
    ooo: 0, gaps: 0, holes: [], holeFilled: 0, captureMissed: 0,
    lastAck: null, lastWinRaw: -1, win: -1, maxAck: null, dupAcks: 0, curDup: 0,
    zwActive: false, zwStart: 0, zwStartN: 0, zwEpisodes: [], zwPkts: 0, zwProbes: 0, winFull: 0, keepalive: 0,
    ttl: new Map(), maxSeg: 0, bigRetrans: new Map(), fin: null, segs: [], segBytes: 0,
    firstData: null, lastData: null, retransTimes: [], retransN: [], gapTimes: [], smallAcked: false, segLens: new Map(), dataGaps: 0, dataGapsShort: 0, lastDataTs: null,
  };
}

class TcpAnalyzer {
  constructor(ctx) { this.ctx = ctx; this.map = new Map(); this.conns = []; }

  key(p) { const a = p.src + '|' + p.sport, b = p.dst + '|' + p.dport; return a < b ? a + '>' + b : b + '>' + a; }

  process(p, n, ts) {
    const f = p.tcpFlags, SYN = f & F_SYN, ACK = f & F_ACK, RST = f & F_RST, FIN = f & F_FIN;
    const k = this.key(p);
    let c = this.map.get(k);
    if (c && SYN && !ACK) {
      const d0 = c.d[c.client === null ? 0 : c.client];
      const sameDir = d0.src === p.src && d0.sport === p.sport;
      if (!(sameDir && d0.isn === p.seq) && (c.closed || ts - c.lastTs > 1 || c.synAckTs !== null)) c = null;
    }
    if (!c) {
      c = {
        id: this.conns.length + 1, d: [newDir(p.src, p.sport, p.dst, p.dport), newDir(p.dst, p.dport, p.src, p.sport)],
        firstTs: ts, lastTs: ts, firstN: n, synTs: null, synN: 0, synTimes: [], synAckTs: null, synAckN: 0, synAckCount: 0, hsAckTs: null,
        refused: null, rst: null, closed: false, client: null, wsOk: false, rtt: null,
        appDelays: [], awaiting: null, reqAckTs: null, http: [], icmpErr: null, scan: false,
      };
      if (SYN && !ACK) c.client = 0; else if (SYN && ACK) c.client = 1;
      this.map.set(k, c);
      this.conns.push(c);
    }
    const di = (c.d[0].src === p.src && c.d[0].sport === p.sport) ? 0 : 1;
    const d = c.d[di], o = c.d[1 - di];
    c.lastTs = ts;
    d.pkts++; d.bytes += p.len;
    if (!RST) inc(d.ttl, p.ttl);
    const len = p.plen;

    // ---- handshake
    if (SYN && !ACK) {
      if (c.synTs === null) {
        c.synTs = ts; c.synN = n; d.isn = p.seq; d.base = p.seq; d.next = 1;
        d.ws = p.ws; d.mss = p.mss; d.sackOk = p.sackOk;
      }
      c.synTimes.push(ts);
    } else if (SYN && ACK) {
      if (c.synAckTs === null) {
        c.synAckTs = ts; c.synAckN = n; d.isn = p.seq; d.base = p.seq; d.next = 1;
        d.ws = p.ws; d.mss = p.mss; d.sackOk = p.sackOk;
        c.wsOk = d.ws >= 0 && o.ws >= 0;
        if (c.client === null) c.client = 1 - di;
      } else c.synAckCount++;
    }
    if (!SYN && ACK && c.synAckTs !== null && c.hsAckTs === null && di === c.client) {
      c.hsAckTs = ts;
      if (c.synTs !== null) c.rtt = ts - c.synTs - (c.synTimes.length > 1 ? (c.synTimes[c.synTimes.length - 1] - c.synTs) : 0);
    }

    // ---- window bookkeeping
    const raw = p.win;
    let scaled = raw;
    if (!SYN && c.synAckTs !== null && c.wsOk) scaled = raw * Math.pow(2, d.ws);
    if (!SYN && !RST) {
      if (raw === 0) {
        d.zwPkts++;
        if (!d.zwActive) { d.zwActive = true; d.zwStart = ts; d.zwStartN = n; }
      } else if (d.zwActive) {
        d.zwEpisodes.push({ start: d.zwStart, end: ts, n: d.zwStartN });
        d.zwActive = false;
      }
    }

    // ---- data
    let cls = '';
    if (len > 0 && !SYN) {
      if (d.base === null) { d.base = (p.seq - 1) >>> 0; }
      const s = relSeq(d, p.seq), e = s + len;
      if (o.zwActive && len <= 1) { cls = 'zwp'; d.zwProbes++; }
      else if (d.next !== null && len <= 1 && s === d.next - 1) { cls = 'ka'; d.keepalive++; }
      else if (d.next === null || s >= d.next) {
        cls = 'new';
        if (d.next !== null && s > d.next) {
          d.holes.push({ s: d.next, e: s, ts, n });
          d.gaps++;
          if (d.gapTimes.length < 3000) d.gapTimes.push(ts);
        }
        d.next = e;
      } else {
        let hi = -1;
        for (let i = 0; i < d.holes.length; i++) { const h = d.holes[i]; if (s < h.e && e > h.s) { hi = i; break; } }
        if (hi >= 0) {
          const h = d.holes[hi];
          const thr = Math.max(0.003, (c.rtt || 0) * 0.5);
          if (ts - h.ts < thr) cls = 'ooo'; else { cls = 'retrans'; d.holeFilled++; }
          if (s <= h.s && e >= h.e) d.holes.splice(hi, 1);
          else if (s <= h.s) h.s = e;
          else if (e >= h.e) h.e = s;
          else { d.holes.splice(hi, 1, { s: h.s, e: s, ts: h.ts, n: h.n }, { s: e, e: h.e, ts: h.ts, n: h.n }); }
        } else cls = 'retrans';
        if (e > d.next) d.next = e;
      }
      if (cls === 'retrans') {
        d.retrans++; d.retransBytes += len; p.tcpRetx = true;
        if (o.curDup >= 2 && o.lastAck === s) d.fastRetrans++;
        if (o.maxAck !== null && o.maxAck >= e) d.spurious++;
        if (d.retransTimes.length < 5000) { d.retransTimes.push(ts); d.retransN.push(n); }
        const br = getOr(d.bigRetrans, s, () => ({ count: 0, len, first: ts, last: ts, n }));
        br.count++; br.last = ts;
      } else if (cls === 'ooo') d.ooo++;
      if (cls === 'new' || cls === 'retrans' || cls === 'ooo') {
        d.dataPkts++; d.dataBytes += len;
        if (cls !== 'retrans') {
          d.newBytes += len;
          if (d.segLens.size < 64 || d.segLens.has(len)) inc(d.segLens, len);
          if (d.lastDataTs !== null) { d.dataGaps++; if (ts - d.lastDataTs < 2 * (c.rtt || 0.05) + 0.01) d.dataGapsShort++; }
          d.lastDataTs = ts;
        }
        if (len > d.maxSeg) d.maxSeg = len;
        if (d.firstData === null) d.firstData = ts;
        d.lastData = ts;
        if (len >= 1000 && cls === 'new' && !d.bigRetrans.has(s)) d.bigRetrans.set(s, { count: 0, len, first: ts, last: ts, n });
      }
      if (cls === 'new' && o.lastAck !== null && c.wsOk && o.win > 0 && e - o.lastAck > o.win) d.winFull++;
      if ((cls === 'new' || cls === 'ooo' || cls === 'retrans') && s - 1 < 131072 && d.segBytes < 262144) {
        d.segs.push({ s: s - 1, b: p.d.slice(p.pl, p.pl + len), ts, n });
        d.segBytes += len;
      }
      if (cls === 'new' || cls === 'ooo') {
        this.ctx.app.onTcpData(c, di, p, ts, n, s);
        if (c.client !== null) {
          if (di === c.client) { c.awaiting = { ts, n }; c.reqAckTs = null; }
          else if (c.awaiting) {
            const delay = ts - c.awaiting.ts;
            if (delay > 2 && c.reqAckTs !== null && !o.zwActive) c.appDelays.push({ delay, ts, n, reqTs: c.awaiting.ts, reqN: c.awaiting.n });
            c.awaiting = null;
          }
        }
      }
    }

    // ---- acknowledgements
    if (ACK && o.base !== null) {
      const a = relSeq(o, p.ack);
      if (len === 0 && !SYN && !FIN && !RST) {
        if (d.lastAck !== null && a === d.lastAck && raw === d.lastWinRaw && o.next !== null && o.next > a) { d.dupAcks++; d.curDup++; }
        else if (d.lastAck === null || a !== d.lastAck) d.curDup = 0;
        if (c.client !== null && di !== c.client && c.awaiting && a >= 1) c.reqAckTs = ts;
      }
      if (o.next !== null && a > o.next + 1 && !SYN && !RST) { o.captureMissed++; o.next = a; }
      if (o.holes.length) {
        o.holes = o.holes.filter((h) => { if (a >= h.e) { o.captureMissed++; return false; } return true; });
      }
      if (a > 1 && o.dataBytes > 0) o.smallAcked = true;
      if (d.maxAck === null || a > d.maxAck) d.maxAck = a;
      d.lastAck = a;
    }
    if (!SYN) { d.lastWinRaw = raw; d.win = scaled; }

    // ---- teardown
    if (FIN && d.fin === null) d.fin = ts;
    if (RST) {
      if (c.synAckTs === null && c.synTs !== null && di !== c.client) c.refused = { ts, n };
      else if (!c.rst) c.rst = { ts, n, by: di, ttl: p.ttl, ipid: p.ipid, afterFin: d.fin !== null || o.fin !== null, seqOk: true };
      c.closed = true;
    }
    if (c.d[0].fin !== null && c.d[1].fin !== null) c.closed = true;
  }

  markIcmp(inner, ic, ts, n, from) {
    const k = this.key({ src: inner.src, sport: inner.sport, dst: inner.dst, dport: inner.dport });
    const c = this.map.get(k);
    if (c && !c.icmpErr) c.icmpErr = { type: ic.type, code: ic.code, ts, n, from };
  }

  finish() {
    const ctx = this.ctx;
    for (const c of this.conns) {
      for (const d of c.d) if (d.zwActive) { d.zwEpisodes.push({ start: d.zwStart, end: ctx.lastTs, n: d.zwStartN, open: true }); d.zwActive = false; }
      if (c.client === null) {
        const a = c.d[0].sport, b = c.d[1].sport;
        if (a < 1024 && b >= 1024) c.client = 1;
        else if (b < 1024 && a >= 1024) c.client = 0;
        else c.client = a > b ? 0 : 1;
      }
      c.cli = c.d[c.client]; c.srv = c.d[1 - c.client];
    }
    this.detectScans();
    this.capturePoint();
    this.findings();
  }

  detectScans() {
    const ctx = this.ctx;
    const bySrc = new Map();
    for (const c of this.conns) {
      if (c.synTs === null || c.hsAckTs !== null && (c.cli.dataBytes + c.srv.dataBytes) > 0) continue;
      const s = getOr(bySrc, c.cli.src, () => ({ ports: new Map(), hosts: new Map(), conns: [] }));
      getOr(s.ports, c.srv.src, () => new Set()).add(c.srv.sport);
      getOr(s.hosts, c.srv.sport, () => new Set()).add(c.srv.src);
      s.conns.push(c);
    }
    this.scans = [];
    for (const [src, s] of bySrc) {
      let target = null, maxPorts = 0, sweepPort = null, maxHosts = 0;
      for (const [h, ps] of s.ports) if (ps.size > maxPorts) { maxPorts = ps.size; target = h; }
      for (const [pt, hs] of s.hosts) if (hs.size > maxHosts) { maxHosts = hs.size; sweepPort = pt; }
      if (maxPorts >= 50 || maxHosts >= 40) {
        const open = new Set();
        for (const c of s.conns) { c.scan = true; if (c.synAckTs !== null) open.add(c.srv.src + ':' + c.srv.sport); }
        const ts = s.conns.map((c) => c.firstTs);
        this.scans.push({ src, target, maxPorts, sweepPort, maxHosts, open: Array.from(open), first: Math.min(...ts), last: Math.max(...ts), n: s.conns[0].firstN, count: s.conns.length, times: ts });
      }
    }
  }

  capturePoint() {
    const a = [], b = [];
    for (const c of this.conns) {
      if (c.scan || c.synTs === null || c.synAckTs === null || c.hsAckTs === null) continue;
      a.push(c.synAckTs - c.synTs); b.push(c.hsAckTs - c.synAckTs);
    }
    let cp = 'unknown';
    if (a.length >= 3) {
      const ma = median(a), mb = median(b);
      if (ma > 4 * mb) cp = 'client'; else if (mb > 4 * ma) cp = 'server'; else cp = 'middle';
    }
    this.ctx.capturePoint = cp;
    this.ctx.stats.handshakeSplit = { samples: a.length, toServer: median(a), toClient: median(b) };
  }

  findings() {
    const ctx = this.ctx, nm = (ip) => ctx.nm(ip), ep = (ip, port) => ctx.nm(ip) + ':' + port;
    const real = this.conns.filter((c) => !c.scan);
    const st = { connections: this.conns.length, attempts: 0, established: 0, refused: 0, unanswered: 0, midstream: 0,
      dataBytes: 0, retransBytes: 0, retrans: 0, zeroWindow: 0, rtts: [] };
    for (const c of real) {
      if (c.synTs !== null) {
        st.attempts++;
        if (c.synAckTs !== null) st.established++;
        else if (c.refused) st.refused++;
        else st.unanswered++;
      } else st.midstream++;
      for (const d of c.d) { st.dataBytes += d.dataBytes; st.retransBytes += d.retransBytes; st.retrans += d.retrans; st.zeroWindow += d.zwEpisodes.length; }
      if (c.rtt !== null) st.rtts.push(c.rtt);
    }
    st.retransRate = st.dataBytes ? st.retransBytes / st.dataBytes : 0;
    st.rttMedian = median(st.rtts); st.rttP95 = quantile(st.rtts, 0.95);
    ctx.stats.tcp = st;

    // ---------- packet loss per sender
    const lossBySender = new Map();
    for (const c of real) for (const d of c.d) {
      if (d.dataBytes < 20000 || d.retrans < 3) continue;
      const rate = d.retransBytes / d.dataBytes;
      if (rate < 0.01) continue;
      getOr(lossBySender, d.src, () => []).push({ c, d, rate });
    }
    for (const [sender, flows] of lossBySender) {
      const worst = Math.max(...flows.map((x) => x.rate));
      const upstream = flows.reduce((s, x) => s + x.d.holeFilled, 0);
      const total = flows.reduce((s, x) => s + x.d.retrans, 0);
      const fast = flows.reduce((s, x) => s + x.d.fastRetrans, 0);
      const spur = flows.reduce((s, x) => s + x.d.spurious, 0);
      const dup = flows.reduce((s, x) => s + (x.c.d[0] === x.d ? x.c.d[1] : x.c.d[0]).dupAcks, 0);
      const receivers = uniq(flows.map((x) => x.d.dst));
      const remote = !ctx.isLocal(sender);
      const where = upstream > total * 0.5
        ? `The missing segments never reached the capture point and were resent later, so the packets were dropped between ${nm(sender)} and the capture point${remote ? ' (WAN, ISP or remote side)' : ''}.`
        : `The original segments passed the capture point and were still resent, so packets (or the ACKs coming back) were lost between the capture point and ${listShort(receivers.map(nm), 3)}.`;
      const times = [].concat(...flows.map((x) => x.d.retransTimes));
      ctx.add({
        sev: worst >= 0.03 ? 'HIGH' : 'MEDIUM', area: 'tcploss', domain: remote ? 'Network / WAN' : 'Network', owner: remote ? 'Network team / ISP' : 'Network team',
        title: `Packet loss on traffic from ${nm(sender)} (${pct(worst)} retransmitted${flows.length > 1 ? ', ' + flows.length + ' flows' : ''})`,
        summary: `${plural(total, 'retransmission')} across ${plural(flows.length, 'flow')} from ${nm(sender)}; the worst flow resent ${pct(worst)} of its data, which slows TCP down sharply.`,
        affected: uniq([sender].concat(receivers)),
        evidence: flows.slice(0, 8).map((x) => `${ep(x.d.src, x.d.sport)} -> ${ep(x.d.dst, x.d.dport)}: ${fmtBytes(x.d.dataBytes)} sent, ${x.d.retrans} retransmissions (${pct(x.rate)}), ${x.d.fastRetrans} fast retransmissions, ${x.d.holeFilled} segments missing at the capture point and resent later, ${(x.c.d[0] === x.d ? x.c.d[1] : x.c.d[0]).dupAcks} duplicate ACKs from the receiver, first retransmission in frame ${x.d.retransN[0]}`)
          .concat(spur ? [`${spur} spurious retransmissions (data resent although it was already acknowledged): the sender's retransmission timer fired too early, typical of delay spikes.`] : [])
          .concat([`Overall: ${total} retransmissions, ${fast} fast retransmissions, ${dup} duplicate ACKs.`]),
        cause: `${where} TCP treats loss as congestion and cuts its sending rate, so even 1-2% loss makes downloads much slower than the link speed. Typical sources are a congested or policed WAN link, interface errors (CRC, duplex mismatch, bad cable or optic) or an overloaded device on the path.`,
        fix: [
          `Check interface counters for errors and output drops on every hop between the capture point and ${nm(sender)} (look for CRC errors, input errors, output drops, duplex mismatch).`,
          remote ? `Check WAN utilisation and any QoS policer or shaper toward ${nm(sender)}; if the loss is outside your network, open an ISP ticket with these timestamps.` : `Check the switch and router ports toward ${nm(sender)} and the host NIC.`,
          'Run a long path test to find the hop where loss starts.',
          'Capture again on the other side of the suspected link to confirm where packets disappear.',
        ],
        verify: [`mtr -rwbzc 300 ${sender}`, `pathping -n -q 200 ${sender}`, `show interfaces | include line protocol|errors|drops`, `iperf3 -c ${sender} -R -t 30   (if an iperf3 server is available)`],
        filter: `ip.addr==${sender} && (tcp.analysis.retransmission || tcp.analysis.lost_segment || tcp.analysis.duplicate_ack)`,
        times, rank: worst * 1000 + total,
      });
    }

    // ---------- zero window
    for (const c of real) for (const d of c.d) {
      if (!d.zwEpisodes.length) continue;
      const stall = d.zwEpisodes.reduce((s, e) => s + (e.end - e.start), 0);
      const sender = d === c.d[0] ? c.d[1] : c.d[0];
      const recvLocalClient = c.cli === d;
      ctx.add({
        sev: stall >= 5 ? 'HIGH' : stall >= 0.5 ? 'MEDIUM' : 'LOW', area: 'window', domain: recvLocalClient ? 'Client host' : 'Server host', owner: recvLocalClient ? 'Endpoint / desktop team' : 'Server / application team',
        title: `${nm(d.src)} stopped accepting data from ${ep(sender.src, sender.sport)} (${plural(d.zwEpisodes.length, 'Zero Window episode')}, ${fmtS(stall)} stalled)`,
        summary: `The receive buffer on ${nm(d.src)} filled up ${plural(d.zwEpisodes.length, 'time')}; the transfer stood still for ${fmtS(stall)} in total while the sender probed.`,
        affected: [d.src, sender.src],
        evidence: d.zwEpisodes.slice(0, 8).map((e, i) => `Episode ${i + 1}: window 0 from frame ${e.n} at ${ctx.t(e.start)}, stalled ${fmtS(e.end - e.start)}${e.open ? ' (still closed at end of capture)' : ''}`)
          .concat([`${d.zwPkts} packets advertised window 0, ${sender.zwProbes} zero-window probes from the sender, ${sender.winFull} times the sender filled the advertised window.`]),
        cause: `${nm(d.src)} advertised a receive window of zero: its application did not read data from the socket as fast as the network delivered it. The network is not the bottleneck here; the receiving host is (application busy, slow disk, CPU, antivirus scanning, or a small receive buffer).`,
        fix: [`Check CPU, disk queue and memory on ${nm(d.src)} at ${ctx.t(d.zwEpisodes[0].start)}.`, 'Check antivirus or endpoint security scanning of the data being received and add exclusions if appropriate.', 'Check the receiving application (logs, thread pool, slow writes to disk or to a backend).', 'If the window is small even when idle, check receive buffer and window scaling settings.'],
        verify: [`ss -tmi dst ${sender.src}   (Linux: Recv-Q stays high while the app is slow)`, `Get-Counter '\\PhysicalDisk(_Total)\\Avg. Disk Queue Length','\\Processor(_Total)\\% Processor Time' -Continuous   (Windows)`, `netsh int tcp show global   (Windows: receive window auto-tuning)`],
        filter: `ip.addr==${d.src} && ip.addr==${sender.src} && (tcp.analysis.zero_window || tcp.analysis.zero_window_probe || tcp.analysis.window_full)`,
        times: d.zwEpisodes.map((e) => e.start), rank: stall,
      });
    }

    // ---------- refused / unanswered connection attempts
    const refused = new Map(), unans = new Map(), slowSyn = new Map();
    for (const c of real) {
      if (c.synTs === null) continue;
      const k = c.srv.src + ':' + c.srv.sport;
      if (c.synAckTs === null && c.refused) getOr(refused, k, () => ({ ip: c.srv.src, port: c.srv.sport, list: [], clients: new Set(), all: 0 })).list.push(c);
      else if (c.synAckTs === null && !c.refused && ctx.lastTs - c.synTs > 1) getOr(unans, k, () => ({ ip: c.srv.src, port: c.srv.sport, list: [], clients: new Set() })).list.push(c);
      else if (c.synAckTs !== null && c.synTimes.length > 1) getOr(slowSyn, k, () => ({ ip: c.srv.src, port: c.srv.sport, list: [] })).list.push(c);
    }
    const attemptsTo = (ip, port) => real.filter((c) => c.synTs !== null && c.srv.src === ip && c.srv.sport === port).length;
    for (const g of refused.values()) {
      const tot = attemptsTo(g.ip, g.port), svc = ctx.svc(g.port);
      const all = g.list.length === tot;
      ctx.add({
        sev: all && g.list.length >= 3 ? 'HIGH' : 'MEDIUM', area: 'tcpconn', domain: 'Server', owner: 'Server / application team',
        title: `${ep(g.ip, g.port)}${svc ? ' (' + svc + ')' : ''} refused ${g.list.length} of ${tot} connection attempts`,
        summary: `The server (or a firewall in front of it) answered SYN with RST: nothing is listening on TCP ${g.port}, or the connection is actively rejected.`,
        affected: [g.ip].concat(uniq(g.list.map((c) => c.cli.src))),
        evidence: g.list.slice(0, 6).map((c) => `${ep(c.cli.src, c.cli.sport)} SYN in frame ${c.synN} answered by RST in frame ${c.refused.n} after ${fmtMs(c.refused.ts - c.synTs)}`),
        cause: `A RST in reply to a SYN means the host is reachable but the port is closed: the service is stopped, crashed, bound to another address or port, or a firewall is configured to reject. The ${fmtMs(median(g.list.map((c) => c.refused.ts - c.synTs)))} reply time ${g.list.some((c) => c.refused.ts - c.synTs < 0.002) ? 'is very short, so the reject comes from something close to the capture point' : 'matches a round trip to the server'}.`,
        fix: [`Check that the service is running and listening on ${g.ip}:${g.port}.`, 'Check host firewall and any network firewall reject rules for this port.', 'Check the client configuration in case it uses the wrong port.'],
        verify: [`Test-NetConnection ${g.ip} -Port ${g.port}`, `nc -vz ${g.ip} ${g.port}`, `ss -ltnp | grep :${g.port}   (on the server)`],
        filter: `ip.addr==${g.ip} && tcp.port==${g.port} && (tcp.flags.syn==1 || tcp.flags.reset==1)`,
        times: g.list.map((c) => c.synTs), rank: g.list.length,
      });
    }
    for (const g of unans.values()) {
      const retries = g.list.reduce((s, c) => s + c.synTimes.length - 1, 0);
      if (!retries && g.list.length < 2) continue; // a single abandoned SYN (happy eyeballs, capture end) proves nothing
      const icmp = g.list.find((c) => c.icmpErr);
      const svc = ctx.svc(g.port);
      ctx.add({
        sev: 'MEDIUM', area: 'tcpconn', domain: icmp ? 'Network / firewall' : 'Network / firewall or server', owner: 'Network / firewall team',
        title: `Connections to ${ep(g.ip, g.port)}${svc ? ' (' + svc + ')' : ''} get no answer (${plural(g.list.length, 'attempt')}, ${plural(retries, 'SYN retry', 'SYN retries')})`,
        summary: icmp ? `SYNs to ${ep(g.ip, g.port)} were answered only by ICMP unreachable from ${icmp.icmpErr.from}.` : `SYNs to ${ep(g.ip, g.port)} were never answered; the client retried with exponential backoff and gave up.`,
        affected: [g.ip].concat(uniq(g.list.map((c) => c.cli.src))),
        evidence: g.list.slice(0, 6).map((c) => `${ep(c.cli.src, c.cli.sport)}: SYN at ${ctx.t(c.synTs)} (frame ${c.synN}), retried ${c.synTimes.length - 1} times at +${c.synTimes.slice(1).map((x) => (x - c.synTs).toFixed(1)).join(', +')} s${c.icmpErr ? ', ICMP type ' + c.icmpErr.type + ' code ' + c.icmpErr.code + ' from ' + c.icmpErr.from : ''}`),
        cause: icmp ? 'A router or firewall reports the destination as unreachable or administratively prohibited.' : 'Silence (no RST, no ICMP) is the signature of a firewall that drops the traffic, a host that is down, or a routing problem toward the server. A closed port on a live host would send RST instead.',
        fix: ['Check firewall policies on the path for this destination and port (drop rules, missing allow rule).', `Check that ${nm(g.ip)} is up and has a route back to the client subnet.`, 'If the service is expected to be remote-only, confirm the client should be connecting to it at all.'],
        verify: [`Test-NetConnection ${g.ip} -Port ${g.port}`, `traceroute -T -p ${g.port} ${g.ip}`, `tcptraceroute ${g.ip} ${g.port}`],
        filter: `ip.addr==${g.ip} && tcp.port==${g.port}`,
        times: [].concat(...g.list.map((c) => c.synTimes)), rank: g.list.length + retries,
      });
    }
    for (const g of slowSyn.values()) {
      const waits = g.list.map((c) => c.synAckTs - c.synTs);
      ctx.add({
        sev: 'LOW', area: 'tcpconn', domain: 'Network', owner: 'Network team',
        title: `Slow connection setup to ${ep(g.ip, g.port)}: SYN had to be resent (${plural(g.list.length, 'connection')})`,
        summary: `The first SYN or SYN-ACK was lost, adding about ${fmtS(median(waits))} before the connection opened.`,
        affected: [g.ip], evidence: g.list.slice(0, 5).map((c) => `${ep(c.cli.src, c.cli.sport)}: ${c.synTimes.length} SYNs, connected after ${fmtS(c.synAckTs - c.synTs)} (frame ${c.synN})`),
        cause: 'A lost SYN or SYN-ACK costs a full retransmission timeout (1 s or more). This points at loss, an overloaded server accept queue or SYN rate limiting.',
        fix: ['Check for loss on the path (see any packet loss findings).', 'Check server SYN backlog and listen queue overflows.'],
        verify: [`netstat -s | grep -i listen   (on the server)`], filter: `ip.addr==${g.ip} && tcp.flags.syn==1`,
        times: g.list.map((c) => c.synTs), rank: g.list.length,
      });
    }

    // ---------- resets in the middle of a session
    const injected = [], srvResets = new Map();
    for (const c of real) {
      if (!c.rst || c.synAckTs === null && c.synTs !== null) continue;
      const by = c.d[c.rst.by];
      const ttlMode = mode(by.ttl);
      if (ttlMode !== null && Math.abs(ttlMode - c.rst.ttl) >= 5 && by.dataBytes + c.d[1 - c.rst.by].dataBytes > 0) injected.push({ c, by, ttlMode });
      else if (by === c.srv && !c.rst.afterFin && (c.cli.dataBytes + c.srv.dataBytes) > 0) getOr(srvResets, c.srv.src + ':' + c.srv.sport, () => []).push(c);
    }
    if (injected.length) {
      const by = uniq(injected.map((x) => x.by.src));
      ctx.add({
        sev: 'HIGH', area: 'tcpconn', domain: 'Network / firewall', owner: 'Network / security team',
        title: `Connections torn down by a forged RST (likely firewall or IPS) - ${plural(injected.length, 'session')}`,
        summary: `RST packets claiming to come from ${listShort(by.map(nm), 3)} arrived with a TTL that does not match the server's real packets, so a device on the path injected them.`,
        affected: uniq([].concat(...injected.map((x) => [x.c.cli.src, x.c.srv.src]))),
        evidence: injected.slice(0, 6).map((x) => `${ep(x.c.cli.src, x.c.cli.sport)} <-> ${ep(x.c.srv.src, x.c.srv.sport)}: RST in frame ${x.c.rst.n} at ${ctx.t(x.c.rst.ts)} with TTL ${x.c.rst.ttl}${x.c.rst.ipid === 0 ? ' and IP ID 0' : ''}; the sender's normal packets have TTL ${x.ttlMode}; ${fmtBytes(x.c.srv.dataBytes)} had been transferred`),
        cause: 'Every packet from the real server arrives with roughly the same TTL because it crosses the same number of hops. A RST with a very different TTL (here much higher, so generated close to the capture point) was created by a middlebox: an IPS/IDS signature, firewall session timeout, URL or application filter, or a load balancer.',
        fix: ['Search firewall, IPS and proxy logs for these sessions at the listed times (look for resets, threat signatures, session aging).', 'Identify the device by the TTL: the hop count it implies points at the device position.', 'Adjust the policy or signature, or the idle timeout, once the device is found.'],
        verify: ['show log | include reset   (firewall)', 'Re-capture on the server side: if the server never sent the RST, the middlebox did.'],
        filter: `tcp.flags.reset==1 && ip.addr==${injected[0].c.srv.src}`,
        times: injected.map((x) => x.c.rst.ts), rank: injected.length,
      });
    }
    for (const [k, list] of srvResets) {
      if (list.length < 3) continue;
      ctx.add({
        sev: 'LOW', area: 'tcpconn', domain: 'Server', owner: 'Server / application team',
        title: `${k} reset ${list.length} active connections`,
        summary: 'The server ended sessions with RST instead of a normal close.', affected: [list[0].srv.src],
        evidence: list.slice(0, 5).map((c) => `${ep(c.cli.src, c.cli.sport)}: RST from server in frame ${c.rst.n} at ${ctx.t(c.rst.ts)}`),
        cause: 'Applications reset connections when they crash, hit a connection limit, time out a session, or close a socket with unread data.',
        fix: ['Check server application logs at these times.', 'Check connection and worker limits and keep-alive timeouts.'], verify: [], filter: `tcp.flags.reset==1 && ip.src==${list[0].srv.src}`,
        times: list.map((c) => c.rst.ts), rank: list.length,
      });
    }

    // ---------- MTU black hole and PMTUD
    for (const c of real) for (const d of c.d) {
      const o = d === c.d[0] ? c.d[1] : c.d[0];
      let bh = null;
      for (const [s, br] of d.bigRetrans) {
        if (br.count >= 3 && (o.maxAck === null || o.maxAck < s + br.len)) { bh = { s, ...br }; break; }
      }
      if (!bh) continue;
      if (bh.len < 1000 || c.synAckTs === null) {
        const after = d.lastData !== null && d.lastData > bh.last + 0.001;
        if (after && o.maxAck !== null && o.maxAck >= bh.s + bh.len) continue;
        ctx.add({
          sev: 'HIGH', area: 'tcpconn', domain: 'Network or remote host', owner: 'Network team / server team',
          title: `${nm(d.dst)} stopped acknowledging data from ${nm(d.src)} (${bh.count} retransmission timeouts on ${ep(d.dst, d.dport)})`,
          summary: `A ${bh.len}-byte segment was resent ${bh.count} times over ${fmtS(bh.last - bh.first)} with exponential backoff and never acknowledged: the session is dead.`,
          affected: [d.src, d.dst],
          evidence: [`Segment first sent in frame ${bh.n} at ${ctx.t(bh.first)}, last retransmission at ${ctx.t(bh.last)}`, `Retransmission intervals double each time, the signature of RTO backoff with no answer at all (not even duplicate ACKs).`,
            c.synAckTs === null ? 'The connection was already open when the capture started.' : `Handshake in frame ${c.synAckN}; earlier data was acknowledged normally.`],
          cause: `${nm(d.dst)} or the path to it disappeared in the middle of the session: host crashed or rebooted, link or route went down, a firewall or NAT dropped the session state (idle timeout, failover), or a Wi-Fi client roamed or lost association.`,
          fix: [`Check whether ${nm(d.dst)} was reachable at ${ctx.t(bh.first)} (ping, interface and routing logs).`, 'Check firewall/NAT session tables and idle timeouts for this flow.', 'Check for failovers or link flaps in that time window.'],
          verify: [`ping ${d.dst}`, `traceroute ${d.dst}`, 'show conn address ' + d.dst + '   (ASA) / diagnose sys session list (FortiGate)'],
          filter: `ip.addr==${d.dst} && tcp.port==${d.dport} && tcp.analysis.retransmission`, times: [bh.first, bh.last], rank: bh.count,
        });
        continue;
      }
      const icmp = ctx.fragNeeded.filter((x) => x.dst === d.dst || x.src === d.src);
      const smallOk = c.synAckTs !== null;
      const small = c.d.some((x) => x.dataPkts > 0 && x.maxSeg < 1000);
      if (!smallOk) continue;
      ctx.add({
        sev: 'HIGH', area: 'mtu', domain: 'Network / MTU', owner: 'Network team',
        title: `Large packets from ${nm(d.src)} to ${ep(d.dst, d.dport)} are silently dropped (MTU black hole)`,
        summary: `A ${bh.len}-byte segment was retransmitted ${bh.count} times and never acknowledged while the handshake${small ? ' and small packets' : ''} got through${icmp.length ? '' : '; no ICMP "fragmentation needed" message came back'}.`,
        affected: [d.src, d.dst],
        evidence: [`Segment of ${bh.len} bytes (frame ${bh.n}) resent ${bh.count} times between ${ctx.t(bh.first)} and ${ctx.t(bh.last)} with growing gaps (exponential backoff).`,
          `Handshake completed in frame ${c.synAckN}${small ? ', small segments were acknowledged' : ''}; the receiver never acknowledged past the large segment.`,
          icmp.length ? `ICMP fragmentation-needed was seen elsewhere: ${icmp.map((x) => x.router + ' reports MTU ' + x.mtu).join(', ')}` : 'No ICMP type 3 code 4 (fragmentation needed) for this path appears in the capture.',
          c.rst ? `The connection ended with RST at ${ctx.t(c.rst.ts)} (frame ${c.rst.n}).` : 'The connection never recovered during the capture.'],
        cause: 'Full-size packets with the DF bit set exceed the MTU somewhere on the path (typically a VPN, GRE/IPsec tunnel, PPPoE or an overlay). The router that cannot forward them should send ICMP "fragmentation needed", but it is blocked or never generated, so Path MTU Discovery fails and the sender keeps retrying the same big segment.',
        fix: [`Find the tunnel or link with the reduced MTU on the path to ${nm(d.dst)}.`, 'Clamp TCP MSS on that tunnel or router interface (for example 1360 for IPsec over a 1500-byte path).', 'Allow ICMP type 3 code 4 (and ICMPv6 Packet Too Big) through firewalls on the path.', 'As a workaround lower the MTU on the affected client or server.'],
        verify: [`ping -M do -s 1472 ${d.dst}   (Linux: lower -s until it passes; path MTU = size + 28)`, `ping -f -l 1472 ${d.dst}   (Windows)`, `tracepath ${d.dst}`, 'ip tcp adjust-mss 1360   (Cisco interface command)'],
        filter: `ip.addr==${d.dst} && tcp.len>=1000 && tcp.analysis.retransmission`,
        times: [bh.first, bh.last], rank: bh.count,
      });
    }
    for (const fn of ctx.fragNeeded) {
      ctx.add({
        sev: 'INFO', area: 'mtu', domain: 'Network / MTU', owner: 'Network team',
        title: `Path MTU toward ${nm(fn.dst)} is ${fn.mtu} bytes (reported by ${fn.router})`,
        summary: `${fn.router} sent ICMP "fragmentation needed" to ${nm(fn.src)}; Path MTU Discovery works on this path, but the reduced MTU shows a tunnel or overlay.`,
        affected: [fn.src, fn.dst], evidence: [`ICMP type 3 code 4 in frame ${fn.n} at ${ctx.t(fn.ts)}, next-hop MTU ${fn.mtu}`],
        cause: 'Not a fault by itself. It becomes one if another device on a similar path blocks these ICMP messages.',
        fix: ['Consider MSS clamping on the tunnel so hosts never need PMTUD.'], verify: [`tracepath ${fn.dst}`], filter: 'icmp.type==3 && icmp.code==4',
        times: [fn.ts], rank: 0,
      });
    }

    // ---------- throughput limits on bulk transfers
    for (const c of real) for (const d of c.d) {
      const o = d === c.d[0] ? c.d[1] : c.d[0];
      if (d.newBytes < 1e6 || c.rtt === null || d.firstData === null) continue;
      const dur = d.lastData - d.firstData;
      if (dur < 20) continue;
      const mbps = d.newBytes * 8 / dur / 1e6;
      const lossRate = d.retransBytes / Math.max(1, d.dataBytes);
      const bulk = d.dataGaps ? d.dataGapsShort / d.dataGaps : 0;
      const segMode = mode(d.segLens);
      const mss = Math.min(d.mss > 0 ? d.mss : 1460, o.mss > 0 ? o.mss : 1460);
      const rwin = o.win > 0 ? o.win : null;
      if (d.winFull / Math.max(1, d.dataPkts) >= 0.05 && rwin) {
        ctx.add({
          sev: 'MEDIUM', area: 'window', domain: 'Receiving host', owner: 'Endpoint / server team',
          title: `Receive window of ${nm(d.dst)} limits the transfer from ${ep(d.src, d.sport)} (${mbps.toFixed(1)} Mbit/s)`,
          summary: `The sender filled the advertised window ${d.winFull} times; with ${fmtMs(c.rtt)} RTT a ${fmtBytes(rwin)} window caps throughput near ${(rwin * 8 / c.rtt / 1e6).toFixed(1)} Mbit/s.`,
          affected: [d.dst, d.src], evidence: [`${fmtBytes(d.newBytes)} in ${fmtS(dur)}, ${d.winFull} window-full events out of ${d.dataPkts} data segments, last advertised window ${fmtBytes(rwin)}`],
          cause: 'The receiver advertises a window smaller than the bandwidth-delay product of the path, so the sender must stop every round trip and wait. Typical causes: window scaling disabled or stripped by a middlebox, small socket buffers, or an application that sets a fixed buffer.',
          fix: ['Check that TCP window scaling is enabled on the receiver and not stripped by a firewall.', 'Raise receive buffer limits (auto-tuning) on the receiver.'],
          verify: ['netsh int tcp show global   (Windows: Receive Window Auto-Tuning Level)', 'sysctl net.ipv4.tcp_rmem net.ipv4.tcp_window_scaling   (Linux)'],
          filter: `tcp.analysis.window_full && ip.dst==${d.dst}`, times: [d.firstData], rank: d.winFull,
        });
      } else if (mbps < 2 && lossRate < 0.005 && bulk > 0.8 && !d.zwEpisodes.length && !o.zwEpisodes.length) {
        const perRtt = d.newBytes / dur * c.rtt;
        ctx.add({
          sev: 'MEDIUM', area: 'tcploss', domain: 'Server or path bandwidth', owner: 'Server team / network team',
          title: `Slow transfer from ${ep(d.src, d.sport)}: ${mbps.toFixed(2)} Mbit/s for ${fmtS(dur)} with no loss and an open receive window`,
          summary: `Only about ${fmtBytes(perRtt)} arrive per ${fmtMs(c.rtt)} round trip although the receiver offers ${rwin ? fmtBytes(rwin) : 'a much larger window'}; the sender, or a bandwidth limit on its side, is the bottleneck.`,
          affected: [d.src, d.dst],
          evidence: [`${fmtBytes(d.newBytes)} transferred in ${fmtS(dur)} (${mbps.toFixed(2)} Mbit/s), retransmissions ${pct(lossRate)}`, `Handshake RTT ${fmtMs(c.rtt)}, receiver window ${rwin ? fmtBytes(rwin) : 'unknown'}`,
            segMode && segMode < mss * 0.75 ? `Typical segment size is ${segMode} bytes although ${mss} was negotiated: the sender sends unusually small segments.` : `Typical segment size ${segMode} bytes (MSS ${mss}).`],
          cause: 'Neither packet loss nor the receive window explains the low rate, so data leaves the sender slowly: a rate limit or shaper on the server or its uplink, a busy or throttled server, small send buffers, or a congested link on the far side that queues without dropping. Video streaming services deliberately pace downloads to the video bitrate, which looks the same and is normal.',
          fix: ['Test the same download from another location or server to separate server limits from path limits.', 'Check server-side rate limiting, shaping or QoS for this service.', 'Check utilisation of the links on the server side.'],
          verify: [`curl -o /dev/null -w "%{speed_download}\\n" <url>`, `iperf3 -c ${d.src} -R   (if available)`], filter: `ip.addr==${d.src} && tcp.port==${d.sport}`,
          times: [d.firstData], rank: 10 / Math.max(mbps, 0.01),
        });
      }
    }

    // ---------- high latency
    const slow = new Map();
    for (const c of real) if (c.rtt !== null && c.rtt > 0.25) getOr(slow, c.srv.src, () => []).push(c);
    for (const [ip, list] of slow) {
      const r = median(list.map((c) => c.rtt));
      ctx.add({
        sev: r > 0.5 ? 'MEDIUM' : 'LOW', area: 'latency', domain: ctx.isLocal(ip) ? 'Network' : 'Network / WAN', owner: ctx.isLocal(ip) ? 'Network team' : 'Network team / ISP',
        title: `High round-trip time to ${nm(ip)} (${fmtMs(r)} median, ${plural(list.length, 'connection')})`,
        summary: `Every request to ${nm(ip)} pays about ${fmtMs(r)} per round trip; chatty applications and TCP slow start suffer most.`,
        affected: [ip].concat(uniq(list.map((c) => c.cli.src))),
        evidence: list.slice(0, 5).map((c) => `${ep(c.cli.src, c.cli.sport)} -> ${ep(c.srv.src, c.srv.sport)}: handshake RTT ${fmtMs(c.rtt)} (frames ${c.synN}, ${c.synAckN})`).concat([`Median handshake RTT for all other servers in this capture: ${fmtMs(median(real.filter((c) => c.rtt !== null && c.rtt <= 0.25).map((c) => c.rtt)))}`]),
        cause: r > 0.45 ? 'A round trip above about 450 ms points at a satellite or very long-haul path, or a badly congested link with deep queues (bufferbloat).' : 'The path to this server is long or queued.',
        fix: ['Check whether the server can be reached on a shorter path or a closer site/CDN.', 'Check for queueing on the WAN link (latency that rises with load).', 'For satellite links, use WAN optimisation or protocols that tolerate latency.'],
        verify: [`mtr -rwc 100 ${ip}`, `ping -c 50 ${ip}`], filter: `ip.addr==${ip} && tcp.flags.syn==1`,
        times: list.map((c) => c.synTs), rank: r,
      });
    }

    // ---------- application response delays (non-HTTP; HTTP has its own finding)
    const delays = new Map();
    // Only for request/response protocols; long-lived TLS or push connections legitimately stay quiet.
    const RR = new Set([21, 25, 88, 110, 135, 139, 143, 389, 445, 1433, 1521, 2049, 3268, 3306, 5432, 9100]);
    for (const c of real) if (c.appDelays.length && !c.http.length && RR.has(c.srv.sport)) getOr(delays, c.srv.src + ':' + c.srv.sport, () => []).push(c);
    for (const [k, list] of delays) {
      const all = [].concat(...list.map((c) => c.appDelays));
      const worst = Math.max(...all.map((x) => x.delay));
      ctx.add({
        sev: worst > 10 ? 'HIGH' : 'MEDIUM', area: 'app', domain: 'Server / application', owner: 'Server / application team',
        title: `${k} is slow to answer requests (up to ${fmtS(worst)} server think time)`,
        summary: `The server acknowledged the requests quickly but took up to ${fmtS(worst)} to send the response, so the time is spent in the application, not the network.`,
        affected: [list[0].srv.src], evidence: all.slice(0, 6).map((x) => `Request in frame ${x.reqN} at ${ctx.t(x.reqTs)}, response in frame ${x.n} after ${fmtS(x.delay)}`),
        cause: 'Fast TCP ACK plus slow data means the request arrived and the server application, or a backend it depends on (database, storage, API), was slow.',
        fix: ['Check application and backend logs and response-time metrics for these timestamps.'], verify: [], filter: `ip.addr==${list[0].srv.src} && tcp.port==${list[0].srv.sport}`,
        times: all.map((x) => x.ts), rank: worst,
      });
    }

    // ---------- port scans
    for (const s of this.scans) {
      ctx.add({
        sev: 'MEDIUM', area: 'security', domain: 'Security', owner: 'Security team',
        title: `Port scan from ${nm(s.src)}${s.maxPorts >= 50 ? ' against ' + nm(s.target) + ' (' + s.maxPorts + ' ports)' : ' across ' + s.maxHosts + ' hosts on port ' + s.sweepPort}`,
        summary: `${nm(s.src)} sent ${s.count} connection attempts that never carried data in ${fmtS(s.last - s.first)}${s.open.length ? '; open services found: ' + s.open.join(', ') : ''}.`,
        affected: [s.src, s.target].filter(Boolean),
        evidence: [`First probe in frame ${s.n} at ${ctx.t(s.first)}, last at ${ctx.t(s.last)}`, `${s.maxPorts} distinct ports on one host, ${s.maxHosts} distinct hosts on one port`, s.open.length ? 'Ports that answered SYN-ACK: ' + s.open.join(', ') : 'No port answered SYN-ACK'],
        cause: 'Many short SYN-only probes to different ports or hosts is network reconnaissance (MITRE ATT&CK T1046). It can be an authorised vulnerability scanner or a compromised or rogue device.',
        fix: [`Identify the owner of ${nm(s.src)} (MAC ${ctx.macOf(s.src) || 'unknown'}${ctx.macOf(s.src) ? ', ' + (vendor(ctx.macOf(s.src)) || 'unknown vendor') : ''}) and confirm whether the scan is authorised.`, 'If not authorised, isolate the switch port and investigate the host.'],
        verify: [`show mac address-table address ${ctx.macOf(s.src) || '<mac>'}`], filter: `ip.src==${s.src} && tcp.flags.syn==1 && tcp.flags.ack==0`,
        times: s.times, rank: s.count,
      });
    }
  }
}

function fmtBytes(b) {
  if (b >= 1e9) return (b / 1e9).toFixed(2) + ' GB';
  if (b >= 1e6) return (b / 1e6).toFixed(1) + ' MB';
  if (b >= 1e3) return (b / 1e3).toFixed(0) + ' kB';
  return b + ' B';
}
