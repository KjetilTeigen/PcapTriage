// ------------------------------------------------------------------ main analysis
const SERVICES = { 20: 'FTP data', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 67: 'DHCP', 69: 'TFTP', 80: 'HTTP', 88: 'Kerberos', 110: 'POP3', 123: 'NTP',
  135: 'MS RPC', 137: 'NetBIOS', 139: 'SMB/NetBIOS', 143: 'IMAP', 161: 'SNMP', 162: 'SNMP trap', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 500: 'IKE', 514: 'syslog',
  587: 'SMTP submission', 636: 'LDAPS', 993: 'IMAPS', 1194: 'OpenVPN', 1433: 'MS SQL', 1521: 'Oracle', 1812: 'RADIUS', 1813: 'RADIUS acct', 2049: 'NFS', 3268: 'LDAP GC',
  3306: 'MySQL', 3389: 'RDP', 4500: 'IPsec NAT-T', 5060: 'SIP', 5061: 'SIP TLS', 5432: 'PostgreSQL', 5900: 'VNC', 5985: 'WinRM', 5986: 'WinRM HTTPS', 8080: 'HTTP alt',
  8443: 'HTTPS alt', 9100: 'printing', 51820: 'WireGuard' };

const AREAS = [
  ['tcpconn', 'TCP connections'], ['tcploss', 'Packet loss and retransmissions'], ['window', 'Receive windows'], ['latency', 'Latency'], ['dns', 'DNS'], ['dhcp', 'DHCP'],
  ['lan', 'LAN (ARP, broadcast)'], ['ipv6', 'IPv6 router advertisements'], ['icmp', 'ICMP and reachability'], ['mtu', 'Routing and MTU'], ['http', 'Web (HTTP)'],
  ['routing', 'Routing protocols'], ['redund', 'Gateway redundancy and spanning tree'], ['auth', 'Authentication'], ['app', 'Applications and databases'], ['tls', 'TLS and certificates'], ['voip', 'VoIP (SIP and RTP)'], ['vpn', 'VPN (IPsec, WireGuard, OpenVPN)'],
  ['wifi', 'Wi-Fi association and security'], ['roam', 'Wi-Fi roaming'], ['air', 'Wi-Fi airtime and RF'], ['security', 'Scanning and discovery'], ['misc', 'Other services'], ['capture', 'Capture quality'],
];
const SEV_ORDER = { HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 };

function analyzer(opts, progress, total) {
  opts = opts || {};
  ouiLoadSync();
  const info = {};
  const ctx = {
    stats: {}, findings: [], names: new Map(), hosts: new Map(), hostnames: new Map(), fragNeeded: [], baseTs: 0,
    firstTs: null, lastTs: null, rogueVictims: new Set(), gwMac: null, gwIp: null, lanPrefix: null, capturePoint: 'unknown',
  };
  ctx.add = (f) => ctx.findings.push(f);
  ctx.learnName = (ip, name) => { if (!ip || !name || name === '.' || name.length > 120) return; inc(getOr(ctx.names, ip, () => new Map()), name.toLowerCase()); };
  ctx.nameOf = (ip) => { const m = ctx.names.get(ip); return m ? mode(m) : null; };
  ctx.nm = (ip) => { const n = ctx.nameOf(ip); return n && n !== ip ? ip + ' (' + n + ')' : ip; };
  ctx.extra = (ip, nm) => (nm && nm.toLowerCase().replace(/:\d+$/, '') !== (ctx.nameOf(ip) || '') ? ' (' + nm + ')' : '');
  ctx.t = (ts) => 't=' + (ts - ctx.firstTs).toFixed(ts - ctx.firstTs < 10 ? 3 : 2) + ' s';
  ctx.svc = (port) => SERVICES[port] || '';
  ctx.learnMac = (ip, m) => { const h = ctx.hosts.get(ip); if (h) inc(h.macs, m); };
  ctx.macOf = (ip) => { const h = ctx.hosts.get(ip); if (!h || !h.macs.size) return null; const m = mode(h.macs); return m === ctx.gwMac && ip !== ctx.gwIp ? null : m; };
  ctx.inLan = (ip) => ctx.lanNet !== null && ctx.lanNet !== undefined && isIPv4(ip) && ((ip4num(ip) & ((0xffffffff << (32 - ctx.lanLen)) >>> 0)) >>> 0) === ctx.lanNet;
  ctx.isLocal = (ip) => ctx.inLan(ip) || (ctx.localIps ? ctx.localIps.has(ip) : isPrivate4(ip));
  ctx.seenSrc = (ip) => { const h = ctx.hosts.get(ip); return !!(h && h.txPkts); };

  const tcp = new TcpAnalyzer(ctx), http = new HttpAnalyzer(ctx), tls = new TlsAnalyzer(ctx), dns = new DnsAnalyzer(ctx), dhcp = new DhcpAnalyzer(ctx);
  ctx.wpa = opts.wpa || null;
  const wifi = new WifiAnalyzer(ctx), ctrl = new CtrlAnalyzer(ctx);
  const arp = new ArpAnalyzer(ctx), icmp = new IcmpAnalyzer(ctx), ntp = new NtpAnalyzer(ctx), voip = new VoipAnalyzer(ctx), vpn = new VpnAnalyzer(ctx);
  ctx.app = { onTcpData: (c, di, p, ts, n, s) => { http.onTcpData(c, di, p, ts, n, s); voip.onTcpData(c, di, p, ts, n, s); ctrl.onTcpData(c, di, p, ts, n); } };
  ctx.arpFrom = (m) => arp.reqs.filter((r) => r.sha === m);

  const p = {};
  let n = 0, bytes = 0, undecoded = 0, truncated = 0, dups = 0, wlanProtected = 0, wlanMgmt = 0;
  const ltCount = new Map(), protoCount = new Map(), bcastPerSec = new Map(), bcastSrc = new Map(), badCsum = new Map(), csumChecked = new Map();
  const dupMap = new Map(), dupBySrc = new Map(), macSrcIps = new Map(), ipMac = new Map();
  const series = [];
  let lastProg = 0;

  let reader = null;
  const pcom = [];
  let malformed = 0, malformedFirst = null, macDupSkipped = 0;
  const onFrame = (ts, d, orig, lt, iface, com) => {
    try { frame(ts, d, orig, lt, iface, com); } catch (e) { malformed++; if (malformedFirst === null) malformedFirst = { n, msg: String(e && e.message || e) }; }
  };
  const frame = (ts, d, orig, lt, iface, com) => {
    n++;
    if (com && pcom.length < 3000) pcom.push({ n, t: ts, text: com.slice(0, 600) });
    if (ctx.firstTs === null) ctx.firstTs = ts;
    if (ts < ctx.firstTs) ctx.firstTs = ts;
    if (ctx.lastTs === null || ts > ctx.lastTs) ctx.lastTs = ts;
    bytes += orig;
    inc(ltCount, lt);
    if (progress && total && (n & 4095) === 0) { const pos = reader.fed + (d.byteOffset - reader.cur.byteOffset); if (pos - lastProg > total / 50) { lastProg = pos; progress(Math.min(0.99, pos / total)); } }
    // exact duplicates within 2 ms (SPAN / tap duplicates)
    // two independent hashes plus length instead of keeping the frame: no references into the capture buffer
    const h = fnv(d), h2 = fnv2(d);
    const prev = dupMap.get(h);
    if (prev && ts - prev.ts < 0.002 && prev.len === d.length && prev.h2 === h2) { dups++; if (dups <= 100000) inc(dupBySrc, '?'); prev.dupCount++; return; }
    dupMap.set(h, { ts, len: d.length, h2, dupCount: 0 });
    // oldest-first eviction (Map keeps insertion order): constant cost even when timestamps do not advance
    if (dupMap.size > 60000) { let k = 0; for (const key of dupMap.keys()) { dupMap.delete(key); if (++k >= 20000) break; } }
    if (d.length < orig) truncated++;
    p.len = orig;
    {
      const sec0 = Math.floor(ts - ctx.firstTs);
      while (series.length <= sec0 && series.length < 200000) series.push([0, 0]);
      if (sec0 < series.length) { series[sec0][0] += orig; series[sec0][1]++; }
    }
    if (lt === 127 || lt === 105) wifi.process(d, lt, ts, n, iface);
    else if (lt === 9 || lt === 50 || lt === 204) ctrl.raw(d, lt, ts, n);
    if (lt === 127 || lt === 105) {
      if (wifi.macRetry) { macDupSkipped++; return; }
      if (wifi.plain) { const L = wifi.plain, sta = wifi.plainSta; wifi.plain = null; for (const e of L) l3(e, 1, ts, e.length, sta); return; }
    }
    l3(d, lt, ts, orig, null);
  };
  const l3 = (d, lt, ts, orig, sta) => {
    p.len = orig;
    if (!decodeFrame(d, lt, p)) {
      undecoded++;
      if (p.wlanProtected) wlanProtected++;
      if (p.wlanMgmt) wlanMgmt++;
      p.wlanMgmt = false;
      return;
    }
    p.n = n; p.ts = ts;
    const sec = Math.floor(ts - ctx.firstTs);
    if (p.dmac && (parseInt(p.dmac.slice(0, 2), 16) & 1)) { inc(bcastPerSec, sec); if (p.smac) inc(bcastSrc, p.smac); }
    if (p.arp) { inc(protoCount, 'ARP'); arp.process(p, ts, n); return; }
    if (!p.ipv) { ctrl.l2(p, ts, n); inc(protoCount, 'other L2 (0x' + (p.etype >>> 0).toString(16) + ')'); return; }
    // host table
    const hs = getOr(ctx.hosts, p.src, () => ({ ip: p.src, macs: new Map(), txPkts: 0, txBytes: 0, rxPkts: 0, rxBytes: 0, ttl: new Map(), peers: new Map(), protos: new Map() }));
    hs.txPkts++; hs.txBytes += orig; inc(hs.ttl, p.ttl);
    const hd = getOr(ctx.hosts, p.dst, () => ({ ip: p.dst, macs: new Map(), txPkts: 0, txBytes: 0, rxPkts: 0, rxBytes: 0, ttl: new Map(), peers: new Map(), protos: new Map() }));
    hd.rxPkts++; hd.rxBytes += orig;
    for (const [h, o] of [[hs, p.dst], [hd, p.src]]) { const pe = h.peers.get(o); if (pe) { pe[0] += orig; pe[1]++; } else if (h.peers.size < 5000) h.peers.set(o, [orig, 1]); }
    if (p.smac) { inc(hs.macs, p.smac); if (p.ipv === 4) getOr(macSrcIps, p.smac, () => new Set()).add(p.src); }
    const pname = p.proto === 6 ? 'TCP' : p.proto === 17 ? 'UDP' : p.proto === 1 ? 'ICMP' : p.proto === 58 ? 'ICMPv6' : p.proto === 50 ? 'ESP' : p.proto === 47 ? 'GRE' : 'IP proto ' + p.proto;
    inc(protoCount, (p.ipv === 6 ? 'IPv6 ' : '') + pname);
    { const pl = (p.ipv === 6 ? 'IPv6 ' : '') + pname; for (const h of [hs, hd]) { const q = h.protos.get(pl); if (q) { q[0] += orig; q[1]++; } else h.protos.set(pl, [orig, 1]); } }
    if (p.frag && !p.fragFirst) return;
    // checksum validation
    if ((p.proto === 6 || p.proto === 17) && !p.frag && !p.ipTrunc && p.l4end <= p.d.length && !(p.proto === 17 && p.csum === 0 && p.ipv === 4)) {
      inc(csumChecked, p.src);
      if (p.csum !== 0 && p.ipTot <= 1500 && !l4Checksum(p)) inc(badCsum, p.src);
    }
    if (p.proto !== 6) ctrl.ip(p, ts, n); else if (p.tcpFlags & 6) ctrl.tcpSyn(p, ts, n);
    if (p.proto === 6 && p.sport >= 0) { p.tcpRetx = false; tcp.process(p, n, ts); if (sta) { wifi.tcpSeg(sta); if (p.tcpRetx) wifi.tcpRetx(sta, ts); } }
    else if (p.proto === 17 && p.sport >= 0) {
      if (p.dport >= 33434 && p.dport <= 33600) icmp.probe(p, ts);
      dns.process(p, ts, n); dhcp.process(p, ts, n); ntp.process(p, ts, n); voip.process(p, ts, n); vpn.process(p, ts, n);
    } else if (p.icmp) icmp.process(p, ts, n, tcp);
    else if (p.esp) vpn.process(p, ts, n);
  };
  reader = new CaptureStream(onFrame, info);
  const push = (chunk, final) => { reader.push(chunk, final); if (progress && total && !final) progress(Math.min(0.99, reader.fed / total)); };
  const finish = () => {
  if (n === 0) throw new Error('The capture contains no packets');

  // ---- topology: gateway MAC = MAC that sources the most distinct IPv4 addresses
  let best = 0;
  for (const [m, ips] of macSrcIps) if (ips.size > best && ips.size >= 3) { best = ips.size; ctx.gwMac = m; }
  ctx.localIps = new Set();
  const prefixes = new Map();
  for (const [ip, h] of ctx.hosts) {
    if (!h.macs.size || !isIPv4(ip)) continue;
    const m = mode(h.macs);
    if (m !== ctx.gwMac) { ctx.localIps.add(ip); inc(prefixes, ip.split('.').slice(0, 3).join('.') + '.'); }
  }
  ctx.lanPrefix = null; ctx.lanNet = null; ctx.lanLen = 24;
  const locs = Array.from(ctx.localIps).filter((ip) => !ip.startsWith('0.') && !ip.startsWith('169.254.') && !isMulticastIP(ip) && !ip.endsWith('.255')).map(ip4num);
  if (locs.length) {
    for (let len = 24; len >= 16; len--) {
      const mask = (0xffffffff << (32 - len)) >>> 0;
      const cnt = new Map();
      for (const x of locs) inc(cnt, (x & mask) >>> 0);
      const [net, c] = Array.from(cnt).sort((a, b) => b[1] - a[1])[0];
      if (c / locs.length >= 0.9 || len === 16) { ctx.lanNet = net; ctx.lanLen = len; break; }
    }
    const n4 = ctx.lanNet;
    ctx.lanPrefix = [n4 >>> 24, (n4 >>> 16) & 255, (n4 >>> 8) & 255, n4 & 255].join('.');
  }
  if (ctx.gwMac) {
    for (const [ip, h] of ctx.hosts) if (ctx.inLan(ip) && h.macs.has(ctx.gwMac) && h.txPkts) { ctx.gwIp = ip; break; }
    if (!ctx.gwIp) for (const r of arp.reqs) { const hh = ctx.hosts.get(r.spa); if (r.sha === ctx.gwMac) { ctx.gwIp = r.spa; break; } }
    if (ctx.gwIp) ctx.localIps.add(ctx.gwIp);
  }
  if (!ctx.gwMac) ctx.localIps = null;
  // MACs that forward traffic of non-local hosts (routers, or a man in the middle)
  ctx.forwarders = new Map();
  for (const [m, ips] of macSrcIps) {
    const remote = Array.from(ips).filter((ip) => !ctx.inLan(ip) && !ip.startsWith('0.') && !isMulticastIP(ip));
    if (remote.length >= 2) ctx.forwarders.set(m, new Set(remote));
  }

  // ---- per analyzer conclusions
  tcp.finish();
  http.finish();
  tls.finish(tcp);
  dns.finish(); dhcp.finish(); arp.finish(); icmp.finish(); ntp.finish(); voip.finish(); vpn.finish(); ctrl.finish(); ctx.ifaceInfo = info.interfaces || []; wifi.finish();

  // ---- broadcast / multicast load
  const bpeak = Math.max(0, ...bcastPerSec.values());
  ctx.stats.lan = { broadcastPeak: bpeak, broadcastTotal: Array.from(bcastPerSec.values()).reduce((a, b) => a + b, 0), arp: ctx.stats.arp };
  if (bpeak > 500) {
    const top = Array.from(bcastSrc).sort((a, b) => b[1] - a[1]).slice(0, 5);
    ctx.add({ sev: bpeak > 2000 ? 'HIGH' : 'MEDIUM', area: 'lan', domain: 'LAN', owner: 'Network team', title: `Broadcast/multicast storm: up to ${bpeak} frames per second`,
      summary: 'Every host on the VLAN has to process these frames.', affected: top.map(([m]) => m), evidence: top.map(([m, c]) => `${m}${vendor(m) ? ' (' + vendor(m) + ')' : ''}: ${c} broadcast/multicast frames`),
      cause: 'A switching loop, a misbehaving device or an application flooding multicast without IGMP snooping.', fix: ['Check spanning tree for topology changes and blocked ports.', 'Enable storm control and IGMP snooping.'],
      verify: ['show spanning-tree detail | include changes', 'show storm-control'], filter: 'eth.dst[0] & 1', times: [], rank: bpeak });
  }

  // ---- checksums
  const bad = Array.from(badCsum).filter(([ip, c]) => c >= 20 || c / (csumChecked.get(ip) || 1) > 0.5 && c >= 5);
  if (bad.length) {
    const offload = bad.filter(([ip, c]) => c / (csumChecked.get(ip) || 1) > (ctx.isLocal(ip) ? 0.2 : 0.5));
    for (const [ip, c] of bad) {
      const isOff = offload.some(([x]) => x === ip);
      ctx.add({
        sev: isOff ? 'INFO' : 'LOW', area: 'capture', domain: isOff ? 'Capture artefact' : 'Network', owner: isOff ? 'Nobody (benign)' : 'Network team',
        title: isOff ? `Bad checksums on all traffic sent by ${ctx.nm(ip)}: checksum offload on the capturing host (benign)` : `Possible corrupted packets from ${ctx.nm(ip)} (${c} bad TCP/UDP checksums)`,
        summary: isOff ? `${c} of ${csumChecked.get(ip)} packets from ${ip} have wrong checksums, yet its peers acknowledge the data normally. The NIC fills in checksums after the capture point, so this host is probably the one running the capture.` : 'Packets arrive with wrong checksums and will be dropped by the receiver.',
        affected: [ip], evidence: [`${c} bad of ${csumChecked.get(ip)} checked packets`],
        cause: isOff ? 'TCP/UDP checksum offload: the operating system hands the packet to the NIC with an empty or partial checksum, and the capture sees it before the NIC completes it. Not a network problem.' : 'Either bit errors on a link or NIC, or partial checksum offload on the capturing host. If the receivers acknowledge these packets normally (no retransmissions), it is an offload artefact and can be ignored.',
        fix: isOff ? ['Ignore, or disable checksum offload on the capturing NIC if clean captures are needed.'] : ['Check the link and NIC of this host for errors.'],
        verify: isOff ? ['ethtool -k eth0 | grep checksum   (Linux)'] : [], filter: `ip.src==${ip} && (tcp.checksum.status==0 || udp.checksum.status==0)`, times: [], rank: 0,
      });
    }
  }

  // ---- capture quality
  const tcpMissed = tcp.conns.reduce((a, c) => a + c.d[0].captureMissed + c.d[1].captureMissed, 0);
  ctx.stats.capture = { duplicates: dups, truncated, undecoded, wlanProtected, ifDrops: info.ifDrops || 0, tcpCaptureMissed: tcpMissed, point: ctx.capturePoint };
  if (dups) {
    ctx.add({ sev: 'INFO', area: 'capture', domain: 'Capture artefact', owner: 'Nobody (benign)', title: `${dups} frames were captured twice (SPAN/tap duplicates)`,
      summary: 'Identical frames recorded twice within 2 ms; they are left out of the loss and retransmission analysis. Wireshark would wrongly mark them as retransmissions or duplicate ACKs.',
      affected: [], evidence: [`${dups} duplicate frames`], cause: 'The mirror session copies both ingress and egress of the same traffic, or two mirror sources overlap.',
      fix: ['Mirror only one direction or one source port, or deduplicate with editcap -d.'], verify: ['editcap -d in.pcapng out.pcapng'], filter: 'frame', times: [], rank: 0 });
  }
  if (tcpMissed > 20 || info.ifDrops) {
    ctx.add({ sev: 'LOW', area: 'capture', domain: 'Capture artefact', owner: 'Whoever made the capture', title: `The capture itself dropped packets (${tcpMissed} TCP segments acknowledged but never captured${info.ifDrops ? ', interface reports ' + info.ifDrops + ' drops' : ''})`,
      summary: 'Receivers acknowledged data that is not in the file, so the capture point lost frames. Loss figures may be slightly overstated.', affected: [], evidence: [],
      cause: 'Capture buffer or SPAN port oversubscription.', fix: ['Use a larger capture buffer, a tap, or capture filters.'], verify: [], filter: 'tcp.analysis.ack_lost_segment', times: [], rank: 0 });
  }
  if (truncated) {
    ctx.add({ sev: 'INFO', area: 'capture', domain: 'Capture artefact', owner: 'Whoever made the capture', title: `${truncated} frames were truncated (snap length)`, summary: 'Application-layer checks (HTTP, TLS certificates, SIP) may be incomplete.',
      affected: [], evidence: [], cause: 'The capture used a short snap length.', fix: ['Capture with full frames (-s 0).'], verify: [], filter: 'frame.cap_len < frame.len', times: [], rank: 0 });
  }
  if (wlanProtected) {
    ctx.add({ sev: 'INFO', area: 'capture', domain: 'Capture artefact', owner: 'Whoever made the capture', title: `${wlanProtected} encrypted 802.11 data frames: Wi-Fi analysis only`, summary: opts.wpa && opts.wpa.length ? 'Some 802.11 data frames stayed encrypted: they belong to clients whose 4-way handshake is not in the capture, to a different passphrase, or to SAE (WPA3) or 802.1X networks, which cannot be decrypted from a passphrase.' : 'This is a Wi-Fi monitor-mode capture. Roaming, association and airtime are analysed from the 802.11 headers. For WPA2-Personal networks, enter the passphrase to decrypt locally and include the IP analysis; the 4-way handshake of each client must be in the capture.',
      affected: [], evidence: [], cause: 'WPA2/WPA3 encryption.', fix: ['Capture on the wired side, or decrypt in Wireshark first and export.'], verify: [], filter: 'wlan.fc.protected==1', times: [], rank: 0 });
  }

  // ---- order, ids, health, score
  // Within a severity, problems that hit the whole segment come first, then per-service ones.
  const PRIO = ['dhcp', 'dns', 'wifi', 'roam', 'tcploss', 'lan', 'ipv6', 'mtu', 'routing', 'redund', 'auth', 'tls', 'http', 'window', 'app', 'voip', 'air', 'vpn', 'tcpconn', 'latency', 'icmp', 'security', 'misc', 'capture'];
  ctx.findings.sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev] || PRIO.indexOf(a.area) - PRIO.indexOf(b.area) || b.rank - a.rank);
  // keep the report usable on captures that mix thousands of unrelated tests: at most 150 findings per area
  {
    const per = new Map(), kept = [], dropped = new Map();
    for (const f of ctx.findings) { const c = (per.get(f.area) || 0) + 1; per.set(f.area, c); if (c <= 150) kept.push(f); else inc(dropped, f.area); }
    for (const [a, k] of dropped) kept.push({ sev: 'INFO', area: a, domain: 'Report', owner: 'Nobody', title: `${k} more findings in area "${a}" not listed`, summary: 'The capture produced more than 150 findings in this area; only the most severe 150 are listed. Filter the capture (for example by host, VLAN or time) and analyse the parts separately for the full list.', affected: [], evidence: [], cause: '-', fix: [], verify: [], filter: '', times: [], rank: 0 });
    ctx.findings.length = 0; ctx.findings.push(...kept);
  }
  ctx.findings.forEach((f, i) => {
    f.id = 'F' + (i + 1);
    f.times = (f.times || []).filter((x) => typeof x === 'number').sort((a, b) => a - b);
    if (f.times.length > 400) { const st = f.times.length / 400; f.times = Array.from({ length: 400 }, (_, k) => f.times[Math.floor(k * st)]); }
    f.first = f.times.length ? f.times[0] - ctx.firstTs : null;
    f.times = f.times.map((x) => +(x - ctx.firstTs).toFixed(3));
    f.affected = uniq((f.affected || []).filter(Boolean));
    f.verify = (f.verify || []).filter(Boolean);
  });
  const S = ctx.stats;
  const seen = {
    tcpconn: !!(S.tcp && S.tcp.connections), tcploss: !!(S.tcp && S.tcp.dataBytes), window: !!(S.tcp && S.tcp.dataBytes), latency: !!(S.tcp && S.tcp.rtts.length),
    dns: !!(S.dns && S.dns.queries), dhcp: !!(S.dhcp && S.dhcp.messages), lan: !!(S.arp && S.arp.packets) || bpeak > 0, ipv6: !!(S.ipv6ra && S.ipv6ra.messages),
    icmp: !!(S.icmp && (S.icmp.errors || icmp.echo.size)), mtu: !!(S.tcp && S.tcp.dataBytes), http: !!(S.http && S.http.requests), app: !!(S.tcp && S.tcp.dataBytes),
    tls: !!(S.tls && S.tls.handshakes), voip: !!(S.voip && (S.voip.calls || S.voip.rtpStreams)), vpn: !!(S.vpn && (S.vpn.ike || S.vpn.wireguard || S.vpn.openvpn || S.vpn.espFlows)),
    security: true, misc: true, capture: true, routing: !!(S.ctrl && S.ctrl.routing), redund: !!(S.ctrl && S.ctrl.redund), auth: !!(S.ctrl && S.ctrl.auth),
    wifi: !!(S.wifi && S.wifi.frames), roam: !!(S.wifi && S.wifi.roams), air: !!(S.wifi && S.wifi.frames),
  };
  const metric = {
    tcpconn: S.tcp ? `${S.tcp.attempts} connection attempts: ${S.tcp.established} established, ${S.tcp.refused} refused, ${S.tcp.unanswered} unanswered${S.tcp.midstream ? ', ' + S.tcp.midstream + ' already open when the capture started' : ''}` : '',
    tcploss: S.tcp ? `${pct(S.tcp.retransRate)} of TCP payload retransmitted (${S.tcp.retrans} retransmissions, ${fmtBytes(S.tcp.dataBytes)} total)` : '',
    window: S.tcp ? `${plural(S.tcp.zeroWindow, 'Zero Window episode')}` : '',
    latency: S.tcp && S.tcp.rtts.length ? `Handshake RTT median ${fmtMs(S.tcp.rttMedian)}, p95 ${fmtMs(S.tcp.rttP95)}` : '',
    dns: S.dns ? `${plural(S.dns.queries, 'query', 'queries')} to ${plural(S.dns.resolvers, 'resolver')}, ${S.dns.unanswered} unanswered, median ${fmtMs(S.dns.p50)}, p95 ${fmtMs(S.dns.p95)}` : '',
    dhcp: S.dhcp ? `${plural(S.dhcp.messages, 'DHCP message')} from ${plural(S.dhcp.servers, 'server')}` : '',
    lan: `${S.arp ? S.arp.packets : 0} ARP packets, broadcast/multicast peak ${bpeak} frames/s`,
    ipv6: S.ipv6ra ? `${plural(S.ipv6ra.messages, 'router advertisement')} from ${plural(S.ipv6ra.routers, 'router')}` : '',
    icmp: S.icmp ? `${plural(S.icmp.errors, 'ICMP error message')}, ${plural(icmp.echo.size, 'ping session')}` : '',
    mtu: `${plural(ctx.fragNeeded.length, 'ICMP fragmentation-needed message')}`,
    http: S.http ? `${plural(S.http.requests, 'HTTP request')}, ${plural(S.http.errors, 'error')}` : '',
    app: '', tls: S.tls ? `${S.tls.handshakes} TLS handshakes, ${S.tls.failed} failed; versions ${Object.entries(S.tls.versions).map(([k, v]) => k + ' x' + v).join(', ') || '-'}` : '',
    voip: S.voip ? `${plural(S.voip.calls, 'SIP call')}, ${plural(S.voip.rtpStreams, 'RTP stream')}` : '',
    vpn: S.vpn ? `${plural(S.vpn.ike, 'IKE peer')}, ${plural(S.vpn.wireguard, 'WireGuard peer')}, ${plural(S.vpn.openvpn, 'OpenVPN peer')}, ${plural(S.vpn.espFlows, 'ESP flow')}` : '',
    wifi: S.wifi ? `${plural(S.wifi.clients, 'client')}, ${plural(S.wifi.aps, 'BSSID')}, ${plural(S.wifi.failures, 'join failure')}` : '',
    roam: S.wifi ? `${plural(S.wifi.roams, 'roam')} analysed` : '', air: S.wifi ? `${S.wifi.frames.toLocaleString()} 802.11 frames, ${plural(S.wifi.deauths, 'deauth/disassoc frame')}` : '',
    routing: S.ctrl ? [S.ctrl.ospf && plural(S.ctrl.ospf, 'OSPF router'), S.ctrl.eigrp && plural(S.ctrl.eigrp, 'EIGRP router'), S.ctrl.bgp && plural(S.ctrl.bgp, 'BGP session'), S.ctrl.bfd && plural(S.ctrl.bfd, 'BFD session')].filter(Boolean).join(', ') || (S.ctrl.routing ? plural(S.ctrl.routing, 'routing protocol packet') : '') : '',
    redund: S.ctrl ? [S.ctrl.fhrp && plural(S.ctrl.fhrp, 'HSRP/VRRP group'), S.ctrl.stp && plural(S.ctrl.stp, 'spanning tree instance')].filter(Boolean).join(', ') : '',
    auth: S.ctrl ? [S.ctrl.eap && plural(S.ctrl.eap, '802.1X supplicant'), S.ctrl.radius && plural(S.ctrl.radius, 'RADIUS server')].filter(Boolean).join(', ') || (S.ctrl.auth ? plural(S.ctrl.auth, 'authentication message') : '') : '',
    security: '', misc: '', capture: `${dups} duplicate frames, ${truncated} truncated, ${tcpMissed} TCP segments missed by the capture${malformed ? `, ${malformed} malformed frames skipped` : ''}`,
  };
  const health = AREAS.map(([k, label]) => {
    const fs = ctx.findings.filter((f) => f.area === k && f.sev !== 'INFO');
    const worst = fs.length ? fs.reduce((a, f) => (SEV_ORDER[f.sev] < SEV_ORDER[a] ? f.sev : a), 'LOW') : null;
    const status = fs.length ? (worst === 'LOW' ? 'WARN' : 'PROBLEM') : seen[k] ? 'PASS' : 'NOT SEEN';
    return { area: k, label, status, worst, count: fs.length, metric: metric[k] || (fs.length ? plural(fs.length, 'finding') : seen[k] ? 'No issues detected' : 'No traffic of this kind') };
  });
  const cnt = { HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  ctx.findings.forEach((f) => cnt[f.sev]++);
  const score = Math.max(0, Math.round(100 - Math.min(60, cnt.HIGH * 15) - Math.min(30, cnt.MEDIUM * 4) - Math.min(10, cnt.LOW)));
  const verdict = cnt.HIGH >= 3 || score < 50 ? 'Critical' : cnt.HIGH || score < 80 ? 'Degraded' : cnt.MEDIUM ? 'Minor issues' : 'Healthy';
  const owners = new Map();
  const team = (o) => /telecom|voip/i.test(o) ? 'Telecom / VoIP team' : /security/i.test(o) ? 'Security team' : /isp/i.test(o) ? 'Network team / ISP' : /^network/i.test(o) ? 'Network team'
    : /^dns/i.test(o) ? 'DNS team' : /endpoint|desktop/i.test(o) ? 'Endpoint / desktop team' : /server|pki|infrastructure/i.test(o) ? 'Server / application team'
    : /application|configuration/i.test(o) ? 'Application owner' : /nobody|whoever/i.test(o) ? null : o;
  for (const f of ctx.findings) if (f.sev !== 'INFO' && team(f.owner)) inc(owners, team(f.owner));

  // ---- hosts and conversations
  const topN = (mp, k, lab) => {
    const all = Array.from(mp || []).sort((a, b) => b[1][0] - a[1][0]);
    const top = all.slice(0, k).map(([key, v]) => ({ ...lab(key), bytes: v[0], pkts: v[1] }));
    if (all.length > k) { const rest = all.slice(k); top.push({ other: rest.length, bytes: rest.reduce((a, x) => a + x[1][0], 0), pkts: rest.reduce((a, x) => a + x[1][1], 0) }); }
    return top;
  };
  // full detail for the 2,000 busiest hosts; the rest is counted (keeps results small enough for the browser)
  const hostsAll = Array.from(ctx.hosts.values()).filter((h) => h.txPkts + h.rxPkts > 0).sort((a, b) => b.txBytes + b.rxBytes - a.txBytes - a.rxBytes);
  const hostsMore = Math.max(0, hostsAll.length - 2000);
  const hosts = hostsAll.slice(0, 2000).map((h) => {
    const m = h.macs.size ? mode(h.macs) : null;
    const local = ctx.localIps ? ctx.localIps.has(h.ip) : isPrivate4(h.ip);
    return { ip: h.ip, name: ctx.nameOf(h.ip), mac: local && m !== ctx.gwMac || h.ip === ctx.gwIp ? m : null, vendor: local ? vendor(m) : '', role: h.ip === ctx.gwIp ? 'gateway' : local ? 'local' : isMulticastIP(h.ip) || h.ip === '255.255.255.255' ? 'multicast/broadcast' : 'remote',
      hostname: m ? ctx.hostnames.get(m) || null : null, txPkts: h.txPkts, rxPkts: h.rxPkts, txBytes: h.txBytes, rxBytes: h.rxBytes, ttl: mode(h.ttl),
      peers: topN(h.peers, 12, (ip) => ({ ip, name: ctx.nameOf(ip) || null })), protos: topN(h.protos, 10, (k) => ({ proto: k })) };
  }).sort((a, b) => (b.txBytes + b.rxBytes) - (a.txBytes + a.rxBytes));
  const convs = tcp.conns.filter((c) => !c.scan).map((c) => {
    const dur = Math.max(0.001, c.lastTs - c.firstTs), by = c.cli.dataBytes + c.srv.dataBytes;
    return { client: c.cli.src + ':' + c.cli.sport, server: c.srv.src + ':' + c.srv.sport, name: ctx.nameOf(c.srv.src), start: +(c.firstTs - ctx.firstTs).toFixed(3), dur: +dur.toFixed(3),
      bytes: by, down: c.srv.dataBytes, up: c.cli.dataBytes, rtt: c.rtt, retrans: c.cli.retrans + c.srv.retrans,
      retransPct: by ? (c.cli.retransBytes + c.srv.retransBytes) / by : 0, zeroWin: c.cli.zwEpisodes.length + c.srv.zwEpisodes.length,
      mbps: by * 8 / dur / 1e6, state: c.refused ? 'refused' : c.synTs !== null && c.synAckTs === null ? 'no answer' : c.rst ? 'reset' : c.closed ? 'closed' : 'open' };
  }).sort((a, b) => b.bytes - a.bytes).slice(0, 300);

  return {
    tool: 'PcapTriage', version: VERSION, generated: new Date().toISOString(),
    file: { name: opts.name || '', size: reader.fed, format: info.format, interfaces: (info.interfaces || []).map((i) => ({ ...i, linktypeName: LT_NAMES[i.linktype] || 'linktype ' + i.linktype })),
      packetComments: pcom.map((x) => ({ n: x.n, t: +(x.t - ctx.firstTs).toFixed(6), text: x.text })),
      comments: info.comments || [], application: info.application || '', hardware: info.hardware || '', os: info.os || '', truncatedFile: !!info.truncatedFile },
    summary: { frames: n, bytes, start: ctx.firstTs, end: ctx.lastTs, duration: ctx.lastTs - ctx.firstTs, hosts: hosts.length, undecoded,
      protocols: Object.fromEntries(Array.from(protoCount).sort((a, b) => b[1] - a[1])), gateway: ctx.gwIp ? { ip: ctx.gwIp, mac: ctx.gwMac } : ctx.gwMac ? { ip: null, mac: ctx.gwMac } : null,
      lan: ctx.lanPrefix ? ctx.lanPrefix + '/' + ctx.lanLen : null, capturePoint: ctx.capturePoint },
    wifi: wifi.W || null,
    verdict, score, counts: cnt, owners: Object.fromEntries(owners), findings: ctx.findings, health, hosts, conversations: convs, rtpStreams: ctx.rtpStreams || [],
    hostsMore, ...(() => { const k = Math.max(1, Math.ceil(series.length / 20000)); const ds = (i) => { const o = []; for (let a = 0; a < series.length; a += k) { let t = 0; for (let b = a; b < Math.min(series.length, a + k); b++) t += series[b][i]; o.push(Math.round(t / k)); } return o; }; return { series: ds(1), bytesPerSec: ds(0), seriesStep: k }; })(), stats: { ...ctx.stats, tcp: S.tcp ? { ...S.tcp, rtts: undefined } : undefined },
  };
  };
  return { push, finish };
}

function analyze(u8, opts, progress) {
  ouiLoadSync();
  const A = analyzer(opts || {}, progress, u8.length);
  A.push(u8, true);
  return A.finish();
}

// Streaming entry point: read() resolves to { done, value } like a ReadableStream reader.
// Chunks are coalesced to about 16 MB so a record split across chunks is copied rarely.
async function analyzeStream(read, total, opts, progress) {
  await ouiReady();
  const A = analyzer(opts || {}, progress, total);
  let parts = [], size = 0;
  const flush = (final) => { const m = new Uint8Array(size); let o = 0; for (const x of parts) { m.set(x, o); o += x.length; } parts = []; size = 0; A.push(m, final); };
  for (;;) {
    const { done, value } = await read();
    if (done) break;
    parts.push(value); size += value.length;
    if (size >= 16 * 1024 * 1024) flush(false);
  }
  flush(true);
  return A.finish();
}

const PcapTriage = { analyze, analyzeStream, sanitizeStream, VERSION, ouiReady, vendor };
if (typeof module !== 'undefined' && module.exports) module.exports = PcapTriage;
