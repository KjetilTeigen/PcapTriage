// ------------------------------------------------------------------ DHCP
const DHCP_TYPES = { 1: 'DISCOVER', 2: 'OFFER', 3: 'REQUEST', 4: 'DECLINE', 5: 'ACK', 6: 'NAK', 7: 'RELEASE', 8: 'INFORM' };

class DhcpAnalyzer {
  constructor(ctx) { this.ctx = ctx; this.msgs = []; }
  process(p, ts, n) {
    if (p.proto !== 17 || !((p.sport === 67 || p.sport === 68) && (p.dport === 67 || p.dport === 68)) || p.plen < 240) return;
    const b = p.d, o = p.pl, end = p.pl + p.plen;
    if (u32(b, o + 236) !== 0x63825363) return;
    const m = { ts, n, op: b[o], xid: u32(b, o + 4), ciaddr: ip4(b, o + 12), yiaddr: ip4(b, o + 16), giaddr: ip4(b, o + 24), chaddr: mac(b, o + 28),
      srcIp: p.src, srcMac: p.smac, type: 0, serverId: null, router: [], dns: [], mask: null, reqIp: null, host: null, message: null, lease: null };
    let q = o + 240;
    while (q < end) {
      const t = b[q];
      if (t === 255) break;
      if (t === 0) { q++; continue; }
      const l = b[q + 1], v = q + 2;
      if (t === 53) m.type = b[v];
      else if (t === 54 && l === 4) m.serverId = ip4(b, v);
      else if (t === 3) for (let i = 0; i + 4 <= l; i += 4) m.router.push(ip4(b, v + i));
      else if (t === 6) for (let i = 0; i + 4 <= l; i += 4) m.dns.push(ip4(b, v + i));
      else if (t === 1 && l === 4) m.mask = ip4(b, v);
      else if (t === 50 && l === 4) m.reqIp = ip4(b, v);
      else if (t === 12) m.host = ascii(b, v, l);
      else if (t === 56) m.message = ascii(b, v, l);
      else if (t === 51 && l === 4) m.lease = u32(b, v);
      q = v + l;
    }
    if (m.host) this.ctx.hostnames.set(m.chaddr, m.host);
    this.msgs.push(m);
  }
  finish() {
    const ctx = this.ctx;
    const servers = new Map();
    for (const m of this.msgs) {
      if (![2, 5, 6].includes(m.type)) continue;
      const id = m.serverId || m.srcIp;
      const s = getOr(servers, id, () => ({ id, macs: new Set(), srcIps: new Set(), relayed: false, yi: [], offers: 0, acks: 0, naks: 0, subnets: new Set(), routers: new Set(), dns: new Set(), clients: new Map(), first: m, times: [] }));
      s.macs.add(m.srcMac); s.srcIps.add(m.srcIp);
      if (m.giaddr !== '0.0.0.0') s.relayed = true;
      if (m.type === 2) s.offers++;
      if (m.type === 5) { s.acks++; s.clients.set(m.chaddr, m); }
      if (m.type === 6) s.naks++;
      if (m.yiaddr !== '0.0.0.0') s.yi.push(m.yiaddr);
      if (m.yiaddr !== '0.0.0.0') s.subnets.add(m.yiaddr.split('.').slice(0, 3).join('.') + '.0/' + maskLen(m.mask));
      m.router.forEach((r) => s.routers.add(r)); m.dns.forEach((r) => s.dns.add(r));
      s.times.push(m.ts);
    }
    ctx.stats.dhcp = { messages: this.msgs.length, servers: servers.size };
    const list = Array.from(servers.values()).filter((s) => s.offers + s.acks > 0);
    if (list.length >= 2) {
      const score = (s) => (s.relayed ? 2 : 0) + (Array.from(s.routers).some((r) => r === ctx.gwIp) ? 3 : 0) + (s.yi.some((y) => ctx.inLan(y)) ? 3 : 0) + (Array.from(s.macs).includes(ctx.gwMac) ? 1 : 0);
      list.sort((a, b) => score(b) - score(a));
      const legit = list[0];
      for (const r of list.slice(1)) {
        const same = Array.from(r.subnets).every((x) => legit.subnets.has(x)) && Array.from(r.routers).every((x) => legit.routers.has(x));
        if (same) {
          ctx.add({ sev: 'INFO', area: 'dhcp', domain: 'Network / DHCP', owner: 'Network team', title: `Two DHCP servers answer with the same scope (${legit.id} and ${r.id})`,
            summary: 'Both hand out the same subnet and gateway, which matches a failover or split-scope pair.', affected: [legit.id, r.id],
            evidence: [`${r.id}: ${r.offers} offers, ${r.acks} ACKs; ${legit.id}: ${legit.offers} offers, ${legit.acks} ACKs`], cause: 'Normal for DHCP failover; check only if this is not intended.',
            fix: [], verify: [], filter: 'dhcp.option.dhcp == 2', times: r.times, rank: 0 });
          continue;
        }
        const victims = Array.from(r.clients.values());
        victims.forEach((v) => ctx.rogueVictims.add(v.chaddr));
        const rmac = Array.from(r.macs)[0];
        const after = victims.map((v) => {
          const reqs = ctx.arpFrom(v.chaddr).filter((a) => a.ts > v.ts);
          return reqs.length ? `${ctx.hostnames.get(v.chaddr) || v.chaddr} then ARPed ${reqs.length}x for ${uniq(reqs.map((a) => a.tpa)).join(', ')} with no answer` : null;
        }).filter(Boolean);
        ctx.add({
          sev: 'HIGH', area: 'dhcp', domain: 'Network / DHCP', owner: 'Network team',
          title: `Rogue DHCP server ${r.id} (${rmac}${vendor(rmac) ? ', ' + vendor(rmac) : ''}) hands out wrong addresses`,
          summary: `Besides the real DHCP service (${legit.id}${legit.relayed ? ' via relay' : ''}), ${r.id} answers on this segment with ${Array.from(r.subnets).join(', ') || 'other'} addresses and gateway ${Array.from(r.routers).join(', ') || '-'}; ${plural(victims.length, 'client')} accepted its lease.`,
          affected: [r.id].concat(victims.map((v) => v.chaddr)),
          evidence: [`Rogue: ${r.id}, MAC ${rmac}, ${r.offers} offers, ${r.acks} ACKs, subnet ${Array.from(r.subnets).join(', ')}, router ${Array.from(r.routers).join(', ')}, DNS ${Array.from(r.dns).join(', ')}, first in frame ${r.first.n}`,
            `Legitimate: ${legit.id}${legit.relayed ? ' (relayed by ' + Array.from(legit.srcIps).join(', ') + ')' : ''}, subnet ${Array.from(legit.subnets).join(', ')}, router ${Array.from(legit.routers).join(', ')}`]
            .concat(victims.map((v) => `${ctx.hostnames.get(v.chaddr) || 'client'} ${v.chaddr} got ${v.yiaddr} from the rogue server (ACK frame ${v.n})`)).concat(after),
          cause: 'A second DHCP server is active on the VLAN, typically a home router, a Raspberry Pi or VM with a DHCP service, or a misconfigured device. Whichever server answers first wins, so clients randomly get an address and gateway from the wrong network and lose connectivity.',
          fix: [`Locate the rogue device by its MAC ${rmac} and shut the port or remove the device.`, 'Enable DHCP snooping on the access switches (trust only the uplink toward the real DHCP server/relay).', 'Have affected clients release and renew their lease.'],
          verify: [`show mac address-table address ${rmac}`, 'ip dhcp snooping / ip dhcp snooping vlan <vlan> / show ip dhcp snooping statistics', 'ipconfig /release && ipconfig /renew   (affected Windows clients)'],
          filter: `dhcp && eth.src==${rmac}`, times: r.times, rank: 100 + victims.length,
        });
      }
    }
    // clients that never get an offer
    const byClient = new Map();
    for (const m of this.msgs) getOr(byClient, m.chaddr, () => []).push(m);
    for (const [ch, ms] of byClient) {
      const disc = ms.filter((m) => m.type === 1);
      const offers = this.msgs.filter((m) => m.type === 2 && m.chaddr === ch);
      if (disc.length >= 3 && !offers.length) {
        ctx.add({
          sev: 'MEDIUM', area: 'dhcp', domain: 'Network / DHCP', owner: 'Network team',
          title: `${ctx.hostnames.get(ch) || ch} gets no DHCP offer (${disc.length} DISCOVERs)`,
          summary: 'The client keeps asking for an address and no server answers.', affected: [ch],
          evidence: [`DISCOVER frames: ${disc.slice(0, 6).map((m) => m.n).join(', ')}`],
          cause: 'No DHCP server or relay answers on this VLAN: missing ip helper-address, the DHCP server is down, the scope is full, or DHCP snooping drops the replies.',
          fix: ['Check the relay (ip helper-address) on the VLAN interface.', 'Check the DHCP server scope for free addresses and server health.'],
          verify: ['show ip dhcp snooping statistics', 'show running-config interface vlan <vlan> | include helper'], filter: `dhcp && eth.addr==${ch}`,
          times: disc.map((m) => m.ts), rank: disc.length,
        });
      }
      for (const m of ms.filter((x) => x.type === 6)) {
        const req = ms.filter((x) => x.type === 3 && x.xid === m.xid)[0];
        ctx.add({
          sev: 'LOW', area: 'dhcp', domain: 'Client', owner: 'Endpoint team',
          title: `DHCP NAK for ${ctx.hostnames.get(ch) || ch}${req && req.reqIp ? ' (asked for ' + req.reqIp + ')' : ''}`,
          summary: `The server refused the requested address${m.message ? ': "' + m.message + '"' : ''}.`, affected: [ch],
          evidence: [`NAK from ${m.serverId || m.srcIp} in frame ${m.n}${req ? ', request in frame ' + req.n : ''}`],
          cause: 'The client asked to keep an address from another network or an expired lease. A single NAK is normal after moving networks; it only matters if the client does not recover.',
          fix: ['No action if the client then completes a new DISCOVER/OFFER/REQUEST/ACK; otherwise renew the lease manually.'], verify: ['ipconfig /renew'], filter: 'dhcp.option.dhcp == 6',
          times: [m.ts], rank: 1,
        });
      }
      for (const m of ms.filter((x) => x.type === 4)) {
        ctx.add({
          sev: 'MEDIUM', area: 'dhcp', domain: 'LAN', owner: 'Network team', title: `DHCP DECLINE from ${ctx.hostnames.get(ch) || ch}: offered address already in use`,
          summary: `The client found ${m.reqIp || 'the offered address'} already used by another device (address conflict).`, affected: [ch, m.reqIp].filter(Boolean),
          evidence: [`DECLINE in frame ${m.n}`], cause: 'A device uses a static IP inside the DHCP scope, or two DHCP servers hand out the same range.',
          fix: ['Exclude static addresses from the scope or find the device using the address.'], verify: [`arp -a | findstr ${m.reqIp || ''}`], filter: 'dhcp.option.dhcp == 4', times: [m.ts], rank: 2,
        });
      }
    }
  }
}
function maskLen(m) { if (!m) return 24; let n = ip4num(m), c = 0; while (n & 0x80000000) { c++; n = (n << 1) >>> 0; } return c; }

// ------------------------------------------------------------------ ARP
class ArpAnalyzer {
  constructor(ctx) { this.ctx = ctx; this.ipMacs = new Map(); this.reqs = []; this.count = 0; this.perSec = new Map(); this.answered = new Set(); }
  process(p, ts, n) {
    const a = p.arp;
    this.count++;
    inc(this.perSec, Math.floor(ts));
    if (a.spa !== '0.0.0.0') {
      const m = getOr(this.ipMacs, a.spa, () => new Map());
      const e = getOr(m, a.sha, () => ({ n, ts, count: 0, replies: 0 }));
      e.count++; if (a.op === 2) e.replies++;
      this.ctx.learnMac(a.spa, a.sha);
    }
    if (a.op === 1) this.reqs.push({ ts, n, sha: a.sha, spa: a.spa, tpa: a.tpa, grat: a.spa === a.tpa });
    else if (a.op === 2) this.answered.add(a.tpa + '|' + a.spa);
  }
  finish() {
    const ctx = this.ctx;
    ctx.stats.arp = { packets: this.count, peakPerSec: Math.max(0, ...this.perSec.values()) };
    for (const [ip, macs] of this.ipMacs) {
      const real = Array.from(macs).filter(([m]) => m !== '00:00:00:00:00:00' && m !== 'ff:ff:ff:ff:ff:ff');
      if (real.length < 2 || ip.startsWith('0.')) continue;
      // first-hop redundancy virtual MACs (HSRP, VRRP, GLBP) legitimately share one address
      if (real.some(([m]) => /^00:00:0c:07:ac|^00:00:0c:9f:f|^00:00:5e:00:0[12]:|^00:07:b4:/.test(m))) continue;
      const isGw = ip === ctx.gwIp;
      ctx.add({
        sev: 'HIGH', area: 'lan', domain: isGw ? 'Security / LAN' : 'LAN', owner: isGw ? 'Security / network team' : 'Network / endpoint team',
        title: isGw ? `ARP spoofing: several MACs claim the default gateway ${ip}` : `IP address conflict: ${real.length} devices claim ${ctx.nm(ip)}`,
        summary: `${real.map(([m]) => m + (vendor(m) ? ' (' + vendor(m) + ')' : '')).join(' and ')} both answer for ${ip}, so traffic for it goes to one or the other depending on whose ARP was seen last.`,
        affected: [ip].concat(real.map(([m]) => m)),
        evidence: real.map(([m, e]) => `${m}${ctx.hostnames.get(m) ? ' (' + ctx.hostnames.get(m) + ')' : ''}: ${e.count} ARP packets for ${ip} (${e.replies} replies), first in frame ${e.n} at ${ctx.t(e.ts)}`)
          .concat(this.reqs.filter((r) => r.grat && r.spa === ip).slice(0, 3).map((r) => `Gratuitous ARP from ${r.sha} in frame ${r.n}`)),
        cause: isGw ? 'More than one device claiming the gateway address is the signature of ARP spoofing / man-in-the-middle (MITRE ATT&CK T1557.002), or of a second router configured with the gateway IP.' :
          'Two devices are configured with the same IP address: a static address inside the DHCP scope, a cloned VM or image, or a device brought from another site. Connections to that address break intermittently.',
        fix: [`Find both devices: look up ${real.map(([m]) => m).join(' and ')} in the switch MAC address tables.`, 'Give one of them a different address (or a DHCP reservation) and exclude static addresses from the DHCP scope.', 'Enable Dynamic ARP Inspection with DHCP snooping to block spoofed ARP.'],
        verify: real.map(([m]) => `show mac address-table address ${m}`).concat([`arp -a | findstr ${ip}`, `arping -D -I eth0 ${ip}   (Linux duplicate address detection)`]),
        filter: `arp.src.proto_ipv4==${ip} || arp.duplicate-address-detected`, times: real.map(([, e]) => e.ts), rank: isGw ? 200 : 50,
      });
    }
    // ARP spoofing: a host MAC that claims several IPs and also forwards traffic of remote hosts
    const claims = new Map();
    for (const [ip, macs] of this.ipMacs) for (const [m] of macs) getOr(claims, m, () => new Set()).add(ip);
    const fwd = ctx.forwarders || new Map();
    for (const [m, ips] of claims) {
      if (ips.size < 2 || !fwd.has(m)) continue;
      const others = Array.from(fwd.keys()).filter((x) => x !== m && Array.from(fwd.get(x)).some((ip) => fwd.get(m).has(ip)));
      if (!others.length) continue;
      const shared = Array.from(fwd.get(m)).filter((ip) => others.some((x) => fwd.get(x).has(ip)));
      ctx.add({
        sev: 'HIGH', area: 'lan', domain: 'Security / LAN', owner: 'Security / network team',
        title: `ARP spoofing / man-in-the-middle: ${m}${vendor(m) ? ' (' + vendor(m) + ')' : ''} claims ${listShort(Array.from(ips), 4)} and relays traffic for other hosts`,
        summary: `${m} answers ARP for ${ips.size} addresses and forwards traffic from ${plural(shared.length, 'remote host')} that also arrive through ${others.join(', ')}: it has inserted itself between hosts and their gateway.`,
        affected: [m].concat(Array.from(ips)).concat(others),
        evidence: Array.from(ips).map((ip) => { const e = this.ipMacs.get(ip).get(m); return `${m} claims ${ip}: ${e.count} ARP packets, first in frame ${e.n}`; })
          .concat([`Remote addresses seen from both ${m} and ${others[0]}: ${listShort(shared, 5)}`]),
        cause: 'A device that claims other hosts\' addresses (typically the default gateway) through ARP and then forwards the traffic is performing ARP cache poisoning (MITRE ATT&CK T1557.002), for example with ettercap, arpspoof or Cain. All traffic of the victims passes through it.',
        fix: [`Disconnect ${m} and investigate the device.`, 'Flush the ARP cache on the victims (arp -d *).', 'Enable DHCP snooping and Dynamic ARP Inspection on the access switches.'],
        verify: [`show mac address-table address ${m}`, 'arp -a   (on a victim: the gateway IP should map to the real router MAC)'],
        filter: `eth.addr==${m} && arp`, times: Array.from(ips).map((ip) => this.ipMacs.get(ip).get(m).ts), rank: 300,
      });
    }
    // ARP sweeps
    const bySrc = new Map();
    for (const r of this.reqs) if (!r.grat) getOr(bySrc, r.sha, () => []).push(r);
    for (const [m, rs] of bySrc) {
      const targets = uniq(rs.map((r) => r.tpa));
      if (targets.length < 50) continue;
      const span = rs[rs.length - 1].ts - rs[0].ts;
      ctx.add({
        sev: 'MEDIUM', area: 'security', domain: 'Security', owner: 'Security team',
        title: `ARP sweep from ${rs[0].spa} (${m}) - ${targets.length} addresses in ${fmtS(span)}`,
        summary: `${rs[0].spa} asked for ${targets.length} different IP addresses on the segment: host discovery.`, affected: [rs[0].spa, m],
        evidence: [`First request frame ${rs[0].n} at ${ctx.t(rs[0].ts)}, ${rs.length} requests, ${(rs.length / Math.max(span, 0.001)).toFixed(0)} per second`, `Vendor: ${vendor(m) || 'unknown'}`],
        cause: 'Requesting every address on the subnet in a short burst is network discovery (MITRE ATT&CK T1018), from a scanner, an inventory tool or an attacker.',
        fix: ['Confirm whether this host is an authorised scanner or inventory system; if not, isolate and investigate it.'], verify: [`show mac address-table address ${m}`],
        filter: `arp.opcode==1 && eth.src==${m}`, times: rs.filter((_, i) => i % 5 === 0).map((r) => r.ts), rank: targets.length,
      });
    }
    // hosts using addresses from another subnet
    if (ctx.lanPrefix) {
      const off = new Map();
      for (const r of this.reqs) if (r.spa !== '0.0.0.0' && !r.spa.startsWith('169.254.') && !ctx.inLan(r.spa)) getOr(off, r.sha, () => []).push(r);
      for (const [m, rs] of off) {
        if (ctx.rogueVictims.has(m)) continue;
        const unanswered = rs.filter((r) => !this.answered.has(r.spa + '|' + r.tpa));
        if (unanswered.length < 3) continue; // secondary subnets on the VLAN get answers and are fine
        ctx.add({
          sev: 'MEDIUM', area: 'lan', domain: 'Client', owner: 'Endpoint / network team',
          title: `${ctx.hostnames.get(m) || m} uses ${rs[0].spa}, which is outside this subnet (${ctx.lanPrefix}/${ctx.lanLen})`,
          summary: `The host ARPs for ${uniq(rs.map((r) => r.tpa)).join(', ')} from a foreign address; ${unanswered.length} of ${rs.length} requests got no answer, so it has no working gateway.`,
          affected: [m, rs[0].spa], evidence: [`ARP requests in frames ${rs.slice(0, 6).map((r) => r.n).join(', ')}`],
          cause: 'Wrong IP configuration: a lease from a rogue DHCP server, a static address from another site, or a host plugged into the wrong VLAN.',
          fix: ['Check how the host got this address (see any rogue DHCP finding) and renew its lease or fix the static configuration.'], verify: ['ipconfig /all'],
          filter: `arp && eth.src==${m}`, times: rs.map((r) => r.ts), rank: rs.length,
        });
      }
    }
    const peak = ctx.stats.arp.peakPerSec;
    if (peak > 200 && !ctx.findings.some((f) => f.title.startsWith('ARP sweep'))) {
      ctx.add({ sev: 'MEDIUM', area: 'lan', domain: 'LAN', owner: 'Network team', title: `ARP storm: up to ${peak} ARP packets per second`, summary: 'Very high ARP rate on the segment.',
        affected: [], evidence: [], cause: 'A loop, a scanning host or a misbehaving device.', fix: ['Find the top ARP senders and check for loops (spanning tree).'], verify: [], filter: 'arp', times: [], rank: peak });
    }
  }
}

// ------------------------------------------------------------------ ICMP / ICMPv6
const UNREACH = { 0: 'network unreachable', 1: 'host unreachable', 2: 'protocol unreachable', 3: 'port unreachable', 4: 'fragmentation needed', 9: 'network administratively prohibited',
  10: 'host administratively prohibited', 13: 'communication administratively prohibited' };

class IcmpAnalyzer {
  constructor(ctx) { this.ctx = ctx; this.echo = new Map(); this.unreach = new Map(); this.probes = new Map(); this.trace = new Map(); this.ttlx = []; this.errors = 0; this.ras = new Map(); }
  probe(p, ts) {
    // remember outgoing traceroute style probes (low TTL)
    if (p.ttl <= 30 && ((p.proto === 17 && p.dport >= 33434 && p.dport <= 33600) || (p.proto === 1 && p.icmp && p.icmp.type === 8 && p.ttl < 20))) {
      const k = p.proto === 17 ? p.src + '|' + p.dst + '|u' + p.dport : p.src + '|' + p.dst + '|i' + p.icmp.id + '.' + p.icmp.seq;
      this.probes.set(k, p.ttl);
      const t = getOr(this.trace, p.src + '|' + p.dst, () => ({ src: p.src, dst: p.dst, ttls: new Map(), ts, maxTtl: 0 }));
      t.maxTtl = Math.max(t.maxTtl, p.ttl);
      if (!t.ttls.has(p.ttl)) t.ttls.set(p.ttl, new Set());
      return true;
    }
    return false;
  }
  process(p, ts, n, tcp) {
    const ic = p.icmp;
    const ctx = this.ctx;
    if (!ic) return;
    if (ic.type === 134 && ic.v6 && ic.ra) {
      const k = p.src + '|' + (ic.ra.lladdr || p.smac);
      const r = getOr(this.ras, k, () => ({ ip: p.src, mac: ic.ra.lladdr || p.smac, count: 0, prefixes: new Set(), lifetime: ic.ra.lifetime, prf: ic.ra.prf, n, ts, times: [] }));
      r.count++; ic.ra.prefixes.forEach((x) => r.prefixes.add(x)); r.times.push(ts);
      return;
    }
    const echoReq = ic.v6 ? 128 : 8, echoRep = ic.v6 ? 129 : 0;
    if (ic.type === echoReq) {
      if (this.probe(p, ts)) return;
      const k = p.src + '|' + p.dst;
      const e = getOr(this.echo, k, () => ({ src: p.src, dst: p.dst, req: new Map(), rtts: [], lost: [], times: [] }));
      e.req.set(ic.id + '.' + ic.seq, { ts, n });
      return;
    }
    if (ic.type === echoRep) {
      const e = this.echo.get(p.dst + '|' + p.src);
      if (e) { const r = e.req.get(ic.id + '.' + ic.seq); if (r && !r.rep) { r.rep = ts; e.rtts.push(ts - r.ts); } }
      return;
    }
    const unreach = ic.v6 ? ic.type === 1 : ic.type === 3;
    const tooBig = (!ic.v6 && ic.type === 3 && ic.code === 4) || (ic.v6 && ic.type === 2);
    const ttlx = ic.v6 ? ic.type === 3 : ic.type === 11;
    if (!(unreach || tooBig || ttlx)) return;
    this.errors++;
    const inn = ic.inner;
    if (!inn) return;
    if (inn.proto === 6 && inn.sport !== undefined) tcp.markIcmp(inn, ic, ts, n, p.src);
    const pk = inn.proto === 17 ? inn.src + '|' + inn.dst + '|u' + inn.dport : inn.proto === 1 ? inn.src + '|' + inn.dst + '|i' + inn.id + '.' + inn.seq : null;
    if (pk && this.probes.has(pk)) {
      const t = this.trace.get(inn.src + '|' + inn.dst);
      if (t) getOr(t.ttls, this.probes.get(pk), () => new Set()).add(p.src);
      return;
    }
    if (tooBig) { ctx.fragNeeded.push({ router: p.src, src: inn.src, dst: inn.dst, mtu: ic.mtu, ts, n }); return; }
    if (ttlx) {
      const traceLike = (inn.proto === 17 && inn.dport >= 33434 && inn.dport <= 33600) || inn.proto === 1 || inn.proto === 58;
      if (!traceLike) this.ttlx.push({ ts, n, router: p.src, inn });
      return;
    }
    const k = p.src + '|' + ic.code + '|' + inn.proto + '|' + inn.dst + '|' + (inn.proto === 6 || inn.proto === 17 ? inn.dport : '');
    const u = getOr(this.unreach, k, () => ({ reporter: p.src, code: ic.code, v6: ic.v6, proto: inn.proto, dst: inn.dst, dport: inn.dport, srcs: new Set(), list: [] }));
    u.srcs.add(inn.src); u.list.push({ ts, n });
  }
  finish() {
    const ctx = this.ctx;
    ctx.stats.icmp = { errors: this.errors, fragNeeded: ctx.fragNeeded.length };
    // ping loss / latency
    for (const e of this.echo.values()) {
      const reqs = Array.from(e.req.values()).filter((r) => r.ts < ctx.lastTs - 2);
      if (reqs.length < 10) continue;
      const lost = reqs.filter((r) => !r.rep);
      const loss = lost.length / reqs.length;
      const med = median(e.rtts), max = e.rtts.length ? Math.max(...e.rtts) : 0;
      const spikes = e.rtts.filter((x) => x > Math.max(0.05, 10 * med));
      if (loss < 0.02 && !spikes.length) continue;
      const toGw = e.dst === ctx.gwIp;
      ctx.add({
        sev: loss >= 0.02 ? 'MEDIUM' : 'LOW', area: 'icmp', domain: toGw ? 'Network (gateway)' : 'Network', owner: 'Network team',
        title: `Ping from ${ctx.nm(e.src)} to ${ctx.nm(e.dst)}${toGw ? ' (default gateway)' : ''}: ${pct(loss)} lost, RTT up to ${fmtMs(max)}`,
        summary: `${lost.length} of ${reqs.length} echo requests got no reply; median RTT ${fmtMs(med)}${spikes.length ? ', with ' + spikes.length + ' spikes above ' + fmtMs(Math.max(0.05, 10 * med)) : ''}.`,
        affected: [e.src, e.dst], evidence: lost.slice(0, 6).map((r) => `No reply to request in frame ${r.n} at ${ctx.t(r.ts)}`),
        cause: toGw ? 'Pings to a router are answered by its CPU, which is rate limited and deprioritised (control-plane policing). Loss and spikes here only prove a forwarding problem if traffic through the router also suffers; check with pings to a host behind the gateway.' : 'Loss or latency spikes on the path to this host.',
        fix: toGw ? ['Ping a host beyond the gateway at the same time to tell CPU deprioritisation from real loss.', 'Check the gateway CPU and its control-plane policing drops.'] : ['Check interface errors and utilisation on the path.'],
        verify: [`ping -n 200 ${e.dst}`, toGw ? 'show processes cpu sorted | exclude 0.00' : `mtr -rwc 200 ${e.dst}`, toGw ? 'show policy-map control-plane' : ''].filter(Boolean),
        filter: `icmp && ip.addr==${e.dst}`, times: lost.map((r) => r.ts), rank: loss * 100,
      });
    }
    // unreachables
    for (const u of this.unreach.values()) {
      const svc = ctx.svc(u.dport);
      const what = u.v6 ? ({ 0: 'no route to destination', 1: 'administratively prohibited', 3: 'address unreachable', 4: 'port unreachable', 5: 'source address failed policy', 6: 'reject route' }[u.code] || 'ICMPv6 unreachable code ' + u.code) : UNREACH[u.code] || 'unreachable code ' + u.code;
      const portU = !u.v6 && u.code === 3 || u.v6 && u.code === 4;
      const admin = !u.v6 && [9, 10, 13].includes(u.code) || u.v6 && u.code === 1;
      if (u.list.length < 2 && portU) continue;
      ctx.add({
        sev: 'MEDIUM', area: 'icmp', domain: portU ? 'Server' : admin ? 'Network / firewall' : 'Network / routing', owner: portU ? 'Server / application team' : 'Network team',
        title: portU ? `${ctx.nm(u.dst)}:${u.proto === 17 ? 'UDP' : 'TCP'}/${u.dport}${svc ? ' (' + svc + ')' : ''} is not listening (${plural(u.list.length, 'ICMP port unreachable')})`
          : `${u.reporter} reports ${ctx.nm(u.dst)} ${what} (${plural(u.list.length, 'message')})`,
        summary: portU ? `${listShort(Array.from(u.srcs), 4)} send to ${u.dst} port ${u.dport}, and the host answers that nothing listens there.` : `Traffic to ${u.dst} is bounced by ${u.reporter}: ${what}.`,
        affected: [u.dst, u.reporter].concat(Array.from(u.srcs)),
        evidence: [`First in frame ${u.list[0].n} at ${ctx.t(u.list[0].ts)}, last at ${ctx.t(u.list[u.list.length - 1].ts)}`, `Senders: ${listShort(Array.from(u.srcs), 8)}`],
        cause: portU ? `The host is up but the service on ${u.proto === 17 ? 'UDP' : 'TCP'}/${u.dport} is stopped, crashed or listening on another port. The clients keep sending, so their data (for example logs) is lost.` :
          admin ? 'An ACL or firewall rule rejects this traffic and says so with ICMP.' : 'A router has no route to the destination, or the destination host does not answer ARP on its subnet.',
        fix: portU ? [`Start or fix the service on ${u.dst}:${u.dport}, or point the clients at the correct collector/server.`] : admin ? ['Review the ACL or firewall rule on ' + u.reporter + '.'] : ['Check routing toward ' + u.dst + ' and whether the host is up.'],
        verify: portU ? [`ss -lunp | grep :${u.dport}   (on ${u.dst})`, `nc -vzu ${u.dst} ${u.dport}`] : [`traceroute ${u.dst}`],
        filter: `icmp.type==3 && icmp.code==${u.code} && ip.src==${u.reporter}`, times: u.list.map((x) => x.ts), rank: u.list.length,
      });
    }
    // TTL expiry outside traceroute: routing loop
    if (this.ttlx.length >= 5) {
      const r = uniq(this.ttlx.map((x) => x.router));
      ctx.add({
        sev: 'HIGH', area: 'icmp', domain: 'Network / routing', owner: 'Network team', title: `Packets expire in transit (${this.ttlx.length} ICMP time exceeded from ${listShort(r, 3)})`,
        summary: 'Normal traffic (not traceroute) runs out of TTL: a routing loop.', affected: r.concat(uniq(this.ttlx.map((x) => x.inn.dst))),
        evidence: this.ttlx.slice(0, 5).map((x) => `${x.inn.src} -> ${x.inn.dst} expired at ${x.router} (frame ${x.n})`), cause: 'Two routers point at each other for the destination (static route or redistribution loop).',
        fix: ['Trace the route to the destination and fix the looping routes.'], verify: [`traceroute ${this.ttlx[0].inn.dst}`], filter: 'icmp.type==11', times: this.ttlx.map((x) => x.ts), rank: this.ttlx.length,
      });
    }
    // traceroutes (informational)
    for (const t of this.trace.values()) {
      const hops = [];
      for (let h = 1; h <= t.maxTtl; h++) { const s = t.ttls.get(h); hops.push(h + ': ' + (s && s.size ? Array.from(s).join(', ') : '*')); }
      if (hops.length < 2) continue;
      const silent = hops.filter((h) => h.endsWith('*')).length;
      ctx.add({
        sev: 'INFO', area: 'icmp', domain: 'Network', owner: 'Network team', title: `Traceroute from ${ctx.nm(t.src)} to ${ctx.nm(t.dst)} (${hops.length} hops${silent ? ', ' + silent + ' silent' : ''})`,
        summary: hops.join('  '), affected: [t.src, t.dst], evidence: hops,
        cause: 'Silent hops usually just do not send ICMP time exceeded (rate limit or filter); they are only a problem if the hops after them are silent as well.', fix: [], verify: [`mtr -rwc 50 ${t.dst}`],
        filter: `ip.addr==${t.dst} || icmp.type==11`, times: [t.ts], rank: 0,
      });
    }
    // IPv6 router advertisements
    const ras = Array.from(this.ras.values()).filter((r) => r.lifetime > 0);
    ctx.stats.ipv6ra = { routers: this.ras.size, messages: Array.from(this.ras.values()).reduce((a, r) => a + r.count, 0) };
    if (ras.length >= 2) {
      const legit = ras.find((r) => r.mac === ctx.gwMac) || ras.slice().sort((a, b) => b.count - a.count)[0];
      for (const r of ras) {
        if (r === legit) continue;
        if (r.prefixes.size && Array.from(r.prefixes).every((x) => legit.prefixes.has(x))) continue; // redundant router pair, same prefixes
        const prf = ['medium', 'high', 'reserved', 'low'][r.prf];
        ctx.add({
          sev: 'HIGH', area: 'ipv6', domain: 'Security / LAN', owner: 'Network / security team',
          title: `Rogue IPv6 router advertisement from ${r.ip} (${r.mac}${vendor(r.mac) ? ', ' + vendor(r.mac) : ''})`,
          summary: `Besides the gateway's RA (${Array.from(legit.prefixes).join(', ') || 'no prefix'}), ${r.ip} advertises ${Array.from(r.prefixes).join(', ') || 'itself as default router'} with ${prf} preference and ${r.lifetime} s router lifetime.`,
          affected: [r.ip, r.mac], evidence: [`${r.count} RAs from ${r.mac}, first in frame ${r.n} at ${ctx.t(r.ts)}`, `Legitimate router ${legit.ip} (${legit.mac}): ${legit.count} RAs, prefixes ${Array.from(legit.prefixes).join(', ')}`],
          cause: 'Clients accept any router advertisement: they configure addresses in the rogue prefix and may send IPv6 traffic (including DNS) to the rogue router, which breaks connectivity or enables a man-in-the-middle. Common sources are Docker/VM hosts, Windows Internet Connection Sharing, consumer routers and attack tools.',
          fix: [`Find the device by MAC ${r.mac} and disable its router advertisements.`, 'Enable RA Guard on the access ports (ipv6 nd raguard).'],
          verify: [`show mac address-table address ${r.mac}`, 'netsh interface ipv6 show route   (Windows client)', 'rdisc6 eth0   (Linux: lists all routers that answer)'],
          filter: `icmpv6.type==134 && eth.src==${r.mac}`, times: r.times, rank: 80,
        });
      }
    }
  }
}

// ------------------------------------------------------------------ NTP
class NtpAnalyzer {
  constructor(ctx) { this.ctx = ctx; this.srv = new Map(); }
  process(p, ts, n) {
    if (p.proto !== 17 || p.plen < 48 || (p.dport !== 123 && p.sport !== 123)) return;
    const b = p.d, o = p.pl, m = b[o] & 7, stratum = b[o + 1];
    if (m === 3 && p.dport === 123) getOr(this.srv, p.dst, () => ({ req: [], rep: 0, unsync: 0 })).req.push({ ts, n });
    if (m === 4 && p.sport === 123) { const s = getOr(this.srv, p.src, () => ({ req: [], rep: 0, unsync: 0 })); s.rep++; if (stratum === 0 || stratum >= 16) s.unsync++; }
  }
  finish() {
    for (const [ip, s] of this.srv) {
      if (s.req.length >= 3 && s.rep === 0) this.ctx.add({ sev: 'LOW', area: 'misc', domain: 'Server', owner: 'Infrastructure team', title: `NTP server ${this.ctx.nm(ip)} does not answer (${s.req.length} requests)`,
        summary: 'Clients cannot sync time from this server; Kerberos and certificate checks fail when clocks drift.', affected: [ip], evidence: [`First request frame ${s.req[0].n}`], cause: 'NTP service down or UDP/123 blocked.',
        fix: ['Check the NTP service and firewall for UDP/123.'], verify: [`w32tm /stripchart /computer:${ip} /samples:3`, `ntpdate -q ${ip}`], filter: `ntp && ip.addr==${ip}`, times: s.req.map((x) => x.ts), rank: 1 });
      if (s.unsync >= 2) this.ctx.add({ sev: 'MEDIUM', area: 'misc', domain: 'Server', owner: 'Infrastructure team', title: `NTP server ${this.ctx.nm(ip)} is not synchronised (stratum 16)`,
        summary: 'The server answers but says its own clock is unsynchronised.', affected: [ip], evidence: [`${s.unsync} unsynchronised replies`], cause: 'The NTP server lost its upstream time source.',
        fix: ['Check the upstream sources of this NTP server.'], verify: [`ntpq -p ${ip}`], filter: `ntp.stratum==16`, times: [], rank: 1 });
    }
  }
}
