// ------------------------------------------------------------------ DNS
const QTYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS', 255: 'ANY' };
const RCODES = { 0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED' };

function dnsName(b, off, base, end) {
  const labels = [];
  let p = off, next = -1, guard = 0;
  while (p < end && guard++ < 128) {
    const l = b[p];
    if (l === 0) { p++; break; }
    if ((l & 0xc0) === 0xc0) {
      if (next < 0) next = p + 2;
      p = base + (((l & 0x3f) << 8) | b[p + 1]);
      continue;
    }
    labels.push(ascii(b, p + 1, l));
    p += l + 1;
  }
  return [labels.join('.') || '.', next >= 0 ? next : p];
}

class DnsAnalyzer {
  constructor(ctx) { this.ctx = ctx; this.open = new Map(); this.queries = []; }
  process(p, ts, n) {
    if (p.proto !== 17 || (p.sport !== 53 && p.dport !== 53) || p.plen < 12) return;
    const b = p.d, o = p.pl, end = p.pl + p.plen;
    const id = u16(b, o), fl = u16(b, o + 2), qd = u16(b, o + 4), an = u16(b, o + 6);
    const qr = fl >> 15, rcode = fl & 15;
    let name = '', qtype = 0, off = o + 12;
    try {
      if (qd > 0) { [name, off] = dnsName(b, off, o, end); qtype = u16(b, off); off += 4; }
    } catch (e) { return; }
    if (!qr && p.dport === 53) {
      const key = p.src + '|' + p.sport + '|' + p.dst + '|' + id;
      const q = { ts, n, id, name, qtype, client: p.src, server: p.dst, resp: null };
      this.open.set(key, q);
      this.queries.push(q);
    } else if (qr && p.sport === 53) {
      const key = p.dst + '|' + p.dport + '|' + p.src + '|' + id;
      const q = this.open.get(key);
      try {
        for (let i = 0; i < an && off + 10 <= end; i++) {
          const r = dnsName(b, off, o, end);
          off = r[1];
          const t = u16(b, off), rdl = u16(b, off + 8);
          const rd = off + 10;
          if (t === 1 && rdl === 4) this.ctx.learnName(ip4(b, rd), name);
          if (t === 28 && rdl === 16) this.ctx.learnName(ip6(b, rd), name);
          off = rd + rdl;
        }
      } catch (e) { /* ignore malformed answers */ }
      if (q && !q.resp) { q.resp = { ts, n, rcode, an }; q.lat = ts - q.ts; }
    }
  }
  finish() {
    const ctx = this.ctx;
    const servers = new Map();
    const horizon = ctx.lastTs - 2;
    for (const q of this.queries) {
      const s = getOr(servers, q.server, () => ({ ip: q.server, total: 0, answered: 0, lat: [], unans: [], rc: new Map(), slow: [] }));
      if (!q.resp && q.ts > horizon) continue;
      s.total++;
      if (q.resp) {
        s.answered++; s.lat.push(q.lat);
        if (q.resp.rcode) getOr(s.rc, q.resp.rcode, () => []).push(q);
        if (q.lat > 0.5) s.slow.push(q);
      } else s.unans.push(q);
    }
    const allLat = [].concat(...Array.from(servers.values()).map((s) => s.lat));
    ctx.stats.dns = { queries: this.queries.length, resolvers: servers.size, unanswered: Array.from(servers.values()).reduce((a, s) => a + s.unans.length, 0),
      p50: median(allLat), p95: quantile(allLat, 0.95), servers: Array.from(servers.values()).map((s) => ({ ip: s.ip, total: s.total, answered: s.answered, p50: median(s.lat), p95: quantile(s.lat, 0.95) })) };
    const fallback = (q) => {
      const alt = this.queries.find((x) => x !== q && x.client === q.client && x.name === q.name && x.server !== q.server && x.resp && x.ts > q.ts && x.ts - q.ts < 6);
      return alt ? alt.ts - q.ts : null;
    };
    for (const s of servers.values()) {
      if (/\.255$/.test(s.ip) || isMulticastIP(s.ip)) continue;
      if (s.unans.length >= 3) {
        const dead = s.answered === 0;
        const fb = s.unans.map(fallback).filter((x) => x !== null);
        const names = s.unans.map((q) => q.name);
        ctx.add({
          sev: dead || s.unans.length / s.total > 0.25 ? 'HIGH' : 'MEDIUM', area: 'dns', domain: 'DNS', owner: 'DNS / server team',
          title: dead ? `DNS server ${ctx.nm(s.ip)} never answered (${plural(s.unans.length, 'query', 'queries')})` : `DNS server ${ctx.nm(s.ip)} left ${s.unans.length} of ${s.total} queries unanswered`,
          summary: `${dead ? 'All' : pct(s.unans.length / s.total) + ' of'} lookups sent to ${s.ip} got no reply${fb.length ? `; clients then retried another resolver, adding about ${fmtS(median(fb))} to each lookup` : ''}.`,
          affected: [s.ip].concat(uniq(s.unans.map((q) => q.client))),
          evidence: [`Unanswered names: ${listShort(names, 8)}`, `Clients affected: ${listShort(s.unans.map((q) => q.client), 8)}`]
            .concat(s.unans.slice(0, 4).map((q) => `Query ${QTYPES[q.qtype] || q.qtype} ${q.name} from ${q.client} in frame ${q.n} at ${ctx.t(q.ts)}: no response`))
            .concat(fb.length ? [`${fb.length} of these lookups were answered by another resolver ${fmtS(median(fb))} later (client fallback timeout)`] : []),
          cause: dead ? `${s.ip} is configured as a resolver on the clients (via DHCP or static), but the DNS service is down, the host is unreachable, or a firewall drops UDP/53 to it. Every client that tries it first waits for a timeout before falling back.` : `${s.ip} drops part of the queries: overloaded resolver, rate limiting, or loss on the path.`,
          fix: [`Check that the DNS service is running on ${s.ip} and listening on UDP/TCP 53.`, 'Check firewall rules for UDP/53 from the client subnets.', dead ? `If ${s.ip} is decommissioned, remove it from the DHCP scope option 6 and static configurations.` : 'Check resolver load and rate-limit settings.'],
          verify: [`nslookup ${names[0]} ${s.ip}`, `dig @${s.ip} ${names[0]} +time=2 +tries=1`, `Resolve-DnsName ${names[0]} -Server ${s.ip}`],
          filter: `dns && ip.addr==${s.ip}`, times: s.unans.map((q) => q.ts), rank: s.unans.length * (dead ? 2 : 1),
        });
      }
      if (s.slow.length >= 3) {
        const p95 = quantile(s.lat, 0.95);
        const doms = new Map();
        for (const q of s.slow) inc(doms, q.name.split('.').slice(-2).join('.'));
        ctx.add({
          sev: p95 > 1 ? 'MEDIUM' : 'LOW', area: 'dns', domain: 'DNS', owner: 'DNS / server team',
          title: `Slow DNS answers from ${ctx.nm(s.ip)} (${s.slow.length} answers over 500 ms, p95 ${fmtMs(p95)})`,
          summary: `Median answer time is ${fmtMs(median(s.lat))}, but ${s.slow.length} answers took up to ${fmtMs(Math.max(...s.slow.map((q) => q.lat)))}; every application waits for this before it can connect.`,
          affected: [s.ip], evidence: [`Slow names by domain: ${Array.from(doms).map(([k, v]) => k + ' x' + v).join(', ')}`]
            .concat(s.slow.slice(0, 5).map((q) => `${q.name} from ${q.client}: ${fmtMs(q.lat)} (frames ${q.n}, ${q.resp.n})`)),
          cause: doms.size === 1 ? `The slow answers all belong to ${Array.from(doms.keys())[0]}: the resolver waits on a slow or partly dead forwarder or authoritative server for that zone (for example a conditional forwarder to a down domain controller).` : 'The resolver is slow to recurse: a slow upstream forwarder, a dead forwarder in its list, or an overloaded resolver.',
          fix: ['Check the resolver forwarders and conditional forwarders for this zone; remove dead ones.', 'Check resolver CPU and query rate.', 'Check that cache hit rates are normal (very short TTLs force recursion).'],
          verify: [`dig @${s.ip} ${s.slow[0].name}   (look at "Query time")`, `Measure-Command { Resolve-DnsName ${s.slow[0].name} -Server ${s.ip} -DnsOnly }`],
          filter: `dns.time > 0.5 && ip.addr==${s.ip}`, times: s.slow.map((q) => q.ts), rank: p95,
        });
      }
      for (const [rc, list] of s.rc) {
        if (![2, 3, 5].includes(rc) || (rc === 3 && list.length < 2)) continue;
        const names = new Map();
        for (const q of list) inc(names, q.name);
        const rcn = RCODES[rc] || ('RCODE ' + rc);
        const wpad = Array.from(names.keys()).filter((x) => /^(wpad|isatap)\./i.test(x));
        ctx.add({
          sev: rc === 3 ? 'LOW' : 'MEDIUM', area: 'dns', domain: 'DNS', owner: rc === 3 ? 'Application / configuration owner' : 'DNS / server team',
          title: `${rcn} from ${ctx.nm(s.ip)} for ${plural(names.size, 'name')} (${plural(list.length, 'answer')})`,
          summary: rc === 3 ? `Names that do not exist were looked up repeatedly: ${listShort(Array.from(names.keys()), 4)}.` : `The resolver could not resolve ${listShort(Array.from(names.keys()), 4)}.`,
          affected: [s.ip].concat(uniq(list.map((q) => q.client))),
          evidence: Array.from(names).slice(0, 8).map(([k, v]) => `${k}: ${v}x, e.g. frame ${list.find((q) => q.name === k).resp.n}`),
          cause: rc === 3 ? `Clients or applications are configured with a name that does not exist (typo, decommissioned server, or search-suffix noise).${wpad.length ? ' wpad/isatap lookups come from proxy and tunnel auto-discovery and are usually harmless.' : ''}` :
            rc === 2 ? 'SERVFAIL means the resolver tried and failed: the zone is broken (DNSSEC failure, lame delegation) or the forwarder or authoritative server for it does not answer.' :
              rc === 5 ? 'REFUSED means the resolver does not allow recursion for these clients (ACL) or is not authoritative for the zone.' : 'The resolver rejected the query.',
          fix: rc === 3 ? ['Find which application or config uses the name (check the clients listed) and correct it.'] : ['Check the zone and its delegation or forwarder on the resolver.', 'Check resolver logs for the failing name.'],
          verify: [`dig @${s.ip} ${list[0].name}`, `nslookup ${list[0].name} ${s.ip}`], filter: `dns.flags.rcode==${rc}`,
          times: list.map((q) => q.ts), rank: list.length,
        });
      }
    }
  }
}

// ------------------------------------------------------------------ HTTP (headers of HTTP/1.x over TCP)
const HTTP_REQ = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|PROPFIND) (\S+) HTTP\/1\.[01]\r\n/;
const HTTP_RES = /^HTTP\/1\.[01] (\d{3}) ?([^\r\n]*)\r\n/;
function httpHeader(text, h) { const m = new RegExp('\\r\\n' + h + ':\\s*([^\\r\\n]*)', 'i').exec(text); return m ? m[1] : null; }

class HttpAnalyzer {
  constructor(ctx) { this.ctx = ctx; this.conns = new Set(); }
  onTcpData(c, di, p, ts, n) {
    const b = p.d, o = p.pl, c0 = b[o];
    if (c0 === 0x48 && b[o + 1] === 0x54 && b[o + 2] === 0x54 && b[o + 3] === 0x50) {
      const txt = ascii(b, o, Math.min(p.plen, 2048));
      const m = HTTP_RES.exec(txt);
      if (!m) return;
      const req = c.http.find((r) => !r.res && r.di !== di);
      const res = { code: +m[1], reason: m[2], ts, n, retryAfter: httpHeader(txt, 'Retry-After'), server: httpHeader(txt, 'Server') };
      if (req) req.res = res; else c.http.push({ di: 1 - di, orphan: true, res });
      this.conns.add(c);
    } else if (c0 >= 0x43 && c0 <= 0x50) {
      const txt = ascii(b, o, Math.min(p.plen, 2048));
      const m = HTTP_REQ.exec(txt);
      if (!m) return;
      const host = httpHeader(txt, 'Host');
      c.http.push({ di, method: m[1], uri: m[2], host, ts, n, res: null });
      if (host) this.ctx.learnName(p.dst, host.replace(/:\d+$/, ''));
      this.conns.add(c);
    }
  }
  finish() {
    const ctx = this.ctx;
    const srv = new Map();
    let reqs = 0, errs = 0;
    for (const c of this.conns) {
      if (c.scan) continue;
      const k = c.srv.src + ':' + c.srv.sport;
      const g = getOr(srv, k, () => ({ ip: c.srv.src, port: c.srv.sport, host: null, all: [], noRes: [] }));
      for (const r of c.http) {
        if (r.orphan) continue;
        reqs++;
        g.host = g.host || r.host;
        g.all.push(r);
        if (!r.res && (c.closed || ctx.lastTs - r.ts > 10)) g.noRes.push(r);
        if (r.res && r.res.code >= 400) errs++;
      }
    }
    ctx.stats.http = { requests: reqs, errors: errs, servers: srv.size };
    // clients that connect and then wait before sending the request
    const late = [];
    for (const c of this.conns) {
      const r = c.http.find((x) => !x.orphan);
      if (r && c.hsAckTs !== null && r.ts - c.hsAckTs > 1 && c.d.every((x) => x.zwEpisodes.length === 0)) late.push({ c, r, wait: r.ts - c.hsAckTs });
    }
    const byCli = new Map();
    for (const x of late) getOr(byCli, x.c.cli.src, () => []).push(x);
    for (const [cli, list] of byCli) {
      ctx.add({
        sev: 'LOW', area: 'app', domain: 'Client', owner: 'Endpoint / application owner',
        title: `${ctx.nm(cli)} waits up to ${fmtS(Math.max(...list.map((x) => x.wait)))} after connecting before sending its HTTP request (${plural(list.length, 'connection')})`,
        summary: 'The connection is open and the server is ready, but the client application is slow to send the request.', affected: [cli],
        evidence: list.slice(0, 5).map((x) => `${x.c.srv.src}:${x.c.srv.sport}: handshake done at ${ctx.t(x.c.hsAckTs)}, ${x.r.method} ${x.r.uri} at ${ctx.t(x.r.ts)} (frame ${x.r.n})`),
        cause: 'Client-side delay: the application, proxy auto-configuration, antivirus web filtering or a slow client machine. Browsers that pre-open connections also show this pattern, which is harmless.',
        fix: ['Check the client for CPU load, endpoint security web filtering and proxy configuration.'], verify: [], filter: `ip.addr==${cli} && http.request`,
        times: list.map((x) => x.r.ts), rank: list.length,
      });
    }
    for (const g of srv.values()) {
      const name = ctx.nm(g.ip) + ':' + g.port;
      const answered = g.all.filter((r) => r.res);
      const e5 = answered.filter((r) => r.res.code >= 500), e4 = answered.filter((r) => r.res.code >= 400 && r.res.code < 500);
      const group = (list) => {
        const m = new Map();
        for (const r of list) getOr(m, r.res.code + ' ' + r.res.reason + '|' + r.method + ' ' + r.uri.split('?')[0], () => []).push(r);
        return Array.from(m).sort((a, b) => b[1].length - a[1].length);
      };
      if (e5.length) {
        const codes = uniq(e5.map((r) => r.res.code));
        const causes = [];
        if (codes.includes(500)) causes.push('500 means the application itself failed while handling the request (unhandled exception, database error); the cause is in the application logs');
        if (codes.includes(502)) causes.push('502 means a reverse proxy or load balancer got an invalid response from the backend (backend crashed or closed the connection)');
        if (codes.includes(503)) causes.push('503 means the service is overloaded or in maintenance' + (e5.some((r) => r.res.retryAfter) ? ' (the server sent Retry-After, so this is deliberate)' : ''));
        if (codes.includes(504)) causes.push('504 means a proxy or gateway gave up waiting for the backend; the backend is too slow');
        const rate = e5.length / Math.max(1, answered.length);
        ctx.add({
          sev: e5.length >= 3 || rate >= 0.2 ? 'HIGH' : 'MEDIUM', area: 'http', domain: 'Server / application', owner: 'Server / application team',
          title: `${name}${ctx.extra(g.ip, g.host)} returned ${plural(e5.length, 'server error')} (${group(e5).map(([k, v]) => k.split('|')[0].split(' ')[0] + ' x' + v.length).filter((x, i, a) => a.indexOf(x) === i).join(', ')})`,
          summary: `${pct(rate)} of the ${answered.length} HTTP responses from this server were 5xx errors.`,
          affected: [g.ip],
          evidence: group(e5).slice(0, 8).map(([k, v]) => `${k.split('|')[0]} for ${k.split('|')[1]}: ${v.length}x, first in frame ${v[0].res.n} at ${ctx.t(v[0].res.ts)}, response time ${fmtMs(v[0].res.ts - v[0].ts)}${v[0].res.retryAfter ? ', Retry-After ' + v[0].res.retryAfter : ''}`),
          cause: causes.join('. ') + '. The network delivered the requests and responses fine; the fault is in the server application or its backends.',
          fix: ['Check the application and web server error logs at the listed timestamps.', 'Check the backends the failing URLs depend on (database pool, API, storage).', codes.includes(504) || codes.includes(502) ? 'Check proxy or load balancer backend health and timeouts.' : 'Check resource limits (connection pools, workers, memory).'],
          verify: [`curl -sv http://${g.host || g.ip}${g.port !== 80 ? ':' + g.port : ''}${e5[0].uri} -o /dev/null`, `Invoke-WebRequest http://${g.host || g.ip}${e5[0].uri} -UseBasicParsing`],
          filter: `http.response.code >= 500 && ip.addr==${g.ip}`, times: e5.map((r) => r.res.ts), rank: e5.length * 10 + rate,
        });
      }
      if (e4.length >= 3 || e4.some((r) => r.res.code === 429)) {
        ctx.add({
          sev: e4.some((r) => r.res.code === 429) ? 'MEDIUM' : 'LOW', area: 'http', domain: 'Client / application', owner: 'Application owner',
          title: `${name}${ctx.extra(g.ip, g.host)} returned ${plural(e4.length, 'client error')} (${uniq(e4.map((r) => r.res.code)).join(', ')})`,
          summary: 'Requests were rejected because of the request itself (missing page, authentication, rate limit).',
          affected: [g.ip], evidence: group(e4).slice(0, 8).map(([k, v]) => `${k.split('|')[0]} for ${k.split('|')[1]}: ${v.length}x (frame ${v[0].res.n})`),
          cause: '404: a link, bookmark or application asks for a resource that does not exist. 401/403: missing or rejected credentials (Kerberos/NTLM negotiation shows as one 401 first and is normal). 429: the client is rate limited.',
          fix: ['Correct broken links or client configuration for repeated 404s.', 'For repeated 401/403, check the account and authentication method.'], verify: [],
          filter: `http.response.code >= 400 && http.response.code < 500 && ip.addr==${g.ip}`, times: e4.map((r) => r.res.ts), rank: e4.length,
        });
      }
      const slow = answered.filter((r) => r.res.ts - r.ts > 1);
      if (slow.length || g.noRes.length >= 2) {
        const worst = slow.length ? Math.max(...slow.map((r) => r.res.ts - r.ts)) : 0;
        ctx.add({
          sev: worst > 10 ? 'HIGH' : worst > 3 || g.noRes.length >= 2 ? 'MEDIUM' : 'LOW', area: 'app', domain: 'Server / application', owner: 'Server / application team',
          title: `${name}${ctx.extra(g.ip, g.host)} is slow to respond (${slow.length ? 'up to ' + fmtS(worst) : ''}${g.noRes.length ? (slow.length ? ', ' : '') + g.noRes.length + ' without response' : ''})`,
          summary: 'The server acknowledged the request at TCP level right away but the HTTP response took seconds, so the delay is inside the server application.',
          affected: [g.ip], evidence: slow.slice(0, 6).map((r) => `${r.method} ${r.uri} at ${ctx.t(r.ts)} (frame ${r.n}): ${r.res.code} after ${fmtS(r.res.ts - r.ts)}`)
            .concat(g.noRes.slice(0, 4).map((r) => `${r.method} ${r.uri} at ${ctx.t(r.ts)} (frame ${r.n}): no response`)),
          cause: (slow.some((r) => r.res.code === 504) ? 'A 504 after a long wait shows the gateway timeout was hit while waiting for the backend. ' : '') + 'Long time-to-first-byte with fast TCP acknowledgements points at application processing, a slow database query or a slow upstream service.',
          fix: ['Trace the slow URLs in application performance monitoring or logs.', 'Check backend query times for these requests.'],
          verify: [`curl -s -o /dev/null -w "connect=%{time_connect} ttfb=%{time_starttransfer} total=%{time_total}\\n" http://${g.host || g.ip}${(slow[0] || g.noRes[0]).uri}`],
          filter: `http.time > 2 && ip.addr==${g.ip}`, times: slow.map((r) => r.ts).concat(g.noRes.map((r) => r.ts)), rank: worst,
        });
      }
    }
  }
}

// ------------------------------------------------------------------ TLS (handshake, alerts, certificates)
const TLS_VER = { 0x0300: 'SSL 3.0', 0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3' };
const TLS_ALERT = { 0: 'close_notify', 10: 'unexpected_message', 20: 'bad_record_mac', 22: 'record_overflow', 40: 'handshake_failure', 42: 'bad_certificate',
  43: 'unsupported_certificate', 44: 'certificate_revoked', 45: 'certificate_expired', 46: 'certificate_unknown', 47: 'illegal_parameter', 48: 'unknown_ca',
  49: 'access_denied', 50: 'decode_error', 51: 'decrypt_error', 70: 'protocol_version', 71: 'insufficient_security', 80: 'internal_error',
  86: 'inappropriate_fallback', 90: 'user_canceled', 109: 'missing_extension', 110: 'unsupported_extension', 112: 'unrecognized_name',
  113: 'bad_certificate_status_response', 115: 'unknown_psk_identity', 116: 'certificate_required', 120: 'no_application_protocol' };
const ALERT_CAUSE = {
  40: 'No cipher suite, signature algorithm or key exchange group is supported by both sides (one side is hardened or too old).',
  42: 'The certificate was rejected as invalid.', 43: 'The certificate type is not supported.', 44: 'The certificate is revoked.',
  45: 'The certificate is expired.', 46: 'The certificate was rejected for an unspecified reason, usually an untrusted issuer or a name mismatch.',
  48: 'The certificate chain ends in a CA the client does not trust (private CA not installed, or missing intermediate).',
  70: 'The client and server do not support a common TLS version (for example a TLS 1.0-only client and a server that requires TLS 1.2+).',
  71: 'The server requires stronger security than the client offered.', 112: 'The server does not recognise the requested host name (SNI).',
  80: 'The server failed internally during the handshake.', 116: 'The server requires a client certificate and none was sent.',
  120: 'No common ALPN protocol (for example h2 only on one side).', 51: 'Signature or key verification failed.', 50: 'A handshake message could not be parsed.',
};

function derRead(b, o) {
  let l = b[o + 1], h = 2;
  if (l & 0x80) { const nb = l & 0x7f; l = 0; for (let i = 0; i < nb; i++) l = l * 256 + b[o + 2 + i]; h = 2 + nb; }
  return { tag: b[o], hs: o + h, he: o + h + l };
}
function derKids(b, node) { const out = []; let p = node.hs; while (p < node.he) { const c = derRead(b, p); out.push(c); p = c.he; } return out; }
function derName(b, node) {
  const r = {};
  for (const set of derKids(b, node)) for (const atv of derKids(b, set)) {
    const k = derKids(b, atv);
    const oid = Array.from(b.subarray(k[0].hs, k[0].he)).join('.');
    const v = new TextDecoder().decode(b.subarray(k[1].hs, k[1].he));
    if (oid === '85.4.3') r.CN = v; else if (oid === '85.4.10') r.O = v;
  }
  return r;
}
function derTime(b, node) {
  const s = ascii(b, node.hs, node.he - node.hs);
  let y, rest;
  if (node.tag === 0x17) { y = +s.slice(0, 2); y += y < 50 ? 2000 : 1900; rest = s.slice(2); } else { y = +s.slice(0, 4); rest = s.slice(4); }
  return Date.UTC(y, +rest.slice(0, 2) - 1, +rest.slice(2, 4), +rest.slice(4, 6), +rest.slice(6, 8), +rest.slice(8, 10) || 0) / 1000;
}
function parseCert(der) {
  try {
    const cert = derRead(der, 0);
    const tbs = derKids(der, derKids(der, cert)[0]);
    let i = tbs[0].tag === 0xa0 ? 1 : 0;
    const issuer = derName(der, tbs[i + 2]);
    const val = derKids(der, tbs[i + 3]);
    const subject = derName(der, tbs[i + 4]);
    const san = [];
    const ext = tbs.find((x) => x.tag === 0xa3);
    if (ext) for (const e of derKids(der, derKids(der, ext)[0])) {
      const k = derKids(der, e);
      if (Array.from(der.subarray(k[0].hs, k[0].he)).join('.') === '85.29.17') {
        const oct = k[k.length - 1];
        const seq = derRead(der, oct.hs);
        for (const g of derKids(der, seq)) if (g.tag === 0x82) san.push(ascii(der, g.hs, g.he - g.hs));
      }
    }
    const serial = Array.from(der.subarray(tbs[i].hs, tbs[i].he)).map(hex2).join('');
    return { subject: subject.CN || subject.O || '?', issuer: issuer.CN || issuer.O || '?', issuerO: issuer.O, notBefore: derTime(der, val[0]), notAfter: derTime(der, val[1]), san, serial,
      selfSigned: JSON.stringify(subject) === JSON.stringify(issuer) };
  } catch (e) { return null; }
}

function reassemble(segs) {
  const s = segs.slice().sort((a, b) => a.s - b.s);
  if (!s.length || s[0].s !== 0) return null;
  let total = 0;
  for (const x of s) total = Math.max(total, x.s + x.b.length);
  const buf = new Uint8Array(Math.min(total, 262144));
  const idx = [];
  let pos = 0;
  for (const x of s) {
    if (x.s > pos) break;
    const e = x.s + x.b.length;
    if (e <= pos) continue;
    const from = pos - x.s, n = Math.min(e, buf.length) - pos;
    if (n <= 0) break;
    buf.set(x.b.subarray(from, from + n), pos);
    idx.push({ s: x.s, e, ts: x.ts, n: x.n });
    pos += n;
  }
  return { buf: buf.subarray(0, pos), idx };
}

function parseTls(r) {
  const buf = r.buf, out = { hs: [], alerts: [], ccs: null, app: 0, firstApp: null, bad: false };
  const at = (off) => { for (const x of r.idx) if (off >= x.s && off < x.e) return x; return r.idx[r.idx.length - 1]; };
  let p = 0, hsAcc = new Uint8Array(0), hsStart = 0, encrypted = false;
  while (p + 5 <= buf.length) {
    const ct = buf[p], ver = u16(buf, p + 1), len = u16(buf, p + 3);
    if (ct < 20 || ct > 24 || (ver >> 8) !== 3 || len > 18432) { if (p === 0) out.bad = true; break; }
    if (p + 5 + len > buf.length) break;
    const body = buf.subarray(p + 5, p + 5 + len);
    if (ct === 22 && !encrypted) {
      if (!hsAcc.length) hsStart = p;
      const nb = new Uint8Array(hsAcc.length + body.length); nb.set(hsAcc); nb.set(body, hsAcc.length); hsAcc = nb;
      while (hsAcc.length >= 4) {
        const t = hsAcc[0], l = (hsAcc[1] << 16) | (hsAcc[2] << 8) | hsAcc[3];
        if (hsAcc.length < 4 + l) break;
        const seg = at(hsStart);
        out.hs.push({ type: t, body: hsAcc.slice(4, 4 + l), ts: seg.ts, n: seg.n });
        hsAcc = hsAcc.slice(4 + l); hsStart = p;
      }
    } else if (ct === 20) { if (out.ccs === null) out.ccs = at(p); encrypted = true; }
    else if (ct === 21 && len === 2) { const seg = at(p); out.alerts.push({ level: body[0], desc: body[1], ts: seg.ts, n: seg.n }); }
    else if (ct === 23) { out.app++; if (!out.firstApp) out.firstApp = at(p); }
    p += 5 + len;
  }
  return out;
}

function parseHello(body, client) {
  const r = { ver: u16(body, 0), sni: null, versions: [], cipher: null, alpn: [] };
  let p = 2 + 32;
  p += 1 + body[p];
  if (client) { const cl = u16(body, p); r.ciphers = cl / 2; p += 2 + cl; p += 1 + body[p]; }
  else { r.cipher = u16(body, p); p += 3; }
  if (p + 2 > body.length) return r;
  const end = Math.min(body.length, p + 2 + u16(body, p));
  p += 2;
  while (p + 4 <= end) {
    const t = u16(body, p), l = u16(body, p + 2), v = p + 4;
    if (t === 0 && client && l > 5) r.sni = ascii(body, v + 5, u16(body, v + 3));
    if (t === 43) {
      if (client) { for (let i = v + 1; i + 1 < v + 1 + body[v]; i += 2) r.versions.push(u16(body, i)); }
      else r.selected = u16(body, v);
    }
    if (t === 16 && l > 2) { let q = v + 2; while (q < v + l) { r.alpn.push(ascii(body, q + 1, body[q])); q += 1 + body[q]; } }
    p = v + l;
  }
  return r;
}

class TlsAnalyzer {
  constructor(ctx) { this.ctx = ctx; this.sessions = []; }
  finish(tcp) {
    const ctx = this.ctx;
    for (const c of tcp.conns) {
      if (c.scan || !c.cli.segs.length) continue;
      const first = c.cli.segs.reduce((a, b) => (a.s <= b.s ? a : b));
      if (first.s !== 0 || first.b[0] !== 0x16 || first.b[1] !== 3) continue;
      const rc = reassemble(c.cli.segs), rs = reassemble(c.srv.segs);
      if (!rc) continue;
      const tc = parseTls(rc), tsv = rs ? parseTls(rs) : { hs: [], alerts: [], ccs: null, app: 0, firstApp: null };
      const chm = tc.hs.find((h) => h.type === 1);
      if (!chm) continue;
      const ch = parseHello(chm.body, true);
      const shm = tsv.hs.find((h) => h.type === 2);
      const sh = shm ? parseHello(shm.body, false) : null;
      const certMsg = tsv.hs.find((h) => h.type === 11);
      const certs = [];
      if (certMsg) {
        const b = certMsg.body;
        let p = 3;
        const end = 3 + ((b[0] << 16) | (b[1] << 8) | b[2]);
        while (p + 3 <= end && certs.length < 4) {
          const l = (b[p] << 16) | (b[p + 1] << 8) | b[p + 2];
          const cinfo = parseCert(b.subarray(p + 3, p + 3 + l));
          if (cinfo) certs.push(cinfo);
          p += 3 + l;
        }
      }
      const offered = ch.versions.length ? Math.max(...ch.versions.filter((v) => (v & 0x0f0f) !== 0x0a0a)) : ch.ver;
      const neg = sh ? (sh.selected || sh.ver) : null;
      if (ch.sni) ctx.learnName(c.srv.src, ch.sni);
      const shDelay = shm ? shm.ts - chm.ts : null;
      const s = { c, shDelay, shTs: shm ? shm.ts : null, sni: ch.sni, offered, neg, cipher: sh ? sh.cipher : null, certs, chTs: chm.ts, chN: chm.n, shN: shm ? shm.n : null,
        alerts: tc.alerts.map((a) => ({ ...a, by: 'client' })).concat(tsv.alerts.map((a) => ({ ...a, by: 'server' }))), cliApp: tc.app, srvApp: tsv.app, outcome: 'ok', reason: null };
      const fatal = s.alerts.find((a) => a.level === 2 || (a.desc !== 0 && a.desc !== 90 && a.level !== 1));
      const ended = c.closed || ctx.lastTs - chm.ts > 5;
      if (fatal && !(s.cliApp > 0 && s.srvApp > 0 && fatal.ts > (tc.firstApp ? tc.firstApp.ts : 0) && neg !== 0x0304)) { s.outcome = 'fail'; s.reason = 'alert'; s.alert = fatal; }
      else if (!sh && ended) { s.outcome = 'fail'; s.reason = 'noServerHello'; }
      else if (sh && !s.cliApp && !tc.ccs && c.rst && c.rst.by === c.client) { s.outcome = 'fail'; s.reason = 'clientAbort'; }
      this.sessions.push(s);
    }
    this.findings();
  }
  findings() {
    const ctx = this.ctx;
    const vers = new Map();
    for (const s of this.sessions) if (s.neg) inc(vers, TLS_VER[s.neg] || s.neg.toString(16));
    ctx.stats.tls = { handshakes: this.sessions.length, failed: this.sessions.filter((s) => s.outcome === 'fail').length, versions: Object.fromEntries(vers) };
    const groups = new Map();
    for (const s of this.sessions) {
      if (s.outcome !== 'fail') continue;
      const k = s.c.srv.src + ':' + s.c.srv.sport + '|' + (s.sni || '') + '|' + s.reason + '|' + (s.alert ? s.alert.by + s.alert.desc : '');
      getOr(groups, k, () => []).push(s);
    }
    for (const list of groups.values()) {
      const s = list[0], srvName = ctx.nm(s.c.srv.src) + ':' + s.c.srv.sport;
      let what, cause;
      if (s.reason === 'alert') {
        what = `${s.alert.by} sent fatal alert ${TLS_ALERT[s.alert.desc] || s.alert.desc} (${s.alert.desc})`;
        cause = (ALERT_CAUSE[s.alert.desc] || 'The handshake was aborted.') + (s.alert.desc === 70 && s.offered <= 0x0302 ? ` The client offered at most ${TLS_VER[s.offered]}, which the server no longer accepts.` : '');
      } else if (s.reason === 'noServerHello') { what = 'server never answered the ClientHello'; cause = 'The server (or an inspecting firewall/proxy in front of it) accepted TCP but did not answer TLS: a non-TLS service on the port, a hung TLS terminator, or an SNI-based block.'; }
      else { what = 'client reset the connection right after the server certificate'; cause = 'The client dropped the session without an alert after seeing the server certificate: it does not trust the certificate (pinning, missing CA or name mismatch).'; }
      const certIssue = s.certs.length ? certProblems(s.certs[0], s.sni, list[0].chTs + ctx.baseTs) : [];
      ctx.add({
        sev: 'HIGH', area: 'tls', domain: 'Server / TLS', owner: s.alert && s.alert.desc === 70 && s.offered <= 0x0302 ? 'Endpoint / application owner (client) and server team' : 'Server / application team',
        title: `TLS handshakes to ${srvName}${ctx.extra(s.c.srv.src, s.sni)} fail: ${what} (${plural(list.length, 'attempt')})`,
        summary: `${plural(list.length, 'secure connection')} from ${listShort(list.map((x) => x.c.cli.src), 3)} failed during the TLS handshake, so the application never got data.`,
        affected: [s.c.srv.src].concat(uniq(list.map((x) => x.c.cli.src))),
        evidence: list.slice(0, 5).map((x) => `${x.c.cli.src}:${x.c.cli.sport}: ClientHello in frame ${x.chN} offering up to ${TLS_VER[x.offered] || x.offered}${x.shN ? ', ServerHello ' + (TLS_VER[x.neg] || '') + ' in frame ' + x.shN : ''}${x.alert ? ', alert ' + TLS_ALERT[x.alert.desc] + ' from ' + x.alert.by + ' in frame ' + x.alert.n : ''}`)
          .concat(s.certs.length ? [`Server certificate: CN=${s.certs[0].subject}, issuer ${s.certs[0].issuer}, valid ${isoDate(s.certs[0].notBefore)} to ${isoDate(s.certs[0].notAfter)}${certIssue.length ? ' (' + certIssue.join('; ') + ')' : ''}`] : []),
        cause,
        fix: s.alert && s.alert.desc === 70 ? ['Enable TLS 1.2 or later on the client (OS update, .NET/Java runtime setting, or application update).', 'Do not re-enable TLS 1.0/1.1 on the server except as a short, documented exception.'] :
          s.alert && [45, 42, 46, 48].includes(s.alert.desc) ? ['Renew or replace the server certificate (see the certificate finding).', 'Install the full chain (leaf plus intermediates) on the server.', 'Make sure clients trust the issuing CA.'] :
            ['Compare the client and server TLS configuration (versions, cipher suites, SNI).', 'Check the server or load balancer TLS logs at these times.'],
        verify: [`openssl s_client -connect ${s.c.srv.src}:${s.c.srv.sport}${s.sni ? ' -servername ' + s.sni : ''} -brief </dev/null`, s.alert && s.alert.desc === 70 ? `openssl s_client -connect ${s.c.srv.src}:${s.c.srv.sport} -tls1   (expected to fail)` : `curl -vI https://${s.sni || s.c.srv.src}:${s.c.srv.sport}/`],
        filter: `(tls.handshake || tls.alert_message) && ip.addr==${s.c.srv.src}`, times: list.map((x) => x.chTs), rank: list.length,
      });
    }
    // certificate findings, once per server certificate
    const seen = new Set();
    for (const s of this.sessions) {
      if (!s.certs.length) continue;
      const crt = s.certs[0];
      const k = s.c.srv.src + ':' + s.c.srv.sport + '|' + crt.serial;
      if (seen.has(k)) continue;
      seen.add(k);
      const probs = certProblems(crt, s.sni, ctx.baseTs + ctx.firstTs);
      const leafOnly = s.certs.length === 1 && !crt.selfSigned;
      if (!probs.length) continue;
      const expired = crt.notAfter < ctx.baseTs + ctx.firstTs;
      const sessions = this.sessions.filter((x) => x.c.srv.src === s.c.srv.src && x.certs.length && x.certs[0].serial === crt.serial);
      ctx.add({
        sev: expired || probs.some((p) => /not yet valid|does not match/.test(p)) ? 'HIGH' : 'MEDIUM', area: 'tls', domain: 'Server / TLS', owner: 'Server team / PKI owner',
        title: `Certificate problem on ${ctx.nm(s.c.srv.src)}:${s.c.srv.sport}${ctx.extra(s.c.srv.src, s.sni)}: ${probs[0]}`,
        summary: probs.join('; ') + '.',
        affected: [s.c.srv.src].concat(uniq(sessions.map((x) => x.c.cli.src))),
        evidence: [`Subject CN: ${crt.subject}${crt.san.length ? ', SAN: ' + crt.san.join(', ') : ''}`, `Issuer: ${crt.issuer}${crt.selfSigned ? ' (self-signed)' : ''}`, `Valid from ${isoDate(crt.notBefore)} to ${isoDate(crt.notAfter)}, serial ${crt.serial}`,
          `Seen in ${plural(sessions.length, 'handshake')}, first ServerHello in frame ${s.shN}`].concat(leafOnly ? ['Only the leaf certificate was sent; no intermediate certificates are in the chain.'] : []),
        cause: expired ? 'The certificate validity period has ended; every client that validates certificates rejects the connection.' : 'Clients that validate certificates will warn or refuse the connection.',
        fix: ['Issue a new certificate from the proper CA with the correct names, and install it with the full chain.', 'Add certificate expiry monitoring (alert 30 days ahead).'],
        verify: [`openssl s_client -connect ${s.c.srv.src}:${s.c.srv.sport}${s.sni ? ' -servername ' + s.sni : ''} -showcerts </dev/null | openssl x509 -noout -subject -issuer -dates`],
        filter: `tls.handshake.type==11 && ip.addr==${s.c.srv.src}`, times: sessions.map((x) => x.chTs), rank: expired ? 1000 : 10,
      });
    }
    // slow TLS handshakes (ServerHello long after ClientHello)
    const slowHs = new Map();
    for (const s of this.sessions) if (s.shDelay !== null && s.shDelay - (s.c.rtt || 0) > 1) getOr(slowHs, s.c.srv.src + ':' + s.c.srv.sport, () => []).push(s);
    for (const [k, list] of slowHs) {
      const worst = Math.max(...list.map((s) => s.shDelay));
      ctx.add({
        sev: worst > 5 ? 'HIGH' : 'MEDIUM', area: 'tls', domain: 'Server / TLS', owner: 'Server / application team',
        title: `Slow TLS handshake on ${ctx.nm(list[0].c.srv.src)}:${list[0].c.srv.sport}: ServerHello takes up to ${fmtS(worst)}`,
        summary: 'The TCP connection opened quickly but the server needed seconds to answer the ClientHello.', affected: [list[0].c.srv.src],
        evidence: list.slice(0, 5).map((s) => `ClientHello frame ${s.chN}, ServerHello frame ${s.shN} after ${fmtS(s.shDelay)} (TCP RTT ${fmtMs(s.c.rtt)})`),
        cause: 'An overloaded TLS terminator or load balancer, a slow hardware security module, or a TLS-inspecting proxy that waits for its own upstream connection.',
        fix: ['Check CPU and TLS session rates on the server or load balancer.', 'If a TLS-inspecting proxy is in the path, check its upstream latency.'],
        verify: [`curl -s -o /dev/null -w "tcp=%{time_connect} tls=%{time_appconnect}\\n" https://${list[0].sni || list[0].c.srv.src}/`], filter: `tls.handshake.type==2 && ip.src==${list[0].c.srv.src}`,
        times: list.map((s) => s.chTs), rank: worst,
      });
    }
    // legacy protocol versions negotiated
    const legacy = new Map();
    for (const s of this.sessions) if (s.neg && s.neg <= 0x0302) getOr(legacy, s.c.srv.src + ':' + s.c.srv.sport, () => []).push(s);
    for (const [k, list] of legacy) {
      ctx.add({
        sev: 'MEDIUM', area: 'tls', domain: 'Security', owner: 'Server team',
        title: `${k} negotiates deprecated ${TLS_VER[list[0].neg]} (${plural(list.length, 'session')})`,
        summary: 'TLS 1.0 and 1.1 are deprecated (RFC 8996) and fail compliance checks.', affected: [list[0].c.srv.src],
        evidence: list.slice(0, 3).map((s) => `ServerHello in frame ${s.shN}: ${TLS_VER[s.neg]}`), cause: 'The server still allows legacy protocol versions and the client offered nothing better.',
        fix: ['Disable TLS 1.0/1.1 on the server and upgrade old clients.'], verify: [`nmap --script ssl-enum-ciphers -p ${list[0].c.srv.sport} ${list[0].c.srv.src}`],
        filter: 'tls.handshake.version <= 0x0302', times: list.map((s) => s.chTs), rank: list.length,
      });
    }
  }
}

function isoDate(t) { return new Date(t * 1000).toISOString().slice(0, 10); }
function certProblems(crt, sni, now) {
  const p = [];
  if (crt.notAfter < now) p.push(`certificate expired ${Math.floor((now - crt.notAfter) / 86400)} days before the capture`);
  else if (crt.notAfter - now < 30 * 86400) p.push(`certificate expires in ${Math.floor((crt.notAfter - now) / 86400)} days`);
  if (crt.notBefore > now) p.push('certificate is not yet valid');
  if (sni && !/^\d+\.\d+\.\d+\.\d+$/.test(sni)) {
    const names = crt.san.length ? crt.san : [crt.subject];
    const ok = names.some((nm) => nm.toLowerCase() === sni.toLowerCase() || (nm.startsWith('*.') && sni.toLowerCase().endsWith(nm.slice(1).toLowerCase()) && sni.split('.').length === nm.split('.').length));
    if (!ok) p.push(`certificate name (${names.slice(0, 3).join(', ')}) does not match ${sni}`);
  }
  if (crt.selfSigned) p.push('certificate is self-signed');
  return p;
}
