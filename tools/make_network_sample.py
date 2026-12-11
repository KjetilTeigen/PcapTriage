#!/usr/bin/env python3
"""Synthetic troubleshooting capture generator.

Builds a ~19.5 MB pcapng of a fictional office LAN (10.20.30.0/24) seen from a
SPAN port, with healthy background traffic and a set of planted faults.
All addresses are RFC1918 / RFC5737 / RFC3849 documentation ranges and all
names use the reserved .example TLD. No real traffic is involved.
"""
import os, random, struct, calendar, datetime, sys
from scapy.all import (Ether, IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, DNSRR, BOOTP,
                       DHCP, IPv6, ICMPv6ND_RA, ICMPv6NDOptPrefixInfo,
                       ICMPv6NDOptSrcLLAddr, ICMPv6NDOptMTU, NTP, Raw, IPerror,
                       UDPerror, TCPerror)
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

TARGET = int(sys.argv[2]) if len(sys.argv) > 2 else 19_500_000
OUTFILE = sys.argv[1] if len(sys.argv) > 1 else "synthetic.pcapng"
random.seed(20261210)
rb = random.randbytes
BASE = calendar.timegm((2026, 12, 10, 8, 14, 0))
DUR = 300.0

OUT = []          # (t, frame bytes)
SIZE = [0]


def emit(t, frame):
    b = bytes(frame)
    OUT.append((t, b))
    SIZE[0] += 32 + ((len(b) + 3) & ~3)


# ---------------------------------------------------------------- topology
GW_IP, GW_MAC = "10.20.30.1", "00:1b:54:aa:01:01"          # Cisco-ish
LAN = {GW_IP: GW_MAC}


def host(ip, mac):
    LAN[ip] = mac
    return ip


def macof(ip):
    return LAN.get(ip, GW_MAC)


DNS1, DNS2 = "10.20.0.53", "10.20.0.54"
PBX, MGW, PBX2 = "10.20.0.5", "10.20.0.6", "10.20.0.7"

clients = [host(f"10.20.30.{i}", "00:50:56:%02x:%02x:%02x" % (0x10, i, random.randint(0, 255)))
           for i in range(10, 41)]
for i, ip in enumerate(clients):  # mix of vendor OUIs
    LAN[ip] = ["14:18:77", "3c:52:82", "f8:b4:6a", "00:50:56"][i % 4] + ":%02x:%02x:%02x" % (i, 0x30, random.randint(0, 255))
LOSSY = host("10.20.30.45", "3c:52:82:45:11:02")
ZWIN = host("10.20.30.60", "14:18:77:60:22:01")
SCANNER = host("10.20.30.66", "02:42:ac:11:00:42")
CONFLICT = "10.20.30.77"
CONF_MAC_A, CONF_MAC_B = "f8:b4:6a:77:00:01", "b8:27:eb:5a:9c:13"
LAN[CONFLICT] = CONF_MAC_A
PMTU = host("10.20.30.88", "3c:52:82:88:00:08")
PHONE1 = host("10.20.30.120", "00:04:f2:a1:20:01")         # Polycom OUI
PHONE2 = host("10.20.30.121", "00:04:f2:a1:21:02")
PHONE3 = host("10.20.30.122", "00:04:f2:a1:22:03")
PHONE4 = host("10.20.30.123", "00:04:f2:a1:23:04")
ROGUE_DHCP = host("10.20.30.250", "b8:27:eb:de:ad:01")    # Raspberry Pi OUI
VPNCLI = host("10.20.30.90", "f8:b4:6a:90:00:09")
OFFLOAD = host("10.20.30.33", "14:18:77:33:aa:33")
DUPSPAN = host("10.20.30.34", "f8:b4:6a:34:bb:34")
PINGER = host("10.20.30.15", "3c:52:82:15:15:15")

NAMES = {
    "cdn.example.com": "192.0.2.10", "www.example.com": "192.0.2.11",
    "updates.example.net": "198.51.100.30", "repo.example.org": "192.0.2.80",
    "api.example.org": "198.51.100.20", "intranet.corp.example": "10.20.0.80",
    "files.corp.example": "10.20.0.81", "legacy-erp.corp.example": "192.0.2.44",
    "portal.corp.example": "192.0.2.45", "satlink.example.net": "203.0.113.140",
    "backup.example.com": "203.0.113.80", "vpn.corp.example": "203.0.113.5",
    "wg.corp.example": "203.0.113.6", "telemetry.example.com": "198.51.100.77",
    "mail.example.com": "192.0.2.25", "time.corp.example": "10.20.0.123",
}

# ---------------------------------------------------------------- L3 helpers
IPID = {}


def ipid(ip):
    IPID[ip] = (IPID.get(ip, random.randint(1000, 60000)) + 1) & 0xFFFF
    return IPID[ip]


def ip_ttl(src):
    if src in LAN:
        return 64 if src != GW_IP else 255
    return {"10.20.0.": 63}.get(src[:8], 52)


def l2(src, dst, bcast=False):
    return Ether(src=macof(src), dst="ff:ff:ff:ff:ff:ff" if bcast else macof(dst))


def udp(t, src, dst, sport, dport, payload, ttl=None):
    emit(t, l2(src, dst) / IP(src=src, dst=dst, ttl=ttl or ip_ttl(src), id=ipid(src)) /
         UDP(sport=sport, dport=dport) / payload)


# ---------------------------------------------------------------- DNS
def dns_lookup(t, cli, name, rcode=0, delay=None, server=DNS1, qtype="A", answer=None, noreply=False):
    qid = random.randint(1, 65535)
    sport = random.randint(49152, 65535)
    q = DNS(id=qid, rd=1, qd=DNSQR(qname=name, qtype=qtype))
    udp(t, cli, server, sport, 53, q)
    if noreply:
        return t
    d = delay if delay is not None else random.uniform(0.004, 0.018)
    an = None
    if rcode == 0:
        if qtype == "AAAA":
            an = None
        else:
            an = DNSRR(rrname=name, type="A", ttl=300, rdata=answer or NAMES.get(name, "192.0.2.200"))
    r = DNS(id=qid, qr=1, rd=1, ra=1, rcode=rcode, qd=DNSQR(qname=name, qtype=qtype), an=an)
    udp(t + d, server, cli, 53, sport, r)
    return t + d


# ---------------------------------------------------------------- TCP model
class Conn:
    def __init__(self, cip, sip, sport, rtt, cport=None, cwscale=8, swscale=7, mss=1460):
        self.cip, self.sip, self.sport = cip, sip, sport
        self.cport = cport or random.randint(49152, 65000)
        self.rtt = rtt
        self.cseq = self.cisn = random.getrandbits(32)
        self.sseq = self.sisn = random.getrandbits(32)
        self.cws, self.sws, self.mss = cwscale, swscale, mss
        self.cwin, self.swin = 2053, 1026
        self.bad_csum = False
        self.dup = False

    def _emit(self, t, frame, from_client):
        b = bytes(frame)
        if self.bad_csum and from_client:
            b = bytearray(b)
            off = 14 + 20 + 16
            b[off:off + 2] = struct.pack("!H", random.randint(1, 65535))
            b = bytes(b)
        emit(t, b)
        if self.dup:
            emit(t + 0.0000041, b)

    def c(self, t, flags="A", payload=b"", seq=None, ack=None, win=None, options=None, ttl=None, df=True):
        adv = seq is None
        seq = self.cseq if seq is None else seq
        ack = self.sseq if ack is None else ack
        f = l2(self.cip, self.sip) / IP(src=self.cip, dst=self.sip, ttl=ttl or 64, id=ipid(self.cip),
                                         flags="DF" if df else 0) / \
            TCP(sport=self.cport, dport=self.sport, seq=seq & 0xFFFFFFFF, ack=(ack & 0xFFFFFFFF) if "A" in flags else 0,
                flags=flags, window=self.cwin if win is None else win, options=options or [])
        if payload:
            f = f / Raw(payload)
        self._emit(t, f, True)
        if adv:
            self.cseq += len(payload) + (1 if ("S" in flags or "F" in flags) else 0)

    def s(self, t, flags="A", payload=b"", seq=None, ack=None, win=None, options=None, ttl=None):
        adv = seq is None
        seq = self.sseq if seq is None else seq
        ack = self.cseq if ack is None else ack
        f = l2(self.sip, self.cip) / IP(src=self.sip, dst=self.cip, ttl=ttl or ip_ttl(self.sip), id=ipid(self.sip),
                                         flags="DF") / \
            TCP(sport=self.sport, dport=self.cport, seq=seq & 0xFFFFFFFF, ack=(ack & 0xFFFFFFFF) if "A" in flags else 0,
                flags=flags, window=self.swin if win is None else win, options=options or [])
        if payload:
            f = f / Raw(payload)
        self._emit(t, f, False)
        if adv:
            self.sseq += len(payload) + (1 if ("S" in flags or "F" in flags) else 0)

    def syn(self, t, retries=()):
        opts = [("MSS", 1460), ("NOP", None), ("WScale", self.cws), ("NOP", None), ("NOP", None), ("SAckOK", b"")]
        if self.cws is None:
            opts = [("MSS", 1460), ("NOP", None), ("NOP", None), ("SAckOK", b"")]
        self.c(t, "S", seq=self.cisn, win=64240, options=opts)
        for r in retries:
            self.c(t + r, "S", seq=self.cisn, win=64240, options=opts)
        self.cseq = self.cisn + 1

    def handshake(self, t, syn_retries=()):
        self.syn(t, syn_retries)
        t += (syn_retries[-1] if syn_retries else 0) + self.rtt
        sopts = [("MSS", self.mss), ("NOP", None), ("NOP", None), ("SAckOK", b"")]
        if self.cws is not None:
            sopts += [("NOP", None), ("WScale", self.sws)]
        self.s(t, "SA", seq=self.sisn, ack=self.cseq, win=65535, options=sopts)
        self.sseq = self.sisn + 1
        t += random.uniform(0.00005, 0.0002)
        self.c(t, "A")
        return t

    def request(self, t, data, server_delay=None):
        """Client sends data (small), server ACKs (delayed ack) one RTT later."""
        for i in range(0, len(data), self.mss):
            self.c(t, "PA", data[i:i + self.mss])
            t += 0.00002
        return t

    def download(self, t, data, rate_bps, loss=0.0, spurious=0.0, ack_every=2, first_gap=None):
        seg = self.mss
        start = self.sseq
        segs = []
        tt = t if first_gap is None else t + first_gap
        n = (len(data) + seg - 1) // seg
        for i in range(n):
            chunk = data[i * seg:(i + 1) * seg]
            tt += (len(chunk) + 54) * 8 / rate_bps * random.uniform(0.85, 1.25)
            last = i == n - 1
            if random.random() < loss and 3 < i < n - 4:
                rt = tt + 3.2 * (seg + 54) * 8 / rate_bps + self.rtt + random.uniform(0.0, 0.004)
                if random.random() < 0.12:            # retransmission also lost -> RTO
                    rt += max(0.2, 2 * self.rtt) + random.uniform(0.0, 0.05)
                segs.append((rt, start + i * seg, chunk, last))
            else:
                segs.append((tt, start + i * seg, chunk, last))
                if random.random() < spurious:
                    segs.append((tt + self.rtt + 0.2, start + i * seg, chunk, last))
        segs.sort(key=lambda x: x[0])
        rcv = start
        ooo = []
        pending = 0
        tlast = t
        for (at, sq, chunk, last) in segs:
            self.s(at, "PA" if last else "A", chunk, seq=sq)
            end = sq + len(chunk)
            ta = at + random.uniform(0.00003, 0.00012)
            tlast = ta
            if end <= rcv:
                self.c(ta, "A", ack=rcv, options=[("NOP", None), ("NOP", None), ("SAck", (sq & 0xFFFFFFFF, end & 0xFFFFFFFF))])
                pending = 0
                continue
            if sq == rcv:
                had_hole = bool(ooo)
                rcv = end
                ooo.sort()
                merged = []
                for a, b in ooo:
                    if a <= rcv:
                        rcv = max(rcv, b)
                    else:
                        merged.append((a, b))
                ooo = merged
                pending += 1
                if had_hole or pending >= ack_every or last:
                    opts = None
                    if ooo:
                        opts = [("NOP", None), ("NOP", None), ("SAck", tuple(x & 0xFFFFFFFF for blk in ooo[:3] for x in blk))]
                    self.c(ta, "A", ack=rcv, options=opts)
                    pending = 0
            else:
                ooo.append((sq, end))
                ooo.sort()
                m = []
                for a, b in ooo:
                    if m and a <= m[-1][1]:
                        m[-1] = (m[-1][0], max(m[-1][1], b))
                    else:
                        m.append((a, b))
                ooo = m
                blocks = tuple(x & 0xFFFFFFFF for blk in sorted(ooo, key=lambda z: -z[1])[:3] for x in blk)
                self.c(ta, "A", ack=rcv, options=[("NOP", None), ("NOP", None), ("SAck", blocks)])
                pending = 0
        if pending:
            self.c(tlast + 0.04, "A", ack=rcv)
        self.sseq = start + len(data)
        return tlast

    def upload(self, t, data, rate_bps):
        seg = self.mss
        n = (len(data) + seg - 1) // seg
        tt = t
        for i in range(n):
            chunk = data[i * seg:(i + 1) * seg]
            tt += (len(chunk) + 54) * 8 / rate_bps
            self.c(tt, "PA" if i == n - 1 else "A", chunk)
            if i % 2 == 1 or i == n - 1:
                self.s(tt + self.rtt, "A")
        return tt + self.rtt

    def close(self, t, by_client=True):
        if by_client:
            self.c(t, "FA")
            self.s(t + self.rtt, "FA")
            self.c(t + self.rtt + 0.0001, "A")
        else:
            self.s(t, "FA")
            self.c(t + 0.0003, "FA")
            self.s(t + self.rtt + 0.0003, "A")
        return t + self.rtt


# ---------------------------------------------------------------- TLS bits
def _ext(typ, body):
    return struct.pack("!HH", typ, len(body)) + body


def client_hello(sni, legacy=False):
    ciphers = [0x002f, 0x0035, 0x000a, 0xc013, 0xc014] if legacy else \
        [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009c, 0x002f, 0x0035]
    name = sni.encode()
    sn = struct.pack("!BH", 0, len(name)) + name
    exts = _ext(0, struct.pack("!H", len(sn)) + sn)
    if not legacy:
        exts += _ext(43, b"\x04\x03\x04\x03\x03")
        exts += _ext(10, struct.pack("!HHH", 4, 0x001d, 0x0017))
        exts += _ext(13, struct.pack("!H6H", 12, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501))
        exts += _ext(51, struct.pack("!HHH", 36, 0x001d, 32) + rb(32))
        al = b"\x02h2\x08http/1.1"
        exts += _ext(16, struct.pack("!H", len(al)) + al)
    sid = b"\x00" if legacy else b"\x20" + rb(32)
    body = struct.pack("!H", 0x0301 if legacy else 0x0303) + rb(32) + sid + \
        struct.pack("!H", 2 * len(ciphers)) + b"".join(struct.pack("!H", c) for c in ciphers) + b"\x01\x00" + \
        struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16" + struct.pack("!HH", 0x0301, len(hs)) + hs


def server_hello13():
    exts = _ext(43, b"\x03\x04") + _ext(51, struct.pack("!HH", 0x001d, 32) + rb(32))
    body = b"\x03\x03" + rb(32) + b"\x20" + rb(32) + b"\x13\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    rec = b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs
    rec += b"\x14\x03\x03\x00\x01\x01"
    for ln in (random.randint(20, 40), random.randint(2400, 3400), random.randint(260, 290), 53):
        rec += b"\x17\x03\x03" + struct.pack("!H", ln) + rb(ln)
    return rec


def appdata(n_bytes, recsize=16401):
    out = bytearray()
    while len(out) < n_bytes:
        ln = min(recsize, max(64, n_bytes - len(out) - 5))
        out += b"\x17\x03\x03" + struct.pack("!H", ln) + rb(ln)
    return bytes(out)


def expired_cert_der():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "NO"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Corp"),
                      x509.NameAttribute(NameOID.COMMON_NAME, "portal.corp.example")])
    issuer = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Corp"),
                        x509.NameAttribute(NameOID.COMMON_NAME, "Example Corp Issuing CA 01")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(key.public_key())
            .serial_number(0x4A11CE5).not_valid_before(datetime.datetime(2024, 3, 1))
            .not_valid_after(datetime.datetime(2025, 3, 1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("portal.corp.example")]), False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


def server_hello12_with_cert(der):
    exts = _ext(0xff01, b"\x00")
    body = b"\x03\x03" + rb(32) + b"\x00" + b"\xc0\x2f\x00" + struct.pack("!H", len(exts)) + exts
    sh = b"\x02" + len(body).to_bytes(3, "big") + body
    certs = len(der).to_bytes(3, "big") + der
    cb = len(certs).to_bytes(3, "big") + certs
    ce = b"\x0b" + len(cb).to_bytes(3, "big") + cb
    ske_body = b"\x03\x00\x17\x41\x04" + rb(64) + b"\x04\x01\x01\x00" + rb(256)
    ske = b"\x0c" + len(ske_body).to_bytes(3, "big") + ske_body
    shd = b"\x0e\x00\x00\x00"
    hs = sh + ce + ske + shd
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def alert(level, desc, ver=0x0303):
    return b"\x15" + struct.pack("!HH", ver, 2) + bytes([level, desc])


# ---------------------------------------------------------------- scenario helpers
def https_session(t, cli, name, nbytes, rate, rtt, loss=0.0, spurious=0.0, conn_hook=None):
    sip = NAMES[name]
    t = dns_lookup(t, cli, name) + 0.0004
    c = Conn(cli, sip, 443, rtt)
    if conn_hook:
        conn_hook(c)
    t = c.handshake(t)
    c.c(t + 0.0002, "PA", client_hello(name))
    t += 0.0002 + rtt
    sh = server_hello13()
    c.s(t, "PA", sh)
    c.c(t + 0.003, "PA", b"\x14\x03\x03\x00\x01\x01" + b"\x17\x03\x03\x00\x35" + rb(53))
    c.c(t + 0.0032, "PA", b"\x17\x03\x03\x00\x5c" + rb(92))
    t += 0.0032 + rtt
    t = c.download(t, appdata(nbytes), rate, loss=loss, spurious=spurious)
    if random.random() < 0.7:
        c.c(t + random.uniform(0.5, 3), "PA", b"\x17\x03\x03\x00\x13" + rb(19))
    t = c.close(t + random.uniform(3, 6))
    return t, c


def http_get(t, cli, name, path, status, body, rtt, think=0.01, rate=50e6, extra_hdr=""):
    sip = NAMES[name]
    t = dns_lookup(t, cli, name) + 0.0003
    c = Conn(cli, sip, 80, rtt)
    t = c.handshake(t)
    req = (f"GET {path} HTTP/1.1\r\nHost: {name}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
           f"Accept: */*\r\nConnection: keep-alive\r\n\r\n").encode()
    c.c(t + 0.0002, "PA", req)
    reason = {200: "OK", 404: "Not Found", 500: "Internal Server Error", 503: "Service Unavailable",
              401: "Unauthorized", 502: "Bad Gateway", 504: "Gateway Timeout"}[status]
    hdr = (f"HTTP/1.1 {status} {reason}\r\nServer: nginx\r\nDate: "
           f"{datetime.datetime.utcfromtimestamp(BASE + t).strftime('%a, %d %b %Y %H:%M:%S GMT')}\r\n"
           f"Content-Type: {'application/octet-stream' if status == 200 and len(body) > 5000 else 'text/html'}\r\n"
           f"Content-Length: {len(body)}\r\n{extra_hdr}Connection: keep-alive\r\n\r\n").encode()
    t += 0.0002 + rtt
    if think > 0.2:
        c.s(t, "A")                     # server acks request, then thinks
    t = c.download(t + think, hdr + body, rate)
    return c.close(t + random.uniform(1, 4)), c


def bg_payload(n):
    return rb(n)


# ======================================================================
# SCENARIOS
# ======================================================================
KEY = []


def note(t, txt):
    KEY.append((t, txt))


# --- 1. Lossy download (WAN packet loss) -------------------------------
t0 = 12.0
note(t0, "10.20.30.45 <- api.example.org (198.51.100.20) HTTPS bulk download with ~3% packet loss: "
         "dup ACKs with SACK, fast retransmissions, some RTO retransmissions, a few spurious retransmissions")
https_session(t0, LOSSY, "api.example.org", 1_400_000, 18e6, 0.038, loss=0.03, spurious=0.004)
t0 = 140.0
https_session(t0, LOSSY, "api.example.org", 900_000, 15e6, 0.041, loss=0.035, spurious=0.004)

# --- 2. Zero window (slow receiving application) -----------------------
def zero_window(t, name):
    sip = NAMES[name]
    t = dns_lookup(t, ZWIN, name)
    c = Conn(ZWIN, sip, 443, 0.0009, cwscale=None, mss=1460)
    c.cwin = 65535
    c.swin = 64240
    t = c.handshake(t)
    c.c(t + 0.0003, "PA", client_hello(name))
    t += 0.0003 + c.rtt
    c.s(t, "PA", server_hello13())
    c.c(t + 0.002, "PA", b"\x14\x03\x03\x00\x01\x01" + b"\x17\x03\x03\x00\x35" + rb(53))
    c.c(t + 0.0022, "PA", b"\x17\x03\x03\x00\x5c" + rb(92))
    t += 0.0022 + c.rtt
    stream = appdata(4 * 65535)
    pos = 0
    for burst in range(3):
        win = 65535
        sent_since_ack = 0
        while win > 0:
            seglen = min(1460, win)
            c.s(t, "A", stream[pos:pos + seglen])
            pos += seglen
            win -= seglen
            sent_since_ack += 1
            t += 0.00013
            if sent_since_ack == 2 or win == 0:
                c.c(t + 0.00004, "A", win=max(0, win))
                sent_since_ack = 0
        iv = 0.2
        for _ in range(random.choice([5, 6, 7])):
            t += iv
            c.s(t, "A", stream[pos:pos + 1], seq=c.sseq)           # zero window probe
            c.c(t + 0.00005, "A", win=0)
            iv *= 2
        t += random.uniform(0.3, 1.2)
        c.c(t, "A", win=65535)                                       # window update
        t += c.rtt
    return c.close(t + 0.5)


note(30.0, "10.20.30.60 <-> files.corp.example (10.20.0.81) HTTPS: receiver window shrinks to zero three times, "
           "zero-window probes with exponential backoff (~6-25 s stalls each), then window updates (client-side app/disk bottleneck)")
NAMES["files.corp.example"] = "10.20.0.81"
zero_window(30.0, "files.corp.example")

# --- 3. High-latency path ----------------------------------------------
note(55.0, "10.20.30.21 <-> satlink.example.net (203.0.113.140) HTTPS with ~620 ms RTT (satellite/backhaul latency)")
https_session(55.0, clients[11], "satlink.example.net", 600_000, 4e6, 0.62)

# --- 4. Closed / filtered ports ----------------------------------------
note(70.0, "10.20.30.25 -> mail.example.com (192.0.2.25):8443 SYN answered by RST/ACK (port closed), repeated 3x")
for k in range(3):
    c = Conn("10.20.30.25", "192.0.2.25", 8443, 0.021)
    c.syn(70.0 + k * 1.5)
    c.s(70.0 + k * 1.5 + 0.021, "RA", seq=0, ack=c.cseq, win=0)
note(80.0, "10.20.30.31 -> 198.51.100.200:3389 RDP: SYN retransmitted at 1/3/7/15 s with no response (silently filtered)")
c = Conn("10.20.30.31", "198.51.100.200", 3389, 0.03)
c.syn(80.0, retries=(1.0, 3.0, 7.0, 15.0))

# --- 5. DNS problems -----------------------------------------------------
note(15.0, "DNS: queries to secondary resolver 10.20.0.54 are never answered (timeouts, clients fall back after ~1 s)")
note(15.0, "DNS: intermittent slow answers from 10.20.0.53 (1.2-2.6 s) for *.corp.example names")
note(15.0, "DNS: NXDOMAIN for typo names (intarnet.corp.example, wpad.corp.example) and SERVFAIL for sharepoint.corp.example")
for k in range(14):
    tt = 15 + k * 19 + random.uniform(0, 5)
    cli = random.choice(clients)
    dns_lookup(tt, cli, "intranet.corp.example", server=DNS2, noreply=True)
    dns_lookup(tt + 1.0, cli, "intranet.corp.example", delay=random.uniform(1.2, 2.6))
for k in range(9):
    tt = 22 + k * 30 + random.uniform(0, 8)
    dns_lookup(tt, random.choice(clients), "intarnet.corp.example", rcode=3)
    dns_lookup(tt + 3, random.choice(clients), "wpad.corp.example", rcode=3)
    dns_lookup(tt + 7, random.choice(clients), "sharepoint.corp.example", rcode=2, delay=random.uniform(2.0, 4.5))
    dns_lookup(tt + 7.2, random.choice(clients), "files.corp.example", qtype="AAAA")

# --- 6. HTTP application errors -----------------------------------------
note(40.0, "HTTP to intranet.corp.example (10.20.0.80): repeated 500 on /api/v2/orders, 503 with Retry-After on /health, "
           "404 on /favicon.ico, 401 on /admin, 504 from gateway on /reports/export")
NAMES["intranet.corp.example"] = "10.20.0.80"
for k in range(10):
    tt = 40 + k * 24 + random.uniform(0, 4)
    cli = random.choice(clients)
    http_get(tt, cli, "intranet.corp.example", "/api/v2/orders?page=1", 500,
             b"<html><body><h1>500 Internal Server Error</h1>upstream db pool exhausted</body></html>", 0.0011,
             think=random.uniform(0.8, 1.6))
    http_get(tt + 2, cli, "intranet.corp.example", "/favicon.ico", 404, b"<html>404</html>", 0.0011)
    if k % 3 == 0:
        http_get(tt + 4, cli, "intranet.corp.example", "/health", 503, b"maintenance", 0.0011, extra_hdr="Retry-After: 30\r\n")
        http_get(tt + 5, cli, "intranet.corp.example", "/admin", 401, b"<html>401</html>", 0.0011,
                 extra_hdr='WWW-Authenticate: Negotiate\r\n')
note(100.0, "HTTP slow server: GET /reports/export waits ~30 s then 504 Gateway Timeout; another GET /reports/daily takes 7.8 s server think time")
http_get(100.0, clients[5], "intranet.corp.example", "/reports/export?fmt=xlsx", 504, b"<html>504 Gateway Time-out</html>", 0.0011, think=30.02)
http_get(170.0, clients[6], "intranet.corp.example", "/reports/daily", 200, rb(180_000), 0.0011, think=7.8)

# --- 7. TLS failures -----------------------------------------------------
note(60.0, "TLS: legacy client 10.20.30.36 sends TLS 1.0 ClientHello to legacy-erp.corp.example (192.0.2.44); server answers fatal alert protocol_version(70) (x4)")
for k in range(4):
    tt = 60 + k * 47
    cli = "10.20.30.36"
    dns_lookup(tt, cli, "legacy-erp.corp.example")
    c = Conn(cli, "192.0.2.44", 443, 0.017)
    t1 = c.handshake(tt + 0.02)
    c.c(t1 + 0.0002, "PA", client_hello("legacy-erp.corp.example", legacy=True))
    c.s(t1 + 0.0002 + c.rtt, "PA", alert(2, 70, 0x0301))
    c.s(t1 + 0.0003 + c.rtt, "FA")
    c.c(t1 + 0.0005 + c.rtt, "FA")
    c.s(t1 + 0.0005 + 2 * c.rtt, "A")
note(65.0, "TLS: portal.corp.example (192.0.2.45) presents an EXPIRED certificate (notAfter 2025-03-01); clients send fatal alert certificate_expired(45) and RST")
DER = expired_cert_der()
for k in range(6):
    tt = 65 + k * 39 + random.uniform(0, 3)
    cli = random.choice(clients)
    dns_lookup(tt, cli, "portal.corp.example")
    c = Conn(cli, "192.0.2.45", 443, 0.019)
    t1 = c.handshake(tt + 0.02)
    c.c(t1 + 0.0002, "PA", client_hello("portal.corp.example"))
    sh = server_hello12_with_cert(DER)
    t2 = t1 + 0.0002 + c.rtt
    for i in range(0, len(sh), 1460):
        c.s(t2 + i * 1e-6, "PA" if i + 1460 >= len(sh) else "A", sh[i:i + 1460])
    c.c(t2 + 0.002, "PA", alert(2, 45))
    c.c(t2 + 0.0022, "RA")

# --- 8. Middlebox-injected RST ------------------------------------------
note(150.0, "10.20.30.18 HTTPS to updates.example.net (198.51.100.30) killed mid-transfer by an injected RST "
            "(TTL 250 vs normal 52, IP ID 0) - suggests firewall/IPS teardown; client reconnects")
c = Conn("10.20.30.18", "198.51.100.30", 443, 0.024)
dns_lookup(150.0, c.cip, "updates.example.net")
t1 = c.handshake(150.02)
c.c(t1 + 0.0002, "PA", client_hello("updates.example.net"))
c.s(t1 + 0.0002 + c.rtt, "PA", server_hello13())
t1 = t1 + 0.004 + 2 * c.rtt
t1 = c.download(t1, appdata(420_000), 25e6)
f = l2(c.sip, c.cip) / IP(src=c.sip, dst=c.cip, ttl=250, id=0, flags="DF") / TCP(sport=443, dport=c.cport, seq=c.sseq, flags="R", window=0)
emit(t1 + 0.0004, f)
https_session(t1 + 2.5, c.cip, "updates.example.net", 300_000, 25e6, 0.024)

# --- 9. PMTUD: working ICMP frag-needed and a black hole -----------------
note(110.0, "PMTUD: 10.20.30.88 upload to 203.0.113.81 over a tunnel - router 10.20.30.1 sends ICMP frag-needed (next-hop MTU 1400); client re-segments and succeeds")
note(200.0, "PMTUD BLACK HOLE: 10.20.30.88 upload to backup.example.com (203.0.113.80): full-size DF segments retransmitted with exponential backoff, "
            "no ICMP returned, small packets work, connection finally reset by client after ~40 s")
NAMES["backup.example.com"] = "203.0.113.80"
c = Conn(PMTU, "203.0.113.81", 443, 0.03)
t1 = c.handshake(110.0)
c.c(t1 + 0.0002, "PA", client_hello("backup.example.com"))
c.s(t1 + c.rtt, "PA", server_hello13()[:1300])
big = rb(1460)
c.c(t1 + c.rtt + 0.01, "A", big, seq=c.cseq)
orig = IP(src=PMTU, dst="203.0.113.81", ttl=63, id=IPID[PMTU], flags="DF", len=1500, proto=6) / Raw(rb(8))
emit(t1 + c.rtt + 0.0103, Ether(src=GW_MAC, dst=macof(PMTU)) /
     IP(src=GW_IP, dst=PMTU, ttl=255, id=ipid(GW_IP)) / ICMP(type=3, code=4, nexthopmtu=1400) / bytes(orig)[:28])
c.mss = 1360
c.upload(t1 + c.rtt + 0.011, rb(300_000), 40e6)
c.close(t1 + 1.5)

dns_lookup(200.0, PMTU, "backup.example.com")
c = Conn(PMTU, "203.0.113.80", 443, 0.034)
t1 = c.handshake(200.02)
c.c(t1 + 0.0002, "PA", client_hello("backup.example.com"))
c.s(t1 + c.rtt, "PA", server_hello13()[:1200])
c.c(t1 + c.rtt + 0.003, "PA", b"\x17\x03\x03\x00\x35" + rb(53))
tt = t1 + c.rtt + 0.01
s0 = c.cseq
for i in range(4):
    c.c(tt + i * 0.0003, "A", rb(1460), seq=s0 + i * 1460)
rto = 0.24
for i in range(8):
    tt += rto
    c.c(tt, "A", rb(1460), seq=s0)
    rto *= 2
c.c(tt + 1.0, "RA", seq=s0)

# --- 10. ARP: IP conflict + ARP sweep ------------------------------------
note(90.0, "ARP: IP address conflict on 10.20.30.77 - two MACs (f8:b4:6a:77:00:01 and b8:27:eb:5a:9c:13) reply to the same who-has; gratuitous ARP from the second")
for k in range(8):
    tt = 90 + k * 25
    emit(tt, Ether(src=GW_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=GW_MAC, psrc=GW_IP, pdst=CONFLICT))
    emit(tt + 0.0004, Ether(src=CONF_MAC_A, dst=GW_MAC) / ARP(op=2, hwsrc=CONF_MAC_A, psrc=CONFLICT, hwdst=GW_MAC, pdst=GW_IP))
    emit(tt + 0.0011, Ether(src=CONF_MAC_B, dst=GW_MAC) / ARP(op=2, hwsrc=CONF_MAC_B, psrc=CONFLICT, hwdst=GW_MAC, pdst=GW_IP))
    if k % 3 == 0:
        emit(tt + 2, Ether(src=CONF_MAC_B, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=CONF_MAC_B, psrc=CONFLICT, pdst=CONFLICT))
note(180.0, "Recon: 10.20.30.66 (02:42:ac:11:00:42) ARP-sweeps the /24 then SYN-scans 203.0.113.50 ports 1-1024 (open: 22, 80, 443)")
for i in range(2, 255):
    emit(180 + i * 0.004, Ether(src=LAN[SCANNER], dst="ff:ff:ff:ff:ff:ff") /
         ARP(op=1, hwsrc=LAN[SCANNER], psrc=SCANNER, pdst=f"10.20.30.{i}"))
    ip = f"10.20.30.{i}"
    if ip in LAN and ip != SCANNER:
        emit(180 + i * 0.004 + 0.0003, Ether(src=LAN[ip], dst=LAN[SCANNER]) /
             ARP(op=2, hwsrc=LAN[ip], psrc=ip, hwdst=LAN[SCANNER], pdst=SCANNER))
ports = list(range(1, 1025))
random.shuffle(ports)
for j, p in enumerate(ports):
    tt = 182 + j * 0.0021
    sport = 40000 + (j % 7)
    emit(tt, l2(SCANNER, "203.0.113.50") / IP(src=SCANNER, dst="203.0.113.50", ttl=random.choice([37, 44, 51, 59]), id=random.randint(1, 65535)) /
         TCP(sport=sport, dport=p, flags="S", seq=0x1A2B3C4D, window=1024, options=[("MSS", 1460)]))
    if p in (22, 80, 443):
        emit(tt + 0.031, l2("203.0.113.50", SCANNER) / IP(src="203.0.113.50", dst=SCANNER, ttl=52) /
             TCP(sport=p, dport=sport, flags="SA", seq=random.getrandbits(32), ack=0x1A2B3C4E, window=64240, options=[("MSS", 1460)]))
        emit(tt + 0.0312, l2(SCANNER, "203.0.113.50") / IP(src=SCANNER, dst="203.0.113.50", ttl=64) /
             TCP(sport=sport, dport=p, flags="R", seq=0x1A2B3C4E))
    elif random.random() < 0.6:
        emit(tt + 0.031, l2("203.0.113.50", SCANNER) / IP(src="203.0.113.50", dst=SCANNER, ttl=52) /
             TCP(sport=p, dport=sport, flags="RA", seq=0, ack=0x1A2B3C4E, window=0))

# --- 11. DHCP: rogue server + NAK ------------------------------------------
def dhcp_pkt(t, src_ip, src_mac, dst_ip, dst_mac, sport, dport, op, chaddr, xid, yiaddr="0.0.0.0", ciaddr="0.0.0.0", giaddr="0.0.0.0", opts=()):
    emit(t, Ether(src=src_mac, dst=dst_mac) / IP(src=src_ip, dst=dst_ip, ttl=64 if src_ip != GW_IP else 255) /
         UDP(sport=sport, dport=dport) /
         BOOTP(op=op, chaddr=bytes.fromhex(chaddr.replace(":", "")) + b"\x00" * 10, xid=xid, yiaddr=yiaddr,
               ciaddr=ciaddr, giaddr=giaddr, flags=0x8000) / DHCP(options=list(opts) + ["end"]))


note(120.0, "DHCP: ROGUE DHCP server 10.20.30.250 (b8:27:eb:de:ad:01) answers faster than the real relayed server (10.20.0.10 via 10.20.30.1) "
            "and hands out 192.168.1.0/24 with gateway/DNS 192.168.1.1; two clients accept the rogue lease")
for k, (mac, cliname) in enumerate([("3c:52:82:aa:01:51", "LT-4471"), ("14:18:77:aa:01:52", "LT-5120"), ("f8:b4:6a:aa:01:53", "PC-RECEPTION")]):
    tt = 120 + k * 41
    xid = random.getrandbits(32)
    dhcp_pkt(tt, "0.0.0.0", mac, "255.255.255.255", "ff:ff:ff:ff:ff:ff", 68, 67, 1, mac, xid,
             opts=[("message-type", "discover"), ("client_id", b"\x01" + bytes.fromhex(mac.replace(":", ""))),
                   ("hostname", cliname.encode()), ("param_req_list", [1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252])])
    rogue_first = k < 2
    t_rogue, t_real = (tt + 0.0021, tt + 0.0094) if rogue_first else (tt + 0.009, tt + 0.0035)
    ry = f"192.168.1.{100 + k}"
    dhcp_pkt(t_rogue, ROGUE_DHCP, LAN[ROGUE_DHCP], "255.255.255.255", "ff:ff:ff:ff:ff:ff", 67, 68, 2, mac, xid, yiaddr=ry,
             opts=[("message-type", "offer"), ("server_id", ROGUE_DHCP), ("lease_time", 43200), ("subnet_mask", "255.255.255.0"),
                   ("router", "192.168.1.1"), ("name_server", "192.168.1.1")])
    gy = f"10.20.30.{151 + k}"
    dhcp_pkt(t_real, GW_IP, GW_MAC, "255.255.255.255", "ff:ff:ff:ff:ff:ff", 67, 68, 2, mac, xid, yiaddr=gy, giaddr=GW_IP,
             opts=[("message-type", "offer"), ("server_id", "10.20.0.10"), ("lease_time", 86400), ("subnet_mask", "255.255.255.0"),
                   ("router", GW_IP), ("name_server", DNS1, DNS2), ("domain", b"corp.example")])
    chosen_ip, chosen_srv = (ry, ROGUE_DHCP) if rogue_first else (gy, "10.20.0.10")
    dhcp_pkt(tt + 0.02, "0.0.0.0", mac, "255.255.255.255", "ff:ff:ff:ff:ff:ff", 68, 67, 1, mac, xid,
             opts=[("message-type", "request"), ("requested_addr", chosen_ip), ("server_id", chosen_srv), ("hostname", cliname.encode())])
    if rogue_first:
        dhcp_pkt(tt + 0.0225, ROGUE_DHCP, LAN[ROGUE_DHCP], "255.255.255.255", "ff:ff:ff:ff:ff:ff", 67, 68, 2, mac, xid, yiaddr=ry,
                 opts=[("message-type", "ack"), ("server_id", ROGUE_DHCP), ("lease_time", 43200), ("subnet_mask", "255.255.255.0"),
                       ("router", "192.168.1.1"), ("name_server", "192.168.1.1")])
        for q in range(6):   # the poor client now tries to reach its gateway
            emit(tt + 0.5 + q, Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=mac, psrc=ry, pdst="192.168.1.1"))
    else:
        dhcp_pkt(tt + 0.026, GW_IP, GW_MAC, "255.255.255.255", "ff:ff:ff:ff:ff:ff", 67, 68, 2, mac, xid, yiaddr=gy, giaddr=GW_IP,
                 opts=[("message-type", "ack"), ("server_id", "10.20.0.10"), ("lease_time", 86400), ("subnet_mask", "255.255.255.0"),
                       ("router", GW_IP), ("name_server", DNS1, DNS2), ("domain", b"corp.example")])
note(230.0, "DHCP: laptop 00:21:cc:5e:0a:11 requests its old lease 192.168.0.23 from another network and receives DHCPNAK")
mac = "00:21:cc:5e:0a:11"
xid = random.getrandbits(32)
dhcp_pkt(230.0, "0.0.0.0", mac, "255.255.255.255", "ff:ff:ff:ff:ff:ff", 68, 67, 1, mac, xid,
         opts=[("message-type", "request"), ("requested_addr", "192.168.0.23"), ("hostname", b"LT-HOME-0231")])
dhcp_pkt(230.004, GW_IP, GW_MAC, "255.255.255.255", "ff:ff:ff:ff:ff:ff", 67, 68, 2, mac, xid, giaddr=GW_IP,
         opts=[("message-type", "nak"), ("server_id", "10.20.0.10"), ("error_message", b"requested address not on subnet")])

# --- 12. ICMP: lossy ping to gateway + traceroute + port unreachable ------
note(5.0, "ICMP: 10.20.30.15 pings the gateway every second; ~7% unanswered and RTT spikes up to ~180 ms (gateway CPU / control-plane policing)")
for k in range(int(DUR) - 10):
    tt = 5 + k + random.uniform(0, 0.01)
    seqn = k + 1
    emit(tt, Ether(src=LAN[PINGER], dst=GW_MAC) / IP(src=PINGER, dst=GW_IP, ttl=128, id=ipid(PINGER)) /
         ICMP(type=8, id=1, seq=seqn) / Raw(b"abcdefghijklmnopqrstuvwabcdefghi"))
    if random.random() < 0.07:
        continue
    d = random.uniform(0.0006, 0.002) if random.random() > 0.12 else random.uniform(0.04, 0.18)
    emit(tt + d, Ether(src=GW_MAC, dst=LAN[PINGER]) / IP(src=GW_IP, dst=PINGER, ttl=255, id=ipid(GW_IP)) /
         ICMP(type=0, id=1, seq=seqn) / Raw(b"abcdefghijklmnopqrstuvwabcdefghi"))
note(95.0, "Traceroute from 10.20.30.15 to 203.0.113.9: hops 10.20.30.1, 100.64.0.1, 198.51.100.1, then three silent hops, destination answers port-unreachable")
hops = [GW_IP, "100.64.0.1", "198.51.100.1", None, None, None, "203.0.113.9"]
dport = 33434
for h, hop in enumerate(hops, start=1):
    for probe in range(3):
        tt = 95 + (h - 1) * 0.35 + probe * 0.1
        emit(tt, Ether(src=LAN[PINGER], dst=GW_MAC) / IP(src=PINGER, dst="203.0.113.9", ttl=h, id=ipid(PINGER)) /
             UDP(sport=44112, dport=dport) / Raw(b"\x00" * 32))
        q = IP(src=PINGER, dst="203.0.113.9", ttl=1, id=IPID[PINGER]) / UDP(sport=44112, dport=dport, len=40)
        dport += 1
        if hop is None:
            continue
        rt = 0.0008 + h * 0.008 + random.uniform(0, 0.004)
        typ, code = (3, 3) if hop == "203.0.113.9" else (11, 0)
        emit(tt + rt, Ether(src=GW_MAC, dst=LAN[PINGER]) / IP(src=hop, dst=PINGER, ttl=255 - h + 1) /
             ICMP(type=typ, code=code) / bytes(q)[:28])
note(10.0, "Syslog: several clients send UDP/514 to 10.20.0.99, which returns ICMP port unreachable (collector service down)")
for k in range(40):
    tt = 10 + k * 7.1 + random.uniform(0, 2)
    cli = random.choice(clients)
    msg = f"<134>Dec 10 08:{14 + int(tt // 60):02d}:{int(tt % 60):02d} {cli} agent[311]: heartbeat ok".encode()
    p = IP(src=cli, dst="10.20.0.99", ttl=64, id=ipid(cli)) / UDP(sport=51514, dport=514) / msg
    emit(tt, Ether(src=LAN[cli], dst=GW_MAC) / p)
    emit(tt + 0.0009, Ether(src=GW_MAC, dst=LAN[cli]) / IP(src="10.20.0.99", dst=cli, ttl=63) / ICMP(type=3, code=3) / bytes(p)[:28 + 8])

# --- 13. VoIP: SIP + RTP --------------------------------------------------
def sip_msg(start, hdrs, body=b""):
    h = start + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + f"Content-Length: {len(body)}\r\n\r\n"
    return h.encode() + body


def sdp(ip, port, codecs, sess):
    pts = " ".join(str(p) for p, _ in codecs)
    lines = ["v=0", f"o=- {sess} {sess} IN IP4 {ip}", "s=-", f"c=IN IP4 {ip}", "t=0 0", f"m=audio {port} RTP/AVP {pts}"]
    lines += [f"a=rtpmap:{p} {n}" for p, n in codecs] + ["a=ptime:20", "a=sendrecv"]
    return ("\r\n".join(lines) + "\r\n").encode()


def rtp_stream(t, src, dst, sport, dport, dur, pt=8, jitter=0.0, loss=0.0, reorder=0.0, burst_loss_at=None):
    ssrc = random.getrandbits(32)
    seq = random.randint(0, 30000)
    ts = random.getrandbits(32)
    n = int(dur / 0.02)
    pkts = []
    for i in range(n):
        at = t + i * 0.02
        if jitter:
            at += abs(random.gauss(0, jitter)) + (random.uniform(0.05, 0.12) if (jitter > 0.005 and random.random() < 0.01) else 0)
        drop = random.random() < loss or (burst_loss_at and burst_loss_at <= i < burst_loss_at + 35)
        hdr = struct.pack("!BBHII", 0x80, (0x80 if i == 0 else 0) | pt, (seq + i) & 0xFFFF, (ts + 160 * i) & 0xFFFFFFFF, ssrc)
        if not drop:
            pkts.append((at, hdr + bytes(random.choice([0xd5, 0x55, 0xd4, 0x54]) for _ in range(160))))
    if reorder:
        for i in range(len(pkts) - 1):
            if random.random() < reorder:
                pkts[i], pkts[i + 1] = (pkts[i + 1][0], pkts[i][1]), (pkts[i][0], pkts[i + 1][1])
    for at, pl in pkts:
        udp(at, src, dst, sport, dport, pl)


def sip_call(t, phone, ext, target, dur, mode, server=PBX):
    callid = f"{random.getrandbits(64):016x}@{phone}"
    ftag, ttag = f"{random.getrandbits(32):x}", f"{random.getrandbits(32):x}"
    branch = f"z9hG4bK{random.getrandbits(40):x}"
    lport, rport = 2222 + 2 * random.randint(0, 500), 16384 + 2 * random.randint(0, 2000)
    codecs = [(111, "opus/48000/2")] if mode == "codec_mismatch" else [(8, "PCMA/8000"), (0, "PCMU/8000"), (101, "telephone-event/8000")]
    base = [("Via", f"SIP/2.0/UDP {phone}:5060;branch={branch};rport"), ("Max-Forwards", "70"),
            ("From", f"<sip:{ext}@pbx.corp.example>;tag={ftag}"), ("To", f"<sip:{target}@pbx.corp.example>"),
            ("Call-ID", callid)]
    inv = sip_msg(f"INVITE sip:{target}@pbx.corp.example SIP/2.0", base + [("CSeq", "1 INVITE"),
                  ("Contact", f"<sip:{ext}@{phone}:5060>"), ("User-Agent", "PolycomVVX-VVX_450-UA/6.4.3"),
                  ("Allow", "INVITE, ACK, BYE, CANCEL, OPTIONS, INFO, NOTIFY, REFER"), ("Content-Type", "application/sdp")],
                  sdp(phone, lport, codecs, random.randint(1000, 9999)))
    if mode == "no_answer":
        for r in [0, 0.5, 1.5, 3.5, 7.5, 15.5, 31.5]:
            udp(t + r, phone, server, 5060, 5060, inv)
        return
    udp(t, phone, server, 5060, 5060, inv)
    to_t = base[3][1] + f";tag={ttag}"
    rb_ = lambda code, extra=(), body=b"": sip_msg(f"SIP/2.0 {code}", [base[0], base[2], ("To", to_t), base[4], ("CSeq", "1 INVITE")] + list(extra), body)
    udp(t + 0.004, server, phone, 5060, 5060, rb_("100 Trying"))
    if mode == "codec_mismatch":
        udp(t + 0.011, server, phone, 5060, 5060, rb_("488 Not Acceptable Here", [("Warning", '304 pbx.corp.example "Media type not available"')]))
        udp(t + 0.013, phone, server, 5060, 5060, sip_msg(f"ACK sip:{target}@pbx.corp.example SIP/2.0",
            [base[0], base[1], base[2], ("To", to_t), base[4], ("CSeq", "1 ACK")]))
        return
    udp(t + 0.05, server, phone, 5060, 5060, rb_("180 Ringing", [("Contact", f"<sip:{target}@{server}:5060>")]))
    media_ip = "172.16.99.10" if mode == "one_way" else MGW
    ans = sdp(media_ip, rport, [(8, "PCMA/8000"), (101, "telephone-event/8000")], random.randint(1000, 9999))
    ta = t + random.uniform(2.5, 4.5)
    udp(ta, server, phone, 5060, 5060, rb_("200 OK", [("Contact", f"<sip:{target}@{server}:5060>"), ("Content-Type", "application/sdp")], ans))
    udp(ta + 0.002, phone, server, 5060, 5060, sip_msg(f"ACK sip:{target}@{server}:5060 SIP/2.0",
        [base[0], base[1], base[2], ("To", to_t), base[4], ("CSeq", "1 ACK")]))
    if mode == "bad_quality":
        rtp_stream(ta + 0.01, phone, MGW, lport, rport, dur)
        rtp_stream(ta + 0.03, MGW, phone, rport, lport, dur, jitter=0.018, loss=0.025, reorder=0.01, burst_loss_at=700)
    elif mode == "one_way":
        rtp_stream(ta + 0.01, phone, media_ip, lport, rport, dur)
    else:
        rtp_stream(ta + 0.01, phone, MGW, lport, rport, dur)
        rtp_stream(ta + 0.03, MGW, phone, rport, lport, dur, jitter=0.0008)
    tb = ta + dur + 0.2
    udp(tb, phone, server, 5060, 5060, sip_msg(f"BYE sip:{target}@{server}:5060 SIP/2.0",
        [(base[0][0], base[0][1].replace(branch, branch + "b")), base[1], base[2], ("To", to_t), base[4], ("CSeq", "2 BYE")]))
    udp(tb + 0.006, server, phone, 5060, 5060, sip_msg("SIP/2.0 200 OK",
        [(base[0][0], base[0][1].replace(branch, branch + "b")), base[2], ("To", to_t), base[4], ("CSeq", "2 BYE")]))


note(20.0, "VoIP: call 10.20.30.120 -> ext 4100 via PBX 10.20.0.5, G.711 A-law; inbound RTP from media gateway 10.20.0.6 has high jitter, ~2.5% random loss, a 0.7 s burst loss and reordering (outbound is clean)")
sip_call(20.0, PHONE1, "2120", "4100", 75, "bad_quality")
note(25.0, "VoIP: call from 10.20.30.121 offers only Opus -> PBX replies 488 Not Acceptable Here (codec mismatch)")
sip_call(25.0, PHONE2, "2121", "4200", 0, "codec_mismatch")
sip_call(160.0, PHONE2, "2121", "4200", 0, "codec_mismatch")
note(130.0, "VoIP ONE-WAY AUDIO: 200 OK SDP from PBX advertises private media address 172.16.99.10 (NAT/SDP mismatch); phone 10.20.30.122 sends RTP but never receives any")
sip_call(130.0, PHONE3, "2122", "4300", 40, "one_way")
note(200.0, "VoIP: INVITE from 10.20.30.123 to backup PBX 10.20.0.7 retransmitted per Timer A (0.5,1,2,4,8,16 s) with no response")
sip_call(200.0, PHONE4, "2123", "4400", 0, "no_answer", server=PBX2)
sip_call(240.0, PHONE1, "2120", "4500", 35, "good")

# --- 14. VPN failures -----------------------------------------------------
note(45.0, "VPN: IKEv2 IKE_SA_INIT from 10.20.30.90 to vpn.corp.example (203.0.113.5) proposes AES-CBC-128/SHA1/MODP-1024; gateway answers NO_PROPOSAL_CHOSEN (x3 retries)")


def ike_init(spi_i):
    tr = [(1, 12, 128), (2, 2, None), (3, 2, None), (4, 2, None)]
    tb = b""
    for i, (ty, tid, kl) in enumerate(tr):
        attr = struct.pack("!HH", 0x800E, kl) if kl else b""
        tb += struct.pack("!BBHBBH", 0 if i == len(tr) - 1 else 3, 0, 8 + len(attr), ty, 0, tid) + attr
    prop = struct.pack("!BBHBBBB", 0, 0, 8 + len(tb), 1, 1, 0, len(tr)) + tb
    sa = struct.pack("!BBH", 34, 0, 4 + len(prop)) + prop
    ke_data = struct.pack("!HH", 2, 0) + rb(128)
    ke = struct.pack("!BBH", 40, 0, 4 + len(ke_data)) + ke_data
    nonce = rb(32)
    nn = struct.pack("!BBH", 0, 0, 4 + len(nonce)) + nonce
    body = sa + ke + nn
    return spi_i + b"\x00" * 8 + struct.pack("!BBBBII", 33, 0x20, 34, 0x08, 0, 28 + len(body)) + body


def ike_nopc(spi_i):
    n = struct.pack("!BBHBBH", 0, 0, 8, 0, 0, 14)
    return spi_i + b"\x00" * 8 + struct.pack("!BBBBII", 41, 0x20, 34, 0x20, 0, 28 + len(n)) + n


for k in range(3):
    tt = 45 + k * 4
    dns_lookup(tt, VPNCLI, "vpn.corp.example")
    spi = rb(8)
    udp(tt + 0.02, VPNCLI, "203.0.113.5", 500, 500, ike_init(spi))
    udp(tt + 0.02 + 0.027, "203.0.113.5", VPNCLI, 500, 500, ike_nopc(spi))
note(210.0, "VPN: WireGuard handshake initiations from 10.20.30.90 to wg.corp.example (203.0.113.6):51820 every 5 s, never answered (UDP blocked or wrong peer key)")
for k in range(16):
    tt = 210 + k * 5.0 + random.uniform(0, 0.3)
    pl = b"\x01\x00\x00\x00" + struct.pack("<I", random.getrandbits(32)) + rb(32) + rb(48) + rb(28) + rb(16) + b"\x00" * 16
    udp(tt, VPNCLI, "203.0.113.6", 41722, 51820, pl)

# --- 15. IPv6 rogue RA ----------------------------------------------------
note(3.0, "IPv6: rogue Router Advertisement from fe80::42:acff:fe11:2 (02:42:ac:11:00:02, container host) with prefix 2001:db8:bad::/64 and High preference, alongside the legitimate RA for 2001:db8:1::/64")
ROGUE_RA_MAC = "02:42:ac:11:00:02"
for k in range(10):
    tt = 3 + k * 30 + random.uniform(0, 2)
    emit(tt, Ether(src=GW_MAC, dst="33:33:00:00:00:01") / IPv6(src="fe80::21b:54ff:feaa:101", dst="ff02::1", hlim=255) /
         ICMPv6ND_RA(routerlifetime=1800, prf=1) / ICMPv6NDOptSrcLLAddr(lladdr=GW_MAC) / ICMPv6NDOptMTU(mtu=1500) /
         ICMPv6NDOptPrefixInfo(prefix="2001:db8:1::", prefixlen=64, validlifetime=2592000, preferredlifetime=604800))
    emit(tt + 9.3, Ether(src=ROGUE_RA_MAC, dst="33:33:00:00:00:01") / IPv6(src="fe80::42:acff:fe11:2", dst="ff02::1", hlim=255) /
         ICMPv6ND_RA(routerlifetime=9000, prf=1) / ICMPv6NDOptSrcLLAddr(lladdr=ROGUE_RA_MAC) /
         ICMPv6NDOptPrefixInfo(prefix="2001:db8:bad::", prefixlen=64, validlifetime=86400, preferredlifetime=14400))

# --- 16. Benign oddities (should NOT be flagged as real faults) ----------
note(0.0, "Benign/red herring: all TCP sent by 10.20.30.33 has bad checksums (NIC checksum offload on the capture host), traffic itself is healthy")
https_session(33.0, OFFLOAD, "cdn.example.com", 700_000, 60e6, 0.012, conn_hook=lambda c: setattr(c, "bad_csum", True))
note(0.0, "Benign/red herring: every frame of 10.20.30.34 <-> www.example.com appears twice ~4 us apart (SPAN duplicate), not real retransmissions")
https_session(75.0, DUPSPAN, "www.example.com", 400_000, 40e6, 0.011, conn_hook=lambda c: setattr(c, "dup", True))

# --- 17. Background chatter ---------------------------------------------
for k in range(int(DUR / 4)):
    tt = k * 4 + random.uniform(0, 4)
    cli = random.choice(clients)
    ssdp = (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n"
            b"ST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n")
    emit(tt, Ether(src=LAN[cli], dst="01:00:5e:7f:ff:fa") / IP(src=cli, dst="239.255.255.250", ttl=1) / UDP(sport=50000 + k, dport=1900) / ssdp)
    cli = random.choice(clients)
    emit(tt + 1.3, Ether(src=LAN[cli], dst="01:00:5e:00:00:fb") / IP(src=cli, dst="224.0.0.251", ttl=255) / UDP(sport=5353, dport=5353) /
         DNS(qd=DNSQR(qname="_googlecast._tcp.local", qtype="PTR")))
    cli = random.choice(clients)
    nb = rb(2) + b"\x01\x10\x00\x01\x00\x00\x00\x00\x00\x00\x20" + b"FHEPFCELEHFCEPFFFACACACACACACABN" + b"\x00\x00\x20\x00\x01"
    emit(tt + 2.1, Ether(src=LAN[cli], dst="ff:ff:ff:ff:ff:ff") / IP(src=cli, dst="10.20.30.255", ttl=128) / UDP(sport=137, dport=137) / nb)
for k in range(30):
    tt = k * 10 + random.uniform(0, 9)
    cli = random.choice(clients)
    sp = random.randint(49152, 65535)
    udp(tt, cli, "10.20.0.123", sp, 123, NTP(version=4, mode=3))
    udp(tt + 0.0011, "10.20.0.123", cli, 123, sp, NTP(version=4, mode=4, stratum=2))
    emit(tt + 3, Ether(src=GW_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=GW_MAC, psrc=GW_IP, pdst=random.choice(clients)))

# --- 18. Fill with healthy downloads -------------------------------------
note(0.0, "Healthy background: HTTPS to cdn.example.com / www.example.com / updates.example.net and HTTP package downloads from repo.example.org by 10.20.30.10-40")
est_overhead = 1.075
while True:
    remaining = TARGET - SIZE[0] - 2000
    if remaining < 60_000:
        break
    nbytes = int(min(random.randint(200_000, 1_600_000), remaining / est_overhead))
    if nbytes < 40_000:
        break
    tt = random.uniform(1, DUR - 30)
    cli = random.choice(clients)
    if random.random() < 0.75:
        https_session(tt, cli, random.choice(["cdn.example.com", "www.example.com", "updates.example.net"]),
                      nbytes, random.uniform(30e6, 90e6), random.uniform(0.008, 0.03), loss=0.0004)
    else:
        http_get(tt, cli, "repo.example.org", f"/pool/main/pkg_{random.randint(100, 999)}.deb", 200, bg_payload(nbytes),
                 random.uniform(0.01, 0.025), rate=random.uniform(40e6, 90e6))


# ---------------------------------------------------------------- pcapng writer
def opt(code, val):
    return struct.pack("<HH", code, len(val)) + val + b"\x00" * ((4 - len(val) % 4) % 4)


def block(btype, body):
    ln = 12 + len(body)
    return struct.pack("<II", btype, ln) + body + struct.pack("<I", ln)


OUT.sort(key=lambda x: x[0])
with open(OUTFILE, "wb") as f:
    shb = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + opt(1, b"Synthetic troubleshooting test capture (generated, not real traffic)") + \
        opt(2, b"SPAN port Gi1/0/48") + opt(3, b"Linux") + opt(4, b"PcapTriage synthetic generator") + opt(0, b"")
    f.write(block(0x0A0D0D0A, shb))
    idb = struct.pack("<HHI", 1, 0, 262144) + opt(2, b"eth0") + opt(3, b"SPAN of VLAN 30 (10.20.30.0/24)") + opt(9, b"\x06") + opt(0, b"")
    f.write(block(1, idb))
    for t, b in OUT:
        us = int(round((BASE + t) * 1_000_000))
        body = struct.pack("<IIIII", 0, us >> 32, us & 0xFFFFFFFF, len(b), len(b)) + b + b"\x00" * ((4 - len(b) % 4) % 4)
        f.write(block(6, body))

with open(os.path.splitext(OUTFILE)[0] + "_answer_key.txt", "w") as f:
    for t, txt in sorted(KEY):
        stamp = f"t~{t:5.0f}s" if t else "whole file"
        f.write(f"{stamp:>10}  {txt}\n")
print(len(OUT), "frames", os.path.getsize(OUTFILE), "bytes")
