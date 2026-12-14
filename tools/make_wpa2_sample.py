#!/usr/bin/env python3
"""Synthetic WPA2-Personal monitor-mode capture for testing local decryption in PcapTriage.

Everything here is generated: no real network, device or person is involved. The passphrase is published on
purpose so the sample can be decrypted: pcaptriage-demo (SSID ExampleWPA2).

Scenario (40 s, one AP on channel 36, two clients each downloading over TCP from 198.51.100.10):
  client A (02:3c:a4:00:01:0a): 802.11 retry bursts between 12 and 20 s; some frames hit the retry limit and are
             dropped on the air, so the server retransmits them: TCP retransmissions line up with Wi-Fi retries.
  client B (02:3c:a4:00:01:0b): clean radio link, but segments are lost upstream of the AP between 24 and 34 s:
             TCP retransmissions while Wi-Fi is clean.
Both clients join with a full 4-way handshake (group key in message 3); the AP sends encrypted broadcast ARP.

Usage: python3 tools/make_wpa2_sample.py out.pcapng      (needs: pip install cryptography)
"""
import hashlib, hmac, os, random, struct, sys
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

random.seed(42)
OUT = sys.argv[1] if len(sys.argv) > 1 else "wifi-wpa2-sample.pcapng"
SSID, PASS = b"ExampleWPA2", b"pcaptriage-demo"
BSSID, GW_MAC, CH, FREQ = "02:aa:20:00:00:01", "02:00:5e:10:00:01", 36, 5180
SERVER, GW_IP = "198.51.100.10", "10.40.0.1"
DUR, BASE_US = 40.0, 1765000000 * 1000000
FRAMES, KEY = [], []


def m2b(m):
    return bytes(int(x, 16) for x in m.split(":"))


def ip2b(ip):
    return bytes(int(x) for x in ip.split("."))


def radiotap(sig, mcs=None, rate=None):
    present = (1 << 1) | (1 << 3) | (1 << 5) | ((1 << 19) if mcs is not None else (1 << 2))
    b = bytearray(8) + bytes([0x00])
    if mcs is None:
        b += bytes([int(rate * 2)])
    else:
        b += b"\x00"
    b += struct.pack("<HH", FREQ, 0x0140) + struct.pack("<b", int(round(sig)))
    if mcs is not None:
        b += bytes([0x07, 0x00, mcs])
    struct.pack_into("<BBHI", b, 0, 0, 0, len(b), present)
    return bytes(b)


def emit(t, sig, frame, mcs=None, rate=6):
    FRAMES.append((t, radiotap(sig, mcs, rate) + frame))


def hdr(sub, ftype, a1, a2, a3, fc1, sn, qos=None):
    fc0 = (sub << 4) | (ftype << 2)
    h = struct.pack("<BBH", fc0, fc1, 44) + m2b(a1) + m2b(a2) + m2b(a3) + struct.pack("<H", (sn & 0xFFF) << 4)
    if qos is not None:
        h += struct.pack("<H", qos)
    return h


def ie(i, b):
    return bytes([i, len(b)]) + b


RSN = ie(48, struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x02" + struct.pack("<H", 0x000c))
HTCAP = ie(45, struct.pack("<HB", 0x016e, 0x17) + b"\xff\xff" + b"\x00" * 14 + b"\x00" * 7)


# ---------------------------------------------------------------- keys
PMK = hashlib.pbkdf2_hmac("sha1", PASS, SSID, 4096, 32)


def prf(key, label, data, n):
    out = b""
    i = 0
    while len(out) < n:
        out += hmac.new(key, label + b"\x00" + data + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:n]


GTK = bytes(random.getrandbits(8) for _ in range(16))
gtk_pn = [0]


def eapol_key(ki, replay, nonce, kd=b"", mic=b"\x00" * 16):
    body = struct.pack(">BHHQ", 2, ki, 16, replay) + nonce + b"\x00" * 16 + b"\x00" * 8 + b"\x00" * 8 + mic + struct.pack(">H", len(kd)) + kd
    return struct.pack(">BBH", 2, 3, len(body)) + body


def with_mic(kck, ki, replay, nonce, kd=b""):
    raw = eapol_key(ki, replay, nonce, kd)
    mic = hmac.new(kck, raw, hashlib.sha1).digest()[:16]
    return eapol_key(ki, replay, nonce, kd, mic)


LLC_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"
LLC_IP = b"\xaa\xaa\x03\x00\x00\x00\x08\x00"
LLC_ARP = b"\xaa\xaa\x03\x00\x00\x00\x08\x06"


def csum(b):
    if len(b) % 2:
        b += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ipv4_tcp(src, dst, sport, dport, seq, ack, flags, payload, ipid):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 65535, 0, 0) + payload
    ph = ip2b(src) + ip2b(dst) + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", csum(ph + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), ipid & 0xFFFF, 0x4000, 64, 6, 0, ip2b(src), ip2b(dst))
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    return ip + tcp


class Sta:
    def __init__(self, name, mac, ip, sig):
        self.name, self.mac, self.ip, self.sig = name, mac, ip, sig
        self.sn_up, self.sn_dn, self.pn_up, self.pn_dn = random.randint(0, 4000), random.randint(0, 4000), 0, 0
        self.tk = None


def ccmp(tk, h, pn, plain, keyid=0):
    qos = (h[0] >> 4) & 8
    prio = h[24] & 15 if qos else 0
    a2 = h[10:16]
    nonce = bytes([prio]) + a2 + pn.to_bytes(6, "big")
    fc0 = h[0] & 0x8F
    fc1 = (h[1] & ~0x38 & (0x7F if qos else 0xFF)) | 0x40
    aad = bytes([fc0, fc1]) + h[4:22] + bytes([h[22] & 0x0F, 0]) + (bytes([h[24] & 0x0F, 0]) if qos else b"")
    ct = AESCCM(tk, tag_length=8).encrypt(nonce, plain, aad)
    p = pn.to_bytes(6, "little")
    return h + bytes([p[0], p[1], 0, 0x20 | (keyid << 6), p[2], p[3], p[4], p[5]]) + ct


# ---------------------------------------------------------------- traffic
def beacons():
    t, sn = 0.0, 0
    while t < DUR:
        body = struct.pack("<QHH", int(t * 1e6), 100, 0x0411) + ie(0, SSID) + ie(1, b"\x8c\x12\x98\x24\xb0\x48\x60\x6c") + ie(3, bytes([CH])) + RSN + HTCAP
        emit(t, -48 + random.gauss(0, 1), hdr(8, 0, "ff:ff:ff:ff:ff:ff", BSSID, BSSID, 0, sn) + body)
        sn += 1
        t += 0.1024


def join(s, t):
    up, dn = s.sig, -47
    mg = lambda sub, fr, to, body, tt, sig: emit(tt, sig, hdr(sub, 0, to, fr, BSSID, 0, random.randint(0, 4095)) + body)
    mg(11, s.mac, BSSID, struct.pack("<HHH", 0, 1, 0), t, up)
    mg(11, BSSID, s.mac, struct.pack("<HHH", 0, 2, 0), t + 0.002, dn)
    mg(0, s.mac, BSSID, struct.pack("<HH", 0x0411, 10) + ie(0, SSID) + ie(1, b"\x8c\x12\x98\x24\xb0\x48\x60\x6c") + RSN + HTCAP, t + 0.004, up)
    mg(1, BSSID, s.mac, struct.pack("<HHH", 0x0411, 0, 0xc001) + ie(1, b"\x8c\x12\x98\x24\xb0\x48\x60\x6c") + HTCAP, t + 0.006, dn)
    an, sn_ = bytes(random.getrandbits(8) for _ in range(32)), bytes(random.getrandbits(8) for _ in range(32))
    A, S = m2b(BSSID), m2b(s.mac)
    ptk = prf(PMK, b"Pairwise key expansion", min(A, S) + max(A, S) + min(an, sn_) + max(an, sn_), 48)
    kck, kek, s.tk = ptk[:16], ptk[16:32], ptk[32:48]
    kd3 = RSN + ie(0xDD, b"\x00\x0f\xac\x01" + bytes([1, 0]) + GTK)
    kd3 += b"\xdd" + b"\x00" * ((8 - (len(kd3) + 1) % 8) % 8)
    msgs = [(BSSID, s.mac, 2, eapol_key(0x008A, 1, an), dn), (s.mac, BSSID, 1, with_mic(kck, 0x010A, 1, sn_, RSN), up),
            (BSSID, s.mac, 2, with_mic(kck, 0x13CA, 2, an, aes_key_wrap(kek, kd3)), dn), (s.mac, BSSID, 1, with_mic(kck, 0x030A, 2, b"\x00" * 32), up)]
    tt = t + 0.010
    for fr, to, fc1, e, sig in msgs:
        if fc1 == 1:
            h = hdr(8, 2, BSSID, s.mac, BSSID, 0x01, s.sn_up, 0x0007); s.sn_up += 1
        else:
            h = hdr(8, 2, s.mac, BSSID, BSSID, 0x02, s.sn_dn, 0x0007); s.sn_dn += 1
        emit(tt, sig, h + LLC_EAPOL + e, rate=6)
        tt += 0.004
    return tt


def send(s, t, down, ipb, bad_air):
    """One MSDU over the air with an attempt chain. bad_air: chance that an attempt fails. Returns delivered, end time."""
    if down:
        sn = s.sn_dn; s.sn_dn += 1
    else:
        sn = s.sn_up; s.sn_up += 1
    mcs = 15 if bad_air < 0.2 else 13
    for k in range(5):                      # first try plus up to 4 retries, then the frame is dropped
        fc1 = (0x02 if down else 0x01) | 0x40 | (0x08 if k else 0)
        h = hdr(8, 2, s.mac if down else BSSID, BSSID if down else s.mac, SERVER_MAC if down else GW_MAC, fc1, sn, 0x0000)
        if down:
            s.pn_dn += 1; pn = s.pn_dn
        else:
            s.pn_up += 1; pn = s.pn_up
        frame = ccmp(s.tk, h, pn, (LLC_IP + ipb))
        emit(t, (-47 if down else s.sig) + random.gauss(0, 1.5), frame, mcs=max(8, mcs - min(k, 3)))
        t += 0.0006
        if random.random() >= bad_air:
            return True, t
    return False, t


SERVER_MAC = GW_MAC


def flow(s, t0, t1, air_bad, up_loss, note_txt):
    KEY.append((t0, note_txt))
    seq, ack_c, ipid, sport, mss = 1000, 1, 1, random.randint(40000, 60000), 600
    rcv_next, got = 1000, set()

    def deliver(sq):
        nonlocal rcv_next
        got.add(sq)
        while rcv_next in got:
            got.discard(rcv_next); rcv_next += mss
    t, pending = t0, []                     # pending server retransmissions (due time, seq)
    nseg = 0
    while t < t1:
        due = [p for p in pending if p[0] <= t]
        for p in due:
            pending.remove(p)
            ipb = ipv4_tcp(SERVER, s.ip, 443, sport, p[1], ack_c, 0x18, bytes(mss), ipid); ipid += 1
            ok, t = send(s, t, True, ipb, air_bad(t))
            if ok:
                deliver(p[1])
            else:
                pending.append((t + 0.25, p[1]))
        ipb = ipv4_tcp(SERVER, s.ip, 443, sport, seq, ack_c, 0x18, bytes(mss), ipid); ipid += 1
        lost_up = random.random() < up_loss(t)
        if lost_up:
            pending.append((t + 0.22, seq))     # never reached the AP: the server resends after its timeout
        else:
            ok, t = send(s, t, True, ipb, air_bad(t))
            if ok:
                deliver(seq)
            else:
                pending.append((t + 0.25, seq))
        seq += mss; nseg += 1
        if nseg % 2 == 0 or got:
            a = ipv4_tcp(s.ip, SERVER, sport, 443, ack_c, rcv_next, 0x10, b"", ipid); ipid += 1
            _, t = send(s, t, False, a, 0.03)
        t += random.expovariate(1 / 0.012)


def arp_broadcasts():
    t = 5.0
    while t < DUR:
        arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + m2b(GW_MAC) + ip2b(GW_IP) + b"\x00" * 6 + ip2b("10.40.0.%d" % random.randint(30, 200))
        gtk_pn[0] += 1
        h = hdr(8, 2, "ff:ff:ff:ff:ff:ff", BSSID, GW_MAC, 0x42, random.randint(0, 4095), 0x0000)
        emit(t, -47, ccmp(GTK, h, gtk_pn[0], LLC_ARP + arp, keyid=1), mcs=0)
        t += 2.5


beacons()
A = Sta("A", "02:3c:a4:00:01:0a", "10.40.0.21", -58)
B = Sta("B", "02:3c:a4:00:01:0b", "10.40.0.22", -55)
ta = join(A, 1.0)
tb = join(B, 1.5)
arp_broadcasts()
flow(A, ta + 0.05, DUR - 1, lambda t: 0.55 if 12 <= t < 20 else 0.04, lambda t: 0.0,
     "Client A (02:3c:a4:00:01:0a): 802.11 retry bursts 12-20 s; frames hitting the retry limit are dropped, so TCP retransmissions line up with Wi-Fi retries")
flow(B, tb + 0.05, DUR - 1, lambda t: 0.04, lambda t: 0.06 if 24 <= t < 34 else 0.0,
     "Client B (02:3c:a4:00:01:0b): clean radio, 6% of segments lost upstream of the AP 24-34 s: TCP retransmissions while Wi-Fi is clean")
KEY.append((0, "Passphrase pcaptriage-demo, SSID ExampleWPA2 (published on purpose: synthetic sample)"))


def opt(code, val):
    return struct.pack("<HH", code, len(val)) + val + b"\x00" * ((4 - len(val) % 4) % 4)


def block(btype, body):
    return struct.pack("<II", btype, 12 + len(body)) + body + struct.pack("<I", 12 + len(body))


FRAMES.sort(key=lambda x: x[0])
with open(OUT, "wb") as f:
    f.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + opt(1, b"Synthetic WPA2-Personal capture (generated, not real traffic). Passphrase: pcaptriage-demo") + opt(4, b"PcapTriage synthetic generator") + opt(0, b"")))
    f.write(block(1, struct.pack("<HHI", 127, 0, 262144) + opt(2, b"wlan0") + opt(3, b"monitor ch36 5180 MHz") + opt(9, b"\x06") + opt(0, b"")))
    for t, b in FRAMES:
        us = BASE_US + int(t * 1e6)
        f.write(block(6, struct.pack("<IIIII", 0, us >> 32, us & 0xFFFFFFFF, len(b), len(b)) + b + b"\x00" * ((4 - len(b) % 4) % 4)))
with open(os.path.splitext(OUT)[0] + "_answer_key.txt", "w") as f:
    for t, s in sorted(KEY):
        f.write(f"{('t~%5.1fs' % t) if t else 'whole file':>10}  {s}\n")
print(len(FRAMES), "frames", os.path.getsize(OUT), "bytes")
