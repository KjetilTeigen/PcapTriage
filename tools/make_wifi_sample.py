#!/usr/bin/env python3
"""Synthetic multi-channel 802.11 roaming capture (radiotap, pcapng, 4 interfaces).

A fictional office corridor with five APs and generic names. A capture rig
moves along the corridor together with clients A, B and C. All MAC addresses
are locally administered, SSIDs and AP names are invented. No real traffic.
"""
import math, os, random, struct, sys

random.seed(424242)
rb = random.randbytes
ARGS = [a for a in sys.argv[1:] if not a.startswith("--")]
OUT = ARGS[0] if ARGS else "wifi_roaming_synthetic.pcapng"
DROP_CH = int(sys.argv[sys.argv.index("--drop-ch") + 1]) if "--drop-ch" in sys.argv else None   # leave one channel out of the capture
HOP = "--hop" in sys.argv                                                                         # one adapter hopping 250 ms per channel
BASE_US = 1765357200 * 1_000_000 + 123456  # arbitrary epoch
DUR = 92.0
FRAMES = []          # (t, iface, bytes)
KEY = []

IFACES = [("wlan1", 36, 5180), ("wlan2", 44, 5220), ("wlan3", 52, 5260), ("wlan4", 6, 2437)]
CH2IF = {36: 0, 44: 1, 52: 2, 6: 3}
FREQ = {36: 5180, 44: 5220, 52: 5260, 6: 2437}


def note(t, s):
    KEY.append((t, s))


# --------------------------------------------------------------- radiotap
def radiotap(ch, sig, t, rate=None, ht=None, vht=None, he=None, eht=None, fcs=False):
    present = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 5) | (1 << 6)
    if rate is not None:
        present |= 1 << 2
    if ht is not None:
        present |= 1 << 19
    if vht is not None:
        present |= 1 << 21
    if he is not None:
        present |= 1 << 23
    if eht is not None:
        present |= 1 << 28
    b = bytearray(8)
    b += struct.pack("<Q", int(t * 1e6) & 0xFFFFFFFFFFFFFFFF)          # TSFT @8
    b += bytes([0x00])                                                  # flags @16
    if rate is not None:
        b += bytes([int(rate * 2)])
    while len(b) % 2:
        b += b"\x00"
    cflags = 0x0140 if ch > 14 else 0x00C0
    b += struct.pack("<HH", FREQ[ch], cflags)
    b += struct.pack("<bb", int(round(sig)), -95)
    if ht is not None:
        mcs, = ht
        b += bytes([0x07, 0x00, mcs])
    if vht is not None:
        while len(b) % 2:
            b += b"\x00"
        mcs, nss = vht
        b += struct.pack("<HBB", 0x0044, 0x00, 0) + bytes([(mcs << 4) | nss, 0, 0, 0]) + b"\x00\x00" + struct.pack("<H", 0)
    if he is not None:
        while len(b) % 2:
            b += b"\x00"
        mcs, nss = he
        b += struct.pack("<HHHHHH", 0x4020 | 0x0000, 0x0002, (mcs & 15) << 8, 0, 0x0000, nss & 15)
    if eht is not None:
        mcs, nss, bw = eht
        while len(b) % 4:
            b += b"\x00"
        bwc = {20: 0, 40: 1, 80: 2, 160: 3, 320: 4}[bw]
        b += struct.pack("<HH", 33, 12) + struct.pack("<III", (1 << 1) | (bwc << 15), 0, 0)
        ui = (1 << 1) | (1 << 4) | ((mcs & 15) << 20) | ((nss & 15) << 24)
        b += struct.pack("<HH", 34, 44) + struct.pack("<I", 0) + b"\x00" * 36 + struct.pack("<I", ui)
    struct.pack_into("<BBHI", b, 0, 0, 0, len(b), present)
    return bytes(b)


# --------------------------------------------------------------- 802.11
SEQ = {}


def seq(mac, again=False):
    start = random.randint(0, 4000)        # always drawn, so the random stream does not depend on the key
    if again and mac in SEQ:
        return SEQ[mac]                    # a retry reuses the sequence number of the frame it repeats
    SEQ[mac] = (SEQ.get(mac, start) + 1) & 0xFFF
    return SEQ[mac]


def m2b(m):
    return bytes.fromhex(m.replace(":", ""))


def hdr(ftype, sub, a1, a2, a3, flags=0, sn=None, qos=False, dur=0):
    fc0 = (sub << 4) | (ftype << 2)
    h = struct.pack("<BBH", fc0, flags, dur) + m2b(a1) + m2b(a2) + m2b(a3)
    # data frames count per transmitter and receiver (as QoS data does per TID), null frames separately
    key = a2 if ftype != 2 else a2 + a1 + ("n" if sub in (4, 12) else "")
    h += struct.pack("<H", ((sn if sn is not None else seq(key)) << 4))
    if qos:
        h += struct.pack("<H", 0x0000)
    return h


def ie(i, data):
    return bytes([i, len(data)]) + data


def rsn(akms, pmkids=(), mfp=False):
    b = struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x04"
    b += struct.pack("<H", len(akms)) + b"".join(b"\x00\x0f\xac" + bytes([a]) for a in akms)
    b += struct.pack("<H", 0x0080 if mfp else 0x0000)
    if pmkids:
        b += struct.pack("<H", len(pmkids)) + b"".join(pmkids)
    return ie(48, b)


RATES5 = ie(1, bytes([0x8C, 0x12, 0x98, 0x24, 0xB0, 0x48, 0x60, 0x6C]))
RATES24 = ie(1, bytes([0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24])) + ie(50, bytes([0x30, 0x48, 0x60, 0x6C]))
EXTCAP_BTM = ie(127, bytes([0x04, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x40]))
EXTCAP_NONE = ie(127, bytes([0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40]))
RM_CAPS = ie(70, bytes([0x73, 0x00, 0x00, 0x00, 0x00]))
MDIE = ie(54, b"\xa1\xb2\x01")


def ht_caps(nss):
    mcs = bytes([0xFF] * nss + [0] * (10 - nss)) + b"\x00" * 6
    return ie(45, struct.pack("<HB", 0x01EF, 0x17) + mcs + b"\x00" * 7)


def vht_caps(nss):
    m = 0xFFFF
    for s in range(nss):
        m &= ~(3 << (2 * s))
        m |= 2 << (2 * s)
    return ie(191, struct.pack("<IHHHH", 0x0F8259B2, m, 0, m, 0))


def he_caps(nss):
    m = 0xFFFF
    for s in range(nss):
        m &= ~(3 << (2 * s))
        m |= 2 << (2 * s)
    return ie(255, bytes([35]) + b"\x01\x08\x00\x1a\x40\x00" + b"\x46\x20\x02\xc0\x0f\x03\x95\x18\x00\xcc\x00" + struct.pack("<HH", m, m))


def ht_op(ch):
    return ie(61, bytes([ch, 0x00]) + b"\x00" * 20)


def qbss(sta, cu):
    return ie(11, struct.pack("<HBH", sta, int(cu * 255 / 100), 12000))


def aironet(name):
    nm = name.encode()[:15].ljust(16, b"\x00")
    return ie(133, b"\x00" * 10 + nm + b"\x05\x00\x00\x00")


# --------------------------------------------------------------- topology
class AP:
    def __init__(self, name, pos, ch, base):
        self.name, self.pos, self.ch = name, pos, ch
        self.bssid = {"ExampleCorp": base + "0", "ExampleIoT": base + "1"}
        self.cu = 0.0


APS = [AP("AP-1A", 10, 36, "02:aa:10:00:1a:2"), AP("AP-1B", 40, 44, "02:aa:10:00:1b:2"), AP("AP-1C", 70, 52, "02:aa:10:00:1c:2"),
       AP("AP-1D", 97, 36, "02:aa:10:00:1d:2"), AP("AP-2A", 50, 6, "02:aa:10:00:2a:2")]
APN = {a.name: a for a in APS}
SECURITY = {"ExampleCorp": dict(akms=[1], ft=False), "ExampleIoT": dict(akms=[2, 4], ft=True)}


def rig_pos(t):
    # corridor walk 0..100 m; pause between 52 and 64 s at 55 m (AP-1B and AP-1C almost equal)
    if t < 48:
        return 1 + t * (54 / 48)
    if t < 52.6:
        return 55 + (t - 48) * (9 / 4.6)
    if t < 56:
        return 64 - (t - 52.6) * (9 / 3.4)
    if t < 64:
        return 55
    return 55 + (t - 64) * (45 / 28)


def level(ap, pos):
    d = abs(ap.pos - pos) + 2
    walls = 6 if ap.ch == 6 else 0
    return -36 - 23 * math.log10(d) - walls


def ap_level_at_rig(ap, t):
    return level(ap, rig_pos(t)) + random.gauss(0, 1.2)


def cu_of(ap, t):
    if ap.ch == 52:
        return 74 + 8 * math.sin(t / 7)
    return 24 + 8 * math.sin(t / 11 + ap.pos)


def emit(t, ch, sig, frame, **rt):
    FRAMES.append((t, CH2IF[ch], radiotap(ch, sig, t, **rt) + frame))


# --------------------------------------------------------------- beacons
for ap in APS:
    for ssid, bssid in ap.bssid.items():
        t = random.uniform(0, 0.1)
        sec = SECURITY[ssid]
        while t < DUR:
            sig = ap_level_at_rig(ap, t)
            if sig > -92:
                body = struct.pack("<QHH", int(t * 1e6), 100, 0x1111)
                ies = ie(0, ssid.encode()) + (RATES5 if ap.ch > 14 else RATES24) + ie(3, bytes([ap.ch])) + ie(5, b"\x00\x01\x00\x00")
                ies += ie(7, b"NO \x24\x04\x17") + qbss(6 if ap.ch != 52 else 19, cu_of(ap, t)) + rsn(sec["akms"]) + RM_CAPS
                ies += (MDIE if sec["ft"] else b"") + ht_caps(2) + ht_op(ap.ch) + (vht_caps(2) if ap.ch > 14 else b"") + he_caps(2)
                ies += EXTCAP_BTM + aironet(ap.name)
                emit(t, ap.ch, sig, hdr(0, 8, "ff:ff:ff:ff:ff:ff", bssid, bssid) + body + ies, rate=6 if ap.ch > 14 else 1)
            t += 0.1024


# --------------------------------------------------------------- client machinery
class Client:
    def __init__(self, name, mac, ssid, nss, phy, caps_ft, caps_k, caps_v, on_rig=False, pos=None, akm=None):
        self.name, self.mac, self.ssid, self.nss, self.phy = name, mac, ssid, nss, phy
        self.ft, self.k, self.v, self.on_rig, self.pos = caps_ft, caps_k, caps_v, on_rig, pos
        self.akm = akm
        self.segments = []     # (t0, t1, ap, mode)
        self.replay = random.randint(1, 50)
        self.mld = None

    def where(self, t):
        return rig_pos(t) if self.on_rig else self.pos

    def up_sig(self, t, ap):
        if self.on_rig:
            return -34 + random.gauss(0, 2)
        return -88 + 18 * math.exp(-abs(self.pos - rig_pos(t)) / 25) + random.gauss(0, 1.5)

    def caps(self, ap):
        c = (RATES5 if ap.ch > 14 else RATES24) + ie(33, b"\x00\x14") + ie(36, bytes([36, 4, 52, 4]))
        c += (RM_CAPS if self.k else b"") + ht_caps(self.nss)
        if ap.ch > 14 and self.phy in ("vht", "he", "eht"):
            c += vht_caps(self.nss)
        if self.phy in ("he", "eht"):
            c += he_caps(self.nss)
        if self.phy == "eht":
            c += ie(255, bytes([108]) + b"\x00" * 11 + b"\x22\x22\x22")
            c += ie(255, bytes([107]) + struct.pack("<H", 0x0000) + bytes([7]) + m2b(self.mld))
        c += EXTCAP_BTM if self.v else EXTCAP_NONE
        return c


def down_sig(ap, t):
    return ap_level_at_rig(ap, t)


def mgmt(t, ap, cl, sub, a1, a2, body, to_ap):
    sig = cl.up_sig(t, ap) if to_ap else down_sig(ap, t)
    emit(t, ap.ch, sig, hdr(0, sub, a1, a2, ap.bssid[cl.ssid]) + body, rate=6 if ap.ch > 14 else 1)


def probe(t, cl, aps_seen):
    for ch in sorted(set(a.ch for a in APS)):
        tt = t + 0.012 * list(CH2IF).index(ch)
        body = ie(0, b"") + (RATES5 if ch > 14 else RATES24) + ht_caps(cl.nss) + (EXTCAP_BTM if cl.v else EXTCAP_NONE)
        sig = cl.up_sig(tt, APS[0])
        emit(tt, ch, sig, hdr(0, 4, "ff:ff:ff:ff:ff:ff", cl.mac, "ff:ff:ff:ff:ff:ff") + body, rate=6 if ch > 14 else 1)
        for ap in APS:
            if ap.ch == ch and ap.name in aps_seen:
                b = ap.bssid[cl.ssid]
                pr = struct.pack("<QHH", int(tt * 1e6), 100, 0x1111) + ie(0, cl.ssid.encode()) + RATES5 + ie(3, bytes([ap.ch])) + qbss(5, cu_of(ap, tt)) + rsn(SECURITY[cl.ssid]["akms"]) + aironet(ap.name)
                emit(tt + 0.0011, ch, down_sig(ap, tt), hdr(0, 5, cl.mac, b, b) + pr, rate=6)


def auth(t, ap, cl, algo=0, extra_req=b"", extra_resp=b"", status=0):
    b = ap.bssid[cl.ssid]
    mgmt(t, ap, cl, 11, b, cl.mac, struct.pack("<HHH", algo, 1, 0) + extra_req, True)
    mgmt(t + 0.0012, ap, cl, 11, cl.mac, b, struct.pack("<HHH", algo, 2, status) + extra_resp, False)
    return t + 0.0012


def assoc(t, ap, cl, reassoc=True, cur=None, pmkids=(), ftie=False, status=0, aid=None):
    b = ap.bssid[cl.ssid]
    akm = cl.akm or SECURITY[cl.ssid]["akms"][0]
    body = struct.pack("<HH", 0x1111, 10) + (m2b(cur.bssid[cl.ssid]) if reassoc and cur else b"")
    body += ie(0, cl.ssid.encode()) + cl.caps(ap) + rsn([akm], pmkids)
    if ftie:
        body += MDIE + ie(55, b"\x00\x00" + rb(16) + rb(32) + rb(32) + b"\x01\x06" + rb(6) + b"\x03\x08" + rb(8))
    mgmt(t, ap, cl, 2 if reassoc else 0, b, cl.mac, body, True)
    rbody = struct.pack("<HHH", 0x1111, status, (aid or random.randint(1, 200)) | 0xC000) + RATES5
    if status == 0 and ftie:
        rbody += rsn([akm], pmkids) + MDIE + ie(55, b"\x00\x00" + rb(16) + rb(32) + rb(32))
    mgmt(t + 0.0015, ap, cl, 3 if reassoc else 1, cl.mac, b, rbody, False)
    return t + 0.0015


LLC = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"


def eapol_frame(t, ap, cl, payload, to_ap):
    b = ap.bssid[cl.ssid]
    if to_ap:
        h = hdr(2, 8, b, cl.mac, b, flags=0x01, qos=True)
        sig = cl.up_sig(t, ap)
    else:
        h = hdr(2, 8, cl.mac, b, b, flags=0x02, qos=True)
        sig = down_sig(ap, t)
    emit(t, ap.ch, sig, h + LLC + payload, rate=24 if ap.ch > 14 else 11)


def key_msg(cl, info, nonce=True, mic=False, kd=b""):
    body = struct.pack("!BHH", 2, info, 16) + cl.replay.to_bytes(8, "big") + (rb(32) if nonce else bytes(32)) + bytes(16) + bytes(8) + bytes(8)
    body += (rb(16) if mic else bytes(16)) + struct.pack("!H", len(kd)) + kd
    return struct.pack("!BBH", 2, 3, len(body)) + body


def four_way(t, ap, cl, m1_tries=1, m2=True, m3=True, gap=0.006):
    """Returns time of M4 or None when it fails."""
    cl.replay += 1
    for i in range(m1_tries):
        eapol_frame(t, ap, cl, key_msg(cl, 0x008A), False)
        if m2:
            eapol_frame(t + 0.004, ap, cl, key_msg(cl, 0x010A, mic=True, kd=rsn([2])[0:22]), True)
        if i < m1_tries - 1:
            t += 1.0 if not m2 else 0.1
            cl.replay += 1
    if not (m2 and m3):
        return None
    t += gap
    cl.replay += 1
    eapol_frame(t, ap, cl, key_msg(cl, 0x13CA, mic=True, kd=rb(56)), False)
    t += 0.004
    eapol_frame(t, ap, cl, key_msg(cl, 0x030A, nonce=False, mic=True), True)
    return t


def eap(code, eid, typ=None, data=b""):
    body = struct.pack("!BBH", code, eid, 4 + (1 if typ is not None else 0) + len(data)) + (bytes([typ]) if typ is not None else b"") + data
    return struct.pack("!BBH", 1, 0, len(body)) + body


def full_eap(t, ap, cl, ok=True, rounds=8):
    eid = random.randint(1, 200)
    eapol_frame(t, ap, cl, eap(1, eid, 1), False)
    eapol_frame(t + 0.006, ap, cl, eap(2, eid, 1, b"anonymous@example.org"), True)
    t += 0.03
    for r in range(rounds):
        eid += 1
        size = 1300 if r in (1, 2, 3) else random.randint(60, 200)
        eapol_frame(t, ap, cl, eap(1, eid, 25, rb(size)), False)
        t += random.uniform(0.012, 0.03) + (0.18 if r == 4 else 0)      # one slow backend round trip (RADIUS)
        eapol_frame(t, ap, cl, eap(2, eid, 25, rb(random.randint(40, 400))), True)
        t += random.uniform(0.02, 0.05)
    eid += 1
    eapol_frame(t, ap, cl, eap(3 if ok else 4, eid), False)
    return t + 0.004


def deauth(t, ap, cl, reason, from_ap=True):
    b = ap.bssid[cl.ssid]
    if from_ap:
        mgmt(t, ap, cl, 12, cl.mac, b, struct.pack("<H", reason), False)
    else:
        mgmt(t, ap, cl, 12, b, cl.mac, struct.pack("<H", reason), True)


def action(t, ap, cl, payload, from_ap):
    b = ap.bssid[cl.ssid]
    if from_ap:
        mgmt(t, ap, cl, 13, cl.mac, b, payload, False)
    else:
        mgmt(t, ap, cl, 13, b, cl.mac, payload, True)


def btm_req(target, token=7):
    nr = m2b(target.bssid["ExampleIoT"]) + struct.pack("<I", 0x0000008F) + bytes([128, target.ch, 9])
    return bytes([10, 7, token, 0x01 | 0x04, 0, 0, 200]) + ie(52, nr)


def btm_resp(target, token=7, status=0):
    return bytes([10, 8, token, status, 0]) + m2b(target.bssid["ExampleIoT"])


# --------------------------------------------------------------- client definitions
A = Client("A", "02:3c:a4:00:00:0a", "ExampleIoT", 1, "he", False, True, False, on_rig=True, akm=2)
B = Client("B", "02:3c:a4:00:00:0b", "ExampleIoT", 2, "vht", True, True, True, on_rig=True, akm=4)
C = Client("C", "02:3c:a4:00:00:0c", "ExampleCorp", 2, "vht", False, True, True, on_rig=True, akm=1)
D = Client("D", "02:3c:a4:00:00:0d", "ExampleIoT", 1, "ht", False, False, False, pos=45, akm=2)
E = Client("E", "02:3c:a4:00:00:0e", "ExampleIoT", 2, "vht", False, True, True, pos=15, akm=2)
Fc = Client("F", "02:3c:a4:00:00:0f", "ExampleCorp", 2, "vht", False, True, True, pos=42, akm=1)
G = Client("G", "02:3c:a4:00:00:10", "ExampleIoT", 1, "ht", False, False, False, pos=12, akm=2)
H = Client("H", "02:3c:a4:00:00:11", "ExampleIoT", 2, "vht", False, True, True, pos=38, akm=2)


def connect(t, cl, ap, eapful=False):
    auth(t, ap, cl)
    t = assoc(t + 0.003, ap, cl, reassoc=False)
    if eapful:
        t = full_eap(t + 0.004, ap, cl)
    m4 = four_way(t + 0.003, ap, cl)
    return m4 + 0.004


def roam(cl, t_last, old, new, kind="psk", probes=True, m1_tries=1, btm=False, gap_scan=0.004, pmkid=False):
    """Returns time of first data on the new AP, or None on failure."""
    t = t_last
    if btm:
        action(t - 0.6, old, cl, btm_req(new), True)
        action(t - 0.58, old, cl, btm_resp(new), False)
    if probes:
        probe(t - 1.2, cl, [old.name, new.name])
    t += gap_scan
    if kind == "ft":
        t = auth(t, new, cl, algo=2, extra_req=MDIE + rsn([4], [rb(16)]), extra_resp=MDIE + rsn([4], [rb(16)]))
        t = assoc(t + 0.004, new, cl, cur=old, pmkids=[rb(16)], ftie=True)
        return t + random.uniform(0.012, 0.02)
    t = auth(t, new, cl)
    t = assoc(t + random.uniform(0.004, 0.02), new, cl, cur=old, pmkids=[rb(16)] if pmkid else ())
    if kind == "eap":
        t = full_eap(t + 0.004, new, cl)
    m4 = four_way(t + 0.004, new, cl, m1_tries=m1_tries, gap=0.006 if m1_tries == 1 else 0.004)
    if m4 is None:
        return None
    return m4 + random.uniform(0.02, 0.04)


# ---- A: legacy PSK device on the rig (no 11r, no 11v)
t = connect(0.4, A, APN["AP-1A"])
A.segments.append([t, None, APN["AP-1A"]])
note(24.0, "Client A (02:3c:a4:00:00:0a, ExampleIoT, PSK, no 11r/11v): clean roam AP-1A -> AP-1B, about 0.1 s outage")
A.segments[-1][1] = 24.0
t = roam(A, 24.0, APN["AP-1A"], APN["AP-1B"])
A.segments.append([t, None, APN["AP-1B"]])
note(52.6, "Client A: LATE roam AP-1B -> AP-1C, AP-1C 6+ dB stronger for more than 1 s, retries rise, M1 sent 3 times, slow 4-way")
A.segments[-1][1] = 52.6
t = roam(A, 52.6, APN["AP-1B"], APN["AP-1C"], m1_tries=3)
A.segments.append([t, None, APN["AP-1C"]])
note(58.1, "Client A: PING-PONG back to AP-1B 5.5 s after leaving it (AP-1B and AP-1C within 3 dB)")
A.segments[-1][1] = 58.1
t = roam(A, 58.1, APN["AP-1C"], APN["AP-1B"])
A.segments.append([t, None, APN["AP-1B"]])
note(63.4, "Client A: PING-PONG again to AP-1C")
A.segments[-1][1] = 63.4
t = roam(A, 63.4, APN["AP-1B"], APN["AP-1C"])
A.segments.append([t, None, APN["AP-1C"]])
note(81.2, "Client A: FAILED roam AP-1C -> AP-1D: reassoc OK, EAPOL M1 x3 with no M2 from the client, deauth reason 15, full reconnect after about 3 s")
A.segments[-1][1] = 81.2
probe(81.2 - 1.0, A, ["AP-1C", "AP-1D"])
tt = auth(81.205, APN["AP-1D"], A)
tt = assoc(tt + 0.012, APN["AP-1D"], A, cur=APN["AP-1C"])
four_way(tt + 0.01, APN["AP-1D"], A, m1_tries=3, m2=False)
deauth(tt + 2.8, APN["AP-1D"], A, 15)
t = connect(tt + 2.84, A, APN["AP-1D"]) + 0.03
A.segments.append([t, DUR, APN["AP-1D"]])

# ---- B: modern FT-PSK device on the rig (11k/v/r)
t = connect(0.9, B, APN["AP-1A"])
B.segments.append([t, 23.5, APN["AP-1A"]])
note(23.5, "Client B (02:3c:a4:00:00:0b, FT-PSK, 11k/v/r): FT roam AP-1A -> AP-1B, about 30 ms")
t = roam(B, 23.5, APN["AP-1A"], APN["AP-1B"], kind="ft", probes=False)
B.segments.append([t, 49.0, APN["AP-1B"]])
note(49.0, "Client B: 11v BTM request from AP-1B accepted, FT roam to AP-1C (steered)")
t = roam(B, 49.0, APN["AP-1B"], APN["AP-1C"], kind="ft", probes=False, btm=True)
B.segments.append([t, 79.0, APN["AP-1C"]])
note(79.0, "Client B: FT roam AP-1C -> AP-1D")
t = roam(B, 79.0, APN["AP-1C"], APN["AP-1D"], kind="ft", probes=False)
B.segments.append([t, DUR, APN["AP-1D"]])

# ---- C: WPA2-Enterprise laptop on the rig, no FT
t = connect(1.5, C, APN["AP-1A"], eapful=True)
C.segments.append([t, 26.0, APN["AP-1A"]])
note(26.0, "Client C (02:3c:a4:00:00:0c, ExampleCorp 802.1X, no FT): SLOW roam AP-1A -> AP-1B with full PEAP authentication (~0.6 s)")
t = roam(C, 26.0, APN["AP-1A"], APN["AP-1B"], kind="eap")
C.segments.append([t, 53.2, APN["AP-1B"]])
note(53.2, "Client C: fast roam AP-1B -> AP-1C using cached PMKID (OKC), 4-way only")
t = roam(C, 53.2, APN["AP-1B"], APN["AP-1C"], pmkid=True)
C.segments.append([t, 78.0, APN["AP-1C"]])
note(78.0, "Client C: SLOW roam AP-1C -> AP-1D, full PEAP again")
t = roam(C, 78.0, APN["AP-1C"], APN["AP-1D"], kind="eap")
C.segments.append([t, DUR, APN["AP-1D"]])

# ---- D: sticky legacy device far from its AP
t = connect(2.0, D, APN["AP-1C"])
D.segments.append([t, DUR, APN["AP-1C"]])
note(2.0, "Client D (02:3c:a4:00:00:0d, 802.11n 1SS): STICKY on AP-1C at about -82 dBm for the whole capture, MCS 0-1, ~35% retries, never roams although AP-1B is much closer")

# ---- H: 2x2 device with a faulty antenna chain, close to its AP
t = connect(3.0, H, APN["AP-1B"])
H.segments.append([t, DUR, APN["AP-1B"]])
note(3.0, "Client H (02:3c:a4:00:00:11, 802.11ac 2SS): FAULTY ANTENNA CHAIN: strong signal, but 85% of downlink frames fall back to 1 stream, 2-stream frames are retried ~45% vs ~7%, uplink is 1 stream with ~24% retries")

# ---- E: association rejected (AP full) then joins another AP
note(30.0, "Client E (02:3c:a4:00:00:0e): association REJECTED by AP-1B with status 17 (AP cannot handle more stations) twice, then joins AP-1A")
for k in range(2):
    auth(30.0 + k * 0.6, APN["AP-1B"], E)
    assoc(30.004 + k * 0.6, APN["AP-1B"], E, reassoc=False, status=17)
t = connect(31.5, E, APN["AP-1A"])
E.segments.append([t, DUR, APN["AP-1A"]])

# ---- F: 802.1X authentication failures
note(35.0, "Client F (02:3c:a4:00:00:0f, ExampleCorp): 802.1X fails three times (EAP-Failure), AP deauthenticates with reason 23")
for k in range(3):
    tt = 35.0 + k * 10
    auth(tt, APN["AP-1B"], Fc)
    tt = assoc(tt + 0.004, APN["AP-1B"], Fc, reassoc=False)
    tt = full_eap(tt + 0.004, APN["AP-1B"], Fc, ok=False, rounds=5)
    deauth(tt + 0.01, APN["AP-1B"], Fc, 23)

# ---- G: wrong PSK
note(40.0, "Client G (02:3c:a4:00:00:10, ExampleIoT): WRONG PSK pattern: M1 and M2 repeat, M3 never comes, deauth reason 15 (x2)")
for tt in (40.0, 60.0):
    auth(tt, APN["AP-1A"], G)
    tt = assoc(tt + 0.004, APN["AP-1A"], G, reassoc=False)
    four_way(tt + 0.004, APN["AP-1A"], G, m1_tries=4, m2=True, m3=False)
    deauth(tt + 0.5, APN["AP-1A"], G, 15)

# ---- deauth flood spoofing AP-1B
note(70.0, "SECURITY: deauthentication flood, 150 broadcast deauths claiming to come from AP-1B ExampleIoT within 1 s, reason 7, signal -31 dBm (AP-1B is normally much weaker at that point): spoofed")
b1 = APN["AP-1B"].bssid["ExampleIoT"]
for k in range(150):
    tt = 70.0 + k / 150
    emit(tt, 44, -31 + random.gauss(0, 1), hdr(0, 12, "ff:ff:ff:ff:ff:ff", b1, b1, sn=random.randint(0, 4095)) + struct.pack("<H", 7), rate=6)

note(0.0, "AIR: channel 52 (AP-1C) reports 70-82% channel utilisation in QBSS, others 16-32%")


# ---- data traffic for every association segment
def mcs_for(lvl, maxmcs):
    m = int((lvl + 90) / 3.2)
    return max(0, min(maxmcs, m))


def retry_p(lvl):
    return 0.04 if lvl > -65 else 0.10 if lvl > -71 else 0.24 if lvl > -77 else 0.38


for cl in (A, B, C, D, E, H):
    for (t0, t1, ap) in cl.segments:
        b = ap.bssid[cl.ssid]
        t = t0
        while t < t1:
            # level of the AP at the client
            lvl = level(ap, cl.where(t)) if cl is not D else -82 + random.gauss(0, 1.5)
            down = random.random() < 0.6
            mx = 11 if cl.phy == "he" else 9 if cl.phy == "vht" else 7
            mcs = mcs_for(lvl, mx) if cl is not D else random.choice([0, 0, 1, 1, 2])
            retry = random.random() < (retry_p(lvl) if cl is not D else 0.36)
            if cl is A and 51.0 < t < 52.6:
                retry = random.random() < 0.38
                mcs = random.choice([1, 2, 2, 3])
            nss = cl.nss
            if cl is H:
                if down and random.random() < 0.85:
                    nss, mcs, retry = 1, random.choice([6, 7, 7, 8, 9]), random.random() < 0.07
                elif down:
                    nss, mcs, retry = 2, random.choice([3, 4, 5, 6]), random.random() < 0.45
                else:
                    nss, mcs, retry = 1, random.choice([4, 5, 6, 7]), random.random() < 0.24
            payload = b"\x00\x00\x00\x20\x00\x00\x00\x00" + rb(random.randint(60, 420)) + rb(8)
            if down:
                h = hdr(2, 8, cl.mac, b, b, flags=0x02 | 0x40 | (0x08 if retry else 0), qos=True)
                sig = down_sig(ap, t)
            else:
                h = hdr(2, 8, b, cl.mac, b, flags=0x01 | 0x40 | (0x08 if retry else 0), qos=True)
                sig = cl.up_sig(t, ap)
            rt = {}
            if ap.ch <= 14 or cl.phy == "ht":
                rt["ht"] = (min(mcs, 7) + 8 * (cl.nss - 1),)
            elif cl.phy == "vht":
                rt["vht"] = (min(mcs, 9), nss)
            else:
                rt["he"] = (mcs, cl.nss)
            emit(t, ap.ch, sig, h + payload, **rt)
            t += random.expovariate(1 / 0.045)

# ---- I: Wi-Fi 7 multi-link client; J: Block Ack holes; K: aggressive rate control; L: slow 2.4 GHz client hogging airtime
I = Client("I", "02:3c:a4:00:00:12", "ExampleIoT", 2, "eht", False, True, True, pos=10, akm=2)
I.mld = "02:3c:a4:00:01:00"
J = Client("J", "02:3c:a4:00:00:13", "ExampleIoT", 2, "he", False, True, True, pos=12, akm=2)
K = Client("K", "02:3c:a4:00:00:14", "ExampleIoT", 2, "he", False, True, True, pos=60, akm=2)
L = Client("L", "02:3c:a4:00:00:15", "ExampleIoT", 1, "legacy", False, False, False, pos=95, akm=2)
M = Client("M", "02:3c:a4:00:00:16", "ExampleIoT", 2, "he", False, True, True, pos=78, akm=2)
note(9.0, "Client M (02:3c:a4:00:00:16, 802.11ax 2SS) on AP-1D: WEAK CLIENT ANTENNA CHAIN (missing antenna / MIMO antennas badly placed): downlink frames at MCS 6-9 are retried ~40%, uplink at the same MCS only ~5%, low MCS clean both ways")
note(5.0, "Client I (02:3c:a4:00:00:12, Wi-Fi 7 / 802.11be 2SS, MLD address 02:3c:a4:00:01:00): healthy EHT client on AP-1A, MCS 9-13 at 80 MHz, multi-link element in the association request")
note(6.0, "Client J (02:3c:a4:00:00:13, 802.11ax 2SS): AGGREGATE LOSS: Block Acks from the client show ~22% of the downlink A-MPDU subframes missing, while the retry flag rate is low (~6%)")
note(7.0, "Client K (02:3c:a4:00:00:14, 802.11ax 2SS): AGGRESSIVE RATE CONTROL: ~45% retries at MCS 8-11, ~3% at MCS 0-5")
note(8.0, "Client L (02:3c:a4:00:00:15, legacy 2.4 GHz): SLOW CLIENT HOGS AIRTIME: 1-2 Mb/s DSSS frames of ~1400 bytes on AP-2A channel 6, about 10% of the airtime")
for cl, apn, t0 in ((I, "AP-1A", 5.0), (J, "AP-1A", 6.0), (K, "AP-1C", 7.0), (L, "AP-2A", 8.0), (M, "AP-1D", 9.0)):
    tt = connect(t0, cl, APN[apn])
    cl.segments.append([tt, DUR, APN[apn]])
for cl in (I, J, K, L, M):
    for (t0, t1, ap) in cl.segments:
        b = ap.bssid[cl.ssid]
        t, agg = t0, []
        while t < t1:
            down = random.random() < 0.6
            rt = {}
            size = random.randint(200, 900)
            if cl is I:
                mcs = random.choice([9, 10, 11, 12, 13]); retry = random.random() < 0.05; rt["eht"] = (mcs, 2, 80)
            elif cl is J:
                mcs = random.choice([7, 8, 9, 10]); retry = random.random() < 0.06; rt["he"] = (mcs, 2)
            elif cl is M:
                mcs = random.choice([1, 2, 3, 6, 7, 8, 9, 9]); retry = random.random() < (0.40 if (down and mcs >= 6) else 0.05); rt["he"] = (mcs, 2)
            elif cl is K:
                mcs = random.choice([3, 4, 5, 8, 9, 10, 11, 11]); retry = random.random() < (0.45 if mcs >= 8 else 0.03); rt["he"] = (mcs, 2)
            else:
                rate = random.choice([1, 1, 2]); retry = random.random() < 0.08; rt["rate"] = rate; size = random.randint(1300, 1450)
            payload = b"\x00\x00\x00\x20\x00\x00\x00\x00" + rb(size) + rb(8)
            if down:
                h = hdr(2, 8, cl.mac, b, b, flags=0x02 | 0x40 | (0x08 if retry else 0), qos=True); sig = down_sig(ap, t)
            else:
                h = hdr(2, 8, b, cl.mac, b, flags=0x01 | 0x40 | (0x08 if retry else 0), qos=True); sig = cl.up_sig(t, ap)
            emit(t, ap.ch, sig, h + payload, **rt)
            if cl is J and down:
                agg.append(t)
                if len(agg) >= 16:
                    bits = 0
                    for k in range(32):
                        if k == 31 or random.random() > 0.22:
                            bits |= 1 << k
                    ba = struct.pack("<HH", 0x94, 0) + m2b(b) + m2b(cl.mac) + struct.pack("<HH", 0x0004, random.randint(0, 4095) << 4) + struct.pack("<Q", bits)
                    emit(t + 0.0002, ap.ch, cl.up_sig(t, ap), ba, rate=24)
                    agg = []
            t += random.expovariate(1 / (0.07 if cl is L else 0.05))

# ---- N: realistic retry chains with rate fallback (same sequence number, lower MCS on each retry)
N = Client("N", "02:3c:a4:00:00:17", "ExampleIoT", 2, "he", False, True, True, pos=40, akm=2)
note(10.0, "Client N (02:3c:a4:00:00:17, 802.11ax 2SS) on AP-1B: RATE FALLBACK: downlink first attempts at MCS 8-9 fail ~35%, the retry goes out at MCS 5 (fails ~10%) and then MCS 2; with the retry flag MCS 2 and 5 look ~100% retried although those attempts get through")
tt = connect(10.0, N, APN["AP-1B"])
N.segments.append([tt, DUR, APN["AP-1B"]])
for (t0, t1, ap) in N.segments:
    b = ap.bssid[N.ssid]
    t, sn = t0, random.randint(0, 4095)
    snu = (sn + 1000) & 0xFFF
    while t < t1:
        down = random.random() < 0.65
        size = random.randint(300, 1200)
        payload = b"\x00\x00\x00\x20\x00\x00\x00\x00" + rb(size) + rb(8)
        if down:
            sn = (sn + 1) & 0xFFF
        else:
            snu = (snu + 1) & 0xFFF
        if down:
            chain = [random.choice([8, 9, 9]), 5, 2] if random.random() < 0.85 else [random.choice([3, 4]), 2]
            fails = [0.35, 0.10, 0.0] if chain[0] >= 8 else [0.03, 0.0]
            for k, mcs in enumerate(chain):
                h = hdr(2, 8, N.mac, b, b, flags=0x02 | 0x40 | (0x08 if k else 0), sn=sn, qos=True)
                emit(t, ap.ch, down_sig(ap, t), h + payload, he=(mcs, 2))
                t += 0.0004
                if random.random() >= fails[k]:
                    break
        else:
            mcs = random.choice([4, 5, 6, 7])
            k = 0
            while True:
                h = hdr(2, 8, b, N.mac, b, flags=0x01 | 0x40 | (0x08 if k else 0), sn=snu, qos=True)
                emit(t, ap.ch, N.up_sig(t, ap), h + payload, he=(mcs, 2))
                t += 0.0004
                if random.random() >= 0.05 or k >= 2:
                    break
                k += 1
        t += random.expovariate(1 / 0.05)

# ---------------------------------------------------------------- pcapng writer
def opt(code, val):
    return struct.pack("<HH", code, len(val)) + val + b"\x00" * ((4 - len(val) % 4) % 4)


def block(btype, body):
    return struct.pack("<II", btype, 12 + len(body)) + body + struct.pack("<I", 12 + len(body))


FRAMES.sort(key=lambda x: x[0])
if DROP_CH is not None:
    gone = CH2IF[DROP_CH]
    IFACES = [x for x in IFACES if x[1] != DROP_CH]
    FRAMES = [(t, i if i < gone else i - 1, b) for (t, i, b) in FRAMES if i != gone]
if HOP:
    order = [36, 44, 52, 6]
    FRAMES = [(t, 0, b) for (t, i, b) in FRAMES if CH2IF[order[int(t / 0.25) % 4]] == i]
    IFACES = [("wlan1", 0, 0)]
with open(OUT, "wb") as f:
    shb = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + opt(1, b"Synthetic 802.11 roaming test capture (generated, not real traffic)") + opt(4, b"PcapTriage synthetic generator") + opt(0, b"")
    f.write(block(0x0A0D0D0A, shb))
    for name, ch, fr in IFACES:
        f.write(block(1, struct.pack("<HHI", 127, 0, 262144) + opt(2, name.encode()) + opt(3, (f"monitor ch{ch} {fr} MHz" if ch else "monitor, channel hopping").encode()) + opt(9, b"\x06") + opt(0, b"")))
    for t, iface, b in FRAMES:
        us = BASE_US + int(t * 1e6)
        f.write(block(6, struct.pack("<IIIII", iface, us >> 32, us & 0xFFFFFFFF, len(b), len(b)) + b + b"\x00" * ((4 - len(b) % 4) % 4)))
with open(os.path.splitext(OUT)[0] + "_answer_key.txt", "w") as f:
    for t, s in sorted(KEY):
        f.write(f"{('t~%5.1fs' % t) if t else 'whole file':>10}  {s}\n")
print(len(FRAMES), "frames", os.path.getsize(OUT), "bytes")
