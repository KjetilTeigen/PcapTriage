// ---------------------------------------------------------------- crypto for local WPA2/WPA3-transition PSK decryption
// Pure JavaScript, synchronous, no dependencies: SHA-1, SHA-256, HMAC, PBKDF2, AES-128 (encrypt and decrypt),
// AES-CMAC, AES key unwrap (RFC 3394) and CCMP-128 (AES-CCM, 8-byte MIC). Keys never leave this device.

const rotl = (x, n) => (x << n) | (x >>> (32 - n));
function sha1(m) {
  const ml = m.length, nb = ((ml + 8) >> 6) + 1 << 6, b = new Uint8Array(nb);
  b.set(m); b[ml] = 0x80;
  const bits = ml * 8, dv = new DataView(b.buffer);
  dv.setUint32(nb - 4, bits >>> 0); dv.setUint32(nb - 8, Math.floor(bits / 4294967296));
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Int32Array(80);
  for (let o = 0; o < nb; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getInt32(o + i * 4);
    for (let i = 16; i < 80; i++) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    let a = h0, bb = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      const f = i < 20 ? (bb & c) | (~bb & d) : i < 40 ? bb ^ c ^ d : i < 60 ? (bb & c) | (bb & d) | (c & d) : bb ^ c ^ d;
      const k = i < 20 ? 0x5a827999 : i < 40 ? 0x6ed9eba1 : i < 60 ? 0x8f1bbcdc : 0xca62c1d6;
      const t = (rotl(a, 5) + f + e + k + w[i]) | 0;
      e = d; d = c; c = rotl(bb, 30); bb = a; a = t;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + bb) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
  }
  const out = new Uint8Array(20), ov = new DataView(out.buffer);
  [h0, h1, h2, h3, h4].forEach((h, i) => ov.setInt32(i * 4, h));
  return out;
}
const K256 = new Int32Array([0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
function sha256(m) {
  const ml = m.length, nb = ((ml + 8) >> 6) + 1 << 6, b = new Uint8Array(nb);
  b.set(m); b[ml] = 0x80;
  const bits = ml * 8, dv = new DataView(b.buffer);
  dv.setUint32(nb - 4, bits >>> 0); dv.setUint32(nb - 8, Math.floor(bits / 4294967296));
  const H = new Int32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]), w = new Int32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let o = 0; o < nb; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getInt32(o + i * 4);
    for (let i = 16; i < 64; i++) { const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3), s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10); w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0; }
    let [a, bb, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25), ch = (e & f) ^ (~e & g), t1 = (h + S1 + ch + K256[i] + w[i]) | 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22), mj = (a & bb) ^ (a & c) ^ (bb & c), t2 = (S0 + mj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = bb; bb = a; a = (t1 + t2) | 0;
    }
    H[0] += a; H[1] += bb; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
  }
  const out = new Uint8Array(32), ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setInt32(i * 4, H[i]);
  return out;
}
const bcat = (...a) => { const n = a.reduce((t, x) => t + x.length, 0), o = new Uint8Array(n); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
function hmac(hash, key, msg) {
  if (key.length > 64) key = hash(key);
  const k = new Uint8Array(64); k.set(key);
  const ip = k.map((x) => x ^ 0x36), op = k.map((x) => x ^ 0x5c);
  return hash(bcat(op, hash(bcat(ip, msg))));
}
function pbkdf2Sha1(pass, salt, iter, len) {
  const out = new Uint8Array(len);
  for (let blk = 1, pos = 0; pos < len; blk++) {
    let u = hmac(sha1, pass, bcat(salt, new Uint8Array([blk >>> 24, (blk >>> 16) & 255, (blk >>> 8) & 255, blk & 255])));
    const t = u.slice();
    for (let i = 1; i < iter; i++) { u = hmac(sha1, pass, u); for (let j = 0; j < 20; j++) t[j] ^= u[j]; }
    out.set(t.subarray(0, Math.min(20, len - pos)), pos); pos += 20;
  }
  return out;
}
// WPA passphrase (8-63 characters) or 64 hex digits (the PSK itself) -> PMK
function wpaPmk(pass, ssid) {
  if (/^[0-9a-fA-F]{64}$/.test(pass)) return Uint8Array.from(pass.match(/../g).map((h) => parseInt(h, 16)));
  const te = new TextEncoder();
  return pbkdf2Sha1(te.encode(pass), te.encode(ssid), 4096, 32);
}

// ---- AES-128
const SBOX = new Uint8Array(256), INV = new Uint8Array(256);
(() => {
  let p = 1, q = 1;
  do {
    p = p ^ (p << 1) ^ (p & 0x80 ? 0x1b : 0); p &= 255;
    q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 255; if (q & 0x80) q ^= 0x09;
    const x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4));
    SBOX[p] = (x ^ 0x63) & 255;
  } while (p !== 1);
  SBOX[0] = 0x63;
  for (let i = 0; i < 256; i++) INV[SBOX[i]] = i;
})();
const xt = (x) => ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 255;
const gm = (a, b) => { let r = 0; while (b) { if (b & 1) r ^= a; a = xt(a); b >>= 1; } return r; };
function aesKey(k) {
  const w = new Uint8Array(176); w.set(k);
  for (let i = 16, rc = 1; i < 176; i += 4) {
    let t = w.slice(i - 4, i);
    if (i % 16 === 0) { t = new Uint8Array([SBOX[t[1]] ^ rc, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]); rc = xt(rc); }
    for (let j = 0; j < 4; j++) w[i + j] = w[i - 16 + j] ^ t[j];
  }
  return w;
}
function aesEnc(rk, inp, out) {
  const s = new Uint8Array(16);
  for (let i = 0; i < 16; i++) s[i] = inp[i] ^ rk[i];
  for (let r = 1; r <= 10; r++) {
    const t = new Uint8Array(16);
    for (let c = 0; c < 4; c++) for (let rr = 0; rr < 4; rr++) t[c * 4 + rr] = SBOX[s[((c + rr) % 4) * 4 + rr]];
    if (r < 10) for (let c = 0; c < 4; c++) {
      const a0 = t[c * 4], a1 = t[c * 4 + 1], a2 = t[c * 4 + 2], a3 = t[c * 4 + 3], x = a0 ^ a1 ^ a2 ^ a3;
      t[c * 4] ^= x ^ xt(a0 ^ a1); t[c * 4 + 1] ^= x ^ xt(a1 ^ a2); t[c * 4 + 2] ^= x ^ xt(a2 ^ a3); t[c * 4 + 3] ^= x ^ xt(a3 ^ a0);
    }
    for (let i = 0; i < 16; i++) s[i] = t[i] ^ rk[r * 16 + i];
  }
  (out || inp).set(s);
  return out || inp;
}
function aesDec(rk, inp) {
  let s = new Uint8Array(16);
  for (let i = 0; i < 16; i++) s[i] = inp[i] ^ rk[160 + i];
  for (let r = 9; r >= 0; r--) {
    const t = new Uint8Array(16);
    for (let c = 0; c < 4; c++) for (let rr = 0; rr < 4; rr++) t[((c + rr) % 4) * 4 + rr] = INV[s[c * 4 + rr]];
    for (let i = 0; i < 16; i++) t[i] ^= rk[r * 16 + i];
    if (r > 0) for (let c = 0; c < 4; c++) {
      const a = t.slice(c * 4, c * 4 + 4);
      t[c * 4] = gm(a[0], 14) ^ gm(a[1], 11) ^ gm(a[2], 13) ^ gm(a[3], 9);
      t[c * 4 + 1] = gm(a[0], 9) ^ gm(a[1], 14) ^ gm(a[2], 11) ^ gm(a[3], 13);
      t[c * 4 + 2] = gm(a[0], 13) ^ gm(a[1], 9) ^ gm(a[2], 14) ^ gm(a[3], 11);
      t[c * 4 + 3] = gm(a[0], 11) ^ gm(a[1], 13) ^ gm(a[2], 9) ^ gm(a[3], 14);
    }
    s = t;
  }
  return s;
}
function aesCmac(key, msg) {
  const rk = aesKey(key), L = aesEnc(rk, new Uint8Array(16), new Uint8Array(16));
  const dbl = (x) => { const o = new Uint8Array(16); for (let i = 0; i < 16; i++) o[i] = ((x[i] << 1) | (i < 15 ? x[i + 1] >> 7 : 0)) & 255; if (x[0] & 0x80) o[15] ^= 0x87; return o; };
  const K1 = dbl(L), K2 = dbl(K1), n = Math.max(1, Math.ceil(msg.length / 16)), full = msg.length && msg.length % 16 === 0;
  const X = new Uint8Array(16);
  for (let i = 0; i < n; i++) {
    const blk = new Uint8Array(16), part = msg.subarray(i * 16, i * 16 + 16); blk.set(part);
    if (i === n - 1) { if (full) for (let j = 0; j < 16; j++) blk[j] ^= K1[j]; else { blk[part.length] = 0x80; for (let j = 0; j < 16; j++) blk[j] ^= K2[j]; } }
    for (let j = 0; j < 16; j++) X[j] ^= blk[j];
    aesEnc(rk, X);
  }
  return X;
}
function aesUnwrap(kek, c) {
  const rk = aesKey(kek), n = c.length / 8 - 1; if (n < 1 || c.length % 8) return null;
  const A = c.slice(0, 8), R = []; for (let i = 0; i < n; i++) R.push(c.slice(8 + i * 8, 16 + i * 8));
  for (let j = 5; j >= 0; j--) for (let i = n; i >= 1; i--) {
    const t = n * j + i, b = new Uint8Array(16);
    b.set(A); for (let k = 0; k < 4; k++) b[7 - k] ^= (t >>> (8 * k)) & 255;
    b.set(R[i - 1], 8);
    const B = aesDec(rk, b); A.set(B.subarray(0, 8)); R[i - 1] = B.slice(8);
  }
  for (let k = 0; k < 8; k++) if (A[k] !== 0xa6) return null;
  return bcat(...R);
}
// PRF-384/512 (IEEE 802.11 12.7.1.2) and the SHA-256 KDF (12.7.1.7.2)
function wpaPrf(key, label, data, bits) {
  const te = new TextEncoder(), lb = te.encode(label), out = [];
  for (let i = 0; out.length * 20 * 8 < bits; i++) out.push(hmac(sha1, key, bcat(lb, new Uint8Array([0]), data, new Uint8Array([i]))));
  return bcat(...out).subarray(0, bits / 8);
}
function kdf256(key, label, data, bits) {
  const te = new TextEncoder(), lb = te.encode(label), out = [];
  for (let i = 1; (out.length * 32 * 8) < bits; i++) out.push(hmac(sha256, key, bcat(new Uint8Array([i & 255, i >> 8]), lb, data, new Uint8Array([bits & 255, bits >> 8]))));
  return bcat(...out).subarray(0, bits / 8);
}
// CCMP-128: decrypt one MPDU. w: 802.11 frame without FCS, hl: header length, qo: offset of QoS control or -1; returns plaintext or null
function ccmpDecrypt(rk, w, hl, qo, check) {
  const qos = qo >= 0, a2 = w.subarray(10, 16), pn = [w[hl], w[hl + 1], w[hl + 4], w[hl + 5], w[hl + 6], w[hl + 7]];
  const prio = qos ? w[qo] & 15 : 0;
  const nonce = new Uint8Array(13); nonce[0] = prio; nonce.set(a2, 1); for (let i = 0; i < 6; i++) nonce[7 + i] = pn[5 - i];
  const c = w.subarray(hl + 8, w.length - 8), mic = w.subarray(w.length - 8), L = c.length;
  if (L <= 0) return null;
  const p = new Uint8Array(L), A = new Uint8Array(16), S = new Uint8Array(16);
  A[0] = 1; A.set(nonce, 1);
  for (let i = 0, ctr = 1; i < L; i += 16, ctr++) {
    A[14] = ctr >> 8; A[15] = ctr & 255; aesEnc(rk, A, S);
    for (let j = 0; j < 16 && i + j < L; j++) p[i + j] = c[i + j] ^ S[j];
  }
  if (check) {
    // AAD: masked frame control, A1-A3, masked sequence control, A4 when present, masked QoS control
    const four = (w[1] & 3) === 3, aad = [];
    aad.push(w[0] & ((w[0] >> 2 & 3) === 2 ? 0x8f : 0xff), (w[1] & ~0x38 & (qos ? ~0x80 : 0xff)) | 0x40);
    for (let i = 4; i < 22; i++) aad.push(w[i]);
    aad.push(w[22] & 0x0f, 0);
    if (four) for (let i = 24; i < 30; i++) aad.push(w[i]);
    if (qos) aad.push(w[qo] & 0x0f, 0);
    const X = new Uint8Array(16), B = new Uint8Array(16);
    B[0] = 0x59; B.set(nonce, 1); B[14] = L >> 8; B[15] = L & 255; aesEnc(rk, B, X);
    const ab = bcat(new Uint8Array([aad.length >> 8, aad.length & 255]), Uint8Array.from(aad));
    const mac = (buf) => { for (let i = 0; i < buf.length; i += 16) { for (let j = 0; j < 16 && i + j < buf.length; j++) X[j] ^= buf[i + j]; aesEnc(rk, X); } };
    mac(ab); mac(p);
    A[14] = 0; A[15] = 0; aesEnc(rk, A, S);
    for (let j = 0; j < 8; j++) if ((X[j] ^ S[j]) !== mic[j]) return null;
  }
  return p;
}

const macBytes = (m) => Uint8Array.from(m.split(':').map((h) => parseInt(h, 16)));
