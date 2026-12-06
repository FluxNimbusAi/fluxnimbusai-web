// Zero-dependency pure-JS QR encoder (ISO/IEC 18004), byte mode, error-correction
// level L, versions 1-5 (single RS block), fixed mask pattern 0.
// Scope: bill-address URLs "https://worldscan.org/address/0x…" = 73 bytes -> v5.
// Renders as SVG path modules so OG cards stay dependency-free (satori -> resvg).
// Any valid mask is legal per spec; decode is verified against jsQR in CI-lane.

const EC_BYTES = { 1: 7, 2: 10, 3: 15, 4: 20, 5: 26 };     // L, per (single) block
const TOTAL_CW = { 1: 26, 2: 44, 3: 70, 4: 100, 5: 134 };  // data+ec codewords
const DATA_CW  = { 1: 19, 2: 34, 3: 55, 4: 80, 5: 108 };
const BYTE_CAP = { 1: 17, 2: 32, 3: 53, 4: 78, 5: 106 };
// format bits for EC level L (01) + mask 0 (000), BCH(15,5), precomputed:
const FMT_L0 = 0b111011111000100;

// GF(256), primitive polynomial 0x11D
const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
(() => { let x = 1; for (let i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; } for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]; })();
const gmul = (a, b) => (a === 0 || b === 0) ? 0 : EXP[LOG[a] + LOG[b]];

function rsGenerator(deg) {
  let g = [1];
  for (let i = 0; i < deg; i++) {
    const a = EXP[i];
    const next = new Array(g.length + 1).fill(0);
    for (let j = 0; j < g.length; j++) {
      next[j + 1] ^= g[j];          // x * g
      next[j] ^= gmul(g[j], a);     // a^i * g
    }
    g = next;
  }
  return g;
}
function rsEncode(data, ecLen) {
  const g = rsGenerator(ecLen);                    // ascending: g[0]..g[ecLen], g[ecLen]=1
  const taps = g.slice(0, ecLen).reverse();        // descending non-leading coeffs
  const res = new Array(ecLen).fill(0);
  for (const b of data) {
    const factor = b ^ res[0];
    res.shift(); res.push(0);
    if (factor !== 0) for (let i = 0; i < ecLen; i++) res[i] ^= gmul(factor, taps[i]);
  }
  return res;
}

function encodeBytes(text) {
  const bytes = [...new TextEncoder().encode(text)];
  const v = Object.keys(BYTE_CAP).map(Number).find((k) => bytes.length <= BYTE_CAP[k]);
  if (!v) throw new Error("qr payload too long for v1-5 L");
  const bits = [];
  const push = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1); };
  push(0b0100, 4); push(bytes.length, 8);
  for (const b of bytes) push(b, 8);
  const capBits = DATA_CW[v] * 8;
  push(0, Math.min(4, capBits - bits.length));
  while (bits.length % 8) bits.push(0);
  const cw = [];
  for (let i = 0; i < bits.length; i += 8) { let x = 0; for (let j = 0; j < 8; j++) x = (x << 1) | bits[i + j]; cw.push(x); }
  const pads = [0xec, 0x11];
  while (cw.length < DATA_CW[v]) cw.push(pads[(cw.length - bits.length / 8) % 2]);
  return { v, cw: cw.slice(0, DATA_CW[v]) };
}

export function qrSvg(text, { modulePx = 1, dark = "#000", light = "#fff" } = {}) {
  const { v, cw } = encodeBytes(text);
  const all = cw.concat(rsEncode(cw, EC_BYTES[v]));
  const N = 4 * v + 17;
  // -1 unset, 0/1 modules; reserved tracks function patterns
  const m = Array.from({ length: N }, () => new Int8Array(N).fill(-1));
  const set = (r, c, val) => { if (r >= 0 && c >= 0 && r < N && c < N) { m[r][c] = val ? 1 : 0; } };
  const finder = (r0, c0) => {
    for (let r = -1; r <= 7; r++) for (let c = -1; c <= 7; c++) {
      const rr = r0 + r, cc = c0 + c;
      if (rr < 0 || cc < 0 || rr >= N || cc >= N) continue;
      const inner = r >= 0 && r <= 6 && c >= 0 && c <= 6;
      const on = inner && (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
      m[rr][cc] = on ? 1 : 0;
    }
  };
  finder(0, 0); finder(0, N - 7); finder(N - 7, 0);
  for (let i = 8; i < N - 8; i++) { m[6][i] = i % 2 === 0 ? 1 : 0; m[i][6] = i % 2 === 0 ? 1 : 0; } // timing
  if (v >= 2) { // single alignment (v<=5): the (last,last) center, last = N-7
    const a = N - 7;
    for (let r = -2; r <= 2; r++) for (let c = -2; c <= 2; c++) {
      const on = Math.max(Math.abs(r), Math.abs(c)) !== 1;
      m[a + r][a + c] = on ? 1 : 0;
    }
  }
  // format areas + dark module
  for (let i = 0; i <= 8; i++) { if (i !== 6) { setReserve(m, 8, i); setReserve(m, i, 8); } }
  for (let i = 0; i < 8; i++) setReserve(m, 8, N - 1 - i);
  for (let i = 0; i < 7; i++) setReserve(m, N - 1 - i, 8);
  m[N - 8][8] = 1;
  function setReserve(mat, r, c) { if (mat[r][c] === -1) mat[r][c] = 2; } // 2 = format-reserved

  // data placement: 2-col zigzag, skip timing col 6
  const stream = [];
  for (const b of all) for (let i = 7; i >= 0; i--) stream.push((b >> i) & 1);
  let idx = 0, up = true;
  for (let col = N - 1; col >= 1; col -= 2) {
    if (col === 6) col = 5;
    for (let step = 0; step < N; step++) {
      const row = up ? N - 1 - step : step;
      for (const c of [col, col - 1]) {
        if (m[row][c] !== -1 && m[row][c] !== 2) continue;
        if (m[row][c] === 2) continue;
        const bit = idx < stream.length ? stream[idx++] : 0;
        const masked = ((row + c) % 2 === 0) ? bit ^ 1 : bit; // mask 0
        m[row][c] = masked;
      }
    }
    up = !up;
  }
  // format bits, exact ISO placement convention (verified 2026-12-06 against a
  // reference-lib matrix: TL copy holds the MSB-first 15-bit string forward in
  // reading order; UR carries c[7..14] left->right; LL carries c[6..0] top->down)
  const FMT = "111011111000100"; // EC L (01) + mask 0 (000), BCH(15,5)
  const fb = (i) => FMT[i] === "1" ? 1 : 0;
  const tl = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
  for (let i = 0; i < 15; i++) { const [r, c] = tl[i]; m[r][c] = fb(i); }
  for (let k = 0; k <= 7; k++) m[8][N - 8 + k] = fb(7 + k);
  for (let j = 0; j <= 6; j++) m[N - 7 + j][8] = fb(6 - j);

  let d = "";
  for (let r = 0; r < N; r++) for (let c = 0; c < N; c++) if (m[r][c] === 1) d += `M${c * modulePx} ${r * modulePx}h${modulePx}v${modulePx}h-${modulePx}z`;
  const size = N * modulePx;
  const svg = `<rect width="${size}" height="${size}" fill="${light}"/><path d="${d}" fill="${dark}" style="shape-rendering:crispEdges"/>`;
  return { svg, size, modules: N, version: v };
}
