// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Minimal, dependency-free QR Code generator — byte mode, error-correction
// level M, versions 1–10. Written from scratch (RFC-free; follows ISO/IEC
// 18004) so the React package can render a TOTP enrollment QR without pulling
// in any third-party library. Ten versions is far more than an otpauth:// URI
// needs (v10-M holds 216 data codewords ≈ 213 bytes); we throw if a payload
// somehow overflows that.
//
// Output is a square boolean matrix — `true` = dark module. The caller draws it
// however it likes (we render an inline <svg> in TwoFactorSetup).

const MODE_BYTE = 0b0100;

// ---- GF(256) arithmetic (generator 0x11d, the QR field polynomial) ----------

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255]!;
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a]! + GF_LOG[b]!]!;
}

// ---- Reed–Solomon -----------------------------------------------------------

function rsGeneratorPoly(degree: number): number[] {
  let poly = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array<number>(poly.length + 1).fill(0);
    for (let j = 0; j < poly.length; j++) {
      const p = poly[j] ?? 0;
      next[j] = (next[j] ?? 0) ^ gfMul(p, 1);
      next[j + 1] = (next[j + 1] ?? 0) ^ gfMul(p, GF_EXP[i] ?? 0);
    }
    poly = next;
  }
  return poly; // length degree + 1, poly[0] === 1
}

function rsEncode(data: number[], ecLen: number): number[] {
  const gen = rsGeneratorPoly(ecLen);
  const res = new Array<number>(ecLen).fill(0);
  for (const b of data) {
    const factor = b ^ (res[0] ?? 0);
    res.shift();
    res.push(0);
    if (factor !== 0) for (let i = 0; i < ecLen; i++) res[i] = (res[i] ?? 0) ^ gfMul(gen[i + 1] ?? 0, factor);
  }
  return res;
}

// ---- Error-correction block structure for level M, versions 1–10 ------------
// [ecCodewordsPerBlock, [[numBlocks, dataCodewordsPerBlock], ...]]

const EC_M: Record<number, [number, [number, number][]]> = {
  1: [10, [[1, 16]]],
  2: [16, [[1, 28]]],
  3: [26, [[1, 44]]],
  4: [18, [[2, 32]]],
  5: [24, [[2, 43]]],
  6: [16, [[4, 27]]],
  7: [18, [[4, 31]]],
  8: [22, [[2, 38], [2, 39]]],
  9: [22, [[3, 36], [2, 37]]],
  10: [26, [[4, 43], [1, 44]]],
};

function ecInfo(version: number): [number, [number, number][]] {
  const info = EC_M[version];
  if (!info) throw new Error(`QR: unsupported version ${version}`);
  return info;
}

function totalDataCodewords(version: number): number {
  const [, groups] = ecInfo(version);
  return groups.reduce((sum: number, [n, d]) => sum + n * d, 0);
}

function charCountBits(version: number): number {
  return version <= 9 ? 8 : 16; // byte mode
}

// Alignment-pattern centre coordinates per version (empty for v1).
const ALIGN: Record<number, number[]> = {
  1: [],
  2: [6, 18],
  3: [6, 22],
  4: [6, 26],
  5: [6, 30],
  6: [6, 34],
  7: [6, 22, 38],
  8: [6, 24, 42],
  9: [6, 26, 46],
  10: [6, 28, 50],
};

// 18-bit version information (BCH) for versions 7–10.
const VERSION_INFO: Record<number, number> = {
  7: 0x07c94,
  8: 0x085bc,
  9: 0x09a99,
  10: 0x0a4d3,
};

// ---- bitstream --------------------------------------------------------------

function utf8Bytes(s: string): number[] {
  const out: number[] = [];
  for (const b of new TextEncoder().encode(s)) out.push(b);
  return out;
}

function pickVersion(byteLen: number): number {
  for (let v = 1; v <= 10; v++) {
    const capacityBits = totalDataCodewords(v) * 8;
    const needed = 4 + charCountBits(v) + 8 * byteLen;
    if (needed <= capacityBits) return v;
  }
  throw new Error("QR payload too large (max ~213 bytes at version 10-M).");
}

function buildCodewords(bytes: number[], version: number): number[] {
  const capacityBits = totalDataCodewords(version) * 8;
  const bits: number[] = [];
  const push = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1);
  };

  push(MODE_BYTE, 4);
  push(bytes.length, charCountBits(version));
  for (const b of bytes) push(b, 8);

  // Terminator (up to 4 zero bits, truncated if we're near capacity).
  push(0, Math.min(4, capacityBits - bits.length));
  // Pad to a byte boundary.
  while (bits.length % 8 !== 0) bits.push(0);

  const codewords: number[] = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | (bits[i + j] ?? 0);
    codewords.push(byte);
  }
  // Pad bytes alternate 0xEC / 0x11.
  const pad = [0xec, 0x11];
  let pi = 0;
  while (codewords.length < totalDataCodewords(version)) codewords.push(pad[pi++ % 2] ?? 0);
  return codewords;
}

// Split data codewords into blocks, append EC, then interleave (ISO 18004 §8.6).
function interleave(dataCodewords: number[], version: number): number[] {
  const [ecPerBlock, groups] = ecInfo(version);
  const blocks: { data: number[]; ec: number[] }[] = [];
  let offset = 0;
  for (const [numBlocks, dataPerBlock] of groups) {
    for (let b = 0; b < numBlocks; b++) {
      const data = dataCodewords.slice(offset, offset + dataPerBlock);
      offset += dataPerBlock;
      blocks.push({ data, ec: rsEncode(data, ecPerBlock) });
    }
  }
  const result: number[] = [];
  const maxData = Math.max(...blocks.map((b) => b.data.length));
  for (let i = 0; i < maxData; i++) for (const blk of blocks) if (i < blk.data.length) result.push(blk.data[i] ?? 0);
  for (let i = 0; i < ecPerBlock; i++) for (const blk of blocks) result.push(blk.ec[i] ?? 0);
  return result;
}

// ---- matrix -----------------------------------------------------------------

type Grid = { size: number; mods: Int8Array; fn: Uint8Array }; // mods: -1 unset / 0 / 1

function makeGrid(size: number): Grid {
  return { size, mods: new Int8Array(size * size).fill(-1), fn: new Uint8Array(size * size) };
}
const idx = (g: Grid, r: number, c: number) => r * g.size + c;
function setModule(g: Grid, r: number, c: number, dark: boolean, isFn: boolean) {
  g.mods[idx(g, r, c)] = dark ? 1 : 0;
  if (isFn) g.fn[idx(g, r, c)] = 1;
}

function placeFinder(g: Grid, r: number, c: number) {
  for (let dr = -1; dr <= 7; dr++) {
    for (let dc = -1; dc <= 7; dc++) {
      const rr = r + dr;
      const cc = c + dc;
      if (rr < 0 || rr >= g.size || cc < 0 || cc >= g.size) continue;
      const inRing = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const dark =
        inRing &&
        ((dr === 0 || dr === 6 || dc === 0 || dc === 6) || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
      setModule(g, rr, cc, dark, true);
    }
  }
}

function placeFunctionPatterns(g: Grid, version: number) {
  const n = g.size;
  // Timing patterns.
  for (let i = 0; i < n; i++) {
    if (g.fn[idx(g, 6, i)] === 0) setModule(g, 6, i, i % 2 === 0, true);
    if (g.fn[idx(g, i, 6)] === 0) setModule(g, i, 6, i % 2 === 0, true);
  }
  // Finder patterns + separators (separators fall out of placeFinder's -1..7 loop).
  placeFinder(g, 0, 0);
  placeFinder(g, 0, n - 7);
  placeFinder(g, n - 7, 0);

  // Alignment patterns. Every centre-pair gets one EXCEPT the three that collide
  // with the finder patterns: (first,first), (first,last), (last,first). Note we
  // must NOT skip patterns merely because their centre lies on a timing line
  // (e.g. row/col 6) — those are drawn and overwrite the timing modules.
  const centres = ALIGN[version] ?? [];
  const last = centres.length - 1;
  for (let i = 0; i < centres.length; i++) {
    for (let j = 0; j < centres.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) continue;
      const r = centres[i];
      const c = centres[j];
      if (r === undefined || c === undefined) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          setModule(g, r + dr, c + dc, dark, true);
        }
      }
    }
  }

  // Dark module.
  setModule(g, 4 * version + 9, 8, true, true);

  // Reserve format-info areas (filled later; mark as function so data skips them).
  for (let i = 0; i < 9; i++) {
    if (g.fn[idx(g, 8, i)] === 0) setModule(g, 8, i, false, true);
    if (g.fn[idx(g, i, 8)] === 0) setModule(g, i, 8, false, true);
  }
  for (let i = 0; i < 8; i++) {
    setModule(g, 8, n - 1 - i, false, true);
    setModule(g, n - 1 - i, 8, false, true);
  }

  // Reserve version-info areas for v7+.
  if (version >= 7) {
    for (let i = 0; i < 18; i++) {
      const a = Math.floor(i / 3);
      const b = i % 3;
      setModule(g, n - 11 + b, a, false, true);
      setModule(g, a, n - 11 + b, false, true);
    }
  }
}

function placeData(g: Grid, codewords: number[]) {
  const n = g.size;
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  const bitAt = (i: number) => (i < totalBits ? ((codewords[i >> 3] ?? 0) >> (7 - (i & 7))) & 1 : 0);

  let upward = true;
  for (let col = n - 1; col > 0; col -= 2) {
    if (col === 6) col--; // skip the vertical timing column
    for (let i = 0; i < n; i++) {
      const row = upward ? n - 1 - i : i;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (g.fn[idx(g, row, c)] === 1) continue;
        g.mods[idx(g, row, c)] = bitAt(bitIdx++) as 0 | 1;
      }
    }
    upward = !upward;
  }
}

function maskBit(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function applyMask(g: Grid, mask: number) {
  for (let r = 0; r < g.size; r++) {
    for (let c = 0; c < g.size; c++) {
      const p = idx(g, r, c);
      if (g.fn[p] === 1) continue;
      if (maskBit(mask, r, c)) g.mods[p] = g.mods[p]! ^ 1;
    }
  }
}

// BCH(15,5) format info, level M = 0b00.
function formatBits(mask: number): number {
  const data = (0b00 << 3) | mask;
  let rem = data << 10;
  for (let i = 14; i >= 10; i--) if ((rem >> i) & 1) rem ^= 0x537 << (i - 10);
  return ((data << 10) | rem) ^ 0x5412;
}

function placeFormat(g: Grid, mask: number) {
  const n = g.size;
  const bits = formatBits(mask);
  const bit = (i: number) => ((bits >> i) & 1) as 0 | 1; // LSB-indexed

  // Copy 1 — around the top-left finder.
  // Vertical strip (column 8), skipping the timing row.
  for (let r = 0; r <= 5; r++) g.mods[idx(g, r, 8)] = bit(r); // bits 0..5
  g.mods[idx(g, 7, 8)] = bit(6);
  g.mods[idx(g, 8, 8)] = bit(7);
  // Horizontal strip (row 8), skipping the timing column.
  g.mods[idx(g, 8, 7)] = bit(8);
  g.mods[idx(g, 8, 5)] = bit(9);
  g.mods[idx(g, 8, 4)] = bit(10);
  g.mods[idx(g, 8, 3)] = bit(11);
  g.mods[idx(g, 8, 2)] = bit(12);
  g.mods[idx(g, 8, 1)] = bit(13);
  g.mods[idx(g, 8, 0)] = bit(14);

  // Copy 2 — split along the right and bottom edges.
  for (let j = 0; j <= 7; j++) g.mods[idx(g, 8, n - 8 + j)] = bit(7 - j); // bits 7..0
  for (let k = 0; k <= 6; k++) g.mods[idx(g, n - 7 + k, 8)] = bit(8 + k); // bits 8..14
  g.mods[idx(g, n - 8, 8)] = 1; // fixed dark module
}

function placeVersionInfo(g: Grid, version: number) {
  if (version < 7) return;
  const n = g.size;
  const info = VERSION_INFO[version];
  if (info === undefined) return;
  for (let i = 0; i < 18; i++) {
    const b = ((info >> i) & 1) as 0 | 1;
    const a = Math.floor(i / 3);
    const m = i % 3;
    g.mods[idx(g, n - 11 + m, a)] = b;
    g.mods[idx(g, a, n - 11 + m)] = b;
  }
}

// ---- mask penalty scoring (ISO 18004 §8.8.2) --------------------------------

function penalty(g: Grid): number {
  const n = g.size;
  const at = (r: number, c: number): number => g.mods[idx(g, r, c)]!;
  let score = 0;

  // Rule 1: runs of 5+ same-colour modules in a row/column.
  for (let r = 0; r < n; r++) {
    let runC = 1, runR = 1;
    for (let c = 1; c < n; c++) {
      if (at(r, c) === at(r, c - 1)) { runC++; if (runC === 5) score += 3; else if (runC > 5) score++; }
      else runC = 1;
      if (at(c, r) === at(c - 1, r)) { runR++; if (runR === 5) score += 3; else if (runR > 5) score++; }
      else runR = 1;
    }
  }

  // Rule 2: 2×2 blocks of the same colour.
  for (let r = 0; r < n - 1; r++)
    for (let c = 0; c < n - 1; c++) {
      const v = at(r, c);
      if (v === at(r, c + 1) && v === at(r + 1, c) && v === at(r + 1, c + 1)) score += 3;
    }

  // Rule 3: finder-like 1:1:3:1:1 patterns (with 4 light modules) in rows/cols.
  const p1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
  const p2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
  const matches = (get: (i: number) => number, start: number, pat: number[]) => {
    for (let k = 0; k < pat.length; k++) if (get(start + k) !== pat[k]) return false;
    return true;
  };
  for (let r = 0; r < n; r++)
    for (let c = 0; c <= n - 11; c++) {
      if (matches((i) => at(r, i), c, p1) || matches((i) => at(r, i), c, p2)) score += 40;
      if (matches((i) => at(i, r), c, p1) || matches((i) => at(i, r), c, p2)) score += 40;
    }

  // Rule 4: overall dark/light balance.
  let dark = 0;
  for (let i = 0; i < g.mods.length; i++) if (g.mods[i] === 1) dark++;
  const percent = (dark * 100) / (n * n);
  const k = Math.floor(Math.abs(percent - 50) / 5);
  score += k * 10;

  return score;
}

// ---- public API -------------------------------------------------------------

export interface QrResult {
  size: number;
  version: number;
  mask: number;
  /** Row-major; `true` = dark module. */
  modules: boolean[][];
}

/** Build the final matrix from an interleaved codeword stream. Exposed for
 *  testing (drive it with known codeword vectors); `encodeQr` is the real API. */
export function buildMatrix(finalCodewords: number[], version: number, forceMask?: number): QrResult {
  const size = 17 + 4 * version;
  const base = makeGrid(size);
  placeFunctionPatterns(base, version);
  placeData(base, finalCodewords);
  placeVersionInfo(base, version);

  const masks = forceMask === undefined ? [0, 1, 2, 3, 4, 5, 6, 7] : [forceMask];
  let best: Grid | null = null;
  let bestMask = 0;
  let bestScore = Infinity;
  for (const mask of masks) {
    const g = makeGrid(size);
    g.mods.set(base.mods);
    g.fn.set(base.fn);
    applyMask(g, mask);
    placeFormat(g, mask);
    const s = forceMask === undefined ? penalty(g) : 0;
    if (s < bestScore) {
      bestScore = s;
      best = g;
      bestMask = mask;
    }
  }

  const g = best!;
  const modules: boolean[][] = [];
  for (let r = 0; r < size; r++) {
    const row: boolean[] = [];
    for (let c = 0; c < size; c++) row.push(g.mods[idx(g, r, c)] === 1);
    modules.push(row);
  }
  return { size, version, mask: bestMask, modules };
}

/** Encode `text` as a byte-mode, level-M QR code and return its module matrix. */
export function encodeQr(text: string): QrResult {
  const bytes = utf8Bytes(text);
  const version = pickVersion(bytes.length);
  const dataCodewords = buildCodewords(bytes, version);
  const finalCodewords = interleave(dataCodewords, version);
  return buildMatrix(finalCodewords, version);
}

/** Render a QR matrix as a self-contained SVG string (crisp at any size). */
export function qrToSvg(qr: QrResult, opts: { size?: number; margin?: number; dark?: string; light?: string } = {}): string {
  const quiet = opts.margin ?? 4;
  const dim = qr.size + quiet * 2;
  const px = opts.size ?? 200;
  const dark = opts.dark ?? "#0f172a";
  const light = opts.light ?? "#ffffff";
  let path = "";
  for (let r = 0; r < qr.size; r++) {
    for (let c = 0; c < qr.size; c++) {
      if (qr.modules[r]?.[c]) path += `M${c + quiet} ${r + quiet}h1v1h-1z`;
    }
  }
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" width="${px}" height="${px}" viewBox="0 0 ${dim} ${dim}" shape-rendering="crispEdges">` +
    `<rect width="${dim}" height="${dim}" fill="${light}"/>` +
    `<path d="${path}" fill="${dark}"/>` +
    `</svg>`
  );
}
