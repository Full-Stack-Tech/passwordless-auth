// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, test } from "bun:test";
import { encodeQr, qrToSvg } from "../src/qr.js";

// The encoder was validated exhaustively against `segno` (bit-for-bit on every
// function pattern, mask, and format string) and round-tripped through OpenCV's
// QR decoder for versions 1–10 — see git history / the scratchpad harness.
// These golden snapshots freeze that verified output so a regression can't slip
// the matrix without failing here.
const djb2 = (rows: boolean[][]) => {
  const s = rows.map((r) => r.map((b) => (b ? "1" : "0")).join("")).join("\n");
  let h = 5381;
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) >>> 0;
  return h;
};
const darkCount = (rows: boolean[][]) => rows.flat().filter(Boolean).length;

const GOLDEN = [
  { text: "A", version: 1, mask: 3, size: 21, dark: 226, hash: 3808924639 },
  { text: "HELLO WORLD", version: 1, mask: 4, size: 21, dark: 232, hash: 3679979845 },
  {
    text: "otpauth://totp/Archeon:jb@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Archeon&algorithm=SHA1&digits=6&period=30",
    version: 7,
    mask: 2,
    size: 45,
    dark: 1018,
    hash: 2753712231,
  },
];

describe("encodeQr golden snapshots", () => {
  for (const g of GOLDEN) {
    test(`${g.text.slice(0, 24)} → v${g.version}/m${g.mask}`, () => {
      const qr = encodeQr(g.text);
      expect(qr.version).toBe(g.version);
      expect(qr.mask).toBe(g.mask);
      expect(qr.size).toBe(g.size);
      expect(qr.modules.length).toBe(g.size);
      expect(darkCount(qr.modules)).toBe(g.dark);
      expect(djb2(qr.modules)).toBe(g.hash);
    });
  }
});

describe("encodeQr structure", () => {
  test("size follows 17 + 4·version", () => {
    expect(encodeQr("hi").size).toBe(21); // v1
  });

  test("finder patterns sit in all three corners", () => {
    const { modules, size } = encodeQr("otpauth://totp/x?secret=AB");
    const finderAt = (r0: number, c0: number) => {
      // the 7×7 finder: dark border ring + solid 3×3 centre
      for (let r = 0; r < 7; r++)
        for (let c = 0; c < 7; c++) {
          const onRing = r === 0 || r === 6 || c === 0 || c === 6;
          const inCore = r >= 2 && r <= 4 && c >= 2 && c <= 4;
          const expected = onRing || inCore;
          if (modules[r0 + r][c0 + c] !== expected) return false;
        }
      return true;
    };
    expect(finderAt(0, 0)).toBe(true);
    expect(finderAt(0, size - 7)).toBe(true);
    expect(finderAt(size - 7, 0)).toBe(true);
  });

  test("throws on payloads beyond version-10 capacity", () => {
    expect(() => encodeQr("x".repeat(250))).toThrow();
  });
});

describe("qrToSvg", () => {
  test("emits a self-contained svg with a quiet-zone background", () => {
    const svg = qrToSvg(encodeQr("A"), { size: 160 });
    expect(svg.startsWith("<svg")).toBe(true);
    expect(svg).toContain('width="160"');
    expect(svg).toContain("<rect");
    expect(svg).toContain("<path");
    expect(svg.endsWith("</svg>")).toBe(true);
  });
});
