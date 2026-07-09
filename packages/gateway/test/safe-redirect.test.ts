// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, test } from "bun:test";
import { isSafeReturnUrl } from "../src/safe-redirect.js";

describe("isSafeReturnUrl (open-redirect guard)", () => {
  const dom = ".lab.example.com";

  test("allows same-site absolute + relative destinations", () => {
    expect(isSafeReturnUrl("https://grafana.lab.example.com/dash", dom)).toBe(true);
    expect(isSafeReturnUrl("https://lab.example.com/", dom)).toBe(true);
    expect(isSafeReturnUrl("/dashboards", dom)).toBe(true);
  });

  test("rejects off-site and sneaky destinations", () => {
    expect(isSafeReturnUrl("https://evil.com/", dom)).toBe(false);
    expect(isSafeReturnUrl("https://lab.example.com.evil.com/", dom)).toBe(false);
    expect(isSafeReturnUrl("//evil.com", dom)).toBe(false);
    expect(isSafeReturnUrl("javascript:alert(1)", dom)).toBe(false);
    expect(isSafeReturnUrl("", dom)).toBe(false);
    expect(isSafeReturnUrl(null, dom)).toBe(false);
  });
});
