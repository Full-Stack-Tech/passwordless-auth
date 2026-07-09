// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useRef, type CSSProperties, type ClipboardEvent, type KeyboardEvent } from "react";

export interface OtpInputProps {
  /** Number of digits (email OTP and TOTP are both 6). */
  length?: number;
  /** Controlled value — the digits entered so far. */
  value: string;
  onChange: (value: string) => void;
  /** Fired once the last box is filled (drives auto-submit). */
  onComplete?: (value: string) => void;
  disabled?: boolean;
  autoFocus?: boolean;
  /** Accent colour for the focused box border. */
  accent?: string;
  /** Accessible label for the group. */
  ariaLabel?: string;
}

// Segmented one-time-code input. Paste-to-split, auto-advance, backspace nav,
// arrow-key movement, and `autocomplete="one-time-code"` so iOS/Android and
// browser email autofill can drop the code straight in. Dependency-free and
// controlled — the parent owns the string.
export function OtpInput(props: OtpInputProps) {
  const length = props.length ?? 6;
  const accent = props.accent ?? "#0f172a";
  const digits = props.value.replace(/\D/g, "").slice(0, length).split("");
  const refs = useRef<(HTMLInputElement | null)[]>([]);
  const prevValue = useRef(props.value);

  // Fire onComplete when the value transitions to a full code.
  useEffect(() => {
    const clean = props.value.replace(/\D/g, "").slice(0, length);
    if (clean.length === length && prevValue.current.replace(/\D/g, "").slice(0, length) !== clean) {
      props.onComplete?.(clean);
    }
    prevValue.current = props.value;
  }, [props.value, length]);

  useEffect(() => {
    if (props.autoFocus) refs.current[0]?.focus();
  }, [props.autoFocus]);

  const setAt = (index: number, digit: string) => {
    const next = digits.slice();
    next[index] = digit;
    // pad holes so index positions stay stable
    for (let i = 0; i < length; i++) if (next[i] === undefined) next[i] = "";
    props.onChange(next.join("").replace(/\s/g, ""));
  };

  const focusBox = (i: number) => {
    const clamped = Math.max(0, Math.min(length - 1, i));
    refs.current[clamped]?.focus();
    refs.current[clamped]?.select();
  };

  const onInput = (i: number, raw: string) => {
    const only = raw.replace(/\D/g, "");
    if (!only) {
      setAt(i, "");
      return;
    }
    // Typing/replacing a single box; if multiple chars arrived (autofill),
    // spread them from this box onward.
    if (only.length === 1) {
      setAt(i, only);
      if (i < length - 1) focusBox(i + 1);
    } else {
      const next = digits.slice();
      for (let k = 0; k < only.length && i + k < length; k++) next[i + k] = only[k]!;
      for (let k = 0; k < length; k++) if (next[k] === undefined) next[k] = "";
      props.onChange(next.join(""));
      focusBox(i + only.length);
    }
  };

  const onKeyDown = (i: number, e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Backspace") {
      e.preventDefault();
      if (digits[i]) setAt(i, "");
      else if (i > 0) {
        setAt(i - 1, "");
        focusBox(i - 1);
      }
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      focusBox(i - 1);
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      focusBox(i + 1);
    }
  };

  const onPaste = (i: number, e: ClipboardEvent<HTMLInputElement>) => {
    e.preventDefault();
    const pasted = e.clipboardData.getData("text").replace(/\D/g, "").slice(0, length - i);
    if (!pasted) return;
    const next = digits.slice();
    for (let k = 0; k < pasted.length; k++) next[i + k] = pasted[k]!;
    for (let k = 0; k < length; k++) if (next[k] === undefined) next[k] = "";
    props.onChange(next.join(""));
    focusBox(i + pasted.length);
  };

  return (
    <div style={S.group} role="group" aria-label={props.ariaLabel ?? "One-time code"}>
      {Array.from({ length }, (_, i) => (
        <input
          key={i}
          ref={(el) => {
            refs.current[i] = el;
          }}
          value={digits[i] ?? ""}
          onChange={(e) => onInput(i, e.target.value)}
          onKeyDown={(e) => onKeyDown(i, e)}
          onPaste={(e) => onPaste(i, e)}
          onFocus={(e) => e.target.select()}
          disabled={props.disabled}
          type="text"
          inputMode="numeric"
          autoComplete={i === 0 ? "one-time-code" : "off"}
          aria-label={`Digit ${i + 1} of ${length}`}
          maxLength={length}
          style={{ ...S.box, borderColor: digits[i] ? accent : "#e2e8f0" }}
          onFocusCapture={(e) => (e.currentTarget.style.borderColor = accent)}
          onBlur={(e) => (e.currentTarget.style.borderColor = digits[i] ? accent : "#e2e8f0")}
        />
      ))}
    </div>
  );
}

const S: Record<string, CSSProperties> = {
  group: { display: "flex", gap: 8, justifyContent: "center", margin: "12px 0" },
  box: {
    width: 44,
    height: 52,
    textAlign: "center",
    fontSize: 22,
    fontWeight: 600,
    borderRadius: 10,
    border: "1px solid #e2e8f0",
    outline: "none",
    boxSizing: "border-box",
    color: "#0f172a",
    background: "#fff",
    transition: "border-color .12s",
  },
};
