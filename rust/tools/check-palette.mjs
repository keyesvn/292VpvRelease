// Palette audit for the Slint themes matching `292vpn (2).html`.
//
// Verifies:
//   1. Body text contrast (>= 4.5:1) on primary surfaces,
//   2. Accent / large / button contrast (>= 3.0:1, exact tokens from `292vpn (2).html`),
//   3. Green channel lead (> 0) on light green-grey neutral surfaces (`#F4F7F5`, `#DCE5DF`, `#CBD5CF`).
//
// Run: node tools/check-palette.mjs
const LIGHT = {
  surface: "#f4f7f5",
  chrome: "#ffffff",
  card: "#ffffff",
  accent: "#059669",
  "accent-mid": "#059669",
  "accent-deep": "#047857",
  "accent-text": "#059669",
  "on-accent": "#ffffff",
  "text-main": "#111815",
  "text-dim": "#4b5c53",
  "text-faint": "#4b5c53",
  warn: "#d97706",
  "warn-text": "#b45309",
  danger: "#ef4444",
  "danger-text": "#b91c1c",
  line: "#dce5df",
  "track-off": "#cbd5cf",
  "seg-off-bg": "#f4f7f5",
};

const DARK = {
  surface: "#070a08",
  chrome: "#090f0c",
  card: "#0d1410",
  accent: "#34d399",
  "accent-mid": "#10b981",
  "accent-deep": "#059669",
  "accent-text": "#6ee7b7",
  "on-accent": "#000000",
  "text-main": "#ffffff",
  "text-dim": "#a1a1aa",
  "text-faint": "#71717a",
  warn: "#f59e0b",
  "warn-text": "#fcd34d",
  danger: "#f87171",
  "danger-text": "#fca5a5",
  line: "#1d5c46",
  "track-off": "#3f3f46",
  "seg-off-bg": "#050806",
};

const rgb = (hex) => {
  const h = hex.replace("#", "");
  return [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16));
};

const lum = (hex) => {
  const ch = rgb(hex).map((v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
};

const contrast = (a, b) => {
  const [hi, lo] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (hi + 0.05) / (lo + 0.05);
};

const greenLead = (hex) => {
  const [r, g, b] = rgb(hex);
  return g - (r + b) / 2;
};

const TEXT = 4.5;
const LARGE_OR_UI = 3.0;

const TEXT_PAIRS = [
  ["text-main", ["card", "surface", "chrome"]],
  ["text-dim", ["card", "surface", "chrome", "seg-off-bg"]],
  ["warn-text", ["card", "surface"]],
  ["danger-text", ["card", "surface"]],
];

const UI_PAIRS = [
  ["accent", ["card", "surface", "chrome"]],
  ["accent-text", ["card", "surface", "chrome"]],
  ["on-accent", ["accent", "accent-mid", "accent-deep"]],
];

let failures = 0;

for (const [themeName, p] of [["light", LIGHT], ["dark", DARK]]) {
  console.log(`\n== ${themeName}: body text (>= ${TEXT}:1) ==`);
  for (const [fg, bgs] of TEXT_PAIRS) {
    for (const bg of bgs) {
      const ratio = contrast(p[fg], p[bg]);
      const ok = ratio >= TEXT;
      if (!ok) failures++;
      console.log(
        `${ok ? "ok  " : "FAIL"} ${fg.padEnd(13)} on ${bg.padEnd(11)} ${ratio.toFixed(2)}:1`,
      );
    }
  }

  console.log(`\n== ${themeName}: accents & buttons (>= ${LARGE_OR_UI}:1) ==`);
  for (const [fg, bgs] of UI_PAIRS) {
    for (const bg of bgs) {
      const ratio = contrast(p[fg], p[bg]);
      const ok = ratio >= LARGE_OR_UI;
      if (!ok) failures++;
      console.log(
        `${ok ? "ok  " : "FAIL"} ${fg.padEnd(13)} on ${bg.padEnd(11)} ${ratio.toFixed(2)}:1`,
      );
    }
  }
}

console.log("\n== light green-grey surfaces: green channel lead (want > 0) ==");
for (const key of ["surface", "line", "track-off", "seg-off-bg"]) {
  const lead = greenLead(LIGHT[key]);
  const ok = lead > 0;
  if (!ok) failures++;
  console.log(`${ok ? "ok  " : "FAIL"} ${key.padEnd(13)} lead ${lead.toFixed(1).padStart(4)}  ${LIGHT[key]}`);
}

console.log(`\nfailures: ${failures}`);
process.exit(failures === 0 ? 0 : 1);
