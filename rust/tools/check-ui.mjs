// Sanity check for the Slint front end.
//
// Not a test framework. `slint-build` already type-checks the `.slint` file and
// every Rust property access against it, so this script only covers what the
// compiler cannot see: a `callback` that nothing in Rust ever handles (the view
// draws a button that does nothing when clicked) and a property that Rust reads
// but the view never writes or shows.
//
//   node tools/check-ui.mjs
//
// Exits non-zero on the first mismatch so it can gate a release build.
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const ui = join(root, "crates", "ui");

const slint = readFileSync(join(ui, "ui", "app.slint"), "utf8");
const rustFiles = readdirSync(join(ui, "src"))
  .filter((name) => name.endsWith(".rs"))
  .map((name) => readFileSync(join(ui, "src", name), "utf8"))
  .join("\n");

// ---- callbacks ------------------------------------------------------------
// Only the callbacks of `AppWindow` matter: components inside the file declare
// their own (`clicked`, `toggled`) and those are wired by the markup that
// instantiates them, not by Rust. Everything after the `AppWindow` declaration
// is therefore the only region searched.
const windowStart = slint.indexOf("export component AppWindow inherits Window");
if (windowStart < 0) {
  console.error("[LOI] không tìm thấy `AppWindow` trong app.slint");
  process.exit(1);
}
const windowBody = slint.slice(windowStart);

const callbacks = new Set(
  [...windowBody.matchAll(/^\s{4}callback\s+([a-z0-9-]+)\s*\(/gm)].map((m) => m[1]),
);

// Handlers are registered as `ui.on_<snake_case>(...)` or, for a global,
// `ui.global::<X>().on_...`. Normalising the callback name is enough: Slint
// lowercases and underscores it.
const handled = new Set(
  [...rustFiles.matchAll(/\.on_([a-z0-9_]+)\s*\(/g)].map((m) =>
    m[1].replace(/_/g, "-"),
  ),
);

// Tabs and the drag/minimize/close trio are wired in `main.rs`; everything else
// in `model.rs`. Both files are in the concatenation above.
const unhandled = [...callbacks].filter((name) => !handled.has(name));

// ---- properties -----------------------------------------------------------
// `in-out property <bool> auto-start: false;` -> "auto-start". Same scoping: the
// exported `Palette` global declares its own tokens and Rust does read those
// through `ui.global::<Palette>()`, but with a different accessor shape, so only
// the window's own properties are collected here.
const properties = new Set(
  [
    ...windowBody.matchAll(
      /^\s{4}(?:in|out|in-out)?\s*property\s*<[^>]+>\s*([a-z0-9-]+)/gm,
    ),
  ].map((m) => m[1]),
);

// `ui.set_auto_start(...)` / `ui.get_auto_start()` -> "auto-start".
const accessed = new Set(
  [...rustFiles.matchAll(/\bui\.(?:set|get)_([a-z0-9_]+)\s*\(/g)].map((m) =>
    m[1].replace(/_/g, "-"),
  ),
);

const unknown = [...accessed].filter((name) => !properties.has(name));

// ---- report ---------------------------------------------------------------
const problems = [];
if (callbacks.size === 0) problems.push("không đọc được callback nào từ app.slint");
if (properties.size === 0) problems.push("không đọc được property nào từ app.slint");
if (unhandled.length) {
  problems.push(`callback không có handler trong Rust: ${unhandled.join(", ")}`);
}
if (unknown.length) {
  problems.push(`Rust đọc property không có trong app.slint: ${unknown.join(", ")}`);
}

if (problems.length) {
  for (const problem of problems) console.error(`[LOI] ${problem}`);
  process.exit(1);
}

console.log(
  `[OK] Slint UI: ${properties.size} property, ${callbacks.size} callback, ` +
    `${handled.size} handler, ${accessed.size} truy cập từ Rust`,
);
