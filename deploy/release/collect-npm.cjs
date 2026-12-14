const fs = require("fs"), path = require("path");
const base = "/app/node_modules/.pnpm";
const out = [];
for (const d of fs.readdirSync(base)) {
  if (d === "node_modules" || d.startsWith(".")) continue;
  const nm = path.join(base, d, "node_modules");
  if (!fs.existsSync(nm)) continue;
  // the package this folder is for: the directory whose name matches the prefix of d
  const want = d.replace(/\+/g, "/").replace(/@[^@]+$/, "").replace(/\(.*$/, "").replace(/_.*$/, "");
  const candidates = [];
  for (const e of fs.readdirSync(nm)) {
    if (e.startsWith("@")) for (const s of fs.readdirSync(path.join(nm, e))) candidates.push(e + "/" + s);
    else candidates.push(e);
  }
  const hit = candidates.find((c) => c === want) || candidates.find((c) => d.replace(/\+/g, "/").startsWith(c + "@"));
  if (!hit) continue;
  try {
    const pj = JSON.parse(fs.readFileSync(path.join(nm, hit, "package.json"), "utf8"));
    const lic = typeof pj.license === "string" ? pj.license : pj.license?.type ?? (Array.isArray(pj.licenses) ? pj.licenses.map((l) => l.type).join(" OR ") : "");
    const files = fs.readdirSync(path.join(nm, hit));
    out.push({ name: pj.name, version: pj.version, license: lic || "", homepage: pj.homepage || (typeof pj.repository === "string" ? pj.repository : pj.repository?.url) || "", native: files.some((f) => f === "binding.gyp" || f === "prebuilds" || f === "build") });
  } catch (e) { /* skip */ }
}
const seen = new Set(); const uniq = out.filter((p) => { const k = p.name + "@" + p.version; if (seen.has(k)) return false; seen.add(k); return true; }).sort((a, b) => (a.name + a.version).localeCompare(b.name + b.version));
console.log(JSON.stringify(uniq));
