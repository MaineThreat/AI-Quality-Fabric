// Visual assurance for generated diagrams: render every SVG in Chromium, fail if any text overflows its card,
// and write a PNG of each for human inspection.
//   node visual_check.mjs <out_dir> <svg>...
import { chromium } from "playwright";
import { readFileSync, mkdirSync } from "node:fs";
import { basename } from "node:path";

const [, , outDir, ...files] = process.argv;
mkdirSync(outDir, { recursive: true });
const browser = await chromium.launch();
const page = await browser.newPage({ deviceScaleFactor: Number(process.env.DSF || 1) });
let failures = 0;
for (const f of files) {
  const svg = readFileSync(f, "utf8");
  const vb = svg.match(/viewBox="0 0 (\d+) (\d+)"/);
  const [w, h] = [Number(vb[1]), Number(vb[2])];
  await page.setViewportSize({ width: w, height: h });
  await page.setContent(`<html><body style="margin:0">${svg}</body></html>`);
  const problems = await page.evaluate(() => {
    const out = [];
    for (const g of document.querySelectorAll("g[data-card]")) {
      const r = g.querySelector("rect").getBBox();
      for (const t of g.querySelectorAll("text")) {
        const b = t.getBBox();
        if (b.x < r.x + 2 || b.x + b.width > r.x + r.width - 2 || b.y < r.y + 1 || b.y + b.height > r.y + r.height - 1)
          out.push(`${g.dataset.card}: "${t.textContent}" overflows (${Math.round(b.x + b.width - (r.x + r.width))}px)`);
      }
    }
    const cards = [...document.querySelectorAll("g[data-card] > rect")].map((r) => r.getBBox());
    const hit = (a, b) => a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;
    for (const g of document.querySelectorAll("g[data-panel]")) {
      const r = g.querySelector("rect").getBBox(), t = g.querySelector("text");
      if (!t) continue;
      const b = t.getBBox();
      if (b.x + b.width > r.x + r.width - 4) out.push(`panel header "${t.textContent}" leaves its panel`);
      if (cards.some((c) => hit(b, c))) out.push(`panel header "${t.textContent}" is covered by a card`);
    }
    const root = document.querySelector("svg").viewBox.baseVal;
    for (const t of document.querySelectorAll("text")) {
      const b = t.getBBox();
      if (b.x < 0 || b.x + b.width > root.width) out.push(`"${t.textContent}" leaves the canvas`);
    }
    return out;
  });
  await page.screenshot({ path: `${outDir}/${basename(f, ".svg")}.png` });
  console.log(`${problems.length ? "FAIL" : "ok  "} ${f} (${w}x${h})`);
  for (const p of problems) console.log("     " + p);
  failures += problems.length;
}
await browser.close();
process.exit(failures ? 1 : 0);
