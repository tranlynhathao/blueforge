// Accessibility check of the built evidence site (site/dist) with axe-core in
// headless Chromium: light and dark colour scheme on a desktop viewport, and
// a phone-width viewport.
//
//   NODE_PATH=<dir with axe-core and playwright-core> node scripts/axe-check.mjs site/dist > axe.json
//
// Writes one JSON document to stdout: tool versions, every page checked and
// every violation (rule, impact, node count, first selectors). Exits 1 when
// any violation is serious or critical, 0 otherwise. Pages are opened from
// disk (file://); the site loads nothing from the network.
import { createRequire } from "node:module";
import { readdirSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const require = createRequire(join(process.env.NODE_PATH ?? process.cwd(), "noop.js"));
const { chromium } = require("playwright-core");
const axePath = require.resolve("axe-core/axe.min.js");
const axeVersion = require("axe-core/package.json").version;

const root = resolve(process.argv[2] ?? "site/dist");
const pages = [];
(function walk(dir) {
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p);
    else if (name.endsWith(".html")) pages.push(p);
  }
})(root);

const TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const browser = await chromium.launch();
const out = {
  axe_core: axeVersion,
  browser: `chromium ${browser.version()}`,
  tags: TAGS,
  pages_checked: pages.length,
  // desktop in both colour schemes, and a phone-width viewport (reflow)
  views: [
    { scheme: "light", width: 1280, height: 900 },
    { scheme: "dark", width: 1280, height: 900 },
    { scheme: "light", width: 390, height: 844 },
  ],
  totals: { critical: 0, serious: 0, moderate: 0, minor: 0 },
  results: [],
};
for (const { scheme, width, height } of out.views) {
  const context = await browser.newContext({ colorScheme: scheme, viewport: { width, height } });
  // Network is never needed: refuse anything that is not a local file.
  await context.route(/^(?!file:)/, (route) => route.abort());
  const page = await context.newPage();
  for (const file of pages) {
    await page.goto(pathToFileURL(file).href);
    await page.addScriptTag({ path: axePath });
    const res = await page.evaluate(
      async (tags) => await window.axe.run(document, { runOnly: { type: "tag", values: tags } }),
      TAGS,
    );
    const violations = res.violations.map((v) => ({
      rule: v.id,
      impact: v.impact,
      nodes: v.nodes.length,
      targets: v.nodes.slice(0, 3).map((n) => n.target.join(" ")),
    }));
    for (const v of violations) out.totals[v.impact] = (out.totals[v.impact] ?? 0) + v.nodes;
    out.results.push({ page: relative(root, file), scheme, width, passes: res.passes.length, violations });
  }
  await context.close();
}
await browser.close();
process.stdout.write(JSON.stringify(out, null, 2) + "\n");
process.exit(out.totals.critical + out.totals.serious > 0 ? 1 : 0);
