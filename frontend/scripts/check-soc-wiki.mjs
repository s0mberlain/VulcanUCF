// Checks the SOC wiki's rule checker and data (src/lib/socWiki). Run: npm run socwiki:check
import { readFileSync } from "node:fs";
import { Core } from "../src/lib/socWiki/core.js";

const data = JSON.parse(readFileSync(new URL("../src/lib/socWiki/data.json", import.meta.url), "utf8"));
let bad = 0;
const ok = (cond, msg) => {
  if (!cond) {
    console.error("FAIL " + msg);
    bad++;
  }
};
const one = (text, needs = {}) => {
  const p = Core.parseRules(text);
  if (!p.rules) throw new Error(p.error);
  return Core.assess(p.rules[0], needs);
};

// Recommendations for the wiki's own samples
ok(one(data.kql.ex2.query).rec.mode === "Continuous (NRT)", "ex2 (LSASS, one Defender table) runs continuously");
ok(one(data.kql.ex2.query).rec.engine === "cd", "ex2 is a custom detection");
ok(/^Every 1 hour, looking back 4 hours$/.test(one(data.kql.ex3.query).rec.mode), "ex3 (join) runs hourly with a 4-hour lookback");
ok(one(data.kql.ex1.query).rec.title === "Custom detection on Sentinel data", "ex1 is a custom detection on Sentinel data");
ok(one(data.kql.ex1.query, { logicRule: true }).rec.engine === "ar", "a Logic App for one Sentinel-only rule needs an analytics rule");
ok(one(data.kql.ex3.query, { nrt: true }).rec.title === "NRT analytics rule", "near real time with a join needs an NRT analytics rule");
ok(one(data.kql.ex2.query, { noWs: true }).rec.engine === "cd", "without a workspace it's a custom detection");
ok(one("DeviceProcessEvents | project DeviceName").cd.some((c) => c.s === "fix" && /ReportId/.test(c.text)), "a project without ReportId is flagged");

// An ARM export: the cross-workspace rule stays, the LSASS rule converts
const arm = Core.parseRules(Core.sample()).rules;
ok(arm.length === 2, "the ARM sample holds two rules");
ok(Core.checkRule(arm[0]).verdict === "keep", "workspace() and suppression keep the first rule an analytics rule");
ok(Core.assess(arm[1], {}).rec.engine === "cd", "the second sample rule converts");
ok(/^## Sample: LSASS/.test(Core.report(arm[1], Core.assess(arm[1], {}))), "the Markdown report starts with the rule name");
ok(Core.parseRules('{"kind":"Fusion","properties":{"displayName":"Fusion"}}').rules?.[0]?.replaced === true, "Fusion has nothing to convert");
ok(!!Core.parseRules("{ broken").error, "broken JSON is reported");

// Data integrity
for (const [id, q] of Object.entries(data.kql)) ok(q.query.trim() && q.title, `query ${id} has a title and text`);
const seen = new Set();
const walk = (id) => {
  if (data.tree.results[id]) return void seen.add(id);
  walk(data.tree.questions[id].onYes);
  walk(data.tree.questions[id].onNo);
};
walk(data.tree.start);
ok(seen.size === Object.keys(data.tree.results).length, "the decision tree reaches every result");
const cited = [...data.routes.flatMap((r) => r.sources), ...data.capabilities.rows.flatMap((r) => r.sources), ...data.tree.sources];
for (const id of cited) ok(data.sources[String(id)]?.url, `source S${id} exists`);
ok(data.routes.every((r) => /^R[1-6]$/.test(r.recipe)), "every automation route names a recipe R1–R6");

console.log(bad ? `${bad} check(s) failed` : "SOC wiki checks passed");
process.exit(bad ? 1 : 0);
