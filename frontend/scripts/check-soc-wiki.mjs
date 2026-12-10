// Checks SDC's rule checker and data (src/lib/socWiki). Run: npm run socwiki:check
import { readFileSync, readdirSync } from "node:fs";
import ts from "typescript";
import { Core } from "../src/lib/socWiki/core.js";

// convert.ts, transpiled in memory; its "./core.js" import points at the real file.
const convertUrl = new URL("../src/lib/socWiki/convert.ts", import.meta.url);
const js = ts
  .transpileModule(readFileSync(convertUrl, "utf8"), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } })
  .outputText.replace('"./core.js"', JSON.stringify(new URL("./core.js", convertUrl).href));
const { convert, report } = await import("data:text/javascript," + encodeURIComponent(js));

const data = JSON.parse(readFileSync(new URL("../src/lib/socWiki/data.json", import.meta.url), "utf8"));
let bad = 0;
const ok = (cond, msg) => {
  if (!cond) {
    console.error("FAIL " + msg);
    bad++;
  }
};
const one = (text, fires = {}) => {
  const p = Core.parseRules(text);
  if (!p.rules) throw new Error(p.error);
  return convert(p.rules[0], fires);
};

// How the wiki's own samples convert
const ex2 = one(data.kql.ex2.query);
ok(ex2.mode === "Continuous (NRT)", "ex2 (LSASS, one Defender table) runs continuously");
ok(ex2.status !== "blocked", "ex2 isn't blocked");
ok(/^Every 1 hour, looking back 4 hours$/.test(one(data.kql.ex3.query).mode), "ex3 (join) runs hourly with a 4-hour lookback");
ok(one(data.kql.ex1.query).actions === null, "ex1 (Sentinel only) has no response actions");
ok(one("DeviceProcessEvents | project DeviceName").changes.some((c) => c.s === "fix" && /ReportId/.test(c.text)), "a project without ReportId needs a fix");
ok(one(data.kql.ex2.query, { contain: true }).auto.some((r) => r.recipe === "native"), "containment on Defender data uses native actions");
ok(one(data.kql.ex1.query, { emailRule: true }).auto.some((r) => r.recipe === "logicapp"), "email for one rule uses the Logic App recipe");

// An ARM export: the cross-workspace, alert-only rule is blocked; the LSASS rule converts
const arm = Core.parseRules(Core.sample()).rules;
ok(arm.length === 2, "the ARM sample holds two rules");
const first = convert(arm[0]);
ok(first.status === "blocked", "workspace() and incident creation off block the first rule");
ok(first.changes.some((c) => /Threshold/.test(c.text)), "the threshold is flagged");
ok(first.changes.some((c) => /MITRE tactics/.test(c.text)), "several tactics are flagged");
ok(first.auto.some((r) => r.need === "Automation on the old rule"), "an exported rule gets the rebuild-automation step");
ok(convert(arm[1]).status === "ready", "the second sample rule is ready to convert");
ok(/^## Sample: LSASS/.test(report(arm[1], convert(arm[1]))), "the Markdown report starts with the rule name");
ok(Core.parseRules('{"kind":"Fusion","properties":{"displayName":"Fusion"}}').rules?.[0]?.replaced === true, "Fusion has nothing to convert");
ok(!!Core.parseRules("{ broken").error, "broken JSON is reported");

// Every link the checker gives lands on an anchor that exists
const src = readdirSync(new URL("../src/components/socwiki/", import.meta.url)).map((f) => readFileSync(new URL("../src/components/socwiki/" + f, import.meta.url), "utf8")).join("\n");
const anchors = new Set([
  ...[...src.matchAll(/anchor="([\w-]+)"/g)].map((m) => m[1]),
  ...[...src.matchAll(/id="([\w-]+)"/g)].map((m) => m[1]),
  ...[...src.matchAll(/\["([\w-]+)", "[^"]*", "[^"]*", \[/g)].map((m) => m[1]), // KQL tips
  ...[...src.matchAll(/\["([\w-]+)", "[^"]*", "[^"]*", "\w*", \[/g)].map((m) => "cv-" + m[1]), // migration changes
  ...Object.keys(data.kql).map((k) => "q-" + k),
]);
const links = new Set();
const samples = [Core.sample(), ...Object.values(data.kql).map((q) => q.query)];
const all = { contain: true, emailRule: true, logicRule: true, perAlert: true, emailAll: true };
for (const text of samples)
  for (const rule of Core.parseRules(text).rules ?? [])
    if (!rule.replaced)
      for (const fires of [{}, all]) {
        const c = convert(rule, fires);
        [...c.changes, ...c.modeNotes].forEach((x) => x.link && links.add(x.link));
        c.auto.forEach((x) => x.recipe && links.add("#" + x.recipe));
        c.live.forEach(([, l]) => links.add(l));
      }
for (const l of links) ok(/^#s\d+$/.test(l) || l === "#kql" || anchors.has(l.slice(1)), `link ${l} has a target`);

// Data integrity
for (const [id, q] of Object.entries(data.kql)) ok(q.query.trim() && q.title, `query ${id} has a title and text`);
for (const m of src.matchAll(/<Kql id="(\w+)"/g)) ok(!!data.kql[m[1]], `query ${m[1]} is exported`);
for (const m of src.matchAll(/<Cite ids=\{\[([\d, ]+)\]\}/g)) for (const id of m[1].split(",")) ok(data.sources[id.trim()]?.url, `source S${id.trim()} exists`);

console.log(bad ? `${bad} check(s) failed` : `SDC checks passed (${links.size} checker links)`);
process.exit(bad ? 1 : 0);
