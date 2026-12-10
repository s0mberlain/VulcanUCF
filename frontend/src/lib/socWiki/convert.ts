// SDC rule checker: what a rule needs to become a Defender XDR custom detection.
// Reading the KQL (tables, returned columns, operators) is the SOC wiki's core.js; the advice is here.
// Facts come from the wiki's brief (Microsoft Learn); links are SDC anchors resolved by links.ts.
import { Core } from "./core.js";
import type { Analysis, AutomationStep, CheckItem, CheckState, ResponseAction, Rule } from "./core.js";

/** What should happen when the custom detection fires (toggles on the checker). */
export interface Fires {
  contain?: boolean;
  emailRule?: boolean;
  logicRule?: boolean;
  perAlert?: boolean;
  emailAll?: boolean;
}
export type FireKey = keyof Fires;

/** ready: convert as it is; changes: edit first; blocked: something custom detections can't do yet. */
export type Status = "ready" | "changes" | "blocked";

export interface Conversion {
  a: Analysis;
  status: Status;
  /** how it runs as a custom detection */
  mode: string;
  modeNotes: CheckItem[];
  changes: CheckItem[];
  /** null: Sentinel-only data, no documented response actions */
  actions: ResponseAction[] | null;
  auto: AutomationStep[];
  live: [string, string][];
}

const PERM = "Sentinel needs Automation Contributor on the playbook’s resource group.";

export function convert(rule: Rule, fires: Fires = {}): Conversion {
  const p = (rule.props || {}) as Record<string, any>;
  const a = Core.analyze(String(p.query || ""));
  const cont = Core.continuous(a);
  const defData = a.def.length > 0;
  const existing = !rule.queryOnly;
  const isNrt = /nrt/i.test(rule.kind || "");
  const st = (names: string[]) => Core.colState(a.out, names);
  const names = (list: { name: string }[]) => list.map((t) => t.name).join(", ");
  const ents = Core.entities(a.out);
  const entTxt = ents.map((e) => e.type + " (" + e.cols.map((c) => "`" + c + "`").join(", ") + ")").join(", ");

  // 1. How it runs.
  const freq = Core.minutes(p.queryFrequency);
  const period = Core.minutes(p.queryPeriod);
  const modeNotes: CheckItem[] = [];
  const N = (text: string, link = "#schedule") => modeNotes.push({ s: "tip", text, link });
  let mode: string;
  if (cont.ok) {
    mode = "Continuous (NRT)";
    N("One table and simple filters: it checks events as they stream in.");
  } else if (defData) {
    const pick = Core.CD_SCHED.find((s) => s[0] >= (freq || 60)) || Core.CD_SCHED[3]!;
    mode = "Every " + Core.human(pick[0]) + ", looking back " + pick[2];
    N("Not continuous: it " + cont.no.join(", ") + ". On Defender data the schedules are 1, 3, 12 or 24 hours with a fixed lookback.");
    if (isNrt || (freq && freq < 60)) N("The analytics rule ran " + (isNrt ? "every minute" : "every " + Core.human(freq!)) + "; the fastest schedule here is hourly.");
    if (period && pick[1] !== period) N("Lookback changes from " + Core.human(period) + " to " + pick[2] + ": counts and joins see a different window.", "#effects");
  } else {
    mode = freq ? "Every " + Core.human(freq) + (period ? ", looking back " + Core.human(period) : "") : "Every 5 minutes to 14 days";
    if (a.tables.length) N("Not continuous: it " + cont.no.join(", ") + ".");
    N("On Sentinel-only data you choose the frequency (5 minutes to 14 days) and the lookback. {PREVIEW}");
  }
  if (cont.summarize && cont.no.length === 1)
    N("Only `summarize` stops it running continuously, and Microsoft’s pages disagree on that. Check whether the wizard offers Continuous. {DOCS-DISAGREE}");

  // 2. What to change.
  const changes: CheckItem[] = [];
  const C = (s: CheckState, text: string, link = "") => changes.push({ s, text, link });
  if (a.ops.workspace) C("block", "`workspace()`: cross-workspace queries aren’t available in custom detections yet. {PLANNED} Rewrite against local tables.", "#cv-ws");
  if (existing) {
    const ic = p.incidentConfiguration || {};
    if (ic.createIncident === false) C("block", "Incident creation is off. Custom detections have no alert-only mode.", "#cv-suppress");
    if (p.suppressionEnabled === true) C("fix", "Suppression is on. No equivalent: tighten the query, or resolve known-benign alerts with automation.", "#cv-suppress");
    if (Array.isArray(p.tactics) && p.tactics.length > 1) C("fix", p.tactics.length + " MITRE tactics. A custom detection takes one: pick the most relevant, or split into two detections.", "#cv-tactics");
    const op = p.triggerOperator, th = p.triggerThreshold;
    if ((op !== undefined && !/^(GreaterThan|gt)$/i.test(String(op))) || (th !== undefined && Number(th) !== 0))
      C("fix", "Threshold “" + (op || "GreaterThan") + " " + (th ?? 0) + "”. No threshold setting: count in the query.", "#cv-threshold");
    const ado = p.alertDetailsOverride || {};
    if (ado.alertSeverityColumnName || ado.alertTacticsColumnName) C("fix", "Severity or tactics come from the results. Only the title and description take dynamic values; move the rest into custom details.", "#cv-details");
    const ph = (s: unknown) => (String(s || "").match(/\{\{\s*\w+\s*\}\}/g) || []).length;
    if (ph(ado.alertDisplayNameFormat) > 3 || ph(ado.alertDescriptionFormat) > 3) C("fix", "More than three `{{Column}}` placeholders in the title or description. Trim to three each.", "#cv-details");
    const cdet = p.customDetails && typeof p.customDetails === "object" ? Object.keys(p.customDetails).length : 0;
    if (cdet > 20) C("fix", cdet + " custom details. Keep at most 20 (4 KB per alert).", "#cv-details");
    if (/AlertPerResult/i.test(String((p.eventGroupingSettings || {}).aggregationKind || "")))
      C("tip", "One alert per result today. In a custom detection, results with identical entities and details merge into one alert.", "#effects");
    if ((ic.groupingConfiguration || {}).enabled === true) C("check", "Custom incident grouping is preview in custom detections. Test it in your tenant. {PREVIEW}");
  }
  const time = st(["Timestamp", "TimeGenerated"]);
  if (time === "no") C("fix", "Return `Timestamp` or `TimeGenerated`, or the alert gets the lookback time instead of the event time.", "#cols");
  else C("ok", time === "yes" ? "Returns a time column." : "The time column passes through. Keep it if you add a `project`.");
  if (defData) {
    const r = st(["ReportId"]);
    if (r === "no") C("fix", "Return `ReportId`. After a `summarize`, keep one real event with `arg_max(Timestamp, ReportId)`.", "#cv-threshold");
    else C("ok", r === "yes" ? "Returns `ReportId`." : "`ReportId` passes through. Keep it if you add a `project`.");
    if (a.areas.includes("endpoint")) {
      const d = st(["DeviceId"]);
      if (d === "no") C("fix", "Return `DeviceId`: endpoint tables and device actions need it.", "#cols");
      else C("ok", "`DeviceId` " + (d === "yes" ? "is returned." : "passes through."));
    }
  }
  if (a.ops.adx) C("fix", "`adx()` or `arg()`: check the limits for Sentinel data in Advanced Hunting.", "#s13");
  if (a.cf.length) C("fix", "`_CF` columns (" + a.cf.join(", ") + ") exist only in the workspace copy. Calculate the value in the query.", "#cv-cf");
  if (a.functions.length) C("check", "Calls " + a.functions.join(", ") + ". Recreate workspace functions as Advanced Hunting functions, nested logic inlined.", "#cv-functions");
  else if (a.sen.some((t) => !t.known)) C("check", "If " + names(a.sen.filter((t) => !t.known)) + " is a workspace function, recreate it as an Advanced Hunting function.", "#cv-functions");
  if (a.asim.length) C("ok", "ASIM parsers (" + a.asim.join(", ") + ") work as they are.");
  if (a.ops.watchlist) C(isNrt ? "fix" : "tip", "Watchlists work on a schedule, not in a continuous rule. Drop the lookup, or run on a schedule.", "#cv-watchlist");
  if (a.timeFilter) C("tip", "`" + a.timeFilter + " > ago(…)` repeats the lookback. Remove it, or filter on `ingestion_time()`.", "#cv-time");
  if (defData && a.ops.count && !a.ops.ingestion && !a.ops.binTime && !cont.ok)
    C("tip", "Counts run over the whole lookback (4 hours on an hourly rule). Group by `bin(Timestamp, 1h)` or filter on `ingestion_time() > ago(1h)`.", "#q-r_threshold");
  if (a.ops.count) C("tip", "Keep counts out of the title and custom details, or every run raises a new alert.", "#effects");
  if (defData) C(ents.length || !a.out.known ? "ok" : "fix", "Entities map automatically from identifier columns" + (ents.length ? ": " + entTxt : " such as `DeviceId`, `AccountSid` or `AccountUpn`") + ".", "#cv-entities");
  else if (a.sen.length) C("check", "Map entities by hand on Sentinel data, up to four identifier pairs each. {PREVIEW}" + (ents.length ? " Candidates: " + entTxt + "." : ""), "#cv-entities");
  if (fires.contain && !defData) C("fix", "Response actions are documented for Defender data only. Join a Defender table that returns the action’s columns, or use a playbook.", "#actions");

  const status: Status = changes.some((c) => c.s === "block") ? "blocked" : changes.some((c) => c.s === "fix") ? "changes" : "ready";

  // 3. Response actions the returned columns allow.
  const both = (x: string, y: string) => (x === "no" || y === "no" ? "no" : x === "pass" || y === "pass" ? "pass" : "yes");
  const best = (x: string, y: string) => (x === "yes" || y === "yes" ? "yes" : x === "pass" || y === "pass" ? "pass" : "no");
  const sid = Core.colMatch(a.out, /Sid$/);
  const actions: ResponseAction[] | null = defData
    ? ([
        ["Device", "Isolate · Collect investigation package · Antivirus scan · Investigate · Restrict app execution", "`DeviceId`", st(["DeviceId"]), "Only devices in the rule’s device scope."],
        ["File", "Quarantine file", "`SHA1` or `SHA256`", st(["SHA1", "SHA256"]), ""],
        ["User", "Disable user · Reset authentication", "A SID column such as `AccountSid`", sid, ""],
        ["User", "Mark user as compromised", "`AccountObjectId` or a SID", best(st(["AccountObjectId"]), sid), "Sets Entra ID risk to high."],
        ["Email", "Move or delete the message", "`NetworkMessageId` and `RecipientEmailAddress`", both(st(["NetworkMessageId"]), st(["RecipientEmailAddress"])), ""],
      ] as const).map(([entity, acts, needs, state, note]) => ({ entity, acts, needs, state: state as ResponseAction["state"], note }))
    : null;

  // 4. Automation to build for the custom detection.
  const auto: AutomationStep[] = [];
  const P = (need: string, route: string, recipe: string, steps: string[] = [], caveats: string[] = []) => auto.push({ need, route, recipe, steps, caveats });
  if (fires.contain) {
    if (defData)
      P("Contain", "Tick the actions in the wizard’s automated actions step. No automation rule or playbook.", "native",
        actions!.some((x) => x.state === "yes") ? actions!.filter((x) => x.state === "yes").map((x) => x.acts) : ["Return the columns for the actions you want (Response actions above)."],
        ["Pilot it without actions first.", "No notification email when an action runs.", "What ran: the rule’s Triggered actions."]);
    else P("Contain", "Broad incident automation rule → Logic App that filters on the alert title and acts through the Defender APIs.", "logicapp", [], [PERM]);
  }
  if (fires.emailRule || fires.logicRule) {
    if (fires.emailRule)
      P("Email, no code", "Defender incident email notifications, detection source Custom detection. {COMMUNITY}", "email", [], ["Per severity, not per rule: every custom detection at that severity mails the same list."]);
    P(fires.logicRule ? "Logic App for this rule" : "Email for exactly this rule", "Broad automation rules → the Logic App filters on the alert title.", "logicapp",
      ["Give the rule a fixed alert-title prefix, such as `[CD-Phish-01]`.", "Rule A: When incident is created → Run playbook.", "Rule B: When incident is updated · Alerts (added) → same playbook.", "In the Logic App, act only when an alert title has the prefix; tag the incident so it runs once."],
      ["Match the alert title, never the incident title.", "Allow up to about 10 minutes.", PERM]);
  }
  if (fires.perAlert)
    P("Playbook per alert", "Enhanced alert trigger → generated playbook. {PREVIEW}", "per-alert", [], ["The classic alert trigger fires only for Sentinel alerts.", "Generated playbooks are Python, not Logic Apps."]);
  if (fires.emailAll) P("Email for every incident", "Defender incident email notifications. No playbook.", "email");
  if (existing)
    P("Automation on the old rule", "Rebuild it before you switch the analytics rule off.", "logicapp",
      ["Automation rules that name the analytics rule won’t match the custom detection.", "Alert-trigger playbooks never receive custom detection alerts."]);
  if (!auto.length) P("Nothing ticked", "Alerts land in the incident queue." + (defData ? " Tick Contain to see the native actions." : ""), "");

  // 5. Before go-live.
  const live: [string, string][] = [
    ["Run the query in Advanced Hunting first.", "#kql"],
    ["Saving runs it over the last 30 days: expect a burst of old alerts.", "#effects"],
  ];
  if (fires.contain && defData) live.push(["Pilot without response actions, then turn them on.", "#actions"]);
  if (existing) live.push(["Run old and new side by side (the migration tool tags the new alerts {PREVIEW}), then turn the analytics rule off.", "#steps"]);
  if (existing && defData) live.push(["Keep sending Defender tables to Sentinel until every rule that reads them is converted.", "#steps"]);
  live.push(["Watch Last run status under Hunting › Custom detection rules: there’s no health table yet.", "#monitor"]);

  return { a, status, mode, modeNotes, changes, actions, auto, live };
}

export const STATUS_LABEL: Record<Status, string> = { ready: "Ready to convert", changes: "Needs changes", blocked: "Blocked" };

/** The result as Markdown, for a ticket or the rule's notes. */
export function report(rule: Rule, c: Conversion): string {
  const FL: Record<string, string> = { PREVIEW: "preview", "DOCS-DISAGREE": "docs disagree", COMMUNITY: "community source", PLANNED: "planned" };
  const t = (s: string) => s.replace(/\s*\{([A-Z-]+)\}/g, (_m, k: string) => (FL[k] ? " (" + FL[k] + ")" : ""));
  const MK: Record<CheckState, string> = { ok: "[x]", fix: "[ ] FIX", block: "[ ] BLOCKED", tip: "- TIP", check: "- CHECK" };
  const ST = { yes: "ready", pass: "check the column passes through", no: "missing column" };
  const L = ["## " + rule.name, "", "**Status:** " + STATUS_LABEL[c.status], "**Runs:** " + c.mode];
  c.modeNotes.forEach((n) => L.push("- " + t(n.text)));
  L.push("**Data:** " + (c.a.sources.map((s) => s.name + " (" + s.product + ")").join(", ") || "no table recognised"));
  L.push("", "### Changes");
  c.changes.forEach((x) => L.push(MK[x.s] + " " + t(x.text)));
  if (c.actions) {
    L.push("", "### Response actions");
    c.actions.forEach((x) => L.push("- " + x.acts + ": " + ST[x.state] + " (needs " + x.needs + ")"));
  }
  L.push("", "### Automation");
  c.auto.forEach((x) => {
    L.push("- **" + x.need + "**: " + t(x.route));
    x.steps.concat(x.caveats).forEach((s) => L.push("  - " + t(s)));
  });
  L.push("", "### Before go-live");
  c.live.forEach((x, i) => L.push(i + 1 + ". " + t(x[0])));
  L.push("", "_Checked by the Vulcan UCF SDC rule checker. Heuristic: test every rule in Advanced Hunting._");
  return L.join("\n");
}
