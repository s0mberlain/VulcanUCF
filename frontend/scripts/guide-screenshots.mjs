// Takes the screenshots of the user guide (docs/screenshots) from a running app, so they can be
// refreshed after every UI change instead of drifting from the screens they explain.
//
//   cd frontend
//   VULCAN_PASSWORD=… node scripts/guide-screenshots.mjs --prepare     # demo data + scene, then all shots
//   VULCAN_PASSWORD=… node scripts/guide-screenshots.mjs home due-checks   # only these
//
// --prepare loads the demo data (seed 42, which REPLACES all data) and adds what the generator does
// not make: systems with interviews, campaigns with tests, tasks and log source config files. It
// only runs when the server allows demo data (DEMO_DATA or ALLOW_DEMO_DATA), so never against
// production. Without --prepare the shots use whatever data the instance has.
//
// Environment: VULCAN_URL (default http://localhost:5173, the Vite dev server or the app),
// VULCAN_USER (default admin), VULCAN_PASSWORD (required), CHROMIUM (optional browser binary,
// else Playwright's own: npx playwright install chromium), OUT (default ../docs/screenshots).
import { mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const here = dirname(fileURLToPath(import.meta.url));
const BASE = (process.env.VULCAN_URL ?? "http://localhost:5173").replace(/\/$/, "");
const USER = process.env.VULCAN_USER ?? "admin";
const PASSWORD = process.env.VULCAN_PASSWORD;
const OUT = resolve(process.env.OUT ?? join(here, "../../docs/screenshots"));
const args = process.argv.slice(2);
const PREPARE = args.includes("--prepare");
const ONLY = new Set(args.filter((a) => !a.startsWith("--")));

if (!PASSWORD) {
  console.error("Set VULCAN_PASSWORD (and VULCAN_USER if not admin).");
  process.exit(2);
}

const day = (offset) => {
  const d = new Date();
  d.setDate(d.getDate() + offset);
  return d.toISOString().slice(0, 10);
};
const at = (offset, hh = 9, mm = 0) => `${day(offset)}T${String(hh).padStart(2, "0")}:${String(mm).padStart(2, "0")}:00`;

/** A JSON call made by the signed-in page, so cookies and the same-origin check apply as in the app. */
async function api(page, method, path, body) {
  const res = await page.evaluate(
    async ([m, p, b]) => {
      const r = await fetch(p, {
        method: m,
        credentials: "same-origin",
        headers: { Accept: "application/json", ...(b === undefined ? {} : { "Content-Type": "application/json" }) },
        body: b === undefined ? undefined : JSON.stringify(b),
      });
      const text = await r.text();
      return { status: r.status, text };
    },
    [method, path, body],
  );
  const data = res.text ? JSON.parse(res.text) : null;
  if (res.status >= 400) throw new Error(`${method} ${path}: ${res.status} ${res.text.slice(0, 300)}`);
  return data;
}

async function signIn(page) {
  await page.goto(`${BASE}/login`);
  await page.locator("input[type=text]").first().fill(USER);
  await page.locator("input[type=password]").first().fill(PASSWORD);
  await page.keyboard.press("Enter");
  await page.waitForURL((u) => !u.pathname.startsWith("/login"), { timeout: 15000 });
}

/* ------------------------------------------------------------------ the scene */

async function prepare(page) {
  const allowed = await api(page, "GET", "/api/admin/demo-data");
  if (!allowed?.allowed) throw new Error("This server does not allow demo data; --prepare only runs on test instances.");
  console.log("loading demo data (seed 42) …");
  await api(page, "POST", "/api/admin/demo-data", { seed: 42 });

  const sources = await api(page, "GET", "/api/log-sources/verification");
  const ls = (name) => sources.find((s) => s.name === name)?.id;

  // a red team account for the campaigns
  const users = await api(page, "GET", "/api/users");
  let red = users.find((u) => u.username === "red.tester");
  if (!red)
    red = await api(page, "POST", "/api/users", {
      username: "red.tester",
      display_name: "Red Tester",
      role: "red_team",
      password: `Shots-${Math.random().toString(36).slice(2)}-${Date.now()}`,
      expires_at: day(60),
    });

  // threat modelling: one completed interview with detection requests, one draft
  const sysIn = (name, description, owner, dept, crit, internet, cls) => ({
    name,
    description,
    owner_name: owner,
    owner_department: dept,
    owner_email: null,
    criticality: crit,
    internet_facing: internet,
    data_classification: cls,
    review_interval_months: 12,
    archived: false,
  });
  const threat = (category, state, description = "", likelihood = null, impact = null) => ({ category, state, description, likelihood, impact });
  const none = (cats) => cats.map((c) => threat(c, "does_not_apply"));

  // each part of the scene is added once; a second --prepare leaves it as it is
  const systems = await api(page, "GET", "/api/systems");
  const campaigns = await api(page, "GET", "/api/campaigns");
  const has = (list, name) => list.some((x) => x.name === name);

  if (!has(systems, "Online payments platform")) {
    const pay = await api(page, "POST", "/api/systems", sysIn(
      "Online payments platform",
      "Checkout, card vault and the payments API behind the web shop.",
      "Dana Weber", "Payments", 5, true, "restricted",
    ));
    let iv = await api(page, "POST", `/api/systems/${pay.id}/interviews`);
    iv = await api(page, "PUT", `/api/interviews/${iv.id}`, {
      expected_version: iv.version,
      interview_date: day(-4),
      participants: "Dana Weber, Payments; SOC engineering",
      notes: "Card data never leaves the vault; exports go through the DBA jump host.",
      components: [
        {
          key: "web", name: "Web front end", description: "Checkout pages and session handling.",
          log_source_ids: [ls("Web application logging"), ls("Proxy log")].filter(Boolean),
          threats: [
            threat("spoofing", "applies", "Customers' sessions taken over with stolen credentials.", 4, 5),
            threat("tampering", "applies", "Prices changed in the basket before checkout.", 3, 4),
            threat("denial_of_service", "applies", "Checkout flooded from a few networks during sales.", 4, 3),
            ...none(["repudiation", "information_disclosure", "elevation_of_privilege"]),
          ],
          custom_threats: [],
        },
        {
          key: "api", name: "Payments API", description: "Card authorisation towards the acquirer.",
          log_source_ids: [ls("Application log")].filter(Boolean),
          threats: [
            threat("spoofing", "applies", "Calls with a leaked API key.", 3, 5),
            threat("information_disclosure", "applies", "Card numbers in error messages.", 3, 5),
            ...none(["tampering", "repudiation", "denial_of_service", "elevation_of_privilege"]),
          ],
          custom_threats: [],
        },
        {
          key: "db", name: "Payments database", description: "Orders and tokenised cards.",
          log_source_ids: [ls("Database log")].filter(Boolean),
          threats: [
            threat("information_disclosure", "applies", "Card table exported by an administrator.", 2, 5),
            ...none(["spoofing", "tampering", "repudiation", "denial_of_service", "elevation_of_privilege"]),
          ],
          custom_threats: [],
        },
      ],
      added: [],
      removed: [],
      requests: [
        {
          key: "r1", title: "Detect checkout flooding from single ASNs",
          description: "Requests per minute per ASN above baseline.", threat: { component: "web", category: "denial_of_service" },
        },
        {
          key: "r2", title: "Detect card table exports by DBAs",
          description: "Bulk SELECT on the card table outside change windows.", threat: { component: "db", category: "information_disclosure" },
        },
      ],
    });
    await api(page, "POST", `/api/interviews/${iv.id}/complete`, { expected_version: iv.version }).catch((e) =>
      console.warn("  interview not completed:", e.message),
    );
  }

  if (!has(systems, "HR self-service portal")) {
    const hr = await api(page, "POST", "/api/systems", sysIn(
      "HR self-service portal",
      "Payslips, leave requests and personal data for all employees.",
      "Second Owner", "HR", 3, true, "confidential",
    ));
    let draft = await api(page, "POST", `/api/systems/${hr.id}/interviews`);
    await api(page, "PUT", `/api/interviews/${draft.id}`, {
      expected_version: draft.version,
      interview_date: day(0),
      participants: "Second Owner, HR",
      notes: "",
      components: [
        {
          key: "portal", name: "Portal", description: "",
          log_source_ids: [ls("Web application logging")].filter(Boolean),
          threats: [
            threat("spoofing", "applies", "Phished employees lose their payslip data.", 4, 3),
            ...none(["tampering", "repudiation", "information_disclosure", "denial_of_service", "elevation_of_privilege"]),
          ],
          custom_threats: [],
        },
        {
          key: "sync", name: "Directory sync", description: "",
          log_source_ids: [],
          threats: none(["spoofing", "tampering", "repudiation", "information_disclosure", "denial_of_service", "elevation_of_privilege"]),
          custom_threats: [],
        },
      ],
      added: [],
      removed: [],
      requests: [],
    });
  }

  // purple teaming: a running campaign with tests in every state, and a tagged one
  const scopes = async (code) => (await api(page, "GET", `/api/l3/${code}`)).scopes;
  const test = async (campaign, title, technique, codes, extra = {}) =>
    api(page, "POST", `/api/campaigns/${campaign}/tests`, {
      title,
      technique,
      description: "",
      procedure: extra.procedure ?? "",
      prerequisites: "",
      expected_detection: extra.expected ?? "",
      links: await Promise.all(codes.map(async (c) => ({ l3_code: c, scopes: await scopes(c) }))),
      tags: extra.tags ?? [],
    });
  const red1 = async (id, n, what, start, end) => {
    const d = await api(page, "GET", `/api/tests/${id}`);
    return api(page, "PUT", `/api/tests/${id}/rounds/${n}/red`, {
      exec_status: "executed",
      started_at: start,
      ended_at: end,
      executed_what: what,
      red_notes: "",
      expected_version: d.version,
    });
  };
  const blue1 = async (id, n, outcome, detectedAt, notes = "") => {
    const d = await api(page, "GET", `/api/tests/${id}`);
    return api(page, "PUT", `/api/tests/${id}/rounds/${n}/blue`, {
      outcome,
      detected_at: detectedAt,
      detected_by: ["SIEM"],
      blue_notes: notes,
      expected_version: d.version,
    });
  };

  if (!has(campaigns, "Q4 credential access scenario")) {
    const q4 = await api(page, "POST", "/api/campaigns", {
      name: "Q4 credential access scenario",
      description: "Valid accounts and credential abuse against the payments platform.",
      planned_start: day(-10),
      planned_end: day(10),
      account_ids: [red.id],
    });
    await api(page, "POST", `/api/campaigns/${q4.id}/status`, { status: "running" }).catch(() => undefined);
    const t1 = await test(q4.id, "Service account used from a workstation", "T1078", ["AO-ACC-01"]);
    await red1(t1.id, 1, "Logged on interactively with svc-backup from a workstation.", at(-3, 11, 0), at(-3, 11, 5));
    await blue1(t1.id, 1, "alerted", at(-3, 11, 19), "Alert after 14 minutes.");
    await api(page, "POST", `/api/tests/${t1.id}/close`).catch(() => undefined);
    const t2 = await test(q4.id, "Dormant admin account reactivated", "T1098", ["AO-ACC-02"], {
      procedure: "Use a test account from the jump host.",
      expected: "AO-ACC-02 raises an alert",
    });
    await red1(t2.id, 1, "Re-enabled a disabled admin account.", at(-4, 9, 0), at(-4, 9, 10));
    await blue1(t2.id, 1, "not_detected", null, "No alert: the rule only watched one OU.");
    await api(page, "POST", `/api/tests/${t2.id}/rounds`).catch(() => undefined);
    await red1(t2.id, 2, "Logged on with a valid service account from an unusual host.", at(-1, 11, 43), at(-1, 11, 53));
    await blue1(t2.id, 2, "alerted", at(-1, 11, 57), "An alert fired. Verifies the rule.");
    const t3 = await test(q4.id, "Local admin account created on a server", "T1136", ["AO-ACC-03"]);
    await red1(t3.id, 1, "net user /add on a member server.", at(-2, 10, 0), at(-2, 10, 2));
    await blue1(t3.id, 1, "logged", null, "Logged, no alert.");
    await test(q4.id, "Kerberoasting of the payments service", "T1558.003", ["AO-ACC-01"]);
  }

  if (!has(campaigns, "APT29 emulation")) {
    const apt = await api(page, "POST", "/api/campaigns", {
      name: "APT29 emulation",
      description: "",
      planned_start: day(-22),
      planned_end: day(8),
      account_ids: [red.id],
      tags: ["Q4", "APT29"],
    });
    await api(page, "POST", `/api/campaigns/${apt.id}/status`, { status: "running" }).catch(() => undefined);
    await test(apt.id, "Encoded PowerShell command", "T1059.001", [], { tags: ["APT29", "lateral movement"] });
    await test(apt.id, "WMI remote execution", "T1047", [], { tags: ["needs tuning", "edr"] });
    await test(apt.id, "Scheduled task persistence", "T1053.005", []);
    await test(apt.id, "Remote service creation", "T1543.003", [], { tags: ["edr"] });
    const lsass = await test(apt.id, "LSASS memory dump", "T1003.001", [], {
      procedure: "rundll32 C:\\Windows\\System32\\comsvcs.dll, MiniDump <pid> C:\\temp\\l.dmp full",
    });
    await red1(lsass.id, 1, "Dumped LSASS with comsvcs.dll MiniDump.", at(0, 9, 0), at(0, 9, 5));
  }

  // tasks on rules
  const tasks = await api(page, "GET", "/api/tasks?status=all");
  for (const [code, body] of [
    ["AO-ACC-02", { kind: "review", title: "Review rule after Entra ID migration", due_date: day(-7), assignee: USER }],
    ["AO-ACC-01", { kind: "tune", title: "Tune threshold for service accounts", due_date: day(1), assignee: USER }],
    ["AO-LAT-12", { kind: "tune", title: "Add new command-line exclusions", due_date: day(10), assignee: null }],
  ])
    if (!tasks.some((x) => x.title === body.title))
      await api(page, "POST", `/api/l3/${code}/tasks`, body).catch((e) => console.warn("  task:", e.message));

  // configuration files of a log source, the first one with two versions
  const os = ls("OS logging");
  const existing = os ? await api(page, "GET", `/api/log-sources/${os}/config-files`) : [];
  if (os) {
    const files = [
      ["winlogbeat-dc.yml", "agent", "yaml", "Winlogbeat on the domain controllers.",
        "winlogbeat.event_logs:\n  - name: Security\n    event_id: 4624, 4625, 4688\noutput.logstash:\n  hosts: [\"logstash-01.soc.local:5044\"]\n"],
      ["audit-policy.xml", "system", "xml", "Advanced audit policy (GPO export).", "<AuditPolicy>\n  <Logon>SuccessAndFailure</Logon>\n</AuditPolicy>\n"],
      ["sentinel-dcr-windows.json", "sentinel", "json", "Data collection rule for Windows servers.", "{\n  \"streams\": [\"Microsoft-SecurityEvent\"]\n}\n"],
    ];
    for (const [name, platform, format, description, content] of files) {
      if (existing.some((x) => x.name === name)) continue;
      const f = await api(page, "POST", `/api/log-sources/${os}/config-files`, { name, platform, format, description, content, message: "First version" });
      if (name === "winlogbeat-dc.yml") {
        const state = await api(page, "GET", `/api/log-sources/${os}/config-files/${f.id}/config`);
        await api(page, "PUT", `/api/log-sources/${os}/config-files/${f.id}/config`, {
          content: content.replace("4688", "4688, 4720, 4740").replace("    event_id", "  - name: Microsoft-Windows-Sysmon/Operational\n    event_id"),
          message: "Add account and Sysmon events",
          base_sha: state?.head?.sha ?? state?.sha ?? null,
        }).catch((e) => console.warn("  second version:", e.message));
      }
    }
  }
  // what the log sources deliver (ATT&CK data components, from the built-in presets), for the
  // suggestions, and a check history: some checked, one with issues, the rest never
  const presets = await api(page, "GET", "/api/attack/data-components/presets");
  for (const [name, key] of [
    ["OS logging", "winsec"],
    ["Firewall", "firewall"],
    ["Proxy log", "proxy"],
    ["Network traffic", "netflow"],
    ["Web application logging", "webserver"],
  ]) {
    const id = ls(name);
    const preset = presets.find((x) => x.key === key);
    if (!id || !preset) continue;
    const current = await api(page, "GET", `/api/log-sources/${id}/data-components`);
    if (current.components.length) continue;
    await api(page, "PUT", `/api/log-sources/${id}/data-components`, {
      preset: key,
      components: Object.entries(preset.levels).map(([component, level]) => ({ component, level, note: "", origin: "preset" })),
    });
  }
  const checks = (result) =>
    Object.fromEntries(["intake", "configuration", "filtering", "responsibilities"].map((k) => [k, { result, note: "" }]));
  const fresh = await api(page, "GET", "/api/log-sources/verification");
  for (const [name, result, ago, note] of [
    ["OS logging", "ok", 20, "Intake and filters as documented."],
    ["Proxy log", "ok", 70, ""],
    ["Firewall", "issues", 12, "Deny logs of the DMZ cluster missing since the upgrade."],
    ["Network traffic", "ok", 200, ""],
  ]) {
    const x = fresh.find((s) => s.name === name);
    if (!x || x.last_verified_at) continue;
    const body = { checks: checks("ok"), note, verified_at: day(-ago) };
    if (result === "issues") body.checks.filtering = { result: "issues", note };
    await api(page, "POST", `/api/log-sources/${x.id}/verify`, body).catch((e) => console.warn("  log source check:", e.message));
  }
  console.log("scene ready");
}

/* ------------------------------------------------------------------ the shots */

/** One entry per image in docs/screenshots; `go` brings the page into the state to capture. */
const SHOTS = [
  { name: "home", go: (p) => p.open("/") },
  {
    name: "help",
    go: async (p) => {
      await p.open("/");
      await p.locator("#kpih").scrollIntoViewIfNeeded();
      await p.mouse.wheel(0, -120);
      await p.locator(".kpi .help-i").nth(1).hover();
      await p.waitForSelector(".help-pop");
    },
  },
  {
    name: "help-panel",
    go: async (p) => {
      await p.open("/verification/due");
      await p.locator(".page-help").first().click();
      await p.waitForSelector(".help-panel .help-article");
    },
  },
  { name: "my-work", go: (p) => p.open("/my-work") },
  {
    name: "interview-components",
    go: async (p, ctx) => {
      await p.open(`/interviews/${ctx.hrInterview}`);
      await p.getByRole("button", { name: /components/i }).first().click();
    },
  },
  {
    name: "threat-modelling",
    go: async (p, ctx) => {
      await p.open(`/interviews/${ctx.hrInterview}`);
      await p.getByRole("button", { name: /^\s*3?\s*threats/i }).first().click();
    },
  },
  {
    name: "use-case-board",
    go: async (p, ctx) => {
      await p.open(`/interviews/${ctx.payInterview}`);
      await p.getByRole("tab", { name: /use case board/i }).click();
    },
  },
  {
    name: "use-case-details",
    go: async (p, ctx) => {
      await p.open(`/interviews/${ctx.payInterview}`);
      await p.getByRole("tab", { name: /use case board/i }).click();
      await p.locator("#ov-panel").getByRole("button", { name: /details/i }).first().click();
    },
  },
  { name: "system-detail", go: (p, ctx) => p.open(`/systems/${ctx.pay}`) },
  { name: "priorities", go: (p) => p.open("/priorities") },
  { name: "attack-coverage", go: (p) => p.open("/attack") },
  {
    name: "attack-suggestions",
    go: async (p) => {
      await p.open("/attack");
      await p.getByRole("tab", { name: /suggestions/i }).click();
      await p.waitForSelector("table tbody tr", { timeout: 20000 });
    },
  },
  {
    name: "use-cases",
    go: async (p) => {
      await p.open("/usecases");
      await p.locator(".tree").getByText("Account breached", { exact: false }).first().click();
    },
  },
  {
    name: "use-cases-l1",
    size: [1440, 1000],
    go: async (p) => {
      await p.open("/usecases");
      await p.locator(".tree").getByText("Actions on Objectives", { exact: false }).first().click();
    },
  },
  { name: "rule-detail", go: (p) => p.open("/usecases/l3/AO-ACC-02") },
  {
    name: "rule-lifecycle",
    go: async (p) => {
      await p.open("/usecases/l3/AO-ACC-02");
      await p.getByRole("heading", { name: /^lifecycle$/i }).first().scrollIntoViewIfNeeded();
      await p.mouse.wheel(0, 260);
    },
  },
  {
    name: "change-status",
    go: async (p) => {
      await p.open("/usecases/l3/AO-ACC-02");
      await p.getByRole("button", { name: /change status/i }).first().click();
      await p.waitForSelector("dialog[open]");
    },
  },
  {
    name: "bulk-edit",
    go: async (p) => {
      await p.open("/usecases");
      await p.getByRole("button", { name: /^select$/i }).click();
      const boxes = p.locator(".tree .tree-check:not([disabled])");
      for (let i = 1; i < 4; i++) await boxes.nth(i).check();
      await p.getByRole("button", { name: /edit fields/i }).first().click();
      await p.waitForSelector("dialog[open]");
    },
  },
  { name: "tasks", go: (p) => p.open("/tasks") },
  { name: "detection-requests", go: (p) => p.open("/requests") },
  { name: "log-sources", go: (p) => p.open("/log-sources") },
  {
    name: "log-source-config-files",
    go: async (p) => {
      await p.open("/log-sources");
      await p.getByRole("button", { name: "OS logging", exact: true }).click();
      await p.getByRole("tab", { name: /configuration files/i }).click();
      await p.waitForTimeout(400);
      // the dialog scrolls to its tabs, so the files and the editor are in the picture
      await p.getByRole("tab", { name: /configuration files/i }).evaluate((el) => el.scrollIntoView({ block: "start" }));
    },
  },
  { name: "due-checks", go: (p) => p.open("/verification/due") },
  { name: "purple-team-campaign", go: (p, ctx) => p.open(`/verification/campaigns/${ctx.q4}`) },
  { name: "campaign-tags", go: (p, ctx) => p.open(`/verification/campaigns/${ctx.apt}`) },
  { name: "test-edit-back", size: [1440, 1000], go: (p, ctx) => p.open(`/verification/tests/${ctx.lsass}`) },
  { name: "test-rounds", go: (p, ctx) => p.open(`/verification/tests/${ctx.dormant}`) },
  { name: "findings", go: (p) => p.open("/verification/findings") },
  { name: "output-metrics", go: (p) => p.open("/output") },
  { name: "history-trends", go: (p) => p.open("/history") },
  { name: "reports", go: (p) => p.open("/reports") },
  { name: "settings", go: (p) => p.open("/settings/stride") },
];

async function main() {
  mkdirSync(OUT, { recursive: true });
  // English browser too, so date fields read like the rest of the shot
  const browser = await chromium.launch({
    args: ["--lang=en-GB"],
    env: { ...process.env, LANG: "en_GB.UTF-8", LANGUAGE: "en_GB" },
    ...(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {}),
  });
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: "en-GB", reducedMotion: "reduce" });
  const page = await ctx.newPage();
  page.open = async (route) => {
    await page.goto(BASE + route);
    await page.waitForLoadState("networkidle");
    await page.waitForTimeout(500);
  };
  await signIn(page);
  // the shots are in English, whatever the account's language
  await api(page, "PUT", "/api/auth/me/locale", { locale: "en" }).catch(() => undefined);
  if (PREPARE) await prepare(page);

  // the ids of the scene, found by name so the shots also work without --prepare
  const systems = await api(page, "GET", "/api/systems");
  const campaigns = await api(page, "GET", "/api/campaigns");
  const q4 = campaigns.find((c) => c.name === "Q4 credential access scenario");
  const apt = campaigns.find((c) => c.name === "APT29 emulation");
  const testsOf = async (c) => (c ? (await api(page, "GET", `/api/campaigns/${c.id}`)).test_cases ?? [] : []);
  const q4Tests = await testsOf(q4);
  const aptTests = await testsOf(apt);
  const hr = systems.find((s) => s.name === "HR self-service portal");
  const hrDetail = hr ? await api(page, "GET", `/api/systems/${hr.id}`) : null;
  const pay = systems.find((s) => s.name === "Online payments platform");
  const payDetail = pay ? await api(page, "GET", `/api/systems/${pay.id}`) : null;
  const scene = {
    pay: pay?.id,
    payInterview: payDetail?.interviews?.[0]?.id,
    hrInterview: hrDetail?.draft_id ?? hrDetail?.interviews?.[0]?.id,
    q4: q4?.id,
    apt: apt?.id,
    dormant: q4Tests.find((x) => x.title === "Dormant admin account reactivated")?.id,
    lsass: aptTests.find((x) => x.title === "LSASS memory dump")?.id,
  };

  let failed = 0;
  for (const shot of SHOTS) {
    if (ONLY.size && !ONLY.has(shot.name)) continue;
    const [w, h] = shot.size ?? [1440, 900];
    await page.setViewportSize({ width: w, height: h });
    try {
      await shot.go(page, scene);
      await page.waitForTimeout(350);
      await page.screenshot({ path: join(OUT, `${shot.name}.png`) });
      console.log(`✓ ${shot.name}`);
    } catch (e) {
      failed++;
      console.warn(`✗ ${shot.name}: ${String(e.message ?? e).split("\n")[0]}`);
    }
    // close a dialog or panel a shot left open
    await page.keyboard.press("Escape").catch(() => undefined);
  }
  await browser.close();
  if (failed) {
    console.error(`${failed} screenshot(s) failed; the others are in ${OUT}`);
    process.exit(1);
  }
}

main().catch((e) => {
  console.error(e.message ?? e);
  process.exit(1);
});
