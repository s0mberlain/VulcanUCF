// Smoke test: opens every page of a running app in a real browser and fails when one does not
// render, throws, logs an error, breaks the Content Security Policy or gets a server error. CI runs
// it against the built Docker image; it also guards dependency updates (React, Vite, …), which
// typecheck and build alone do not.
//
//   cd frontend
//   VULCAN_URL=http://localhost:8080 VULCAN_PASSWORD=… node scripts/smoke.mjs --prepare
//
// --prepare loads the demo data and builds the scene of scene.mjs (REPLACES all data; only on
// servers that allow demo data), so the detail pages have something to show. Without it, detail
// pages whose object does not exist are skipped.
//
// Environment: VULCAN_URL (default http://localhost:8080), VULCAN_USER (default admin),
// VULCAN_PASSWORD (required), CHROMIUM (optional browser binary).
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { api, prepare, sceneIds, signIn } from "./scene.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const BASE = (process.env.VULCAN_URL ?? "http://localhost:8080").replace(/\/$/, "");
const USER = process.env.VULCAN_USER ?? "admin";
const PASSWORD = process.env.VULCAN_PASSWORD;
const PREPARE = process.argv.includes("--prepare");

if (!PASSWORD) {
  console.error("Set VULCAN_PASSWORD (and VULCAN_USER if not admin).");
  process.exit(2);
}

/**
 * Every route of src/App.tsx, as written there (settings pages with their "settings/" prefix), and
 * how to reach it. A function gets the scene ids and returns the address, or null to skip.
 */
const PAGES = {
  "": "/",
  usecases: "/usecases",
  "usecases/l3/:code": (s) => (s.rule ? `/usecases/l3/${encodeURIComponent(s.rule)}` : null),
  requests: "/requests",
  "log-sources": "/log-sources",
  "verification/due": "/verification/due",
  "verification/campaigns": "/verification/campaigns",
  "verification/campaigns/:id": (s) => (s.q4 ? `/verification/campaigns/${s.q4}` : null),
  "verification/quick-tests": "/verification/quick-tests",
  "verification/findings": "/verification/findings",
  "verification/library": "/verification/library",
  "verification/tests/:id": (s) => (s.dormant ? `/verification/tests/${s.dormant}` : null),
  "my-work": "/my-work",
  reports: "/reports",
  tasks: "/tasks",
  systems: "/systems",
  "systems/:id": (s) => (s.pay ? `/systems/${s.pay}` : null),
  "interviews/:id": (s) => (s.payInterview ? `/interviews/${s.payInterview}` : null),
  history: "/history",
  priorities: "/priorities",
  exceptions: "/exceptions",
  "exceptions/new": "/exceptions/new",
  "exceptions/:n": (s) => (s.exception ? `/exceptions/${s.exception}` : null),
  "exceptions/:n/request": (s) => (s.exceptionRequest ? `/exceptions/${s.exceptionRequest}/request` : null),
  attack: "/attack",
  output: "/output",
  account: "/account",
  help: "/help",
  settings: "/settings",
  "settings/general": "/settings/general",
  "settings/attack": "/settings/attack",
  "settings/verification": "/settings/verification",
  "settings/evidence": "/settings/evidence",
  "settings/drivers": "/settings/drivers",
  "settings/risk-owners": "/settings/risk-owners",
  "settings/stride": "/settings/stride",
  "settings/references": "/settings/references",
  "settings/data": "/settings/data",
  "settings/integrations": "/settings/integrations",
  "settings/users": "/settings/users",
  "settings/sso": "/settings/sso",
  "settings/audit": "/settings/audit",
};
// further addresses worth a look that are not routes of their own
const EXTRA = [
  ["draft interview", (s) => (s.hrInterview ? `/interviews/${s.hrInterview}` : null)],
  ["campaign with tags", (s) => (s.apt ? `/verification/campaigns/${s.apt}` : null)],
  ["test edited by blue team", (s) => (s.lsass ? `/verification/tests/${s.lsass}` : null)],
];

/** The routes of App.tsx; the smoke test must know every one, so a new page is not left out. */
function appRoutes() {
  const src = readFileSync(join(here, "../src/App.tsx"), "utf8");
  const routes = [];
  let prefix = "";
  for (const line of src.split("\n")) {
    const index = /<Route\s+index\b/.test(line);
    const m = line.match(/<Route\s+path="([^"]+)"/);
    if (index) routes.push(prefix.replace(/\/$/, ""));
    if (!m) {
      if (prefix && /<\/Route>/.test(line)) prefix = "";
      continue;
    }
    const path = m[1];
    if (path === "/login" || path === "*") continue;
    // a route with children: its pages are written relative to it
    if (!/\/>\s*$/.test(line) && !/<\/Route>\s*$/.test(line)) {
      routes.push(path);
      prefix = `${path}/`;
      continue;
    }
    routes.push(prefix + path);
  }
  return [...new Set(routes)];
}

async function main() {
  const missing = appRoutes().filter((r) => !(r in PAGES));
  if (missing.length) {
    console.error(`Routes of App.tsx the smoke test does not open: ${missing.join(", ")}. Add them to PAGES.`);
    process.exit(1);
  }

  const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {});
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: "en-GB" });
  const page = await ctx.newPage();

  // everything that goes wrong while a page is open
  let problems = [];
  page.on("pageerror", (e) => problems.push(`uncaught: ${String(e.message ?? e).split("\n")[0]}`));
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(`console: ${m.text().split("\n")[0]}`);
  });
  page.on("response", (r) => {
    if (r.status() >= 500) problems.push(`HTTP ${r.status()} ${new URL(r.url()).pathname}`);
  });
  page.on("requestfailed", (r) => {
    const err = r.failure()?.errorText ?? "";
    // a request cut off by the next navigation is not a failure
    if (!err.includes("ERR_ABORTED")) problems.push(`request failed: ${new URL(r.url()).pathname} (${err})`);
  });
  // CSP violations also reach the console, but this names the directive
  await ctx.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) =>
      console.error(`CSP violation: ${e.violatedDirective} blocked ${e.blockedURI || "inline"}`),
    );
  });

  await signIn(page, BASE, USER, PASSWORD);
  await api(page, "PUT", "/api/auth/me/locale", { locale: "en" }).catch(() => undefined);
  if (PREPARE) await prepare(page, USER);
  const scene = await sceneIds(page);
  // the rule of the guide screenshots, or any rule
  const rules = await api(page, "GET", "/api/l3");
  scene.rule = (rules.find((r) => r.code === "AO-ACC-02") ?? rules[0])?.code;
  problems = []; // sign-in and scene set-up are not what is tested

  const visits = [
    ...Object.entries(PAGES).map(([route, to]) => [route || "home", typeof to === "function" ? to(scene) : to]),
    ...EXTRA.map(([name, to]) => [name, to(scene)]),
  ];
  let failed = 0;
  let skipped = 0;
  for (const [name, path] of visits) {
    if (!path) {
      skipped++;
      console.log(`- ${name}: skipped, nothing to show (run with --prepare)`);
      continue;
    }
    problems = [];
    try {
      await page.goto(BASE + path);
      await page.waitForLoadState("networkidle");
      // the page rendered: its header (every page has one; the rule page's title is a text field
      // for editors, so not always an h1), and not the "not found" page or a sign-in redirect
      await page.locator(".page-header").first().waitFor({ timeout: 10000 });
      const title = (await page.locator(".page-header").first().innerText()).trim();
      if (/^page not found/i.test(title)) problems.push("shows Page not found");
      if (new URL(page.url()).pathname.startsWith("/login")) problems.push("sent back to sign-in");
      // a load that failed shows an error box
      const errors = await page.locator(".form-error-box:visible, p.form-error:visible").allInnerTexts();
      for (const e of errors) problems.push(`error shown: ${e.trim().split("\n")[0]}`);
    } catch (e) {
      problems.push(`did not render: ${String(e.message ?? e).split("\n")[0]}`);
    }
    if (problems.length) {
      failed++;
      console.log(`✗ ${name} (${path})`);
      for (const p of [...new Set(problems)]) console.log(`    ${p}`);
    } else {
      console.log(`✓ ${name}`);
    }
  }
  await browser.close();
  const opened = visits.length - skipped;
  if (failed) {
    console.error(`${failed} of ${opened} page(s) failed.`);
    process.exit(1);
  }
  console.log(`All ${opened} pages rendered without errors${skipped ? ` (${skipped} skipped)` : ""}.`);
}

main().catch((e) => {
  console.error(e.message ?? e);
  process.exit(1);
});
