// Takes the screenshots of the user guide (docs/screenshots) from a running app, so they can be
// refreshed after every UI change instead of drifting from the screens they explain.
//
//   cd frontend
//   VULCAN_PASSWORD=… node scripts/guide-screenshots.mjs --prepare     # demo data + scene, then all shots
//   VULCAN_PASSWORD=… node scripts/guide-screenshots.mjs home due-checks   # only these
//
// --prepare loads the demo data and builds the scene of scene.mjs (seed 42, which REPLACES all
// data; only on servers that allow demo data). Without it the shots use whatever data the instance has.
//
// Environment: VULCAN_URL (default http://localhost:5173, the Vite dev server or the app),
// VULCAN_USER (default admin), VULCAN_PASSWORD (required), CHROMIUM (optional browser binary,
// else Playwright's own: npx playwright install chromium), OUT (default ../docs/screenshots).
import { mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { api, prepare, sceneIds, signIn } from "./scene.mjs";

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
  { name: "exceptions", go: (p) => p.open("/exceptions") },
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
  await signIn(page, BASE, USER, PASSWORD);
  // the shots are in English, whatever the account's language
  await api(page, "PUT", "/api/auth/me/locale", { locale: "en" }).catch(() => undefined);
  if (PREPARE) await prepare(page, USER);

  const scene = await sceneIds(page);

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
