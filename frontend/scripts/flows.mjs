// Interaction tests: a few things users do, in a real browser against a running app. smoke.mjs only
// opens pages; these type, save and check that the change arrived. CI runs them against the
// Docker image right after smoke.mjs, so the demo scene is there.
//
//   cd frontend
//   VULCAN_URL=http://localhost:8080 VULCAN_PASSWORD=… node scripts/flows.mjs
//
// Each flow fails on what it checks and on any uncaught error, console error or server error on
// the way. Changes data: only against a throwaway server.
//
// Environment: VULCAN_URL (default http://localhost:8080), VULCAN_USER (default admin),
// VULCAN_PASSWORD (required), CHROMIUM (optional browser binary).
import { chromium } from "playwright";
import { api, signIn } from "./scene.mjs";

const BASE = (process.env.VULCAN_URL ?? "http://localhost:8080").replace(/\/$/, "");
const USER = process.env.VULCAN_USER ?? "admin";
const PASSWORD = process.env.VULCAN_PASSWORD;

if (!PASSWORD) {
  console.error("Set VULCAN_PASSWORD (and VULCAN_USER if not admin).");
  process.exit(2);
}

function check(ok, what) {
  if (!ok) throw new Error(what);
}

/** Type like a person, one key at a time: a field that loses focus on a keystroke loses keys. */
async function typeInto(locator, text) {
  await locator.click();
  await locator.press("ControlOrMeta+a");
  await locator.press("Backspace");
  await locator.pressSequentially(text, { delay: 20 });
  const value = await locator.inputValue();
  check(value === text, `typed "${text}", the field holds "${value}" (focus lost while typing?)`);
  check(
    await locator.evaluate((el) => el === document.activeElement),
    "the field lost focus while typing",
  );
}

/** Sign in through the form; what went wrong before (the 401 of the signed-out app) is not tested. */
async function signedIn(page, problems) {
  await signIn(page, BASE, USER, PASSWORD);
  problems.length = 0;
}

const FLOWS = {
  /** A wrong password shows a message on the form and signs nobody in. */
  async "wrong password is refused"(page) {
    await page.goto(`${BASE}/login`);
    await page.locator("input[type=text]").first().fill(USER);
    await page.locator("input[type=password]").first().fill(`${PASSWORD}-wrong`);
    await page.keyboard.press("Enter");
    await page.locator(".form-error[role=alert]").waitFor({ timeout: 10000 });
    check(new URL(page.url()).pathname.startsWith("/login"), "left the sign-in page");
    return { expected: [/status of 401/] };
  },

  /** A rule's fields save as you type (#77): typed value kept, "All changes saved", still there after a reload. */
  async "rule field saves as you type"(page, problems) {
    await signedIn(page, problems);
    const rules = await api(page, "GET", "/api/l3");
    const rule = rules.find((r) => r.code === "AO-ACC-02") ?? rules[0];
    check(rule, "no rule to edit (run smoke.mjs --prepare first)");
    await page.goto(`${BASE}/usecases/l3/${encodeURIComponent(rule.code)}`);
    const field = page.getByLabel("Verify every (days)");
    const days = String(100 + Math.floor(Math.random() * 800));
    await typeInto(field, days);
    await page.locator(".save-status.is-saved").waitFor({ timeout: 10000 });
    await page.reload();
    await page.locator(".save-status").first().waitFor();
    const after = await page.getByLabel("Verify every (days)").inputValue();
    check(after === days, `after a reload the interval is "${after}", expected "${days}"`);
  },

  /** A quick test with text in "More details" (93191d0: those fields lost focus on each key). */
  async "quick test with details is saved"(page, problems) {
    await signedIn(page, problems);
    await page.goto(`${BASE}/verification/quick-tests`);
    await page.getByRole("button", { name: "New quick test" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.waitFor();
    const title = `Flow test ${Date.now()}`;
    await dialog.getByLabel("Title").fill(title);
    await dialog.getByText("More details: description, procedure, prerequisites").click();
    const procedure = dialog.getByPlaceholder("Steps or commands to run");
    await typeInto(procedure, "whoami /all");
    await dialog.getByRole("button", { name: "Save", exact: true }).click();
    await dialog.waitFor({ state: "hidden", timeout: 10000 });
    await page.getByText(title).first().waitFor({ timeout: 10000 });
  },
};

async function main() {
  const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {});
  let failed = 0;
  for (const [name, flow] of Object.entries(FLOWS)) {
    // a fresh, signed-out browser per flow
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: "en-GB" });
    const page = await ctx.newPage();
    page.setDefaultTimeout(15000);
    const problems = [];
    page.on("pageerror", (e) => problems.push(`uncaught: ${String(e.message ?? e).split("\n")[0]}`));
    page.on("console", (m) => {
      if (m.type() === "error") problems.push(`console: ${m.text().split("\n")[0]}`);
    });
    page.on("response", (r) => {
      if (r.status() >= 500) problems.push(`HTTP ${r.status()} ${new URL(r.url()).pathname}`);
    });
    try {
      const { expected = [] } = (await flow(page, problems)) ?? {};
      const unexpected = problems.filter((p) => !expected.some((re) => re.test(p)));
      if (unexpected.length) throw new Error(unexpected.join("\n    "));
      console.log(`✓ ${name}`);
    } catch (e) {
      failed++;
      console.log(`✗ ${name}\n    ${String(e.message ?? e).split("\n").slice(0, 6).join("\n    ")}`);
    }
    await ctx.close();
  }
  await browser.close();
  const total = Object.keys(FLOWS).length;
  if (failed) {
    console.error(`${failed} of ${total} flow(s) failed.`);
    process.exit(1);
  }
  console.log(`All ${total} flows passed.`);
}

main().catch((e) => {
  console.error(e.message ?? e);
  process.exit(1);
});
