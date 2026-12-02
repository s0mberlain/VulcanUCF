import type { TestCaseOut, TestOutcome } from "../api";
import { t } from "../i18n";

/** Kill-chain order of the ATT&CK tactics; a tactic MITRE adds later is listed after these. */
const TACTIC_ORDER = [
  "reconnaissance",
  "resource-development",
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "stealth",
  "defense-evasion",
  "defense-impairment",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "command-and-control",
  "exfiltration",
  "impact",
];

export const NO_TACTIC = "other";

/** "command-and-control" -> "Command and Control" (ATT&CK names are not translated). */
export function tacticName(short: string): string {
  if (short === NO_TACTIC) return t("Other");
  return short
    .split("-")
    .map((w, i) => (i > 0 && w === "and" ? w : w.charAt(0).toUpperCase() + w.slice(1)))
    .join(" ");
}

function rank(short: string): number {
  const i = TACTIC_ORDER.indexOf(short);
  return i < 0 ? (short === NO_TACTIC ? 1000 : 500) : i;
}

export function sortTactics(shorts: string[]): string[] {
  return [...shorts].sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
}

/** The tactic a test is listed under in the table: its first one in kill-chain order. */
export function primaryTactic(test: TestCaseOut): string {
  return sortTactics(test.tactics)[0] ?? NO_TACTIC;
}

export interface TacticGroup {
  tactic: string;
  name: string;
  tests: TestCaseOut[];
}

/** Tests grouped by their primary tactic, in kill-chain order (one row per test). */
export function groupByTactic(tests: TestCaseOut[]): TacticGroup[] {
  const by = new Map<string, TestCaseOut[]>();
  for (const x of tests) {
    const k = primaryTactic(x);
    by.set(k, [...(by.get(k) ?? []), x]);
  }
  return sortTactics([...by.keys()]).map((k) => ({ tactic: k, name: tacticName(k), tests: by.get(k)! }));
}

/** A test can sit in several tactics: the matrix lists it under each of them. */
export function matrixColumns(tests: TestCaseOut[]): { tactic: string; name: string; tests: TestCaseOut[] }[] {
  const by = new Map<string, TestCaseOut[]>();
  for (const x of tests)
    for (const k of x.tactics.length ? x.tactics : [NO_TACTIC]) by.set(k, [...(by.get(k) ?? []), x]);
  return sortTactics([...by.keys()]).map((k) => ({ tactic: k, name: tacticName(k), tests: by.get(k)! }));
}

/** What a test shows in the "result" column: the result, or whose turn it is. */
export type TestMark = TestOutcome | "red_turn" | "blue_turn" | "closed";

export function testMark(x: Pick<TestCaseOut, "outcome" | "status" | "exec_status">): TestMark {
  if (x.status === "done") return x.outcome ?? "closed";
  return x.status === "waiting" ? "blue_turn" : "red_turn";
}

export const MARK_LABEL: Record<TestMark, string> = {
  blocked: t("Blocked"),
  alerted: t("Alerted"),
  logged: t("Logged"),
  not_detected: t("Not detected"),
  red_turn: t("Red's turn"),
  blue_turn: t("Blue's turn"),
  closed: t("Not executable"),
};

/** CSS modifier of a mark (see .vc-mark in styles.css). */
export const MARK_CLASS: Record<TestMark, string> = {
  blocked: "good",
  alerted: "good",
  logged: "fair",
  not_detected: "poor",
  red_turn: "red",
  blue_turn: "blue",
  closed: "none",
};

export interface CampaignFigures {
  total: number;
  done: number;
  /** blocked */
  detected: number;
  /** alerted */
  alertedOnly: number;
  /** not detected */
  missed: number;
  /** traces in the log but no alert */
  logged: number;
  red: number;
  blue: number;
  /** red and blue are done, the test is not closed yet (PROJ-8) */
  ready: number;
  percent: number;
}

/** The figures of the strip above a campaign, worked out from its tests. */
export function figures(tests: TestCaseOut[]): CampaignFigures {
  const n = (o: TestOutcome) => tests.filter((x) => x.status === "done" && x.outcome === o).length;
  // progress counts closed tests (PROJ-8); the turns count the tests that are still open
  const done = tests.filter((x) => x.closed).length;
  const open = tests.filter((x) => !x.closed);
  return {
    total: tests.length,
    done,
    detected: n("blocked"),
    alertedOnly: n("alerted"),
    missed: n("not_detected"),
    logged: n("logged"),
    red: open.filter((x) => x.status === "open").length,
    blue: open.filter((x) => x.status === "waiting").length,
    ready: open.filter((x) => x.status === "done").length,
    percent: tests.length ? Math.round((done / tests.length) * 100) : 0,
  };
}
