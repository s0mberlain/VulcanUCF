import type { ExceptionFilter, ExceptionKind, ExceptionStatus, GapCopy } from "../api";
import { t } from "../i18n";
import { fmtDate, pct } from "./format";
import { translateServer } from "../serverTexts";
import { threatLabel } from "./stride";

/** Texts and links of the exceptions register (PROJ-11), shared by its pages and the labels. */

export const KIND_LABEL: Record<ExceptionKind, string> = {
  test: t("Finding from a test"),
  rule: t("Rule below target"),
  technique: t("Technique not applicable"),
  threat: t("Threat without use case"),
  log_source: t("Log source not checked"),
  control: t("Compliance requirement"),
};
export const KINDS = Object.keys(KIND_LABEL) as ExceptionKind[];

export const KIND_HINT: Record<ExceptionKind, string> = {
  test: t("A test was only logged or not detected."),
  rule: t("The implementation of a rule is rated below its target."),
  technique: t("A suggested ATT&CK technique does not occur in your environment."),
  threat: t("No use case covers a threat from the last interview of a system."),
  log_source: t("A log source was never checked, or its last check found issues."),
  control: t("A compliance requirement has no use case or low coverage."),
};

export const STATUS: Record<ExceptionStatus, { label: string; cls: string }> = {
  needs_review: { label: t("Needs review"), cls: "pill pill-warn" },
  needs_proof: { label: t("Needs proof"), cls: "pill pill-warn" },
  returned: { label: t("Sent back"), cls: "pill pill-warn" },
  waiting: { label: t("Waiting for approval"), cls: "pill pill-ok" },
  in_force: { label: t("In force"), cls: "pill pill-good" },
  expired: { label: t("Expired"), cls: "pill pill-poor" },
  reopened: { label: t("Reopened"), cls: "pill pill-poor" },
  closed: { label: t("Closed"), cls: "pill pill-muted" },
  revoked: { label: t("Revoked"), cls: "pill pill-muted" },
  withdrawn: { label: t("Withdrawn"), cls: "pill pill-muted" },
};

export const FILTERS: { key: ExceptionFilter; label: string }[] = [
  { key: "in_force", label: t("In force") },
  { key: "approval", label: t("In approval") },
  { key: "ending", label: t("Ends in 30 days") },
  { key: "open_again", label: t("Open again") },
  { key: "review", label: t("Needs review") },
  { key: "closed", label: t("Closed or revoked") },
];

export const exceptionHref = (n: number) => `/exceptions/${n}`;
export const newExceptionHref = (kind: ExceptionKind, key: string | number) =>
  `/exceptions/new?${new URLSearchParams({ kind, key: String(key) })}`;

/** "Accepted until 3 May 2027"; a technique is not accepted, it does not apply. */
export const acceptedText = (kind: ExceptionKind, until: string) =>
  kind === "technique"
    ? t("Not applicable until {date}", { date: fmtDate(until) })
    : t("Accepted until {date}", { date: fmtDate(until) });

/** The name of the gap; a STRIDE category is stored by its key. */
export const gapTitle = (kind: ExceptionKind, title: string) => (kind === "threat" ? threatLabel(title) : title);

/** What makes it a gap, in one line. */
export function gapText(kind: ExceptionKind, g: GapCopy): string {
  switch (kind) {
    case "test":
      return [g.outcome === "logged" ? t("Only logged") : t("Not detected"), g.test_title, g.technique, g.scope]
        .filter(Boolean)
        .join(" · ");
    case "rule":
      return t("Implementation {a} · target {b}", { a: pct(g.implementation), b: pct(g.target) });
    case "technique":
      return t("Does not occur in this environment");
    case "threat":
      return t("{component}: risk score {score} of 25, no use case", { component: g.component, score: g.score });
    case "log_source":
      return g.check === "issues" ? t("The last check found issues") : t("Never verified");
    case "control":
      return g.l2_count ? t("Low coverage: {p}", { p: pct(g.coverage) }) : t("No linked use case");
  }
}

/** Where the gap itself is shown. */
export function gapHref(x: {
  kind: ExceptionKind;
  rule: string | null;
  test_id: number | null;
  system_id: number | null;
  log_source_id: number | null;
  driver_id: number | null;
  key: string;
}): string {
  switch (x.kind) {
    case "test":
      return `/verification/tests/${x.test_id}`;
    case "rule":
      return `/usecases/l3/${x.rule}`;
    case "technique":
      return `/attack?t=${encodeURIComponent(x.key)}`;
    case "threat":
      return `/systems/${x.system_id}`;
    case "log_source":
      return "/verification/due?tab=log-sources";
    case "control":
      return `/usecases?cd=${x.driver_id}&view=table`;
  }
}

/** The text of a history entry: what Vulcan UCF wrote is translated, notes of people stay as they are. */
export const eventText = (kind: string, text: string) =>
  ["closed", "revoked"].includes(kind)
    ? text
    : ["approved", "expired", "reopened", "imported"].includes(kind)
      ? withDates(text)
      : translateServer(text);

/** A translated server text with its ISO dates in the usual format. */
export const withDates = (text: string) => translateServer(text).replace(/\b\d{4}-\d{2}-\d{2}\b/g, (d) => fmtDate(d));

export const EVENT_LABEL: Record<string, string> = {
  requested: t("Requested"),
  renewal_requested: t("Renewal requested"),
  changed: t("Request changed and sent"),
  proof_added: t("Proof attached"),
  proof_removed: t("Proof removed"),
  returned: t("Sent back"),
  taken_over: t("Request taken over"),
  approved: t("Approved"),
  renewal_withdrawn: t("Renewal withdrawn"),
  withdrawn: t("Withdrawn"),
  closed: t("Closed"),
  revoked: t("Revoked"),
  expired: t("Expired"),
  reopened: t("Reopened"),
  imported: t("Taken over from before the register"),
};
