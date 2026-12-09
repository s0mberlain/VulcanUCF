import type { DueRule } from "../api";

/**
 * Never verified or past its due date, and not failed: one definition for the sidebar badge,
 * Home and Due checks. A rule whose last check found issues is counted once, as failed, even
 * when it is also past its date, so the figures on every screen add up.
 */
export const isOverdue = (d: Pick<DueRule, "due" | "overdue" | "issues_at">): boolean => (!d.due || d.overdue) && !d.issues_at;

export type DueFilter = "all" | "late" | "overdue" | "never" | "failed" | "soon";

export function matchesDue(d: DueRule, f: DueFilter): boolean {
  // late = overdue or never verified: the number on the Due checks menu entry
  if (f === "late") return isOverdue(d);
  if (f === "overdue") return isOverdue(d) && !!d.due;
  if (f === "never") return !d.due && !d.issues_at;
  if (f === "failed") return !!d.issues_at;
  if (f === "soon") return !isOverdue(d) && !d.issues_at;
  return true;
}

/** Most urgent first: failed check, never verified, then by days left. */
export function urgency(d: DueRule): number {
  if (d.issues_at) return -2e6;
  if (!d.due) return -1e6;
  return d.days_left ?? 0;
}
