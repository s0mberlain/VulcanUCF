import { useEffect, useState } from "react";
import { api, ApiError, changeCount, type ExceptionWorkItem, type User } from "../api";
import { exceptionHref, gapTitle } from "./exceptions";
import { fmtDate } from "./format";
import { taskOwnerLink } from "../components/Tasks";
import { isOverdue } from "./verification";
import { t } from "../i18n";

/** One open piece of work, whatever page it comes from (My work, menu badges). */
export interface WorkItem {
  id: string;
  kind: "rule" | "log_source" | "task" | "request" | "finding" | "exception";
  /** rule code, system name … */
  code: string;
  title: string;
  /** a short line under the title: why it is listed */
  context: string;
  /** ISO date the item is due, if it has one */
  due: string | null;
  /** 0 failed, 1 overdue, 2 due soon / open */
  urgency: 0 | 1 | 2;
  /** past its due date or never verified */
  late: boolean;
  /** in "Mine": assigned to me, checked last by me, or owned by me */
  mine: boolean;
  to: string;
  action: string;
}

export interface Work {
  items: WorkItem[];
  /**
   * Kinds whose list could not be loaded (server or network error). A list the role may not
   * read (403) is not counted: it is not missing, it is simply not this person's work.
   */
  failed: WorkItem["kind"][];
}

const EXCEPTION_TASK: Record<ExceptionWorkItem["task"], { text: (x: ExceptionWorkItem) => string; action: string }> = {
  review: { text: () => t("Exception · needs review"), action: t("Review") },
  proof: { text: () => t("Exception · proof missing"), action: t("Attach proof") },
  returned: { text: () => t("Exception · sent back"), action: t("Open") },
  approve: { text: (x) => t("Exception · {user} asks for approval", { user: x.requested_by }), action: t("Review") },
  expired: { text: (x) => t("Exception · expired on {date}", { date: fmtDate(x.due) }), action: t("Open") },
  reopened: { text: () => t("Exception · reopened"), action: t("Open") },
  ending: { text: (x) => t("Exception · ends on {date}", { date: fmtDate(x.due) }), action: t("Open") },
};

const MAX_AGE = 5 * 60 * 1000;
let cache: { user: string; changes: number; at: number; work: Promise<Work> } | null = null;

/**
 * Everything open: rule and log source checks due within 30 days, open tasks, open detection
 * requests and open findings from tests. Shared by My work and the menu badges, and loaded again
 * after a change was saved or when it is older than five minutes.
 */
export function loadWork(user: Pick<User, "username">, force = false): Promise<Work> {
  const c = cache;
  if (!force && c && c.user === user.username && c.changes === changeCount() && Date.now() - c.at < MAX_AGE) return c.work;
  const me = user.username;
  const work = Promise.allSettled([
    api.due(30),
    api.logSourceStatuses(30),
    api.tasks({ status: "open" }),
    api.detectionRequests(),
    api.testGaps(false),
    api.exceptionWork(),
    api.exceptionsLive(),
  ]).then(([due, ls, tasks, reqs, gaps, exceptions, live]) => {
    const accepted = new Set(
      live.status === "fulfilled" ? live.value.filter((e) => e.accepted && e.kind === "log_source").map((e) => e.key) : [],
    );
    const items: WorkItem[] = [];
    if (due.status === "fulfilled")
      for (const d of due.value) {
        const failed = !!d.issues_at;
        const over = isOverdue(d);
        items.push({
          id: `rule:${d.code}`,
          kind: "rule",
          code: d.code,
          title: d.name,
          context: failed ? t("Issues found") : !d.due ? t("Never verified") : over ? t("Check overdue") : t("Check due soon"),
          due: d.due,
          urgency: failed ? 0 : over ? 1 : 2,
          late: over,
          mine: d.last_verified_by === me,
          to: `/usecases/l3/${d.code}`,
          action: t("Record check"),
        });
      }
    if (ls.status === "fulfilled")
      for (const x of ls.value) {
        if (x.status === "ok") continue;
        // accepted: no open work (AK-36); a check that is only due or overdue still is
        if ((x.status === "never" || x.status === "issues") && accepted.has(String(x.id))) continue;
        items.push({
          id: `ls:${x.id}`,
          kind: "log_source",
          code: t("Log source"),
          title: x.name,
          context:
            x.status === "issues"
              ? t("Issues found")
              : x.status === "never"
                ? t("Never verified")
                : x.status === "overdue"
                  ? t("Check overdue")
                  : t("Check due soon"),
          due: x.due,
          urgency: x.status === "issues" ? 0 : x.status === "due" ? 2 : 1,
          late: x.status === "overdue" || x.status === "never",
          mine: x.owner === me || x.last_verified_by === me,
          to: "/verification/due?tab=log-sources",
          action: t("Record check"),
        });
      }
    if (tasks.status === "fulfilled")
      for (const x of tasks.value) {
        items.push({
          id: `task:${x.id}`,
          kind: "task",
          code: x.code,
          title: x.title,
          context: x.assignee ? t("Task · assigned to {name}", { name: x.assignee }) : t("Task · not assigned"),
          due: x.due_date,
          urgency: x.overdue ? 1 : 2,
          late: x.overdue,
          mine: x.assignee === me,
          to: taskOwnerLink(x),
          action: t("Open"),
        });
      }
    if (reqs.status === "fulfilled")
      for (const r of reqs.value.requests) {
        if (r.archived || (r.status !== "open" && r.status !== "in_progress")) continue;
        items.push({
          id: `req:${r.system_id}:${r.key}`,
          kind: "request",
          code: r.system_name,
          title: r.title,
          context: r.status === "open" ? t("Detection request · open") : t("Detection request · in progress"),
          due: null,
          urgency: 2,
          late: false,
          mine: false,
          to: `/requests?system=${r.system_id}`,
          action: t("Open"),
        });
      }
    if (gaps.status === "fulfilled")
      for (const g of gaps.value) {
        items.push({
          id: `gap:${g.test_id}:${g.l3_code ?? g.technique}:${g.scope}`,
          kind: "finding",
          code: g.l3_code ?? g.technique,
          title: g.rule_name ?? g.technique_name ?? g.test_title,
          context: g.outcome === "logged" ? t("Finding · only logged") : t("Finding · not detected"),
          due: null,
          urgency: 0,
          late: false,
          mine: false,
          to: `/verification/tests/${g.test_id}`,
          action: t("Review finding"),
        });
      }
    if (exceptions.status === "fulfilled")
      for (const x of exceptions.value.items) {
        items.push({
          id: `ex:${x.number}:${x.task}`,
          kind: "exception",
          code: x.code,
          title: gapTitle(x.kind, x.title),
          context: EXCEPTION_TASK[x.task].text(x),
          due: x.due,
          urgency: x.task === "reopened" || x.task === "expired" ? 1 : x.urgent ? 1 : 2,
          late: x.task === "expired",
          mine: x.mine,
          to: exceptionHref(x.number),
          action: EXCEPTION_TASK[x.task].action,
        });
      }
    items.sort((a, b) => a.urgency - b.urgency || (a.due ?? "9999").localeCompare(b.due ?? "9999") || a.title.localeCompare(b.title));
    const sources: [PromiseSettledResult<unknown>, WorkItem["kind"]][] = [
      [due, "rule"],
      [ls, "log_source"],
      [tasks, "task"],
      [reqs, "request"],
      [gaps, "finding"],
      [exceptions, "exception"],
    ];
    const failed = sources
      .filter(([r]) => r.status === "rejected" && !(r.reason instanceof ApiError && r.reason.status === 403))
      .map(([, kind]) => kind);
    return { items, failed };
  });
  cache = { user: me, changes: changeCount(), at: Date.now(), work };
  // a failed load is not kept, so the next look tries again
  work.then(
    (w) => {
      if (w.failed.length && cache?.work === work) cache = null;
    },
    () => {
      if (cache?.work === work) cache = null;
    },
  );
  return work;
}

/** The open work for the signed-in user, loaded again when `key` changes (e.g. the address). */
export function useWork(user: Pick<User, "username" | "role"> | null, key?: unknown): Work | null {
  const [work, setWork] = useState<Work | null>(null);
  useEffect(() => {
    if (!user || user.role === "red_team") return;
    let live = true;
    void loadWork(user).then((w) => live && setWork(w));
    return () => {
      live = false;
    };
  }, [user?.username, key]);
  return work;
}

/**
 * Menu badges: open work under Mine, open requests and overdue rule checks. A count is null when
 * the list behind it could not be loaded, so the menu never shows "nothing" for a failed load.
 */
export function workCounts(work: Work | null): { mine: number | null; requests: number | null; overdue: number | null } {
  const items = work?.items ?? [];
  const failed = work?.failed ?? [];
  return {
    mine: failed.length ? null : items.filter((x) => x.mine).length,
    requests: failed.includes("request") ? null : items.filter((x) => x.kind === "request").length,
    overdue: failed.includes("rule") ? null : items.filter((x) => x.kind === "rule" && x.late).length,
  };
}
