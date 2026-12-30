import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, changeCount, type ExceptionKind, type LiveException } from "../api";
import { useAuth } from "../auth";
import { t } from "../i18n";
import { acceptedText, exceptionHref, newExceptionHref, STATUS } from "../lib/exceptions";

let cache: { changes: number; at: number; list: Promise<LiveException[]> } | null = null;

/**
 * The exceptions that are not closed, for the labels next to gaps. Pages share one load, which is
 * repeated after a change in this tab and after a minute.
 */
export function useLiveExceptions(): LiveException[] | null {
  const { user } = useAuth();
  const [list, setList] = useState<LiveException[] | null>(null);
  const changes = changeCount();
  useEffect(() => {
    if (!user || user.role === "red_team") return;
    let live = true;
    if (!cache || cache.changes !== changes || Date.now() - cache.at > 60_000)
      cache = { changes, at: Date.now(), list: api.exceptionsLive() };
    const mine = cache;
    mine.list.then(
      (x) => live && setList(x),
      () => {
        // the page works without the labels; the next look tries again
        if (cache === mine) cache = null;
      },
    );
    return () => {
      live = false;
    };
  }, [user?.username, changes]);
  return list;
}

export const findException = (list: LiveException[] | null, kind: ExceptionKind, key: string | number) =>
  list?.find((e) => e.kind === kind && e.key === String(key)) ?? null;

/** "Accepted until …" (or the state of the request) with a link to the exception. */
export function ExceptionBadge({ e }: { e: LiveException }) {
  return (
    <Link to={exceptionHref(e.number)} className={"pill chip-link " + (e.accepted ? "pill-accepted" : "pill-muted")}>
      {e.accepted ? acceptedText(e.kind, e.end_date) : `${e.code}: ${STATUS[e.status].label}`}
    </Link>
  );
}

/**
 * Next to a gap: its exception, or for editors the way to ask for one. `gap` false: the gap does
 * not exist, so only a label of an exception that still runs is shown.
 */
export function ExceptionMark({
  kind,
  id,
  gap = true,
  quiet,
  list,
}: {
  kind: ExceptionKind;
  id: string | number;
  gap?: boolean;
  /** a small link instead of a button, for long tables */
  quiet?: boolean;
  list: LiveException[] | null;
}) {
  const { can } = useAuth();
  const e = findException(list, kind, id);
  if (e) return <ExceptionBadge e={e} />;
  if (!gap || !list || !can("admin", "analyst")) return null;
  return (
    <Link className={quiet ? "small" : "btn btn-sm tap"} to={newExceptionHref(kind, id)}>
      {kind === "technique" ? t("Not applicable") : t("Accept risk")}
    </Link>
  );
}
