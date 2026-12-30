import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import {
  api,
  type ExceptionDetail,
  type ExceptionGapDetail,
  type ExceptionInput,
  type ExceptionKind,
} from "../api";
import { useAuth } from "../auth";
import { PageHelp } from "../components/HelpTip";
import { MarkdownField } from "../components/Markdown";
import { DateInput, ErrorNote, ShowMore, useLoad, useShowMore, useUnsavedGuard } from "../components/ui";
import { t } from "../i18n";
import { exceptionHref, gapText, gapTitle, KIND_HINT, KIND_LABEL, KINDS } from "../lib/exceptions";
import { fmtDate, today } from "../lib/format";

const RISK = [t("Very low"), t("Low"), t("Medium"), t("High"), t("Very high")];
const INHERITED = "inherited";

interface Form {
  reason: string;
  controls: string;
  fix_plan: string;
  fix_by: string;
  residual_risk: number | null;
  owner: string; // "" | "inherited" | id
  months: number;
}

/** The same day `n` months on, or the last day of that month (as the server does it). */
export function inMonths(from: string, n: number): string {
  const [y, m, d] = from.split("-").map(Number);
  const last = new Date(Date.UTC(y, m - 1 + n + 1, 0)).getUTCDate();
  return new Date(Date.UTC(y, m - 1 + n, Math.min(d, last))).toISOString().slice(0, 10);
}

const exCode = (n: number) => `EX-${String(n).padStart(3, "0")}`;

/** /exceptions/new without a gap: first the kind, then one of the gaps that exist now (AK-8). */
function PickGap({ onPick }: { onPick: (kind: ExceptionKind, key: string) => void }) {
  const [params, setParams] = useSearchParams();
  const kind = KINDS.find((k) => k === params.get("kind")) ?? null;
  const [q, setQ] = useState("");
  const gaps = useLoad(() => (kind ? api.exceptionGaps(kind) : Promise.resolve([])), [kind]);
  const needle = q.trim().toLowerCase();
  const rows = useMemo(
    () =>
      (gaps.data ?? []).filter(
        (g) =>
          kind && (!needle || [g.code, gapTitle(kind, g.title), gapText(kind, g.gap)].join(" ").toLowerCase().includes(needle)),
      ),
    [gaps.data, kind, needle],
  );
  const page = useShowMore(rows, 30);
  return (
    <>
      <section className="card stack" aria-labelledby="kindh">
        <h2 id="kindh">{t("1. What kind of gap is it?")}</h2>
        <div className="ex-kinds" role="radiogroup" aria-labelledby="kindh">
          {KINDS.map((k) => (
            <label key={k} className={"ex-kind" + (kind === k ? " is-on" : "")}>
              <input type="radio" name="ex-kind" checked={kind === k} onChange={() => setParams({ kind: k }, { replace: true })} />
              <span>
                <strong>{KIND_LABEL[k]}</strong>
                <span className="small muted">{KIND_HINT[k]}</span>
              </span>
            </label>
          ))}
        </div>
      </section>
      {kind && (
        <section className="card stack" aria-labelledby="gaph">
          <h2 id="gaph">{t("2. Which one?")}</h2>
          <input
            className="input tap"
            type="search"
            aria-label={t("Search gaps")}
            placeholder={t("Search gaps")}
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          <ErrorNote error={gaps.error} onRetry={() => void gaps.reload()} />
          {gaps.loading ? (
            <p className="muted">{t("Loading…")}</p>
          ) : (
            <ul className="plain-list ex-gaps">
              {page.shown.map((g) => (
                <li key={g.key}>
                  <div className="grow">
                    <span className="strong-500">
                      {g.code && <span className="mono small muted">{g.code} </span>}
                      {gapTitle(kind, g.title)}
                    </span>
                    <div className="small muted">{gapText(kind, g.gap)}</div>
                  </div>
                  {g.exception ? (
                    <Link to={exceptionHref(g.exception)}>{t("Has {code}", { code: exCode(g.exception) })}</Link>
                  ) : (
                    <button type="button" className="btn btn-sm tap" onClick={() => onPick(kind, g.key)}>
                      {t("Choose")}
                    </button>
                  )}
                </li>
              ))}
              {!rows.length && (
                <li className="muted">{gaps.data?.length ? t("Nothing matches the filter.") : t("There is no such gap right now.")}</li>
              )}
            </ul>
          )}
          <ShowMore {...page} />
        </section>
      )}
    </>
  );
}

/**
 * The request: new (?kind=&key=), a renewal or the completion of an imported entry, or a change of
 * an open request (/exceptions/:n/request).
 */
export default function ExceptionForm() {
  const { n } = useParams();
  const { can } = useAuth();
  const [params, setParams] = useSearchParams();
  const key = params.get("key");
  const kind = KINDS.find((k) => k === params.get("kind")) ?? null;
  const load = useLoad(async (): Promise<{ gap: ExceptionGapDetail; ex: ExceptionDetail | null } | null> => {
    if (n) {
      const ex = await api.exception(Number(n) || 0);
      return { ex, gap: await api.exceptionGap(ex.kind, ex.key) };
    }
    return kind && key ? { ex: null, gap: await api.exceptionGap(kind, key) } : null;
  }, [n, kind, key]);
  const ex = load.data?.ex ?? null;
  const title = !n
    ? t("New exception")
    : !ex
      ? t("Exceptions")
      : ex.request
        ? t("Change request {code}", { code: ex.code })
        : ex.status === "needs_review"
          ? t("Complete {code}", { code: ex.code })
          : t("Renew {code}", { code: ex.code });
  return (
    <>
      <nav className="crumbs" aria-label={t("Breadcrumb")}>
        <Link to="/exceptions">{t("Exceptions")}</Link> /{" "}
        {ex ? <Link to={exceptionHref(ex.number)}>{ex.code}</Link> : <span>{t("New exception")}</span>}
      </nav>
      <header className="page-header">
        <h1>{title}<PageHelp /></h1>
      </header>
      {!can("admin", "analyst") ? (
        <p className="form-notice">{t("Only admins and analysts can ask for an exception.")}</p>
      ) : !n && !(kind && key) ? (
        <PickGap onPick={(k, v) => setParams({ kind: k, key: v })} />
      ) : (
        <>
          <ErrorNote error={load.error} onRetry={() => void load.reload()} />
          {load.error && (
            <p>
              <Link to={n ? exceptionHref(Number(n)) : "/exceptions/new"}>{n ? t("Back to the exception") : t("Choose another gap")}</Link>
            </p>
          )}
          {!load.data && !load.error && <p className="muted">{t("Loading…")}</p>}
          {load.data && <RequestForm key={`${n}-${load.data.gap.key}`} gap={load.data.gap} ex={ex} onTaken={() => void load.reload()} />}
        </>
      )}
    </>
  );
}

function RequestForm({ gap, ex, onTaken }: { gap: ExceptionGapDetail; ex: ExceptionDetail | null; onTaken: () => void }) {
  const navigate = useNavigate();
  const kind = gap.kind;
  const technique = kind === "technique";
  const choices = technique ? [6, 12] : [3, 6, 12];
  const change = ex?.request ?? null;
  const last = ex?.versions[0] ?? null;
  // a renewal keeps what is likely the same; reason and fix date must be given again
  const from = change ?? last;
  const owners = useLoad(() => (technique ? Promise.resolve(null) : api.riskOwners()), [technique]);
  const initial = useMemo<Form>(() => {
    const known = from?.owner_name
      ? from.owner_id
        ? String(from.owner_id)
        : gap.inherited
          ? INHERITED
          : ""
      : gap.owner
        ? gap.owner.id
          ? String(gap.owner.id)
          : INHERITED
        : "";
    return {
      reason: change || last?.state === "import" ? (from?.reason ?? "") : "",
      controls: from?.controls ?? "",
      fix_plan: from?.fix_plan ?? "",
      fix_by: change?.fix_by ?? "",
      residual_risk: from?.residual_risk ?? null,
      owner: known,
      months: change?.months ?? 6,
    };
  }, []);
  const [form, setForm] = useState(initial);
  const [error, setError] = useState<string | null>(null);
  const [missing, setMissing] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState<number | null>(null);
  useUnsavedGuard(saved === null && JSON.stringify(form) !== JSON.stringify(initial));
  useEffect(() => {
    if (saved !== null) navigate(exceptionHref(saved), { replace: true });
  }, [saved]);
  const set = (p: Partial<Form>) => setForm((f) => ({ ...f, ...p }));

  if (!ex && gap.exception)
    return (
      <p className="form-notice">
        {t("This gap already has an exception:")} <Link to={exceptionHref(gap.exception)}>{exCode(gap.exception)}</Link>
      </p>
    );

  const active = owners.data?.owners.filter((o) => o.active || String(o.id) === form.owner) ?? [];
  const suggested = gap.owner && form.owner === (gap.owner.id ? String(gap.owner.id) : INHERITED);
  const origin = suggested
    ? {
        system: t("Suggested: business owner of the system."),
        log_source: t("Suggested: owner of the log source."),
        l1: t("Suggested: default for {name}.", { name: gap.owner!.of }),
        source: t("Suggested: default for {name}.", { name: gap.owner!.of }),
        other: t("Suggested: default for everything else."),
      }[gap.owner!.origin]
    : null;
  const ownerChanged =
    !!change?.proof &&
    form.owner !== (change.owner_id ? String(change.owner_id) : INHERITED);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const gapsInForm = [
      !form.reason.trim() && t("Reason"),
      !technique && !form.controls.trim() && t("Compensating controls"),
      !technique && !form.fix_plan.trim() && t("Fix plan"),
      !technique && !form.fix_by && t("Fix date"),
      !technique && !form.residual_risk && t("Residual risk"),
      !technique && !form.owner && t("Risk owner"),
    ].filter((x): x is string => !!x);
    setMissing(gapsInForm);
    setError(null);
    if (gapsInForm.length) return;
    const body: ExceptionInput = technique
      ? { reason: form.reason, months: form.months }
      : {
          reason: form.reason,
          months: form.months,
          controls: form.controls,
          fix_plan: form.fix_plan,
          fix_by: form.fix_by,
          residual_risk: form.residual_risk,
          owner_id: form.owner === INHERITED ? null : Number(form.owner),
          owner_inherited: form.owner === INHERITED,
        };
    setBusy(true);
    try {
      const out = change
        ? await api.changeException(ex!.number, body)
        : ex
          ? await api.renewException(ex.number, body)
          : await api.createException({ kind, key: gap.key, ...body });
      setSaved(out.number);
    } catch (err) {
      setError((err as Error).message);
      if ((err as Error).message.includes("EX-")) onTaken();
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="stack-lg ex-form" onSubmit={submit} noValidate>
      <section className="card stack-xs" aria-label={t("Detection gap")}>
        <span className="small muted">
          {KIND_LABEL[kind]}
          {gap.code && <> · <span className="mono">{gap.code}</span></>}
        </span>
        <strong>{gapTitle(kind, gap.title)}</strong>
        <span className="small">{gapText(kind, gap.gap)}</span>
      </section>
      {change?.state === "returned" && (
        <p className="form-notice">
          <strong>{t("Sent back by {user}:", { user: change.returned_by })}</strong> {change.returned_note}
        </p>
      )}
      <section className="card stack">
        <MarkdownField
          label={(technique ? t("Why does it not apply here?") : t("Reason: why is the gap accepted?")) + " *"}
          value={form.reason}
          onChange={(v) => set({ reason: v })}
          placeholder={technique ? t("e.g. no macOS endpoints in scope") : undefined}
        />
        {!technique && (
          <>
            <MarkdownField
              label={t("Compensating controls: what limits the risk meanwhile?") + " *"}
              value={form.controls}
              onChange={(v) => set({ controls: v })}
            />
            <MarkdownField label={t("Fix plan: how will the gap be closed?") + " *"} value={form.fix_plan} onChange={(v) => set({ fix_plan: v })} />
            <div className="form-grid">
              <label className="field">
                {t("Fix date")} *
                <DateInput className="input" min={today()} value={form.fix_by} onChange={(e) => set({ fix_by: e.target.value })} />
              </label>
              <label className="field">
                {t("Residual risk")} *
                <select
                  className="input"
                  value={form.residual_risk ?? ""}
                  onChange={(e) => set({ residual_risk: e.target.value ? Number(e.target.value) : null })}
                >
                  <option value="">{t("Please choose")}</option>
                  {RISK.map((label, i) => (
                    <option key={label} value={i + 1}>
                      {i + 1} · {label}
                    </option>
                  ))}
                </select>
              </label>
              <label className="field">
                {t("Risk owner")} *
                <select className="input" value={form.owner} onChange={(e) => set({ owner: e.target.value })}>
                  <option value="">{t("Please choose")}</option>
                  {gap.inherited && !gap.inherited.id && <option value={INHERITED}>{gap.inherited.name}</option>}
                  {active.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.name}
                      {o.department && ` (${o.department})`}
                    </option>
                  ))}
                </select>
                {origin && <span className="small muted">{origin}</span>}
              </label>
            </div>
            <ErrorNote error={owners.error} onRetry={() => void owners.reload()} />
            {owners.data && !active.length && !gap.inherited && (
              <p className="form-notice small">
                {t("There is no risk owner yet.")} <Link to="/settings/risk-owners">{t("Add risk owners in Settings")}</Link>
              </p>
            )}
            {ownerChanged && (
              <p className="form-notice small">{t("With another risk owner the attached proof no longer fits: it is removed and must be attached again.")}</p>
            )}
          </>
        )}
        <fieldset className="radio-row">
          <legend>{technique ? t("Check again after") : t("Accept for")} *</legend>
          {choices.map((m) => (
            <label key={m}>
              <input type="radio" name="ex-months" checked={form.months === m} onChange={() => set({ months: m })} />
              {t("{n} months", { n: m })}
            </label>
          ))}
        </fieldset>
        <p className="small muted" style={{ margin: 0 }}>
          {t("Valid until {date} at the latest.", { date: fmtDate(inMonths(today(), form.months)) })}{" "}
          {technique
            ? t("Another admin confirms that it does not apply.")
            : t("Next you attach the proof that the risk owner agrees; then another admin checks and approves it.")}
        </p>
        {missing.length > 0 && <ErrorNote error={t("Please fill in: {list}", { list: missing.join(", ") })} />}
        <ErrorNote error={error} />
        <div className="row-actions">
          <Link className="btn" to={ex ? exceptionHref(ex.number) : "/exceptions"}>
            {t("Cancel")}
          </Link>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {t("Send request")}
          </button>
        </div>
      </section>
    </form>
  );
}
