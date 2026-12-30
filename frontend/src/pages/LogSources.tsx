import { useMemo, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  api,
  LOG_SOURCE_CHECKS,
  type CheckResult,
  type LogSourceCheck,
  type LogSourceState,
  type LogSourceStatus,
} from "../api";
import { useAuth } from "../auth";
import { Markdown, MarkdownField } from "../components/Markdown";
import { DataComponentsEditor, DcBar } from "../components/DataComponents";
import { DettectImportDialog } from "../components/DettectImport";
import { LogSourceConfigFiles } from "../components/LogSourceConfigFiles";
import { deleteRefConfirmed, RefFormDialog } from "../components/RefEditor";
import { ErrorNote, Modal, ShowMore, useLoad, useShowMore, DateInput } from "../components/ui";
import { fmtDate } from "../lib/format";
import { CHECK_HINT, CHECK_LABEL, STATE_CLASS, STATE_LABEL } from "../lib/logSources";
import { DueWindow } from "../components/DueWindow";
import { t } from "../i18n";
import { ExceptionMark, useLiveExceptions } from "../components/Exceptions";
import { PageHelp } from "../components/HelpTip";

type Filter = "all" | "overdue" | "issues" | "due";
type DialogTab = "dc" | "cfg" | "history";


const FILTER_PARAM: Record<string, Filter> = { overdue: "overdue", failed: "issues", soon: "due" };

/** Build › Log sources: what each log source delivers, who owns it and how healthy it is. */
export default function LogSources() {
  const { can } = useAuth();
  const editor = can("admin", "analyst");
  const [importing, setImporting] = useState(false);
  const [adding, setAdding] = useState(false);
  const [version, setVersion] = useState(0);
  return (
    <>
      <header className="page-header">
        <div>
          <h1>{t("Log sources")}<PageHelp /></h1>
          <div className="subtitle">{t("What each log source delivers to the SIEM, who owns it and whether its last check is in time.")}</div>
        </div>
        {editor && (
          <div className="row-actions">
            <button type="button" className="btn" onClick={() => setImporting(true)}>
              {t("Import DeTT&CT file")}
            </button>
            <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}>
              {t("New log source")}
            </button>
          </div>
        )}
      </header>
      <LogSourceList key={version} mode="catalogue" />
      {adding && (
        <RefFormDialog
          kind="log_source"
          title={t("New log source")}
          onClose={() => setAdding(false)}
          onSaved={() => setVersion((n) => n + 1)}
        />
      )}
      {importing && <DettectImportDialog onClose={() => setImporting(false)} onDone={() => setVersion((n) => n + 1)} />}
    </>
  );
}

/**
 * The log source table in two modes: "checks" (Verify › Due checks: what is due, overdue or found
 * issues, issue #75) and "catalogue" (Build › Log sources: owner, use and data components).
 */
export function LogSourceList({ mode }: { mode: "checks" | "catalogue" }) {
  const { can } = useAuth();
  const editor = can("admin", "analyst");
  const live = useLiveExceptions();
  const checks = mode === "checks";
  const [params] = useSearchParams();
  const [days, setDays] = useState(30);
  const [filter, setFilter] = useState<Filter>(() => (checks && FILTER_PARAM[params.get("f") ?? ""]) || "all");
  const [q, setQ] = useState("");
  const [verifying, setVerifying] = useState<LogSourceStatus | null>(null);
  const [details, setDetails] = useState<LogSourceStatus | null>(null);
  const [detailsTab, setDetailsTab] = useState<DialogTab>("dc");
  const open = (x: LogSourceStatus, tab: DialogTab = "dc") => {
    setDetailsTab(tab);
    setDetails(x);
  };
  const rows = useLoad(() => api.logSourceStatuses(days), [days]);
  const catalogue = useLoad(() => api.dataComponents(), []);
  const dcTotal = catalogue.data?.groups.reduce((n, g) => n + g.components.length, 0) ?? 0;
  const all = rows.data ?? [];
  const ready = !!rows.data;
  // when every log source is in the same state, one line says so instead of a pill on every row
  const sameState = all.length > 1 && all.every((x) => x.status === all[0].status) ? all[0].status : null;
  // never verified counts as overdue, like rules
  const isOverdue = (x: LogSourceStatus) => x.status === "overdue" || x.status === "never";
  const counts = {
    overdue: all.filter(isOverdue).length,
    issues: all.filter((x) => x.status === "issues").length,
    due: all.filter((x) => x.status === "due").length,
    verified: all.filter((x) => x.status === "ok" || x.status === "due").length,
  };
  const needle = q.trim().toLowerCase();
  const order: Record<LogSourceState, number> = { issues: 0, overdue: 1, never: 2, due: 3, ok: 4 };
  const shown = useMemo(
    () =>
      all
        .filter(
          (x) =>
            (filter === "all" ||
              (filter === "overdue" && isOverdue(x)) ||
              (filter === "issues" && x.status === "issues") ||
              (filter === "due" && x.status === "due")) &&
            (!needle || [x.name, x.owner, x.description].join(" ").toLowerCase().includes(needle)),
        )
        .sort((a, b) => order[a.status] - order[b.status] || (a.due ?? "").localeCompare(b.due ?? "") || a.name.localeCompare(b.name)),
    [all, filter, needle],
  );
  const page = useShowMore(shown, 50);
  const pick = (f: Filter) => setFilter((x) => (x === f ? "all" : f));
  const cards: { key: Filter | null; label: string; value: string; sub: string }[] = [
    {
      key: null,
      label: t("Log source health"),
      value: ready && all.length ? `${Math.round((counts.verified / all.length) * 100)} %` : "–",
      sub: t("{a} of {b} log sources verified in time", { a: counts.verified, b: all.length }),
    },
    { key: "overdue", label: t("Late"), value: ready ? String(counts.overdue) : "–", sub: t("Overdue or never verified, as for rules") },
    { key: "issues", label: t("Issues found"), value: ready ? String(counts.issues) : "–", sub: t("Last check found issues; not verified until a check is OK") },
    { key: "due", label: t("Due soon"), value: ready ? String(counts.due) : "–", sub: t("Verified, due in the chosen window") },
  ];

  return (
    <>
      {checks && (
      <section className="kpi-grid" aria-label={t("Verification figures")}>
        {cards.map((c) =>
          c.key ? (
            <button
              key={c.key}
              type="button"
              className={"card kpi kpi-btn" + (filter === c.key ? " active" : "")}
              aria-pressed={filter === c.key}
              onClick={() => pick(c.key as Filter)}
            >
              <span className="kpi-label">{c.label}</span>
              <span className="kpi-value">{c.value}</span>
              <span className="kpi-sub">{c.sub}</span>
            </button>
          ) : (
            <div key={c.label} className="card kpi">
              <span className="kpi-label">{c.label}</span>
              <span className="kpi-value">{c.value}</span>
              <span className="kpi-sub">{c.sub}</span>
            </div>
          ),
        )}
      </section>
      )}

      <div className="filter-bar">
        {checks ? (
        <DueWindow days={days} onChange={setDays} />
        ) : <span />}
        <input
          className="input filter-search tap"
          type="search"
          aria-label={t("Search log sources")}
          placeholder={t("Search log sources")}
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
      </div>

      <ErrorNote error={rows.error} onRetry={() => void rows.reload()} />
      {sameState && sameState !== "ok" && (
        <p className="form-notice small">
          {t("All {n} log sources: {state}.", { n: all.length, state: STATE_LABEL[sameState] })}{" "}
          {sameState === "never" && t("Record a check on Due checks to start the verification history.")}
        </p>
      )}
      <div className="card table-card">
        <table className="table table-stack">
          <thead>
            <tr>
              <th>{t("Log source")}</th>
              <th>{t("Owner")}</th>
              {!checks && <th>{t("Used by")}</th>}
              {!checks && <th>{t("Data components")}</th>}
              {!checks && <th>{t("Config files")}</th>}
              {checks && <th>{t("Last verified")}</th>}
              {checks && <th>{t("Due")}</th>}
              <th>{t("State")}</th>
              {/* the name opens the details on the catalogue; only Due checks needs a button */}
              {checks && (
                <th>
                  <span className="sr-only">{t("Actions")}</span>
                </th>
              )}
            </tr>
          </thead>
          <tbody>
            {page.shown.map((x) => (
              <tr key={x.id}>
                <td>
                  <button type="button" className="link-btn strong-500" onClick={() => open(x)}>
                    {x.name}
                  </button>
                  {x.description && <div className="small muted clamp-2">{x.description}</div>}
                </td>
                <td data-label={t("Owner")}>{x.owner || <span className="muted">–</span>}</td>
                {!checks && (
                <td data-label={t("Used by")} className="small">
                  <Link to={`/usecases?view=table&ref_kind=log_source&ref=${encodeURIComponent(x.name)}`}>
                    {t("{n} L3 rules", { n: x.rules.length })}
                  </Link>
                  {x.systems.length > 0 && <span className="muted"> · {t("{n} systems", { n: x.systems.length })}</span>}
                </td>
                )}
                {!checks && (
                <td data-label={t("Data components")} className="small">
                  {x.dc_full + x.dc_partial > 0 ? (
                    <button
                      type="button"
                      className="link-btn dc-cell"
                      title={t("{full} Full · {partial} Partial", { full: x.dc_full, partial: x.dc_partial })}
                      onClick={() => open(x)}
                    >
                      <DcBar full={x.dc_full} partial={x.dc_partial} total={dcTotal} width={90} />
                      <span>{t("{full} Full · {partial} Partial", { full: x.dc_full, partial: x.dc_partial })}</span>
                    </button>
                  ) : (
                    <button type="button" className="link-btn muted" onClick={() => open(x)}>
                      {editor ? t("Not mapped yet – map") : t("Not mapped yet")}
                    </button>
                  )}
                  {x.dc_full + x.dc_partial > 0 && (
                    <div>
                      <Link to={`/attack?tab=suggestions&ls=${x.id}`}>{t("Suggestions for this source")}</Link>
                    </div>
                  )}
                </td>
                )}
                {!checks && (
                <td data-label={t("Config files")} className="small">
                  <button
                    type="button"
                    className={"link-btn" + (x.config_files ? "" : " muted")}
                    onClick={() => open(x, "cfg")}
                  >
                    {x.config_files === 1
                      ? t("1 file")
                      : x.config_files
                        ? t("{n} files", { n: x.config_files })
                      : editor
                        ? t("None – add")
                        : t("None")}
                  </button>
                </td>
                )}
                {checks && (
                <>
                <td className="date" data-label={t("Last verified")}>
                  {fmtDate(x.last_verified_at)}
                  {x.last_verified_by && <span className="muted"> · {x.last_verified_by}</span>}
                </td>
                <td className="date" data-label={t("Due")}>
                  {fmtDate(x.due)}
                  {x.verification_interval_days && (
                    <div className="small muted">{t("every {n} days", { n: x.verification_interval_days })}</div>
                  )}
                </td>
                </>
                )}
                <td data-label={t("State")}>
                  {sameState ? (
                    <span className="muted small">{STATE_LABEL[x.status]}</span>
                  ) : checks ? (
                    <span className={STATE_CLASS[x.status]}>{STATE_LABEL[x.status]}</span>
                  ) : (
                    <Link to="/verification/due?tab=log-sources" className={STATE_CLASS[x.status] + " chip-link"} title={t("Open due checks")}>
                      {STATE_LABEL[x.status]}
                    </Link>
                  )}
                  {(x.status === "never" || x.status === "issues") && (
                    <div className="ex-mark">
                      <ExceptionMark kind="log_source" id={x.id} list={live} />
                    </div>
                  )}
                </td>
                {checks && (
                  <td className="num cell-action">
                    {editor ? (
                      <button type="button" className="btn btn-sm tap" onClick={() => setVerifying(x)}>
                        {t("Record check")}
                      </button>
                    ) : (
                      <button type="button" className="btn btn-sm tap" onClick={() => open(x)}>
                        {t("History")}
                      </button>
                    )}
                  </td>
                )}
              </tr>
            ))}
            {ready && !shown.length && (
              <tr className="row-empty">
                <td colSpan={6} className="muted">
                  {all.length ? t("No log source matches the filter.") : t("No log sources yet. Add one with New log source.")}
                </td>
              </tr>
            )}
          </tbody>
        </table>
        <ShowMore {...page} />
      </div>

      {verifying && (
        <VerifyLogSourceDialog source={verifying} onClose={() => setVerifying(null)} onSaved={() => void rows.reload()} />
      )}
      {details && (
        <LogSourceDialog
          source={details}
          initialTab={detailsTab}
          editor={editor}
          onClose={() => setDetails(null)}
          onSaved={() => void rows.reload()}
          onDeleted={() => {
            setDetails(null);
            void rows.reload();
          }}
          onVerify={() => {
            setVerifying(details);
            setDetails(null);
          }}
        />
      )}
    </>
  );
}

/** Record one check of a log source: four items, each OK / issues / not applicable. */
export function VerifyLogSourceDialog({
  source,
  onClose,
  onSaved,
}: {
  source: LogSourceStatus;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [checks, setChecks] = useState<Record<LogSourceCheck, { result: CheckResult; note: string }>>(
    () => Object.fromEntries(LOG_SOURCE_CHECKS.map((c) => [c, { result: "ok" as CheckResult, note: "" }])) as Record<
      LogSourceCheck,
      { result: CheckResult; note: string }
    >,
  );
  const [note, setNote] = useState("");
  const [when, setWhen] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const issues = LOG_SOURCE_CHECKS.some((c) => checks[c].result === "issues");
  const files = useLoad(() => api.lsFiles(source.id), [source.id]);
  const versions = (files.data ?? []).filter((f) => f.head);
  const set = (c: LogSourceCheck, patch: Partial<{ result: CheckResult; note: string }>) =>
    setChecks((x) => ({ ...x, [c]: { ...x[c], ...patch } }));

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.verifyLogSource(source.id, { checks, note, ...(when ? { verified_at: when } : {}) });
      onSaved();
      onClose();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const results: [CheckResult, string][] = [
    ["ok", t("OK")],
    ["issues", t("Issues found")],
    ["na", t("Not applicable")],
  ];
  return (
    <Modal title={t("Verify {name}", { name: source.name })} open onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <ErrorNote error={error} />
        <div className="ls-checks">
          {LOG_SOURCE_CHECKS.map((c) => (
            <fieldset key={c} className="ls-check">
              <legend className="sr-only">{CHECK_LABEL[c]}</legend>
              <div>
                <div className="ls-check-title">{CHECK_LABEL[c]}</div>
                <div className="small muted">{CHECK_HINT[c]}</div>
              </div>
              <div className="radio-row">
                {results.map(([v, label]) => (
                  <label key={v}>
                    <input type="radio" name={`ls-${c}`} checked={checks[c].result === v} onChange={() => set(c, { result: v })} />{" "}
                    {label}
                  </label>
                ))}
              </div>
              <input
                className="input input-sm"
                placeholder={checks[c].result === "issues" ? t("What is wrong?") : t("Note (optional)")}
                aria-label={t("Note on {check}", { check: CHECK_LABEL[c] })}
                maxLength={2000}
                value={checks[c].note}
                onChange={(e) => set(c, { note: e.target.value })}
              />
              {c === "configuration" && versions.length > 0 && (
                <div className="ls-file-check small">
                  <strong>
                    {t("Configuration files")} ({versions.length})
                  </strong>
                  <ul>
                    {versions.map((f) => (
                      <li key={f.id}>
                        <span className="mono">{f.name}</span> · r{f.head!.rev} ({f.head!.short}) · {f.head!.author},{" "}
                        {fmtDate(f.head!.created_at)}
                      </li>
                    ))}
                  </ul>
                  <span className="muted">
                    {issues
                      ? t("A check with issues tags no file versions.")
                      : t("Saved without issues, each of these versions gets a verified-<date> tag.")}
                  </span>
                </div>
              )}
            </fieldset>
          ))}
        </div>
        <MarkdownField label={t("Overall note")} value={note} onChange={setNote} rows={3} />
        <label className="field">
          {t("Date (leave empty for today)")}
          <DateInput className="input" value={when} onChange={(e) => setWhen(e.target.value)} />
        </label>
        {issues && (
          <p className="form-notice">{t("A check with issues is recorded, but the log source does not count as verified until a check is OK.")}</p>
        )}
        <div className="row-actions">
          <button type="button" className="btn" onClick={onClose}>
            {t("Cancel")}
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? t("Saving…") : t("Save verification")}
          </button>
        </div>
      </form>
    </Modal>
  );
}

/** Owner, interval, the ATT&CK data components and the check history of one log source. */
function LogSourceDialog({
  source,
  editor,
  onClose,
  onSaved,
  onDeleted,
  onVerify,
  initialTab = "dc",
}: {
  source: LogSourceStatus;
  editor: boolean;
  onClose: () => void;
  onSaved: () => void;
  onDeleted: () => void;
  onVerify: () => void;
  initialTab?: DialogTab;
}) {
  const [renaming, setRenaming] = useState(false);
  async function remove() {
    try {
      if (await deleteRefConfirmed("log_source", source)) onDeleted();
    } catch (err) {
      setError((err as Error).message);
    }
  }
  const history = useLoad(() => api.logSourceHistory(source.id), [source.id]);
  const [tab, setTab] = useState<DialogTab>(initialTab);
  const [fileCount, setFileCount] = useState(source.config_files);
  const [details, setDetailsText] = useState(source.details ?? "");
  const [owner, setOwner] = useState(source.owner);
  const [interval, setIntervalDays] = useState(source.verification_interval_days?.toString() ?? "");
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [savedDetails, setSavedDetails] = useState(source.details ?? "");
  const dirty =
    owner !== source.owner ||
    interval !== (source.verification_interval_days?.toString() ?? "") ||
    details !== savedDetails;

  async function save(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const st = await api.logSourceProfile(source.id, {
        owner,
        verification_interval_days: interval ? Number(interval) : null,
        details,
      });
      setSavedDetails(st.details);
      setSaved(true);
      onSaved();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  const resultLabel: Record<CheckResult, string> = { ok: t("OK"), issues: t("Issues found"), na: t("n/a") };
  return (
    <Modal title={source.name} open onClose={onClose} xl>
      <div className="stack">
        <p className="small muted" style={{ margin: 0 }}>
          <span className={STATE_CLASS[source.status]}>{STATE_LABEL[source.status]}</span>{" "}
          {source.due && t("Next check due {date}", { date: fmtDate(source.due) })}
        </p>
        <form className="stack-sm" onSubmit={save}>
          <ErrorNote error={error} />
          <div className="form-grid">
            <label className="field">
              {t("Owner")}
              <input
                className="input"
                disabled={!editor}
                maxLength={255}
                placeholder={t("Team or person responsible")}
                value={owner}
                onChange={(e) => {
                  setOwner(e.target.value);
                  setSaved(false);
                }}
              />
            </label>
            <label className="field">
              {t("Verify every (days)")}
              <input
                className="input"
                type="number"
                min={1}
                max={3650}
                disabled={!editor}
                placeholder={t("Default ({n})", { n: source.interval })}
                value={interval}
                onChange={(e) => {
                  setIntervalDays(e.target.value);
                  setSaved(false);
                }}
              />
            </label>
          </div>
          {editor ? (
            <MarkdownField
              label={t("Details")}
              value={details}
              rows={4}
              maxLength={20000}
              placeholder={t("How this log source is onboarded: collectors, network path, contacts, known limitations")}
              onChange={(v) => {
                setDetailsText(v);
                setSaved(false);
              }}
            />
          ) : (
            details && (
              <div className="field">
                <span>{t("Details")}</span>
                <Markdown text={details} className="md-preview" />
              </div>
            )
          )}
          {editor && (
            <div className="row-actions start ls-profile-actions">
              <button type="submit" className="btn btn-sm" disabled={!dirty}>
                {t("Save")}
              </button>
              {saved && (
                <span className="saved-tick" role="status">
                  {t("Saved")}
                </span>
              )}
              <span className="grow" />
              <button type="button" className="btn btn-sm" onClick={() => setRenaming(true)}>
                {t("Rename")}
              </button>
              <button type="button" className="btn btn-sm btn-danger" onClick={() => void remove()}>
                {t("Delete")}
              </button>
              <button type="button" className="btn btn-sm btn-primary" onClick={onVerify}>
                {t("Record check")}
              </button>
            </div>
          )}
        </form>
        <div className="tabs" role="tablist" aria-label={t("Log source")}>
          {(
            [
              ["dc", t("Data components")],
              ["cfg", t("Configuration files ({n})", { n: fileCount })],
              ["history", t("Check history")],
            ] as const
          ).map(([k, label]) => (
            <button
              key={k}
              id={`ls-tab-${k}`}
              type="button"
              role="tab"
              aria-selected={tab === k}
              aria-controls={`ls-panel-${k}`}
              className={"tab" + (tab === k ? " active" : "")}
              onClick={() => setTab(k)}
            >
              {label}
            </button>
          ))}
        </div>
        {/* Both panels stay mounted: switching tabs keeps unsaved data component changes. */}
        <div id="ls-panel-dc" role="tabpanel" aria-labelledby="ls-tab-dc" hidden={tab !== "dc"}>
          <DataComponentsEditor source={source} editor={editor} onSaved={onSaved} />
        </div>
        <div id="ls-panel-cfg" role="tabpanel" aria-labelledby="ls-tab-cfg" hidden={tab !== "cfg"}>
          <LogSourceConfigFiles
            source={source}
            editor={editor}
            onChanged={() => {
              void api.lsFiles(source.id).then((fs) => setFileCount(fs.length));
              onSaved();
            }}
          />
        </div>
        <div id="ls-panel-history" role="tabpanel" aria-labelledby="ls-tab-history" hidden={tab !== "history"} className="stack-sm">
        <ErrorNote error={history.error} />
        {history.data && !history.data.length && <p className="muted small">{t("Not verified yet.")}</p>}
        <ul className="ls-history">
          {history.data?.map((v) => (
            <li key={v.id}>
              <div className="small">
                <span className={v.result === "ok" ? "pill pill-ok" : "pill pill-bad"}>
                  {v.result === "ok" ? t("OK") : t("Issues found")}
                </span>{" "}
                {fmtDate(v.verified_at)} · {v.username}
              </div>
              <div className="ls-check-list small">
                {LOG_SOURCE_CHECKS.map((c) => (
                  <span
                    key={c}
                    className={"chip " + (v.checks[c]?.result === "issues" ? "chip-warn" : "chip-neutral")}
                    title={v.checks[c]?.note || undefined}
                  >
                    {CHECK_LABEL[c]}: {resultLabel[v.checks[c]?.result ?? "na"]}
                    {v.checks[c]?.note ? ` · ${v.checks[c].note}` : ""}
                  </span>
                ))}
              </div>
              {v.config_files?.length > 0 && (
                <div className="small muted">
                  {t("Configuration checked: {files}", {
                    files: v.config_files.map((f) => `${f.name} r${f.rev}`).join(", "),
                  })}
                  {v.config_files.some((f) => f.tag) && ` · ${t("tagged {tag}", { tag: v.config_files.find((f) => f.tag)!.tag! })}`}
                </div>
              )}
              {v.note && <Markdown text={v.note} className="small" />}
            </li>
          ))}
        </ul>
        </div>
      </div>
      {renaming && (
        <RefFormDialog
          kind="log_source"
          title={t("Rename log source")}
          item={source}
          onClose={() => setRenaming(false)}
          onSaved={() => {
            onSaved();
            onClose();
          }}
        />
      )}
    </Modal>
  );
}
