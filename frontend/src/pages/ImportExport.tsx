import { useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { api, type GitStatus, type ImportReport } from "../api";
import { useAuth } from "../auth";
import { DettectImportDialog } from "../components/DettectImport";
import IncidentImportCard from "../components/IncidentImport";
import { CsvCard } from "../components/OutputCsv";
import { confirmDialog, ErrorNote, FileField, useLoad } from "../components/ui";
import { fmtTime } from "../lib/format";
import { t } from "../i18n";
import { PageHelp } from "../components/HelpTip";

const ENTITY_LABEL: Record<string, string> = {
  l1: t("L1 use cases"),
  l2: t("L2 use cases"),
  l3: t("L3 rules"),
  business_drivers: t("Business drivers"),
  compliance_sources: t("Compliance sources"),
  compliance_drivers: t("Compliance drivers"),
  references: t("Reference list entries"),
};

function ReportView({ report }: { report: ImportReport }) {
  const rows = Object.entries(report.counts);
  return (
    <div className="stack">
      <p className={report.dry_run ? "form-notice" : "form-notice"} role="status" style={{ margin: 0 }}>
        {report.dry_run
          ? t("Preview ({mode}): nothing was saved yet. Sheets found: {sheets}.", {
              mode: report.mode,
              sheets: report.sheets.join(", "),
            })
          : t("Import ({mode}) saved. Sheets: {sheets}.", { mode: report.mode, sheets: report.sheets.join(", ") })}
      </p>
      <div className="card table-card">
        <table className="table count-table" style={{ minWidth: 480 }}>
          <thead>
            <tr>
              <th>{t("What")}</th>
              <th>{t("New")}</th>
              <th>{t("Changed")}</th>
              <th>{t("Unchanged")}</th>
              <th>{t("Removed")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(([k, c]) => (
              <tr key={k}>
                <td>{ENTITY_LABEL[k] ?? k}</td>
                <td>{c.created}</td>
                <td>{c.updated}</td>
                <td>{c.unchanged}</td>
                <td>{c.deleted}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {report.errors.length > 0 && (
        <details open className="card">
          <summary className="strong">
            {report.errors.length} {t("row")}
            {report.errors.length === 1 ? "" : "s"} {t("skipped")}
          </summary>
          <ul className="issue-list">
            {report.errors.map((e, i) => (
              <li key={i} className="text-err">
                {e.sheet}
                {e.row ? ` row ${e.row}` : ""}: {e.message}
              </li>
            ))}
          </ul>
        </details>
      )}
      {report.warnings.length > 0 && (
        <details className="card">
          <summary className="strong">
            {report.warnings.length} {t("notes")}
          </summary>
          <ul className="issue-list">
            {report.warnings.map((w, i) => (
              <li key={i}>
                {w.sheet}
                {w.row ? ` row ${w.row}` : ""}: {w.message}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

export default function ImportExport() {
  const { can } = useAuth();
  const editor = can("admin", "analyst");
  const [file, setFile] = useState<File | null>(null);
  const [mode, setMode] = useState<"merge" | "replace">("merge");
  const [report, setReport] = useState<ImportReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const { hash } = useLocation();
  // links such as "Import incidents or figures" on Output metrics jump to their card
  useEffect(() => {
    if (hash) document.getElementById(hash.slice(1))?.scrollIntoView({ block: "start" });
  }, [hash]);

  async function run(dryRun: boolean) {
    if (!file) return;
    if (
      !dryRun &&
      mode === "replace" &&
      !(await confirmDialog(t("Replace removes everything that is not in the file. Continue?"), {
        title: t("Replace the catalogue"),
        confirmLabel: t("Replace"),
        danger: true,
      }))
    )
      return;
    setBusy(true);
    setError(null);
    try {
      setReport(await api.importExcel(file, mode, dryRun));
    } catch (e) {
      setError((e as Error).message);
      setReport(null);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <header className="page-header">
        <div>
          <h1>{t("Import / Export")}<PageHelp /></h1>
          <div className="subtitle">{t("Exchange the catalogue with the classic MaGMa UCF Excel tool.")}</div>
        </div>
      </header>

      <p className="form-notice">
        {t("Downloads (Excel, JSON, PDF report, ATT&CK Navigator layer, output metrics) are under")}{" "}
        <Link to="/reports">{t("Measure › Reports & exports")}</Link>.
      </p>

      {editor ? (
        <section className="card stack" aria-labelledby="imp-h">
          <h2 id="imp-h">{t("Import from Excel")}</h2>
          <p className="muted" style={{ margin: 0 }}>
            {t(
              "Sheets and columns are found by their names, so rows you added in Excel are picked up. Only input columns are read; scores are recalculated. Several values in one cell can be separated with ; or ,. Always check the preview first.",
            )}
          </p>
          <div className="form-grid">
            <label className="field">
              {t("Workbook (.xlsx)")}
              <FileField
                accept=".xlsx,.xlsm"
                file={file}
                onChange={(f) => {
                  setFile(f);
                  setReport(null);
                }}
              />
            </label>
            <fieldset className="radio-row">
              <legend>{t("Mode")}</legend>
              <label>
                <input type="radio" checked={mode === "merge"} onChange={() => setMode("merge")} />{" "}
                {t("Merge: add and update by ID")}
              </label>
              {can("admin") && (
                <label className="radio-danger">
                  <input type="radio" checked={mode === "replace"} onChange={() => setMode("replace")} />{" "}
                  {t("Replace: also remove what is not in the file")}
                </label>
              )}
            </fieldset>
          </div>
          <div className="row-actions start">
            <button type="button" className="btn" disabled={!file || busy} onClick={() => run(true)}>
              {t("Preview")}
            </button>
            <button
              type="button"
              className={mode === "replace" ? "btn btn-danger" : "btn btn-primary"}
              disabled={!file || busy || !report?.dry_run}
              title={report?.dry_run ? undefined : t("Run a preview first")}
              onClick={() => run(false)}
            >
              {mode === "replace" ? t("Import and replace") : t("Import")}
            </button>
          </div>
          {mode === "replace" && (
            <p className="form-error" role="note">
              {t("Replace deletes the use cases, rules, reference list entries and drivers that are not in the file, for each sheet the file contains. The preview counts what will be deleted.")}
            </p>
          )}
          <ErrorNote error={error} />
          {report && <ReportView report={report} />}
        </section>
      ) : (
        <p className="form-notice">{t("Import is not available for your role.")}</p>
      )}

      {editor && <DettectCard />}
      {editor && (
        <div id="output-import" className="split">
          <div className="split-main">
            <IncidentImportCard />
          </div>
          <div className="split-main">
            <CsvCard editor />
          </div>
        </div>
      )}
      {can("admin") && <GitCard />}
      {can("admin") && <DemoCard />}
    </>
  );
}

function GitCard() {
  const status = useLoad<GitStatus>(() => api.gitStatus());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const g = status.data;

  async function sync() {
    setBusy(true);
    setError(null);
    try {
      status.setData(await api.gitSync());
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card stack" aria-labelledby="git-h">
      <div className="section-head">
        <h2 id="git-h">{t("Git repository")}</h2>
        {g && (
          <span className={!g.enabled ? "pill" : g.last_error ? "badge-gap" : "pill pill-ok"}>
            {!g.enabled ? t("Not connected") : g.last_error ? t("Sync failed") : t("Connected")}
          </span>
        )}
      </div>
      <ErrorNote error={error ?? status.error} />
      {g && !g.enabled && (
        <p className="muted" style={{ margin: 0 }}>
          {t(
            "The JSON configurations can also be pushed to a git repository, one commit per configuration commit, with tags as",
          )}{" "}
          <span className="mono">{t("<use case>/<tag>")}</span>
          {t(". Set")} <span className="mono">GIT_REMOTE_URL</span>{" "}
          {t(
            "and a token or SSH key in the environment to turn it on. The app stays the place where configurations are edited.",
          )}
        </p>
      )}
      {g?.enabled && (
        <>
          <dl className="facts">
            <dt>{t("Repository")}</dt>
            <dd className="mono">{g.remote}</dd>
            <dt>{t("Branch")}</dt>
            <dd className="mono">{g.branch}</dd>
            <dt>{t("Authentication")}</dt>
            <dd>{g.auth}</dd>
            <dt>{t("Last successful sync")}</dt>
            <dd>{fmtTime(g.last_success_at)}</dd>
            <dt>{t("Commits in git")}</dt>
            <dd>
              {g.commits_total - g.commits_unsynced} {t("of")} {g.commits_total}
              {g.head_sha && (
                <span className="mono muted">
                  {" "}
                  {t("· head")} {g.head_sha.slice(0, 10)}
                </span>
              )}
            </dd>
            <dt>{t("Automatic sync")}</dt>
            <dd>{g.auto_sync ? t("After every config commit and tag") : t("Off, sync by hand")}</dd>
            <dt>{t("Direction")}</dt>
            <dd>
              {g.pull ? t("Two-way: changes pushed to the repository are read back") : t("App to git only")}
              {g.pull && (
                <span className="muted">
                  {" · "}
                  {g.pull_interval_minutes > 0
                    ? t("checked every {n} min", { n: g.pull_interval_minutes })
                    : t("checked on sync")}
                  {g.webhook && ` · ${t("webhook on")}`}
                </span>
              )}
            </dd>
            {g.pull && (
              <>
                <dt>{t("Read back from git")}</dt>
                <dd>
                  {t("{n} commits", { n: g.commits_from_git })}
                  {g.last_import_at && (
                    <span className="muted">
                      {" · "}
                      {t("last check {date}", { date: fmtTime(g.last_import_at) })}
                    </span>
                  )}
                </dd>
              </>
            )}
          </dl>
          {g.pull && g.import_notes.length > 0 && (
            <div className="note-box">
              <strong>{t("Not taken over at the last check")}</strong>
              <ul className="plain-list small">
                {g.import_notes.map((n) => (
                  <li key={n} className="mono">
                    {n}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {g.last_error && (
            <div className="form-error">
              <strong>
                {t("Last attempt")} {fmtTime(g.last_attempt_at)} {t("failed:")}
              </strong>{" "}
              <span className="mono">{g.last_error}</span>
            </div>
          )}
          <div className="row-actions start">
            <button type="button" className="btn" disabled={busy || g.running} onClick={() => void sync()}>
              {busy || g.running ? t("Syncing…") : t("Sync now")}
            </button>
          </div>
        </>
      )}
    </section>
  );
}

/** Generated demo data (admin). Only offered where the installation allows it, because loading
 *  it deletes real history. */
function DemoCard() {
  const allowed = useLoad(() => api.demoDataAllowed());
  const [seed, setSeed] = useState(42);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function load() {
    const ok = await confirmDialog(t("Load demo data and overwrite the use case data?"), {
      title: t("Load demo data"),
      confirmLabel: t("Delete history and load demo data"),
      danger: true,
      body: (
        <ul className="confirm-list">
          <li>{t("All verifications are deleted.")}</li>
          <li>{t("All status changes (lifecycle log) are deleted.")}</li>
          <li>{t("The whole JSON configuration history is deleted.")}</li>
          <li>{t("Metrics, statuses, data sources and dates of every rule are overwritten.")}</li>
        </ul>
      ),
    });
    if (!ok) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await api.demoData(seed);
      setNotice(t("Demo data applied (seed {seed}). Open the dashboard to see the scores.", { seed }));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card stack" aria-labelledby="demo-h">
      <h2 id="demo-h">{t("Demo data")}</h2>
      <p className="muted" style={{ margin: 0 }}>
        {t(
          "Fills the catalogue with random but reproducible metrics, statuses, data sources, dates and verification history, and adds sample rules to empty L2 use cases. Existing values of these fields are overwritten.",
        )}
      </p>
      <ErrorNote error={error ?? allowed.error} />
      {notice && (
        <p className="form-notice" role="status">
          {notice}
        </p>
      )}
      {allowed.data && !allowed.data.allowed && (
        <p className="form-notice">
          {t(
            "Switched off on this installation, because loading demo data deletes the verification, status and configuration history. Set ALLOW_DEMO_DATA=true to allow it.",
          )}
        </p>
      )}
      {allowed.data?.allowed && (
        <div className="inline-form-plain">
          <label className="field">
            {t("Seed")}
            <input
              className="input input-sm"
              type="number"
              value={seed}
              onChange={(e) => setSeed(Number(e.target.value))}
              style={{ width: 120 }}
            />
          </label>
          <button type="button" className="btn btn-sm btn-danger" disabled={busy} onClick={() => void load()}>
            {busy ? t("Loading…") : t("Load demo data")}
          </button>
        </div>
      )}
    </section>
  );
}

/** DeTT&CT data source administration file: data components per log source. */
function DettectCard() {
  const [open, setOpen] = useState(false);
  return (
    <section className="card stack-sm" aria-labelledby="dt-h">
      <h2 id="dt-h">{t("Import DeTT&CT data sources")}</h2>
      <p className="small muted" style={{ margin: 0 }}>
        {t("Reads a DeTT&CT data source administration file (YAML) and merges its data components into the log sources. You assign each product to a log source and choose per conflict before anything is written.")}
      </p>
      <div className="row-actions start">
        <button type="button" className="btn" onClick={() => setOpen(true)}>
          {t("Import DeTT&CT file")}
        </button>
      </div>
      {open && <DettectImportDialog onClose={() => setOpen(false)} onDone={() => undefined} />}
    </section>
  );
}
