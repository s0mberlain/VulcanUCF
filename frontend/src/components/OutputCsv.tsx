import { useRef, useState } from "react";
import { api, type CsvReport } from "../api";
import { ErrorNote } from "./ui";
import { t } from "../i18n";

/** Import monthly output metrics (alerts, incidents, false positives) per rule from a CSV file. */
export function CsvCard({ editor, onImported }: { editor: boolean; onImported?: () => void }) {
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [report, setReport] = useState<CsvReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(dry: boolean) {
    if (!file) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api.importOutputCsv(file, dry);
      setReport(r);
      if (!dry && !r.errors.length) {
        setFile(null);
        if (input.current) input.current.value = "";
        onImported?.();
      }
    } catch (e) {
      setError((e as Error).message);
      setReport(null);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card stack" aria-labelledby="csv">
      <h2 id="csv">{t("Output metrics from CSV")}</h2>
      <p className="small muted" style={{ margin: 0 }}>
        {t("One row per rule and month, for example exported from your SIEM or ticket system. Columns:")}{" "}
        <span className="mono">{t("rule, period, alerts, incidents, false_positives, false_negatives, note")}</span>
        {t(". Period is")} <span className="mono">YYYY-MM</span>
        {t("; comma or semicolon separated. Existing months are overwritten.")}
      </p>
      {editor && (
        <>
          <label className="field">
            {t("File to import")}
            <input
              ref={input}
              className="input"
              type="file"
              accept=".csv,text/csv,text/plain"
              onChange={(e) => {
                setFile(e.target.files?.[0] ?? null);
                setReport(null);
              }}
            />
          </label>
          <div className="row-actions start">
            <button type="button" className="btn" disabled={!file || busy} onClick={() => void run(true)}>
              {t("Check")}
            </button>
            <button type="button" className="btn btn-primary" disabled={!file || busy} onClick={() => void run(false)}>
              {t("Import")}
            </button>
          </div>
        </>
      )}
      <ErrorNote error={error} />
      {report && (
        <div className={report.errors.length ? "form-error stack-xs" : "form-notice stack-xs"} role="status">
          <strong>
            {report.errors.length
              ? t("{n} row(s) have errors. Nothing was imported.", { n: report.errors.length })
              : report.dry_run
                ? t("Check passed: {created} new and {updated} updated months in {rows} rows.", {
                    created: report.created,
                    updated: report.updated,
                    rows: report.rows,
                  })
                : t("Imported: {created} new and {updated} updated months.", {
                    created: report.created,
                    updated: report.updated,
                  })}
          </strong>
          {report.errors.slice(0, 8).map((e) => (
            <span key={e} className="small">
              {e}
            </span>
          ))}
          {report.errors.length > 8 && (
            <span className="small">
              {t("… and")} {report.errors.length - 8} {t("more")}
            </span>
          )}
        </div>
      )}
    </section>
  );
}
