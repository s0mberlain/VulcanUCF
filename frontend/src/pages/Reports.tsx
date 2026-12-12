import { Link } from "react-router-dom";
import { t } from "../i18n";
import { PageHelp } from "../components/HelpTip";

interface Download {
  title: string;
  text: string;
  href: string;
  label: string;
  file?: string;
}

const DOWNLOADS: Download[] = [
  {
    title: t("Management report (PDF)"),
    text: t("Key figures, the SOC score trend, detection per L1 use case, top priorities, driver coverage, ATT&CK coverage per tactic, the noisiest rules and overdue verifications."),
    href: "/api/report.pdf",
    label: t("Download PDF report"),
  },
  {
    title: t("Catalogue for Excel (.xlsx)"),
    text: t("The classic sheets (L1 UC, L2 UC, L3 UC, Drivers, References) with the original formulas, so it still works as the classic tool. Fields the classic tool does not know, such as lifecycle status and verification dates, are in extra columns on the right."),
    href: "/api/export/excel",
    label: t("Download Excel (.xlsx)"),
  },
  {
    title: t("Full export (JSON)"),
    text: t("The catalogue with verifications, status changes, output metrics and the full JSON configuration history, for other tools. It cannot be imported again: back up the database to be able to restore."),
    href: "/api/export/json",
    label: t("Download JSON export"),
    file: "vulcan-ucf-export.json",
  },
  {
    title: t("ATT&CK Navigator layer"),
    text: t("The best rule weight per ATT&CK technique as a score, to open in the MITRE ATT&CK Navigator."),
    href: "/api/attack/navigator.json",
    label: t("Download Navigator layer"),
  },
  {
    title: t("Output metrics (CSV)"),
    text: t("Alerts, incidents, false positives and false negatives per rule and month, in the same format the import reads."),
    href: "/api/export/output-metrics.csv",
    label: t("Export CSV"),
  },
];

/** Measure › Reports & exports: every download in one place. */
export default function Reports() {
  return (
    <>
      <header className="page-header">
        <div>
          <h1>{t("Reports & exports")}<PageHelp /></h1>
          <div className="subtitle">{t("Every report and download in one place. Imports are under Settings › Data exchange.")}</div>
        </div>
      </header>
      <section className="report-grid" aria-label={t("Downloads")}>
        {DOWNLOADS.map((d) => (
          <article key={d.href} className="card stack-sm report-card">
            <h2>{d.title}</h2>
            <p className="small muted">{d.text}</p>
            <div className="row-actions start">
              <a className="btn" href={d.href} download={d.file ?? true}>
                {d.label}
              </a>
            </div>
          </article>
        ))}
        <article className="card stack-sm report-card">
          <h2>{t("Interview reports (PDF)")}</h2>
          <p className="small muted">
            {t("The threat model of one system: components, threats with their risk, the proposed use cases and the detection requests. Download it from the interview of the system.")}
          </p>
          <div className="row-actions start">
            <Link className="btn" to="/systems">
              {t("Open threat modelling")}
            </Link>
          </div>
        </article>
      </section>
    </>
  );
}
