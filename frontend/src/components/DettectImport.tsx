import { useMemo, useState } from "react";
import { api, type DettectChoice, type DettectPlan, type DettectPlanRow, type DettectPreview } from "../api";
import { LEVEL_LABEL } from "./DataComponents";
import { ErrorNote, Modal, useLoad, useUnsavedGuard } from "./ui";
import { t } from "../i18n";

type Step = "upload" | "assign" | "merge" | "done";
type Result = Awaited<ReturnType<typeof api.dettectApply>>;

const STEPS: [Step, string][] = [
  ["upload", t("Upload")],
  ["assign", t("Assign log sources")],
  ["merge", t("Merge")],
  ["done", t("Done")],
];

/**
 * Import a DeTT&CT data source administration file (YAML): upload, assign its products to log
 * sources, then merge. Nothing is written before the last step is confirmed.
 */
export function DettectImportDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const sources = useLoad(() => api.logSourceStatuses(30), []);
  const [step, setStep] = useState<Step>("upload");
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<DettectPreview | null>(null);
  const [assign, setAssign] = useState<Record<string, number | null>>({});
  const [plan, setPlan] = useState<DettectPlan | null>(null);
  const [choices, setChoices] = useState<Record<string, DettectChoice>>({});
  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useUnsavedGuard(!!preview && step !== "done");

  async function run<T>(fn: () => Promise<T>, then: (v: T) => void) {
    setBusy(true);
    setError(null);
    try {
      then(await fn());
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const readFile = () =>
    file &&
    run(
      () => api.dettectPreview(file),
      (p) => {
        setPreview(p);
        setAssign(Object.fromEntries(p.products.map((x) => [x.product, x.log_source_id])));
        setStep("assign");
      },
    );
  const makePlan = () =>
    preview &&
    run(
      () => api.dettectPlan({ entries: preview.entries, assign }),
      (p) => {
        setPlan(p);
        setChoices(Object.fromEntries(p.conflicts.map((r) => [r.key, "mine" as DettectChoice])));
        setStep("merge");
      },
    );
  const apply = () =>
    preview &&
    run(
      () => api.dettectApply({ entries: preview.entries, assign, choices, file: preview.file }),
      (r) => {
        setResult(r);
        setStep("done");
        onDone();
      },
    );

  const assigned = Object.values(assign).filter((v) => v != null).length;
  const idx = STEPS.findIndex(([k]) => k === step);

  return (
    <Modal title={t("Import DeTT&CT data sources")} open onClose={onClose} xl>
      <div className="stack">
        <ol className="wz-steps" aria-label={t("Steps")}>
          {STEPS.map(([k, label], i) => (
            <li key={k} className={i < idx ? "done" : i === idx ? "on" : ""} aria-current={i === idx ? "step" : undefined}>
              <span className="n">{i + 1}</span>
              {label}
            </li>
          ))}
        </ol>
        <ErrorNote error={error ?? sources.error} />

        {step === "upload" && (
          <>
            <p className="small muted" style={{ margin: 0 }}>
              {t(
                "Upload a DeTT&CT data source administration file (YAML, file_type data-source-administration). Each product in the file is assigned to a log source; data quality 3 or more counts as Full, 1 to 2.9 as Partial.",
              )}
            </p>
            <label className="field">
              {t("File")}
              <input
                className="input"
                type="file"
                accept=".yaml,.yml,text/yaml"
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              />
            </label>
            <div className="row-actions">
              <button type="button" className="btn" onClick={onClose}>
                {t("Cancel")}
              </button>
              <button type="button" className="btn btn-primary" disabled={!file || busy} onClick={() => void readFile()}>
                {busy ? t("Reading…") : t("Read file")}
              </button>
            </div>
          </>
        )}

        {step === "assign" && preview && (
          <>
            <p className="small" style={{ margin: 0 }}>
              {t("{file}: {n} entries for {p} products.", { file: preview.file, n: preview.entries.length, p: preview.products.length })}{" "}
              {preview.name && <span className="muted">{preview.name}</span>}
            </p>
            {preview.unknown.length > 0 && (
              <p className="form-notice">
                {t("Not ATT&CK data components, skipped: {list}", { list: preview.unknown.join(", ") })}
              </p>
            )}
            <table className="table">
              <thead>
                <tr>
                  <th>{t("Product in the file")}</th>
                  <th className="num">{t("Entries")}</th>
                  <th>{t("Log source")}</th>
                </tr>
              </thead>
              <tbody>
                {preview.products.map((p) => (
                  <tr key={p.product} className={assign[p.product] == null ? "row-warn" : undefined}>
                    <td>{p.product}</td>
                    <td className="num">{p.entries}</td>
                    <td>
                      <select
                        className="input input-sm"
                        aria-label={t("Log source for {product}", { product: p.product })}
                        value={assign[p.product] ?? ""}
                        onChange={(e) => setAssign((a) => ({ ...a, [p.product]: e.target.value ? Number(e.target.value) : null }))}
                      >
                        <option value="">{t("Skip (not imported)")}</option>
                        {sources.data?.map((s) => (
                          <option key={s.id} value={s.id}>
                            {s.name}
                          </option>
                        ))}
                      </select>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="small muted" style={{ margin: 0 }}>
              {t("Products with the same name as a log source are assigned already. Unassigned products are skipped.")}
            </p>
            <div className="row-actions">
              <button type="button" className="btn" onClick={() => setStep("upload")}>
                {t("Back")}
              </button>
              <button type="button" className="btn btn-primary" disabled={!assigned || busy} onClick={() => void makePlan()}>
                {t("Compare with the current mapping")}
              </button>
            </div>
          </>
        )}

        {step === "merge" && plan && (
          <MergeStep
            plan={plan}
            choices={choices}
            setChoices={setChoices}
            busy={busy}
            onBack={() => setStep("assign")}
            onApply={() => void apply()}
          />
        )}

        {step === "done" && result && (
          <>
            <p style={{ margin: 0 }}>
              <strong>{t("{n} values written.", { n: result.written })}</strong>
            </p>
            <ul className="small">
              <li>{t("{n} new", { n: result.added })}</li>
              <li>{t("{n} conflicts resolved with the imported or higher value", { n: result.conflicts_taken })}</li>
              <li>{t("{n} identical, skipped", { n: result.identical_skipped })}</li>
              <li>{t("{n} entries of unassigned products skipped", { n: result.unassigned_skipped })}</li>
            </ul>
            <p className="small muted" style={{ margin: 0 }}>
              {t("The import is recorded in the audit log.")}
            </p>
            <div className="row-actions">
              <button type="button" className="btn btn-primary" onClick={onClose}>
                {t("Close")}
              </button>
            </div>
          </>
        )}
      </div>
    </Modal>
  );
}

function MergeStep({
  plan,
  choices,
  setChoices,
  busy,
  onBack,
  onApply,
}: {
  plan: DettectPlan;
  choices: Record<string, DettectChoice>;
  setChoices: (fn: (c: Record<string, DettectChoice>) => Record<string, DettectChoice>) => void;
  busy: boolean;
  onBack: () => void;
  onApply: () => void;
}) {
  const all = (c: DettectChoice) => setChoices(() => Object.fromEntries(plan.conflicts.map((r) => [r.key, c])));
  const pts = { full: 2, partial: 1 } as const;
  const taken = plan.conflicts.filter(
    (r) =>
      choices[r.key] === "theirs" ||
      (choices[r.key] === "higher" && pts[r.imported.level] > (r.mine ? pts[r.mine.level] : 0)),
  ).length;
  const options: [DettectChoice, string][] = [
    ["mine", t("Keep mine")],
    ["theirs", t("Take imported")],
    ["higher", t("Keep higher")],
  ];
  const byLs = useMemo(() => {
    const m = new Map<string, DettectPlanRow[]>();
    for (const r of plan.new) m.set(r.log_source, [...(m.get(r.log_source) ?? []), r]);
    return [...m.entries()];
  }, [plan.new]);
  const lvl = (x: { level: keyof typeof LEVEL_LABEL; note: string } | undefined) =>
    x ? (
      <>
        <span className={`dc-chip ${x.level}`}>{LEVEL_LABEL[x.level]}</span>
        {x.note && <div className="small muted clamp-2">{x.note}</div>}
      </>
    ) : null;

  return (
    <>
      <section className="kpi-grid kpi-grid-3" aria-label={t("Import summary")}>
        <div className="card kpi">
          <span className="kpi-label">{t("New")}</span>
          <span className="kpi-value">{plan.new.length}</span>
          <span className="kpi-sub">{t("Added as they are")}</span>
        </div>
        <div className="card kpi">
          <span className="kpi-label">{t("Identical")}</span>
          <span className="kpi-value">{plan.identical.length}</span>
          <span className="kpi-sub">{t("Skipped")}</span>
        </div>
        <div className="card kpi">
          <span className="kpi-label">{t("Conflicts")}</span>
          <span className="kpi-value">{plan.conflicts.length}</span>
          <span className="kpi-sub">{t("Choose per row")}</span>
        </div>
      </section>

      {plan.conflicts.length > 0 && (
        <>
          <div className="row-actions start">
            <span className="small strong-500">{t("All conflicts:")}</span>
            {options.map(([c, label]) => (
              <button key={c} type="button" className="btn btn-sm" onClick={() => all(c)}>
                {label}
              </button>
            ))}
          </div>
          <table className="table sg-table">
            <thead>
              <tr>
                <th>{t("Log source")}</th>
                <th>{t("Data component")}</th>
                <th>{t("Mine")}</th>
                <th>{t("Imported")}</th>
                <th>{t("Keep")}</th>
              </tr>
            </thead>
            <tbody>
              {plan.conflicts.map((r) => (
                <tr key={r.key}>
                  <td>{r.log_source}</td>
                  <td>{r.component_name}</td>
                  <td>{lvl(r.mine)}</td>
                  <td>{lvl(r.imported)}</td>
                  <td>
                    <div className="segmented" role="radiogroup" aria-label={t("Keep for {name}", { name: r.component_name })}>
                      {options.map(([c, label]) => (
                        <label key={c} className={"segment" + (choices[r.key] === c ? " is-on" : "")}>
                          <input
                            type="radio"
                            name={`dt-${r.key}`}
                            checked={choices[r.key] === c}
                            onChange={() => setChoices((x) => ({ ...x, [r.key]: c }))}
                          />
                          {label}
                        </label>
                      ))}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {byLs.length > 0 && (
        <details className="dc-group">
          <summary>
            <span className="caret" aria-hidden="true">
              ▾
            </span>
            <span className="grow">{t("New values ({n})", { n: plan.new.length })}</span>
          </summary>
          <div className="stack-sm dt-new">
            {byLs.map(([ls, rows]) => (
              <div key={ls} className="small">
                <strong>{ls}</strong>:{" "}
                {rows.map((r, i) => (
                  <span key={r.key}>
                    {i > 0 && ", "}
                    {r.component_name} ({LEVEL_LABEL[r.imported.level]})
                  </span>
                ))}
              </div>
            ))}
          </div>
        </details>
      )}

      <p className="small muted" style={{ margin: 0 }}>
        {plan.skipped > 0 && t("{n} entries of unassigned products are skipped.", { n: plan.skipped }) + " "}
        {t("Nothing is written until you click Import.")}
      </p>
      <div className="row-actions">
        <button type="button" className="btn" onClick={onBack}>
          {t("Back")}
        </button>
        <button
          type="button"
          className="btn btn-primary"
          disabled={busy || plan.new.length + taken === 0}
          onClick={onApply}
        >
          {busy ? t("Importing…") : t("Import {n} values", { n: plan.new.length + taken })}
        </button>
      </div>
    </>
  );
}
