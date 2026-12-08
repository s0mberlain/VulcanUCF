import { useState, type FormEvent } from "react";
import { api } from "../api";
import { ErrorNote, Modal, useLoad } from "./ui";
import { today } from "../lib/format";
import { t } from "../i18n";

/** What the Suggestions view hands to the new rule form. */
export interface L3Prefill {
  name: string;
  /** ATT&CK technique the rule is for; empty when the rule comes from a detection request. */
  technique?: string;
  techniqueName?: string;
  logSources: string[];
  /** L2 use cases to choose from; the first is preselected. */
  choices: { code: string; name: string; hint: string }[];
}

export function NewL3Dialog({
  l2: fixedL2,
  prefill,
  onClose,
  onCreated,
}: {
  l2?: { code: string };
  prefill?: L3Prefill;
  onClose: () => void;
  onCreated: (code: string) => void;
}) {
  const [l2Code, setL2Code] = useState(fixedL2?.code ?? prefill?.choices[0]?.code ?? "");
  const l2 = { code: l2Code };
  const next = useLoad(() => (l2Code ? api.nextL3Code(l2Code) : Promise.resolve({ code: "" })), [l2Code]);
  const [code, setCode] = useState<string | null>(null);
  const [name, setName] = useState(prefill?.name ?? "");
  const [onboarded, setOnboarded] = useState(today()); // issue #27: defaults to today
  const [error, setError] = useState<string | null>(null);
  const value = code ?? next.data?.code ?? "";

  async function submit(e: FormEvent) {
    e.preventDefault();
    try {
      await api.createL3({
        code: value,
        name,
        lifecycle_status: "onboarding",
        onboarded_at: onboarded || null,
        ...(prefill ? { attack_techniques: prefill.technique ? [prefill.technique] : [], log_sources: prefill.logSources } : {}),
      });
      onCreated(value);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <Modal
      title={
        prefill?.technique
          ? t("New rule for {id}", { id: prefill.technique })
          : prefill
            ? t("New rule")
            : t("New rule in {code}", { code: l2.code })
      } open onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <ErrorNote error={error ?? next.error} />
        {prefill && (
          <label className="field">
            {t("L2 use case")}
            <select
              className="input"
              required
              value={l2Code}
              onChange={(e) => {
                setL2Code(e.target.value);
                setCode(null);
              }}
            >
              {prefill.choices.map((c) => (
                <option key={c.code} value={c.code}>
                  {c.code} · {c.name}
                  {c.hint ? ` (${c.hint})` : ""}
                </option>
              ))}
            </select>
          </label>
        )}
        <label className="field">
          {t("Rule ID")}
          <input
            className="input mono"
            required
            value={value}
            pattern="[A-Za-z]{2}-[A-Za-z0-9]{3}-([A-Za-z0-9]+-)*[0-9]{2,3}"
            maxLength={64}
            aria-describedby="l3-code-hint"
            onChange={(e) => setCode(e.target.value.toUpperCase())}
          />
          <span id="l3-code-hint" className="small muted" style={{ fontWeight: 400 }}>
            {t("Format {a}; extra identifiers may go before the number, e.g. {b}.", {
              a: `${l2.code}-NN`,
              b: `${l2.code}-WIN-AD-01`,
            })}
          </span>
        </label>
        <label className="field">
          {t("Name")}
          <input
            className="input"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t("e.g. Detect credential dumping attempt")}
          />
        </label>
        <label className="field">
          {t("Onboarded on")}
          <input
            type="date"
            className="input"
            value={onboarded}
            max={today()}
            onChange={(e) => setOnboarded(e.target.value)}
          />
        </label>
        {prefill?.technique && (
          <p className="small" style={{ margin: 0 }}>
            {t("ATT&CK technique: {id} {name}", { id: prefill.technique, name: prefill.techniqueName ?? "" })}
            {prefill.logSources.length > 0 && (
              <>
                <br />
                {t("Log sources: {list}", { list: prefill.logSources.join(", ") })}
              </>
            )}
          </p>
        )}
        <p className="muted small" style={{ margin: 0 }}>
          {t("The rule starts in onboarding. Set metrics, data sources and status on the next page.")}
        </p>
        <div className="row-actions">
          <button type="button" className="btn" onClick={onClose}>
            {t("Cancel")}
          </button>
          <button type="submit" className="btn btn-primary" disabled={!value}>
            {t("Create rule")}
          </button>
        </div>
      </form>
    </Modal>
  );
}
