import { useState } from "react";
import type { TestEndpoint } from "../../api";
import { t } from "../../i18n";

const MAX = 50;

/** Free-text hosts of an attack (not linked to assets): chips with a remove button and "+ Add". */
export function EndpointList({
  title,
  value,
  onChange,
  readOnly = false,
  note = true,
}: {
  title: string;
  value: TestEndpoint[];
  onChange: (v: TestEndpoint[]) => void;
  readOnly?: boolean;
  /** Show the "free text" note below the list (off when a second list follows). */
  note?: boolean;
}) {
  const [adding, setAdding] = useState(false);
  const [label, setLabel] = useState("");
  const [address, setAddress] = useState("");

  function add() {
    const l = label.trim();
    if (!l) return;
    onChange([...value, { label: l, address: address.trim() }]);
    setLabel("");
    setAddress("");
    setAdding(false);
  }

  return (
    <section className="vc-endpoints" aria-label={title}>
      <h3 className="vc-eyebrow">{title}</h3>
      <div className="chips">
        {value.map((x, i) => (
          <span key={`${x.label}-${i}`} className="chip vc-endpoint">
            {x.label}
            {x.address && <span className="mono"> · {x.address}</span>}
            {!readOnly && (
              <button
                type="button"
                className="chip-x"
                aria-label={t("Remove {name}", { name: x.label })}
                onClick={() => onChange(value.filter((_, j) => j !== i))}
              >
                ×
              </button>
            )}
          </span>
        ))}
        {!value.length && readOnly && <span className="muted small">{t("None")}</span>}
        {!readOnly && !adding && value.length < MAX && (
          <button type="button" className="vc-add" onClick={() => setAdding(true)}>
            + {t("Add")}
          </button>
        )}
      </div>
      {!readOnly && adding && (
        <div className="vc-add-form">
          <input
            className="input"
            autoFocus
            maxLength={200}
            placeholder={t("Name, e.g. WS-114")}
            aria-label={t("Name")}
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                add();
              } else if (e.key === "Escape") setAdding(false);
            }}
          />
          <input
            className="input mono"
            maxLength={255}
            placeholder={t("Address, e.g. 10.2.4.114")}
            aria-label={t("Address")}
            value={address}
            onChange={(e) => setAddress(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                add();
              } else if (e.key === "Escape") setAdding(false);
            }}
          />
          <button type="button" className="btn btn-sm" onClick={add} disabled={!label.trim()}>
            {t("Add")}
          </button>
          <button type="button" className="btn btn-sm" onClick={() => setAdding(false)}>
            {t("Cancel")}
          </button>
        </div>
      )}
      {!readOnly && note && <p className="small muted">{t("Free text. Entries are not linked to assets or any other entity in Vulcan.")}</p>}
    </section>
  );
}
