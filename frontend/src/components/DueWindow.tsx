import { useId } from "react";
import { t } from "../i18n";

/**
 * How far ahead "due" reaches on Due checks and Log sources. A labelled switch, not filter chips:
 * it sets the window that every state chip counts in, so it must not look like one more state.
 */
export function DueWindow({ days, onChange }: { days: number; onChange: (days: number) => void }) {
  const id = useId();
  return (
    <div className="due-window">
      <span id={id} className="small muted">
        {t("Due within")}
      </span>
      <div className="segmented" role="radiogroup" aria-labelledby={id}>
        {[30, 90].map((n) => (
          <label key={n} className={"segment" + (days === n ? " is-on" : "")}>
            <input type="radio" name={id} checked={days === n} onChange={() => onChange(n)} />
            {t("{n} days", { n })}
          </label>
        ))}
      </div>
    </div>
  );
}
