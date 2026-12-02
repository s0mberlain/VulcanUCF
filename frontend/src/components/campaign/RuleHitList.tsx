import type { RuleHit, TestLink } from "../../api";
import { t } from "../../i18n";

/** The rules a test is linked to with "hit" / "no hit" per rule (information only). */
export function RuleHitList({
  links,
  value,
  onChange,
  readOnly = false,
}: {
  links: TestLink[];
  value: Record<string, RuleHit>;
  onChange: (v: Record<string, RuleHit>) => void;
  readOnly?: boolean;
}) {
  function set(code: string, hit: RuleHit | "") {
    const v = { ...value };
    if (hit) v[code] = hit;
    else delete v[code];
    onChange(v);
  }
  if (!links.length) return <p className="small muted">{t("No rules linked.")}</p>;
  return (
    <ul className="vc-rules plain-list">
      {links.map((l) => {
        const h = value[l.l3_code];
        const label = h === "hit" ? t("hit") : h === "no_hit" ? t("no hit") : t("not set");
        return (
          <li key={l.l3_code} className="vc-rule">
            <span>
              <span className="mono">{l.l3_code}</span> · {l.rule_name}
            </span>
            {readOnly ? (
              <span className={`vc-hit vc-hit-${h ?? "none"}`}>
                <span className="vc-hit-dot" aria-hidden="true" />
                {label}
              </span>
            ) : (
              <select
                className={`input vc-hit-select vc-hit-${h ?? "none"}`}
                aria-label={t("Hit for rule {rule}", { rule: l.l3_code })}
                value={h ?? ""}
                onChange={(e) => set(l.l3_code, e.target.value as RuleHit | "")}
              >
                <option value="">{t("not set")}</option>
                <option value="hit">{t("hit")}</option>
                <option value="no_hit">{t("no hit")}</option>
              </select>
            )}
          </li>
        );
      })}
    </ul>
  );
}
