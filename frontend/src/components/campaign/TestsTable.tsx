import { useState } from "react";
import type { TestCaseOut } from "../../api";
import { groupByTactic } from "../../lib/campaign";
import { fmtTtd } from "../../lib/tests";
import { t } from "../../i18n";
import { Mark } from "./Mark";
import { TagChips } from "../Tags";

/**
 * Tests grouped by ATT&CK tactic. A row selects the test (side panel); a group folds.
 * `showRules` is false for a red team account, which does not see the rule links.
 */
export function TestsTable({
  tests,
  selected,
  onSelect,
  showRules = true,
}: {
  tests: TestCaseOut[];
  selected: number | null;
  onSelect: (id: number) => void;
  showRules?: boolean;
}) {
  const [folded, setFolded] = useState<Set<string>>(new Set());
  const groups = groupByTactic(tests);
  const toggle = (k: string) =>
    setFolded((s) => {
      const n = new Set(s);
      if (!n.delete(k)) n.add(k);
      return n;
    });
  const cols = showRules ? 7 : 6;
  return (
    <div className="card table-card">
      <table className="table vc-table">
        <thead>
          <tr>
            <th>{t("Test")}</th>
            <th>{t("Technique")}</th>
            {showRules && <th>{t("Rule")}</th>}
            <th>{t("Red")}</th>
            <th>{t("Result")}</th>
            <th>{t("Round")}</th>
            <th>{t("Time to detect")}</th>
          </tr>
        </thead>
        {groups.map((g) => {
          const open = !folded.has(g.tactic);
          return (
            <tbody key={g.tactic}>
              <tr className="vc-group">
                <td colSpan={cols}>
                  <button type="button" className="vc-group-btn" aria-expanded={open} onClick={() => toggle(g.tactic)}>
                    <span aria-hidden="true">{open ? "▾" : "▸"}</span> <strong>{g.name}</strong>
                    <span className="muted"> · {t("{n} tests", { n: g.tests.length })}</span>
                  </button>
                </td>
              </tr>
              {open &&
                g.tests.map((x) => (
                  <tr key={x.id} className={"vc-row" + (selected === x.id ? " is-selected" : "")} aria-selected={selected === x.id}>
                    <td>
                      <button type="button" className="vc-row-btn" onClick={() => onSelect(x.id)}>
                        {x.title}
                      </button>
                      <TagChips tags={x.tags} className="vc-row-tags" />
                    </td>
                    <td className="mono small" title={x.technique_name ?? undefined}>
                      {x.technique || <span className="muted">–</span>}
                    </td>
                    {showRules && (
                      <td className="small">
                        {x.links.length ? (
                          <span className="mono">
                            {x.links[0].l3_code}
                            {x.links.length > 1 && <span className="muted"> +{x.links.length - 1}</span>}
                          </span>
                        ) : (
                          <span className="vc-warn">⚠ {t("no rule")}</span>
                        )}
                      </td>
                    )}
                    <td className="small">{x.exec_status === "not_run" ? <span className="muted">–</span> : t("Done")}</td>
                    <td>
                      <Mark test={x} />
                    </td>
                    <td className="small">
                      R{x.round_count}
                      {x.closed ? (
                        <span className="muted"> · {t("Closed")}</span>
                      ) : (
                        x.status === "done" && showRules && <span className="vc-ready"> · {t("Ready to close")}</span>
                      )}
                    </td>
                    <td className="small">{fmtTtd(x.time_to_detect_seconds)}</td>
                  </tr>
                ))}
            </tbody>
          );
        })}
        {!tests.length && (
          <tbody>
            <tr className="row-empty">
              <td colSpan={cols} className="muted">
                {t("No test matches the filter.")}
              </td>
            </tr>
          </tbody>
        )}
      </table>
    </div>
  );
}
