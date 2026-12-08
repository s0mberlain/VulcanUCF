import { useRef, useState } from "react";
import { QuickTestDialog } from "./TestParts";
import { t } from "../i18n";

/**
 * The one way to verify a rule, everywhere: "Record check" (the periodic verification record)
 * with a menu for the other ways (a quick attack test). A check is a review that the rule still
 * works; a test is an attack simulation with an outcome.
 */
export default function VerifyMenu({
  code,
  onRecord,
  onTested,
  btnClass = "btn btn-sm tap",
}: {
  code: string;
  onRecord: () => void;
  onTested?: () => void;
  /** classes of both halves of the button */
  btnClass?: string;
}) {
  const [quick, setQuick] = useState(false);
  const menu = useRef<HTMLDetailsElement>(null);
  const cls = btnClass;
  return (
    <span className="split-btn">
      <button type="button" className={cls} onClick={onRecord}>
        {t("Record check")}
      </button>
      <details className="menu-btn split-more" ref={menu}>
        <summary className={cls} aria-label={t("Other ways to verify {code}", { code })} title={t("Other ways to verify {code}", { code })} />
        <div className="menu-pop" role="menu">
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              if (menu.current) menu.current.open = false;
              setQuick(true);
            }}
          >
            {t("Run quick test")}
          </button>
        </div>
      </details>
      {quick && (
        <QuickTestDialog
          ruleCode={code}
          onClose={() => setQuick(false)}
          onSaved={() => {
            setQuick(false);
            onTested?.();
          }}
        />
      )}
    </span>
  );
}
