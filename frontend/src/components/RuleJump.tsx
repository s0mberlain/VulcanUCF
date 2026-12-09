import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { useNavigate } from "react-router-dom";
import { api, type L3 } from "../api";
import { Modal } from "./ui";
import { t } from "../i18n";

const MAC = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);
/** The shortcut as this keyboard names it. */
export const JUMP_KEY = MAC ? "⌘K" : "Ctrl K";

let rulesCache: Promise<L3[]> | null = null;

/**
 * "Go to rule": Ctrl+K (⌘K) anywhere opens a search over rule IDs, names and ATT&CK IDs;
 * the arrow keys pick, Enter opens the rule page. Also opened from the menu entry.
 */
export function useRuleJump(): {
  open: boolean;
  setOpen: (v: boolean) => void;
} {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  return { open, setOpen };
}

export function RuleJumpDialog({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate();
  const [rules, setRules] = useState<L3[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [at, setAt] = useState(0);
  const list = useRef<HTMLUListElement>(null);
  useEffect(() => {
    rulesCache ??= api.l3s();
    rulesCache.then(setRules).catch((err: Error) => {
      rulesCache = null;
      setError(err.message);
    });
  }, []);
  const hits = useMemo(() => {
    const n = q.trim().toLowerCase();
    if (!rules || !n) return [];
    const score = (r: L3) => {
      const code = r.code.toLowerCase();
      if (code === n) return 0;
      if (code.startsWith(n)) return 1;
      if (code.includes(n)) return 2;
      if (r.attack_techniques.some((x) => x.toLowerCase().startsWith(n))) return 3;
      if (r.name.toLowerCase().includes(n)) return 4;
      return 9;
    };
    return rules
      .map((r) => [score(r), r] as const)
      .filter(([s]) => s < 9)
      .sort((a, b) => a[0] - b[0] || a[1].code.localeCompare(b[1].code))
      .slice(0, 8)
      .map(([, r]) => r);
  }, [rules, q]);
  const go = (r: L3) => {
    onClose();
    navigate(`/usecases/l3/${r.code}`);
  };
  const onKey = (e: KeyboardEvent) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!hits.length) return;
      setAt((i) => (i + (e.key === "ArrowDown" ? 1 : -1) + hits.length) % hits.length);
    } else if (e.key === "Enter" && hits[at]) {
      e.preventDefault();
      go(hits[at]);
    }
  };
  useEffect(() => {
    list.current?.querySelector(`[data-i="${at}"]`)?.scrollIntoView({ block: "nearest" });
  }, [at]);
  return (
    <Modal title={t("Go to rule")} open onClose={onClose}>
      <div className="stack-sm rule-jump" onKeyDown={onKey}>
        <input
          className="input"
          // a text field, not a search field: Esc closes the dialog at once instead of first clearing the text
          type="text"
          autoComplete="off"
          role="combobox"
          aria-expanded={hits.length > 0}
          aria-controls="jump-list"
          aria-activedescendant={hits[at] ? `jump-${hits[at].code}` : undefined}
          aria-label={t("Rule ID, name or ATT&CK ID")}
          placeholder={t("Rule ID, name or ATT&CK ID")}
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setAt(0);
          }}
        />
        {error && <p className="form-error">{error}</p>}
        {!rules && !error && <p className="muted small">{t("Loading…")}</p>}
        {rules && q.trim() && !hits.length && <p className="muted small">{t("No rule matches.")}</p>}
        {hits.length > 0 && (
          <ul id="jump-list" role="listbox" className="jump-list" ref={list}>
            {hits.map((r, i) => (
              <li
                key={r.code}
                id={`jump-${r.code}`}
                data-i={i}
                role="option"
                aria-selected={i === at}
                className={i === at ? "is-at" : undefined}
                onMouseEnter={() => setAt(i)}
                onMouseDown={(e) => {
                  e.preventDefault();
                  go(r);
                }}
              >
                <span className="mono small">{r.code}</span>
                <span>{r.name}</span>
              </li>
            ))}
          </ul>
        )}
        <p className="muted small" style={{ margin: 0 }}>
          {t("↑ ↓ to pick, Enter to open. {key} opens this from any page.", {
            key: JUMP_KEY,
          })}
        </p>
      </div>
    </Modal>
  );
}
