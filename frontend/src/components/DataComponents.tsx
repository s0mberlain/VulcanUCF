import { memo, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  api,
  type DataComponent,
  type DcLevel,
  type DcMappingRow,
  type DcOrigin,
  type DcPreset,
  type LogSourceStatus,
} from "../api";
import { ErrorNote, Modal, useLoad, useUnsavedGuard } from "./ui";
import { t } from "../i18n";

type Level = DcLevel | "none";
type Draft = Record<string, { level: DcLevel; note: string; origin: DcOrigin }>;
type Filter = "all" | "mapped" | "none" | "changed";

export const LEVEL_LABEL: Record<Level, string> = {
  full: t("Full"),
  partial: t("Partial"),
  none: t("None"),
};
const LEVELS: Level[] = ["full", "partial", "none"];
const POINTS: Record<Level, number> = { full: 1, partial: 0.5, none: 0 };

function toDraft(rows: DcMappingRow[]): Draft {
  return Object.fromEntries(rows.map((r) => [r.component, { level: r.level, note: r.note, origin: r.origin }]));
}

function sameEntry(a: Draft[string] | undefined, b: Draft[string] | undefined) {
  return (a?.level ?? "none") === (b?.level ?? "none") && (a?.note ?? "") === (b?.note ?? "");
}

/** Mini bar: share of Full (green) and Partial (ochre) components. */
export function DcBar({ full, partial, total, width = 120 }: { full: number; partial: number; total: number; width?: number }) {
  return (
    <span className="dc-mini" style={{ width }} aria-hidden="true">
      <span className="f" style={{ width: `${total ? (full / total) * 100 : 0}%` }} />
      <span className="p" style={{ width: `${total ? (partial / total) * 100 : 0}%` }} />
    </span>
  );
}

/**
 * The ATT&CK data components a log source delivers: Full / Partial / None with a note, grouped
 * by their former ATT&CK data source, searchable. Changes stay in a draft until saved.
 *
 * The rows are memoised and keyed by component id, and the groups keep their own open state, so
 * a change re-renders one row in place: the dialog does not scroll back to the top.
 */
export function DataComponentsEditor({
  source,
  editor,
  onSaved,
}: {
  source: LogSourceStatus;
  editor: boolean;
  onSaved: () => void;
}) {
  const catalogue = useLoad(() => api.dataComponents(), []);
  const presets = useLoad(() => api.dcPresets(), []);
  const mapping = useLoad(() => api.logSourceDc(source.id), [source.id]);
  const [base, setBase] = useState<Draft>({});
  const [draft, setDraft] = useState<Draft>({});
  const [preset, setPreset] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [closed, setClosed] = useState<Set<string>>(new Set());
  const [picking, setPicking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    if (!mapping.data) return;
    const d = toDraft(mapping.data.components);
    setBase(d);
    setDraft(d);
    setPreset(mapping.data.preset);
  }, [mapping.data]);

  const changed = useMemo(() => {
    const keys = new Set([...Object.keys(base), ...Object.keys(draft)]);
    return new Set([...keys].filter((k) => !sameEntry(base[k], draft[k])));
  }, [base, draft]);
  const presetChanged = !!mapping.data && preset !== mapping.data.preset;
  const dirty = changed.size > 0 || presetChanged;
  useUnsavedGuard(dirty);

  const all = useMemo(() => catalogue.data?.groups.flatMap((g) => g.components) ?? [], [catalogue.data]);
  const counts = useMemo(() => {
    const v = Object.values(draft);
    return { full: v.filter((x) => x.level === "full").length, partial: v.filter((x) => x.level === "partial").length };
  }, [draft]);

  const setLevel = (id: string, level: Level) => {
    setSaved(false);
    setDraft((d) => {
      const n = { ...d };
      if (level === "none") delete n[id];
      else n[id] = { level, note: d[id]?.note ?? "", origin: "manual" };
      return n;
    });
  };
  const setNote = (id: string, note: string) => {
    setSaved(false);
    setDraft((d) => ({ ...d, [id]: { level: d[id]?.level ?? "partial", note, origin: "manual" } }));
  };

  async function save() {
    setBusy(true);
    setError(null);
    try {
      const res = await api.saveLogSourceDc(source.id, {
        preset,
        components: Object.entries(draft).map(([component, x]) => ({ component, ...x })),
      });
      mapping.setData(res);
      setSaved(true);
      setFilter("all");
      onSaved();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const needle = q.trim().toLowerCase();
  const visible = (c: DataComponent) => {
    const lvl = (draft[c.id]?.level ?? "none") as Level;
    if (needle && !`${c.name} ${c.description} ${c.group} ${c.id}`.toLowerCase().includes(needle)) return false;
    if (filter === "mapped" && lvl === "none") return false;
    if (filter === "none" && lvl !== "none") return false;
    if (filter === "changed" && !changed.has(c.id)) return false;
    return true;
  };
  const presetName = presets.data?.find((p) => p.key === preset)?.name;

  return (
    <div className="stack-sm">
      <ErrorNote error={catalogue.error ?? mapping.error ?? error} />
      <div className="dc-head">
        <div className="stack-xs">
          <div>
            <strong>{t("{full} Full · {partial} Partial", counts)}</strong>{" "}
            <span className="muted">{t("of {n} ATT&CK data components", { n: all.length || "…" })}</span>
          </div>
          <div className="small muted">
            {presetName ? t("Preset: {name}", { name: presetName }) : t("No preset applied yet.")}{" "}
            {catalogue.data && t("ATT&CK data of {date}.", { date: catalogue.data.version })}
          </div>
        </div>
        <div className="row-actions start">
          {editor && (
            <button type="button" className="btn btn-sm" disabled={!presets.data || !catalogue.data} onClick={() => setPicking(true)}>
              {t("Start from preset…")}
            </button>
          )}
          <Link className="btn btn-sm" to={`/usecases?view=suggestions&ls=${source.id}`}>
            {t("Show suggestions for this source")}
          </Link>
        </div>
      </div>
      {!editor && <p className="form-notice">{t("Read only: admins and analysts can change the mapping.")}</p>}
      <div className="dc-toolbar">
        <input
          className="input input-sm"
          type="search"
          placeholder={t("Search data components")}
          aria-label={t("Search data components")}
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <div className="chips" role="group" aria-label={t("Show")}>
          {(
            [
              ["all", t("All")],
              ["mapped", t("Full or Partial")],
              ["none", t("None")],
              ["changed", t("Changed ({n})", { n: changed.size })],
            ] as const
          ).map(([k, label]) => (
            <button
              key={k}
              type="button"
              className={"filter-chip filter-chip-sm" + (filter === k ? " active" : "")}
              aria-pressed={filter === k}
              onClick={() => setFilter(k)}
            >
              {label}
            </button>
          ))}
        </div>
        <span className="grow" />
        <div className="dc-legend small muted">
          <span>
            <i className="sq sq-full" />
            {t("Full: all needed fields on all relevant systems")}
          </span>
          <span>
            <i className="sq sq-partial" />
            {t("Partial: some systems or fields; counts half")}
          </span>
        </div>
      </div>
      {catalogue.data && mapping.data && (
        <div className="dc-groups">
          {catalogue.data.groups.map((g) => {
            const rows = g.components.filter(visible);
            if (!rows.length) return null;
            const f = g.components.filter((c) => draft[c.id]?.level === "full").length;
            const p = g.components.filter((c) => draft[c.id]?.level === "partial").length;
            return (
              <details
                key={g.name}
                className="dc-group"
                open={!closed.has(g.name)}
                onToggle={(e) => {
                  const open = (e.currentTarget as HTMLDetailsElement).open;
                  setClosed((s) => {
                    if (open === !s.has(g.name)) return s;
                    const n = new Set(s);
                    if (open) n.delete(g.name);
                    else n.add(g.name);
                    return n;
                  });
                }}
              >
                <summary>
                  <span className="caret" aria-hidden="true">
                    ▾
                  </span>
                  <span className="grow">{g.name}</span>
                  <span className="small muted">{t("{f} full · {p} partial of {n}", { f, p, n: g.components.length })}</span>
                </summary>
                {rows.map((c) => (
                  <DcRow
                    key={c.id}
                    c={c}
                    level={draft[c.id]?.level ?? "none"}
                    note={draft[c.id]?.note ?? ""}
                    origin={changed.has(c.id) ? "changed" : (base[c.id]?.origin ?? "")}
                    changed={changed.has(c.id)}
                    editor={editor}
                    onLevel={setLevel}
                    onNote={setNote}
                  />
                ))}
              </details>
            );
          })}
          {!all.some(visible) && <p className="muted small">{t("No data component matches the filter.")}</p>}
        </div>
      )}
      {editor && dirty && (
        <div className="unsaved-bar" role="status">
          <span>
            <span className="unsaved-note">{t("{n} unsaved changes", { n: changed.size + (presetChanged ? 1 : 0) })}</span>{" "}
            <span className="small muted">{t("Nothing is saved until you click Save mapping.")}</span>
          </span>
          <span className="row-actions">
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => {
                setDraft(base);
                setPreset(mapping.data?.preset ?? null);
                setFilter("all");
              }}
            >
              {t("Discard")}
            </button>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void save()}>
              {busy ? t("Saving…") : t("Save mapping")}
            </button>
          </span>
        </div>
      )}
      {saved && !dirty && (
        <span className="saved-tick" role="status">
          {t("Saved")}
        </span>
      )}
      {picking && presets.data && catalogue.data && (
        <PresetDialog
          presets={presets.data}
          names={Object.fromEntries(all.map((c) => [c.id, c.name]))}
          draft={draft}
          initial={preset}
          sourceName={source.name}
          onClose={() => setPicking(false)}
          onApply={(next, key) => {
            setDraft(next);
            setPreset(key);
            setFilter("changed");
            setSaved(false);
            setPicking(false);
          }}
        />
      )}
    </div>
  );
}

const ORIGIN_LABEL: Record<string, string> = {
  changed: t("changed"),
  manual: t("manual"),
  preset: t("from preset"),
  dettect: t("DeTT&CT import"),
};

const DcRow = memo(function DcRow({
  c,
  level,
  note,
  origin,
  changed,
  editor,
  onLevel,
  onNote,
}: {
  c: DataComponent;
  level: Level;
  note: string;
  origin: string;
  changed: boolean;
  editor: boolean;
  onLevel: (id: string, level: Level) => void;
  onNote: (id: string, note: string) => void;
}) {
  return (
    <div className={"dc-row" + (changed ? " changed" : "")}>
      <div>
        <div className="dc-name">{c.name}</div>
        <div className="small muted clamp-2" title={c.description}>
          {c.description}
        </div>
      </div>
      <div className={"segmented lvl-seg" + (editor ? "" : " disabled")} role="radiogroup" aria-label={t("Level of {name}", { name: c.name })}>
        {LEVELS.map((v) => (
          <label key={v} className={`segment l-${v}` + (level === v ? " is-on" : "")}>
            <input
              type="radio"
              name={`dc-${c.id}`}
              checked={level === v}
              disabled={!editor}
              onChange={() => onLevel(c.id, v)}
            />
            {LEVEL_LABEL[v]}
          </label>
        ))}
      </div>
      <input
        className="input input-sm"
        placeholder={level === "none" ? "" : t("Note (optional), e.g. which systems")}
        aria-label={t("Note on {name}", { name: c.name })}
        maxLength={2000}
        value={note}
        disabled={!editor || level === "none"}
        onChange={(e) => onNote(c.id, e.target.value)}
      />
      <span className="dc-src">{ORIGIN_LABEL[origin] ?? ""}</span>
    </div>
  );
});

/** Pick a preset and see the changes before they go into the draft. */
function PresetDialog({
  presets,
  names,
  draft,
  initial,
  sourceName,
  onClose,
  onApply,
}: {
  presets: DcPreset[];
  names: Record<string, string>;
  draft: Draft;
  initial: string | null;
  sourceName: string;
  onClose: () => void;
  onApply: (next: Draft, key: string) => void;
}) {
  const [key, setKey] = useState(initial && presets.some((p) => p.key === initial) ? initial : presets[0].key);
  const [mode, setMode] = useState<"fill" | "replace">("fill");
  const p = presets.find((x) => x.key === key)!;
  const changes = useMemo(() => {
    const ids = new Set([...Object.keys(draft), ...Object.keys(p.levels)]);
    return [...ids]
      .map((id) => ({ id, cur: (draft[id]?.level ?? "none") as Level, next: (p.levels[id] ?? "none") as Level }))
      .filter((c) => c.cur !== c.next && (mode === "replace" || c.cur === "none"))
      .sort((a, b) => POINTS[b.next] - POINTS[a.next] || (names[a.id] ?? a.id).localeCompare(names[b.id] ?? b.id));
  }, [draft, p, mode, names]);

  function apply() {
    const next = { ...draft };
    for (const c of changes) {
      if (c.next === "none") delete next[c.id];
      else next[c.id] = { level: c.next, note: draft[c.id]?.note ?? "", origin: "preset" };
    }
    onApply(next, key);
  }

  return (
    <Modal title={t("Start from preset")} open onClose={onClose} wide>
      <div className="stack">
        <p className="small muted" style={{ margin: 0 }}>
          {t("Applies the typical values of a kind of log source. You can change every value afterwards; nothing is saved until you save the mapping.")}
        </p>
        <div className="result-choices preset-grid" role="radiogroup" aria-label={t("Preset")}>
          {presets.map((x) => {
            const f = Object.values(x.levels).filter((l) => l === "full").length;
            const pa = Object.values(x.levels).length - f;
            return (
              <label key={x.key} className={"result-choice" + (x.key === key ? " is-on" : "")}>
                <input type="radio" name="dc-preset" checked={x.key === key} onChange={() => setKey(x.key)} />
                <span>
                  <strong>{x.name}</strong>
                  <span className="small muted block">{t("{f} full · {p} partial", { f, p: pa })}</span>
                </span>
              </label>
            );
          })}
        </div>
        <p className="small muted" style={{ margin: 0 }}>
          {p.hint} {t("Platforms: {list}", { list: p.platforms.join(", ") })}
        </p>
        <div className="radio-row" role="radiogroup" aria-label={t("How to apply")}>
          <label>
            <input type="radio" name="dc-mode" checked={mode === "fill"} onChange={() => setMode("fill")} />{" "}
            {t("Only fill components that are None")}
          </label>
          <label>
            <input type="radio" name="dc-mode" checked={mode === "replace"} onChange={() => setMode("replace")} />{" "}
            {t("Replace all values with the preset (also lowers and clears)")}
          </label>
        </div>
        <div className="card preset-changes">
          <div className="small">
            <strong>{t("{n} changes to {name}", { n: changes.length, name: sourceName })}</strong>
          </div>
          {changes.length ? (
            <table className="dc-src-table">
              <tbody>
                {changes.map((c) => (
                  <tr key={c.id}>
                    <td>{names[c.id] ?? c.id}</td>
                    <td className="nowrap">
                      <span className={`dc-chip ${c.cur}`}>{LEVEL_LABEL[c.cur]}</span> →{" "}
                      <span className={`dc-chip ${c.next}`}>{LEVEL_LABEL[c.next]}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="small muted" style={{ margin: 0 }}>
              {t("The mapping already matches the preset.")}
            </p>
          )}
        </div>
        <div className="row-actions">
          <button type="button" className="btn" onClick={onClose}>
            {t("Cancel")}
          </button>
          <button type="button" className="btn btn-primary" disabled={!changes.length && key === initial} onClick={apply}>
            {t("Apply {n} changes", { n: changes.length })}
          </button>
        </div>
      </div>
    </Modal>
  );
}
