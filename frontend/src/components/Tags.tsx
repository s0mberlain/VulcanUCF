import { useId, useState, type FormEvent, type KeyboardEvent } from "react";
import { api, type TestCaseOut } from "../api";
import { ErrorNote, Modal, useLoad } from "./ui";
import { t } from "../i18n";

/** Issue #114: free labels on campaigns, tests, quick tests and library templates. */

export const MAX_TAG_LEN = 40;
export const MAX_TAGS = 20;

const key = (s: string) => s.toLocaleLowerCase();
const tidy = (s: string) => s.replace(/\s+/g, " ").trim();

/** Every tag in use, for suggestions. */
export function useKnownTags() {
  return useLoad<string[]>(() => api.testTags());
}

/** True when every wanted tag is among the tags (AND, ignoring case), like the server. */
export function hasTags(tags: string[], wanted: string[]): boolean {
  const have = new Set(tags.map(key));
  return wanted.every((w) => have.has(key(w)));
}

/** The tags of an item, one neutral chip each. */
export function TagChips({ tags, className }: { tags: string[]; className?: string }) {
  if (!tags.length) return null;
  return (
    <span className={"tag-list" + (className ? ` ${className}` : "")}>
      <span className="sr-only">{t("Tags")}: </span>
      {tags.map((x) => (
        <span key={x} className="tag-chip">
          {x}
        </span>
      ))}
    </span>
  );
}

/** Chips with a remove button and a field that adds a tag on Enter or comma, with suggestions. */
export function TagInput({
  value,
  onChange,
  label = t("Tags"),
  hint,
  known,
  autoFocus,
}: {
  value: string[];
  onChange: (v: string[]) => void;
  label?: string;
  hint?: string;
  /** suggestions; loaded from the server when left out */
  known?: string[];
  autoFocus?: boolean;
}) {
  const id = useId();
  const loaded = useLoad<string[]>(() => (known ? Promise.resolve(known) : api.testTags()), [known === undefined]);
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const suggestions = (known ?? loaded.data ?? []).filter((x) => !value.some((v) => key(v) === key(x)));

  function add(raw: string) {
    const parts = raw.split(",").map(tidy).filter(Boolean);
    if (!parts.length) return;
    let next = [...value];
    for (const p of parts) {
      if (p.length > MAX_TAG_LEN) {
        setError(t("A tag can have at most {n} characters.", { n: MAX_TAG_LEN }));
        return;
      }
      if (next.some((v) => key(v) === key(p))) continue;
      // take the spelling already in use
      next = [...next, (known ?? loaded.data ?? []).find((x) => key(x) === key(p)) ?? p];
    }
    if (next.length > MAX_TAGS) {
      setError(t("At most {n} tags.", { n: MAX_TAGS }));
      return;
    }
    setError(null);
    onChange(next);
    setText("");
  }
  function onKey(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === "Enter" || e.key === ",") {
      e.preventDefault();
      add(text);
    } else if (e.key === "Backspace" && !text && value.length) {
      onChange(value.slice(0, -1));
    }
  }
  return (
    <div className="field">
      <label htmlFor={`${id}-in`}>{label}</label>
      <div className="tag-input">
        {value.map((x) => (
          <span key={x} className="tag-chip">
            {x}
            <button type="button" className="chip-x" aria-label={t("Remove tag {tag}", { tag: x })} onClick={() => onChange(value.filter((v) => v !== x))}>
              ×
            </button>
          </span>
        ))}
        <input
          id={`${id}-in`}
          className="tag-input-field"
          list={`${id}-list`}
          value={text}
          maxLength={MAX_TAG_LEN + 10}
          autoFocus={autoFocus}
          placeholder={value.length ? "" : t("Add a tag and press Enter")}
          onChange={(e) => {
            const v = e.target.value;
            // a pick from the suggestion list arrives as the whole value: add it at once
            if (suggestions.includes(v)) add(v);
            else setText(v);
          }}
          onKeyDown={onKey}
          onBlur={() => text.trim() && add(text)}
        />
        <datalist id={`${id}-list`}>
          {suggestions.map((x) => (
            <option key={x} value={x} />
          ))}
        </datalist>
      </div>
      {error ? <span className="field-error">{error}</span> : hint && <span className="small muted">{hint}</span>}
    </div>
  );
}

/** Filter by tags: pick one or more; a list shows items that have all of them. */
export function TagFilter({ value, onChange, known }: { value: string[]; onChange: (v: string[]) => void; known: string[] }) {
  const id = useId();
  const free = known.filter((x) => !value.some((v) => key(v) === key(x)));
  if (!known.length && !value.length) return null;
  return (
    <div className="tag-filter" role="group" aria-label={t("Filter by tag")}>
      <label className="sr-only" htmlFor={id}>
        {t("Filter by tag")}
      </label>
      <select
        id={id}
        className="input input-sm"
        value=""
        onChange={(e) => {
          if (e.target.value) onChange([...value, e.target.value]);
        }}
      >
        <option value="">{value.length ? t("And tag…") : t("Filter by tag…")}</option>
        {free.map((x) => (
          <option key={x} value={x}>
            {x}
          </option>
        ))}
      </select>
      {value.map((x) => (
        <span key={x} className="tag-chip is-on">
          {x}
          <button type="button" className="chip-x" aria-label={t("Remove filter {tag}", { tag: x })} onClick={() => onChange(value.filter((v) => v !== x))}>
            ×
          </button>
        </span>
      ))}
      {value.length > 1 && <span className="small muted">{t("all of them")}</span>}
    </div>
  );
}

/** The tags of a test with "Edit tags": the red and blue team may tag, also a closed test. */
export function TestTagsEditor({ test, onSaved }: { test: TestCaseOut; onSaved: (t: TestCaseOut) => void }) {
  const [editing, setEditing] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function save(e: FormEvent) {
    e.preventDefault();
    if (!editing) return;
    setBusy(true);
    setError(null);
    try {
      onSaved(await api.setTestTags(test.id, editing));
      setEditing(null);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  if (editing)
    return (
      <form className="tag-editor stack-sm" onSubmit={save}>
        <ErrorNote error={error} />
        <TagInput value={editing} onChange={setEditing} autoFocus />
        <div className="row-actions start">
          <button type="submit" className="btn btn-sm btn-primary" disabled={busy}>
            {t("Save tags")}
          </button>
          <button type="button" className="btn btn-sm" onClick={() => setEditing(null)}>
            {t("Cancel")}
          </button>
        </div>
      </form>
    );
  return (
    <div className="tag-editor tag-editor-view">
      {test.tags.length ? <TagChips tags={test.tags} /> : <span className="small muted">{t("No tags")}</span>}
      {test.can_tag && (
        <button type="button" className="link-btn small" onClick={() => setEditing(test.tags)}>
          {test.tags.length ? t("Edit tags") : t("Add tags")}
        </button>
      )}
    </div>
  );
}

/** "Save to library": the test's tags are filled in and can be changed before saving. */
export function SaveToLibraryDialog({ test, onClose, onSaved }: { test: TestCaseOut; onClose: () => void; onSaved?: () => void }) {
  const [tags, setTags] = useState<string[]>(test.tags);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.saveToLibrary(test.id, tags);
      setDone(true);
      onSaved?.();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title={t("Save to library")} open onClose={onClose}>
      {done ? (
        <div className="stack">
          <p>{t("Saved to the test library.")}</p>
          <div className="row-actions">
            <button type="button" className="btn btn-primary" onClick={onClose}>
              {t("OK")}
            </button>
          </div>
        </div>
      ) : (
        <form className="stack" onSubmit={submit}>
          <ErrorNote error={error} />
          <p className="small muted" style={{ margin: 0 }}>
            {t("The template is a copy of {title}. Choose the tags it gets in the library.", { title: test.title })}
          </p>
          <TagInput value={tags} onChange={setTags} autoFocus />
          <div className="row-actions">
            <button type="button" className="btn" onClick={onClose}>
              {t("Cancel")}
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {t("Save to library")}
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}
