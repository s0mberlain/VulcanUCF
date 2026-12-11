import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  api,
  CONFIG_FORMATS,
  CONFIG_PLATFORMS,
  type ConfigFormat,
  type ConfigPlatform,
  type LogSourceConfigEvent,
  type LogSourceConfigFile,
  type LogSourceStatus,
} from "../api";
import ConfigPanel, { FORMAT_LABEL, type ConfigSource, type HistoryEvent } from "./ConfigPanel";
import { confirmDialog, ErrorNote, Modal, useLoad } from "./ui";
import { fmtDate } from "../lib/format";
import { t } from "../i18n";

/** Configuration files of log sources (issue #118). */

export const MAX_FILES = 50;

export const PLATFORM_LABEL: Record<ConfigPlatform, string> = {
  cribl: "Cribl",
  sentinel: "Sentinel",
  splunk: "Splunk",
  agent: t("Agent / collector"),
  system: t("System"),
  other: t("Other"),
};

const EXT_FORMAT: Record<string, ConfigFormat> = { json: "json", yaml: "yaml", yml: "yaml", xml: "xml" };
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._ -]{0,119}$/;

function guessFormat(name: string): ConfigFormat {
  return EXT_FORMAT[(name.split(".").pop() ?? "").toLowerCase()] ?? "text";
}

function guessPlatform(name: string): ConfigPlatform {
  const n = name.toLowerCase();
  if (n.includes("cribl")) return "cribl";
  if (n.includes("dcr") || n.includes("sentinel")) return "sentinel";
  if (n.includes("splunk") || /(props|transforms|inputs|outputs)\.conf$/.test(n)) return "splunk";
  if (/beat|nxlog|fluent|vector|ama|agent|rsyslog|syslog-ng/.test(n)) return "agent";
  return "other";
}

function fileSource(itemId: number, f: LogSourceConfigFile): ConfigSource {
  return {
    key: `ls/${itemId}/${f.id}`,
    load: () => api.lsFileConfig(itemId, f.id),
    history: () => api.lsFileHistory(itemId, f.id),
    save: (body) => api.lsFileSave(itemId, f.id, body),
    restore: (ref) => api.lsFileRestore(itemId, f.id, ref),
    tag: (name, ref) => api.lsFileTag(itemId, f.id, name, ref),
    diff: (to, from) => api.lsFileDiff(itemId, f.id, to, from),
    downloadUrl: (ref) => api.lsFileDownloadUrl(itemId, f.id, ref),
  };
}

function eventText(e: LogSourceConfigEvent): string {
  const c = e.changes as Record<string, [string, string] | string>;
  switch (e.kind) {
    case "created":
      return t("File created");
    case "renamed":
      return t("Renamed from {name}", { name: String((c.name as [string, string])[0]) });
    case "archived":
      return t("Archived");
    case "restored":
      return t("Restored from the archive");
    default: {
      const parts: string[] = [];
      if (Array.isArray(c.platform))
        parts.push(
          t("platform {a} → {b}", {
            a: PLATFORM_LABEL[c.platform[0] as ConfigPlatform] ?? c.platform[0],
            b: PLATFORM_LABEL[c.platform[1] as ConfigPlatform] ?? c.platform[1],
          }),
        );
      if (Array.isArray(c.format))
        parts.push(
          t("format {a} → {b}", {
            a: FORMAT_LABEL[c.format[0] as ConfigFormat] ?? c.format[0],
            b: FORMAT_LABEL[c.format[1] as ConfigFormat] ?? c.format[1],
          }),
        );
      if (Array.isArray(c.description)) parts.push(t("description"));
      return t("Details changed: {what}", { what: parts.join(", ") });
    }
  }
}

/** The "Configuration files" tab of a log source: file list on the left, the selected file's
 * editor, history and diff on the right (the same panel as rule configurations). */
export function LogSourceConfigFiles({
  source,
  editor,
  onChanged,
}: {
  source: LogSourceStatus;
  editor: boolean;
  /** the number of files changed (table column, tab label) */
  onChanged: () => void;
}) {
  const files = useLoad(() => api.lsFiles(source.id, true), [source.id]);
  const [selected, setSelected] = useState<number | null>(null);
  const [showArchived, setShowArchived] = useState(false);
  const [dialog, setDialog] = useState<{ file?: LogSourceConfigFile; seed?: { name: string; text: string } } | null>(
    null,
  );
  const [error, setError] = useState<string | null>(null);
  const dirty = useRef(false);
  const upload = useRef<HTMLInputElement>(null);

  const all = files.data ?? [];
  const active = all.filter((f) => !f.archived);
  const archived = all.filter((f) => f.archived);
  const shown = showArchived ? all : active;
  const current = all.find((f) => f.id === selected) ?? null;

  // select the first file when nothing (or a file no longer shown) is selected
  useEffect(() => {
    if (!files.data) return;
    if (!current || (!showArchived && current.archived)) setSelected(active[0]?.id ?? null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [files.data, showArchived]);

  const events = useLoad(
    () => (current ? api.lsFileEvents(source.id, current.id) : Promise.resolve([] as LogSourceConfigEvent[])),
    [source.id, current?.id, current?.name, current?.archived, current?.format, current?.platform, current?.description],
  );
  const historyEvents: HistoryEvent[] = useMemo(
    () =>
      (events.data ?? [])
        .filter((e) => e.kind !== "created")
        .map((e) => ({ key: `ev-${e.id}`, at: e.at, by: e.username, text: eventText(e) })),
    [events.data],
  );
  const src = useMemo(() => (current ? fileSource(source.id, current) : null), [source.id, current?.id]);

  async function pick(id: number) {
    if (id === selected) return;
    if (dirty.current && !(await confirmDialog(t("Discard your unsaved changes to this file?"), { danger: true }))) return;
    dirty.current = false;
    setSelected(id);
  }

  function reload() {
    void files.reload();
    onChanged();
  }

  async function archive(f: LogSourceConfigFile, on: boolean) {
    setError(null);
    if (
      on &&
      !(await confirmDialog(
        t(
          "Archive {name}? It is hidden from the list and becomes read only. In a connected git repository the file is removed with a commit. Its history stays and you can restore the file at any time.",
          { name: f.name },
        ),
        { title: t("Archive file"), confirmLabel: t("Archive"), danger: true },
      ))
    )
      return;
    try {
      await api.lsArchiveFile(source.id, f.id, on);
      if (!on) setSelected(f.id);
      reload();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const full = active.length >= MAX_FILES;
  const newButtons = editor && (
    <div className="row-actions start">
      <button type="button" className="btn btn-sm btn-primary" disabled={full} onClick={() => setDialog({})}>
        {t("New file")}
      </button>
      <button type="button" className="btn btn-sm" disabled={full} onClick={() => upload.current?.click()}>
        {t("Upload file")}
      </button>
      <input
        ref={upload}
        type="file"
        hidden
        onChange={(e) => {
          const f = e.target.files?.[0];
          e.target.value = "";
          if (f) void f.text().then((text) => setDialog({ seed: { name: f.name, text } }));
        }}
      />
    </div>
  );

  return (
    <div className="stack-sm">
      <ErrorNote error={error ?? files.error} />
      {files.data && !all.length ? (
        <div className="empty empty-flat">
          <div className="empty-title">{t("No configuration files yet")}</div>
          <p className="muted small">
            {t(
              "Store how this log source is configured: Cribl pipelines, Sentinel data collection rules, agent or system configs. Every save is a version you can compare and restore, like rule configurations.",
            )}
          </p>
          {newButtons}
        </div>
      ) : (
        <div className="lscfg">
          <aside className="lscfg-side" aria-label={t("Configuration files")}>
            {newButtons}
            <span className="small muted">{t("{n} of {max} files", { n: active.length, max: MAX_FILES })}</span>
            <ul className="lscfg-list">
              {shown.map((f) => (
                <li key={f.id}>
                  <button
                    type="button"
                    className={"lscfg-item" + (f.archived ? " archived" : "")}
                    aria-current={f.id === selected}
                    onClick={() => void pick(f.id)}
                  >
                    <span className="lscfg-name">{f.name}</span>
                    <span className="lscfg-meta">
                      <span className="chip chip-neutral">{PLATFORM_LABEL[f.platform]}</span>
                      <span className="chip chip-info">{FORMAT_LABEL[f.format]}</span>
                      {f.archived && <span className="chip chip-warn">{t("Archived")}</span>}
                      {f.head?.tags.map((tg) => (
                        <span key={tg.name} className="chip chip-tag">
                          {tg.name}
                        </span>
                      ))}
                    </span>
                    <span className="small muted">
                      {f.head ? `r${f.head.rev} · ${f.head.author} · ${fmtDate(f.head.created_at)}` : t("No version yet")}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
            {archived.length > 0 && (
              <label className="small">
                <input type="checkbox" checked={showArchived} onChange={(e) => setShowArchived(e.target.checked)} />{" "}
                {t("Show archived ({n})", { n: archived.length })}
              </label>
            )}
          </aside>
          <div className="lscfg-main">
            {current && src ? (
              <ConfigPanel
                key={src.key}
                code={current.name}
                source={src}
                format={current.format}
                editor={editor && !current.archived}
                onDirtyChange={(d) => (dirty.current = d)}
                onCommitted={reload}
                events={historyEvents}
                title={<span className="lscfg-name lscfg-title">{current.name}</span>}
                subtitle={
                  <>
                    <span className="lscfg-meta">
                      <span className="chip chip-neutral">{PLATFORM_LABEL[current.platform]}</span>
                      <span className="chip chip-info">{FORMAT_LABEL[current.format]}</span>
                      {current.git_path && (
                        <span className="small muted" title={t("Path in the connected git repository")}>
                          git: {current.git_path}
                        </span>
                      )}
                    </span>
                    {current.description && <span className="small">{current.description}</span>}
                    {current.archived && (
                      <span className="form-notice small">
                        {t("This file is archived: it is read only and not in the git repository. Its history is kept.")}
                      </span>
                    )}
                  </>
                }
                actions={
                  editor &&
                  (current.archived ? (
                    <button type="button" className="btn btn-sm btn-primary" onClick={() => void archive(current, false)}>
                      {t("Restore file")}
                    </button>
                  ) : (
                    <>
                      <button type="button" className="btn btn-sm" onClick={() => setDialog({ file: current })}>
                        {t("Edit details")}
                      </button>
                      <button type="button" className="btn btn-sm btn-danger" onClick={() => void archive(current, true)}>
                        {t("Archive")}
                      </button>
                    </>
                  ))
                }
              />
            ) : (
              files.data && <p className="muted">{t("Pick a file on the left.")}</p>
            )}
          </div>
        </div>
      )}
      {dialog && (
        <FileDialog
          itemId={source.id}
          file={dialog.file}
          seed={dialog.seed}
          onClose={() => setDialog(null)}
          onSaved={(f) => {
            setDialog(null);
            dirty.current = false;
            setSelected(f.id);
            reload();
          }}
        />
      )}
    </div>
  );
}

/** New file (optionally with uploaded content) or the details of an existing one. */
function FileDialog({
  itemId,
  file,
  seed,
  onClose,
  onSaved,
}: {
  itemId: number;
  file?: LogSourceConfigFile;
  seed?: { name: string; text: string };
  onClose: () => void;
  onSaved: (f: LogSourceConfigFile) => void;
}) {
  const startName = file?.name ?? seed?.name ?? "";
  const [name, setName] = useState(startName);
  const [platform, setPlatform] = useState<ConfigPlatform>(
    file?.platform ?? (seed ? guessPlatform(seed.name) : "cribl"),
  );
  const [format, setFormat] = useState<ConfigFormat>(file?.format ?? guessFormat(startName));
  const [description, setDescription] = useState(file?.description ?? "");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const n = name.trim();
    if (!NAME_RE.test(n) || n.includes("..")) {
      setError(t("Use letters, digits, spaces, dots, dashes and underscores; start with a letter or digit."));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const saved = file
        ? await api.lsUpdateFile(itemId, file.id, { name: n, platform, format, description: description.trim() })
        : await api.lsCreateFile(itemId, {
            name: n,
            platform,
            format,
            description: description.trim(),
            ...(seed ? { content: seed.text, message: t("Upload {name}", { name: seed.name }) } : {}),
          });
      onSaved(saved);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const title = file ? t("Edit file details") : seed ? t("Upload configuration file") : t("New configuration file");
  return (
    <Modal title={title} open onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <ErrorNote error={error} />
        <label className="field">
          {t("File name")}
          <input
            className="input"
            required
            maxLength={120}
            placeholder={t("e.g. cribl-pipeline.json")}
            value={name}
            autoFocus
            onChange={(e) => {
              setName(e.target.value);
              if (!file) setFormat(guessFormat(e.target.value));
            }}
          />
          <span className="small muted">{t("Unique within this log source. Also the file name in the git repository.")}</span>
        </label>
        <div className="form-grid">
          <label className="field">
            {t("Platform")}
            <select className="input" value={platform} onChange={(e) => setPlatform(e.target.value as ConfigPlatform)}>
              {CONFIG_PLATFORMS.map((p) => (
                <option key={p} value={p}>
                  {PLATFORM_LABEL[p]}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            {t("Format")}
            <select className="input" value={format} onChange={(e) => setFormat(e.target.value as ConfigFormat)}>
              {CONFIG_FORMATS.map((f) => (
                <option key={f} value={f}>
                  {FORMAT_LABEL[f]}
                </option>
              ))}
            </select>
            <span className="small muted">
              {format === "text"
                ? t("Not checked when you commit")
                : t("Commits are refused unless the content is valid {format}", { format: FORMAT_LABEL[format] })}
            </span>
          </label>
        </div>
        <label className="field">
          {t("Description (optional)")}
          <input
            className="input"
            maxLength={500}
            placeholder={t("What this file configures and where it runs")}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </label>
        <p className="small muted" style={{ margin: 0 }}>
          {seed
            ? t("{name} ({n} lines) becomes the first version.", { name: seed.name, n: seed.text.split("\n").length })
            : file
              ? t("A rename keeps the history and shows in it.")
              : t("The file starts empty: paste or upload its content in the editor and commit it.")}
        </p>
        <div className="row-actions">
          <button type="button" className="btn" onClick={onClose}>
            {t("Cancel")}
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? t("Saving…") : file ? t("Save") : t("Create file")}
          </button>
        </div>
      </form>
    </Modal>
  );
}
