import { useMemo, useState, type CSSProperties, type FormEvent } from "react";
import { Link, Navigate, useSearchParams } from "react-router-dom";
import { api, type RefItem, type RefKind } from "../api";
import { useAuth } from "../auth";
import { ErrorNote, useLoad } from "../components/ui";
import { deleteRefConfirmed } from "../components/RefEditor";
import { codeList, REF_KINDS, refHref } from "../lib/format";
import { t } from "../i18n";

/** Log sources have their own page under Build; the other lists stay here. */
const KINDS = REF_KINDS.filter((k) => k.kind !== "log_source");

export default function References() {
  const [params, setParams] = useSearchParams();
  const asked = params.get("kind");
  const kind = (KINDS.find((k) => k.kind === asked) ?? KINDS[0]).kind as RefKind;
  const setKind = (k: RefKind) => setParams({ kind: k }, { replace: true });
  if (asked === "log_source") return <Navigate to="/log-sources" replace />;
  const info = KINDS.find((k) => k.kind === kind)!;
  return (
    <>
      <header className="page-header">
        <div>
          <h1>{t("Reference lists")}</h1>
          <div className="subtitle">
            {t("Pick lists used by use cases and rules. Renaming an entry updates every rule.")}
          </div>
        </div>
      </header>
      <div role="tablist" aria-label={t("Lists")} className="tabs">
        {KINDS.map((k) => (
          <button
            key={k.kind}
            type="button"
            role="tab"
            aria-selected={kind === k.kind}
            className={"tab" + (kind === k.kind ? " active" : "")}
            onClick={() => setKind(k.kind)}
          >
            {k.label}
          </button>
        ))}
      </div>
      <p className="muted" style={{ margin: 0 }}>
        {info.hint} {t("Log sources are kept under")} <Link to="/log-sources">{t("Build › Log sources")}</Link>.
      </p>
      <RefList key={kind} kind={kind} />
    </>
  );
}

function RefList({ kind }: { kind: RefKind }) {
  const { can } = useAuth();
  const editor = can("admin", "analyst");
  const list = useLoad<RefItem[]>(() => api.refs(kind), [kind]);
  const [error, setError] = useState<string | null>(null);
  const [draft, setDraft] = useState({ name: "", description: "" });
  const [editing, setEditing] = useState<{ id: number; name: string; description: string } | null>(null);
  const [sort, setSort] = useState<{ key: "name" | "used"; desc: boolean }>({ key: "name", desc: false });
  const actors = kind === "threat_actor";

  const rows = useMemo(() => {
    const items = [...(list.data ?? [])];
    const used = (i: RefItem) => i.used_by?.length ?? 0;
    items.sort((a, b) => {
      const byName = a.name.localeCompare(b.name);
      const d = sort.key === "used" ? used(a) - used(b) || byName : byName;
      return sort.desc ? -d : d;
    });
    return items;
  }, [list.data, sort]);

  /** Column header that sorts by `key`; a second click reverses the order. */
  const sortHead = (key: "name" | "used", label: string, className?: string, style?: CSSProperties) => {
    const active = sort.key === key;
    return (
      <th
        className={className}
        style={style}
        aria-sort={active ? (sort.desc ? "descending" : "ascending") : "none"}
      >
        <button
          type="button"
          className="sort-btn"
          onClick={() => setSort({ key, desc: active ? !sort.desc : false })}
        >
          {label}
          <span aria-hidden="true" className={active ? "" : "muted"}>
            {active ? (sort.desc ? " ▾" : " ▴") : " ↕"}
          </span>
        </button>
      </th>
    );
  };

  const usedCell = (item: RefItem) => {
    const codes = item.used_by ?? [];
    const systems = item.used_by_systems ?? [];
    const sys = systems.length > 0 && (
      <span className="small muted" title={systems.join(", ")}>
        {" "}
        {t("+ {n} systems", { n: systems.length })}
      </span>
    );
    if (!codes.length) return <span className="muted">0{sys}</span>;
    return (
      <>
        <Link
          to={refHref(kind, item.name)}
          title={codeList(codes)}
          aria-label={
            actors
              ? t("{n} L2 use cases use {name}", { n: codes.length, name: item.name })
              : t("{n} L3 rules use {name}", { n: codes.length, name: item.name })
          }
        >
          {codes.length}
        </Link>
        {sys}
      </>
    );
  };

  const run = async (fn: () => Promise<unknown>) => {
    setError(null);
    try {
      await fn();
      await list.reload();
      return true;
    } catch (e) {
      setError((e as Error).message);
      return false;
    }
  };

  async function remove(item: RefItem) {
    setError(null);
    try {
      if (await deleteRefConfirmed(kind, item)) await list.reload();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function add(e: FormEvent) {
    e.preventDefault();
    if (await run(() => api.createRef(kind, draft))) setDraft({ name: "", description: "" });
  }

  return (
    <>
      <ErrorNote error={error ?? list.error} />
      {editor && (
        <form className="card inline-form" onSubmit={add}>
          <label className="field grow">
            {t("Name")}
            <input
              className="input input-sm"
              required
              value={draft.name}
              onChange={(e) => setDraft({ ...draft, name: e.target.value })}
            />
          </label>
          <label className="field grow-2">
            {t("Description")}
            <input
              className="input input-sm"
              value={draft.description}
              onChange={(e) => setDraft({ ...draft, description: e.target.value })}
            />
          </label>
          <button type="submit" className="btn btn-primary btn-sm">
            {t("Add")}
          </button>
        </form>
      )}
      <div className="card table-card">
        <table className="table">
          <thead>
            <tr>
              {sortHead("name", t("Name"), undefined, { width: "30%" })}
              <th>{t("Description")}</th>
              {sortHead("used", actors ? t("Used by (L2)") : t("Used by (L3)"), "num")}
              {editor && <th className="num">{t("Actions")}</th>}
            </tr>
          </thead>
          <tbody>
            {rows.map((item) =>
              editing?.id === item.id ? (
                <tr key={item.id}>
                  <td>
                    <input
                      className="input input-sm"
                      aria-label={t("Name")}
                      value={editing.name}
                      onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                    />
                  </td>
                  <td>
                    <input
                      className="input input-sm"
                      style={{ width: "100%" }}
                      aria-label={t("Description")}
                      value={editing.description}
                      onChange={(e) => setEditing({ ...editing, description: e.target.value })}
                    />
                  </td>
                  <td className="num">{usedCell(item)}</td>
                  <td>
                    <div className="row-actions">
                      <button type="button" className="btn btn-sm" onClick={() => setEditing(null)}>
                        {t("Cancel")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        onClick={async () => {
                          if (await run(() => api.updateRef(kind, item.id, editing))) setEditing(null);
                        }}
                      >
                        {t("Save")}
                      </button>
                    </div>
                  </td>
                </tr>
              ) : (
                <tr key={item.id}>
                  <td className="strong-500">{item.name}</td>
                  <td className="ink-2">{item.description || <span className="muted">–</span>}</td>
                  <td className="num">{usedCell(item)}</td>
                  {editor && (
                    <td>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setEditing({ id: item.id, name: item.name, description: item.description })}
                        >
                          {t("Edit")}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => void remove(item)}
                        >
                          {t("Delete")}
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              ),
            )}
          </tbody>
        </table>
      </div>
    </>
  );
}
