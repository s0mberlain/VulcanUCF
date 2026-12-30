import { useState, type FormEvent } from "react";
import { api, type RiskOwner, type RiskOwnerInput, type RiskOwners as Data } from "../api";
import { useAuth } from "../auth";
import EmptyState from "../components/EmptyState";
import { PageHelp } from "../components/HelpTip";
import { RowActions } from "../components/MoreMenu";
import { confirmDialog, ErrorNote, Modal, useLoad } from "../components/ui";
import { t } from "../i18n";

const EMPTY: RiskOwnerInput = { name: "", department: "", email: null, active: true };

function OwnerDialog({ owner, onClose, onSaved }: { owner: RiskOwner | null; onClose: () => void; onSaved: (d: Data) => void }) {
  const [form, setForm] = useState<RiskOwnerInput>(
    owner ? { name: owner.name, department: owner.department, email: owner.email, active: owner.active } : EMPTY,
  );
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const body = { ...form, email: form.email || null };
      onSaved(owner ? await api.updateRiskOwner(owner.id, body) : await api.createRiskOwner(body));
      onClose();
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }
  return (
    <Modal title={owner ? t("Edit risk owner") : t("New risk owner")} open onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <label className="field">
          {t("Name or role")} *
          <input className="input" required maxLength={255} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
        </label>
        <label className="field">
          {t("Department")}
          <input className="input" maxLength={255} value={form.department} onChange={(e) => setForm({ ...form, department: e.target.value })} />
        </label>
        <label className="field">
          {t("Email")}
          <input className="input" type="email" value={form.email ?? ""} onChange={(e) => setForm({ ...form, email: e.target.value })} />
        </label>
        {!!owner?.used && (
          <p className="small muted" style={{ margin: 0 }}>{t("Exceptions that name this owner keep the details they were sent with.")}</p>
        )}
        <ErrorNote error={error} />
        <div className="row-actions">
          <button type="button" className="btn" onClick={onClose}>
            {t("Cancel")}
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy || !form.name.trim()}>
            {t("Save")}
          </button>
        </div>
      </form>
    </Modal>
  );
}

/** Settings › Framework › Risk owners: who can carry a risk, and who is suggested for which gap. */
export default function RiskOwners() {
  const { can } = useAuth();
  const editor = can("admin", "analyst");
  const load = useLoad(() => api.riskOwners());
  const [editing, setEditing] = useState<RiskOwner | "new" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const run = async (fn: () => Promise<Data>) => {
    setError(null);
    try {
      load.setData(await fn());
    } catch (e) {
      setError((e as Error).message);
    }
  };
  /** An owner an exception names is only deactivated (AK-43). */
  const remove = async (o: RiskOwner) => {
    const text = o.used
      ? t("Deactivate {name}? Exceptions keep the name; new ones can no longer choose it.", { name: o.name })
      : t("Delete {name}?", { name: o.name });
    if (await confirmDialog(text, { confirmLabel: o.used ? t("Deactivate") : t("Delete"), danger: !o.used }))
      await run(() => api.removeRiskOwner(o.id));
  };
  const d = load.data;
  const active = d?.owners.filter((o) => o.active) ?? [];
  const name = new Map(d?.owners.map((o) => [o.id, o.name]));
  const groups = [
    { kind: "l1", label: t("Findings and rules, per L1 use case") },
    { kind: "source", label: t("Compliance requirements, per source") },
    { kind: "other", label: t("Everything else") },
  ] as const;
  const add = (
    <button type="button" className="btn btn-primary" onClick={() => setEditing("new")}>
      {t("New risk owner")}
    </button>
  );
  return (
    <>
      <header className="page-header">
        <div>
          <h1>{t("Risk owners")}<PageHelp /></h1>
          <div className="subtitle">
            {t("The people who can carry the risk of an exception. They are contacts and need no account.")}
          </div>
        </div>
        {editor && !!d?.owners.length && <div className="row-actions">{add}</div>}
      </header>
      <ErrorNote error={load.error} onRetry={() => void load.reload()} />
      <ErrorNote error={error} />
      {!d && !load.error && <p className="muted">{t("Loading…")}</p>}
      {d && !d.owners.length && (
        <EmptyState title={t("No risk owners yet")} action={editor && add}>
          {t("Add the people or roles who may accept a risk, for example the head of IT or a business owner.")}
        </EmptyState>
      )}
      {d && d.owners.length > 0 && (
        <>
          <div className="card table-card">
            <table className="table table-stack">
              <thead>
                <tr>
                  <th>{t("Name or role")}</th>
                  <th>{t("Department")}</th>
                  <th>{t("Email")}</th>
                  <th className="num">{t("Exceptions")}</th>
                  {editor && <th><span className="sr-only">{t("Actions")}</span></th>}
                </tr>
              </thead>
              <tbody>
                {d.owners.map((o) => (
                  <tr key={o.id} className={o.active ? undefined : "row-covered"}>
                    <td>
                      <span className="strong-500">{o.name}</span> {!o.active && <span className="chip chip-neutral">{t("Inactive")}</span>}
                    </td>
                    <td data-label={t("Department")}>{o.department || <span className="muted">–</span>}</td>
                    <td data-label={t("Email")}>{o.email || <span className="muted">–</span>}</td>
                    <td className="num" data-label={t("Exceptions")}>{o.used}</td>
                    {editor && (
                      <td className="cell-action">
                        <RowActions
                          name={o.name}
                          onEdit={() => setEditing(o)}
                          more={[
                            o.active
                              ? { label: o.used ? t("Deactivate") : t("Delete"), danger: !o.used, onClick: () => void remove(o) }
                              : {
                                  label: t("Activate"),
                                  onClick: () =>
                                    void run(() =>
                                      api.updateRiskOwner(o.id, { name: o.name, department: o.department, email: o.email, active: true }),
                                    ),
                                },
                          ]}
                        />
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <section className="card stack" aria-labelledby="defh">
            <div>
              <h2 id="defh">{t("Suggested risk owner")}</h2>
              <p className="small muted" style={{ margin: 0 }}>
                {t("A new exception starts with this owner; the requester can choose another one. Threats start with the business owner of the system, log sources with their owner.")}
              </p>
            </div>
            {groups.map((g) => {
              const rows = d.defaults.filter((x) => x.kind === g.kind);
              return (
                rows.length > 0 && (
                  <div key={g.kind} className="stack-sm">
                    {g.kind !== "other" && <h3 className="small strong">{g.label}</h3>}
                    <div className="ex-defaults">
                      {rows.map((x) => (
                        <label key={x.key} className="field">
                          {g.kind === "other" ? g.label : x.label}
                          {editor ? (
                            <select
                              className="input"
                              value={x.owner_id ?? ""}
                              onChange={(e) => void run(() => api.setRiskOwnerDefault(x.key, e.target.value ? Number(e.target.value) : null))}
                            >
                              <option value="">{t("None")}</option>
                              {active.map((o) => (
                                <option key={o.id} value={o.id}>{o.name}</option>
                              ))}
                            </select>
                          ) : (
                            <span>{(x.owner_id && name.get(x.owner_id)) || <span className="muted">{t("None")}</span>}</span>
                          )}
                        </label>
                      ))}
                    </div>
                  </div>
                )
              );
            })}
          </section>
        </>
      )}
      {editing && <OwnerDialog owner={editing === "new" ? null : editing} onClose={() => setEditing(null)} onSaved={load.setData} />}
    </>
  );
}
