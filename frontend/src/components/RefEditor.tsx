import { useState, type FormEvent } from "react";
import { api, ApiError, type RefKind } from "../api";
import { confirmDialog, ErrorNote, Modal } from "./ui";
import { t } from "../i18n";

/**
 * Delete a reference list entry (threat actor, log source, …). An entry that is still in use is
 * only removed after the list of use cases was shown and confirmed. Resolves to true once deleted,
 * false when the user cancelled; other errors are thrown.
 */
export async function deleteRefConfirmed(kind: RefKind, item: { id: number; name: string }): Promise<boolean> {
  const sure = await confirmDialog(t('Delete "{name}"?', { name: item.name }), {
    title: t("Delete entry"),
    confirmLabel: t("Delete"),
    danger: true,
  });
  if (!sure) return false;
  try {
    await api.deleteRef(kind, item.id);
    return true;
  } catch (e) {
    const data = e instanceof ApiError && e.status === 409 ? (e.data as { used_by?: string[]; used_by_systems?: string[] }) : null;
    const used = data?.used_by ?? null;
    const systems = data?.used_by_systems ?? [];
    if (!used) throw e;
    const ok = await confirmDialog(
      t('"{name}" is used by {n} use cases or rules. Deleting it removes it from all of them.', {
        name: item.name,
        n: used.length,
      }),
      {
        title: t("Entry is in use"),
        confirmLabel: t("Delete and remove everywhere"),
        danger: true,
        body: (
          <>
            <ul className="confirm-list mono">
              {used.map((c) => (
                <li key={c}>{c}</li>
              ))}
            </ul>
            {systems.length > 0 && (
              <p className="small">
                {t("Interviews of these systems list it on a component: {list}", { list: systems.join(", ") })}
              </p>
            )}
          </>
        ),
      },
    );
    if (!ok) return false;
    await api.deleteRef(kind, item.id, true);
    return true;
  }
}

/** Create a reference list entry, or rename one and change its description. */
export function RefFormDialog({
  kind,
  title,
  item,
  onClose,
  onSaved,
}: {
  kind: RefKind;
  title: string;
  item?: { id: number; name: string; description: string };
  onClose: () => void;
  onSaved: () => void;
}) {
  const [name, setName] = useState(item?.name ?? "");
  const [description, setDescription] = useState(item?.description ?? "");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const body = { name: name.trim(), description };
      if (item) await api.updateRef(kind, item.id, body);
      else await api.createRef(kind, body);
      onSaved();
      onClose();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title={title} open onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <ErrorNote error={error} />
        <label className="field">
          {t("Name")}
          <input className="input" required autoFocus maxLength={255} value={name} onChange={(e) => setName(e.target.value)} />
        </label>
        <label className="field">
          {t("Description")}
          <textarea className="input" rows={3} value={description} onChange={(e) => setDescription(e.target.value)} />
        </label>
        {item && <p className="small muted">{t("Renaming an entry updates every rule.")}</p>}
        <div className="row-actions">
          <button type="button" className="btn" onClick={onClose}>
            {t("Cancel")}
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy || !name.trim()}>
            {item ? t("Save") : t("Add")}
          </button>
        </div>
      </form>
    </Modal>
  );
}
