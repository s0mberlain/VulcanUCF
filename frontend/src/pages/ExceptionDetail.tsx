import { useRef, useState, type FormEvent, type ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import { api, type ExceptionDetail as Detail, type ExceptionVersion } from "../api";
import { PageHelp } from "../components/HelpTip";
import { Markdown } from "../components/Markdown";
import { confirmDialog, ErrorNote, LoadFailed, Modal, useLoad } from "../components/ui";
import { t } from "../i18n";
import { acceptedText, EVENT_LABEL, eventText, gapHref, gapText, gapTitle, KIND_LABEL, STATUS, withDates } from "../lib/exceptions";
import { fmtDate, fmtSize, fmtTime } from "../lib/format";

type Act = (fn: () => Promise<Detail>) => Promise<boolean>;

const monthsBetween = (a: string, b: string) => {
  const [x, y] = [new Date(a), new Date(b)];
  return Math.ceil((y.getTime() - x.getTime()) / (30.44 * 86_400_000));
};

/** The proof of one version: name, checksum, view and download. */
function Proof({ x, v }: { x: Detail; v: ExceptionVersion }) {
  const [viewing, setViewing] = useState(false);
  const p = v.proof;
  if (!p) return <span className="muted">{v.state === "import" ? t("None: accepted before the register existed") : t("None yet")}</span>;
  const url = api.proofUrl(x.number, v.id);
  return (
    <div className="stack-xs">
      <span>
        <button type="button" className="link-btn strong-500" onClick={() => setViewing(true)}>
          {p.filename}
        </button>{" "}
        <a className="small" href={api.proofUrl(x.number, v.id, true)} download>
          {t("Download")}
        </a>
      </span>
      <span className="small muted">
        {fmtSize(p.size)} · {t("added {time} by {user}", { time: fmtTime(p.uploaded_at), user: p.uploaded_by })}
      </span>
      <span className="small muted ex-sha">SHA-256 {p.sha256}</span>
      {viewing && (
        <Modal title={p.filename} open onClose={() => setViewing(false)} wide>
          <div className="stack-sm">
            {p.content_type.startsWith("image/") ? (
              <img className="evidence-image" src={url} alt={p.filename} />
            ) : (
              <iframe className="evidence-frame" src={url} title={p.filename} />
            )}
            <div className="row-actions">
              <a className="btn" href={url} target="_blank" rel="noreferrer">
                {t("Open in new tab")}
              </a>
              <button type="button" className="btn" onClick={() => setViewing(false)}>
                {t("Close")}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}

/** Everything a version says. */
function Content({ x, v }: { x: Detail; v: ExceptionVersion }) {
  const block = (label: string, text: string) =>
    text && (
      <div>
        <h3 className="small strong">{label}</h3>
        <Markdown text={text} />
      </div>
    );
  const tech = x.kind === "technique";
  return (
    <div className="stack">
      {block(t("Reason"), v.reason)}
      {block(t("Compensating controls"), v.controls)}
      {block(t("Fix plan"), v.fix_plan)}
      <dl className="facts small">
        {v.state !== "import" && !tech && (
          <>
            <dt>{t("Fix date")}</dt>
            <dd>{fmtDate(v.fix_by)}</dd>
            <dt>{t("Residual risk")}</dt>
            <dd>
              <span className={`risk risk-${v.residual_risk}`}>{v.residual_risk}</span>
            </dd>
            <dt>{t("Risk owner")}</dt>
            <dd>
              {v.owner_name}
              {(v.owner_department || v.owner_email) && (
                <span className="muted"> · {[v.owner_department, v.owner_email].filter(Boolean).join(" · ")}</span>
              )}
            </dd>
            <dt>{t("Proof")}</dt>
            <dd>
              <Proof x={x} v={v} />
            </dd>
          </>
        )}
        <dt>{t("Gap at the time")}</dt>
        <dd>
          {gapText(x.kind, v.gap)}
          {v.gap.since && <span className="muted"> · {fmtDate(v.gap.since)}</span>}
        </dd>
        <dt>{v.state === "import" ? t("Accepted by") : t("Requested by")}</dt>
        <dd>
          {v.requested_by} <span className="muted">· {fmtTime(v.requested_at)}</span>
        </dd>
        {v.approved_by && (
          <>
            <dt>{t("Approved by")}</dt>
            <dd>
              {v.approved_by} <span className="muted">· {fmtTime(v.approved_at)}</span>
            </dd>
          </>
        )}
      </dl>
    </div>
  );
}

/** A dialog that asks for a note before something ends or goes back. */
function NoteDialog({
  title,
  text,
  label,
  action,
  danger,
  onClose,
  onSend,
}: {
  title: string;
  text: string;
  label: string;
  action: string;
  danger?: boolean;
  onClose: () => void;
  onSend: (note: string) => Promise<Detail>;
}) {
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await onSend(note.trim());
      onClose();
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }
  return (
    <Modal title={title} open onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <p className="small muted" style={{ margin: 0 }}>{text}</p>
        <label className="field">
          {label} *
          <textarea className="input textarea" rows={3} required maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
        </label>
        <ErrorNote error={error} />
        <div className="row-actions">
          <button type="button" className="btn" onClick={onClose}>
            {t("Cancel")}
          </button>
          <button type="submit" className={"btn " + (danger ? "btn-danger" : "btn-primary")} disabled={busy || !note.trim()}>
            {action}
          </button>
        </div>
      </form>
    </Modal>
  );
}

/** Why nobody can approve now. Deleted and sent back are said above the request already. */
const BLOCKED: Partial<Record<NonNullable<Detail["blocked"]>, string>> = {
  fixed: t("The gap no longer exists, so there is nothing to accept."),
  end_passed: t("The requested end date is over. The request must be sent again with a new duration."),
  needs_proof: t("The proof that the risk owner agrees is missing."),
};

/** The open request: proof for the requester, the decision for another admin. */
function RequestCard({ x, act, onReturn }: { x: Detail; act: Act; onReturn: () => void }) {
  const v = x.request!;
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const tech = x.kind === "technique";
  const run = async (fn: () => Promise<Detail>) => {
    setBusy(true);
    const ok = await act(fn);
    setBusy(false);
    return ok;
  };
  const state = STATUS[x.request_status!];
  return (
    <section className="card stack" aria-labelledby="reqh">
      <div className="section-head">
        <h2 id="reqh">
          {v.origin === "renewal" ? t("Renewal until {date}", { date: fmtDate(v.end_date) }) : t("Request until {date}", { date: fmtDate(v.end_date) })}
        </h2>
        <span className={state.cls}>{state.label}</span>
      </div>
      {v.state === "returned" && (
        <p className="form-notice">
          <strong>{t("Sent back by {user}:", { user: v.returned_by })}</strong> {withDates(v.returned_note)}
        </p>
      )}
      <Content x={x} v={v} />
      {x.blocked && BLOCKED[x.blocked] && <p className="form-notice">{BLOCKED[x.blocked]}</p>}
      {x.single_admin && (
        <p className="form-notice">{t("You are the only active admin. A second admin is needed to approve this request.")}</p>
      )}
      {x.can.proof && (
        <div className="stack-xs">
          <span className="small muted">
            {t("Attach the consent of the risk owner: a signed form or minutes, or their email saved as PDF (PDF, PNG or JPEG).")}
          </span>
          <div className="row-actions start">
            <button type="button" className={"btn" + (v.proof ? "" : " btn-primary")} disabled={busy} onClick={() => file.current?.click()}>
              {v.proof ? t("Replace proof") : t("Attach proof")}
            </button>
            {v.proof && (
              <button type="button" className="btn" disabled={busy} onClick={() => void run(() => api.removeProof(x.number))}>
                {t("Remove proof")}
              </button>
            )}
            <input
              ref={file}
              type="file"
              hidden
              accept=".pdf,.png,.jpg,.jpeg"
              aria-label={t("Attach proof")}
              onChange={(e) => {
                const f = e.target.files?.[0];
                e.target.value = "";
                if (f) void run(() => api.uploadProof(x.number, f));
              }}
            />
          </div>
        </div>
      )}
      {x.can.review && (
        <div className="stack ex-decide">
          <label className="check small">
            <input type="checkbox" checked={confirmed} disabled={!!x.blocked} onChange={(e) => setConfirmed(e.target.checked)} />
            {tech
              ? t("I checked it: this technique does not occur in our environment.")
              : t("I opened the proof: it comes from the risk owner and fits this request.")}
          </label>
          <div className="row-actions start">
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || !confirmed || !!x.blocked}
              onClick={() => void run(() => api.approveException(x.number, v.revision)).then((ok) => !ok && setConfirmed(false))}
            >
              {t("Approve")}
            </button>
            <button type="button" className="btn" disabled={busy} onClick={onReturn}>
              {t("Send back")}
            </button>
          </div>
        </div>
      )}
      {(x.can.change || x.can.withdraw || x.can.take_over) && (
        <div className="row-actions start">
          {x.can.change && !x.gone && x.now && (
            <Link className="btn" to={`/exceptions/${x.number}/request`}>
              {v.state === "returned" ? t("Change and send again") : t("Change request")}
            </Link>
          )}
          {x.can.withdraw && (
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={() =>
                void confirmDialog(
                  x.versions.length ? t("Withdraw the renewal? The approved version stays as it is.") : t("Withdraw this request? The gap stays open."),
                  { confirmLabel: t("Withdraw") },
                ).then((ok) => ok && run(() => api.withdrawException(x.number)))
              }
            >
              {t("Withdraw")}
            </button>
          )}
          {x.can.take_over && (
            <button type="button" className="btn" disabled={busy} onClick={() => void run(() => api.takeOverException(x.number))}>
              {t("Take over request")}
            </button>
          )}
        </div>
      )}
    </section>
  );
}

/** Plan › Exceptions › one exception: state, open request, approved versions and history. */
export default function ExceptionDetail() {
  const { n } = useParams();
  const load = useLoad(() => api.exception(Number(n) || 0), [n]);
  const [error, setError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<"return" | "close" | "revoke" | null>(null);
  const x = load.data;
  if (!x)
    return (
      <LoadFailed load={load} notFound={t("Exception not found")} back={{ to: "/exceptions", label: t("Exceptions") }} />
    );
  const act: Act = async (fn) => {
    setError(null);
    try {
      load.setData(await fn());
      return true;
    } catch (e) {
      const message = (e as Error).message;
      // somebody else changed it: show the current state with the reason
      await load.reload();
      setError(message);
      return false;
    }
  };
  const send = async (fn: () => Promise<Detail>) => {
    setError(null);
    const out = await fn();
    load.setData(out);
    return out;
  };
  const s = STATUS[x.status];
  const over = ["closed", "revoked", "withdrawn"].includes(x.status);
  const notes: ReactNode[] = [];
  if (x.status === "needs_review")
    notes.push(
      x.kind === "technique"
        ? t("Taken over from an older version. Another admin confirms it, or it ends on {date}.", { date: fmtDate(x.end_date) })
        : t("Taken over from an older version. Complete it with a risk owner and proof, or it ends on {date}.", { date: fmtDate(x.end_date) }),
    );
  if (x.status === "reopened")
    notes.push(
      <>
        <strong>{t("Reopened on {date}:", { date: fmtDate(x.reopened_at) })}</strong> {withDates(x.reopened_note)}{" "}
        {t("The gap counts as open until a new version is approved.")}
      </>,
    );
  if (x.status === "expired") notes.push(t("The exception ended on {date}. The gap counts as open again.", { date: fmtDate(x.end_date) }));
  if (over && x.ended_at)
    notes.push(
      <>
        <strong>
          {s.label} · {x.ended_by} · {fmtDate(x.ended_at)}
        </strong>
        {x.ended_note && `: ${x.ended_note}`}
      </>,
    );
  if (!over && x.gone) notes.push(t("What this exception is about was deleted. It stays here with its history and cannot be renewed."));
  else if (!over && !x.now && x.can.close) notes.push(t("The gap no longer exists. You can close the exception."));
  if (x.total_from && x.total_to)
    notes.push(
      t("Accepted for more than 12 months in total: {from} to {to}, about {n} months.", {
        from: fmtDate(x.total_from),
        to: fmtDate(x.total_to),
        n: monthsBetween(x.total_from, x.total_to),
      }),
    );
  return (
    <>
      <nav className="crumbs" aria-label={t("Breadcrumb")}>
        <Link to="/exceptions">{t("Exceptions")}</Link> / <span>{x.code}</span>
      </nav>
      <header className="page-header">
        <div className="stack-xs">
          <span className="small muted">
            {KIND_LABEL[x.kind]}
            {x.subject_code && <> · <span className="mono">{x.subject_code}</span></>}
          </span>
          <h1>
            {gapTitle(x.kind, x.subject_title)}
            <PageHelp />
          </h1>
          <div className="subtitle">
            <span className={s.cls}>{s.label}</span>{" "}
            {x.accepted && acceptedText(x.kind, x.end_date)}
            {!x.gone && (
              <>
                {" "}· <Link to={gapHref(x)}>{t("Show the gap")}</Link>
              </>
            )}
          </div>
        </div>
        <div className="row-actions">
          {x.can.request && x.now && (
            <Link className="btn btn-primary" to={`/exceptions/${x.number}/request`}>
              {x.status === "needs_review" ? t("Complete") : t("Renew")}
            </Link>
          )}
          {x.can.close && (
            <button type="button" className={"btn" + (!x.now ? " btn-primary" : "")} onClick={() => setDialog("close")}>
              {t("Close as fixed")}
            </button>
          )}
          {x.can.revoke && (
            <button type="button" className="btn btn-danger" onClick={() => setDialog("revoke")}>
              {t("Revoke")}
            </button>
          )}
        </div>
      </header>
      {notes.map((note, i) => (
        <p key={i} className="form-notice">{note}</p>
      ))}
      <ErrorNote error={error} />
      <div className="split">
        <div className="split-main">
          {x.request && <RequestCard key={x.request.revision} x={x} act={act} onReturn={() => setDialog("return")} />}
          {x.versions.map((v) => (
            <section key={v.id} className="card stack" aria-labelledby={`v-${v.id}`}>
              <div className="section-head">
                <h2 id={`v-${v.id}`}>
                  {v.state === "approved" ? t("Version {n}", { n: v.number }) : v.state === "import" ? t("Taken over entry") : t("Withdrawn request")}
                </h2>
                {v.start_date && (
                  <span className="small muted">
                    {t("{from} to {to}", { from: fmtDate(v.start_date), to: fmtDate(v.actual_end) })}
                  </span>
                )}
              </div>
              <Content x={x} v={v} />
            </section>
          ))}
        </div>
        <section className="card stack-sm split-side" aria-labelledby="histh">
          <h2 id="histh">{t("History")}</h2>
          <ul className="history">
            {x.events.map((e, i) => (
              <li key={i}>
                <div className="stack-xs">
                  <strong>{EVENT_LABEL[e.kind] ?? e.kind}</strong>
                  {/* the texts of a request are shown in full on the left */}
                  {e.text && !["requested", "changed", "renewal_requested"].includes(e.kind) && (
                    <span className="ex-event-text">{eventText(e.kind, e.text)}</span>
                  )}
                  <span className="small muted">
                    {e.username} · {fmtTime(e.at)}
                  </span>
                </div>
              </li>
            ))}
          </ul>
        </section>
      </div>
      {dialog === "return" && x.request && (
        <NoteDialog
          title={t("Send back")}
          text={t("The requester sees your note, changes the request and sends it again.")}
          label={t("What is missing?")}
          action={t("Send back")}
          onClose={() => setDialog(null)}
          onSend={(note) => send(() => api.returnException(x.number, x.request!.revision, note))}
        />
      )}
      {dialog === "close" && (
        <NoteDialog
          title={t("Close {code} as fixed", { code: x.code })}
          text={
            x.now
              ? t("The gap still exists today: it counts as open again after closing. An open renewal goes away.")
              : t("The gap no longer exists. The exception stays in the register.")
          }
          label={t("How was it fixed?")}
          action={t("Close exception")}
          onClose={() => setDialog(null)}
          onSend={(note) => send(() => api.endException(x.number, "close", note))}
        />
      )}
      {dialog === "revoke" && (
        <NoteDialog
          title={t("Revoke {code}", { code: x.code })}
          text={t("The approval ends now and the gap counts as open again. This cannot be undone.")}
          label={t("Reason")}
          action={t("Revoke")}
          danger
          onClose={() => setDialog(null)}
          onSend={(note) => send(() => api.endException(x.number, "revoke", note))}
        />
      )}
    </>
  );
}
