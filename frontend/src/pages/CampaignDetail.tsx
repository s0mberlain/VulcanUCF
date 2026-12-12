import { useEffect, useMemo, useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";
import { api, type CampaignActivity, type CampaignDetail as Detail, type L2, type TestCaseOut, type TestProposal, type TestProposals } from "../api";
import { useAuth } from "../auth";
import { confirmDialog, ErrorNote, LoadFailed, Modal, useLoad } from "../components/ui";
import { DeleteTestButton, TestDialog, Technique } from "../components/TestParts";
import { Markdown } from "../components/Markdown";
import { KpiStrip } from "../components/campaign/KpiStrip";
import { ResultMatrix } from "../components/campaign/ResultMatrix";
import { TestSidePanel } from "../components/campaign/TestSidePanel";
import { TestsTable } from "../components/campaign/TestsTable";
import { fmtDate, fmtTime } from "../lib/format";
import { CAMPAIGN_LABEL, CAMPAIGN_PILL, eventText } from "../lib/tests";
import { CampaignDialog } from "./Campaigns";
import { hasTags, TagChips, TagFilter } from "../components/Tags";
import { t } from "../i18n";
import { PageHelp } from "../components/HelpTip";

type Filter = "all" | "red" | "blue" | "ready" | "link" | "gaps";
type Tab = "tests" | "matrix" | "team" | "activity";

export default function CampaignDetail() {
  const { id } = useParams();
  const cid = Number(id);
  const { user, can } = useAuth();
  const editor = can("admin", "analyst");
  const admin = can("admin");
  const red = user?.role === "red_team";
  const navigate = useNavigate();
  const { hash } = useLocation();
  const data = useLoad<Detail>(() => api.campaign(cid), [cid]);
  const [tab, setTab] = useState<Tab>("tests");
  const [filter, setFilter] = useState<Filter>("all");
  const [tagFilter, setTagFilter] = useState<string[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [proposing, setProposing] = useState(false);
  const [dialog, setDialog] = useState<{ kind: "def"; test: TestCaseOut | null } | null>(null);
  const c = data.data;

  // a link to one test (#test-5) opens it in the side panel
  useEffect(() => {
    const m = /^#test-(\d+)$/.exec(hash);
    if (c && m) setSelected(Number(m[1]));
  }, [c?.id, hash]);

  const tests = c?.test_cases ?? [];
  const counts = useMemo(
    () => ({
      red: tests.filter((x) => !x.closed && x.status === "open").length,
      blue: tests.filter((x) => !x.closed && x.status === "waiting").length,
      ready: tests.filter((x) => !x.closed && x.status === "done").length,
      link: tests.filter((x) => x.needs_rules || (!red && x.links.length === 0)).length,
      gaps: tests.filter((x) => x.open_gaps > 0).length,
    }),
    [tests, red],
  );
  // issue #114: the tags of this campaign's tests, for the tag filter
  const testTags = useMemo(() => {
    const seen = new Map<string, string>();
    for (const x of tests) for (const tg of x.tags) if (!seen.has(tg.toLowerCase())) seen.set(tg.toLowerCase(), tg);
    return [...seen.values()].sort((a, b) => a.localeCompare(b));
  }, [tests]);
  const byStatus = useMemo(() => {
    if (filter === "red") return tests.filter((x) => !x.closed && x.status === "open");
    if (filter === "blue") return tests.filter((x) => !x.closed && x.status === "waiting");
    if (filter === "ready") return tests.filter((x) => !x.closed && x.status === "done");
    if (filter === "link") return tests.filter((x) => x.needs_rules || x.links.length === 0);
    if (filter === "gaps") return tests.filter((x) => x.open_gaps > 0);
    return tests;
  }, [tests, filter]);
  const shown = useMemo(() => byStatus.filter((x) => hasTags(x.tags, tagFilter)), [byStatus, tagFilter]);

  async function guarded(call: () => Promise<unknown>) {
    setError(null);
    try {
      await call();
      await data.reload();
    } catch (e) {
      setError((e as Error).message);
    }
  }
  const setStatus = (status: "running" | "closed") => guarded(() => api.setCampaignStatus(cid, status));
  async function setCollab(mode: "hidden" | "open") {
    if (!c || mode === c.collaboration) return;
    const msg =
      mode === "open"
        ? t("Make the blue team's results and comments visible to the red team now? This includes everything entered so far.")
        : t("Hide the blue team's results and comments from the red team again until the campaign is closed?");
    if (!(await confirmDialog(msg, { confirmLabel: t("Change") }))) return;
    await guarded(() => api.setCollaboration(cid, mode));
  }
  async function remove() {
    if (!c || !(await confirmDialog(t("Delete the campaign {name} with its tests?", { name: c.name }), { danger: true, confirmLabel: t("Delete") }))) return;
    try {
      await api.deleteCampaign(cid);
      navigate("/verification/campaigns");
    } catch (e) {
      setError((e as Error).message);
    }
  }
  async function followUp() {
    if (!c) return;
    setError(null);
    try {
      const n = await api.followUpCampaign(cid);
      navigate(`/verification/campaigns/${n.id}`);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  if (!c)
    return <LoadFailed load={data} notFound={t("Campaign not found")} back={{ to: "/verification/campaigns", label: t("Back to campaigns") }} />;

  const running = c.status === "running";
  const closed = c.status === "closed";
  const blueVisible = !red || closed || c.collaboration === "open";
  const canAdd = !closed && !(c.status === "planned" && red);
  const tabs: [Tab, string][] = [
    ["tests", t("Tests ({n})", { n: tests.length })],
    ["matrix", t("Result matrix")],
    ["team", t("Team & collaboration")],
    ["activity", t("Activity")],
  ];
  const filters: [Filter, string][] = [
    ["all", t("All {n}", { n: tests.length })],
    ["red", t("Red's turn {n}", { n: counts.red })],
    ["blue", t("Blue's turn {n}", { n: counts.blue })],
    ...(!red ? ([["ready", t("Ready to close {n}", { n: counts.ready })]] as [Filter, string][]) : []),
    ...(!red ? ([["link", t("No rule {n}", { n: counts.link })], ["gaps", t("Gaps {n}", { n: counts.gaps })]] as [Filter, string][]) : []),
  ];

  return (
    <>
      <nav className="crumbs" aria-label={t("Breadcrumb")}>
        <Link to="/verification/campaigns">{t("Campaigns")}</Link> / <span>{c.name}</span>
      </nav>
      <header className="page-header">
        <div>
          <h1>
            {c.name} <span className={`pill ${CAMPAIGN_PILL[c.status]}`}>{CAMPAIGN_LABEL[c.status]}</span>
            <PageHelp />
          </h1>
          <div className="subtitle">
            {fmtDate(c.planned_start)} – {fmtDate(c.planned_end)}
            {c.follow_up_of && (
              <> · {t("follow-up of")} <Link to={`/verification/campaigns/${c.follow_up_of.id}`}>{c.follow_up_of.name}</Link></>
            )}
            {c.description && <span className="pre-line"> · {c.description}</span>}
          </div>
          {c.tags.length > 0 && <TagChips tags={c.tags} className="page-tags" />}
        </div>
        <div className="row-actions">
          {editor && c.status === "planned" && (
            <button type="button" className="btn btn-primary" onClick={() => void setStatus("running")}>{t("Start campaign")}</button>
          )}
          {editor && running && <button type="button" className="btn" onClick={() => void setStatus("closed")}>{t("Close campaign")}</button>}
          {editor && closed && <button type="button" className="btn" onClick={() => void setStatus("running")}>{t("Reopen")}</button>}
          {editor && <button type="button" className="btn" onClick={() => void followUp()}>{t("Copy as follow-up")}</button>}
          {canAdd && (
            <button type="button" className="btn btn-primary" onClick={() => setDialog({ kind: "def", test: null })}>{t("Add test")}</button>
          )}
        </div>
      </header>
      <ErrorNote error={error ?? data.error} />
      {red && !closed && (
        <p className="note-box">
          {c.collaboration === "open"
            ? t("You see the tests and record their execution. The blue team's results and comments are visible to you.")
            : t("You see the tests and record their execution. The blue team's results appear when the campaign is closed.")}
        </p>
      )}
      {red && c.status === "planned" && <p className="note-box">{t("The campaign has not started. Results can be entered once it is running.")}</p>}
      {counts.link > 0 && editor && (
        <p className="note-box">
          {t("{n} tests were created by the red team and still need rules.", { n: tests.filter((x) => x.needs_rules).length })}{" "}
          <button type="button" className="link-btn" onClick={() => { setTab("tests"); setFilter("link"); }}>{t("Show them")}</button>
        </p>
      )}

      <KpiStrip tests={tests} blueVisible={blueVisible} />

      <div className="tabs" role="tablist" aria-label={t("Campaign")}>
        {tabs.map(([k, label]) => (
          <button key={k} type="button" role="tab" aria-selected={tab === k} className={"tab" + (tab === k ? " active" : "")} onClick={() => setTab(k)}>
            {label}
          </button>
        ))}
      </div>

      {tab === "tests" && (
        <section className="stack-sm" aria-label={t("Tests")}>
          <div className="filter-row" role="group" aria-label={t("Show")}>
            {filters.map(([k, label]) => (
              <button key={k} type="button" className={"filter-chip" + (filter === k ? " active" : "")} aria-pressed={filter === k} onClick={() => setFilter(k)}>
                {label}
              </button>
            ))}
            <TagFilter value={tagFilter} onChange={setTagFilter} known={testTags} />
            {editor && !closed && (
              <button type="button" className="btn btn-sm" onClick={() => setProposing(true)}>{t("Add from use cases")}</button>
            )}
          </div>
          {!tests.length && (
            <p className="muted">
              {editor ? t("No tests yet. Add them from use cases, from the library or by hand.") : t("No tests yet. You can add your own tests once the campaign is running.")}
            </p>
          )}
          <div className={selected ? "vc-layout" : ""}>
            {(tests.length > 0 || filter !== "all" || tagFilter.length > 0) && (
              <TestsTable tests={shown} selected={selected} onSelect={setSelected} showRules={!red} />
            )}
            {selected && tests.some((x) => x.id === selected) && (
              <div>
                <TestSidePanel testId={selected} onChanged={() => void data.reload()} />
                <div className="row-actions start">
                  {tests.find((x) => x.id === selected)?.can_edit_definition && (
                    <button type="button" className="btn btn-sm" onClick={() => setDialog({ kind: "def", test: tests.find((x) => x.id === selected) ?? null })}>
                      {t("Edit test")}
                    </button>
                  )}
                  <button type="button" className="btn btn-sm" onClick={() => setSelected(null)}>{t("Close")}</button>
                  <span className="grow" />
                  <DeleteTestButton
                    key={selected}
                    test={tests.find((x) => x.id === selected)!}
                    onDeleted={() => {
                      setSelected(null);
                      void data.reload();
                    }}
                    onError={setError}
                  />
                </div>
              </div>
            )}
          </div>
        </section>
      )}

      {tab === "matrix" && <ResultMatrix tests={tests} showRules={!red} />}

      {tab === "team" && (
        <section className="card stack" aria-label={t("Team & collaboration")}>
          <div>
            <h2 className="vc-eyebrow">{t("Red team")}</h2>
            <p>{c.accounts.length ? c.accounts.map((a) => a.display_name || a.username).join(", ") : <span className="muted">{t("No red team account assigned.")}</span>}</p>
          </div>
          {editor && (
            <div className="collab-row" role="radiogroup" aria-label={t("Collaboration")}>
              <span className="collab-label">{t("Collaboration")}</span>
              <div className="segmented">
                {(["hidden", "open"] as const).map((m) => (
                  <label key={m} className={"segment tap" + (c.collaboration === m ? " is-on" : "")}>
                    <input type="radio" name="collab" checked={c.collaboration === m} disabled={closed} onChange={() => void setCollab(m)} />
                    {m === "hidden" ? t("Hidden") : t("Open")}
                  </label>
                ))}
              </div>
              <span className="small muted">
                {c.collaboration === "hidden"
                  ? t("The red team sees the blue team's results and comments only after the campaign is closed.")
                  : t("The red team sees the blue team's results and comments immediately.")}
              </span>
            </div>
          )}
          {editor && (
            <div className="row-actions start">
              <button type="button" className="btn" onClick={() => setEditing(true)}>{t("Edit")}</button>
              {admin && c.can_delete && <button type="button" className="btn btn-danger" onClick={() => void remove()}>{t("Delete")}</button>}
            </div>
          )}
        </section>
      )}

      {tab === "activity" && <ActivityFeed campaignId={cid} reloadKey={tests.length} />}

      {editing && <CampaignDialog campaign={c} onClose={() => setEditing(false)} onSaved={() => void data.reload()} />}
      {dialog?.kind === "def" && (
        <TestDialog
          test={dialog.test}
          campaignId={cid}
          onClose={() => setDialog(null)}
          onSaved={(saved) => {
            void data.reload();
            // issue #115: a new test opens in the side panel, ready to edit or run
            if (!dialog.test) {
              setTab("tests");
              setFilter("all");
              setSelected(saved.id);
            }
          }}
        />
      )}
      {proposing && <ProposalsDialog campaignId={cid} onClose={() => setProposing(false)} onAdded={() => void data.reload()} />}
    </>
  );
}

/** The latest entries of all tests of the campaign, newest first. */
function ActivityFeed({ campaignId, reloadKey }: { campaignId: number; reloadKey: number }) {
  const feed = useLoad<CampaignActivity[]>(() => api.campaignActivity(campaignId), [campaignId, reloadKey]);
  return (
    <section className="card stack-sm" aria-label={t("Activity")}>
      <ErrorNote error={feed.error} />
      {feed.data && !feed.data.length && <p className="muted">{t("No activity yet.")}</p>}
      <ul className="plain-list">
        {(feed.data ?? []).map((e) => (
          <li key={e.id} className="small">
            <span className="muted">{fmtTime(e.at)}</span> · <strong>{e.author}</strong> · <Link to={`/verification/tests/${e.test_id}`}>{e.test_title}</Link>
            {e.round_number ? ` · ${t("Round {n}", { n: e.round_number })}` : ""} ·{" "}
            {e.kind === "comment" ? (e.removed ? t("removed comment") : t("commented")) : eventText(e)}
            {e.kind === "comment" && !e.removed && <Markdown text={e.text} className="vc-activity-text" />}
          </li>
        ))}
      </ul>
    </section>
  );
}

/** Pick use cases, get one proposed test per ATT&CK technique, take or drop each. */
function ProposalsDialog({ campaignId, onClose, onAdded }: { campaignId: number; onClose: () => void; onAdded: () => void }) {
  const l2s = useLoad<L2[]>(() => api.l2s());
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const [find, setFind] = useState("");
  const [result, setResult] = useState<TestProposals | null>(null);
  const [pick, setPick] = useState<Record<string, boolean>>({});
  const [tpl, setTpl] = useState<Record<string, number | null>>({});
  const [scopes, setScopes] = useState<Record<string, string[]>>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const list = (l2s.data ?? []).filter((x) => !find.trim() || `${x.code} ${x.name}`.toLowerCase().includes(find.trim().toLowerCase()));

  async function propose() {
    setBusy(true);
    setError(null);
    try {
      const r = await api.proposals(campaignId, { l2_codes: [...chosen], l3_codes: [] });
      setResult(r);
      setPick(Object.fromEntries(r.proposals.map((p) => [p.technique, p.existing_tests === 0])));
      setTpl(Object.fromEntries(r.proposals.map((p) => [p.technique, p.templates[0]?.id ?? null])));
      setScopes({});
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const key = (p: TestProposal, code: string) => `${p.technique}:${code}`;
  async function add() {
    if (!result) return;
    setError(null);
    const take = result.proposals.filter((p) => pick[p.technique]);
    for (const p of take)
      for (const r of p.rules)
        if (r.scopes.length > 0 && !(scopes[key(p, r.code)] ?? []).length) {
          setError(t("Choose the scopes the test covers for {code} ({technique}).", { code: r.code, technique: p.technique }));
          return;
        }
    setBusy(true);
    try {
      for (const p of take) {
        const tp = p.templates.find((x) => x.id === tpl[p.technique]);
        await api.addTest(campaignId, {
          title: tp?.title ?? p.technique_name ?? p.technique,
          technique: p.technique,
          description: tp?.description ?? "",
          procedure: tp?.procedure ?? "",
          prerequisites: tp?.prerequisites ?? "",
          expected_detection: tp?.expected_detection ?? "",
          template_id: tp?.id ?? null,
          tags: tp?.tags ?? [],
          links: p.rules.map((r) => ({ l3_code: r.code, scopes: r.scopes.length ? scopes[key(p, r.code)] ?? [] : [] })),
        });
      }
      onAdded();
      onClose();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title={t("Add tests from use cases")} open onClose={onClose} wide>
      <div className="stack">
        <ErrorNote error={error} />
        {!result ? (
          <>
            <p className="muted small" style={{ margin: 0 }}>
              {t("Choose L2 use cases. Vulcan UCF proposes one test per ATT&CK technique of their rules.")}
            </p>
            <input className="input" placeholder={t("Find a use case")} aria-label={t("Find a use case")} value={find} onChange={(e) => setFind(e.target.value)} />
            <div className="pick-list">
              {list.map((x) => (
                <label key={x.code} className="check">
                  <input
                    type="checkbox"
                    checked={chosen.has(x.code)}
                    onChange={(e) =>
                      setChosen((s) => {
                        const n = new Set(s);
                        if (e.target.checked) n.add(x.code);
                        else n.delete(x.code);
                        return n;
                      })
                    }
                  />
                  <span className="mono small">{x.code}</span> {x.name} <span className="muted small">({x.l3_count})</span>
                </label>
              ))}
            </div>
            <div className="row-actions">
              <button type="button" className="btn" onClick={onClose}>{t("Cancel")}</button>
              <button type="button" className="btn btn-primary" disabled={busy || !chosen.size} onClick={() => void propose()}>
                {t("Propose tests ({n} use cases)", { n: chosen.size })}
              </button>
            </div>
          </>
        ) : (
          <>
            {!result.proposals.length && <p className="note-box">{t("None of the rules has a current ATT&CK technique, so nothing can be proposed.")}</p>}
            {result.proposals.map((p) => (
              <div key={p.technique} className="proposal">
                <label className="check">
                  <input type="checkbox" checked={!!pick[p.technique]} onChange={(e) => setPick({ ...pick, [p.technique]: e.target.checked })} />
                  <Technique id={p.technique} name={p.technique_name} />
                  {p.existing_tests > 0 && <span className="pill pill-fair">{t("Already tested here ({n} tests)", { n: p.existing_tests })}</span>}
                </label>
                {pick[p.technique] && (
                  <div className="proposal-body">
                    {p.templates.length > 0 && (
                      <label className="field">
                        {t("Library template")}
                        <select className="input" value={tpl[p.technique] ?? ""} onChange={(e) => setTpl({ ...tpl, [p.technique]: e.target.value ? Number(e.target.value) : null })}>
                          <option value="">{t("None")}</option>
                          {p.templates.map((x) => (
                            <option key={x.id} value={x.id}>{x.title}</option>
                          ))}
                        </select>
                      </label>
                    )}
                    {p.rules.map((r) => (
                      <div key={r.code} className="test-link-scopes" role="group" aria-label={t("Scopes covered for {code}", { code: r.code })}>
                        <span className="mono small">{r.code}</span> <span className="small">{r.name}</span>
                        {r.scopes.length > 0 ? (
                          <>
                            {r.scopes.map((s) => (
                              <label key={s} className="check">
                                <input
                                  type="checkbox"
                                  checked={(scopes[key(p, r.code)] ?? []).includes(s)}
                                  onChange={(e) => {
                                    const cur = scopes[key(p, r.code)] ?? [];
                                    setScopes({ ...scopes, [key(p, r.code)]: e.target.checked ? [...cur, s] : cur.filter((x) => x !== s) });
                                  }}
                                />
                                {s}
                              </label>
                            ))}
                            <button type="button" className="btn btn-sm" onClick={() => setScopes({ ...scopes, [key(p, r.code)]: r.scopes })}>
                              {t("All scopes of the rule")}
                            </button>
                          </>
                        ) : (
                          <span className="small muted">{t("no scopes")}</span>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))}
            {result.no_technique.length > 0 && (
              <div className="note-box">
                {t("No ATT&CK technique: add a test by hand for")} {result.no_technique.map((r) => r.code).join(", ")}
              </div>
            )}
            {result.notes.length > 0 && (
              <ul className="plain-list small muted">
                {result.notes.map((n) => <li key={n}>{n}</li>)}
              </ul>
            )}
            <div className="row-actions">
              <button type="button" className="btn" onClick={() => setResult(null)}>{t("Back")}</button>
              <button type="button" className="btn btn-primary" disabled={busy || !Object.values(pick).some(Boolean)} onClick={() => void add()}>
                {t("Add {n} tests", { n: Object.values(pick).filter(Boolean).length })}
              </button>
            </div>
          </>
        )}
      </div>
    </Modal>
  );
}
