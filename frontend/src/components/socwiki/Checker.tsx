import { useEffect, useMemo, useRef, useState } from "react";
import { Core, type CheckItem, type ColState, type OutColumns, type Rule } from "../../lib/socWiki/core";
import { convert, report, STATUS_LABEL, type Conversion, type FireKey, type Fires, type Status } from "../../lib/socWiki/convert";
import { WIKI } from "../../lib/socWiki/data";
import { HANDOFF_KEY } from "../../lib/socWiki/handoff";
import { Rich, WikiLink, useCopy } from "./parts";

const FIRES_KEY = "vulcan.sdc.fires";

const FIRES: [FireKey, string][] = [
  ["contain", "Contain: isolate, disable user, quarantine"],
  ["emailRule", "Email for this rule"],
  ["logicRule", "Logic App for this rule"],
  ["perAlert", "Playbook per alert"],
  ["emailAll", "Email for every incident"],
];

const SAMPLES: [string, string][] = [
  ["arm", "ARM template with two analytics rules"],
  ["ex2", "KQL: LSASS dump (Defender, one table)"],
  ["ex3", "KQL: phishing click, then risky sign-in (both)"],
  ["ex1", "KQL: brute force, then success (Sentinel)"],
  ["r_threshold", "KQL: a threshold written in KQL (Defender)"],
];

/** Status colours reuse the verdict pills: ok, rewrite, keep. */
const PILL: Record<Status, string> = { ready: "m-ok", changes: "m-rewrite", blocked: "m-keep" };
const STATE: Record<CheckItem["s"], string> = { ok: "OK", fix: "Fix", block: "Blocked", tip: "Tip", check: "Check" };
const ACTION: Record<ColState, string> = { yes: "Ready", pass: "Check", no: "Missing" };

function loadFires(): Fires {
  try {
    return JSON.parse(localStorage.getItem(FIRES_KEY) || "{}") as Fires;
  } catch {
    return {};
  }
}

/**
 * Text from a rule's JSON configuration: an exported rule or ARM template as it is; otherwise the
 * first "query" string anywhere in it (the configuration template keeps it under detection.query).
 */
export function checkableText(config: string): string {
  const text = config.trim();
  if (!text) return "";
  let obj: unknown;
  try {
    obj = JSON.parse(text);
  } catch {
    return text;
  }
  if (Core.parseRules(text).rules) return text;
  const find = (o: unknown): string | null => {
    if (!o || typeof o !== "object") return null;
    for (const [k, v] of Object.entries(o as Record<string, unknown>)) {
      if (k === "query" && typeof v === "string" && v.trim()) return v;
      const hit = find(v);
      if (hit) return hit;
    }
    return null;
  };
  return find(obj) ?? text;
}

function Explain({ link }: { link?: string }) {
  if (!link) return null;
  return (
    <>
      {" "}
      <WikiLink to={link}>Explain</WikiLink>
    </>
  );
}

function Items({ list }: { list: CheckItem[] }) {
  return (
    <ul className="sw-cl">
      {list.map((c, i) => (
        <li key={i}>
          <span className={"sw-s m-" + c.s}>{STATE[c.s]}</span>
          <div>
            <Rich text={c.text} />
            <Explain link={c.link} />
          </div>
        </li>
      ))}
    </ul>
  );
}

function Columns({ out }: { out: OutColumns }) {
  const cols = [...out.cols, ...out.extra];
  const codes = cols.map((c, i) => (
    <span key={c}>
      {i ? " " : ""}
      <code>{c}</code>
    </span>
  ));
  if (out.known) return <>{cols.length ? codes : "Nothing recognised"}</>;
  return (
    <>
      Every column of the table (no <code>project</code>){cols.length ? <>, plus {codes}</> : null}
    </>
  );
}

function RuleResult({ rule, x, md: text, open }: { rule: Rule; x: Conversion; md: string; open: boolean }) {
  const md = useRef<HTMLTextAreaElement>(null);
  const [showMd, setShowMd] = useState(false);
  const { copy, label } = useCopy();
  return (
    <details className="sw-rule" open={open}>
      <summary>
        <span className="sw-rule-name">{rule.name}</span>
        {rule.kind && <span className="muted small">{rule.kind}</span>}
        <span className={"sw-v " + PILL[x.status]}>{STATUS_LABEL[x.status]}</span>
      </summary>
      <div className="sw-rule-body">
        {!x.a.tables.some((s) => s.known) && (
          <p className="form-notice">No known Defender XDR or Sentinel table found. If this isn't KQL, the result doesn't apply.</p>
        )}

        <dl className="sw-facts">
          <div>
            <dt>Runs</dt>
            <dd>
              <b>{x.mode}</b>
            </dd>
          </div>
          <div>
            <dt>Data</dt>
            <dd>
              {x.a.sources.length
                ? x.a.sources.map((s) => (
                    <span key={s.name} className={"sw-tag m-" + s.kind}>
                      {s.name} <small>{s.product}</small>
                    </span>
                  ))
                : "No table recognised"}
            </dd>
          </div>
          <div>
            <dt>Returns</dt>
            <dd>
              <Columns out={x.a.out} />
            </dd>
          </div>
        </dl>
        {x.modeNotes.length > 0 && <Items list={x.modeNotes} />}

        <h4>Changes for the custom detection</h4>
        <Items list={x.changes} />

        <h4>Response actions these columns allow</h4>
        {x.actions ? (
          <div className="sw-table-wrap">
            <table className="table sw-table">
              <thead>
                <tr>
                  <th scope="col">Entity</th>
                  <th scope="col">Actions</th>
                  <th scope="col">Needs</th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                {x.actions.map((a, i) => (
                  <tr key={i}>
                    <td>{a.entity}</td>
                    <td>
                      {a.acts}
                      {a.note && <div className="muted small">{a.note}</div>}
                    </td>
                    <td>
                      <Rich text={a.needs} />
                    </td>
                    <td>
                      <span className={"sw-a m-" + a.state}>{ACTION[a.state]}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p>
            None: response actions are documented for Defender data only. Use a playbook.
            <Explain link="#actions" />
          </p>
        )}

        <h4>Automation</h4>
        <div className="sw-auto">
          {x.auto.map((r, i) => (
            <article key={i} className="sw-route">
              <h5>
                {r.need}
                <Explain link={r.recipe ? "#" + r.recipe : undefined} />
              </h5>
              <p>
                <Rich text={r.route} />
              </p>
              {r.steps.length > 0 && (
                <ol>
                  {r.steps.map((s, k) => (
                    <li key={k}>
                      <Rich text={s} />
                    </li>
                  ))}
                </ol>
              )}
              {r.caveats.length > 0 && (
                <ul className="sw-cav">
                  {r.caveats.map((s, k) => (
                    <li key={k}>
                      <Rich text={s} />
                    </li>
                  ))}
                </ul>
              )}
            </article>
          ))}
        </div>

        <h4>Before go-live</h4>
        <ol className="sw-live">
          {x.live.map(([s, link], i) => (
            <li key={i}>
              <Rich text={s} />
              <Explain link={link} />
            </li>
          ))}
        </ol>

        <div className="sw-rule-foot">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              setShowMd(true);
              void copy(text, md.current);
            }}
          >
            {label("Copy report (Markdown)")}
          </button>
          {showMd && <textarea ref={md} className="input sw-md" readOnly rows={8} value={text} aria-label="Report as Markdown" />}
        </div>
      </div>
    </details>
  );
}

const NOTHING = "Nothing to convert: Defender’s own incident creation and correlation replace Microsoft security rules and Fusion.";

export default function Checker() {
  const [text, setText] = useState("");
  const [checked, setChecked] = useState<string | null>(null);
  const [from, setFrom] = useState<string | null>(null);
  const [sample, setSample] = useState("arm");
  const [fires, setFires] = useState<Fires>(loadFires);
  const input = useRef<HTMLTextAreaElement>(null);
  const { copy, label } = useCopy();
  const allRef = useRef<HTMLTextAreaElement>(null);

  // A rule page handed over its configuration ("Check in SDC").
  useEffect(() => {
    try {
      const raw = sessionStorage.getItem(HANDOFF_KEY);
      if (!raw) return;
      sessionStorage.removeItem(HANDOFF_KEY);
      const h = JSON.parse(raw) as { text?: string; from?: string };
      if (h.text) {
        const t = checkableText(h.text);
        setText(t);
        setChecked(t);
        setFrom(h.from ?? null);
      }
    } catch {
      /* storage blocked or bad data: start empty */
    }
  }, []);

  const toggle = (k: FireKey) =>
    setFires((f) => {
      const next = { ...f, [k]: !f[k] };
      try {
        localStorage.setItem(FIRES_KEY, JSON.stringify(next));
      } catch {
        /* storage blocked: keep for this visit */
      }
      return next;
    });

  const result = useMemo(() => {
    if (checked === null) return null;
    const p = Core.parseRules(checked);
    if (!p.rules) return { error: p.error };
    const rules = p.rules.map((rule) => {
      if (rule.replaced) return { rule, x: null, md: "## " + rule.name + "\n\n" + NOTHING };
      const x = convert(rule, fires);
      return { rule, x, md: report(rule, x) };
    });
    const count: Record<Status, number> = { ready: 0, changes: 0, blocked: 0 };
    rules.forEach((r) => r.x && count[r.x.status]++);
    return { rules, count };
  }, [checked, fires]);

  const run = () => {
    setFrom(null);
    setChecked(text);
  };
  const loadSample = () => {
    const t = sample === "arm" ? Core.sample() : WIKI.kql[sample]?.query ?? Core.sample();
    setText(t);
    setFrom(null);
    setChecked(t);
  };
  const all = result && "rules" in result && result.rules ? result.rules.map((r) => r.md).join("\n\n---\n\n") : "";

  return (
    <div className="stack-lg">
      <p className="sw-lead">
        Paste a KQL query, an exported analytics rule (JSON) or an ARM template. For each rule you get what to change to make it a Defender
        XDR custom detection, how it will run, its response actions and the automation to rebuild.
      </p>
      <p className="sw-note">Heuristic: it reads the query, it doesn't run it. Nothing leaves your browser. Test every rule in Advanced Hunting.</p>

      <div className="card stack">
        <label className="field" htmlFor="sw-in">
          KQL query, rule JSON or ARM template
          <textarea
            id="sw-in"
            ref={input}
            className="input sw-input"
            rows={12}
            spellCheck={false}
            value={text}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) run();
            }}
            placeholder={'DeviceProcessEvents\n| where FileName =~ "rundll32.exe"\n…'}
          />
        </label>

        <fieldset className="sw-needs">
          <legend>
            When it fires <span className="muted">Optional: adds the automation to build.</span>
          </legend>
          <div className="sw-chips">
            {FIRES.map(([k, lbl]) => (
              <button key={k} type="button" className={"filter-chip" + (fires[k] ? " active" : "")} aria-pressed={!!fires[k]} onClick={() => toggle(k)}>
                {lbl}
              </button>
            ))}
          </div>
        </fieldset>

        <div className="sw-actions">
          <button type="button" className="btn btn-primary" onClick={run}>
            Check
          </button>
          <span className="sw-sample">
            <label className="sr-only" htmlFor="sw-sample">
              Sample to load
            </label>
            <select id="sw-sample" className="input input-sm" value={sample} onChange={(e) => setSample(e.target.value)}>
              {SAMPLES.map(([k, l]) => (
                <option key={k} value={k}>
                  {l}
                </option>
              ))}
            </select>
            <button type="button" className="btn btn-sm" onClick={loadSample}>
              Load sample
            </button>
          </span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              setText("");
              setChecked(null);
              setFrom(null);
              input.current?.focus();
            }}
          >
            Clear
          </button>
          <span className="muted small">Ctrl+Enter checks</span>
        </div>
      </div>

      {result && "error" in result && result.error && (
        <p className="form-error" role="alert">
          {result.error}
        </p>
      )}
      {result && "rules" in result && result.rules && (
        <div className="stack" aria-live="polite">
          {from && <p className="muted small">Loaded from the configuration of {from}.</p>}
          {result.rules.length > 1 && (
            <div className="sw-sum">
              <span>{result.rules.length} rules:</span>
              <span className="sw-v m-ok">{result.count.ready} ready</span>
              <span className="sw-v m-rewrite">{result.count.changes} need changes</span>
              <span className="sw-v m-keep">{result.count.blocked} blocked</span>
              <button type="button" className="btn btn-sm" onClick={() => void copy(all, allRef.current)}>
                {label("Copy all reports")}
              </button>
              <textarea ref={allRef} className="sr-only" readOnly tabIndex={-1} aria-hidden="true" value={all} />
            </div>
          )}
          {result.rules.map(({ rule, x, md }, i) =>
            x ? (
              <RuleResult key={i + rule.name} rule={rule} x={x} md={md} open={i === 0} />
            ) : (
              <details key={i + rule.name} className="sw-rule" open={i === 0}>
                <summary>
                  <span className="sw-rule-name">{rule.name}</span>
                  <span className="muted small">{rule.kind}</span>
                  <span className="sw-v m-ok">Nothing to convert</span>
                </summary>
                <div className="sw-rule-body">
                  <p>{NOTHING}</p>
                </div>
              </details>
            ),
          )}
        </div>
      )}
    </div>
  );
}
