import { useEffect, useMemo, useRef, useState } from "react";
import { Core, type Assessment, type CheckItem, type ColState, type NeedKey, type Needs, type OutColumns, type Rule, type Verdict } from "../../lib/socWiki/core";
import { WIKI } from "../../lib/socWiki/data";
import { HANDOFF_KEY } from "../../lib/socWiki/handoff";
import { Eng, Rich, WikiLink, useCopy } from "./parts";

const NEEDS_KEY = "magma.socwiki.needs";

const GROUPS: { label: string; items: [NeedKey, string][] }[] = [
  {
    label: "Your setup",
    items: [
      ["existing", "It's an existing analytics rule"],
      ["autoDepends", "Automation rules name this rule"],
      ["isoc", "Stopping Defender table ingestion (ISOC)"],
      ["noWs", "No Sentinel workspace"],
    ],
  },
  {
    label: "The detection must",
    items: [
      ["nrt", "Alert within minutes"],
      ["otherWs", "Use another workspace, or MSSP isolation"],
      ["alertOnly", "Raise alerts without incidents"],
      ["suppress", "Pause after firing"],
      ["tactics", "Map several MITRE tactics"],
    ],
  },
  {
    label: "When it fires",
    items: [
      ["contain", "Contain: isolate, disable user, quarantine"],
      ["emailRule", "Email for this rule"],
      ["logicRule", "Run a Logic App for this rule"],
      ["perAlert", "A playbook run per alert"],
      ["emailAll", "Email for every incident"],
    ],
  },
];

const SAMPLES: [string, string][] = [
  ["arm", "ARM template with two analytics rules"],
  ["ex2", "KQL: LSASS dump (Defender, one table)"],
  ["ex3", "KQL: phishing click, then risky sign-in (both)"],
  ["ex1", "KQL: brute force, then success (Sentinel)"],
  ["r_threshold", "KQL: a threshold written in KQL (Defender)"],
];

const VERDICT: Record<Verdict, string> = { keep: "Keep as analytics rule (blocker)", rewrite: "Needs rewrite", ok: "Convertible" };
const STATE: Record<CheckItem["s"], string> = { ok: "OK", fix: "Fix", block: "Blocker", tip: "Tip", check: "Check" };
const ACTION: Record<ColState, string> = { yes: "Ready", pass: "Check", no: "Missing" };

function loadNeeds(): Needs {
  try {
    return JSON.parse(localStorage.getItem(NEEDS_KEY) || "{}") as Needs;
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

function RuleResult({ rule, x, report, open }: { rule: Rule; x: Assessment; report: string; open: boolean }) {
  const md = useRef<HTMLTextAreaElement>(null);
  const [showMd, setShowMd] = useState(false);
  const { copy, label } = useCopy();
  const e = x.rec.engine;
  const found = Object.values(x.det).filter(Boolean) as string[];
  return (
    <details className="sw-rule" open={open}>
      <summary>
        <span className="sw-rule-name">{rule.name}</span>
        {rule.kind && <span className="muted small">{rule.kind}</span>}
        {x.conv && <span className={"sw-v m-" + x.conv.verdict}>{VERDICT[x.conv.verdict]}</span>}
        <span className="sw-v m-rec">
          <Eng e={e} /> {x.rec.title}
        </span>
      </summary>
      <div className="sw-rule-body">
        {!x.a.tables.some((s) => s.known) && (
          <p className="form-notice">
            No known Defender XDR or Sentinel table was recognised. If this isn't KQL (for example Splunk SPL or an Elastic query), the
            result below doesn't apply.
          </p>
        )}
        <section className={"sw-rec m-" + e}>
          <p className="sw-k">Recommended</p>
          <p className="sw-rec-t">
            <Eng e={e} /> {x.rec.title}
          </p>
          <p className="sw-mode">
            <Rich text={x.rec.mode} />
          </p>
          <ul>
            {x.rec.why.concat(x.rec.notes).map((w, i) => (
              <li key={i}>
                <Rich text={w.text} />
                <Explain link={w.link} />
              </li>
            ))}
          </ul>
          {x.rec.alt && (
            <p className="sw-alt">
              <Eng e={x.rec.alt.engine} /> <b>{x.rec.alt.title}.</b> <Rich text={x.rec.alt.text} />
              <Explain link={x.rec.alt.link} />
            </p>
          )}
        </section>

        <dl className="sw-facts">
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
          <div>
            <dt>Continuous</dt>
            <dd>{x.cont.ok ? "Possible: one table, simple filters" : <>Not possible: it <Rich text={x.cont.no.join(", ")} /></>}</dd>
          </div>
          {found.length > 0 && (
            <div>
              <dt>Found in the rule</dt>
              <dd>
                <Rich text={found.join("; ")} />
              </dd>
            </div>
          )}
        </dl>

        <h4>What a custom detection needs</h4>
        <Items list={x.cd} />

        <h4>Response actions these columns allow</h4>
        {x.actions ? (
          <>
            {x.actions.some((a) => a.state === "pass") && (
              <p className="muted small">
                No <code>project</code> in the query, so a column marked Check is returned only if the table has it.
              </p>
            )}
            <div className="sw-table-wrap">
              <table className="table sw-table">
                <thead>
                  <tr>
                    <th scope="col">Entity</th>
                    <th scope="col">Actions</th>
                    <th scope="col">The query must return</th>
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
          </>
        ) : (
          <p>
            Sentinel-only data: Microsoft documents response actions for rules that use Defender data, so treat this rule as having
            none. Response runs through a playbook instead.
            <Explain link="#response-actions" />
          </p>
        )}

        <h4>Automation plan</h4>
        <div className="sw-auto">
          {x.auto.map((r, i) => (
            <article key={i} className="sw-route">
              <h5>
                {r.need}
                {r.recipe && (
                  <>
                    {" "}
                    <WikiLink to={"#" + r.recipe.toLowerCase()}>{r.recipe}</WikiLink>
                  </>
                )}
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

        <h4>If it runs as an analytics rule</h4>
        <Items list={x.ar} />

        <h4>Before you switch it on</h4>
        <ol className="sw-live">
          {x.live.map(([text, link], i) => (
            <li key={i}>
              <Rich text={text} />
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
              void copy(report, md.current);
            }}
          >
            {label("Copy report (Markdown)")}
          </button>
          {showMd && <textarea ref={md} className="input sw-md" readOnly rows={8} value={report} aria-label="Report as Markdown" />}
        </div>
      </div>
    </details>
  );
}

export default function Checker() {
  const [text, setText] = useState("");
  const [checked, setChecked] = useState<string | null>(null);
  const [from, setFrom] = useState<string | null>(null);
  const [sample, setSample] = useState("arm");
  const [needs, setNeeds] = useState<Needs>(loadNeeds);
  const input = useRef<HTMLTextAreaElement>(null);
  const { copy, label } = useCopy();
  const allRef = useRef<HTMLTextAreaElement>(null);

  // A rule page handed over its configuration ("Check in rule checker").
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

  const toggle = (k: NeedKey) =>
    setNeeds((n) => {
      const next = { ...n, [k]: !n[k] };
      try {
        localStorage.setItem(NEEDS_KEY, JSON.stringify(next));
      } catch {
        /* storage blocked: keep for this visit */
      }
      return next;
    });

  const result = useMemo(() => {
    if (checked === null) return null;
    const p = Core.parseRules(checked);
    if (!p.rules) return { error: p.error };
    const parsed = p.rules;
    const rules = parsed.map((rule) => {
      if (rule.replaced)
        return {
          rule,
          x: null,
          report:
            "## " + rule.name + "\n\nNothing to convert: after onboarding, Defender’s own incident creation and correlation replace Microsoft security rules and Fusion.",
        };
      const x = Core.assess(rule, needs);
      return { rule, x, report: Core.report(rule, x) };
    });
    const v: Record<Verdict, number> = { keep: 0, rewrite: 0, ok: 0 };
    parsed.forEach((r) => {
      if (!r.replaced && !r.queryOnly) v[Core.checkRule(r).verdict]++;
    });
    return { rules, verdicts: v };
  }, [checked, needs]);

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

  return (
    <div className="stack-lg">
      <p className="sw-lead">
        Paste a KQL query, one exported analytics rule (JSON) or an ARM template with many rules. You get the engine to use and how it
        runs, what a custom detection still needs, the response actions the columns allow, an automation plan and the steps before go-live.
      </p>
      <p className="sw-note">
        It reads the query; it doesn't run it. The checks are heuristics: everything runs in your browser and nothing is uploaded.
        Always test the rule in Advanced Hunting.
      </p>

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
            What does the rule need? <span className="muted">Optional. Anything a pasted rule already shows is added for you.</span>
          </legend>
          {GROUPS.map((g) => (
            <div key={g.label} className="sw-grp">
              <p className="sw-gl">{g.label}</p>
              <div className="sw-chips">
                {g.items.map(([k, lbl]) => (
                  <button
                    key={k}
                    type="button"
                    className={"filter-chip" + (needs[k] ? " active" : "")}
                    aria-pressed={!!needs[k]}
                    onClick={() => toggle(k)}
                  >
                    {lbl}
                  </button>
                ))}
              </div>
            </div>
          ))}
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
          <p className="muted small">
            {from ? `Loaded from the configuration of ${from}. ` : ""}
            {result.rules.length} rule{result.rules.length > 1 ? "s" : ""} checked in your browser. Nothing was uploaded.
          </p>
          {result.rules.length > 1 && (
            <div className="sw-sum">
              <span>{result.rules.length} rules:</span>
              <span className="sw-v m-ok">{result.verdicts.ok} convertible</span>
              <span className="sw-v m-rewrite">{result.verdicts.rewrite} need a rewrite</span>
              <span className="sw-v m-keep">{result.verdicts.keep} keep as analytics rule</span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void copy(result.rules.map((r) => r.report).join("\n\n---\n\n"), allRef.current)}
              >
                {label("Copy all reports")}
              </button>
              <textarea ref={allRef} className="sr-only" readOnly tabIndex={-1} aria-hidden="true" value={result.rules.map((r) => r.report).join("\n\n---\n\n")} />
            </div>
          )}
          {result.rules.map(({ rule, x, report }, i) =>
            x ? (
              <RuleResult key={i + rule.name} rule={rule} x={x} report={report} open={i === 0} />
            ) : (
              <details key={i + rule.name} className="sw-rule" open={i === 0}>
                <summary>
                  <span className="sw-rule-name">{rule.name}</span>
                  <span className="muted small">{rule.kind}</span>
                  <span className="sw-v m-ok">Nothing to convert</span>
                </summary>
                <div className="sw-rule-body">
                  <p>
                    After onboarding, Defender’s own incident creation and correlation replace Microsoft security rules (incident
                    creation rules) and Fusion.
                  </p>
                </div>
              </details>
            ),
          )}
        </div>
      )}
    </div>
  );
}
