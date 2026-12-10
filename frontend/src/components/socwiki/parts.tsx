import { useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import type { Engine } from "../../lib/socWiki/core";
import { WIKI } from "../../lib/socWiki/data";
import { anchorId, resolveLink, wikiHref, type WikiTarget } from "../../lib/socWiki/links";

// The wiki content is English, like the Microsoft documentation it is built from; only the
// page frame (menu, title, tabs) is translated.

export function Eng({ e }: { e: Engine | string }) {
  const ar = String(e).toLowerCase() === "ar";
  return (
    <abbr className={"sw-eng m-" + (ar ? "ar" : "cd")} title={ar ? "Analytics rule (Microsoft Sentinel)" : "Custom detection (Microsoft Defender XDR)"}>
      {ar ? "AR" : "CD"}
    </abbr>
  );
}

const FLAGS: Record<string, [label: string, title: string, cls: string]> = {
  PREVIEW: ["Preview", "Microsoft feature in preview; it may change", "preview"],
  PLANNED: ["Planned", "On Microsoft's list, with no date", "planned"],
  "DOCS-DISAGREE": ["Docs disagree", "Microsoft pages contradict each other", "diff"],
  COMMUNITY: ["Community source", "From a community source, not Microsoft documentation", "community"],
  OPINION: ["Assessment", "An assessment, not a Microsoft statement", "opinion"],
  VERIFY: ["Unconfirmed", "Not confirmed in Microsoft documentation: verify it in your tenant", "verify"],
  UNTESTED: ["Untested", "Not tested: try it in a lab first", "untested"],
};

export function Flag({ k }: { k: string }) {
  const f = FLAGS[k.toUpperCase()];
  if (!f) return null;
  return (
    <span className={"sw-flag m-" + f[2]} title={f[1]}>
      {f[0]}
    </span>
  );
}

/** Wiki text: `code` in backticks, {AR} / {CD} engine badges and {FLAG} labels. */
export function Rich({ text }: { text: string }) {
  const parts = text.split(/(`[^`]+`|\s*\{[A-Z-]+\})/g);
  return (
    <>
      {parts.map((p, i) => {
        if (!p) return null;
        if (p.length > 1 && p.startsWith("`") && p.endsWith("`")) return <code key={i}>{p.slice(1, -1)}</code>;
        const m = /^\s*\{([A-Z-]+)\}$/.exec(p);
        if (m) {
          if (m[1] === "AR" || m[1] === "CD") return <span key={i}> <Eng e={m[1]} /></span>;
          if (FLAGS[m[1]!]) return <span key={i}> <Flag k={m[1]!} /></span>;
        }
        return p;
      })}
    </>
  );
}

/** A link to a section of the wiki ("#cv-3", "#r4" …) or to a source document. */
export function WikiLink({ to, children }: { to: string | WikiTarget; children: ReactNode }) {
  const target = typeof to === "string" ? resolveLink(to) : to;
  const href = wikiHref(target);
  if (target.url)
    return (
      <a href={href} target="_blank" rel="noreferrer noopener">
        {children}
      </a>
    );
  return <Link to={href}>{children}</Link>;
}

const srcTitle = (id: number) => {
  const s = WIKI.sources[String(id)];
  return s ? `S${id}: ${s.title} (${s.publisher}${s.updated ? `, updated ${s.updated}` : ""})` : `S${id}`;
};

/** Source numbers such as [S2, S4], each opening the Microsoft page in a new tab. */
export function Cite({ ids }: { ids: number[] }) {
  return (
    <span className="sw-cite">
      [
      {ids.map((id, i) => {
        const s = WIKI.sources[String(id)];
        return (
          <span key={id}>
            {i ? ", " : ""}
            {s ? (
              <a href={s.url} target="_blank" rel="noreferrer noopener" title={srcTitle(id)}>
                S{id}
              </a>
            ) : (
              `S${id}`
            )}
          </span>
        );
      })}
      ]
    </span>
  );
}

export function SourceList({ ids }: { ids: number[] }) {
  const list = [...new Set(ids)].sort((a, b) => a - b);
  return (
    <section className="sw-sources">
      <h3>Sources</h3>
      <ol>
        {list.map((id) => {
          const s = WIKI.sources[String(id)];
          if (!s) return null;
          return (
            <li key={id}>
              <span className="sw-sid">S{id}</span>
              <span>
                <a href={s.url} target="_blank" rel="noreferrer noopener">
                  {s.title}
                </a>{" "}
                <span className="muted">
                  {s.publisher}
                  {s.updated ? `, updated ${s.updated}` : ""}
                </span>
              </span>
            </li>
          );
        })}
      </ol>
    </section>
  );
}

export function Callout({ kind, title, children }: { kind: "tip" | "warn" | "diff" | "good"; title: string; children: ReactNode }) {
  return (
    <aside className={"sw-callout m-" + kind}>
      <p className="sw-callout-t">{title}</p>
      {children}
    </aside>
  );
}

/** Copies text; where the clipboard is blocked (plain http), selects it for Ctrl+C instead. */
export function useCopy() {
  const [state, setState] = useState<"" | "ok" | "select">("");
  const copy = async (text: string, fallback?: HTMLElement | null) => {
    try {
      await navigator.clipboard.writeText(text);
      setState("ok");
    } catch {
      if (fallback) {
        const range = document.createRange();
        range.selectNodeContents(fallback);
        const sel = window.getSelection();
        sel?.removeAllRanges();
        sel?.addRange(range);
        if (fallback instanceof HTMLTextAreaElement) fallback.select();
      }
      setState("select");
    }
    window.setTimeout(() => setState(""), 2400);
  };
  const label = (idle: string) => (state === "ok" ? "Copied" : state === "select" ? "Selected: press Ctrl+C" : idle);
  return { copy, label };
}

/** A query from the wiki, exactly as in its source. */
export function Kql({ id }: { id: string }) {
  const q = WIKI.kql[id];
  const pre = useRef<HTMLElement>(null);
  const { copy, label } = useCopy();
  if (!q) return null;
  return (
    <figure className="sw-kql" id={anchorId("q-" + id)}>
      <figcaption>
        <b>
          <Rich text={q.title} />
        </b>
        <span className="sw-kql-meta">
          {q.engines.map((e) => (
            <Eng key={e} e={e} />
          ))}
          <span className="muted">Data: {q.data}</span>
          <code className="code-tag">{id}</code>
          <button type="button" className="btn btn-sm" onClick={() => copy(q.query, pre.current)}>
            {label("Copy")}
          </button>
        </span>
      </figcaption>
      <pre>
        <code ref={pre}>{q.query}</code>
      </pre>
      <p className="sw-kql-foot">Illustrative. Test it in Advanced Hunting before you deploy.</p>
    </figure>
  );
}

/** "Status as of" and the independence note, on every tab. */
export function StatusLine() {
  return (
    <p className="sw-status">
      Status as of {WIKI.asOfLabel}. Preview features change every few weeks: check the sources before you change production
      rules. Built from Microsoft Learn and Microsoft Tech Community pages; not an official Microsoft publication.
    </p>
  );
}

/** A section heading other pages can link to (id "sw-<anchor>"). */
export function H2({ anchor, children }: { anchor?: string; children: ReactNode }) {
  return <h2 id={anchor ? anchorId(anchor) : undefined}>{children}</h2>;
}
