import DOMPurify from "dompurify";
import { marked, type Tokens } from "marked";
import { useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import { useLocation, useNavigate } from "react-router-dom";
// The user guide ships with the app, so help works offline and matches the running version.
import guide from "@docs/user-guide.md?raw";
import { api, type BuildInfo } from "../api";
import { GLOSSARY, slugify } from "../help";
import { getLang, t } from "../i18n";

const SHOT_URLS = import.meta.glob("@docs/screenshots/*.png", {
  eager: true,
  query: "?url",
  import: "default",
}) as Record<string, string>;
const SHOTS = new Map(Object.entries(SHOT_URLS).map(([k, url]) => [k.split("/").pop()!, url]));

interface Heading {
  id: string;
  text: string;
  depth: number;
}

/** The guide without its own table of contents (the page has one beside it). */
function guideSource(): string {
  return guide.replace(/^## Contents\n[\s\S]*?(?=^---$|^## )/m, "");
}

/**
 * Screenshots come from the bundle; links to other files of the repository (../README.md) go to
 * GitHub at the running version, or become plain text when the repository is not known.
 */
function render(md: string, build: BuildInfo | null): { html: string; headings: Heading[] } {
  const headings: Heading[] = [];
  const seen = new Map<string, number>();
  const renderer = new marked.Renderer();
  renderer.heading = function ({ tokens, depth, text }: Tokens.Heading) {
    let id = slugify(text.replace(/<[^>]+>/g, "").replace(/&amp;/g, "&"));
    const n = seen.get(id);
    seen.set(id, (n ?? -1) + 1);
    if (n !== undefined) id += "-" + (n + 1);
    const inline = this.parser.parseInline(tokens);
    if (depth >= 2 && depth <= 3) headings.push({ id, text: inline.replace(/<[^>]+>/g, "").replace(/&amp;/g, "&"), depth });
    return `<h${depth} id="${id}">${inline}</h${depth}>\n`;
  };
  renderer.image = ({ href, text }: Tokens.Image) => {
    const url = SHOTS.get(href.split("/").pop() ?? "");
    return url ? `<img src="${url}" alt="${escapeAttr(text)}" loading="lazy" decoding="async">` : "";
  };
  const ref = build?.release ?? (build?.commit && build.commit !== "unknown" ? build.commit : "main");
  renderer.link = function ({ href, tokens }: Tokens.Link) {
    const inner = this.parser.parseInline(tokens);
    if (href.startsWith("#")) return `<a href="${escapeAttr(href)}">${inner}</a>`;
    if (/^[a-z]+:/i.test(href)) return `<a href="${escapeAttr(href)}" target="_blank" rel="noopener noreferrer">${inner}</a>`;
    if (!build?.repo_url) return inner;
    const path = new URL(href, "https://x/docs/").pathname.slice(1);
    return `<a href="${escapeAttr(`${build.repo_url}/blob/${ref}/${path}`)}" target="_blank" rel="noopener noreferrer">${inner}</a>`;
  };
  const raw = marked.parse(md, { async: false, gfm: true, breaks: false, renderer }) as string;
  const html = DOMPurify.sanitize(raw, { FORBID_TAGS: ["style", "form", "input", "button", "iframe"], FORBID_ATTR: ["style"] });
  return { html, headings };
}

/** Plain text of each section, for the search. */
function escapeAttr(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
}

function sectionTexts(root: HTMLElement): Map<string, string> {
  const out = new Map<string, string>();
  let id = "";
  for (const el of Array.from(root.children)) {
    if (/^H[23]$/.test(el.tagName)) id = el.id;
    if (id) out.set(id, (out.get(id) ?? "") + " " + (el.textContent ?? "").toLowerCase());
  }
  return out;
}

export default function Help() {
  const { hash } = useLocation();
  const navigate = useNavigate();
  const [build, setBuild] = useState<BuildInfo | null>(null);
  const { html, headings } = useMemo(() => render(guideSource(), build), [build]);
  const article = useRef<HTMLElement>(null);
  const [query, setQuery] = useState("");
  const [texts, setTexts] = useState<Map<string, string>>(new Map());
  const [helpUrl, setHelpUrl] = useState<string | null>(null);
  const anchor = decodeURIComponent(hash.slice(1));

  useEffect(() => {
    api.buildInfo().then(setBuild, () => undefined);
    api.authConfig().then((c) => setHelpUrl(c.help_url ?? null), () => undefined);
  }, []);

  // the internal links stay in this tab (DOMPurify's app-wide hook opens links in a new one)
  useEffect(() => {
    const root = article.current;
    if (!root) return;
    for (const a of Array.from(root.querySelectorAll<HTMLAnchorElement>('a[href^="#"]'))) {
      a.removeAttribute("target");
      a.removeAttribute("rel");
    }
    setTexts(sectionTexts(root));
  }, [html]);

  // open at the section named in the address (/help#metrics-and-scores)
  useEffect(() => {
    if (!anchor) {
      window.scrollTo(0, 0);
      return;
    }
    const el = document.getElementById(anchor);
    if (!el) return;
    el.scrollIntoView({ block: "start" });
    el.classList.remove("help-flash");
    void el.offsetWidth;
    el.classList.add("help-flash");
  }, [anchor, html]);

  const onArticleClick = (e: MouseEvent) => {
    const a = (e.target as HTMLElement).closest("a");
    const href = a?.getAttribute("href");
    if (href?.startsWith("#") && !e.metaKey && !e.ctrlKey) {
      e.preventDefault();
      navigate({ hash: href });
    }
  };

  const q = query.trim().toLowerCase();
  const terms = Object.values(GLOSSARY).filter(
    (g) => !q || `${g.term} ${g.text} ${"formula" in g ? g.formula : ""}`.toLowerCase().includes(q),
  );
  const shown = headings.filter((h) => !q || h.text.toLowerCase().includes(q) || texts.get(h.id)?.includes(q));

  return (
    <div className="stack-lg">
      <header className="page-header">
        <div>
          <h1>{t("Help")}</h1>
          <div className="subtitle">
            {t("User guide for this version. Press ? on any page to open the section about it.")}
          </div>
        </div>
      </header>
      {getLang() !== "en" && (
        <p className="help-note">
          {t("The user guide is only available in English for now. The short explanations (i) in the app are translated.")}
        </p>
      )}
      {helpUrl && (
        <p className="help-note">
          {t("Your organisation also keeps its own documentation:")}{" "}
          <a href={helpUrl} target="_blank" rel="noopener noreferrer">
            {helpUrl}
          </a>
        </p>
      )}
      <div className="help-layout">
        <nav className="help-toc" aria-label={t("Guide contents")}>
          <input
            className="input help-search"
            type="search"
            placeholder={t("Search the guide and terms")}
            aria-label={t("Search the guide and terms")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          {(!q || terms.length > 0) && (
            <a href="#scores-at-a-glance" className={anchor === "scores-at-a-glance" ? "on" : ""} onClick={onArticleClick}>
              {t("Scores and ratings at a glance")}
            </a>
          )}
          {shown.map((h) => (
            <a
              key={h.id}
              href={"#" + h.id}
              className={(h.depth === 3 ? "l3" : "") + (anchor === h.id ? " on" : "")}
              onClick={onArticleClick}
            >
              {h.text}
            </a>
          ))}
          {q && !shown.length && !terms.length && <p className="muted small">{t("Nothing found.")}</p>}
        </nav>
        <div className="stack-lg">
          {terms.length > 0 && (
            <section className="card stack-sm" aria-labelledby="scores-at-a-glance">
              <h2 id="scores-at-a-glance">
                {t("Scores and ratings at a glance")}
              </h2>
              <p className="muted small">
                {t("The same short explanations as the (i) next to each figure. Open one for the full section.")}
              </p>
              <div className="help-gloss">
                {terms.map((g) => (
                  <a key={g.term} href={"#" + g.anchor} onClick={onArticleClick}>
                    <b>{g.term}</b>
                    {g.text}
                    {"formula" in g && <code>{g.formula}</code>}
                  </a>
                ))}
              </div>
            </section>
          )}
          <article
            ref={article}
            className="help-article"
            onClick={onArticleClick}
            dangerouslySetInnerHTML={{ __html: html }}
          />
        </div>
      </div>
    </div>
  );
}
