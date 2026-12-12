import { useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { api, type BuildInfo } from "../api";
import { GLOSSARY } from "../help";
import { getLang, t } from "../i18n";
import { renderGuide, sectionTexts } from "../lib/guide";

export default function Help() {
  const { hash } = useLocation();
  const navigate = useNavigate();
  const [build, setBuild] = useState<BuildInfo | null>(null);
  const { html, headings } = useMemo(() => renderGuide(build), [build]);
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
          {t("The guide's text is in English for now. Its contents, headings and the short explanations (i) are translated.")}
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
            // folded by default, so the guide is not pushed below 26 cards; open while searching
            <details
              key={q ? "search" : "browse"}
              className="card stack-sm help-gloss-box"
              open={!!q || anchor === "scores-at-a-glance"}
              aria-labelledby="scores-at-a-glance"
            >
              <summary>
                <h2 id="scores-at-a-glance">{t("Scores and ratings at a glance")}</h2>
              </summary>
              <p className="muted small">
                {t("The same short explanations as the (i) next to each figure. Open one for the full section.")}
              </p>
              <div className="help-gloss">
                {terms.map((g) => (
                  <a key={g.term} href={"#" + g.anchor} onClick={onArticleClick}>
                    <b>{g.term}</b>
                    {g.text}
                    {"formula" in g && <code>{g.formula}</code>}
                    <span className="help-gloss-go" aria-hidden="true">
                      {t("Read the section")} →
                    </span>
                  </a>
                ))}
              </div>
            </details>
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
