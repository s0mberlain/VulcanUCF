import { useEffect } from "react";
import { useLocation, useSearchParams } from "react-router-dom";
import AutomationTab from "../components/socwiki/AutomationTab";
import Checker from "../components/socwiki/Checker";
import KqlTab from "../components/socwiki/KqlTab";
import MigrateTab from "../components/socwiki/MigrateTab";
import { StatusLine } from "../components/socwiki/parts";
import type { WikiTab } from "../lib/socWiki/data";
import { getLang, t } from "../i18n";

const TABS: [WikiTab, string][] = [
  ["checker", t("Rule checker")],
  ["migrate", t("Migration")],
  ["automation", t("Automation")],
  ["kql", t("KQL")],
];

const isTab = (v: string | null): v is WikiTab => TABS.some(([k]) => k === v);

/**
 * Knowledge › SDC (?tab=), the SOC knowledge base: shows what a KQL query or exported analytics rule
 * needs to become a Defender XDR custom detection, plus migration, automation and KQL notes.
 * Runs in the browser: nothing is sent to the server.
 */
export default function SocWiki() {
  const [params, setParams] = useSearchParams();
  const { hash } = useLocation();
  const asked = params.get("tab");
  const tab: WikiTab = isTab(asked) ? asked : "checker";

  const setTab = (next: WikiTab) => setParams(next === "checker" ? {} : { tab: next }, { replace: true });

  // Links from the checker and between tabs carry #sw-<anchor>: scroll there once the tab is shown.
  useEffect(() => {
    if (!hash) {
      window.scrollTo({ top: 0 });
      return;
    }
    const el = document.getElementById(decodeURIComponent(hash.slice(1)));
    if (!el) return;
    el.scrollIntoView({ block: "start" });
    el.classList.add("sw-hit");
    const timer = window.setTimeout(() => el.classList.remove("sw-hit"), 1800);
    return () => window.clearTimeout(timer);
  }, [hash, tab]);

  return (
    <>
      <header className="page-header">
        <div>
          <h1>{t("SDC")}</h1>
          <div className="subtitle">{t("SOC knowledge base: convert analytics rules to Defender XDR custom detections, and run them.")}</div>
        </div>
      </header>
      <div role="tablist" aria-label={t("Sections")} className="tabs">
        {TABS.map(([k, label]) => (
          <button
            key={k}
            type="button"
            role="tab"
            aria-selected={tab === k}
            className={"tab" + (tab === k ? " active" : "")}
            onClick={() => setTab(k)}
          >
            {label}
          </button>
        ))}
      </div>
      {getLang() !== "en" && (
        <p className="sw-lang muted small">{t("SDC content is in English, like the Microsoft documentation and KQL it is based on.")}</p>
      )}
      {/* The checker stays mounted, so a pasted query and its result survive a look at another tab. */}
      <div hidden={tab !== "checker"}>
        <Checker />
      </div>
      {tab === "migrate" && <MigrateTab />}
      {tab === "automation" && <AutomationTab />}
      {tab === "kql" && <KqlTab />}
      <StatusLine />
    </>
  );
}
