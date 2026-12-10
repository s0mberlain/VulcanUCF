import { useEffect } from "react";
import { useLocation, useSearchParams } from "react-router-dom";
import AutomationTab from "../components/socwiki/AutomationTab";
import Checker from "../components/socwiki/Checker";
import EnginesTab from "../components/socwiki/EnginesTab";
import KqlTab from "../components/socwiki/KqlTab";
import { StatusLine } from "../components/socwiki/parts";
import SchedulingTab from "../components/socwiki/SchedulingTab";
import type { WikiTab } from "../lib/socWiki/data";
import { getLang, t } from "../i18n";

const TABS: [WikiTab, string][] = [
  ["checker", t("KQL rule checker")],
  ["engines", t("Custom vs analytics")],
  ["automation", t("When to automate")],
  ["scheduling", t("Scheduling & NRT")],
  ["kql", t("KQL tips")],
];

const isTab = (v: string | null): v is WikiTab => TABS.some(([k]) => k === v);

/**
 * Knowledge › SOC wiki & rule checker (?tab=): checks KQL and exported analytics rules for Defender XDR
 * custom detections, and explains which engine, run mode and automation to use. Runs in the browser:
 * nothing is sent to the server.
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
          <h1>{t("SOC wiki & rule checker")}</h1>
          <div className="subtitle">
            {t("Check KQL and analytics rules before they become Defender XDR custom detections, and look up which engine, schedule and automation to use.")}
          </div>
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
        <p className="sw-lang muted small">{t("The wiki and the checker are in English, like the Microsoft documentation and KQL they are based on.")}</p>
      )}
      {/* The checker stays mounted, so a pasted query and its result survive a look at another tab. */}
      <div hidden={tab !== "checker"}>
        <Checker />
      </div>
      {tab === "engines" && <EnginesTab />}
      {tab === "automation" && <AutomationTab />}
      {tab === "scheduling" && <SchedulingTab />}
      {tab === "kql" && <KqlTab />}
      <StatusLine />
    </>
  );
}
