import { t } from "../i18n";

/**
 * The headings of docs/user-guide.md that appear in the guide's contents (levels 2 and 3), so the
 * contents and the section titles read in the app's language while the text is English. The
 * anchors stay the English ones, so links into the guide keep working. A heading added to the
 * guide shows in English until it is added here.
 */
export function guideHeadings(): Map<string, string> {
  return new Map([
    ["Getting started", t("Getting started")],
    ["The menu", t("The menu")],
    ["Home", t("Home")],
    ["My work", t("My work")],
    ["I want to …", t("I want to …")],
    ["Your account and language", t("Your account and language")],
    ["Help and explanations", t("Help and explanations")],
    ["Concepts", t("Concepts")],
    ["Use cases on three levels: L1, L2 and L3", t("Use cases on three levels: L1, L2 and L3")],
    ["Metrics and scores", t("Metrics and scores")],
    ["Lifecycle and definition of done", t("Lifecycle and definition of done")],
    ["Checks and tests", t("Checks and tests")],
    ["Business and compliance drivers", t("Business and compliance drivers")],
    ["Roles", t("Roles")],
    ["Glossary", t("Glossary")],
    ["Plan", t("Plan")],
    ["Threat modelling with business owners", t("Threat modelling with business owners")],
    ["Priorities", t("Priorities")],
    ["ATT&CK coverage", t("ATT&CK coverage")],
    ["Build", t("Build")],
    ["Use cases and rules", t("Use cases and rules")],
    ["Detection requests", t("Detection requests")],
    ["Log sources", t("Log sources")],
    ["Verify", t("Verify")],
    ["Due checks", t("Due checks")],
    ["Campaigns", t("Campaigns")],
    ["Quick tests and the test library", t("Quick tests and the test library")],
    ["Findings", t("Findings")],
    ["Measure", t("Measure")],
    ["Output metrics", t("Output metrics")],
    ["History & trends", t("History & trends")],
    ["Reports & exports", t("Reports & exports")],
    ["Settings", t("Settings")],
    ["What is where", t("What is where")],
    ["Import / Export", t("Import / Export")],
    ["Single sign-on", t("Single sign-on")],
    ["Common questions", t("Common questions")],
  ]);
}
