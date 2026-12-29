import { t } from "./i18n";

/**
 * In-app help (#126): one short explanation per score, rating or term, shown by the ⓘ next to it
 * (HelpTip) and listed on the Help page. `anchor` is the section of docs/user-guide.md that
 * explains it in full, as a GitHub-style heading id. Keep the texts in line with the guide.
 */
export interface HelpTerm {
  term: string;
  text: string;
  /** optional formula, shown in a code line */
  formula?: string;
  anchor: string;
}

export const GLOSSARY = {
  effectiveness: {
    term: t("Effectiveness"),
    text: t("How well the rule detects the threat if it runs everywhere. 0–100 %, set by the use case team."),
    anchor: "metrics-and-scores",
  },
  implementation: {
    term: t("Implementation"),
    text: t("How far the rule is built, tuned and running. 0–100 %."),
    anchor: "metrics-and-scores",
  },
  coverage: {
    term: t("Coverage (rule)"),
    text: t("Share of the systems in scope that send the logs the rule needs. 0–100 %."),
    anchor: "metrics-and-scores",
  },
  weight: {
    term: t("Weight"),
    text: t(
      "How much detection the rule really delivers today. Only Operational and Maintenance rules with all three metrics get one. A use case's weight is the average of its scored rules.",
    ),
    formula: t("effectiveness × implementation × coverage"),
    anchor: "metrics-and-scores",
  },
  potential: {
    term: t("Potential"),
    text: t(
      "How much the rule could still gain by building it out and widening its log coverage. Lower is better: 0 means it already delivers all it can.",
    ),
    formula: t("effectiveness − weight"),
    anchor: "metrics-and-scores",
  },
  soc_score: {
    term: t("SOC detection score"),
    text: t(
      "Average weight per L1, averaged over the applicable L1 use cases. Every L2 counts equally in its L1. L2 use cases without scored rules are left out and shown as gaps.",
    ),
    anchor: "metrics-and-scores",
  },
  catalogue_coverage: {
    term: t("Catalogue coverage"),
    text: t(
      "The same average as the SOC detection score, but an L2 without scored rules counts as 0. One perfect rule in one of ten L2 use cases gives a 100 % SOC score but 10 % catalogue coverage.",
    ),
    anchor: "metrics-and-scores",
  },
  framework_completeness: {
    term: t("Framework completeness"),
    text: t("Share of L2 use cases that have at least one scored rule."),
    anchor: "metrics-and-scores",
  },
  verification_health: {
    term: t("Verification health"),
    text: t("Share of operational rules whose check is up to date, that is checked within their interval."),
    anchor: "checks-and-tests",
  },
  assessment_coverage: {
    term: t("Assessment coverage"),
    text: t("Share of active rules that have all three metrics set. Rules without them can't be scored."),
    anchor: "metrics-and-scores",
  },
  growth_potential: {
    term: t("Growth potential"),
    text: t("How much detection the scored rules could still gain. Lower is better."),
    formula: t("average of effectiveness − weight"),
    anchor: "metrics-and-scores",
  },
  rating: {
    term: t("Good, Fair, Poor"),
    text: t(
      "Good from 70 %, Fair from 40 %, Poor below. For figures where lower is better, such as growth potential, the scale is mirrored: Good up to 30 %, Fair up to 60 %.",
    ),
    anchor: "metrics-and-scores",
  },
  gap: {
    term: t("Detection gap"),
    text: t(
      "An L2 use case without any scored rule. It counts as 0 in catalogue coverage and is left out of the SOC detection score.",
    ),
    anchor: "metrics-and-scores",
  },
  lifecycle: {
    term: t("Lifecycle status"),
    text: t(
      "Onboarding, Operational, Maintenance, Offloading or Retired. Only Operational and Maintenance rules count towards the scores.",
    ),
    anchor: "lifecycle-and-definition-of-done",
  },
  risk_level: {
    term: t("Risk level"),
    text: t(
      "1 (low) to 5 (critical). Set on the L2 use case; a rule inherits it unless you set its own. A completed interview can raise it. It sets the default target implementation.",
    ),
    anchor: "priorities",
  },
  target: {
    term: t("Target implementation"),
    text: t(
      "The implementation the rule should reach. Without a value the risk level sets it, by default 40, 50, 60, 75 and 90 % for risk 1 to 5.",
    ),
    anchor: "priorities",
  },
  priority: {
    term: t("Priority"),
    text: t(
      "What to improve next. The driver boost adds 10 % per driver linked to the L2, at most 50 %. A rule without an implementation score counts its whole target as gap. 0 means the target is reached.",
    ),
    formula: t("(target − implementation) × risk level ÷ 5 × driver boost"),
    anchor: "priorities",
  },
  below_target: {
    term: t("Below target"),
    text: t("Active rules whose implementation is below their target implementation."),
    anchor: "priorities",
  },
  avg_gap: {
    term: t("Average gap"),
    text: t("Average of target − implementation over the rules below target."),
    anchor: "priorities",
  },
  no_risk: {
    term: t("No risk level"),
    text: t("Rules with no risk level on themselves or their L2. They get no target and no priority."),
    anchor: "priorities",
  },
  driver_gaps: {
    term: t("Driver gaps"),
    text: t("Business or compliance drivers without a linked use case, or with coverage below the low threshold."),
    anchor: "business-and-compliance-drivers",
  },
  driver_coverage: {
    term: t("Driver coverage"),
    text: t(
      "Average weight of the L2 use cases linked to the driver; L2 use cases without scored rules count as 0. Below the low threshold the driver is marked low.",
    ),
    anchor: "business-and-compliance-drivers",
  },
  system_coverage: {
    term: t("System coverage"),
    text: t(
      "Average weight of the L2 use cases and L3 rules linked to the system; use cases without scored rules count as 0.",
    ),
    anchor: "threat-modelling-with-business-owners",
  },
  risk_score: {
    term: t("Risk score"),
    text: t(
      "Likelihood runs from 1 rare to 5 almost certain, impact from 1 minor to 5 severe. The darker the colour, the higher the risk.",
    ),
    formula: t("likelihood × impact = 1 … 25"),
    anchor: "run-the-interview",
  },
  threshold: {
    term: t("Proposal threshold"),
    text: t(
      "From this risk score on, the interview proposes the L2 use cases mapped to the threat's STRIDE category. Admins set it under Settings → STRIDE mapping.",
    ),
    anchor: "run-the-interview",
  },
  attack_weight: {
    term: t("ATT&CK coverage"),
    text: t(
      "A technique is covered by the best weight of the rules linked to it. A rule that is not scored yet still marks the technique, but without a weight.",
    ),
    anchor: "matrix",
  },
  alerts: {
    term: t("Alerts"),
    text: t("How often the rule fired in the SIEM, per month, entered by hand, imported or read from the SIEM."),
    anchor: "output-metrics",
  },
  incidents: {
    term: t("Incidents"),
    text: t("Alerts that turned out to be a real security incident."),
    anchor: "output-metrics",
  },
  fp_rate: {
    term: t("False positive rate"),
    text: t("Share of alerts that were not a threat. Lower is better; tune the rules with the most false positives first."),
    formula: t("false positives ÷ alerts"),
    anchor: "output-metrics",
  },
  false_negatives: {
    term: t("False negatives"),
    text: t("Attacks the rules missed and that were found later, for example in a pentest or an incident review."),
    anchor: "output-metrics",
  },
} satisfies Record<string, HelpTerm>;

export type HelpKey = keyof typeof GLOSSARY;

/**
 * The guide section that explains a screen, for the "?" next to its title and the ? key.
 * The longest matching path prefix wins.
 */
const PAGE_SECTIONS: [string, string][] = [
  ["/", "home"],
  ["/my-work", "my-work"],
  ["/tasks", "track-work-with-tasks"],
  ["/systems", "threat-modelling-with-business-owners"],
  ["/interviews", "run-the-interview"],
  ["/priorities", "priorities"],
  ["/exceptions", "exceptions"],
  ["/attack", "attck-coverage"],
  ["/usecases", "browse-and-filter-the-catalogue"],
  ["/usecases/l3", "maintain-a-rule"],
  ["/requests", "detection-requests"],
  ["/log-sources", "log-sources"],
  ["/verification/due", "due-checks"],
  ["/verification/campaigns", "campaigns"],
  ["/verification/tests", "run-tests-in-rounds"],
  ["/verification/quick-tests", "quick-tests"],
  ["/verification/library", "test-library"],
  ["/verification/findings", "findings"],
  ["/output", "output-metrics"],
  ["/history", "history--trends"],
  ["/reports", "reports--exports"],
  ["/account", "your-account-and-language"],
  ["/settings", "what-is-where"],
  ["/settings/data", "import--export"],
  ["/settings/sso", "single-sign-on"],
  ["/settings/drivers", "business-and-compliance-drivers"],
  ["/settings/risk-owners", "risk-owners"],
  ["/settings/stride", "run-the-interview"],
];

export function helpSectionFor(path: string): string {
  let best: [string, string] | null = null;
  for (const entry of PAGE_SECTIONS) {
    const [prefix] = entry;
    const hit = prefix === "/" ? path === "/" : path === prefix || path.startsWith(prefix + "/");
    if (hit && (!best || prefix.length > best[0].length)) best = entry;
  }
  return best ? best[1] : "";
}

/** Link to the Help page, optionally at a section of the guide. */
export function helpHref(anchor?: string): string {
  return anchor ? `/help#${anchor}` : "/help";
}

/** GitHub-style heading id, so links written in the guide (#metrics-and-scores) keep working. */
export function slugify(text: string): string {
  return text
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, "")
    .replace(/\s/g, "-");
}
