import type { WikiTab } from "./data";
import { WIKI } from "./data";
import { WIKI_PATH } from "./handoff";

/** Element id of an SDC anchor; prefixed so it can't clash with ids elsewhere in the app. */
export const anchorId = (anchor: string) => "sw-" + anchor;

export interface WikiTarget {
  tab?: WikiTab;
  anchor?: string;
  /** a source document, opened in a new tab */
  url?: string;
}

const MIGRATE = new Set(["steps", "changes", "schedule", "effects", "nothing"]);
const AUTOMATION = new Set(["actions", "native", "logicapp", "email", "per-alert", "behaviour", "classic"]);

/** Where a checker link ("#cv-ws", "#native", "#q-ex2", "#s4" …) points to in this app. */
export function resolveLink(link: string): WikiTarget {
  const id = link.replace(/^#/, "");
  const m = /^s(\d+)$/.exec(id);
  if (m) return { url: WIKI.sources[m[1]!]?.url };
  if (id.startsWith("cv-") || MIGRATE.has(id)) return { tab: "migrate", anchor: id };
  if (AUTOMATION.has(id)) return { tab: "automation", anchor: id };
  if (id === "kql") return { tab: "kql" };
  return { tab: "kql", anchor: id };
}

export function wikiHref(t: WikiTarget): string {
  if (t.url) return t.url;
  const q = t.tab && t.tab !== "checker" ? `?tab=${t.tab}` : "";
  return WIKI_PATH + q + (t.anchor ? "#" + anchorId(t.anchor) : "");
}
