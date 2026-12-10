import type { WikiTab } from "./data";
import { WIKI } from "./data";
import { WIKI_PATH } from "./handoff";

/** Element id of a wiki anchor; prefixed so it can't clash with ids elsewhere in the app. */
export const anchorId = (anchor: string) => "sw-" + anchor;

export interface WikiTarget {
  tab?: WikiTab;
  anchor?: string;
  /** a source document, opened in a new tab */
  url?: string;
}

/** Where a link of the checker core ("#cv-3", "#r4", "#scheduling" …) points to in this app. */
export function resolveLink(link: string): WikiTarget {
  const id = link.replace(/^#/, "");
  let m: RegExpExecArray | null;
  if ((m = /^s(\d+)$/.exec(id))) return { url: WIKI.sources[m[1]!]?.url };
  if (/^(cv-\d+|cap-[\w-]+)$/.test(id)) return { tab: "engines", anchor: id };
  if (/^r[1-7]$/.test(id) || id === "recipes" || id === "classic" || id === "response-actions") return { tab: "automation", anchor: id };
  if (id === "automation") return { tab: "automation" };
  if (id === "scheduling") return { tab: "scheduling" };
  if (id === "sch-effects") return { tab: "scheduling", anchor: id };
  if (id.startsWith("q-")) return { tab: "kql", anchor: id };
  if (id.startsWith("examples-")) return { tab: "kql", anchor: "q-" + id.slice("examples-".length) };
  if (id === "kql") return { tab: "kql" };
  if (id === "compare") return { tab: "engines", anchor: "matrix" };
  if (id === "migrate") return { tab: "engines", anchor: "paths" };
  if (id === "create-analytics-rule") return { tab: "engines", anchor: "ar-portal" };
  if (id === "engines" || id === "g-advanced-hunting") return { tab: "engines", anchor: "adds" };
  return { tab: "engines" };
}

export function wikiHref(t: WikiTarget): string {
  if (t.url) return t.url;
  const q = t.tab && t.tab !== "checker" ? `?tab=${t.tab}` : "";
  return WIKI_PATH + q + (t.anchor ? "#" + anchorId(t.anchor) : "");
}
