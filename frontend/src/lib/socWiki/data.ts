// The SOC wiki's data, exported from its brief by site-src/export_vulcan.py (data.json).
import raw from "./data.json";
import type { Engine } from "./core";

export type WikiTab = "checker" | "engines" | "automation" | "scheduling" | "kql";

export interface KqlEntry {
  title: string;
  /** "AR", "CD" */
  engines: string[];
  data: string;
  /** byte for byte from the brief; never reformat */
  query: string;
}

export interface TreeQuestion {
  text: string;
  help: string;
  onYes: string;
  onNo: string;
}

export interface TreeResult {
  engine: Engine;
  title: string;
  body: string;
  links: { tab: WikiTab; anchor: string; label: string }[];
}

export interface AutomationRoute {
  id: string;
  need: string;
  route: string;
  recipe: string;
  caveats: string[];
  flags?: string[];
  sources: number[];
}

export type CapStatus = "yes" | "no" | "partial" | "planned" | "preview" | "info";

export interface Capability {
  id: string;
  group: string;
  capability: string;
  ar: { status: CapStatus; note?: string };
  cd: { status: CapStatus; note?: string };
  flags?: string[];
  sources: number[];
}

export interface Source {
  id: number;
  title: string;
  publisher: string;
  updated?: string;
  url: string;
}

export interface WikiData {
  asOf: string;
  asOfLabel: string;
  tree: { start: string; questions: Record<string, TreeQuestion>; results: Record<string, TreeResult>; sources: number[] };
  routes: AutomationRoute[];
  capabilities: { groups: { id: string; label: string }[]; rows: Capability[] };
  kql: Record<string, KqlEntry>;
  sources: Record<string, Source>;
}

export const WIKI = raw as unknown as WikiData;
