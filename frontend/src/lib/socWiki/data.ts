// SDC data, exported from the SOC wiki's brief by site-src/export_vulcan.py (data.json):
// the KQL queries (byte for byte) and the Microsoft sources they cite.
import raw from "./data.json";

export type WikiTab = "checker" | "migrate" | "automation" | "kql";

export interface KqlEntry {
  title: string;
  /** "AR", "CD" */
  engines: string[];
  data: string;
  /** byte for byte from the brief; never reformat */
  query: string;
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
  kql: Record<string, KqlEntry>;
  sources: Record<string, Source>;
}

export const WIKI = raw as unknown as WikiData;
