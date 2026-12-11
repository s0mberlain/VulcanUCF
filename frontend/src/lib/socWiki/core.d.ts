// Types for core.js, the SOC wiki's rule checker (generated; see the header of core.js).
// SDC uses its parser and KQL analysis; the conversion advice is in convert.ts.

export type Engine = "ar" | "cd";
/** yes: returned; pass: no project, so it passes through if the table has it; no: not returned */
export type ColState = "yes" | "pass" | "no";
export type CheckState = "ok" | "fix" | "block" | "tip" | "check";
export type Verdict = "keep" | "rewrite" | "ok";

export interface Rule {
  name: string;
  kind: string;
  props: { query?: string; [key: string]: unknown };
  /** pasted KQL without rule settings */
  queryOnly?: boolean;
  /** Fusion or Microsoft security rules: nothing to convert */
  replaced?: boolean;
}

export type ParseResult = { rules: Rule[]; error?: undefined } | { error: string; rules?: undefined };

export interface DataSource {
  name: string;
  kind: "defender" | "sentinel" | "external" | "watchlist" | "asim" | "function";
  product: string;
  area?: string;
  known?: boolean;
  ws?: boolean;
}

export interface OutColumns {
  /** false: no project or summarize, so the table's columns pass through */
  known: boolean;
  cols: Set<string>;
  extra: Set<string>;
  gone: Set<string>;
}

export interface Analysis {
  sources: DataSource[];
  tables: DataSource[];
  def: DataSource[];
  sen: DataSource[];
  comments: number;
  scope: "both" | "defender" | "sentinel" | "none";
  areas: string[];
  out: OutColumns;
  cf: string[];
  timeFilter: string;
  functions: string[];
  asim: string[];
  ops: Record<string, boolean>;
}

/** What the rule needs; a pasted rule adds what it proves on its own. */
export interface Needs {
  existing?: boolean;
  autoDepends?: boolean;
  isoc?: boolean;
  noWs?: boolean;
  nrt?: boolean;
  otherWs?: boolean;
  alertOnly?: boolean;
  suppress?: boolean;
  tactics?: boolean;
  contain?: boolean;
  emailRule?: boolean;
  logicRule?: boolean;
  perAlert?: boolean;
  emailAll?: boolean;
}
export type NeedKey = keyof Needs;

/** Texts use `code` in backticks and flags such as {PREVIEW}; links are wiki anchors such as "#cv-3". */
export interface LinkedText {
  text: string;
  link: string;
}

export interface CheckItem {
  s: CheckState;
  text: string;
  link: string;
}

export interface ResponseAction {
  entity: string;
  acts: string;
  needs: string;
  state: ColState;
  note: string;
}

export interface AutomationStep {
  need: string;
  route: string;
  recipe: string;
  steps: string[];
  caveats: string[];
}

export interface Finding {
  level: "block" | "rewrite" | "info" | "tip" | "warn";
  check: string;
  verdict: string;
  why: string;
  link: string;
  src: "query" | "rule" | "manual";
}

export interface Assessment {
  a: Analysis;
  det: Partial<Record<NeedKey, string>>;
  needs: Needs;
  cont: { ok: boolean; no: string[]; summarize: boolean };
  rec: {
    engine: Engine;
    title: string;
    mode: string;
    why: LinkedText[];
    notes: LinkedText[];
    alt?: { engine: Engine; title: string; text: string; link: string };
  };
  cd: CheckItem[];
  /** null: Sentinel-only data, no documented response actions */
  actions: ResponseAction[] | null;
  auto: AutomationStep[];
  ar: CheckItem[];
  live: [string, string][];
  conv: { verdict: Verdict; findings: Finding[] } | null;
}

export declare const Core: {
  parseRules(text: string): ParseResult;
  analyze(query: string): Analysis;
  /** Can it run as a continuous (NRT) custom detection? `no` lists the reasons it can't. */
  continuous(a: Analysis): { ok: boolean; no: string[]; summarize: boolean };
  colState(out: OutColumns, names: string[]): ColState;
  colMatch(out: OutColumns, re: RegExp): ColState;
  entities(out: OutColumns): { type: string; cols: string[] }[];
  /** ISO 8601 duration ("PT1H") in minutes; null when it doesn't parse. */
  minutes(iso: unknown): number | null;
  human(minutes: number): string;
  /** Custom detection schedules on Defender data: [frequency, lookback] in minutes, lookback label. */
  CD_SCHED: [number, number, string][];
  checkRule(rule: Rule): { verdict: Verdict; findings: Finding[] };
  assess(rule: Rule, needs?: Needs): Assessment;
  report(rule: Rule, assessment: Assessment): string;
  sample(): string;
  /** How many runs (every f hours, looking back L hours) see an event at hour x. */
  runsSeeing(f: number, L: number, x: number): number;
};
