import DOMPurify from "dompurify";
import { marked, type Tokens } from "marked";
// The user guide ships with the app, so help works offline and matches the running version.
import guide from "@docs/user-guide.md?raw";
import type { BuildInfo } from "../api";
import { slugify } from "../help";
import { getLang } from "../i18n";
import { guideHeadings } from "./guideHeadings";

/*
 * The user guide as HTML, shared by the Help page and the help panel. This module is only loaded
 * with one of them (dynamic import), so the guide and its parser stay out of the main bundle.
 */

const SHOT_URLS = import.meta.glob("@docs/screenshots/*.png", {
  eager: true,
  query: "?url",
  import: "default",
}) as Record<string, string>;
const SHOTS = new Map(Object.entries(SHOT_URLS).map(([k, url]) => [k.split("/").pop()!, url]));

export interface Heading {
  id: string;
  text: string;
  depth: number;
}

export interface Guide {
  html: string;
  headings: Heading[];
}

/** The guide without its own table of contents (the Help page has one beside it). */
function guideSource(): string {
  return guide.replace(/^## Contents\n[\s\S]*?(?=^---$|^## )/m, "");
}

function escapeAttr(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
}

const cache = new Map<string, Guide>();

/**
 * Screenshots come from the bundle; links to other files of the repository (../README.md) go to
 * GitHub at the running version, or become plain text when the repository is not known.
 */
export function renderGuide(build: BuildInfo | null): Guide {
  const key = `${getLang()}:${build?.repo_url ?? ""}@${build?.release ?? build?.commit ?? ""}`;
  const names = guideHeadings();
  const hit = cache.get(key);
  if (hit) return hit;
  const headings: Heading[] = [];
  const seen = new Map<string, number>();
  const renderer = new marked.Renderer();
  renderer.heading = function ({ tokens, depth, text }: Tokens.Heading) {
    let id = slugify(text.replace(/<[^>]+>/g, "").replace(/&amp;/g, "&"));
    const n = seen.get(id);
    seen.set(id, (n ?? -1) + 1);
    if (n !== undefined) id += "-" + (n + 1);
    let inline = this.parser.parseInline(tokens);
    // the contents and section titles in the app's language; "3. Plan" keeps its number
    if (depth >= 2 && depth <= 3) {
      const plain = text.replace(/<[^>]+>/g, "").replace(/&amp;/g, "&");
      const [, num = "", rest = plain] = /^(\d+\.\s+)?(.*)$/.exec(plain) ?? [];
      const name = names.get(rest);
      if (name && name !== rest) inline = escapeAttr(num + name);
    }
    if (depth >= 2 && depth <= 3) headings.push({ id, text: inline.replace(/<[^>]+>/g, "").replace(/&amp;/g, "&"), depth });
    return `<h${depth} id="${id}">${inline}</h${depth}>\n`;
  };
  renderer.image = ({ href, text }: Tokens.Image) => {
    const url = SHOTS.get(href.split("/").pop() ?? "");
    return url ? `<img src="${url}" alt="${escapeAttr(text)}" loading="lazy" decoding="async">` : "";
  };
  const ref = build?.release ?? (build?.commit && build.commit !== "unknown" ? build.commit : "main");
  renderer.link = function ({ href, tokens }: Tokens.Link) {
    const inner = this.parser.parseInline(tokens);
    if (href.startsWith("#")) return `<a href="${escapeAttr(href)}">${inner}</a>`;
    if (/^[a-z]+:/i.test(href)) return `<a href="${escapeAttr(href)}" target="_blank" rel="noopener noreferrer">${inner}</a>`;
    if (!build?.repo_url) return inner;
    const path = new URL(href, "https://x/docs/").pathname.slice(1);
    return `<a href="${escapeAttr(`${build.repo_url}/blob/${ref}/${path}`)}" target="_blank" rel="noopener noreferrer">${inner}</a>`;
  };
  const raw = marked.parse(guideSource(), { async: false, gfm: true, breaks: false, renderer }) as string;
  const html = DOMPurify.sanitize(raw, { FORBID_TAGS: ["style", "form", "input", "button", "iframe"], FORBID_ATTR: ["style"] });
  const out = { html, headings };
  cache.set(key, out);
  return out;
}

/** Plain text of each section, for the search. */
export function sectionTexts(root: HTMLElement): Map<string, string> {
  const out = new Map<string, string>();
  let id = "";
  for (const el of Array.from(root.children)) {
    if (/^H[23]$/.test(el.tagName)) id = el.id;
    if (id) out.set(id, (out.get(id) ?? "") + " " + (el.textContent ?? "").toLowerCase());
  }
  return out;
}

/**
 * One section of the guide: its heading and everything up to the next heading of the same or a
 * higher level. Null when the guide has no such section.
 */
export function guideSection(g: Guide, anchor: string): { title: string; html: string } | null {
  const doc = new DOMParser().parseFromString(`<div>${g.html}</div>`, "text/html");
  const root = doc.body.firstElementChild!;
  const head = Array.from(root.children).find((el) => el.id === anchor && /^H[1-6]$/.test(el.tagName));
  if (!head) return null;
  const depth = Number(head.tagName[1]);
  const parts: string[] = [];
  for (let el = head.nextElementSibling; el; el = el.nextElementSibling) {
    if (/^H[1-6]$/.test(el.tagName) && Number(el.tagName[1]) <= depth) break;
    if (el.tagName === "HR") continue;
    parts.push(el.outerHTML);
  }
  return { title: head.textContent ?? "", html: parts.join("\n") };
}
