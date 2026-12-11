// Kept free of imports, so a rule page can hand text to the SDC checker without loading the rest.

export const WIKI_PATH = "/soc-wiki";
/** Text handed from a rule's configuration to the checker (sessionStorage, never the address). */
export const HANDOFF_KEY = "vulcan.socwiki.handoff";

/** Does this configuration hold a query the checker can read? */
export const hasQuery = (text: string) => /"query"\s*:\s*"(?!")/.test(text);

/** Stores the text for the checker; returns false when storage is blocked. */
export function handOff(text: string, from: string): boolean {
  try {
    sessionStorage.setItem(HANDOFF_KEY, JSON.stringify({ text, from }));
    return true;
  } catch {
    return false;
  }
}
