// Browser storage keys used to start with "magma" (the name before Vulcan UCF). Move them once
// to the new names, so the language, sidebar state and unsaved drafts survive the rename.
// Imported first in main.tsx, before any module reads a key.
const PREFIXES: [string, string][] = [
  ["magma.", "vulcan."],
  ["magma-draft:", "vulcan-draft:"],
];

function move(store: Storage) {
  const keys = Array.from({ length: store.length }, (_, i) => store.key(i)).filter((k): k is string => k !== null);
  for (const key of keys) {
    for (const [from, to] of PREFIXES) {
      if (!key.startsWith(from)) continue;
      const target = to + key.slice(from.length);
      const value = store.getItem(key);
      if (value !== null && store.getItem(target) === null) store.setItem(target, value);
      store.removeItem(key);
    }
  }
}

try {
  move(localStorage);
  move(sessionStorage);
} catch {
  /* storage blocked */
}
