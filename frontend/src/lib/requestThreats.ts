/*
 * The threats of detection requests in an interview draft (PROJ-10, #147): a request covers one
 * or more threats. Plain functions without React or the API, so Node can test them directly
 * (requestThreats.test.ts).
 */

export interface ThreatRef {
  component: string;
  category: string;
}

export interface RequestDraft<T extends ThreatRef = ThreatRef> {
  key: string;
  title: string;
  description: string;
  threats: T[];
}

/** Keeps of each request only the threats that still apply; a request without any is dropped. */
export function pruneRequests<T extends ThreatRef, R extends RequestDraft<T>>(requests: R[], applies: (r: T) => boolean): R[] {
  return requests.map((r) => ({ ...r, threats: r.threats.filter(applies) })).filter((r) => r.threats.length);
}

export interface RemovalImpact<R> {
  /** requests that keep other threats and only lose the removed ones */
  unlinked: R[];
  /** requests whose every threat is removed, so they go too */
  deleted: R[];
  /** of the deleted, those that are no longer open: they stop the removal (PROJ-1) */
  blocked: R[];
}

/**
 * What removing the threats that `removed` matches does to the requests. A request that is no
 * longer open blocks only when it would lose its last threat: with others left, it stays.
 */
export function removalImpact<T extends ThreatRef, R extends RequestDraft<T>>(
  requests: R[],
  removed: (r: T) => boolean,
  status: Record<string, string>,
): RemovalImpact<R> {
  const touched = requests.filter((r) => r.threats.some(removed));
  const deleted = touched.filter((r) => r.threats.every(removed));
  return {
    unlinked: touched.filter((r) => !deleted.includes(r)),
    deleted,
    blocked: deleted.filter((r) => (status[r.key] ?? "open") !== "open"),
  };
}

/** The threats of `refs` as plain references, each once, in their order (AK-6: a use case's sources). */
export function uniqueThreats<C extends string>(refs: { component: string; category: C }[]): { component: string; category: C }[] {
  const seen = new Set<string>();
  const out: { component: string; category: C }[] = [];
  for (const { component, category } of refs) {
    const id = `${component}:${category}`;
    if (seen.has(id)) continue;
    seen.add(id);
    out.push({ component, category });
  }
  return out;
}
