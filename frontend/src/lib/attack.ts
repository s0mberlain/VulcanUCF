/** Page of an ATT&CK technique or sub-technique on attack.mitre.org (T1003.001 -> /techniques/T1003/001/). */
export function attackUrl(id: string): string {
  return `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
}
