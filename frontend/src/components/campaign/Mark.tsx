import type { TestCaseOut } from "../../api";
import { MARK_CLASS, MARK_LABEL, testMark } from "../../lib/campaign";

/** Result of a test (or whose turn it is) as a coloured dot and text. */
export function Mark({ test }: { test: Pick<TestCaseOut, "outcome" | "status" | "exec_status"> }) {
  const m = testMark(test);
  return (
    <span className={`vc-mark vc-mark-${MARK_CLASS[m]}`}>
      <span className="vc-dot" aria-hidden="true" />
      {MARK_LABEL[m]}
    </span>
  );
}
