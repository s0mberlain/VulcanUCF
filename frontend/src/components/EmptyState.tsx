import type { ReactNode } from "react";

/**
 * What a list shows when it has nothing: a title, one sentence on how entries get there and, when
 * the user can do something about it, one action with a verb.
 */
export default function EmptyState({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty" role="status">
      <h2 className="empty-title">{title}</h2>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}
