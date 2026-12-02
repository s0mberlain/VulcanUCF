import type { TestRound } from "../../api";
import { locale, t } from "../../i18n";
import { asUtc } from "../../lib/format";

type StepState = "done" | "current" | "todo";

const clock = (iso: string) => new Date(asUtc(iso)).toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit" });

/** "J. Roth · 10:20 – 10:21": who executed and when. */
function redSub(round: TestRound): string {
  const time = round.started_at ? clock(round.started_at) + (round.ended_at ? ` – ${clock(round.ended_at)}` : "") : "";
  return [round.red_by, time].filter(Boolean).join(" · ");
}

/** Red executes, Blue checks the logs, the result closes the round. */
export function RoundStepper({ round, closed = false, closedBy = null }: { round: TestRound; closed?: boolean; closedBy?: string | null }) {
  const redDone = round.exec_status !== "not_run";
  const roundClosed = round.state === "done";
  const steps: { n: number; title: string; sub: string; state: StepState }[] = [
    {
      n: 1,
      title: redDone
        ? round.exec_status === "executed"
          ? t("Red team · executed")
          : t("Red team · not executable")
        : round.can_record_red
          ? t("Red team · your turn")
          : t("Red team · up next"),
      sub: redDone ? redSub(round) : t("Execute the test, then record it"),
      state: redDone ? "done" : "current",
    },
    {
      n: 2,
      // "your turn" only for whoever records the blue side; the red team sees who is up next
      title: round.state !== "waiting" ? t("Blue team") : round.can_record_blue ? t("Blue team · your turn") : t("Blue team · up next"),
      sub: roundClosed ? (round.blue_by ?? "") : t("Check logs, then set the outcome"),
      state: roundClosed ? "done" : round.state === "waiting" ? "current" : "todo",
    },
    {
      n: 3,
      title: closed ? t("Result · test closed") : t("Result"),
      sub: closed
        ? closedBy ?? t("Closed with the campaign.")
        : roundClosed
          ? t("The round is closed")
          : t("Round closes when an outcome is saved"),
      state: roundClosed ? "done" : "todo",
    },
  ];
  return (
    <ol className="card vc-stepper" aria-label={t("Round steps")}>
      {steps.map((s) => (
        <li key={s.n} className={`vc-step vc-step-${s.state}`} aria-current={s.state === "current" ? "step" : undefined}>
          <span className="vc-step-no" aria-hidden="true">
            {s.state === "done" ? "✓" : s.n}
          </span>
          <span>
            <strong>{s.title}</strong>
            <span className="small muted vc-step-sub">{s.sub}</span>
          </span>
        </li>
      ))}
    </ol>
  );
}
