"""The exceptions register as a list for a period (PROJ-11): the lines of the CSV export and a
PDF for auditors. One line per version that was in force on at least one day of the period."""

from datetime import date

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import purple
from app import risk_exceptions as rx
from app.models import RiskException
from app.report import BORDER, INK, MUTED, Report

KIND_LABEL = {
    "test": "Test finding",
    "rule": "Rule below target",
    "technique": "Technique not applicable",
    "threat": "Threat without use case",
    "log_source": "Log source not checked",
    "control": "Compliance requirement",
}
STATUS_LABEL = {
    "needs_review": "Needs review",
    "needs_proof": "Needs proof",
    "returned": "Sent back",
    "waiting": "Waiting for approval",
    "in_force": "In force",
    "expired": "Expired",
    "reopened": "Reopened",
    "closed": "Closed",
    "revoked": "Revoked",
    "withdrawn": "Withdrawn",
}


def _pct(v: float | None) -> str:
    return "-" if v is None else f"{v * 100:.0f} %"


def gap_text(kind: str, gap: dict) -> str:
    """The values that made the gap when it was requested, in one line."""
    g = gap.get
    if kind == "test":
        outcome = "only logged" if g("outcome") == "logged" else "not detected"
        parts = [f'Test "{g("test_title")}": {outcome}', g("technique"), g("scope"), g("campaign")]
        text = ", ".join(str(p) for p in parts if p)
    elif kind == "rule":
        text = f"Implementation {_pct(g('implementation'))}, target {_pct(g('target'))}"
    elif kind == "technique":
        return "Does not occur in this environment"
    elif kind == "threat":
        text = f"{g('component')}, {g('category')}: risk score {g('score')} of 25, no use case"
    elif kind == "log_source":
        text = "The last check found issues" if g("check") == "issues" else "Never checked"
    else:
        text = f"{g('l2_count')} linked use cases, coverage {_pct(g('coverage'))}"
    if gap.get("risk"):
        text += f", risk level {gap['risk']}"
    return f"{text} ({gap['since']})" if gap.get("since") else text


def rows(db: Session, start: date, end: date, closed: bool = True) -> list[dict]:
    out = []
    for e in db.scalars(select(RiskException).options(*rx.LOAD).order_by(RiskException.number)):
        if e.ended and not closed:
            continue
        for v in e.versions:
            if v.state not in rx.CURRENT or v.start_date > end or rx.actual_end(v) < start:
                continue
            taken_over = v.state == "import"
            out.append(
                {
                    "exception": rx.code(e.number),
                    "version": "taken over" if taken_over else v.number,
                    "kind": KIND_LABEL[e.kind],
                    "gap": " ".join(x for x in (e.code, e.title) if x)
                    if v is rx.current(e)
                    else " ".join(x for x in (v.gap.get("code"), v.gap.get("title")) if x),
                    "gap_details": gap_text(e.kind, v.gap),
                    "reason": v.reason,
                    "compensating_controls": v.controls,
                    "fix_plan": v.fix_plan,
                    "fix_by": v.fix_by,
                    "residual_risk": v.residual_risk,
                    "risk_owner": v.owner_name,
                    "owner_department": v.owner_department,
                    "owner_email": v.owner_email,
                    "proof_file": v.proof.filename if v.proof else None,
                    "proof_sha256": v.proof.sha256 if v.proof else None,
                    "requested_by": v.requested_by,
                    "requested_at": purple.day(v.requested_at),
                    # accepted by one person before the register existed: nobody approved it
                    "approved_by": v.approved_by,
                    "approved_at": None if taken_over else purple.day(v.approved_at),
                    "valid_from": v.start_date,
                    "valid_to": rx.actual_end(v),
                    "status_today": STATUS_LABEL[rx.status(e)],
                }
            )
    return out


def _s(v: object) -> str:
    return "-" if v in (None, "") else str(v)


def pdf(lines: list[dict], start: date, end: date, closed: bool) -> bytes:
    r = Report("Exceptions register")
    r.add_page()
    r.h1("Exceptions register")
    r.p(
        f"Detection gaps accepted between {start.isoformat()} and {end.isoformat()}: every version "
        "that was in force on at least one day."
        + ("" if closed else " Closed and revoked exceptions are left out.")
        + f" Created on {date.today().isoformat()}."
    )
    if not lines:
        r.p("No exception was in force in this period.")
        return bytes(r.output())
    r.h2("Overview")
    r.table(
        [
            ("No.", 18, "L"),
            ("Gap", 66, "L"),
            ("Risk owner", 34, "L"),
            ("Approved by", 24, "L"),
            ("Valid to", 20, "L"),
            ("Today", 16, "L"),
        ],
        [
            [
                x["exception"],
                x["gap"],
                _s(x["risk_owner"]),
                _s(x["approved_by"]),
                x["valid_to"],
                x["status_today"],
            ]
            for x in lines
        ],
    )
    for x in lines:
        version = "taken over" if x["version"] == "taken over" else f"version {x['version']}"
        r.h2(f"{x['exception']}, {version}", need=60)
        owner = ", ".join(
            str(x[k]) for k in ("risk_owner", "owner_department", "owner_email") if x[k]
        )
        approved = (
            f"{x['approved_by']} on {x['approved_at']}"
            if x["approved_by"]
            else "nobody: accepted before the register existed"
        )
        for label, text in (
            ("Gap", x["gap"]),
            ("Kind", x["kind"]),
            ("Details", x["gap_details"]),
            ("In force", f"{x['valid_from']} to {x['valid_to']} (today: {x['status_today']})"),
            ("Residual risk", f"{x['residual_risk']} of 5" if x["residual_risk"] else "-"),
            ("Risk owner", owner or "-"),
            ("Requested by", f"{x['requested_by']} on {x['requested_at']}"),
            ("Approved by", approved),
            ("Fix date", _s(x["fix_by"])),
            ("Proof", _s(x["proof_file"])),
            ("SHA-256", _s(x["proof_sha256"])),
        ):
            _line(r, label, text)
        for label, key in (
            ("Reason", "reason"),
            ("Compensating controls", "compensating_controls"),
            ("Fix plan", "fix_plan"),
        ):
            if x[key]:
                r.set_font("Helvetica", "B", 8.5)
                r.set_text_color(*MUTED)
                r.cell(0, 6, label, new_x="LMARGIN", new_y="NEXT")
                r.md(x[key])
        r.set_draw_color(*BORDER)
        r.line(r.l_margin, r.get_y() + 2, r.w - r.r_margin, r.get_y() + 2)
        r.ln(4)
    return bytes(r.output())


def _line(r: Report, label: str, text: str) -> None:
    from app.report import _t

    if r.get_y() > r.h - 24:
        r.add_page()
    r.set_font("Helvetica", "", 8.5)
    r.set_text_color(*MUTED)
    r.cell(34, 5, label)
    r.set_text_color(*INK)
    r.multi_cell(0, 5, _t(text), new_x="LMARGIN", new_y="NEXT", align="L")
