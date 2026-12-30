"""ATT&CK data components of log sources and the use case suggestions built on them.

Each log source (reference list entry of kind log_source) says which ATT&CK data components it
delivers: Full (all needed fields on all relevant systems) or Partial (some systems or fields).
A component it does not deliver has no row. Presets give typical values for a kind of log source;
a DeTT&CT data source administration file (YAML) can be imported.

Suggestions: ATT&CK names, per technique and platform, the data components its detection
strategies use (app/attack_data/update.py). Coverage of a technique = (Full + ½ Partial) /
needed components, the best level over all log sources (or the chosen one). Techniques the data
can see are ranked:

    score = coverage x risk level / 5 x driver boost x 100

Risk level and drivers come from the L2 use case the technique maps to: the L2 whose rules use
the technique (or its parent technique). A technique without such a rule is "unmapped"; the L2
use cases whose rules share its tactic are offered as closest matches, and the closest one gives
risk and drivers (marked as estimated). The boost is the one of the Priorities page: 10 % per
business or compliance driver linked to the L2, at most 50 %. Without a risk level, 3 is used.

States: covered = an active rule exists for the technique (or its parent); unproven = covered,
the data is there, but the last purple team result of such a rule was "not detected" or "logged
only"; suggest = no rule yet.
"""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app import attack
from app.drivers import driver_boost, link_count
from app.models import (
    L2UseCase,
    L3UseCase,
    Lifecycle,
    LogSourceDataComponent,
    LogSourceProfile,
    ReferenceItem,
    RefKind,
    SuggestionSnooze,
    TestCase,
    TestOutcome,
    TestRule,
    TestStatus,
)
from app.security import as_utc

LEVEL_POINTS = {"full": 1.0, "partial": 0.5, "none": 0.0}
DEFAULT_RISK = 3
FAILED = (TestOutcome.not_detected, TestOutcome.logged)

# Shipped presets: what a kind of log source typically delivers. Names are ATT&CK data component
# names (checked by tests against the bundled data). Platforms are ATT&CK platform names.
PRESETS: dict[str, dict] = {
    "sysmon": {
        "name": "Sysmon",
        "hint": (
            "Microsoft Sysmon with a community configuration (process, network, "
            "file, registry, WMI)."
        ),
        "platforms": ["Windows"],
        "full": [
            "Process Creation",
            "Process Access",
            "Process Termination",
            "Process Metadata",
            "Network Connection Creation",
            "File Creation",
            "File Deletion",
            "Windows Registry Key Creation",
            "Windows Registry Key Modification",
            "Windows Registry Key Deletion",
            "Module Load",
            "Driver Load",
            "WMI Creation",
            "Named Pipe Metadata",
        ],
        "partial": [
            "Command Execution",
            "Process Modification",
            "File Metadata",
            "File Modification",
            "Network Traffic Content",
            "Active DNS",
            "Host Status",
            "Drive Creation",
        ],
    },
    "winsec": {
        "name": "Windows Security",
        "hint": (
            "Windows Security event log with the advanced audit policy recommended by Microsoft."
        ),
        "platforms": ["Windows"],
        "full": [
            "Logon Session Creation",
            "Logon Session Metadata",
            "User Account Authentication",
            "User Account Creation",
            "User Account Deletion",
            "User Account Modification",
            "Group Modification",
            "Scheduled Job Creation",
            "Service Creation",
            "Active Directory Credential Request",
            "Active Directory Object Creation",
            "Active Directory Object Deletion",
            "Active Directory Object Modification",
            "Host Status",
        ],
        "partial": [
            "Process Creation",
            "Command Execution",
            "Active Directory Object Access",
            "Windows Registry Key Access",
            "Windows Registry Key Modification",
            "File Access",
            "Scheduled Job Modification",
            "Firewall Rule Modification",
            "Firewall Disable",
            "User Account Metadata",
            "Network Share Access",
            "Script Execution",
            "Service Modification",
        ],
    },
    "edr": {
        "name": "EDR (e.g. Defender for Endpoint)",
        "hint": (
            "Endpoint detection and response telemetry such as the advanced hunting "
            "tables of Microsoft Defender for Endpoint."
        ),
        "platforms": ["Windows", "Linux", "macOS"],
        "full": [
            "Process Creation",
            "Process Access",
            "Process Modification",
            "Process Metadata",
            "OS API Execution",
            "Command Execution",
            "Script Execution",
            "File Creation",
            "File Modification",
            "File Deletion",
            "File Metadata",
            "Network Connection Creation",
            "Module Load",
            "Windows Registry Key Creation",
            "Windows Registry Key Modification",
            "Logon Session Creation",
            "Scheduled Job Creation",
            "Service Creation",
            "Driver Load",
        ],
        "partial": [
            "Network Traffic Content",
            "Active DNS",
            "WMI Creation",
            "Windows Registry Key Deletion",
            "User Account Authentication",
            "Logon Session Metadata",
            "Host Status",
            "Firewall Disable",
            "Service Modification",
            "File Access",
            "Named Pipe Metadata",
            "Drive Creation",
            "Kernel Module Load",
            "Process Termination",
        ],
    },
    "auditd": {
        "name": "Linux auditd",
        "hint": "Linux audit framework with a hardening ruleset (e.g. the Neo23x0 rules).",
        "platforms": ["Linux"],
        "full": [
            "Process Creation",
            "Command Execution",
            "File Modification",
            "File Access",
            "File Deletion",
            "User Account Authentication",
            "User Account Creation",
            "User Account Modification",
            "User Account Deletion",
            "Logon Session Creation",
            "Kernel Module Load",
            "Scheduled Job Modification",
        ],
        "partial": [
            "Network Connection Creation",
            "File Creation",
            "File Metadata",
            "Scheduled Job Creation",
            "Service Creation",
            "Service Modification",
            "Process Metadata",
            "OS API Execution",
            "Group Modification",
        ],
    },
    "macos": {
        "name": "macOS Endpoint Security / unified log",
        "hint": "Endpoint Security framework events and the unified log of macOS.",
        "platforms": ["macOS"],
        "full": [
            "Process Creation",
            "File Creation",
            "File Modification",
            "Logon Session Creation",
        ],
        "partial": [
            "Command Execution",
            "Network Connection Creation",
            "File Deletion",
            "File Metadata",
            "Kernel Module Load",
            "Service Creation",
            "Scheduled Job Creation",
            "User Account Authentication",
        ],
    },
    "entra": {
        "name": "Entra ID sign-in & audit",
        "hint": "Microsoft Entra ID sign-in logs, audit logs and risky user events.",
        "platforms": ["Identity Provider", "SaaS", "Office Suite"],
        "full": [
            "User Account Authentication",
            "Logon Session Creation",
            "Logon Session Metadata",
            "User Account Creation",
            "User Account Modification",
            "User Account Deletion",
            "Group Modification",
            "Web Credential Usage",
        ],
        "partial": [
            "User Account Metadata",
            "Active Directory Object Modification",
            "Active Directory Object Creation",
            "Cloud Service Modification",
            "Application Log Content",
            "Web Credential Creation",
        ],
    },
    "m365": {
        "name": "Microsoft 365 unified audit log",
        "hint": "Unified audit log of Exchange Online, SharePoint, OneDrive and Teams.",
        "platforms": ["Office Suite", "SaaS"],
        "full": ["Application Log Content", "Cloud Storage Access", "Cloud Service Modification"],
        "partial": [
            "Cloud Storage Modification",
            "Cloud Storage Creation",
            "Cloud Storage Deletion",
            "User Account Modification",
            "Logon Session Creation",
            "File Access",
        ],
    },
    "cloudtrail": {
        "name": "Cloud control plane (CloudTrail / Azure Activity)",
        "hint": (
            "Management events of AWS CloudTrail, Azure Activity log or Google Cloud audit logs."
        ),
        "platforms": ["IaaS"],
        "full": [
            "Cloud Service Modification",
            "Cloud Service Disable",
            "Cloud Service Enumeration",
            "Instance Creation",
            "Instance Deletion",
            "Instance Modification",
            "Instance Start",
            "Instance Stop",
            "Snapshot Creation",
            "Snapshot Deletion",
            "Snapshot Modification",
            "Volume Creation",
            "Volume Deletion",
            "Volume Modification",
            "Image Creation",
            "Image Modification",
            "Cloud Storage Modification",
            "Cloud Storage Creation",
            "Cloud Storage Deletion",
            "User Account Creation",
            "User Account Modification",
        ],
        "partial": [
            "Cloud Storage Access",
            "Cloud Storage Enumeration",
            "Instance Enumeration",
            "Snapshot Enumeration",
            "Volume Enumeration",
            "Firewall Rule Modification",
            "Firewall Disable",
            "User Account Authentication",
            "Cloud Service Metadata",
        ],
    },
    "k8s": {
        "name": "Kubernetes audit",
        "hint": "Kubernetes API server audit log.",
        "platforms": ["Containers"],
        "full": ["Container Creation", "Pod Creation", "Pod Modification", "Pod Enumeration"],
        "partial": ["Container Start", "Container Enumeration", "User Account Authentication"],
    },
    "esxi": {
        "name": "VMware ESXi / vCenter",
        "hint": "ESXi hostd, shell and auth logs and vCenter events.",
        "platforms": ["ESXi"],
        "full": ["Logon Session Creation", "Command Execution", "Instance Stop", "Instance Start"],
        "partial": [
            "Process Creation",
            "File Modification",
            "Snapshot Deletion",
            "User Account Authentication",
            "Application Log Content",
        ],
    },
    "firewall": {
        "name": "Firewall / NGFW",
        "hint": "Session and rule change logs of network firewalls.",
        "platforms": ["Network Devices", "Windows", "Linux", "macOS"],
        "full": ["Network Traffic Flow", "Firewall Rule Modification"],
        "partial": [
            "Network Connection Creation",
            "Network Traffic Content",
            "Firewall Disable",
            "Firewall Metadata",
        ],
    },
    "netflow": {
        "name": "NetFlow / IPFIX",
        "hint": "Flow records from routers and switches.",
        "platforms": ["Network Devices", "Windows", "Linux", "macOS"],
        "full": ["Network Traffic Flow"],
        "partial": ["Network Connection Creation"],
    },
    "nids": {
        "name": "Network sensor (Zeek / IDS)",
        "hint": "Protocol logs of a network sensor such as Zeek or Suricata.",
        "platforms": ["Network Devices", "Windows", "Linux", "macOS"],
        "full": ["Network Traffic Content", "Network Traffic Flow", "Network Connection Creation"],
        "partial": ["Active DNS", "File Metadata", "Network Share Access"],
    },
    "proxy": {
        "name": "Web proxy",
        "hint": "Forward proxy logs with URL, user agent and category.",
        "platforms": ["Network Devices", "Windows", "Linux", "macOS"],
        "full": ["Network Traffic Content"],
        "partial": [
            "Network Traffic Flow",
            "Network Connection Creation",
            "Application Log Content",
        ],
    },
    "dns": {
        "name": "DNS server logs",
        "hint": "Query logs of internal DNS resolvers.",
        "platforms": ["Network Devices", "Windows", "Linux", "macOS"],
        "full": ["Active DNS"],
        "partial": ["Network Traffic Content"],
    },
    "mail": {
        "name": "Email gateway",
        "hint": "Message trace and verdicts of the email security gateway.",
        "platforms": ["Office Suite", "SaaS", "Windows", "Linux", "macOS"],
        "full": ["Application Log Content"],
        "partial": ["Network Traffic Content", "File Metadata"],
    },
    "webserver": {
        "name": "Web server / WAF",
        "hint": "Access and error logs of web servers and the web application firewall.",
        "platforms": ["Windows", "Linux", "Network Devices"],
        "full": ["Application Log Content"],
        "partial": ["Network Traffic Content", "File Creation", "File Modification"],
    },
}


def components() -> dict[str, dict]:
    return attack.data().get("data_components", {})


def by_name() -> dict[str, str]:
    return {v["name"].lower(): k for k, v in components().items()}


# (ATT&CK data the table was built from, {preset key: {DC id: level}}). The suggestions ask for
# the levels of a preset tens of thousands of times per request, and building them means a
# lookup over all data components. attack.use() swaps the data as a whole object, so the table
# is rebuilt when the data in use is no longer the same object.
_preset_table: tuple[dict, dict[str, dict[str, str]]] | None = None


def _preset_levels_table() -> dict[str, dict[str, str]]:
    global _preset_table
    d = attack.data()
    cached = _preset_table
    if cached is not None and cached[0] is d:
        return cached[1]
    ids = {v["name"].lower(): k for k, v in d.get("data_components", {}).items()}
    table: dict[str, dict[str, str]] = {}
    for key, p in PRESETS.items():
        out: dict[str, str] = {}
        for lvl in ("partial", "full"):
            for n in p[lvl]:
                if dc := ids.get(n.lower()):
                    out[dc] = lvl
        table[key] = out
    _preset_table = (d, table)
    return table


def preset_levels(key: str) -> dict[str, str]:
    """{DC id: level} of a preset; names ATT&CK no longer knows are left out."""
    return dict(_preset_levels_table().get(key, {}))


def mappings(db: Session) -> dict[int, dict[str, LogSourceDataComponent]]:
    out: dict[int, dict[str, LogSourceDataComponent]] = defaultdict(dict)
    for r in db.scalars(select(LogSourceDataComponent)):
        out[r.item_id][r.component] = r
    return out


def log_sources(db: Session) -> list[ReferenceItem]:
    return list(
        db.scalars(
            select(ReferenceItem)
            .where(ReferenceItem.kind == RefKind.log_source)
            .order_by(ReferenceItem.name)
        )
    )


# ---------------------------------------------------------------- suggestions


@dataclass
class L2Info:
    l2: L2UseCase
    risk: int | None
    drivers: list[str]
    actors: list[str]
    boost: float


@dataclass
class RuleRef:
    code: str
    name: str
    status: str
    l2: str
    failed: dict | None = None


@dataclass
class Context:
    rules_by_tech: dict[str, list[RuleRef]] = field(default_factory=lambda: defaultdict(list))
    l2_tech: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(dict))
    l2_tactics: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(dict))
    l2s: dict[str, L2Info] = field(default_factory=dict)


def _context(db: Session) -> Context:
    ctx = Context()
    l2s = list(
        db.scalars(
            select(L2UseCase).options(
                selectinload(L2UseCase.parent),
                selectinload(L2UseCase.business_drivers),
                selectinload(L2UseCase.compliance_drivers),
                selectinload(L2UseCase.actors),
            )
        )
    )
    for l2 in l2s:
        if not l2.parent.applicable:
            continue
        ctx.l2s[l2.code] = L2Info(
            l2=l2,
            risk=l2.risk_level,
            drivers=sorted(
                [b.code for b in l2.business_drivers]
                + [f"cd:{c.id}" for c in l2.compliance_drivers]
            ),
            actors=sorted(a.name for a in l2.actors),
            boost=driver_boost(link_count(l2)),
        )
    # newest executed purple team test per rule (the result the test currently has)
    last_test: dict[int, TestCase] = {}
    q = (
        select(TestRule.l3_id, TestCase)
        .join(TestCase, TestCase.id == TestRule.test_id)
        .where(
            TestRule.l3_id.is_not(None),
            TestCase.exec_status == TestStatus.executed,
            TestCase.outcome.is_not(None),
            TestCase.executed_at.is_not(None),
        )
    )
    for l3_id, test in db.execute(q):
        cur = last_test.get(l3_id)
        if cur is None or (as_utc(test.executed_at), test.id) > (as_utc(cur.executed_at), cur.id):
            last_test[l3_id] = test
    rules = db.scalars(select(L3UseCase).options(selectinload(L3UseCase.parent)))
    for r in rules:
        l2code = r.parent.code
        if l2code not in ctx.l2s or r.lifecycle_status == Lifecycle.retired:
            continue
        info = ctx.l2s[l2code]
        # an L2 without a risk level takes the highest of its rules
        if info.l2.risk_level is None and r.risk_level and r.risk_level > (info.risk or 0):
            info.risk = r.risk_level
        tc = last_test.get(r.id)
        failed = None
        if tc is not None and tc.outcome in FAILED:
            failed = {
                "outcome": tc.outcome.value,
                "at": as_utc(tc.executed_at).date().isoformat(),
                "test_id": tc.id,
                "title": tc.title,
            }
        ref = RuleRef(r.code, r.name, r.lifecycle_status.value, l2code, failed)
        for t in attack.remap(r.attack_techniques):
            ctx.rules_by_tech[t].append(ref)
            ctx.l2_tech[l2code][t] = ctx.l2_tech[l2code].get(t, 0) + 1
            for tac in attack.tactics(t):
                ctx.l2_tactics[l2code][tac] = ctx.l2_tactics[l2code].get(tac, 0) + 1
    return ctx


def _map_l2(tid: str, tactics: list[str], ctx: Context) -> tuple[str | None, list[str]]:
    """(mapped L2 code, closest L2 codes). Mapped = rules of the L2 use the technique or its
    parent (or its sub-techniques); closest = most rules sharing a tactic."""
    par = attack.parent(tid)
    scores: dict[str, float] = {}
    for code, techs in ctx.l2_tech.items():
        s = 0.0
        for t, n in techs.items():
            if t == tid:
                s += 3 * n
            elif attack.parent(t) == par:
                s += 2 * n
        if s:
            scores[code] = s
    if scores:
        best = sorted(scores, key=lambda c: (-scores[c], c))
        return best[0], best[1:3]
    near = {code: sum(tacs.get(t, 0) for t in tactics) for code, tacs in ctx.l2_tactics.items()}
    closest = [c for c in sorted(near, key=lambda c: (-near[c], c)) if near[c] > 0][:3]
    return None, closest


def needed(tech: dict, platforms: set[str] | None) -> list[str]:
    """Data components that detect a technique on the chosen platforms (None = all)."""
    out: set[str] = set()
    for p, dcs in tech.get("dc", {}).items():
        if p == "*" or platforms is None or p in platforms:
            out.update(dcs)
    return sorted(out)


def platform_list() -> list[str]:
    seen: set[str] = set()
    for t in attack.data()["techniques"].values():
        seen.update(t.get("platforms", []))
    return sorted(seen)


def _unlock(dc: str, current: str, platforms: set[str], sources, profiles, maps) -> list[dict]:
    """How a missing or partial component could be delivered: raise a log source to what its
    preset delivers, or add a log source of a preset no log source uses yet."""
    out = []
    for ls in sources:
        prof = profiles.get(ls.id)
        key = prof.dc_preset if prof else None
        if not key or key not in PRESETS or not platforms & set(PRESETS[key]["platforms"]):
            continue
        cur = maps.get(ls.id, {}).get(dc)
        cur_lvl = cur.level.value if cur else "none"
        lvl = preset_levels(key).get(dc, "none")
        if LEVEL_POINTS[lvl] > LEVEL_POINTS[cur_lvl] and LEVEL_POINTS[lvl] > LEVEL_POINTS[current]:
            out.append(
                {
                    "kind": "raise",
                    "log_source_id": ls.id,
                    "label": ls.name,
                    "preset": key,
                    "from_level": cur_lvl,
                    "level": lvl,
                }
            )
    used = {p.dc_preset for p in profiles.values() if p.dc_preset}
    for key, p in PRESETS.items():
        if key in used or not platforms & set(p["platforms"]):
            continue
        lvl = preset_levels(key).get(dc)
        if lvl and LEVEL_POINTS[lvl] > LEVEL_POINTS[current]:
            out.append(
                {
                    "kind": "new",
                    "log_source_id": None,
                    "label": p["name"],
                    "preset": key,
                    "from_level": "none",
                    "level": lvl,
                }
            )
    out.sort(key=lambda o: (-LEVEL_POINTS[o["level"]], o["kind"] != "raise", o["label"]))
    return out


def _rules_for(tid: str, ctx: Context) -> list:
    """Rules on the technique or on its parent technique, once each."""
    rules = ctx.rules_by_tech.get(tid, []) + [
        r for r in ctx.rules_by_tech.get(attack.parent(tid), []) if attack.parent(tid) != tid
    ]
    return list({r.code: r for r in rules}.values())


def has_rule(db: Session, tid: str) -> bool:
    return bool(_rules_for(tid, _context(db)))


def snoozes(db: Session, today: date | None = None) -> dict[str, dict]:
    """Active snoozes (issue #96) by current technique ID. Expired ones (until before or on
    today) are left out; a snooze on a revoked ID follows its replacement, one on a deprecated
    or unknown ID is ignored."""
    today = today or date.today()
    from app import risk_exceptions as rx  # late: it reads the suggestions of this module

    out: dict[str, dict] = {}
    for z in db.scalars(select(SuggestionSnooze)):
        if z.until is None or z.until <= today:
            continue
        tid = attack.resolve(z.technique)
        if tid is None:
            continue
        out[tid] = {
            "technique": z.technique,
            "until": z.until.isoformat() if z.until else None,
            "reason": z.reason,
            "by": z.created_by,
            "at": as_utc(z.created_at).isoformat(),
            "exception": None,
        }
    # not applicable (PROJ-11): an exception in force sets the technique aside too
    for (_, tid), e in rx.active(db, ("technique",)).items():
        v = rx.current(e)
        out[tid] = {
            "technique": e.gap_key,
            "until": v.end_date.isoformat(),
            "reason": v.reason,
            "by": v.approved_by or v.requested_by,
            "at": as_utc(v.approved_at).isoformat(),
            "exception": e.number,
        }
    return out


def suggestions(db: Session, platforms: list[str] | None, log_source_id: int | None) -> dict:
    d = attack.data()
    dcs = components()
    tactic_names = {t["short"]: t["name"] for t in d["tactics"]}
    tactic_order = {t["short"]: i for i, t in enumerate(d["tactics"])}
    plats = set(platforms) if platforms else None
    sources = log_sources(db)
    names = {s.id: s.name for s in sources}
    maps = mappings(db)
    profiles = {p.item_id: p for p in db.scalars(select(LogSourceProfile))}
    counted = [s for s in sources if log_source_id is None or s.id == log_source_id]
    # best level per component over the counted log sources
    best: dict[str, list[tuple[str, int, str]]] = defaultdict(list)
    for s in counted:
        for dc, row in maps.get(s.id, {}).items():
            best[dc].append((row.level.value, s.id, row.note))
    ctx = _context(db)
    snoozed = snoozes(db)
    out = []
    for tid, tech in d["techniques"].items():
        tplats = set(tech.get("platforms", []))
        if plats is not None and not (tplats & plats):
            continue
        need = needed(tech, plats)
        if not need:
            continue
        comps, full, partial = [], 0, 0
        for dc in need:
            hits = sorted(best.get(dc, []), key=lambda h: -LEVEL_POINTS[h[0]])
            lvl = hits[0][0] if hits else "none"
            full += lvl == "full"
            partial += lvl == "partial"
            comps.append(
                {
                    "id": dc,
                    "name": dcs.get(dc, {}).get("name", dc),
                    "group": dcs.get(dc, {}).get("group", ""),
                    "level": lvl,
                    "sources": [
                        {"id": sid, "name": names[sid], "level": lv, "note": note}
                        for lv, sid, note in hits
                    ],
                }
            )
        points = full + partial / 2
        coverage = points / len(need)
        rules = _rules_for(tid, ctx)
        mapped, closest = _map_l2(tid, tech["tactics"], ctx)
        ref = ctx.l2s.get(mapped or (closest[0] if closest else ""), None)
        risk = ref.risk if ref and ref.risk else None
        boost = ref.boost if ref else 1.0
        failed = next((r for r in rules if r.failed), None)
        if not rules:
            state = "suggest"
        elif failed and coverage > 0:
            state = "unproven"
        else:
            state = "covered"
        unlock = []
        if plats is None:
            unlock_plats = tplats or {"*"}
        else:
            unlock_plats = tplats & plats
        for c in comps:
            if c["level"] != "full":
                opts = _unlock(c["id"], c["level"], unlock_plats, sources, profiles, maps)
                unlock.append({"component": c["id"], "options": opts[:3]})
        out.append(
            {
                "id": tid,
                "name": tech["name"],
                "parent_name": d["techniques"].get(attack.parent(tid), {}).get("name")
                if "." in tid
                else None,
                "tactics": [
                    tactic_names.get(t, t)
                    for t in sorted(tech["tactics"], key=lambda t: tactic_order.get(t, 99))
                ],
                "platforms": sorted(tplats),
                "components": comps,
                "full": full,
                "partial": partial,
                "total": len(need),
                "points": points,
                "coverage": round(coverage, 4),
                "rules": [r.__dict__ for r in rules],
                "state": state,
                "failed_rule": failed.__dict__ if failed and state == "unproven" else None,
                "l2": {"code": mapped, "name": ctx.l2s[mapped].l2.name} if mapped else None,
                "closest": [{"code": c, "name": ctx.l2s[c].l2.name} for c in closest],
                "estimated": mapped is None and ref is not None,
                "risk": risk,
                "risk_used": risk or DEFAULT_RISK,
                "drivers": ref.drivers if ref else [],
                "actors": ref.actors if ref else [],
                "boost": boost,
                "score": round(coverage * (risk or DEFAULT_RISK) / 5 * boost * 100, 1),
                "unlock": unlock,
                # only a technique without a rule counts as snoozed
                "snooze": snoozed.get(tid) if not rules else None,
            }
        )
    out.sort(key=lambda x: (-x["score"], x["id"]))
    return {
        "platforms": platform_list(),
        "log_sources": [
            {"id": s.id, "name": s.name, "mapped": len(maps.get(s.id, {}))} for s in sources
        ],
        "techniques": out,
    }


# ---------------------------------------------------------------- DeTT&CT import


class DettectError(ValueError):
    pass


def level_from_quality(q: float) -> str:
    """Average DeTT&CT data quality (0-5) -> level: 3 or more Full, 1 to <3 Partial, else none."""
    return "full" if q >= 3 else "partial" if q >= 1 else "none"


def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


# A real DeTT&CT file has a few hundred entries; the cap stops a crafted file from building
# millions of them (security audit 2026-12-13, M-1).
MAX_DETTECT_ENTRIES = 20_000


class _NoAliasLoader(yaml.SafeLoader):
    """The safe loader without anchors and aliases. DeTT&CT never writes them, and a few kB of
    aliases that point at each other expand to millions of entries ("billion laughs")."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            event = self.peek_event()
            raise yaml.composer.ComposerError(
                None, None, "YAML aliases (*name) are not allowed here", event.start_mark
            )
        return super().compose_node(parent, index)


def parse_dettect(raw: bytes) -> dict:
    """Entries of a DeTT&CT data source administration file: one per product and component."""
    try:
        doc = yaml.load(raw, Loader=_NoAliasLoader)  # noqa: S506 - a SafeLoader subclass
    except yaml.YAMLError as e:
        raise DettectError(f"Not a valid YAML file: {e}") from e
    if not isinstance(doc, dict) or not isinstance(doc.get("data_sources"), list):
        raise DettectError("Not a DeTT&CT data source administration file (no data_sources)")
    ftype = doc.get("file_type")
    if ftype and ftype != "data-source-administration":
        raise DettectError(f"This is a DeTT&CT {ftype} file, not a data source administration file")
    ids = by_name()
    entries, unknown = [], []
    for ds in doc["data_sources"]:
        if not isinstance(ds, dict):
            continue
        name = str(ds.get("data_source_name", "")).strip()
        dc = ids.get(name.lower())
        details = ds.get("data_source")
        # DeTT&CT 1.x: details as a list (one per applicable_to); older files: fields on ds
        details = _as_list(details) if details is not None else [ds]
        for det in details:
            if not isinstance(det, dict):
                continue
            dq = det.get("data_quality") or {}
            vals = [
                float(dq.get(k) or 0)
                for k in (
                    "device_completeness",
                    "data_field_completeness",
                    "timeliness",
                    "consistency",
                    "retention",
                )
            ]
            quality = round(sum(vals) / len(vals), 2) if vals else 0.0
            available = det.get("available_for_data_analytics", True) is not False
            level = level_from_quality(quality) if available else "none"
            applies = ", ".join(str(a) for a in _as_list(det.get("applicable_to")))
            comment = str(det.get("comment") or "").strip()
            for product in _as_list(det.get("products")) or ["(no product)"]:
                if len(entries) + len(unknown) >= MAX_DETTECT_ENTRIES:
                    raise DettectError(
                        f"The file has more than {MAX_DETTECT_ENTRIES} entries; "
                        "is this a DeTT&CT data source administration file?"
                    )
                if not dc:
                    unknown.append(name)
                    continue
                entries.append(
                    {
                        "product": str(product).strip(),
                        "component": dc,
                        "component_name": components()[dc]["name"],
                        "quality": quality,
                        "level": level,
                        "applicable_to": applies,
                        "comment": comment[:500],
                    }
                )
    if not entries and not unknown:
        raise DettectError("The file contains no data sources")
    return {
        "name": str(doc.get("name") or ""),
        "version": str(doc.get("version") or ""),
        "entries": entries,
        "unknown": sorted(set(unknown)),
    }


def auto_assign(db: Session, products: list[str]) -> dict[str, int | None]:
    """Match DeTT&CT products to log sources by name (case and spacing ignored, either name
    contained in the other)."""
    norm = lambda s: " ".join(s.lower().replace("-", " ").split())  # noqa: E731
    sources = [(s.id, norm(s.name)) for s in log_sources(db)]
    out = {}
    for p in products:
        n = norm(p)
        exact = [i for i, s in sources if s == n]
        part = [i for i, s in sources if len(n) >= 4 and len(s) >= 4 and (n in s or s in n)]
        out[p] = (exact or part or [None])[0]
    return out


def dettect_note(e: dict) -> str:
    bits = [e.get("comment", ""), f"DeTT&CT quality {e['quality']:.1f}", e.get("applicable_to", "")]
    return " · ".join(b for b in bits if b)[:2000]


def plan(db: Session, entries: list[dict], assign: dict[str, int | None]) -> dict:
    """What a merge would do: new, identical (skipped), conflicts and unassigned entries.
    Entries of one log source and component are merged first (the higher level wins)."""
    maps = mappings(db)
    names = {s.id: s.name for s in log_sources(db)}
    merged: dict[tuple[int, str], dict] = {}
    skipped = []
    for e in entries:
        ls = assign.get(e["product"])
        if not ls or ls not in names:
            skipped.append(e)
            continue
        if e["level"] == "none":
            skipped.append(e)
            continue
        key = (ls, e["component"])
        if key not in merged or LEVEL_POINTS[e["level"]] > LEVEL_POINTS[merged[key]["level"]]:
            merged[key] = e
    new, same, conflicts = [], [], []
    for (ls, dc), e in sorted(merged.items(), key=lambda kv: (names[kv[0][0]], kv[0][1])):
        mine = maps.get(ls, {}).get(dc)
        row = {
            "key": f"{ls}:{dc}",
            "log_source_id": ls,
            "log_source": names[ls],
            "component": dc,
            "component_name": components().get(dc, {}).get("name", dc),
            "imported": {"level": e["level"], "note": dettect_note(e)},
        }
        if mine is None:
            new.append(row)
        elif mine.level.value == e["level"]:
            same.append(row)
        else:
            row["mine"] = {"level": mine.level.value, "note": mine.note}
            conflicts.append(row)
    return {"new": new, "identical": same, "conflicts": conflicts, "skipped": len(skipped)}
