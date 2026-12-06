"""Rebuild enterprise.json from MITRE's STIX bundle.

    python -m app.attack_data.update [path-or-url-to-enterprise-attack.json]

Default source: https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
Keeps only what the app needs: tactics in matrix order, current techniques with their tactics,
platforms and the data components that detect them, revoked IDs with their replacement,
deprecated IDs and the data components (grouped by their former ATT&CK data source).

Data components per technique: ATT&CK v18+ links a technique to detection strategies, each with
analytics per platform that name log sources of data components. Older bundles link data
components to techniques directly ("detects"); both are read.
"""

import json
import sys
from pathlib import Path

import httpx

URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
OUT = Path(__file__).with_name("enterprise.json")


def _ext(o: dict) -> str | None:
    for r in o.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id")
    return None


# Data components that do not start with the name of a former ATT&CK data source
DC_GROUP_FALLBACK = {
    "Network Connection Creation": "Network Traffic",
    "Active DNS": "Domain Name",
    "Passive DNS": "Domain Name",
    "Domain Registration": "Domain Name",
    "Host Status": "Sensor Health",
    "OS API Execution": "Process",
    "Response Content": "Internet Scan",
    "Response Metadata": "Internet Scan",
    "Malware Content": "Malware Repository",
    "Malware Metadata": "Malware Repository",
    "Social Media": "Persona",
}


# Former ATT&CK data sources (deprecated in v18), used to group data components when a bundle
# no longer carries them
DATA_SOURCES = (
    "Active Directory",
    "Application Log",
    "Certificate",
    "Cloud Service",
    "Cloud Storage",
    "Cluster",
    "Command",
    "Container",
    "Domain Name",
    "Drive",
    "Driver",
    "File",
    "Firewall",
    "Firmware",
    "Group",
    "Image",
    "Instance",
    "Internet Scan",
    "Kernel",
    "Logon Session",
    "Malware Repository",
    "Module",
    "Named Pipe",
    "Network Share",
    "Network Traffic",
    "Persona",
    "Pod",
    "Process",
    "Scheduled Job",
    "Script",
    "Sensor Health",
    "Service",
    "Snapshot",
    "User Account",
    "Volume",
    "Web Credential",
    "Windows Registry",
    "WMI",
)


def _short(text: str, limit: int = 220) -> str:
    """First paragraph of a description, without Markdown links and citations."""
    import re

    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    first = text.strip().split("\n")[0].strip()
    first = re.sub(r"\s*(For e|E)xamples?:?\s*$", "", first).rstrip(" :")
    return first if len(first) <= limit else first[: limit - 1].rsplit(" ", 1)[0] + "…"


def _active(o: dict) -> bool:
    return not o.get("revoked") and not o.get("x_mitre_deprecated")


def data_components(objs: list[dict]) -> tuple[dict, dict]:
    """({DC id: {name, description, group}}, {stix id: DC id})"""
    sources = sorted(
        {o["name"] for o in objs if o["type"] == "x-mitre-data-source"} | set(DATA_SOURCES),
        key=len,
        reverse=True,
    )
    by_ref = {o["id"]: o for o in objs if o["type"] == "x-mitre-data-source"}
    out, ids = {}, {}
    for o in objs:
        if o["type"] != "x-mitre-data-component" or not _active(o) or not (dc := _ext(o)):
            continue
        name = o["name"]
        group = (
            by_ref[o["x_mitre_data_source_ref"]]["name"]
            if o.get("x_mitre_data_source_ref") in by_ref
            else DC_GROUP_FALLBACK.get(name)
            or next((s for s in sources if name.lower().startswith(s.lower())), "Other")
        )
        out[dc] = {"name": name, "description": _short(o.get("description", "")), "group": group}
        ids[o["id"]] = dc
    return dict(sorted(out.items(), key=lambda kv: (kv[1]["group"], kv[1]["name"]))), ids


def detections(objs: list[dict], by_id: dict, dc_ids: dict) -> dict[str, dict[str, set]]:
    """stix id of a technique -> {platform: {DC ids}}; platform "*" = any platform."""
    out: dict[str, dict[str, set]] = {}
    for r in objs:
        if r["type"] != "relationship" or r["relationship_type"] != "detects":
            continue
        src = by_id.get(r["source_ref"])
        if src is None or not _active(src):
            continue
        per = out.setdefault(r["target_ref"], {})
        if src["type"] == "x-mitre-data-component" and src["id"] in dc_ids:
            per.setdefault("*", set()).add(dc_ids[src["id"]])
        elif src["type"] == "x-mitre-detection-strategy":
            for ref in src.get("x_mitre_analytic_refs", []):
                an = by_id.get(ref)
                if an is None or not _active(an):
                    continue
                dcs = {
                    dc_ids[x["x_mitre_data_component_ref"]]
                    for x in an.get("x_mitre_log_source_references", [])
                    if x.get("x_mitre_data_component_ref") in dc_ids
                }
                for p in an.get("x_mitre_platforms") or ["*"]:
                    per.setdefault(p, set()).update(dcs)
    return out


def build(bundle: dict) -> dict:
    objs = bundle["objects"]
    by_id = {o["id"]: o for o in objs}
    dcs, dc_ids = data_components(objs)
    detected = detections(objs, by_id, dc_ids)
    matrix = next(o for o in objs if o["type"] == "x-mitre-matrix" and not o.get("revoked"))
    tactics = [
        {"id": _ext(by_id[r]), "short": by_id[r]["x_mitre_shortname"], "name": by_id[r]["name"]}
        for r in matrix["tactic_refs"]
    ]
    rev_rel = {
        r["source_ref"]: r["target_ref"]
        for r in objs
        if r["type"] == "relationship" and r["relationship_type"] == "revoked-by"
    }
    techniques, revoked, deprecated = {}, {}, {}
    for o in objs:
        if o["type"] != "attack-pattern" or not (tid := _ext(o)):
            continue
        if o.get("revoked"):
            if target := by_id.get(rev_rel.get(o["id"], "")):
                revoked[tid] = _ext(target)
        elif o.get("x_mitre_deprecated"):
            deprecated[tid] = o["name"]
        else:
            techniques[tid] = {
                "name": o["name"],
                "tactics": [
                    p["phase_name"]
                    for p in o.get("kill_chain_phases", [])
                    if p["kill_chain_name"] == "mitre-attack"
                ],
                "platforms": sorted(o.get("x_mitre_platforms", [])),
                "dc": {p: sorted(v) for p, v in sorted(detected.get(o["id"], {}).items()) if v},
            }

    def final(t: str) -> str:
        for _ in range(10):
            if t not in revoked:
                break
            t = revoked[t]
        return t

    return {
        "version": matrix.get("modified", "")[:10],
        "source": "MITRE ATT&CK Enterprise, github.com/mitre/cti enterprise-attack.json",
        "tactics": tactics,
        "techniques": dict(sorted(techniques.items())),
        "revoked": {k: final(v) for k, v in sorted(revoked.items())},
        "deprecated": dict(sorted(deprecated.items())),
        "data_components": dcs,
    }


def fetch(url: str = URL) -> dict:
    return httpx.get(url, timeout=300, follow_redirects=True).raise_for_status().json()


def main() -> None:
    src = sys.argv[1] if len(sys.argv) > 1 else URL
    bundle = fetch(src) if src.startswith("http") else json.loads(Path(src).read_text())
    data = build(bundle)
    OUT.write_text(json.dumps(data, separators=(",", ":")))
    print(
        f"ATT&CK {data['version']}: {len(data['techniques'])} techniques, "
        f"{len(data['revoked'])} revoked, {len(data['data_components'])} data components"
    )


if __name__ == "__main__":
    main()
