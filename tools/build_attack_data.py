#!/usr/bin/env python3
"""Developer tool: compile MITRE ATT&CK Enterprise STIX into the compact offline files Cyber7 ships with.

    python tools/build_attack_data.py enterprise-attack.json
Source: https://github.com/mitre-attack/attack-stix-data (ATT&CK(R) is (c) The MITRE Corporation, used under the ATT&CK Terms of Use).
Writes backend/kb/attack.json (lookup database) and backend/kb/attack_enterprise.md (retrieval text for RAG).
"""
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

src = Path(sys.argv[1])
out_dir = Path(__file__).resolve().parent.parent / "backend" / "kb"
d = json.loads(src.read_text("utf-8"))
objs = {o["id"]: o for o in d["objects"]}
version = next((o.get("x_mitre_version") for o in objs.values() if o["type"] == "x-mitre-collection"), "")


def ext_id(o):
    for r in o.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id", "")
    return ""


def clean(t, n=None):
    t = re.sub(r"\(Citation:[^)]*\)", "", t or "")
    t = re.sub(r"\[([^\]]+)\]\(https?://[^)]+\)", r"\1", t)
    t = re.sub(r"<code>|</code>", "`", t)
    t = re.sub(r"\s+", " ", t).strip()
    if n and len(t) > n:
        t = t[:n].rsplit(" ", 1)[0] + "…"
    return t


alive = lambda o: not o.get("revoked") and not o.get("x_mitre_deprecated")
tactics = {o["x_mitre_shortname"]: {"id": ext_id(o), "name": o["name"]} for o in objs.values() if o["type"] == "x-mitre-tactic"}
techs = {o["id"]: o for o in objs.values() if o["type"] == "attack-pattern" and alive(o)}
mitig, groups, soft, detect = defaultdict(list), defaultdict(set), defaultdict(set), defaultdict(list)
for r in d["objects"]:
    if r["type"] != "relationship" or r.get("revoked") or r["target_ref"] not in techs:
        continue
    s = objs.get(r["source_ref"])
    if not s or not alive(s):
        continue
    t, rt = s["type"], r["relationship_type"]
    if rt == "mitigates" and t == "course-of-action":
        mitig[r["target_ref"]].append((s["name"], clean(r.get("description"), 170)))
    elif rt == "uses" and t == "intrusion-set":
        groups[r["target_ref"]].add(s["name"])
    elif rt == "uses" and t in ("malware", "tool"):
        soft[r["target_ref"]].add(s["name"])
    elif rt == "detects" and t == "x-mitre-detection-strategy":
        an = [objs[a] for a in s.get("x_mitre_analytic_refs", []) if a in objs]
        txt = " ".join(clean(a.get("description"), 260) for a in an[:1])
        detect[r["target_ref"]].append({"strategy": s["name"], "note": txt})

db = {"version": version, "tactics": tactics, "techniques": {}}
md = [f"# MITRE ATT&CK Enterprise v{version}\n# ATT&CK(R) is (c) The MITRE Corporation (attack.mitre.org), used under the ATT&CK Terms of Use.\n"]
for oid, o in sorted(techs.items(), key=lambda kv: ext_id(kv[1])):
    tid = ext_id(o)
    if not tid:
        continue
    tac = [p["phase_name"] for p in o.get("kill_chain_phases", [])]
    rec = {
        "id": tid, "name": o["name"], "tactics": tac, "platforms": o.get("x_mitre_platforms", []),
        "sub": bool(o.get("x_mitre_is_subtechnique")), "description": clean(o.get("description"), 1100),
        "mitigations": [{"name": n, "how": h} for n, h in mitig[oid][:6]],
        "groups": sorted(groups[oid])[:10], "software": sorted(soft[oid])[:10], "detection": detect[oid][:2],
    }
    db["techniques"][tid] = rec
    md.append(f"### {tid} {o['name']}")
    md.append(f"Tactics: {', '.join(tac)}. Platforms: {', '.join(rec['platforms'])}.")
    md.append(rec["description"][:700])
    if rec["detection"]:
        md.append("Detection: " + rec["detection"][0]["strategy"] + (" - " + rec["detection"][0]["note"][:240] if rec["detection"][0]["note"] else ""))
    if rec["mitigations"]:
        md.append("Mitigations: " + "; ".join(m["name"] for m in rec["mitigations"][:5]))
    if rec["groups"]:
        md.append("Used by: " + ", ".join(rec["groups"][:6]))
    md.append("")
(out_dir / "attack.json").write_text(json.dumps(db, ensure_ascii=False, separators=(",", ":")), "utf-8")
(out_dir / "attack_enterprise.md").write_text("\n".join(md), "utf-8")
print(len(db["techniques"]), "techniques;", (out_dir / "attack.json").stat().st_size // 1024, "KB json;", (out_dir / "attack_enterprise.md").stat().st_size // 1024, "KB md; version", version)
