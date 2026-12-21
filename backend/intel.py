"""Cyber7 threat intelligence: offline MITRE ATT&CK lookup + cached NVD CVE lookup."""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class AttackDB:
    def __init__(self, path: Path):
        self.techniques: Dict[str, Dict[str, Any]] = {}
        self.tactics: Dict[str, Dict[str, str]] = {}
        self.version = ""
        try:
            d = json.loads(path.read_text("utf-8"))
            self.techniques, self.tactics, self.version = d["techniques"], d["tactics"], d.get("version", "")
        except Exception:
            pass
        self._idx = {tid: re.findall(r"[a-z0-9]+", (t["name"] + " " + t["description"]).lower()) for tid, t in self.techniques.items()}

    def ids(self):
        return self.techniques.keys()

    def get(self, tid: str) -> Optional[Dict[str, Any]]:
        return self.techniques.get((tid or "").upper().strip())

    def search(self, q: str, limit: int = 12) -> List[Dict[str, Any]]:
        q = (q or "").strip()
        if not q:
            return []
        if re.fullmatch(r"(?i)T\d{4}(\.\d{3})?", q):
            t = self.get(q)
            hits = [t] if t else []
            if not hits:
                hits = [t for tid, t in self.techniques.items() if tid.startswith(q.upper())][:limit]
            return [self.brief(t) for t in hits]
        words = [w for w in re.findall(r"[a-z0-9]+", q.lower()) if len(w) > 2]
        scored = []
        for tid, t in self.techniques.items():
            name = t["name"].lower()
            toks = self._idx[tid]
            s = sum((6 if w in name else 0) + min(toks.count(w), 4) for w in words)
            if s:
                scored.append((s - (0.5 if t["sub"] else 0), tid))
        scored.sort(reverse=True)
        return [self.brief(self.techniques[tid]) for _, tid in scored[:limit]]

    @staticmethod
    def brief(t: Dict[str, Any]) -> Dict[str, Any]:
        return {"id": t["id"], "name": t["name"], "tactics": t["tactics"], "platforms": t["platforms"], "summary": t["description"][:260]}

    def text(self, tid: str, max_chars: int = 900) -> str:
        t = self.get(tid)
        if not t:
            return f"{tid}: not found in bundled ATT&CK v{self.version}."
        parts = [f"{t['id']} {t['name']} | tactics: {', '.join(t['tactics'])} | platforms: {', '.join(t['platforms'])}", t["description"][:520]]
        if t["detection"]:
            parts.append("Detection: " + t["detection"][0]["strategy"])
        if t["mitigations"]:
            parts.append("Mitigations: " + "; ".join(m["name"] for m in t["mitigations"][:4]))
        if t["groups"]:
            parts.append("Groups: " + ", ".join(t["groups"][:5]))
        return "\n".join(parts)[:max_chars]


class CveClient:
    """NVD API 2.0 with an on-disk cache so previously seen CVEs still resolve offline."""

    def __init__(self, cache_file: Path, ttl: int = 7 * 86400):
        self.cache_file, self.ttl = cache_file, ttl
        try:
            self.cache: Dict[str, Any] = json.loads(cache_file.read_text("utf-8"))
        except Exception:
            self.cache = {}

    def _save(self):
        try:
            tmp = self.cache_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.cache), "utf-8")
            os.replace(tmp, self.cache_file)
        except OSError:
            pass

    @staticmethod
    def parse(item: Dict[str, Any]) -> Dict[str, Any]:
        c = item.get("cve", item)
        desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        metric = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if c.get("metrics", {}).get(key):
                m = c["metrics"][key][0]["cvssData"]
                metric = {"version": m.get("version"), "score": m.get("baseScore"), "severity": m.get("baseSeverity") or c["metrics"][key][0].get("baseSeverity"), "vector": m.get("vectorString")}
                break
        cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", []) if d["value"].startswith("CWE")})
        return {
            "id": c.get("id"), "description": desc, "cvss": metric, "cwe": cwes, "published": c.get("published"), "modified": c.get("lastModified"),
            "kev": bool(c.get("cisaExploitAdd")), "kev_name": c.get("cisaVulnerabilityName"), "kev_due": c.get("cisaActionDue"),
            "references": [r["url"] for r in c.get("references", [])[:6]], "status": c.get("vulnStatus"),
        }

    async def lookup(self, cve_id: str) -> Dict[str, Any]:
        cid = (cve_id or "").strip().upper()
        if not CVE_RE.match(cid):
            raise ValueError("Invalid CVE id (expected CVE-YYYY-NNNN).")
        hit = self.cache.get(cid)
        if hit and time.time() - hit["t"] < self.ttl:
            return {**hit["d"], "source": "cache"}
        headers = {"apiKey": os.environ["NVD_API_KEY"]} if os.getenv("NVD_API_KEY") else {}
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=6.0), follow_redirects=False) as c:
                r = await c.get(NVD_URL, params={"cveId": cid}, headers=headers)
            if r.status_code == 404 or (r.status_code == 200 and not r.json().get("vulnerabilities")):
                raise LookupError(f"{cid} not found in NVD.")
            r.raise_for_status()
            d = self.parse(r.json()["vulnerabilities"][0])
        except LookupError:
            raise
        except (httpx.HTTPError, ValueError, KeyError, IndexError) as e:
            if hit:
                return {**hit["d"], "source": "stale-cache"}
            raise ConnectionError(f"NVD unreachable ({type(e).__name__}). Working offline? Cached CVEs still resolve.")
        self.cache[cid] = {"t": time.time(), "d": d}
        self._save()
        return {**d, "source": "nvd"}

    @staticmethod
    def text(d: Dict[str, Any], max_chars: int = 800) -> str:
        cv = d.get("cvss") or {}
        s = [f"{d['id']} | CVSS {cv.get('version', '?')}: {cv.get('score', 'n/a')} {cv.get('severity', '')} {cv.get('vector', '')}".strip()]
        if d.get("kev"):
            s.append(f"CISA KEV: actively exploited ({d.get('kev_name')}), remediation due {d.get('kev_due')}")
        if d.get("cwe"):
            s.append("Weakness: " + ", ".join(d["cwe"]))
        s.append(d.get("description", "")[:520])
        return "\n".join(s)[:max_chars]
