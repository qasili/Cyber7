"""Cyber7 workspace: engagement metadata + findings, stored as one JSON file, exportable as a report."""
from __future__ import annotations

import html
import json
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]
STATUSES = ["Open", "Confirmed", "Fixed", "Accepted risk"]
_FIELDS = {"title": 200, "severity": 20, "status": 20, "asset": 300, "cvss_vector": 120, "description": 20000, "evidence": 20000, "remediation": 10000, "source": 40}


class Workspace:
    def __init__(self, path: Path):
        self.path, self.lock = path, threading.RLock()
        self.data: Dict[str, Any] = {"meta": {"name": "", "client": "", "tester": "", "scope": ""}, "findings": []}
        try:
            d = json.loads(path.read_text("utf-8"))
            self.data["meta"].update(d.get("meta", {}))
            self.data["findings"] = d.get("findings", [])
        except Exception:
            pass

    def _save(self):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=1), "utf-8")
        os.replace(tmp, self.path)

    # ------------------------------------------------------------------ meta
    def meta(self) -> Dict[str, str]:
        return dict(self.data["meta"])

    def set_meta(self, **kw) -> Dict[str, str]:
        with self.lock:
            for k in ("name", "client", "tester", "scope"):
                if k in kw and kw[k] is not None:
                    self.data["meta"][k] = str(kw[k])[:20000 if k == "scope" else 200]
            self._save()
            return self.meta()

    # -------------------------------------------------------------- findings
    @staticmethod
    def _clean(f: Dict[str, Any]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, n in _FIELDS.items():
            if k in f and f[k] is not None:
                out[k] = str(f[k])[:n]
        if "severity" in out and out["severity"] not in SEVERITIES:
            out["severity"] = "Info"
        if "status" in out and out["status"] not in STATUSES:
            out["status"] = "Open"
        if "cvss_score" in f:
            try:
                out["cvss_score"] = max(0.0, min(10.0, float(f["cvss_score"])))
            except (TypeError, ValueError):
                pass
        if "attack_ids" in f:
            out["attack_ids"] = [str(x).upper()[:12] for x in (f["attack_ids"] or [])][:20]
        return out

    def list(self) -> List[Dict[str, Any]]:
        with self.lock:
            order = {s: i for i, s in enumerate(SEVERITIES)}
            return sorted(self.data["findings"], key=lambda f: (order.get(f.get("severity"), 9), f.get("created", 0)))

    def add(self, f: Dict[str, Any]) -> Dict[str, Any]:
        with self.lock:
            rec = {"id": uuid.uuid4().hex[:10], "title": "Untitled finding", "severity": "Medium", "status": "Open", "asset": "", "cvss_vector": "", "cvss_score": None,
                   "attack_ids": [], "description": "", "evidence": "", "remediation": "", "source": "manual", "created": time.time(), "updated": time.time()}
            rec.update(self._clean(f))
            self.data["findings"].append(rec)
            self._save()
            return rec

    def update(self, fid: str, f: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self.lock:
            for rec in self.data["findings"]:
                if rec["id"] == fid:
                    rec.update(self._clean(f))
                    rec["updated"] = time.time()
                    self._save()
                    return rec
        return None

    def delete(self, fid: str) -> bool:
        with self.lock:
            n = len(self.data["findings"])
            self.data["findings"] = [f for f in self.data["findings"] if f["id"] != fid]
            if len(self.data["findings"]) != n:
                self._save()
                return True
        return False

    # ----------------------------------------------------------------- report
    def markdown(self) -> str:
        m, fs = self.meta(), self.list()
        counts = {s: sum(1 for f in fs if f["severity"] == s) for s in SEVERITIES}
        o = [f"# {m['name'] or 'Security assessment'} - Report", ""]
        o += [f"- **Client:** {m['client'] or '-'}", f"- **Tester:** {m['tester'] or '-'}", f"- **Date:** {time.strftime('%Y-%m-%d')}", ""]
        o += ["## Scope", "", "```", (m["scope"] or "(not defined)").strip(), "```", "", "## Summary", "", "| Severity | Findings |", "|---|---|"]
        o += [f"| {s} | {counts[s]} |" for s in SEVERITIES]
        o += ["", "## Findings", ""]
        for i, f in enumerate(fs, 1):
            o += [f"### {i}. {f['title']}", "", f"**Severity:** {f['severity']}" + (f" (CVSS {f['cvss_score']})" if f.get("cvss_score") is not None else "") + f"  |  **Status:** {f['status']}"]
            if f.get("cvss_vector"):
                o.append(f"**Vector:** `{f['cvss_vector']}`")
            if f.get("asset"):
                o.append(f"**Asset:** {f['asset']}")
            if f.get("attack_ids"):
                o.append("**ATT&CK:** " + ", ".join(f["attack_ids"]))
            o.append("")
            for lbl, key in (("Description", "description"), ("Evidence", "evidence"), ("Remediation", "remediation")):
                if f.get(key):
                    o += [f"**{lbl}**", "", f[key].strip(), ""]
        if not fs:
            o.append("_No findings recorded._")
        return "\n".join(o)

    def html(self) -> str:
        e = lambda x: html.escape(str(x or ""))
        m, fs = self.meta(), self.list()
        col = {"Critical": "#b91c1c", "High": "#c2410c", "Medium": "#b45309", "Low": "#1d4ed8", "Info": "#475569"}
        body = [f"<h1>{e(m['name'] or 'Security assessment')} - Report</h1>", f"<p>Client: <b>{e(m['client'] or '-')}</b> &middot; Tester: <b>{e(m['tester'] or '-')}</b> &middot; {time.strftime('%Y-%m-%d')}</p>",
                f"<h2>Scope</h2><pre>{e(m['scope'] or '(not defined)')}</pre>", "<h2>Findings</h2>"]
        for i, f in enumerate(fs, 1):
            body.append(f"<section><h3>{i}. {e(f['title'])} <span class='sev' style='background:{col.get(f['severity'], '#475569')}'>{e(f['severity'])}</span></h3>")
            meta = [f"Status: {e(f['status'])}"] + ([f"CVSS {e(f['cvss_score'])} <code>{e(f['cvss_vector'])}</code>"] if f.get("cvss_score") is not None else []) + ([f"Asset: {e(f['asset'])}"] if f.get("asset") else []) + ([f"ATT&amp;CK: {e(', '.join(f['attack_ids']))}"] if f.get("attack_ids") else [])
            body.append("<p class='meta'>" + " &middot; ".join(meta) + "</p>")
            for lbl, key in (("Description", "description"), ("Evidence", "evidence"), ("Remediation", "remediation")):
                if f.get(key):
                    body.append(f"<h4>{lbl}</h4><pre>{e(f[key])}</pre>")
            body.append("</section>")
        css = ("body{font:15px/1.5 system-ui,Segoe UI,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#111}h1{border-bottom:3px solid #111}"
               "pre{white-space:pre-wrap;background:#f4f4f5;padding:.7rem;border-radius:6px}.sev{color:#fff;font-size:.7rem;padding:2px 8px;border-radius:99px;vertical-align:middle}"
               ".meta{color:#555}section{break-inside:avoid;border-top:1px solid #ddd;margin-top:1.2rem}")
        return f"<!doctype html><meta charset='utf-8'><title>{e(m['name'] or 'Report')}</title><style>{css}</style>" + "".join(body)
