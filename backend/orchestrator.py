"""Cyber7 orchestration engine.

    validate -> extract entities -> run auto-tools -> retrieve (BM25) -> screen/redact ->
    for each target in the plan [online provider, local GGUF]: size prompt to that model -> call -> fall back on failure

Auto-tools are deterministic (no model needed), so they work identically with a 1B local model and a hosted one:
ATT&CK IDs and CVEs are looked up, encoded blobs are decoded, IOCs/hashes/JWTs/headers are parsed. Their results are
handed to the model as data and shown to the user in the pipeline trace.
Copyright (c) 2026 Emmanuel Asili Asamoah. MIT License.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import providers
import tools
from findings import Workspace
from intel import AttackDB, CveClient
from local_llm import LocalModelManager
from playbooks import MODES, build_system_prompt, build_user_turn
from rag import KnowledgeBase
from security import injection_flags, mask_sensitive

log = logging.getLogger("cyber7.orchestrator")
_JWT = re.compile(r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*")
_B64BLOB = re.compile(r"(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_\-]{40,}={0,2}(?![A-Za-z0-9+/=_\-])")
_HDR_LINE = re.compile(r"^[A-Za-z][A-Za-z0-9\-]{1,40}:\s?\S", re.M)


class OrchestratorError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


@dataclass
class Budget:
    context_chars: int
    evidence_chars: int
    tool_chars: int
    history_turns: int
    max_tokens: int


class Orchestrator:
    def __init__(self, kb: KnowledgeBase, local: LocalModelManager, attack: AttackDB, cve: CveClient, workspace: Workspace,
                 top_k: int = 4, max_context_chars: int = 3500, max_history_turns: int = 6, local_max_tokens: int = 1024):
        self.kb, self.local, self.attack, self.cve, self.ws = kb, local, attack, cve, workspace
        self.top_k, self.max_context_chars, self.max_history = top_k, max_context_chars, max_history_turns
        self.local_max_tokens = local_max_tokens

    # --------------------------------------------------------------- planning
    def plan(self, provider: str, fallback_local: bool) -> List[str]:
        steps = [provider]
        if fallback_local and provider in providers.PROVIDERS and provider != "local" and self.local.has_active():
            steps.append("local")
        return steps

    def budget(self, target: str) -> Budget:
        if target != "local":
            return Budget(self.max_context_chars, 12000, 4500, self.max_history, 2000)
        n_ctx = self.local.n_ctx()
        max_tok = max(128, min(self.local_max_tokens, n_ctx // 3))
        room = max(0, n_ctx - max_tok - 900)
        return Budget(min(self.max_context_chars, room), max(400, room), max(300, room), 1 if n_ctx < 3000 else 3 if n_ctx < 6000 else self.max_history, max_tok)

    # -------------------------------------------------------------- auto-tools
    async def run_tools(self, message: str, evidence: str, enabled: bool) -> List[Dict[str, Any]]:
        """Each result: name, label, ok, text (for the model, unmasked), summary (for the UI)."""
        if not enabled:
            return []
        raw = f"{message}\n{evidence}"
        out: List[Dict[str, Any]] = []
        t0 = time.perf_counter()

        def add(name, label, text, summary, ok=True):
            out.append({"name": name, "label": label, "ok": ok, "text": text, "summary": summary, "ms": int((time.perf_counter() - t0) * 1000)})

        iocs = tools.extract_iocs(raw)
        for tid in iocs["attack"][:6]:
            t = self.attack.get(tid)
            add("attack", tid, self.attack.text(tid), f"{tid} {t['name']}" if t else f"{tid} unknown", ok=bool(t))
        cves = iocs["cve"][:3]
        if cves:
            res = await asyncio.gather(*(self.cve.lookup(c) for c in cves), return_exceptions=True)
            for c, r in zip(cves, res):
                if isinstance(r, Exception):
                    add("cve", c, f"{c}: lookup failed ({r}). Do not guess its details.", f"{c} lookup failed", ok=False)
                else:
                    sc = (r.get("cvss") or {}).get("score")
                    add("cve", c, CveClient.text(r), f"{c} CVSS {sc if sc is not None else 'n/a'}{' KEV' if r.get('kev') else ''} ({r['source']})")
        # artefact parsers
        for tok in dict.fromkeys(_JWT.findall(raw)).keys():
            try:
                j = tools.jwt_inspect(tok)
                issues = "; ".join(f"[{i['severity']}] {i['issue']}" for i in j["issues"]) or "no obvious issues"
                add("jwt", "JWT", f"JWT header={j['header']} claims={ {k: v for k, v in list(j['payload'].items())[:12]} } issues: {issues}", f"JWT alg={j['header'].get('alg')} · {len(j['issues'])} issue(s)")
            except ValueError:
                pass
            break
        hdr_src = evidence if evidence.strip() else message
        if (re.match(r"\s*HTTP/\d", hdr_src) or len(_HDR_LINE.findall(hdr_src)) >= 4) and re.search(r"(?i)^(server|content-type|set-cookie|strict-transport|content-security)", hdr_src, re.M):
            try:
                a = tools.audit_headers(hdr_src)
                bad = [f"{c['header']}: {c['detail']}" for c in a["checks"] if c["status"] in ("fail", "warn")]
                add("headers", "HTTP headers", f"Header audit score {a['score']}% grade {a['grade']}. Problems: " + " | ".join(bad[:12]), f"headers {a['grade']} ({a['score']}%) · {len(bad)} issue(s)")
            except ValueError:
                pass
        decoded = None
        for m in _B64BLOB.finditer(raw):
            d = tools.decode_layers(m.group(0))
            if d["layers"] and d["is_text"]:
                decoded = d
                break
        if decoded is None:
            ps = re.search(r"(?i)-e(?:nc(?:odedcommand)?)?\s+['\"]?[A-Za-z0-9+/=]{16,}", raw)
            if ps:
                d = tools.decode_layers(ps.group(0))
                decoded = d if d["layers"] and d["is_text"] else None
        if decoded:
            chain = " -> ".join(s["method"] for s in decoded["steps"])
            add("decode", "Decoded payload", f"Decoded ({chain}):\n{decoded['final'][:1500]}", f"decoded {decoded['layers']} layer(s): {chain}")
        iocs = tools.extract_iocs(raw + "\n" + (decoded["final"] if decoded else ""))
        parts = [f"{k}: {', '.join(v[:8])}" for k, v in iocs.items() if k in ("ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "sha512") and v]
        if parts:
            safe = [tools.defang(p) if p.startswith(("domain", "url", "ipv", "email")) else p for p in parts]
            add("ioc", "Indicators", "Extracted indicators (defanged for safety): " + "; ".join(safe),
                "IOCs: " + ", ".join(f"{k} {n}" for k, n in iocs["counts"].items() if k not in ("attack", "cve")))
        for h in (iocs["sha256"] + iocs["sha1"] + iocs["md5"])[:1]:
            add("hashid", "Hash type", f"{h} matches: " + ", ".join(c["type"] for c in tools.hash_identify(h)["candidates"][:3]), f"hash {len(h)} chars")
        return out

    # --------------------------------------------------------------- building
    @staticmethod
    def _fit(blocks: List[str], limit: int) -> str:
        out, used = [], 0
        for b in blocks:
            if used + len(b) > limit:
                room = limit - used
                if room > 200:
                    out.append(b[:room] + " […]")
                break
            out.append(b)
            used += len(b)
        return "\n\n".join(out)

    def retrieve(self, req, tool_results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        extra = " ".join(t["label"] for t in tool_results if t["name"] == "attack")
        extra += " " + " ".join(self.attack.get(t["label"])["name"] for t in tool_results if t["name"] == "attack" and self.attack.get(t["label"]))
        return self.kb.search(f"{req.message} {req.action} {req.evidence[:500]} {extra}", k=self.top_k)

    def build(self, req, hits, tool_results, b: Budget, flags_ref: List[str]) -> Tuple[str, List[Dict[str, str]], List[Dict[str, Any]]]:
        mk = lambda s: mask_sensitive(s)
        kept: List[Dict[str, Any]] = []
        blocks = []
        for h in hits:
            blocks.append(f"[{h['source']} | {h['heading']}]\n{h['text']}")
            kept.append(h)
        context = self._fit(blocks, b.context_chars)
        if len(context) < sum(len(x) for x in blocks):
            kept = kept[: max(1, len(context.split("\n\n")))] if context else []
        tool_text = self._fit([mk(t["text"]) for t in tool_results if t["text"]], b.tool_chars)
        evidence = mk(req.evidence)[: b.evidence_chars]
        history = [{"role": t.role, "content": mk(t.content)} for t in req.history[-b.history_turns * 2:]]
        while history and history[0]["role"] != "user":
            history.pop(0)
        user = build_user_turn(mk(req.message), req.action, req.mode, tool_text, context if req.use_kb else "", evidence)
        system = build_system_prompt(req.mode, self.ws.meta().get("scope", ""))
        return system, history + [{"role": "user", "content": user}], (kept if req.use_kb else [])

    # -------------------------------------------------------------------- run
    async def run(self, req, client_key: Optional[str]) -> Dict[str, Any]:
        if req.mode not in MODES:
            raise OrchestratorError("Unknown mode.", 400)
        if req.action and req.action not in MODES[req.mode]["actions"]:
            raise OrchestratorError("Unknown action for this mode.", 400)
        trace: List[Dict[str, Any]] = []
        t0 = time.perf_counter()
        tool_results = await self.run_tools(req.message, req.evidence, req.use_tools)
        trace.append({"stage": "tools", "detail": ", ".join(t["summary"] for t in tool_results) or "none triggered", "ms": int((time.perf_counter() - t0) * 1000)})
        t1 = time.perf_counter()
        hits = self.retrieve(req, tool_results) if req.use_kb else []
        trace.append({"stage": "retrieve", "detail": f"{len(hits)} KB chunk(s)" if req.use_kb else "off", "ms": int((time.perf_counter() - t1) * 1000)})
        flags = injection_flags(req.evidence) + injection_flags(req.message) + [f for t in tool_results if t["name"] == "decode" for f in injection_flags(t["text"])]
        if flags:
            trace.append({"stage": "screen", "detail": f"{len(flags)} prompt-injection pattern(s) in input, treated as data", "ms": 0})
        plan = self.plan(req.provider, req.fallback_local)
        attempts: List[Dict[str, Any]] = []
        for i, target in enumerate(plan):
            b = self.budget(target)
            system, messages, kept = self.build(req, hits, tool_results, b, flags)
            model = req.model if target == req.provider else ""
            ta = time.perf_counter()
            try:
                key = providers.resolve_key(target, client_key) if target == req.provider and target in providers.PROVIDERS else ""
                answer = await providers.complete(target, model, key, req.base_url if target == req.provider else None, system, messages,
                                                  temperature=req.temperature, max_tokens=b.max_tokens)
                if not (answer or "").strip():
                    raise providers.ProviderError("The model returned an empty answer.", 502)
            except (providers.ProviderError, ValueError) as e:
                status = getattr(e, "status", 400)
                attempts.append({"provider": target, "model": model or "default", "ok": False, "error": str(e), "status": status, "ms": int((time.perf_counter() - ta) * 1000)})
                trace.append({"stage": "model", "detail": f"{target} failed: {str(e)[:120]}", "ms": attempts[-1]["ms"], "ok": False})
                if i == len(plan) - 1:
                    raise self._final_error(attempts, e)
                continue
            used = self.local.loaded_name if target == "local" else (model or providers.PROVIDERS.get(target, {}).get("default_model", ""))
            attempts.append({"provider": target, "model": used or "default", "ok": True, "error": "", "status": 200, "ms": int((time.perf_counter() - ta) * 1000)})
            trace.append({"stage": "model", "detail": f"{target} · {used or 'default'}" + (" (fallback)" if i else ""), "ms": attempts[-1]["ms"], "ok": True})
            log.info("chat mode=%s provider=%s tools=%d kb=%d flags=%d fallback=%s", req.mode, target, len(tool_results), len(kept), len(flags), i > 0)
            return {
                "answer": answer,
                "sources": [{"source": h["source"], "heading": h["heading"], "score": h["score"], "text": h["text"][:600]} for h in kept],
                "tools": [{k: t[k] for k in ("name", "label", "ok", "summary")} for t in tool_results],
                "input_flags": flags, "provider_used": target, "model_used": used or "default", "fallback_used": i > 0, "attempts": attempts, "trace": trace,
            }
        raise OrchestratorError("No model target available.", 500)

    @staticmethod
    def _final_error(attempts: List[Dict[str, Any]], last: Exception) -> Exception:
        if len(attempts) == 1:
            return last
        return providers.ProviderError(f"Online provider failed: {attempts[0]['error']}  |  Local model fallback also failed: {attempts[-1]['error']}", attempts[0].get("status") or 502)
