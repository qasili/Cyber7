"""Cyber7 retrieval: section-aware chunking + in-process BM25 (no heavy ML deps)."""
from __future__ import annotations

import json
import math
import re
import threading
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from security import injection_flags, mask_sensitive

_TOKEN_RE = re.compile(r"[a-z0-9]+(?:[._\-][a-z0-9]+)*")
_STOP = set(
    "a an and are as at be by for from how in is it of on or that the this to was what when where which who why with your you can do does".split()
)


def tokenize(text: str) -> List[str]:
    out: List[str] = []
    for tok in _TOKEN_RE.findall((text or "").lower()):
        if tok in _STOP:
            continue
        out.append(tok)
        if any(c in tok for c in "._-"):  # T1003.001 -> also t1003, 001
            out.extend(p for p in re.split(r"[._\-]", tok) if p and p not in _STOP)
    return out


@dataclass
class Chunk:
    id: int
    source: str
    heading: str
    text: str
    flagged: List[str] = field(default_factory=list)
    tokens: List[str] = field(default_factory=list)
    tf: Counter = field(default_factory=Counter)


def chunk_document(source: str, text: str, max_chars: int = 900) -> List[Chunk]:
    """Split on markdown headings, then on line boundaries so no chunk exceeds max_chars."""
    blocks: List[tuple] = []
    heading, buf = source, []

    def flush():
        body = "\n".join(buf).strip()
        if body:
            blocks.append((heading, body))

    for line in text.splitlines():
        if re.match(r"^##\s*=+\s*$", line):  # decorative rule
            continue
        if re.match(r"^#{1,4}\s+\S", line) and not line.startswith("# Source:"):
            flush()
            buf = [line]
            heading = line.lstrip("#").strip()
        else:
            buf.append(line)
    flush()

    chunks: List[Chunk] = []
    for h, body in blocks:
        if len(body) <= max_chars:
            parts = [body]
        else:
            parts, cur = [], ""
            for ln in body.splitlines():
                if cur and len(cur) + len(ln) + 1 > max_chars:
                    parts.append(cur)
                    cur = f"({h}, continued)\n"
                cur += ln + "\n"
            if cur.strip():
                parts.append(cur)
        for p in parts:
            chunks.append(Chunk(id=-1, source=source, heading=h, text=p.strip()))
    return chunks


class KnowledgeBase:
    """Shipped KB files (read-only, e.g. ATT&CK) + user documents (persisted as JSON). BM25 over an inverted index."""

    def __init__(self, base_files: List[Path], user_file: Path):
        self.base_files, self.user_file = list(base_files), user_file
        self.inv: Dict[str, List[int]] = {}
        self.lock = threading.RLock()
        self.chunks: List[Chunk] = []
        self.df: Counter = Counter()
        self.avg_len = 1.0
        self.reload()

    # ------------------------------------------------------------- storage
    def _load_user_docs(self) -> List[Dict[str, str]]:
        try:
            return json.loads(self.user_file.read_text("utf-8"))
        except Exception:
            return []

    def _save_user_docs(self, docs: List[Dict[str, str]]):
        self.user_file.parent.mkdir(parents=True, exist_ok=True)
        self.user_file.write_text(json.dumps(docs, ensure_ascii=False), "utf-8")

    def reload(self):
        with self.lock:
            chunks: List[Chunk] = []
            for bf in self.base_files:
                if bf.exists():
                    label = "MITRE ATT&CK" if bf.name.startswith("attack") else "Cyber7 base KB"
                    chunks += chunk_document(label, bf.read_text("utf-8", "ignore"))
            for d in self._load_user_docs():
                chunks += chunk_document(d["name"], d["text"])
            for i, c in enumerate(chunks):
                c.id = i
                c.tokens = tokenize(c.heading + " " + c.text)
                c.tf = Counter(c.tokens)
                c.flagged = injection_flags(c.text)
            self.chunks = chunks
            live = [c for c in chunks if not c.flagged]
            self.df = Counter()
            self.inv = {}
            for c in live:
                self.df.update(c.tf.keys())
                for t in c.tf:
                    self.inv.setdefault(t, []).append(c.id)
            self.avg_len = (sum(len(c.tokens) for c in live) / len(live)) if live else 1.0

    # ----------------------------------------------------------- mutation
    def add_documents(self, docs: List[Dict[str, str]], replace: bool, max_docs: int = 200) -> Dict[str, int]:
        with self.lock:
            clean = [{"name": d["name"][:120], "text": mask_sensitive(d["text"])} for d in docs]
            existing = [] if replace else self._load_user_docs()
            # same-name uploads overwrite the earlier copy
            names = {d["name"] for d in clean}
            existing = [d for d in existing if d["name"] not in names]
            self._save_user_docs((existing + clean)[-max_docs:])
            before_flagged = sum(1 for c in self.chunks if c.flagged)
            self.reload()
            added = [c for c in self.chunks if c.source in names]
            return {
                "documents": len(clean),
                "chunks": len(added),
                "quarantined": sum(1 for c in added if c.flagged),
                "total_chunks": len(self.chunks),
                "total_quarantined": sum(1 for c in self.chunks if c.flagged),
                "_prev_quarantined": before_flagged,
            }

    def reset_user_docs(self):
        with self.lock:
            self._save_user_docs([])
            self.reload()

    # ------------------------------------------------------------- search
    def search(self, query: str, k: int = 4, k1: float = 1.5, b: float = 0.75) -> List[Dict]:
        with self.lock:
            q = set(tokenize(query))
            n = len(self.chunks) - sum(1 for c in self.chunks if c.flagged)
            if not q or not n:
                return []
            scores: Dict[int, float] = {}
            for t in q:
                post = self.inv.get(t)
                if not post:
                    continue
                df = self.df[t]
                idf = math.log(1 + (n - df + 0.5) / (df + 0.5))
                for cid in post:
                    c = self.chunks[cid]
                    f = c.tf[t]
                    dl = len(c.tokens) or 1
                    scores[cid] = scores.get(cid, 0.0) + idf * f * (k1 + 1) / (f + k1 * (1 - b + b * dl / self.avg_len))
            top = sorted(scores.items(), key=lambda x: x[1], reverse=True)[:k]
            return [
                {"id": cid, "source": self.chunks[cid].source, "heading": self.chunks[cid].heading, "text": self.chunks[cid].text, "score": round(sc, 3)}
                for cid, sc in top
            ]

    def stats(self) -> Dict:
        with self.lock:
            sources: Dict[str, int] = {}
            for c in self.chunks:
                sources[c.source] = sources.get(c.source, 0) + 1
            return {
                "chunks": len(self.chunks),
                "quarantined": sum(1 for c in self.chunks if c.flagged),
                "sources": [{"name": k, "chunks": v} for k, v in sources.items()],
                "quarantined_items": [
                    {"source": c.source, "heading": c.heading, "matched": c.flagged}
                    for c in self.chunks
                    if c.flagged
                ][:20],
            }
