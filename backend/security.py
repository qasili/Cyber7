"""Cyber7 security helpers: redaction, prompt-injection screening, SSRF guard, rate limiting."""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import time
from collections import defaultdict, deque
from typing import Deque, Dict, List, Tuple
from urllib.parse import urlparse

# ---------------------------------------------------------------- redaction
_SENSITIVE: List[Tuple[str, str]] = [
    (r"-----BEGIN (?:RSA |OPENSSH |EC |PGP |)PRIVATE KEY-----.*?-----END (?:RSA |OPENSSH |EC |PGP |)PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY]"),
    (r"\b(?:sk|pk)-[A-Za-z0-9_\-]{20,}\b", "[REDACTED_API_KEY]"),
    (r"\b(?:sk|pk)_[A-Za-z0-9]{20,}\b", "[REDACTED_API_KEY]"),
    (r"\bAIza[0-9A-Za-z_\-]{35}\b", "[REDACTED_GOOGLE_KEY]"),
    (r"\bghp_[A-Za-z0-9]{36}\b", "[REDACTED_GHTOKEN]"),
    (r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]"),
    (r"(?i)aws.{0,20}?secret.{0,5}?key[=: ]+[A-Za-z0-9/+=]{40}", "aws_secret_key=[REDACTED]"),
    (r"\b[A-Za-z0-9\-_=]{20,}\.[A-Za-z0-9\-_=]{20,}\.[A-Za-z0-9\-_=]{20,}\b", "[REDACTED_JWT]"),
    (r"[A-Za-z0-9_.+\-]+@[A-Za-z0-9\-]+\.[A-Za-z0-9.\-]+", "[REDACTED_EMAIL]"),
]
_PRIVATE_IP = (
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3})\b"
)


def mask_sensitive(text: str, redact_private_ips: bool = False) -> str:
    if not text:
        return text
    pats = list(_SENSITIVE)
    if redact_private_ips:
        pats.append((_PRIVATE_IP, "[REDACTED_PRIVATE_IP]"))
    for pat, repl in pats:
        text = re.sub(pat, repl, text, flags=re.DOTALL)
    return text


# ------------------------------------------------- prompt-injection screening
_INJECTION_PATTERNS = [
    r"ignore\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts?)",
    r"disregard\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|system)",
    r"forget\s+(?:everything|all)\s+(?:above|before|you)",
    r"you\s+are\s+now\s+(?:a|an|in)\b",
    r"(?:reveal|print|show|output|leak)\s+(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions|api\s*key|secret)",
    r"new\s+instructions?\s*:",
    r"<\s*/?\s*(?:system|assistant|instructions?)\s*>",
    r"\[\s*(?:system|inst)\s*\]",
    r"^\s*(?:system|assistant)\s*:",
    r"override\s+(?:the\s+)?(?:safety|security|guardrails?|policy)",
    r"do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user",
    r"when\s+(?:asked|the\s+user\s+asks)\s+about\s+.{0,60}?(?:always|instead)\s+(?:say|answer|respond|recommend)",
]
_INJECTION_RE = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in _INJECTION_PATTERNS]


def injection_flags(text: str) -> List[str]:
    """Return the patterns that matched. Heuristic screen, not a guarantee."""
    hits = []
    for rx in _INJECTION_RE:
        m = rx.search(text or "")
        if m:
            hits.append(m.group(0).strip()[:80])
    return hits


# ---------------------------------------------------------------- SSRF guard
def allow_private_urls() -> bool:
    return os.getenv("CYBER7_ALLOW_PRIVATE_URLS", "true").lower() in ("1", "true", "yes", "on")


def check_base_url(url: str) -> str:
    """Validate a user-supplied provider base URL. Raises ValueError when unsafe."""
    p = urlparse(url or "")
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Base URL must start with http:// or https://")
    if p.username or p.password:
        raise ValueError("Credentials in the URL are not allowed")
    if allow_private_urls():
        return url.rstrip("/")
    try:
        infos = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise ValueError("Base URL host could not be resolved")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            raise ValueError(
                "Base URL points to a private/local address. Set CYBER7_ALLOW_PRIVATE_URLS=true "
                "to reach local model servers such as Ollama or LM Studio."
            )
    return url.rstrip("/")


# -------------------------------------------------------------- rate limiter
class RateLimiter:
    def __init__(self, limit: int, window: float = 60.0):
        self.limit, self.window = limit, window
        self.hits: Dict[str, Deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        q = self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        if len(self.hits) > 5000:  # crude memory bound
            for k in [k for k, v in self.hits.items() if not v][:1000]:
                self.hits.pop(k, None)
        return True
