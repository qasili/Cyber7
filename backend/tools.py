"""Cyber7 toolkit: offline-capable analysis utilities for offence and defence.

Pure functions (no network, no globals) so the orchestrator, the Tools tab and the tests all use the same code.
Copyright (c) 2026 Emmanuel Asili Asamoah. MIT License.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import codecs
import fnmatch
import gzip
import hashlib
import ipaddress
import json
import math
import re
import socket
import time
import urllib.parse
import zlib
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

MAX_DECODED = 5 * 1024 * 1024


# ============================================================ IOC extraction
_FILE_TLDS = set(
    "py js ts txt log exe dll sys bat cmd ps1 psm1 vbs sh php html htm css json xml yml yaml ini cfg conf md csv pdf doc docx xls xlsx "
    "png jpg jpeg gif svg zip rar tar gz bin dat tmp lnk msi jar class java cs cpp c h so dylib pyc ico map lock".split()
)
_RX = {
    "url": re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`)\]}]+", re.I),
    "email": re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,24}\b"),
    "domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I),
    "ipv4": re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d])"),
    "ipv6": re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])"),
    "md5": re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{32}(?![a-fA-F0-9])"),
    "sha1": re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{40}(?![a-fA-F0-9])"),
    "sha256": re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])"),
    "sha512": re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{128}(?![a-fA-F0-9])"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    "attack": re.compile(r"\bT\d{4}(?:\.\d{3})?\b"),
}


def refang(s: str) -> str:
    s = re.sub(r"hxxp(s?)", r"http\1", s, flags=re.I)
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."), ("[:]", ":"), ("[://]", "://"), ("[@]", "@"), ("[at]", "@"), ("(at)", "@")):
        s = re.sub(re.escape(a), b, s, flags=re.I)
    return s


def defang(s: str) -> str:
    s = re.sub(r"^(?:http)", "hxxp", s, flags=re.I)
    return s.replace(".", "[.]").replace("@", "[@]")


def extract_iocs(text: str) -> Dict[str, Any]:
    text = refang(text or "")
    out: Dict[str, List[str]] = {k: [] for k in ("ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "sha512", "cve", "attack")}
    seen = {k: set() for k in out}

    def add(kind: str, val: str):
        if val not in seen[kind]:
            seen[kind].add(val)
            out[kind].append(val)

    for m in _RX["url"].findall(text):
        add("url", m.rstrip(".,;:"))
    for m in _RX["email"].findall(text):
        add("email", m.lower())
    for m in _RX["ipv4"].findall(text):
        try:
            add("ipv4", str(ipaddress.IPv4Address(m)))
        except ValueError:
            pass
    for m in _RX["ipv6"].findall(text):
        if m.count(":") >= 2:
            try:
                add("ipv6", str(ipaddress.IPv6Address(m)))
            except ValueError:
                pass
    for kind in ("sha512", "sha256", "sha1", "md5"):
        for m in _RX[kind].findall(text):
            add(kind, m.lower())
    for m in _RX["cve"].findall(text):
        add("cve", m.upper())
    for m in _RX["attack"].findall(text):
        add("attack", m.upper())
    doms = set(_RX["domain"].findall(text))
    for u in out["url"]:
        h = urllib.parse.urlparse(u).hostname or ""
        if h and not _is_ip(h):
            doms.add(h)
    ips = set(out["ipv4"])
    for d in sorted(doms, key=str.lower):
        d = d.lower().rstrip(".")
        tld = d.rsplit(".", 1)[-1]
        if tld in _FILE_TLDS or d in ips or _is_ip(d) or re.fullmatch(r"[\d.]+", d) or d in ("e.g", "i.e"):
            continue
        if any(d == h or h.endswith("." + d) for h in []):
            continue
        add("domain", d)
    ip_info = []
    for ip in out["ipv4"] + out["ipv6"]:
        a = ipaddress.ip_address(ip)
        ip_info.append({"ip": ip, "scope": "loopback" if a.is_loopback else "private" if a.is_private else "link-local" if a.is_link_local else "reserved" if (a.is_reserved or a.is_multicast) else "public"})
    flat = [v for k in ("url", "domain", "ipv4", "ipv6", "email") for v in out[k]]
    return {
        **out,
        "ip_info": ip_info,
        "counts": {k: len(v) for k, v in out.items() if v},
        "total": sum(len(v) for v in out.values()),
        "defanged": [defang(v) for v in flat],
    }


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# ============================================================== decoding
def _printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    ok = sum(1 for c in b if 32 <= c < 127 or c in (9, 10, 13) or c >= 0xC2)
    return ok / len(b)


def _looks_text(b: bytes) -> bool:
    if _printable_ratio(b) < 0.9:
        return False
    try:
        b.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return _printable_ratio(b) > 0.97


def _b64(s: str) -> Optional[bytes]:
    t = re.sub(r"\s+", "", s)
    if len(t) < 8 or not re.fullmatch(r"[A-Za-z0-9+/_\-]+={0,2}", t):
        return None
    if "-" in t or "_" in t:
        t = t.replace("-", "+").replace("_", "/")
    t += "=" * (-len(t) % 4)
    try:
        return base64.b64decode(t, validate=True)
    except (binascii.Error, ValueError):
        return None


def _hex(s: str) -> Optional[bytes]:
    t = re.sub(r"(?i)0x|\\x|[\s:,;\-]", "", s)
    if len(t) < 8 or len(t) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", t):
        return None
    try:
        return bytes.fromhex(t)
    except ValueError:
        return None


def _decompress(b: bytes) -> Optional[bytes]:
    try:
        if b[:2] == b"\x1f\x8b":
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif b[:1] == b"\x78" and b[1:2] in (b"\x01", b"\x5e", b"\x9c", b"\xda"):
            d = zlib.decompressobj()
        else:
            return None
        out = d.decompress(b, MAX_DECODED)
        return out if out and not d.unconsumed_tail else (out if out else None)
    except (zlib.error, EOFError, OSError):
        return None


def _utf16(b: bytes) -> Optional[bytes]:
    if len(b) >= 4 and len(b) % 2 == 0 and b[1::2].count(0) >= len(b) // 2 * 0.8:
        try:
            return b.decode("utf-16-le").encode("utf-8")
        except UnicodeDecodeError:
            return None
    return None


_PS_ENC = re.compile(r"(?i)-e(?:nc(?:odedcommand)?)?\s+['\"]?([A-Za-z0-9+/=]{16,})")


def decode_layers(text: str, max_depth: int = 8) -> Dict[str, Any]:
    """Peel encodings automatically (PowerShell -enc, base64/url-safe, hex, URL, gzip/zlib, UTF-16LE) until text appears."""
    cur: bytes = (text or "").strip().encode("utf-8", "ignore")
    steps: List[Dict[str, Any]] = []
    for _ in range(max_depth):
        s = cur.decode("utf-8", "ignore") if _looks_text(cur) else ""
        nxt, method = None, ""
        if s:
            m = _PS_ENC.search(s)
            if m:
                raw = _b64(m.group(1))
                if raw and (u := _utf16(raw)):
                    nxt, method = u, "powershell -EncodedCommand (base64 + UTF-16LE)"
            if nxt is None and "%" in s and re.search(r"%[0-9A-Fa-f]{2}", s):
                d = urllib.parse.unquote_to_bytes(s)
                if d != cur:
                    nxt, method = d, "url-decode"
            if nxt is None:
                b = _b64(s)
                if b is not None:
                    dz = _decompress(b)
                    if dz:
                        nxt, method = dz, "base64 + gzip/zlib"
                    elif _looks_text(b) or _utf16(b):
                        nxt, method = (_utf16(b) or b), "base64"
            if nxt is None:
                h = _hex(s)
                if h is not None and (_looks_text(h) or _decompress(h)):
                    nxt, method = (_decompress(h) or h), "hex"
        else:
            dz = _decompress(cur)
            if dz:
                nxt, method = dz, "gzip/zlib"
            elif (u := _utf16(cur)):
                nxt, method = u, "utf-16le"
        if nxt is None or nxt == cur:
            break
        cur = nxt
        steps.append({"method": method, "length": len(cur), "preview": cur[:160].decode("utf-8", "replace") if _looks_text(cur) else cur[:48].hex() + " …"})
    is_text = _looks_text(cur)
    final = cur[:20000].decode("utf-8", "replace") if is_text else cur[:256].hex()
    return {"steps": steps, "layers": len(steps), "final": final, "is_text": is_text, "size": len(cur), "iocs": extract_iocs(final) if is_text else None}


def convert(method: str, text: str, decode: bool = True) -> str:
    """Manual single-step conversions for the Decode tool."""
    b = (text or "").encode("utf-8")
    if method == "base64":
        return base64.b64decode(re.sub(r"\s+", "", text) + "=" * (-len(re.sub(r"\s+", "", text)) % 4)).decode("utf-8", "replace") if decode else base64.b64encode(b).decode()
    if method == "base64url":
        t = re.sub(r"\s+", "", text)
        return base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)).decode("utf-8", "replace") if decode else base64.urlsafe_b64encode(b).decode().rstrip("=")
    if method == "hex":
        return (_hex(text) or b"").decode("utf-8", "replace") if decode else b.hex()
    if method == "url":
        return urllib.parse.unquote(text) if decode else urllib.parse.quote(text, safe="")
    if method == "rot13":
        return codecs.encode(text, "rot13")
    if method == "utf16le_b64":
        raw = _b64(text) or b""
        return raw.decode("utf-16-le", "replace") if decode else base64.b64encode(text.encode("utf-16-le")).decode()
    if method == "defang":
        return refang(text) if decode else defang(text)
    raise ValueError("Unknown method.")


# ============================================================ hashing / IDs
def hash_text(text: str) -> Dict[str, str]:
    b = (text or "").encode("utf-8")
    return {a: hashlib.new(a, b).hexdigest() for a in ("md5", "sha1", "sha256", "sha512")}


_HASH_RULES: List[Tuple[re.Pattern, List[Tuple[str, str]]]] = [
    (re.compile(r"^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$"), [("bcrypt", "3200")]),
    (re.compile(r"^\$1\$[^$]{0,8}\$[./A-Za-z0-9]{22}$"), [("md5crypt (Unix / Cisco type 5)", "500")]),
    (re.compile(r"^\$apr1\$"), [("Apache apr1 MD5", "1600")]),
    (re.compile(r"^\$5\$"), [("sha256crypt", "7400")]),
    (re.compile(r"^\$6\$"), [("sha512crypt", "1800")]),
    (re.compile(r"^\$argon2(?:id|i|d)\$"), [("Argon2", "")]),
    (re.compile(r"^\$[PH]\$[./A-Za-z0-9]{31}$"), [("phpass (WordPress / phpBB3)", "400")]),
    (re.compile(r"^\$krb5tgs\$23\$"), [("Kerberos 5 TGS-REP etype 23 (Kerberoast)", "13100")]),
    (re.compile(r"^\$krb5tgs\$18\$"), [("Kerberos 5 TGS-REP etype 18 (AES256)", "19700")]),
    (re.compile(r"^\$krb5asrep\$23\$"), [("Kerberos 5 AS-REP etype 23 (AS-REP roast)", "18200")]),
    (re.compile(r"^[^:\s]+::[^:\s]*:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+$"), [("NetNTLMv2", "5600")]),
    (re.compile(r"^[^:\s]+::[^:\s]*:[0-9a-fA-F]{48}:[0-9a-fA-F]{48}:[0-9a-fA-F]{16}$"), [("NetNTLMv1", "5500")]),
    (re.compile(r"^\$DCC2\$"), [("Domain Cached Credentials 2 (MS-Cache v2)", "2100")]),
    (re.compile(r"^[^:\s]+:\d+:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::"), [("pwdump / secretsdump line (LM:NT)", "1000 (NT part)")]),
    (re.compile(r"^\*[0-9A-Fa-f]{40}$"), [("MySQL 4.1+ (SHA1(SHA1))", "300")]),
    (re.compile(r"^md5[0-9a-f]{32}$"), [("PostgreSQL md5", "12")]),
    (re.compile(r"^\{SSHA\}"), [("LDAP salted SHA1 (SSHA)", "111")]),
    (re.compile(r"^[0-9a-fA-F]{32}$"), [("MD5", "0"), ("NTLM", "1000"), ("MD4", "900"), ("LM", "3000")]),
    (re.compile(r"^[0-9a-fA-F]{40}$"), [("SHA-1", "100"), ("RIPEMD-160", "6000")]),
    (re.compile(r"^[0-9a-fA-F]{56}$"), [("SHA-224", "1300"), ("SHA3-224", "17300")]),
    (re.compile(r"^[0-9a-fA-F]{64}$"), [("SHA-256", "1400"), ("SHA3-256", "17400"), ("BLAKE2s-256", ""), ("Keccak-256", "17800")]),
    (re.compile(r"^[0-9a-fA-F]{96}$"), [("SHA-384", "10800")]),
    (re.compile(r"^[0-9a-fA-F]{128}$"), [("SHA-512", "1700"), ("SHA3-512", "17600"), ("Whirlpool", "6100"), ("BLAKE2b-512", "600")]),
]


def hash_identify(value: str) -> Dict[str, Any]:
    v = (value or "").strip()
    cands: List[Dict[str, str]] = []
    for rx, names in _HASH_RULES:
        if rx.match(v):
            cands += [{"type": n, "hashcat_mode": m} for n, m in names]
            if v.startswith("$"):
                break
    return {"input": v[:200], "length": len(v), "candidates": cands, "note": "Format match only; identical-length hashes are ambiguous." if len(cands) > 1 else ""}


# ======================================================================= JWT
def _b64url_json(part: str) -> Any:
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def jwt_inspect(token: str) -> Dict[str, Any]:
    t = (token or "").strip()
    if t.lower().startswith("bearer "):
        t = t[7:].strip()
    parts = t.split(".")
    if len(parts) not in (2, 3):
        raise ValueError("Not a JWT: expected header.payload.signature")
    try:
        header, payload = _b64url_json(parts[0]), _b64url_json(parts[1])
    except Exception:
        raise ValueError("Header or payload is not valid base64url JSON.")
    issues: List[Dict[str, str]] = []
    add = lambda sev, msg: issues.append({"severity": sev, "issue": msg})
    alg = str(header.get("alg", ""))
    if alg.lower() == "none" or len(parts) == 2 or not parts[2]:
        add("critical", "Unsigned token (alg none / empty signature): accepted by vulnerable verifiers, forge claims freely.")
    elif alg.startswith("HS"):
        add("medium", f"Symmetric {alg}: if the secret is weak it can be brute-forced offline; also test RS256->HS256 key confusion on verifiers.")
    if "jku" in header or "x5u" in header:
        add("high", "jku/x5u header present: verify the server restricts key URLs (SSRF / attacker-hosted JWKS).")
    if "jwk" in header:
        add("high", "Embedded jwk header: verify the server does not trust a key supplied inside the token.")
    if "kid" in header:
        add("medium", "kid header present: test for path traversal / SQL injection in key lookup.")
    now = datetime.now(timezone.utc).timestamp()
    times = {}
    for c in ("iat", "nbf", "exp"):
        if isinstance(payload.get(c), (int, float)):
            times[c] = datetime.fromtimestamp(payload[c], timezone.utc).isoformat()
    exp, iat = payload.get("exp"), payload.get("iat")
    if exp is None:
        add("medium", "No exp claim: token never expires.")
    elif isinstance(exp, (int, float)):
        if exp < now:
            add("info", "Token is expired.")
        if isinstance(iat, (int, float)) and exp - iat > 86400 * 30:
            add("medium", "Lifetime longer than 30 days.")
    if "aud" not in payload:
        add("low", "No aud claim: audience confusion between services is possible.")
    if "iss" not in payload:
        add("low", "No iss claim.")
    for k in payload:
        if re.search(r"(?i)pass|secret|pwd|ssn|card", k):
            add("high", f"Sensitive-looking claim '{k}' stored in a readable token.")
    return {"header": header, "payload": payload, "times": times, "signature_bytes": len(parts[2]) * 3 // 4 if len(parts) == 3 else 0, "issues": issues, "verified": False}


# ================================================================ HTTP headers
def audit_headers(raw: str) -> Dict[str, Any]:
    lines = [l.rstrip("\r") for l in (raw or "").splitlines() if l.strip()]
    hdrs: Dict[str, List[str]] = {}
    status = ""
    for l in lines:
        if l.upper().startswith("HTTP/"):
            status = l
        elif ":" in l and not l.startswith((" ", "\t")):
            k, v = l.split(":", 1)
            hdrs.setdefault(k.strip().lower(), []).append(v.strip())
    if not hdrs:
        raise ValueError("No headers found. Paste a raw HTTP response (e.g. from curl -I).")
    checks: List[Dict[str, str]] = []
    pts = {"pass": 1.0, "warn": 0.5, "fail": 0.0}
    scored = 0.0
    total = 0

    def chk(name, state, detail, fix="", weight=True):
        nonlocal scored, total
        checks.append({"header": name, "status": state, "detail": detail, "fix": fix})
        if weight and state in pts:
            scored += pts[state]
            total += 1

    h = lambda k: (hdrs.get(k) or [""])[0]
    v = h("strict-transport-security")
    if not v:
        chk("Strict-Transport-Security", "fail", "Missing: downgrade / SSL-strip possible.", "Strict-Transport-Security: max-age=31536000; includeSubDomains")
    else:
        ma = re.search(r"max-age=(\d+)", v)
        if not ma or int(ma.group(1)) < 15552000:
            chk("Strict-Transport-Security", "warn", f"max-age too short ({v}).", "Use max-age>=31536000")
        else:
            chk("Strict-Transport-Security", "pass", v)
    v = h("content-security-policy")
    if not v:
        chk("Content-Security-Policy", "fail", "Missing: no browser-enforced XSS / injection mitigation.", "Start with default-src 'self'; object-src 'none'; frame-ancestors 'none'")
    else:
        bad = [x for x in ("'unsafe-inline'", "'unsafe-eval'") if x in v] + (["wildcard source *"] if re.search(r"(?:^|\s)\*(?:\s|;|$)", v) else []) + (["data: scheme"] if "script-src" in v and "data:" in v else [])
        miss = [d for d in ("object-src", "base-uri") if d not in v and "default-src" not in v]
        if bad or miss:
            chk("Content-Security-Policy", "warn", "Weak: " + ", ".join(bad + [f"no {m}" for m in miss]), "Remove unsafe-* sources; add object-src 'none'; base-uri 'self'")
        else:
            chk("Content-Security-Policy", "pass", v[:160])
    v = h("x-content-type-options")
    chk("X-Content-Type-Options", "pass" if v.lower() == "nosniff" else "fail", v or "Missing: MIME sniffing allowed.", "X-Content-Type-Options: nosniff")
    csp = h("content-security-policy")
    if h("x-frame-options") or "frame-ancestors" in csp:
        chk("Clickjacking protection", "pass", h("x-frame-options") or "CSP frame-ancestors")
    else:
        chk("Clickjacking protection", "fail", "No X-Frame-Options or CSP frame-ancestors: page can be framed.", "frame-ancestors 'none' (or X-Frame-Options: DENY)")
    v = h("referrer-policy")
    chk("Referrer-Policy", "pass" if v and v.lower() not in ("unsafe-url", "no-referrer-when-downgrade") else "warn", v or "Missing: full URLs may leak via Referer.", "Referrer-Policy: strict-origin-when-cross-origin")
    chk("Permissions-Policy", "pass" if h("permissions-policy") else "warn", h("permissions-policy") or "Missing: powerful browser features not restricted.", "Permissions-Policy: geolocation=(), camera=(), microphone=()")
    for k, lbl in (("cross-origin-opener-policy", "COOP"), ("cross-origin-resource-policy", "CORP")):
        chk(k.title(), "pass" if h(k) else "info", h(k) or f"{lbl} not set (hardening).", weight=False)
    aco, acc = h("access-control-allow-origin"), h("access-control-allow-credentials").lower()
    if aco == "*" and acc == "true":
        chk("CORS", "fail", "ACAO * with credentials true: invalid/dangerous misconfiguration.", "Allow-list exact origins")
    elif aco == "*":
        chk("CORS", "warn", "ACAO * (fine only for public, non-credentialed data).", "Allow-list origins if data is not public")
    elif aco == "null":
        chk("CORS", "fail", "ACAO null is exploitable from sandboxed iframes / local files.", "Never allow the null origin")
    elif aco:
        chk("CORS", "info", f"ACAO {aco}: test that arbitrary Origin values are not reflected.", weight=False)
    for sc in hdrs.get("set-cookie", []):
        name = sc.split("=", 1)[0].strip()
        miss = [f for f, ok in (("Secure", "secure" in sc.lower()), ("HttpOnly", "httponly" in sc.lower()), ("SameSite", "samesite" in sc.lower())) if not ok]
        chk(f"Cookie {name}", "pass" if not miss else "warn" if miss == ["HttpOnly"] and not re.search(r"(?i)sess|auth|token|sid", name) else "fail", "Missing flags: " + ", ".join(miss) if miss else "Secure; HttpOnly; SameSite", "Set Secure; HttpOnly; SameSite=Lax/Strict")
    for k in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        if h(k) and re.search(r"\d", h(k)):
            chk(f"{k.title()} disclosure", "warn", f"Version disclosed: {h(k)}", "Remove or genericise banner")
        elif h(k) and k != "server":
            chk(f"{k.title()} disclosure", "info", h(k), weight=False)
    if "cache-control" not in hdrs and "set-cookie" in hdrs:
        chk("Cache-Control", "warn", "Session cookie set but no Cache-Control: authenticated pages may be cached.", "Cache-Control: no-store")
    pct = round(100 * scored / total) if total else 0
    grade = "A" if pct >= 90 else "B" if pct >= 75 else "C" if pct >= 60 else "D" if pct >= 40 else "F"
    return {"status_line": status, "score": pct, "grade": grade, "checks": checks, "header_count": sum(len(x) for x in hdrs.values())}


# ================================================================= CVSS v3.1
_W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44}, "UI": {"N": .85, "R": .62}, "CIA": {"H": .56, "L": .22, "N": 0.0}}
_NAMES = {"AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}, "AC": {"L": "Low", "H": "High"}, "PR": {"N": "None", "L": "Low", "H": "High"},
          "UI": {"N": "None", "R": "Required"}, "S": {"U": "Unchanged", "C": "Changed"}, "C": {"H": "High", "L": "Low", "N": "None"}, "I": {"H": "High", "L": "Low", "N": "None"}, "A": {"H": "High", "L": "Low", "N": "None"}}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss31(vector: str) -> Dict[str, Any]:
    parts = [p for p in (vector or "").strip().split("/") if p]
    m: Dict[str, str] = {}
    for p in parts:
        if ":" in p:
            k, v = p.split(":", 1)
            m[k.upper()] = v.upper()
    ver = m.pop("CVSS", "3.1")
    for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        if m.get(k) not in _NAMES[k]:
            raise ValueError(f"Missing or invalid metric {k}. Example: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    changed = m["S"] == "C"
    pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
    iss = 1 - (1 - _W["CIA"][m["C"]]) * (1 - _W["CIA"][m["I"]]) * (1 - _W["CIA"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    if impact <= 0:
        score = 0.0
    else:
        score = _roundup(min((1.08 if changed else 1.0) * (impact + expl), 10))
    sev = "None" if score == 0 else "Low" if score < 4 else "Medium" if score < 7 else "High" if score < 9 else "Critical"
    return {"vector": f"CVSS:{ver}/" + "/".join(f"{k}:{m[k]}" for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A")), "score": score, "severity": sev,
            "metrics": {k: _NAMES[k][m[k]] for k in _NAMES}, "exploitability": round(expl, 1), "impact": round(max(impact, 0), 1)}


# ============================================================ scope and recon
class Scope:
    def __init__(self, text: str = ""):
        self.nets: List[Any] = []
        self.hosts: set = set()
        self.wild: List[str] = []
        for raw in (text or "").splitlines():
            line = raw.split("#", 1)[0].strip().lower()
            if not line:
                continue
            if line.startswith("*."):
                self.wild.append(line[2:])
                continue
            try:
                self.nets.append(ipaddress.ip_network(line, strict=False))
                continue
            except ValueError:
                pass
            if re.fullmatch(r"[a-z0-9.\-]+", line):
                self.hosts.add(line.rstrip("."))

    def empty(self) -> bool:
        return not (self.nets or self.hosts or self.wild)

    def _ip_in(self, ip) -> bool:
        return any(ip in n for n in self.nets if n.version == ip.version)

    def check(self, target: str, resolve: bool = True) -> Tuple[bool, str]:
        t = (target or "").strip().lower().rstrip(".")
        if self.empty():
            return False, "Scope is empty - define the engagement scope first."
        if _is_ip(t):
            return (True, "IP inside scope") if self._ip_in(ipaddress.ip_address(t)) else (False, "IP is outside the defined scope")
        if t in self.hosts or any(t.endswith("." + w) for w in self.wild):
            return True, "Host matches scope"
        if resolve and self.nets:
            try:
                ips = {ipaddress.ip_address(i[4][0]) for i in socket.getaddrinfo(t, None, proto=socket.IPPROTO_TCP)}
            except socket.gaierror:
                return False, "Host not in scope and could not be resolved"
            if ips and all(self._ip_in(i) for i in ips):
                return True, "Host resolves into scope"
        return False, "Host is outside the defined scope"


def cidr_info(text: str) -> Dict[str, Any]:
    n = ipaddress.ip_network((text or "").strip(), strict=False)
    return {"network": str(n), "version": n.version, "netmask": str(n.netmask), "addresses": n.num_addresses,
            "first": str(n[0]), "last": str(n[-1]), "private": n.is_private, "sample": [str(x) for x in list(n)[:8]] if n.num_addresses <= 65536 else []}


TOP_PORTS = [21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 123, 135, 139, 143, 161, 389, 443, 445, 465, 514, 587, 593, 636, 873, 993, 995, 1433, 1521, 1723,
             2049, 2375, 2376, 3000, 3128, 3306, 3389, 4443, 5000, 5432, 5601, 5900, 5985, 5986, 6379, 7001, 8000, 8008, 8080, 8081, 8443, 8888, 9000,
             9090, 9200, 9300, 10000, 11211, 27017]
_SVC = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 88: "kerberos", 110: "pop3", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https",
        445: "smb", 465: "smtps", 587: "submission", 636: "ldaps", 1433: "mssql", 1521: "oracle", 2375: "docker (unencrypted)", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
        5900: "vnc", 5985: "winrm", 5986: "winrm-ssl", 6379: "redis", 8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb"}


def parse_ports(spec: str) -> List[int]:
    spec = (spec or "").strip().lower()
    if spec in ("", "top", "common"):
        return list(TOP_PORTS)
    ports: List[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                a, b = (int(x) for x in part.split("-", 1))
                ports += list(range(a, b + 1))
            else:
                ports.append(int(part))
        except ValueError:
            raise ValueError(f"Bad port spec '{part}'. Use e.g. 22,80,443,8000-8100 or 'top'.")
    ports = sorted(set(ports))
    if not ports or ports[0] < 1 or ports[-1] > 65535:
        raise ValueError("Ports must be between 1 and 65535.")
    if len(ports) > 2048:
        raise ValueError("Too many ports (max 2048 per scan).")
    return ports


def expand_targets(text: str, limit: int = 64) -> List[str]:
    out: List[str] = []
    for raw in (text or "").replace(",", "\n").splitlines():
        t = raw.split("#", 1)[0].strip()
        if not t:
            continue
        try:
            n = ipaddress.ip_network(t, strict=False)
            if n.version == 4 and n.prefixlen < 32:
                if n.num_addresses > limit + 2:
                    raise ValueError(f"{t} has too many hosts (max {limit} per scan). Scan smaller ranges.")
                out += [str(h) for h in n.hosts()]
            else:
                out.append(str(n.network_address))
        except ValueError as e:
            if "too many" in str(e):
                raise
            out.append(t.lower())
    out = list(dict.fromkeys(out))
    if len(out) > limit:
        raise ValueError(f"Too many targets (max {limit} per scan).")
    return out


async def tcp_scan(targets: List[str], ports: List[int], scope: Scope, timeout: float = 0.8, concurrency: int = 200,
                   banners: bool = True, max_seconds: float = 120.0) -> Dict[str, Any]:
    """Scope-enforced TCP connect scan with light banner grab. No exploitation, no UDP, no packet crafting."""
    t0 = time.perf_counter()
    allowed, skipped = [], []
    for t in targets:
        ok, why = await asyncio.to_thread(scope.check, t)
        (allowed if ok else skipped).append(t if ok else {"target": t, "reason": why})
    sem = asyncio.Semaphore(max(1, min(concurrency, 400)))
    found: List[Dict[str, Any]] = []
    tested = 0

    async def probe(host: str, port: int):
        nonlocal tested
        async with sem:
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
            except (OSError, asyncio.TimeoutError):
                tested += 1
                return
            banner = ""
            if banners:
                try:
                    if port in (80, 8000, 8008, 8080, 8081, 8888, 9000):
                        w.write(f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Cyber7\r\n\r\n".encode())
                        await w.drain()
                    data = await asyncio.wait_for(r.read(200), 0.6)
                    banner = re.sub(r"[^\x20-\x7e]+", " ", data.decode("latin-1")).strip()[:160]
                except (OSError, asyncio.TimeoutError):
                    pass
            try:
                w.close()
                await w.wait_closed()
            except OSError:
                pass
            tested += 1
            found.append({"host": host, "port": port, "service": _SVC.get(port) or _service_name(port), "banner": banner})

    jobs = [asyncio.create_task(probe(h, p)) for h in allowed for p in ports]
    timed_out = False
    if jobs:
        done, pending = await asyncio.wait(jobs, timeout=max_seconds)
        if pending:
            timed_out = True
            for p in pending:
                p.cancel()
    found.sort(key=lambda x: (x["host"], x["port"]))
    return {"hosts_scanned": len(allowed), "ports_per_host": len(ports), "probes_completed": tested, "open": found, "skipped": skipped,
            "seconds": round(time.perf_counter() - t0, 1), "timed_out": timed_out}


def _service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""


# ============================================================ Sigma linting
_SIGMA_MODS = {"contains", "startswith", "endswith", "all", "re", "cidr", "base64", "base64offset", "windash", "wide", "utf16le", "utf16be", "utf16", "lt", "lte", "gt", "gte",
               "exists", "expand", "fieldref", "cased", "i", "m", "s", "gt", "neq", "minute", "hour", "day", "week", "month", "year"}
_COND_KW = {"and", "or", "not", "of", "all", "1", "them", "count", "near", "by", "min", "max", "avg", "sum", "from"}


def lint_sigma(text: str, attack_ids: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    import yaml

    issues: List[Dict[str, str]] = []
    add = lambda lvl, msg: issues.append({"level": lvl, "message": msg})
    try:
        doc = yaml.safe_load(text or "")
    except yaml.YAMLError as e:
        return {"valid": False, "issues": [{"level": "error", "message": f"YAML parse error: {str(e).splitlines()[0]}"}], "techniques": []}
    if not isinstance(doc, dict):
        return {"valid": False, "issues": [{"level": "error", "message": "Rule must be a YAML mapping."}], "techniques": []}
    for k in ("title", "logsource", "detection"):
        if k not in doc:
            add("error", f"Missing required field '{k}'.")
    if isinstance(doc.get("title"), str) and len(doc["title"]) > 110:
        add("warn", "Title is longer than 110 characters.")
    if doc.get("level") and doc["level"] not in ("informational", "low", "medium", "high", "critical"):
        add("error", f"Invalid level '{doc['level']}'.")
    if not doc.get("level"):
        add("warn", "No level set.")
    if doc.get("status") and doc["status"] not in ("stable", "test", "experimental", "deprecated", "unsupported"):
        add("error", f"Invalid status '{doc['status']}'.")
    if doc.get("id") and not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", str(doc["id"])):
        add("warn", "id should be a UUID.")
    if not doc.get("id"):
        add("info", "No id (UUID) set.")
    if not doc.get("falsepositives"):
        add("warn", "No falsepositives listed.")
    ls = doc.get("logsource")
    if isinstance(ls, dict) and not any(ls.get(k) for k in ("category", "product", "service")):
        add("error", "logsource needs at least one of category, product, service.")
    det = doc.get("detection")
    names: List[str] = []
    if isinstance(det, dict):
        cond = det.get("condition")
        names = [k for k in det if k not in ("condition", "timeframe")]
        if not cond:
            add("error", "detection.condition is missing.")
        if not names:
            add("error", "detection has no selections.")
        conds = cond if isinstance(cond, list) else [cond] if cond else []
        used: set = set()
        for c in conds:
            body = str(c).split("|", 1)[0]
            for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_*]*|\d+", body):
                if tok.lower() in _COND_KW or tok.isdigit():
                    continue
                if "*" in tok:
                    hit = fnmatch.filter(names, tok)
                    if not hit:
                        add("error", f"Condition pattern '{tok}' matches no selection.")
                    used.update(hit)
                elif tok not in names:
                    add("error", f"Condition references undefined selection '{tok}'.")
                else:
                    used.add(tok)
            if re.search(r"\b(?:1|all) of them\b", body):
                used.update(names)
        for n in names:
            if n not in used and conds:
                add("warn", f"Selection '{n}' is defined but not used in the condition.")
            sel = det[n]
            for fld in (sel if isinstance(sel, dict) else {}):
                for mod in str(fld).split("|")[1:]:
                    if mod not in _SIGMA_MODS:
                        add("error", f"Unknown field modifier '|{mod}' in '{fld}'.")
                if sel[fld] is None:
                    add("info", f"Field '{fld}' matches null/empty.")
    elif det is not None:
        add("error", "detection must be a mapping.")
    techs: List[str] = []
    known = set(attack_ids or [])
    for tag in doc.get("tags") or []:
        tag = str(tag)
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", tag.lower())
        if m:
            tid = m.group(1).upper()
            techs.append(tid)
            if known and tid not in known:
                add("warn", f"Tag {tag}: {tid} is not in the bundled ATT&CK data (deprecated or mistyped).")
        elif tag.lower().startswith("attack."):
            pass
        elif not re.fullmatch(r"[a-z0-9_]+\.[a-z0-9_.\-]+", tag.lower()):
            add("warn", f"Tag '{tag}' is not in namespace.value form.")
    if not techs:
        add("info", "No ATT&CK technique tag (e.g. attack.t1003.001).")
    return {"valid": not any(i["level"] == "error" for i in issues), "issues": issues, "techniques": techs, "selections": names}
