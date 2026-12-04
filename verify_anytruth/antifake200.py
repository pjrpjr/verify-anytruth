"""Gen-2 Two-Layer Structural Anti-Fake-200 & Soft-404 / Parking / Placeholder Detector.

Architecture:
- Layer 1 (HTML Structural Parser): Uses stdlib HTMLParser to cleanly separate `<title>`,
  `<meta name="description">`, `<meta http-equiv="refresh">`, `<h1>`/`<h2>`, `<article>`,
  `<main>`, substantive `<p>` paragraphs, `<script src>`, inline `<script>`, `<iframe src>`,
  `<a href>`, `<form action>`, and SPA mount containers.
- Layer 2 (Editorial-Aware Semantic Classification): Distinguishes genuine substantive articles
  discussing HTTP 404 or domain parking (0% false contradictions) from actual soft-404 wrappers,
  euphemistic 404s, CDN 1xxx/5xx error pages, JS/meta redirects, parking landers, unconfigured
  server placeholders, and dynamic-nonce SPA catch-all shells.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlparse

_WS_RE = re.compile(r"\s+")

# Dynamic token strippers for SPA catch-all comparison (strips UUIDs, nonces, hex tokens, Unix/ISO timestamps)
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_NONCE_ATTR_RE = re.compile(r"""nonce\s*=\s*["'][^"']+["']""", re.IGNORECASE)
_LONG_HEX_RE = re.compile(r"\b[0-9a-f]{16,64}\b", re.IGNORECASE)
_UNIX_TS_RE = re.compile(r"\b1[4-9]\d{8,11}\b")
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}t\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:z|[+-]\d{2}:\d{2})?\b", re.IGNORECASE)

# Error path segments used for redirect, meta-refresh, and JS redirect detection
_ERROR_PATH_SEGMENTS: frozenset[str] = frozenset(
    {
        "404", "404.html", "404.htm", "404.php",
        "not-found", "not-found.html", "notfound", "notfound.html",
        "page-not-found", "page-not-found.html",
        "error", "error.html", "error-404", "410", "500", "500.html",
    }
)

# Known domain parking / aftermarket broker infrastructure hosts
_PARKING_HOSTS: frozenset[str] = frozenset(
    {
        "sedo.com",
        "sedoparking.com",
        "afternic.com",
        "dan.com",
        "bodis.com",
        "parkingcrew.net",
        "hugedomains.com",
        "buydomains.com",
        "sav.com",
        "undeveloped.com",
        "parklogic.com",
        "above.com",
        "domainmarket.com",
        "godaddy.com",
        "parking.godaddy.com",
        "domains.atom.com",
        "squadhelp.com",
    }
)

# Strict error-title / error-heading patterns (NEVER blindly match bare '\b404\b' inside explanatory articles!)
_STRICT_SOFT_404_TITLE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Starts with error/status code: "404", "404 - Page Not Found", "Error 404", "HTTP 404 Not Found"
    re.compile(r"^\s*(?:http\s+)?(?:error\s*)?(?:404|410|500|502|503|504)\b", re.IGNORECASE),
    # Explicit separator: "Site | 404 Not Found", "404 — Page Not Found"
    re.compile(r"\b(?:404|410)\s*[-:|—–/]\s*(?:page\s+|file\s+|site\s+)?not\s+found\b", re.IGNORECASE),
    # Starts with "Not Found" or "Page Not Found" or "File Not Found" or "Site Not Found"
    re.compile(r"^\s*(?:(?:page|file|site|resource|document|item)\s+)?not\s+found(?:\s*[-:|—–].*)?$", re.IGNORECASE),
    # Ends with "- Page Not Found" / "| 404" / "| Not Found"
    re.compile(r"[-:|—–]\s*(?:(?:error\s*)?(?:404|410)|(?:page\s+|file\s+|site\s+)?not\s+found)\s*$", re.IGNORECASE),
    # Exact "410 Gone", "Origin DNS error", "Bad Gateway", "Service Unavailable", "Access Denied"
    re.compile(r"\b(?:410\s+gone|origin\s+dns\s+error|502\s+bad\s+gateway|503\s+service\s+(?:temporarily\s+)?unavailable|504\s+gateway\s+time-?out|500\s+internal\s+server\s+error|access\s+denied)\b", re.IGNORECASE),
    # Euphemistic soft-404 titles/headings
    re.compile(r"\b(?:that|this)\s+page\s+(?:doesn'?t|does\s+not|cannot\s+be\s+found|no\s+longer)\s*(?:exist|available)?\b", re.IGNORECASE),
    re.compile(r"\b(?:we\s+)?(?:couldn'?t|could\s+not|can'?t)\s+find\s+(?:that\s+page|the\s+page|this\s+page|what\s+you(?:'re|\s+are|\s+were)\s+looking\s+for)\b", re.IGNORECASE),
    re.compile(r"\boops!?\s+.*(?:wandered\s+off|wrong\s+turn|lost|not\s+found|doesn'?t\s+exist|nothing\s+here)\b", re.IGNORECASE),
    re.compile(r"^\s*(?:hmm,?\s+)?(?:nothing\s+here|sorry,?\s+page\s+not\s+found|page\s+does\s+not\s+exist)\b", re.IGNORECASE),
)

# Soft-404 body indicators (suppressed on substantive editorial <article> pages discussing HTTP 404!)
_SOFT_404_BODY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:error\s*)?404\s*[-:|—–]?\s*(?:page\s*)?not\s+found\b", re.IGNORECASE),
    re.compile(r"\bthe\s+(?:requested\s+)?(?:page|url|resource|file|document)\s+(?:was\s+not\s+found|could\s+not\s+be\s+found|does\s+not\s+exist|cannot\s+be\s+found)\b", re.IGNORECASE),
    re.compile(r"\b(?:this|that)\s+page\s+(?:does\s+not\s+exist|doesn'?t\s+exist|cannot\s+be\s+found|could\s+not\s+be\s+found|isn'?t\s+available|has\s+been\s+(?:removed|deleted))\b", re.IGNORECASE),
    re.compile(r"\bwe\s+(?:couldn'?t|could\s+not|can'?t)\s+find\s+(?:the\s+page|that\s+page|what\s+you(?:'re|\s+are|\s+were)\s+looking\s+for)\b", re.IGNORECASE),
    re.compile(r"\bsorry,\s*(?:the\s+)?page\s+(?:you\s+(?:are\s+)?looking\s+for\s+)?(?:not\s+found|doesn'?t\s+exist|could\s+not\s+be\s+found)\b", re.IGNORECASE),
    re.compile(r"\bthere\s+isn'?t\s+a\s+github\s+pages\s+site\s+here\b", re.IGNORECASE),
    re.compile(r"\bthe\s+specified\s+key\s+does\s+not\s+exist\b", re.IGNORECASE),
    re.compile(r"<Code>\s*NoSuchKey\s*</Code>", re.IGNORECASE),
    re.compile(r"\bhttp\s+error\s+404\b", re.IGNORECASE),
    re.compile(r"\bnothing\s+(?:was\s+)?found\s+(?:at\s+this\s+location|here)\b", re.IGNORECASE),
)

# CDN / Cloudflare 1xxx & 5xx / Hosting error wrappers served with HTTP 200
_CDN_ERROR_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bcloudflare\b.*\berror\s+(?:5\d\d|10\d\d)\b", re.IGNORECASE | re.DOTALL),
    re.compile(r"\berror\s+10(?:00|01|02|03|04|06|07|08|10|12|14|15|16|18|19|20|25|33|34)\b.*\b(?:cloudflare|origin\s+dns|ray\s+id|dns\s+points)\b", re.IGNORECASE | re.DOTALL),
    re.compile(r"\borigin\s+dns\s+error\b", re.IGNORECASE),
    re.compile(r"\b502\s+bad\s+gateway\b", re.IGNORECASE),
    re.compile(r"\b503\s+service\s+(?:temporarily\s+)?unavailable\b", re.IGNORECASE),
    re.compile(r"\b504\s+gateway\s+time-?out\b", re.IGNORECASE),
    re.compile(r"\b500\s+internal\s+server\s+error\b", re.IGNORECASE),
    re.compile(r"\bwebsite\s+is\s+currently\s+unavailable\b", re.IGNORECASE),
    re.compile(r"\bthis\s+account\s+has\s+been\s+suspended\b", re.IGNORECASE),
    re.compile(r"\bdomain\s+has\s+expired\b", re.IGNORECASE),
)

# Active domain parking / for-sale CTA patterns (checked on title/meta/h1 and non-editorial body)
_PARKING_CTA_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bthis\s+domain(?:\s+name)?\s+(?:is|may\s+be)\s+(?:for\s+sale|available\s+for\s+purchase|parked)\b", re.IGNORECASE),
    re.compile(r"\bthe\s+domain\s+name\s+[a-z0-9.-]+\.[a-z]{2,}\s+(?:is|may\s+be)\s+for\s+sale\b", re.IGNORECASE),
    re.compile(r"^\s*domain(?:\s+name)?\s+(?:is\s+)?for\s+sale\b|\bdomain\s+for\s+sale\s*(?:[-:|—–]|$)", re.IGNORECASE),
    re.compile(r"\b(?:buy|purchase|acquire)\s+this\s+domain\b", re.IGNORECASE),
    re.compile(r"\binquire\s+about\s+(?:buying\s+)?this\s+domain\b", re.IGNORECASE),
    re.compile(r"\bmake\s+an\s+offer\s+on\s+this\s+domain\b", re.IGNORECASE),
    re.compile(r"\bget\s+this\s+domain\b", re.IGNORECASE),
    re.compile(r"\blease\s+to\s+own\b.*\b(?:domain|per\s+month|/mo)\b|\b(?:domain|buy\s+now)\b.*\blease\s+to\s+own\b", re.IGNORECASE | re.DOTALL),
    re.compile(r"\bparked\s+free,?\s+courtesy\s+of\b", re.IGNORECASE),
    re.compile(r"\bcourtesy\s+of\s+(?:registrar|godaddy|namecheap|sedo|enom|porkbun|dynadot)\b", re.IGNORECASE),
    re.compile(r"\b(?:this\s+)?domain\s+(?:was\s+recently\s+registered|is\s+registered)\s+at\s+(?:namecheap|godaddy|porkbun|gandi|name\.com)\b", re.IGNORECASE),
    re.compile(r"\bregistrar\s+parking\s+page\b", re.IGNORECASE),
    re.compile(r"\bfuture\s+home\s+of\s+something\s+quite\s+cool\b", re.IGNORECASE),
    re.compile(r"\bsedoparking\b|\bparkingcrew\b|\bbodis\.com\b|\bgodaddy\.com/domainsearch\b", re.IGNORECASE),
    re.compile(r"\b(?:sponsored\s+listings|related\s+searches)\b.*\b(?:privacy\s+policy|domain\s+owner|inquire)\b", re.IGNORECASE | re.DOTALL),
)

# Default unconfigured web server placeholder patterns (non-editorial pages)
_DEFAULT_PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bwelcome\s+to\s+nginx!\b", re.IGNORECASE),
    re.compile(r"\bnginx\s+web\s+server\s+is\s+successfully\s+installed\s+and\s+working\b", re.IGNORECASE),
    re.compile(r"\bapache2\s+(?:ubuntu|debian)\s+default\s+page\b", re.IGNORECASE),
    re.compile(r"\bdefault\s+web\s+site\s+page\b.*\bcpanel\b|\bcgi-sys/defaultwebpage\.cgi\b", re.IGNORECASE | re.DOTALL),
    re.compile(r"^\s*default\s+web\s+site\s+page\s*$", re.IGNORECASE),
    re.compile(r"\bwelcome\s+to\s+(?:centos|openresty|caddy|traefik)\b.*\bdefault\s+page\b", re.IGNORECASE | re.DOTALL),
)

# JavaScript client-side redirect detectors
_JS_REDIRECT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""(?:window\.|top\.|self\.)?location(?:\.href|\.pathname)?\s*=\s*["']([^"']+)["']""", re.IGNORECASE),
    re.compile(r"""(?:window\.|top\.|self\.)?location\.(?:replace|assign)\s*\(\s*["']([^"']+)["']\s*\)""", re.IGNORECASE),
)

_JSON_ERROR_STATUS_VALUES: frozenset[str] = frozenset(
    {"not_found", "not found", "error", "fail", "failed", "404", "410", "500", "503", "forbidden", "unauthorized"}
)


class _StructuralHTMLParser(HTMLParser):
    """Lightweight stdlib HTMLParser extracting semantic structure without regex fragility."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self.meta_descriptions: list[str] = []
        self.meta_refreshes: list[str] = []
        self.h1_list: list[str] = []
        self.h2_list: list[str] = []
        self.paragraphs: list[str] = []
        self.visible_parts: list[str] = []
        self.main_parts: list[str] = []
        self.article_parts: list[str] = []
        self.script_srcs: list[str] = []
        self.inline_scripts: list[str] = []
        self.iframe_srcs: list[str] = []
        self.link_hrefs: list[str] = []
        self.form_actions: list[str] = []
        self.has_article_tag: bool = False
        self.has_main_tag: bool = False
        self.has_spa_mount: bool = False

        self._in_title = False
        self._in_h1 = False
        self._in_h2 = False
        self._in_p = False
        self._in_script = False
        self._skip_depth = 0  # inside script, style, noscript, svg
        self._main_depth = 0
        self._article_depth = 0
        self._cur_h1: list[str] = []
        self._cur_h2: list[str] = []
        self._cur_p: list[str] = []
        self._cur_script: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if t == "title":
            self._in_title = True
        elif t == "h1":
            self._in_h1 = True
            self._cur_h1 = []
        elif t == "h2":
            self._in_h2 = True
            self._cur_h2 = []
        elif t == "p":
            self._in_p = True
            self._cur_p = []
        elif t == "article":
            self.has_article_tag = True
            self._article_depth += 1
        elif t == "main":
            self.has_main_tag = True
            self._main_depth += 1
        elif t == "script":
            self._skip_depth += 1
            self._in_script = True
            self._cur_script = []
            src = attr_map.get("src", "").strip()
            if src:
                self.script_srcs.append(src)
        elif t in {"style", "noscript", "svg"}:
            self._skip_depth += 1
        elif t == "iframe":
            src = attr_map.get("src", "").strip()
            if src:
                self.iframe_srcs.append(src)
        elif t == "a":
            href = attr_map.get("href", "").strip()
            if href:
                self.link_hrefs.append(href)
        elif t == "form":
            action = attr_map.get("action", "").strip()
            if action:
                self.form_actions.append(action)
        elif t == "meta":
            http_eq = attr_map.get("http-equiv", "").strip().lower()
            name = attr_map.get("name", "").strip().lower()
            prop = attr_map.get("property", "").strip().lower()
            content = attr_map.get("content", "").strip()
            if http_eq == "refresh" and content:
                m = re.search(r"url\s*=\s*([^;'\"]+)", content, re.IGNORECASE)
                if m:
                    self.meta_refreshes.append(m.group(1).strip().strip("\"'"))
            elif (name in {"description", "og:description", "twitter:description"} or prop in {"og:description", "og:title"}) and content:
                self.meta_descriptions.append(content)
        elif t == "div":
            div_id = attr_map.get("id", "").strip().lower()
            if div_id in {"root", "app", "__next", "__nuxt", "main-app"} or "data-reactroot" in attr_map:
                self.has_spa_mount = True

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "h1" and self._in_h1:
            self._in_h1 = False
            txt = _WS_RE.sub(" ", "".join(self._cur_h1)).strip()
            if txt:
                self.h1_list.append(txt)
        elif t == "h2" and self._in_h2:
            self._in_h2 = False
            txt = _WS_RE.sub(" ", "".join(self._cur_h2)).strip()
            if txt:
                self.h2_list.append(txt)
        elif t == "p" and self._in_p:
            self._in_p = False
            txt = _WS_RE.sub(" ", "".join(self._cur_p)).strip()
            if txt:
                self.paragraphs.append(txt)
        elif t == "article" and self._article_depth > 0:
            self._article_depth -= 1
        elif t == "main" and self._main_depth > 0:
            self._main_depth -= 1
        elif t == "script":
            if self._in_script:
                self._in_script = False
                code = "".join(self._cur_script).strip()
                if code:
                    self.inline_scripts.append(code)
            if self._skip_depth > 0:
                self._skip_depth -= 1
        elif t in {"style", "noscript", "svg"}:
            if self._skip_depth > 0:
                self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._cur_script.append(data)
            return
        if self._in_title:
            self.title_parts.append(data)
            return
        if self._skip_depth > 0:
            return
        if self._in_h1:
            self._cur_h1.append(data)
        if self._in_h2:
            self._cur_h2.append(data)
        if self._in_p:
            self._cur_p.append(data)
        if self._main_depth > 0:
            self.main_parts.append(data)
        if self._article_depth > 0:
            self.article_parts.append(data)
        self.visible_parts.append(data)


@dataclass(slots=True)
class AntiFake200Result:
    """Deterministic analysis result for an HTTP 200 (or 2xx) response."""

    is_fake_200: bool
    signals: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    title: str = ""
    visible_text_len: int = 0
    content_kind: str = "unknown"
    body_fingerprint: str = ""
    is_editorial: bool = False
    is_spa_shell: bool = False


def _parse_html_structure(html: str) -> _StructuralHTMLParser:
    parser = _StructuralHTMLParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        pass
    return parser


def extract_title(html: str) -> str:
    parsed = _parse_html_structure(html)
    return _WS_RE.sub(" ", "".join(parsed.title_parts)).strip()


def extract_visible_text(html: str) -> str:
    parsed = _parse_html_structure(html)
    return _WS_RE.sub(" ", " ".join(parsed.visible_parts)).strip()


def normalize_for_comparison(body: str, echoed_tokens: tuple[str, ...] = ()) -> str:
    """Normalize HTML/text body for SPA catch-all comparison by stripping echoed paths, UUIDs, nonces & timestamps."""
    cleaned = body
    for tok in echoed_tokens:
        if tok:
            cleaned = cleaned.replace(tok, "<PATH>")
    cleaned = _NONCE_ATTR_RE.sub('nonce="<NONCE>"', cleaned)
    cleaned = _UUID_RE.sub("<UUID>", cleaned)
    cleaned = _ISO_TS_RE.sub("<ISOTS>", cleaned)
    cleaned = _LONG_HEX_RE.sub("<HEX>", cleaned)
    cleaned = _UNIX_TS_RE.sub("<TS>", cleaned)
    cleaned = _WS_RE.sub(" ", cleaned).strip().lower()
    return cleaned[:24000]


def is_spa_shell_html(html: str, visible_text: str | None = None) -> bool:
    """Return True if HTML is a minimal JavaScript SPA shell with negligible visible content."""
    parsed = _parse_html_structure(html)
    vis = visible_text if visible_text is not None else _WS_RE.sub(" ", " ".join(parsed.visible_parts)).strip()
    has_script = bool(parsed.script_srcs or parsed.inline_scripts)
    return parsed.has_spa_mount and has_script and len(vis) < 220


def _host_is_parking(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    return any(h == ph or h.endswith("." + ph) for ph in _PARKING_HOSTS)


def _url_is_parking_infra(url_str: str) -> str | None:
    low = url_str.strip().lower()
    if "adsense/domains/caf.js" in low or "parking.godaddy.com" in low:
        return url_str
    parsed = urlparse(url_str)
    h = (parsed.hostname or "").lower().rstrip(".")
    if h and _host_is_parking(h):
        # Ignore generic godaddy.com links unless domainsearch/forsale/parking
        if h == "godaddy.com" or h.endswith(".godaddy.com"):
            if any(k in low for k in ("domainsearch", "forsale", "parking", "broker", "lander")):
                return h
            return None
        return h
    return None


def _path_targets_error(url_str: str) -> bool:
    parsed = urlparse(url_str.strip())
    segs = [s.lower() for s in parsed.path.strip("/").split("/") if s]
    return any(seg in _ERROR_PATH_SEGMENTS for seg in segs)


def _analyze_json_200(text: str) -> tuple[list[str], list[str]]:
    signals: list[str] = []
    reasons: list[str] = []
    try:
        parsed: Any = json.loads(text)
    except json.JSONDecodeError:
        return signals, reasons

    if parsed is None:
        signals.append("FAKE_200_NULL_JSON")
        reasons.append("HTTP 200 response body is literal JSON null")
        return signals, reasons

    if isinstance(parsed, dict):
        if len(parsed) == 0:
            signals.append("FAKE_200_EMPTY_JSON")
            reasons.append("HTTP 200 response body is an empty JSON object {}")
            return signals, reasons

        # GraphQL 200 with non-empty errors array and null/empty data
        errors_val = parsed.get("errors")
        if isinstance(errors_val, list) and len(errors_val) > 0:
            data_val = parsed.get("data")
            if data_val is None or data_val == {} or data_val == []:
                signals.append("FAKE_200_GRAPHQL_ERROR")
                first_msg = str(errors_val[0])[:160]
                reasons.append(f"HTTP 200 JSON payload reports errors array with no data: {first_msg}")

        # Explicit non-null/non-empty error field (note: "error": null and "errors": [] pass cleanly!)
        err_val = parsed.get("error")
        if err_val not in (None, False, "", [], {}):
            signals.append("FAKE_200_JSON_ERROR")
            reasons.append(f"HTTP 200 JSON payload contains non-empty error field: {str(err_val)[:160]}")

        status_val = parsed.get("status")
        if isinstance(status_val, int) and status_val >= 400:
            signals.append("FAKE_200_JSON_STATUS_ERROR")
            reasons.append(f"HTTP 200 JSON payload declares error status={status_val}")
        elif isinstance(status_val, str) and status_val.strip().lower() in _JSON_ERROR_STATUS_VALUES:
            signals.append("FAKE_200_JSON_STATUS_ERROR")
            reasons.append(f"HTTP 200 JSON payload declares status={status_val!r}")

        code_val = parsed.get("code")
        if isinstance(code_val, int) and code_val >= 400:
            signals.append("FAKE_200_JSON_CODE_ERROR")
            reasons.append(f"HTTP 200 JSON payload declares error code={code_val}")
        elif isinstance(code_val, str) and code_val.strip().lower() in _JSON_ERROR_STATUS_VALUES:
            signals.append("FAKE_200_JSON_CODE_ERROR")
            reasons.append(f"HTTP 200 JSON payload declares code={code_val!r}")

        if parsed.get("ok") is False or parsed.get("success") is False:
            if not signals:
                signals.append("FAKE_200_JSON_FAILURE")
                reasons.append("HTTP 200 JSON payload declares ok/success=false")

        for msg_key in ("message", "detail", "msg"):
            mv = parsed.get(msg_key)
            if isinstance(mv, str) and re.search(
                r"\b(not\s+found|does\s+not\s+exist|404|no\s+such|page\s+not\s+found)\b",
                mv,
                re.IGNORECASE,
            ):
                if not signals:
                    signals.append("FAKE_200_JSON_NOT_FOUND")
                    reasons.append(f"HTTP 200 JSON payload {msg_key!r} reports not-found state: {mv[:160]}")

    elif isinstance(parsed, list) and len(parsed) == 0:
        signals.append("FAKE_200_EMPTY_JSON")
        reasons.append("HTTP 200 response body is an empty JSON array []")

    return signals, reasons


def analyze_http_response(
    *,
    requested_url: str,
    final_url: str,
    status_code: int,
    headers: dict[str, str],
    body_bytes: bytes,
    redirect_chain: list[str] | None = None,
) -> AntiFake200Result:
    """Run Gen-2 two-layer structural Anti-Fake-200 analysis on an HTTP response."""
    signals: list[str] = []
    reasons: list[str] = []
    chain = list(redirect_chain or [])
    if not chain:
        chain = [requested_url, final_url]
    elif chain[-1] != final_url:
        chain.append(final_url)

    def _add(sig: str, reason: str) -> None:
        if sig not in signals:
            signals.append(sig)
            reasons.append(reason)

    # 1. Check EVERY hop in redirect chain for HTTPS -> HTTP downgrade (catches mid-chain HTTPS->HTTP->HTTPS!)
    req_scheme = (urlparse(requested_url).scheme or "").lower()
    if req_scheme == "https":
        for hop in chain[1:]:
            hop_scheme = (urlparse(hop).scheme or "").lower()
            if hop_scheme == "http":
                _add("TLS_HTTP_DOWNGRADE", f"HTTPS request traversed plaintext HTTP hop at {hop}")
                break

    # 2. Check redirect to known parking domain or explicit error path
    req_parsed = urlparse(requested_url)
    final_parsed = urlparse(final_url)
    req_host = (req_parsed.hostname or "").lower().rstrip(".")
    final_host = (final_parsed.hostname or "").lower().rstrip(".")

    if final_host != req_host and _url_is_parking_infra(final_url):
        _add(
            "FAKE_200_REDIRECT_TO_PARKING",
            f"Request redirected from {req_host} to domain-parking host {final_host}",
        )

    final_path_segs = [s.lower() for s in final_parsed.path.strip("/").split("/") if s]
    req_path_segs = [s.lower() for s in req_parsed.path.strip("/").split("/") if s]
    if final_path_segs and final_path_segs[-1] in _ERROR_PATH_SEGMENTS and final_path_segs != req_path_segs:
        _add(
            "FAKE_200_REDIRECT_TO_ERROR_PATH",
            f"Request redirected to error path {final_parsed.path!r} while returning HTTP {status_code}",
        )

    if not (200 <= status_code < 300):
        return AntiFake200Result(
            is_fake_200=bool(signals),
            signals=signals,
            reasons=reasons,
            content_kind="non_2xx",
            body_fingerprint=hashlib.sha256(body_bytes).hexdigest(),
        )

    text = body_bytes.decode("utf-8", errors="replace")
    stripped = text.strip()
    ct_header = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            ct_header = v.lower()
            break

    if len(stripped) == 0:
        _add(
            "FAKE_200_EMPTY_BODY",
            f"HTTP {status_code} response has empty or whitespace-only body ({len(body_bytes)} bytes)",
        )
        return AntiFake200Result(
            is_fake_200=True,
            signals=signals,
            reasons=reasons,
            visible_text_len=0,
            content_kind="empty",
            body_fingerprint=hashlib.sha256(body_bytes).hexdigest(),
        )

    # JSON inspection
    looks_json = (
        "application/json" in ct_header
        or "+json" in ct_header
        or (stripped.startswith(("{", "[")) and stripped.endswith(("}", "]")))
    )
    if looks_json:
        jsig, jreas = _analyze_json_200(stripped)
        for s, r in zip(jsig, jreas, strict=False):
            _add(s, r)
        return AntiFake200Result(
            is_fake_200=bool(signals),
            signals=signals,
            reasons=reasons,
            visible_text_len=len(stripped),
            content_kind="json",
            body_fingerprint=hashlib.sha256(stripped.encode("utf-8")).hexdigest(),
        )

    looks_html = (
        "text/html" in ct_header
        or "application/xhtml" in ct_header
        or "<html" in stripped[:1024].lower()
        or "<!doctype html" in stripped[:1024].lower()
        or "<title" in stripped[:4096].lower()
        or "<body" in stripped[:4096].lower()
    )

    if not looks_html:
        # Plain text / XML error checks (e.g., S3 NoSuchKey XML)
        visible = _WS_RE.sub(" ", stripped)
        if "<Code>NoSuchKey</Code>" in stripped or "The specified key does not exist" in stripped:
            _add("FAKE_200_SOFT_404_BODY", "HTTP 200 XML body reports S3 NoSuchKey error")
        return AntiFake200Result(
            is_fake_200=bool(signals),
            signals=signals,
            reasons=reasons,
            visible_text_len=len(visible),
            content_kind="text",
            body_fingerprint=hashlib.sha256(normalize_for_comparison(visible).encode("utf-8")).hexdigest(),
        )

    # Layer 1: Structural HTML parse
    doc = _parse_html_structure(text)
    title = _WS_RE.sub(" ", "".join(doc.title_parts)).strip()
    meta_desc = " ".join(doc.meta_descriptions).strip()
    visible = _WS_RE.sub(" ", " ".join(doc.visible_parts)).strip()
    main_text = _WS_RE.sub(" ", " ".join(doc.main_parts)).strip()
    visible_words = len(re.findall(r"[A-Za-z0-9]{2,}", visible))
    substantive_p = sum(1 for p in doc.paragraphs if len(p) >= 40)
    is_editorial = (doc.has_article_tag and visible_words >= 35) or (substantive_p >= 3 and visible_words >= 100)
    spa_shell = doc.has_spa_mount and bool(doc.script_srcs or doc.inline_scripts) and len(visible) < 220

    # Layer 2A: Meta-refresh redirects to error or parking URL
    for target in doc.meta_refreshes:
        if _path_targets_error(target):
            _add(
                "FAKE_200_META_REFRESH_ERROR",
                f"HTTP 200 HTML contains meta-refresh targeting error URL {target!r}",
            )
        elif _url_is_parking_infra(target):
            _add(
                "FAKE_200_META_REFRESH_PARKING",
                f"HTTP 200 HTML contains meta-refresh targeting parking URL {target!r}",
            )

    # Layer 2B: JavaScript client-side redirects to error or parking URL
    for js_code in doc.inline_scripts:
        for pat in _JS_REDIRECT_PATTERNS:
            for m in pat.finditer(js_code):
                js_target = m.group(1).strip()
                if _path_targets_error(js_target):
                    _add(
                        "FAKE_200_JS_REDIRECT_ERROR",
                        f"HTTP 200 HTML contains JavaScript redirect targeting error URL {js_target!r}",
                    )
                    break
                elif _url_is_parking_infra(js_target):
                    _add(
                        "FAKE_200_JS_REDIRECT_PARKING",
                        f"HTTP 200 HTML contains JavaScript redirect targeting parking URL {js_target!r}",
                    )
                    break

    # Layer 2C: Strict Soft-404 <title> and ALL <h1>/<h2> heading checks (never truncating huge boilerplate wrappers!)
    if title:
        for pat in _STRICT_SOFT_404_TITLE_PATTERNS:
            if pat.search(title):
                _add(
                    "FAKE_200_SOFT_404_TITLE",
                    f"HTTP 200 HTML <title> indicates error/not-found state: {title!r}",
                )
                break

    if "FAKE_200_SOFT_404_TITLE" not in signals:
        for heading in doc.h1_list + doc.h2_list:
            if len(heading) > 140:
                continue
            for pat in _STRICT_SOFT_404_TITLE_PATTERNS:
                if pat.search(heading):
                    _add(
                        "FAKE_200_SOFT_404_HEADING",
                        f"HTTP 200 HTML heading indicates error/not-found state: {heading!r}",
                    )
                    break
            if "FAKE_200_SOFT_404_HEADING" in signals:
                break

    # Layer 2D: CDN / Cloudflare 1xxx & 5xx error wrappers (checked on visible + main text)
    if not is_editorial:
        cdn_scope = main_text or visible
        for pat in _CDN_ERROR_PATTERNS:
            m = pat.search(cdn_scope[:16000]) or pat.search(visible[:16000])
            if m and len(visible) < 12000:
                _add(
                    "FAKE_200_CDN_ERROR_WRAPPER",
                    f"HTTP 200 response matches hosting/CDN error wrapper: {m.group(0)[:100]!r}",
                )
                break

    # Layer 2E: Soft-404 body checks (suppressed on genuine editorial <article> pages unless title/h1 already flagged!)
    if not is_editorial or "FAKE_200_SOFT_404_TITLE" in signals or "FAKE_200_SOFT_404_HEADING" in signals:
        body_targets = [main_text, visible] if main_text else [visible]
        for scope in body_targets:
            if not scope:
                continue
            for pat in _SOFT_404_BODY_PATTERNS:
                m = pat.search(scope)
                if m:
                    # Inspect main_text without size cutoff so 28KB boilerplate nav/footer cannot hide a buried 404!
                    if (
                        scope is main_text
                        or len(visible) < 8000
                        or "NoSuchKey" in m.group(0)
                        or "GitHub Pages" in m.group(0)
                    ):
                        _add(
                            "FAKE_200_SOFT_404_BODY",
                            f"HTTP 200 body matches soft-404 phrase: {m.group(0)!r}",
                        )
                        break
            if "FAKE_200_SOFT_404_BODY" in signals:
                break

    # Layer 2F: Domain parking infrastructure proof (active <script>, <iframe>, <a>, <form> to parking hosts)
    infra_urls = doc.script_srcs + doc.iframe_srcs + doc.link_hrefs + doc.form_actions
    for asset_url in infra_urls:
        park_hit = _url_is_parking_infra(asset_url)
        if park_hit is not None:
            # On an editorial research article, ignore plain outbound citation <a> links,
            # while STILL flagging parking <script>/<iframe src>/<form action>!
            if is_editorial and asset_url in doc.link_hrefs and asset_url not in (doc.script_srcs + doc.iframe_srcs + doc.form_actions):
                continue
            _add(
                "FAKE_200_PARKED_DOMAIN",
                f"HTTP 200 HTML embeds active domain-parking infrastructure asset: {park_hit!r}",
            )
            break

    # Layer 2G: Parking / for-sale CTA & metadata check (<title>, <meta description>, <h1>/<h2>, and non-editorial body)
    if "FAKE_200_PARKED_DOMAIN" not in signals:
        header_meta_fields = [title, meta_desc] + doc.h1_list[:4] + doc.h2_list[:4]
        for field_val in header_meta_fields:
            if not field_val:
                continue
            for pat in _PARKING_CTA_PATTERNS:
                m = pat.search(field_val)
                if m:
                    _add(
                        "FAKE_200_PARKED_DOMAIN",
                        f"HTTP 200 title/meta/heading matches domain-parking/for-sale lander: {m.group(0)[:120]!r}",
                    )
                    break
            if "FAKE_200_PARKED_DOMAIN" in signals:
                break

    if "FAKE_200_PARKED_DOMAIN" not in signals and not is_editorial and len(visible) < 6000:
        for pat in _PARKING_CTA_PATTERNS:
            m = pat.search(visible)
            if m:
                _add(
                    "FAKE_200_PARKED_DOMAIN",
                    f"HTTP 200 page matches domain-parking/for-sale indicator: {m.group(0)[:120]!r}",
                )
                break

    # Layer 2H: Default unconfigured web server placeholders ("Welcome to nginx!", Apache2 default, cPanel default)
    if not is_editorial and len(visible) < 4000:
        placeholder_scope = f"{title} {' '.join(doc.h1_list)} {visible}"
        for pat in _DEFAULT_PLACEHOLDER_PATTERNS:
            m = pat.search(placeholder_scope)
            if m:
                _add(
                    "FAKE_200_DEFAULT_PLACEHOLDER",
                    f"HTTP 200 response matches unconfigured web server default placeholder: {m.group(0)[:100]!r}",
                )
                break

    # Layer 2I: Zero-content ad-frame wrapper (iframe with negligible visible text)
    if len(visible) < 80 and doc.iframe_srcs and "FAKE_200_PARKED_DOMAIN" not in signals:
        _add(
            "FAKE_200_THIN_IFRAME_WRAPPER",
            f"HTTP 200 HTML contains near-empty visible text ({len(visible)} chars) wrapping iframe(s): {doc.iframe_srcs[:2]}",
        )

    norm_fp = hashlib.sha256(normalize_for_comparison(visible or stripped).encode("utf-8")).hexdigest()
    return AntiFake200Result(
        is_fake_200=bool(signals),
        signals=signals,
        reasons=reasons,
        title=title,
        visible_text_len=len(visible),
        content_kind="html",
        body_fingerprint=norm_fp,
        is_editorial=is_editorial,
        is_spa_shell=spa_shell,
    )


def compare_spa_catchall(
    *,
    target_path: str,
    target_body: str,
    target_title: str,
    probe_path: str,
    probe_status: int,
    probe_body: str,
    probe_title: str,
) -> tuple[bool, str]:
    """Compare target 200 response against a random nonexistent sibling UUID path probe."""
    if not (200 <= probe_status < 300):
        return False, ""

    norm_target = normalize_for_comparison(target_body, echoed_tokens=(target_path, target_path.lstrip("/")))
    norm_probe = normalize_for_comparison(probe_body, echoed_tokens=(probe_path, probe_path.lstrip("/")))
    if not norm_target or not norm_probe:
        return False, ""

    ratio = SequenceMatcher(None, norm_target, norm_probe).ratio()
    same_title = target_title.strip().lower() == probe_title.strip().lower()
    if ratio >= 0.92 and same_title:
        return (
            True,
            f"Random nonexistent sibling path {probe_path!r} also returned HTTP {probe_status} with "
            f"{ratio:.3f} normalized body similarity (UUID/nonce/timestamp-stripped) and identical title {target_title!r}",
        )
    return False, ""
