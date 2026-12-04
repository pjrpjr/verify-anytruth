"""Universal Claim & Entity Predicate Decomposer.

Auto-detects and decomposes raw user/agent inputs (freeform text, URLs, DOIs,
SEC claims, package identifiers, GitHub commit specs, or structured JSON) into
typed atomic predicates mapped to authoritative external registries.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from verify_anytruth.schema import ClaimType

# Standard DOI regex: 10.<registrant 4+ digits>/<suffix>
_DOI_RE = re.compile(r"\b(10\.\d{4,9}/[^\s\"'<>|,;]+)", re.IGNORECASE)
_DOI_PREFIX_RE = re.compile(r"^\s*(?:doi:\s*|https?://(?:dx\.)?doi\.org/)(.+?)\s*$", re.IGNORECASE)
_GITHUB_COMMIT_URL_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/commit/([0-9a-fA-F]{7,40})(?:[/?#].*)?$"
)
_GITHUB_REPO_URL_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/?$"
)
_GITHUB_PREFIX_RE = re.compile(
    r"^github:([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:@([0-9a-fA-F]{6,40}|[A-Za-z0-9_.-]+))?$",
    re.IGNORECASE,
)
_PYPI_PREFIX_RE = re.compile(
    r"^pypi:([A-Za-z0-9_.-]+)(?:(?:==|@)([A-Za-z0-9_.+-]+))?$",
    re.IGNORECASE,
)
_NPM_PREFIX_RE = re.compile(
    r"^npm:((?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+)(?:(?:==|@)([A-Za-z0-9_.+-]+))?$",
    re.IGNORECASE,
)
_PYPI_URL_RE = re.compile(
    r"^https?://pypi\.org/project/([A-Za-z0-9_.-]+)(?:/([A-Za-z0-9_.+-]+))?/?$",
    re.IGNORECASE,
)
_NPM_URL_RE = re.compile(
    r"^https?://(?:www\.)?npmjs\.com/package/((?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+)(?:/v/([A-Za-z0-9_.+-]+))?/?$",
    re.IGNORECASE,
)

# SEC claim patterns
_SEC_CIK_RE = re.compile(r"\bCIK0*(\d{1,10})\b", re.IGNORECASE)
_SEC_PREFIX_RE = re.compile(r"^(?:sec|ticker|edgar):\s*(.+)$", re.IGNORECASE)
_SEC_METRIC_ALIASES: dict[str, str] = {
    "revenue": "revenue",
    "revenues": "revenue",
    "sales": "revenue",
    "total_revenue": "revenue",
    "total revenue": "revenue",
    "net_income": "net_income",
    "net income": "net_income",
    "profit": "net_income",
    "earnings": "net_income",
    "assets": "assets",
    "total_assets": "assets",
    "total assets": "assets",
    "liabilities": "liabilities",
    "total_liabilities": "liabilities",
    "total liabilities": "liabilities",
    "operating_income": "operating_income",
    "operating income": "operating_income",
    "cash": "cash",
}
_SEC_CLAIM_RE = re.compile(
    r"^(?P<prefix>(?:sec|edgar|ticker):\s*)?"
    r"(?P<entity>CIK0*\d{1,10}|[A-Z0-9][A-Z0-9.-]{0,15})"
    r"(?:\s+(?:FY|fiscal\s*year\s*)?(?P<year>19\d{2}|20\d{2}))?"
    r"(?:\s+(?:10-K|10-Q))?"
    r"(?:\s+(?P<metric>total[_\s]+revenue|total[_\s]+assets|total[_\s]+liabilities|"
    r"net[_\s]+income|operating[_\s]+income|revenues?|sales|profit|earnings|assets|liabilities|cash)"
    r"(?:\s*(?:=|:|of|was|is)?\s*(?P<amount>\$?\s*[+-]?\d[\d,]*(?:\.\d+)?\s*(?:[KMBT]|thousand|million|billion|trillion)?))?)?$",
    re.IGNORECASE,
)

_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

_MULTIPLIERS: dict[str, float] = {
    "k": 1e3,
    "thousand": 1e3,
    "m": 1e6,
    "million": 1e6,
    "b": 1e9,
    "billion": 1e9,
    "t": 1e12,
    "trillion": 1e12,
}


@dataclass(slots=True)
class DecomposedClaim:
    """Structured decomposition of an input claim into verifiable predicates."""

    raw_input: str
    claim_type: ClaimType
    predicates: list[dict[str, Any]] = field(default_factory=list)
    normalized_target: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


def parse_financial_amount(raw: str | int | float) -> float:
    """Parse financial amount string like '$391.035B', '391,035,000,000', or '130.5 million'."""
    if isinstance(raw, (int, float)):
        return float(raw)
    cleaned = raw.strip().replace("$", "").replace(",", "").strip()
    m = re.match(
        r"^([+-]?\d+(?:\.\d+)?)\s*(k|m|b|t|thousand|million|billion|trillion)?$",
        cleaned,
        re.IGNORECASE,
    )
    if not m:
        raise ValueError(f"Unparseable financial amount: {raw!r}")
    base = float(m.group(1))
    unit = (m.group(2) or "").lower()
    return base * _MULTIPLIERS.get(unit, 1.0)


def is_ip_or_localhost(host: str) -> bool:
    """Return True if host is localhost or an IP literal (not a public DNS domain)."""
    h = host.strip().lower().rstrip(".")
    if h in {"localhost", "127.0.0.1", "::1", "0.0.0.0"} or h.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(h.strip("[]"))
        return True
    except ValueError:
        return False


def _clean_doi(raw_doi: str) -> str:
    """Trim trailing punctuation from extracted DOI while preserving valid parens."""
    doi = raw_doi.strip()
    while doi and doi[-1] in ".,;:]\"'":
        doi = doi[:-1]
    # Only strip trailing ')' if parens are unbalanced (DOIs like S0140-6736(97)11096-0 contain parens)
    while doi.endswith(")") and doi.count(")") > doi.count("("):
        doi = doi[:-1]
    return doi


def _decompose_structured_dict(data: dict[str, Any], raw_input: str) -> DecomposedClaim:
    """Decompose an explicit JSON claim object."""
    ct_raw = str(data.get("claim_type") or data.get("type") or "").strip().lower()

    if ct_raw == "vendor_profile" or (
        not ct_raw
        and sum(1 for k in ("domain", "url", "ticker", "cik", "package", "github", "doi") if k in data) >= 2
    ):
        predicates: list[dict[str, Any]] = []
        if "domain" in data or "url" in data:
            dom_target = str(data.get("url") or data["domain"])
            sub = decompose_claim(dom_target)
            for p in sub.predicates:
                if "claimed_founded_year" in data and p.get("kind") in {"domain_dns", "domain_rdap"}:
                    p = {**p, "claimed_founded_year": int(data["claimed_founded_year"])}
                predicates.append(p)
        if "ticker" in data or "cik" in data:
            sec_pred: dict[str, Any] = {
                "kind": "sec_filing",
                "ticker": str(data["ticker"]).upper() if data.get("ticker") else None,
                "cik": str(data["cik"]) if data.get("cik") else None,
            }
            if "fiscal_year" in data:
                sec_pred["fiscal_year"] = int(data["fiscal_year"])
            if "metric" in data:
                sec_pred["metric"] = _SEC_METRIC_ALIASES.get(
                    str(data["metric"]).lower(), str(data["metric"]).lower()
                )
            if "claimed_value" in data:
                sec_pred["claimed_value"] = parse_financial_amount(data["claimed_value"])
            predicates.append(sec_pred)
        if "package" in data:
            sub_pkg = decompose_claim(str(data["package"]))
            predicates.extend(sub_pkg.predicates)
        if "github" in data:
            gh_val = str(data["github"])
            if not gh_val.lower().startswith(("github:", "http://", "https://")):
                gh_val = f"github:{gh_val}"
            sub_gh = decompose_claim(gh_val)
            predicates.extend(sub_gh.predicates)
        if "doi" in data:
            sub_doi = decompose_claim(str(data["doi"]))
            predicates.extend(sub_doi.predicates)
        return DecomposedClaim(
            raw_input=raw_input,
            claim_type=ClaimType.VENDOR_PROFILE,
            predicates=predicates,
            normalized_target=str(data.get("domain") or data.get("name") or data.get("ticker") or "vendor"),
            metadata=data,
        )

    if ct_raw in {"doi", "citation"} or "doi" in data:
        doi_str = _clean_doi(str(data.get("doi", "")))
        pred: dict[str, Any] = {"kind": "academic_doi", "doi": doi_str}
        for key in ("title", "author", "year", "claimed_title", "claimed_author", "claimed_year"):
            if key in data and data[key] is not None:
                norm_k = key if key.startswith("claimed_") else f"claimed_{key}"
                pred[norm_k] = int(data[key]) if norm_k == "claimed_year" else str(data[key])
        has_meta = any(k.startswith("claimed_") for k in pred)
        return DecomposedClaim(
            raw_input=raw_input,
            claim_type=ClaimType.CITATION if has_meta else ClaimType.DOI,
            predicates=[pred],
            normalized_target=doi_str,
            metadata=data,
        )

    if ct_raw == "sec_claim" or "ticker" in data or "cik" in data:
        pred = {
            "kind": "sec_filing",
            "ticker": str(data["ticker"]).upper() if data.get("ticker") else None,
            "cik": str(data["cik"]) if data.get("cik") else None,
        }
        if data.get("fiscal_year") is not None:
            pred["fiscal_year"] = int(data["fiscal_year"])
        if data.get("metric"):
            m_raw = str(data["metric"]).strip().lower()
            pred["metric"] = _SEC_METRIC_ALIASES.get(m_raw, m_raw)
        if data.get("claimed_value") is not None:
            pred["claimed_value"] = parse_financial_amount(data["claimed_value"])
        return DecomposedClaim(
            raw_input=raw_input,
            claim_type=ClaimType.SEC_CLAIM,
            predicates=[pred],
            normalized_target=str(pred["ticker"] or pred["cik"] or ""),
            metadata=data,
        )

    if ct_raw in {"package", "commit"} or "ecosystem" in data or "repo" in data:
        if ct_raw == "commit" or "repo" in data:
            repo = str(data.get("repo", ""))
            owner, name = repo.split("/", 1) if "/" in repo else (str(data.get("owner", "")), str(data.get("name", "")))
            pred = {
                "kind": "github_commit",
                "owner": owner,
                "repo": name,
                "ref": str(data.get("commit") or data.get("sha") or data.get("ref") or "HEAD"),
            }
            return DecomposedClaim(
                raw_input=raw_input,
                claim_type=ClaimType.COMMIT,
                predicates=[pred],
                normalized_target=f"{owner}/{name}@{pred['ref']}",
                metadata=data,
            )
        eco = str(data.get("ecosystem", "pypi")).lower()
        pkg = str(data.get("name") or data.get("package", ""))
        ver = str(data["version"]) if data.get("version") else None
        pred = {"kind": "software_package", "ecosystem": eco, "package": pkg, "version": ver}
        return DecomposedClaim(
            raw_input=raw_input,
            claim_type=ClaimType.PACKAGE,
            predicates=[pred],
            normalized_target=f"{eco}:{pkg}" + (f"@{ver}" if ver else ""),
            metadata=data,
        )

    if "url" in data or "domain" in data:
        target = str(data.get("url") or data["domain"])
        sub = decompose_claim(target)
        if "claimed_founded_year" in data:
            for p in sub.predicates:
                if p.get("kind") == "domain_rdap":
                    p["claimed_founded_year"] = int(data["claimed_founded_year"])
        return sub

    raise ValueError(f"Unable to determine claim_type from structured input: {data!r}")


def _build_url_or_domain_predicates(
    raw_input: str,
    url: str,
    is_explicit_url: bool,
    claimed_founded_year: int | None = None,
) -> DecomposedClaim:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port
    scheme = (parsed.scheme or "https").lower()
    local_target = is_ip_or_localhost(host)

    predicates: list[dict[str, Any]] = []
    if not local_target and host:
        predicates.append({"kind": "domain_dns", "domain": host})
        rdap_pred: dict[str, Any] = {"kind": "domain_rdap", "domain": host}
        if claimed_founded_year is not None:
            rdap_pred["claimed_founded_year"] = claimed_founded_year
        predicates.append(rdap_pred)
        predicates.append({"kind": "domain_ct", "domain": host})
        predicates.append({"kind": "wayback", "url": url, "domain": host})

    if scheme == "https" and host:
        predicates.append(
            {"kind": "direct_tls", "host": host, "port": port or 443}
        )

    predicates.append({"kind": "http_probe", "url": url, "host": host, "scheme": scheme})

    return DecomposedClaim(
        raw_input=raw_input,
        claim_type=ClaimType.URL if is_explicit_url else ClaimType.DOMAIN,
        predicates=predicates,
        normalized_target=url if is_explicit_url else host,
        metadata={"host": host, "url": url, "local_target": local_target},
    )


def _try_parse_vendor_kv(text: str) -> DecomposedClaim | None:
    """Parse composite vendor string like 'vendor: domain=github.com ticker=MSFT'."""
    stripped = text.strip()
    is_prefixed = stripped.lower().startswith("vendor:")
    body = stripped[7:].strip() if is_prefixed else stripped
    kv_matches = re.findall(r"\b(domain|url|ticker|cik|package|pypi|npm|github|doi|founded|founded_year)=([^\s|]+)", body, re.IGNORECASE)
    if not is_prefixed and len(kv_matches) < 2:
        return None
    if not kv_matches:
        return None
    data: dict[str, Any] = {"claim_type": "vendor_profile"}
    for k, v in kv_matches:
        kl = k.lower()
        if kl in {"founded", "founded_year"}:
            data["claimed_founded_year"] = int(v)
        elif kl in {"pypi", "npm"}:
            data["package"] = f"{kl}:{v}"
        else:
            data[kl] = v
    return _decompose_structured_dict(data, text)


def _try_parse_citation_or_doi(text: str) -> DecomposedClaim | None:
    stripped = text.strip()

    # Pipe-delimited metadata format: "10.1038/nature12373 | year=2013 | author=Smith | title=..."
    doi_prefix_m = _DOI_PREFIX_RE.match(stripped)
    if doi_prefix_m and "|" not in stripped and " " not in doi_prefix_m.group(1).strip():
        doi = _clean_doi(doi_prefix_m.group(1))
        pred: dict[str, Any] = {"kind": "academic_doi", "doi": doi}
        if not _DOI_RE.fullmatch(doi):
            pred["malformed"] = True
        return DecomposedClaim(
            raw_input=text,
            claim_type=ClaimType.DOI,
            predicates=[pred],
            normalized_target=doi,
        )

    doi_match = _DOI_RE.search(stripped)
    if not doi_match:
        # Handle explicitly prefixed invalid/malformed DOIs like "doi:invalid-prefix/foo"
        if stripped.lower().startswith("doi:"):
            bad_doi = stripped[4:].strip()
            return DecomposedClaim(
                raw_input=text,
                claim_type=ClaimType.DOI,
                predicates=[{"kind": "academic_doi", "doi": bad_doi, "malformed": True}],
                normalized_target=bad_doi,
            )
        return None

    doi = _clean_doi(doi_match.group(1))
    pred: dict[str, Any] = {"kind": "academic_doi", "doi": doi}

    # Extract optional metadata claims around the DOI
    remainder = (stripped[: doi_match.start()] + " " + stripped[doi_match.end() :]).strip()
    remainder = re.sub(r"\b(?:doi:|https?://(?:dx\.)?doi\.org/)\s*", "", remainder, flags=re.IGNORECASE).strip()

    if remainder:
        # Look for explicit key=value or key: value fields (year, author, title)
        year_kv = re.search(r"\b(?:year|published)\s*[:=]\s*(19\d{2}|20\d{2})\b", remainder, re.IGNORECASE)
        if year_kv:
            pred["claimed_year"] = int(year_kv.group(1))
        else:
            paren_year = re.search(r"\((19\d{2}|20\d{2})\)", remainder)
            if paren_year:
                pred["claimed_year"] = int(paren_year.group(1))

        author_kv = re.search(r"\bauthor\s*[:=]\s*([^|;\n]+)", remainder, re.IGNORECASE)
        if author_kv:
            pred["claimed_author"] = author_kv.group(1).strip().strip("\"'")

        title_kv = re.search(r"\btitle\s*[:=]\s*([^|;\n]+)", remainder, re.IGNORECASE)
        if title_kv:
            pred["claimed_title"] = title_kv.group(1).strip().strip("\"'")
        else:
            quoted_title = re.search(r"[\"']([^\"']{6,})[\"']", remainder)
            if quoted_title:
                pred["claimed_title"] = quoted_title.group(1).strip()

        # Catch author name in "Author (2020) ..." pattern when no explicit author= key
        if "claimed_author" not in pred:
            lead_author = re.match(r"^([A-Z][A-Za-z'-]{1,30})(?:\s+et\s+al\.?)?\s*\((?:19|20)\d{2}\)", remainder)
            if lead_author:
                pred["claimed_author"] = lead_author.group(1).strip()

    has_meta = any(k.startswith("claimed_") for k in pred)
    return DecomposedClaim(
        raw_input=text,
        claim_type=ClaimType.CITATION if has_meta else ClaimType.DOI,
        predicates=[pred],
        normalized_target=doi,
    )


def decompose_claim(raw_input: str | dict[str, Any]) -> DecomposedClaim:
    """Auto-detect and decompose any supported claim input into atomic predicates."""
    if isinstance(raw_input, dict):
        return _decompose_structured_dict(raw_input, json.dumps(raw_input, sort_keys=True))

    text = raw_input.strip()
    if not text:
        raise ValueError("Claim input must not be empty")

    # 1. Structured JSON object string
    if text.startswith("{") and text.endswith("}"):
        try:
            parsed_json = json.loads(text)
            if isinstance(parsed_json, dict):
                return _decompose_structured_dict(parsed_json, text)
        except json.JSONDecodeError:
            pass

    # 2. Composite vendor profile (key=value)
    vendor = _try_parse_vendor_kv(text)
    if vendor is not None:
        return vendor

    # 3. Package / Commit explicit prefixes & registry URLs
    m = _PYPI_PREFIX_RE.match(text)
    if m:
        pkg, ver = m.group(1), m.group(2)
        return DecomposedClaim(
            raw_input=text,
            claim_type=ClaimType.PACKAGE,
            predicates=[{"kind": "software_package", "ecosystem": "pypi", "package": pkg, "version": ver}],
            normalized_target=f"pypi:{pkg}" + (f"=={ver}" if ver else ""),
        )

    m = _NPM_PREFIX_RE.match(text)
    if m:
        pkg, ver = m.group(1), m.group(2)
        return DecomposedClaim(
            raw_input=text,
            claim_type=ClaimType.PACKAGE,
            predicates=[{"kind": "software_package", "ecosystem": "npm", "package": pkg, "version": ver}],
            normalized_target=f"npm:{pkg}" + (f"@{ver}" if ver else ""),
        )

    m = _GITHUB_PREFIX_RE.match(text)
    if m:
        owner, repo, ref = m.group(1), m.group(2), m.group(3)
        return DecomposedClaim(
            raw_input=text,
            claim_type=ClaimType.COMMIT,
            predicates=[{"kind": "github_commit", "owner": owner, "repo": repo, "ref": ref}],
            normalized_target=f"github:{owner}/{repo}" + (f"@{ref}" if ref else ""),
        )

    m = _GITHUB_COMMIT_URL_RE.match(text)
    if m:
        owner, repo, sha = m.group(1), m.group(2), m.group(3)
        return DecomposedClaim(
            raw_input=text,
            claim_type=ClaimType.COMMIT,
            predicates=[{"kind": "github_commit", "owner": owner, "repo": repo, "ref": sha}],
            normalized_target=f"github:{owner}/{repo}@{sha}",
        )

    m = _PYPI_URL_RE.match(text)
    if m:
        pkg, ver = m.group(1), m.group(2)
        return DecomposedClaim(
            raw_input=text,
            claim_type=ClaimType.PACKAGE,
            predicates=[{"kind": "software_package", "ecosystem": "pypi", "package": pkg, "version": ver}],
            normalized_target=f"pypi:{pkg}" + (f"=={ver}" if ver else ""),
        )

    m = _NPM_URL_RE.match(text)
    if m:
        pkg, ver = m.group(1), m.group(2)
        return DecomposedClaim(
            raw_input=text,
            claim_type=ClaimType.PACKAGE,
            predicates=[{"kind": "software_package", "ecosystem": "npm", "package": pkg, "version": ver}],
            normalized_target=f"npm:{pkg}" + (f"@{ver}" if ver else ""),
        )

    # 4. DOI or Citation (including https://doi.org/...)
    doi_claim = _try_parse_citation_or_doi(text)
    if doi_claim is not None:
        return doi_claim

    # 5. Explicit HTTP/HTTPS URL (also check GitHub repo URLs -> URL + GitHub repo check)
    if text.lower().startswith(("http://", "https://")) and " " not in text:
        gh_repo_m = _GITHUB_REPO_URL_RE.match(text)
        if gh_repo_m:
            owner, repo = gh_repo_m.group(1), gh_repo_m.group(2)
            return DecomposedClaim(
                raw_input=text,
                claim_type=ClaimType.COMMIT,
                predicates=[{"kind": "github_commit", "owner": owner, "repo": repo, "ref": None}],
                normalized_target=f"github:{owner}/{repo}",
            )
        return _build_url_or_domain_predicates(text, text, is_explicit_url=True)

    # 6. Domain with optional founded-year claim: "example.com founded 1995"
    founded_m = re.match(
        r"^((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63})\s+(?:founded|since|established)\s+(19\d{2}|20\d{2})$",
        text,
        re.IGNORECASE,
    )
    if founded_m:
        dom = founded_m.group(1).lower()
        yr = int(founded_m.group(2))
        return _build_url_or_domain_predicates(
            text, f"https://{dom}/", is_explicit_url=False, claimed_founded_year=yr
        )

    # 7. Bare domain name
    if _DOMAIN_RE.match(text):
        dom = text.lower().rstrip(".")
        return _build_url_or_domain_predicates(text, f"https://{dom}/", is_explicit_url=False)

    # 8. SEC EDGAR claim (explicit prefix or "<TICKER> FY<YYYY> <metric> <amount>" or "CIK...")
    sec_m = _SEC_CLAIM_RE.match(text)
    if sec_m:
        entity = sec_m.group("entity").upper()
        year_s = sec_m.group("year")
        metric_s = sec_m.group("metric")
        amount_s = sec_m.group("amount")
        # Require either explicit sec:/ticker:/edgar: prefix, CIK..., or year/metric
        is_explicit_sec = bool(_SEC_PREFIX_RE.match(text)) or entity.startswith("CIK")
        if is_explicit_sec or year_s or metric_s:
            pred: dict[str, Any] = {"kind": "sec_filing"}
            if entity.startswith("CIK"):
                pred["cik"] = entity[3:].zfill(10)
                pred["ticker"] = None
            else:
                pred["ticker"] = entity
                pred["cik"] = None
            if year_s:
                pred["fiscal_year"] = int(year_s)
            if metric_s:
                norm_m = re.sub(r"\s+", " ", metric_s.strip().lower())
                pred["metric"] = _SEC_METRIC_ALIASES.get(norm_m, norm_m)
            if amount_s:
                pred["claimed_value"] = parse_financial_amount(amount_s)
            return DecomposedClaim(
                raw_input=text,
                claim_type=ClaimType.SEC_CLAIM,
                predicates=[pred],
                normalized_target=entity,
            )

    raise ValueError(
        f"Unsupported or unrecognized claim format: {text!r}. "
        "Supported forms: domain, https://url, DOI/citation, 'AAPL FY2024 revenue 391035000000', "
        "'pypi:<pkg>', 'npm:<pkg>', 'github:<owner>/<repo>@<sha>', or JSON claim object."
    )
