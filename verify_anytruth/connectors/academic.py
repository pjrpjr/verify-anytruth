"""Academic DOI & Citation Triangulation Connector: OpenAlex + Crossref."""

from __future__ import annotations

import asyncio
import re
import unicodedata
from typing import Any
from urllib.parse import quote

import httpx

from verify_anytruth.connectors.base import (
    ConnectorOutput,
    build_error_evidence,
    build_response_evidence,
    fetch_with_capture,
)
from verify_anytruth.schema import Contradiction, SourceEvidence

OPENALEX_BASE = "https://api.openalex.org/works/https://doi.org/"
CROSSREF_BASE = "https://api.crossref.org/works/"

_DOI_VALID_RE = re.compile(r"^10\.\d{4,9}/\S+$")
_STOPWORDS = frozenset({"the", "and", "for", "with", "from", "that", "this", "into", "using", "based", "over", "under"})


def _normalize_tokens(text: str) -> set[str]:
    norm = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii").lower()
    tokens = re.findall(r"[a-z0-9]{3,}", norm)
    return {t for t in tokens if t not in _STOPWORDS}


def _title_similarity(claimed: str, observed: str) -> float:
    a = _normalize_tokens(claimed)
    b = _normalize_tokens(observed)
    if not a or not b:
        return 0.0
    inter = len(a & b)
    return inter / min(len(a), len(b))


_HONORIFICS = frozenset({"dr", "prof", "mr", "mrs", "ms", "sir", "et", "al", "jr", "sr", "ii", "iii", "iv", "phd", "md"})
_SURNAME_PARTICLES = frozenset({"van", "von", "de", "del", "della", "di", "da", "la", "le", "der", "den", "ten", "ter", "al", "bin", "ibn", "st", "saint"})


def _tokenize_name(name: str) -> list[str]:
    norm = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii").lower()
    raw_tokens = re.findall(r"[a-z]+", norm)
    return [t for t in raw_tokens if t not in _HONORIFICS]


def _parse_author_name(name: str) -> tuple[str | None, list[str]]:
    """Return (primary_surname, given_tokens) for 'First [Mid] Last' or 'Last, First'."""
    if "," in name:
        before, after = name.split(",", 1)
        sur_tokens = _tokenize_name(before)
        giv_tokens = _tokenize_name(after)
        if not sur_tokens:
            return None, giv_tokens
        return sur_tokens[-1], giv_tokens
    tokens = _tokenize_name(name)
    if not tokens:
        return None, []
    if len(tokens) == 1:
        return tokens[0], []
    return tokens[-1], tokens[:-1]


def _given_compatible(claimed_given: list[str], obs_given: list[str]) -> bool:
    """Verify claimed given name/initial is compatible with observed author's given tokens."""
    if not claimed_given or not obs_given:
        return True
    cg = claimed_given[0]
    for og in obs_given:
        if len(cg) == 1 or len(og) == 1:
            if cg[0] == og[0]:
                return True
        elif cg == og:
            return True
    return False


def _author_matches(claimed_author: str, observed_authors: list[str]) -> bool:
    """Strict word-bounded surname + compatible given-name matching per individual author."""
    claimed_surname, claimed_given = _parse_author_name(claimed_author)
    if not claimed_surname:
        return True

    for obs in observed_authors:
        obs_surname, obs_given = _parse_author_name(obs)
        if not obs_surname:
            continue
        obs_all_tokens = _tokenize_name(obs)
        # Allow matching primary surname OR compound surname tail tokens (excluding leading given name
        # when the observed author has multiple tokens and a different surname!)
        surname_candidates = {obs_surname}
        if len(obs_all_tokens) >= 3:
            # e.g. "Maria Garcia Lopez" -> surname tokens after first given name
            surname_candidates.update(t for t in obs_all_tokens[1:] if len(t) >= 2 and t not in _SURNAME_PARTICLES)

        if claimed_surname in surname_candidates:
            if _given_compatible(claimed_given, obs_given):
                return True
    return False


def _detect_crossref_retraction(msg: dict[str, Any]) -> tuple[bool, str | None]:
    """Detect Crossref retraction notices via relation, updated-by, update-to, and title."""
    relation = msg.get("relation") or {}
    if isinstance(relation, dict):
        if relation.get("is-retracted-by"):
            return True, f"relation.is-retracted-by={relation['is-retracted-by']}"
        if relation.get("is-retraction-of"):
            return True, "record itself is a retraction notice (relation.is-retraction-of)"

    updated_by = msg.get("updated-by") or []
    if isinstance(updated_by, list):
        for upd in updated_by:
            if not isinstance(upd, dict):
                continue
            utype = str(upd.get("type", "")).lower()
            ulabel = str(upd.get("label", "")).lower()
            if "retract" in utype or "retract" in ulabel or "withdraw" in utype:
                return True, f"updated-by type={utype!r} label={ulabel!r} doi={upd.get('DOI')}"

    update_to = msg.get("update-to") or []
    if isinstance(update_to, list):
        for upd in update_to:
            if not isinstance(upd, dict):
                continue
            utype = str(upd.get("type", "")).lower()
            ulabel = str(upd.get("label", "")).lower()
            if "retract" in utype or "retract" in ulabel:
                return True, f"update-to type={utype!r} label={ulabel!r}"

    titles = msg.get("title") or []
    title_str = str(titles[0]) if isinstance(titles, list) and titles else ""
    if re.match(r"^\s*(?:\[?\s*retracted\b|retraction\s*[:\-])", title_str, re.IGNORECASE):
        return True, f"title indicates retraction: {title_str[:120]}"

    return False, None


def _extract_crossref_years(msg: dict[str, Any]) -> set[int]:
    years: set[int] = set()
    for key in ("published-print", "published-online", "published", "issued", "created"):
        obj = msg.get(key)
        if isinstance(obj, dict):
            parts = obj.get("date-parts")
            if isinstance(parts, list) and parts and isinstance(parts[0], list) and parts[0]:
                yr = parts[0][0]
                if isinstance(yr, int):
                    years.add(yr)
    return years


async def check_academic_doi(
    client: httpx.AsyncClient,
    *,
    doi: str,
    claimed_year: int | None = None,
    claimed_author: str | None = None,
    claimed_title: str | None = None,
    malformed: bool = False,
) -> ConnectorOutput:
    """Triangulate an academic DOI and optional citation claims against OpenAlex & Crossref."""
    evidence: list[SourceEvidence] = []
    contradictions: list[Contradiction] = []

    clean_doi = doi.strip()
    if malformed or not _DOI_VALID_RE.match(clean_doi):
        contradictions.append(
            Contradiction(
                code="DOI_MALFORMED",
                authority="doi_validator",
                field="doi.syntax",
                claimed=clean_doi,
                observed="invalid DOI syntax (expected 10.<registrant>/<suffix>)",
                detail=f"Claimed identifier {clean_doi!r} does not conform to ISO 26324 DOI syntax.",
                is_trap=True,
            )
        )
        return evidence, contradictions

    encoded_doi = quote(clean_doi, safe="/()")
    oa_url = f"{OPENALEX_BASE}{encoded_doi}"
    cr_url = f"{CROSSREF_BASE}{quote(clean_doi, safe='')}"

    oa_task = fetch_with_capture(client, "GET", oa_url, timeout=28.0, retries=2)
    cr_task = fetch_with_capture(client, "GET", cr_url, timeout=30.0, retries=2)
    (oa_resp, oa_lat, oa_tls, oa_err), (cr_resp, cr_lat, cr_tls, cr_err) = await asyncio.gather(
        oa_task, cr_task
    )

    observed_titles: list[str] = []
    observed_authors: list[str] = []
    observed_years: set[int] = set()
    retracted_reasons: list[tuple[str, str]] = []

    # 1. OpenAlex
    if oa_err or oa_resp is None:
        evidence.append(
            build_error_evidence(
                authority="openalex",
                url=oa_url,
                error=oa_err or "OpenAlex request failed",
                latency_ms=oa_lat,
            )
        )
    elif oa_resp.status_code == 404:
        evidence.append(
            build_response_evidence(
                authority="openalex",
                url=oa_url,
                response=oa_resp,
                latency_ms=oa_lat,
                tls_leaf_sha256=oa_tls,
                finding="contradicts",
                excerpt=f"OpenAlex HTTP 404: DOI {clean_doi} not found",
                structured={"doi": clean_doi, "found": False},
            )
        )
        contradictions.append(
            Contradiction(
                code="DOI_NOT_FOUND",
                authority="openalex",
                field="doi",
                claimed=clean_doi,
                observed="HTTP 404 (not found in OpenAlex)",
                detail=f"OpenAlex registry returned HTTP 404 for DOI {clean_doi}.",
                is_trap=True,
            )
        )
    elif oa_resp.status_code == 200:
        oa_data = oa_resp.json()
        title = str(oa_data.get("display_name") or oa_data.get("title") or "")
        pub_year = oa_data.get("publication_year")
        is_retracted = bool(oa_data.get("is_retracted", False))
        authors = [
            str((a.get("author") or {}).get("display_name", ""))
            for a in (oa_data.get("authorships") or [])
            if isinstance(a, dict)
        ]
        if title:
            observed_titles.append(title)
        if isinstance(pub_year, int):
            observed_years.add(pub_year)
        observed_authors.extend(authors)

        oa_finding = "corroborates"
        if is_retracted:
            oa_finding = "contradicts"
            retracted_reasons.append(("openalex", "is_retracted=true in OpenAlex record"))

        structured = {
            "doi": clean_doi,
            "openalex_id": oa_data.get("id"),
            "title": title,
            "publication_year": pub_year,
            "is_retracted": is_retracted,
            "cited_by_count": oa_data.get("cited_by_count"),
            "authors": authors[:10],
        }
        excerpt = (
            f"OpenAlex title={title!r} year={pub_year} is_retracted={is_retracted} "
            f"authors={authors[:3]}"
        )
        evidence.append(
            build_response_evidence(
                authority="openalex",
                url=oa_url,
                response=oa_resp,
                latency_ms=oa_lat,
                tls_leaf_sha256=oa_tls,
                finding=oa_finding,  # type: ignore[arg-type]
                excerpt=excerpt,
                structured=structured,
            )
        )
    else:
        evidence.append(
            build_response_evidence(
                authority="openalex",
                url=oa_url,
                response=oa_resp,
                latency_ms=oa_lat,
                tls_leaf_sha256=oa_tls,
                finding="error",
            )
        )

    # 2. Crossref
    if cr_err or cr_resp is None:
        evidence.append(
            build_error_evidence(
                authority="crossref",
                url=cr_url,
                error=cr_err or "Crossref request failed",
                latency_ms=cr_lat,
            )
        )
    elif cr_resp.status_code == 404:
        evidence.append(
            build_response_evidence(
                authority="crossref",
                url=cr_url,
                response=cr_resp,
                latency_ms=cr_lat,
                tls_leaf_sha256=cr_tls,
                finding="contradicts",
                excerpt=f"Crossref HTTP 404: DOI {clean_doi} not found",
                structured={"doi": clean_doi, "found": False},
            )
        )
        contradictions.append(
            Contradiction(
                code="DOI_NOT_FOUND",
                authority="crossref",
                field="doi",
                claimed=clean_doi,
                observed="HTTP 404 (not found in Crossref)",
                detail=f"Crossref DOI registration agency returned HTTP 404 for DOI {clean_doi}.",
                is_trap=True,
            )
        )
    elif cr_resp.status_code == 200:
        cr_json = cr_resp.json()
        msg = cr_json.get("message") or {}
        titles = msg.get("title") or []
        title = str(titles[0]) if isinstance(titles, list) and titles else ""
        cr_years = _extract_crossref_years(msg)
        authors = []
        for a in msg.get("author") or []:
            if isinstance(a, dict):
                full = f"{a.get('given', '')} {a.get('family', '')}".strip() or str(a.get("name", ""))
                if full:
                    authors.append(full)

        cr_retracted, cr_retract_detail = _detect_crossref_retraction(msg)
        if title:
            observed_titles.append(title)
        observed_years.update(cr_years)
        observed_authors.extend(authors)

        cr_finding = "corroborates"
        if cr_retracted:
            cr_finding = "contradicts"
            retracted_reasons.append(("crossref", cr_retract_detail or "retracted in Crossref"))

        structured = {
            "doi": clean_doi,
            "title": title,
            "years": sorted(cr_years),
            "type": msg.get("type"),
            "publisher": msg.get("publisher"),
            "is_retracted": cr_retracted,
            "retraction_detail": cr_retract_detail,
            "authors": authors[:10],
        }
        excerpt = (
            f"Crossref title={title!r} years={sorted(cr_years)} type={msg.get('type')} "
            f"retracted={cr_retracted} authors={authors[:3]}"
        )
        evidence.append(
            build_response_evidence(
                authority="crossref",
                url=cr_url,
                response=cr_resp,
                latency_ms=cr_lat,
                tls_leaf_sha256=cr_tls,
                finding=cr_finding,  # type: ignore[arg-type]
                excerpt=excerpt,
                structured=structured,
            )
        )
    else:
        evidence.append(
            build_response_evidence(
                authority="crossref",
                url=cr_url,
                response=cr_resp,
                latency_ms=cr_lat,
                tls_leaf_sha256=cr_tls,
                finding="error",
            )
        )

    # 3. Retraction contradictions
    for auth, reason in retracted_reasons:
        contradictions.append(
            Contradiction(
                code="DOI_RETRACTED",
                authority=auth,
                field="doi.retraction_status",
                claimed=f"active non-retracted work ({clean_doi})",
                observed=reason,
                detail=f"Authoritative bibliographic record ({auth}) flags DOI {clean_doi} as retracted: {reason}.",
                is_trap=True,
            )
        )

    # 4. Citation metadata cross-checks (only when DOI was resolved in >= 1 registry)
    if observed_years and claimed_year is not None:
        if claimed_year not in observed_years:
            contradictions.append(
                Contradiction(
                    code="DOI_YEAR_MISMATCH",
                    authority="openalex+crossref",
                    field="citation.year",
                    claimed=str(claimed_year),
                    observed=f"registered publication year(s) {sorted(observed_years)}",
                    detail=(
                        f"Claimed publication year {claimed_year} does not match authoritative "
                        f"bibliographic year(s) {sorted(observed_years)} for DOI {clean_doi}."
                    ),
                    is_trap=True,
                )
            )

    if observed_authors and claimed_author is not None:
        if not _author_matches(claimed_author, observed_authors):
            contradictions.append(
                Contradiction(
                    code="DOI_AUTHOR_MISMATCH",
                    authority="openalex+crossref",
                    field="citation.author",
                    claimed=claimed_author,
                    observed=f"registered authors {observed_authors[:5]}",
                    detail=(
                        f"Claimed author {claimed_author!r} does not appear in authoritative "
                        f"author list {observed_authors[:5]} for DOI {clean_doi}."
                    ),
                    is_trap=True,
                )
            )

    if observed_titles and claimed_title is not None:
        best_sim = max(_title_similarity(claimed_title, t) for t in observed_titles)
        if best_sim < 0.35:
            contradictions.append(
                Contradiction(
                    code="DOI_TITLE_MISMATCH",
                    authority="openalex+crossref",
                    field="citation.title",
                    claimed=claimed_title,
                    observed=f"registered title {observed_titles[0]!r}",
                    detail=(
                        f"Claimed title {claimed_title!r} diverges from authoritative title "
                        f"{observed_titles[0]!r} (token overlap {best_sim:.2f}) for DOI {clean_doi}."
                    ),
                    is_trap=True,
                )
            )

    return evidence, contradictions
