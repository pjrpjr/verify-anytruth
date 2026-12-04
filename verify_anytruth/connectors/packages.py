"""Software Package, Vulnerability (Google OSV), Open Source Insights, & GitHub Commit Connector."""

from __future__ import annotations

import asyncio
import os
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

PYPI_API_TMPL = "https://pypi.org/pypi/{pkg}/json"
NPM_API_TMPL = "https://registry.npmjs.org/{pkg}"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
DEPS_DEV_TMPL = "https://api.deps.dev/v3/systems/{system}/packages/{pkg}"
GITHUB_REPO_TMPL = "https://api.github.com/repos/{owner}/{repo}"
GITHUB_COMMIT_TMPL = "https://api.github.com/repos/{owner}/{repo}/commits/{ref}"
GITHUB_COMMIT_WEB_TMPL = "https://github.com/{owner}/{repo}/commit/{ref}"

# Top high-value packages used for deterministic Damerau-Levenshtein typosquat screening
TOP_PYPI_PACKAGES: frozenset[str] = frozenset(
    {
        "requests", "urllib3", "boto3", "botocore", "numpy", "pandas", "scipy",
        "setuptools", "wheel", "pip", "certifi", "charset-normalizer", "idna",
        "cryptography", "pydantic", "fastapi", "uvicorn", "flask", "django",
        "pytest", "httpx", "aiohttp", "sqlalchemy", "pillow", "matplotlib",
        "scikit-learn", "torch", "tensorflow", "transformers", "openai", "anthropic",
        "pyyaml", "click", "typer", "rich", "jinja2", "markupsafe", "packaging",
        "python-dateutil", "pytz", "six", "typing-extensions", "attrs", "cffi",
        "grpcio", "protobuf", "redis", "celery", "beautifulsoup4", "lxml",
        "paramiko", "psutil", "tqdm", "colorama", "virtualenv", "poetry",
    }
)

TOP_NPM_PACKAGES: frozenset[str] = frozenset(
    {
        "express", "lodash", "react", "react-dom", "axios", "chalk", "commander",
        "typescript", "webpack", "next", "vue", "angular", "moment", "dayjs",
        "semver", "dotenv", "debug", "uuid", "eslint", "prettier", "jest",
        "mocha", "yargs", "minimist", "body-parser", "cors", "mongoose",
        "sequelize", "jsonwebtoken", "bcrypt", "bcryptjs", "zod", "vite",
        "esbuild", "rollup", "tailwindcss", "postcss", "autoprefixer", "glob",
        "rimraf", "mkdirp", "fs-extra", "inquirer", "ora", "got", "node-fetch",
        "undici", "socket.io", "ws", "graphql", "apollo-server", "prisma",
        "next-auth", "stripe", "aws-sdk", "rxjs", "tslib", "ramda", "bluebird",
    }
)


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute optimal string alignment (Damerau-Levenshtein) distance."""
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,
                d[i][j - 1] + 1,
                d[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 1] + 1)
    return d[la][lb]


def detect_typosquat_target(ecosystem: str, package_name: str) -> tuple[str, int] | None:
    """Return (popular_target, edit_distance) if package_name looks like a typosquat."""
    norm = package_name.strip().lower().replace("_", "-")
    if norm.startswith("@") or len(norm) <= 3:
        return None
    corpus = TOP_PYPI_PACKAGES if ecosystem.lower() == "pypi" else TOP_NPM_PACKAGES
    if norm in corpus:
        return None

    best_match: tuple[str, int] | None = None
    for popular in corpus:
        if len(popular) <= 4:
            max_dist = 1
        else:
            max_dist = 2 if len(norm) >= 6 else 1
        if abs(len(norm) - len(popular)) > max_dist:
            continue
        dist = damerau_levenshtein(norm, popular)
        if 1 <= dist <= max_dist:
            if best_match is None or dist < best_match[1]:
                best_match = (popular, dist)
    return best_match


async def check_software_package(
    client: httpx.AsyncClient,
    *,
    ecosystem: str,
    package: str,
    version: str | None = None,
) -> ConnectorOutput:
    """Triangulate a PyPI or npm package against Registry + deps.dev + Google OSV."""
    eco = ecosystem.lower().strip()
    evidence: list[SourceEvidence] = []
    contradictions: list[Contradiction] = []

    if eco not in {"pypi", "npm"}:
        contradictions.append(
            Contradiction(
                code="UNSUPPORTED_ECOSYSTEM",
                authority="package_validator",
                field="package.ecosystem",
                claimed=eco,
                observed="unsupported package ecosystem",
                detail=f"Ecosystem {eco!r} is not supported (expected 'pypi' or 'npm').",
            )
        )
        return evidence, contradictions

    # Deterministic typosquat screen
    typo = detect_typosquat_target(eco, package)
    if typo is not None:
        target_pkg, dist = typo
        contradictions.append(
            Contradiction(
                code="PACKAGE_TYPOSQUAT_SUSPECT",
                authority="typosquat_detector",
                field="package.name",
                claimed=f"{eco}:{package}",
                observed=f"Damerau-Levenshtein distance {dist} from popular package {eco}:{target_pkg}",
                detail=(
                    f"Package name {package!r} in {eco} is edit-distance {dist} from "
                    f"high-popularity package {target_pkg!r} (typosquat risk indicator)."
                ),
                is_trap=True,
            )
        )

    reg_authority = eco
    if eco == "pypi":
        reg_url = PYPI_API_TMPL.format(pkg=quote(package, safe=""))
        osv_eco = "PyPI"
        deps_system = "pypi"
    else:
        reg_url = NPM_API_TMPL.format(pkg=quote(package, safe="@"))
        osv_eco = "npm"
        deps_system = "npm"

    deps_url = DEPS_DEV_TMPL.format(system=deps_system, pkg=quote(package, safe=""))
    osv_payload: dict[str, Any] = {"package": {"name": package, "ecosystem": osv_eco}}
    if version:
        osv_payload["version"] = version

    reg_headers = {"Accept": "application/vnd.npm.install-v1+json, application/json"} if eco == "npm" else None
    reg_task = fetch_with_capture(client, "GET", reg_url, headers=reg_headers, timeout=28.0, retries=2)
    deps_task = fetch_with_capture(client, "GET", deps_url, timeout=25.0, retries=2)
    osv_task = fetch_with_capture(client, "POST", OSV_QUERY_URL, json_body=osv_payload, timeout=25.0, retries=2)

    (reg_resp, reg_lat, reg_tls, reg_err), (deps_resp, deps_lat, deps_tls, deps_err), (
        osv_resp,
        osv_lat,
        osv_tls,
        osv_err,
    ) = await asyncio.gather(reg_task, deps_task, osv_task)

    package_exists = False
    version_exists = True

    # 1. Official Registry (PyPI or npm)
    if reg_err or reg_resp is None:
        evidence.append(
            build_error_evidence(
                authority=reg_authority,
                url=reg_url,
                error=reg_err or f"{eco} registry request failed",
                latency_ms=reg_lat,
            )
        )
    elif reg_resp.status_code == 404:
        evidence.append(
            build_response_evidence(
                authority=reg_authority,
                url=reg_url,
                response=reg_resp,
                latency_ms=reg_lat,
                tls_leaf_sha256=reg_tls,
                finding="contradicts",
                excerpt=f"{eco} registry HTTP 404: package {package!r} not found",
                structured={"ecosystem": eco, "package": package, "found": False},
            )
        )
        contradictions.append(
            Contradiction(
                code="PACKAGE_NOT_FOUND",
                authority=reg_authority,
                field="package.name",
                claimed=f"{eco}:{package}",
                observed=f"HTTP 404 in {eco} registry",
                detail=f"Official {eco} registry returned HTTP 404 for package {package!r}.",
                is_trap=True,
            )
        )
    elif reg_resp.status_code == 200:
        package_exists = True
        reg_data = reg_resp.json()
        if eco == "pypi":
            info = reg_data.get("info") or {}
            latest_ver = str(info.get("version", ""))
            releases = reg_data.get("releases") or {}
            summary_txt = str(info.get("summary", ""))[:140]
            if version and version not in releases:
                version_exists = False
        else:
            dist_tags = reg_data.get("dist-tags") or {}
            latest_ver = str(dist_tags.get("latest", ""))
            versions = reg_data.get("versions") or {}
            summary_txt = str(reg_data.get("description", ""))[:140]
            if version and version not in versions:
                version_exists = False

        # Detect npm official security-holding tombstone packages (removed typosquat/malware)
        is_npm_security_holding = eco == "npm" and (
            latest_ver.lower() == "0.0.1-security"
            or "security holding package" in summary_txt.lower()
        )
        if is_npm_security_holding:
            evidence.append(
                build_response_evidence(
                    authority=reg_authority,
                    url=reg_url,
                    response=reg_resp,
                    latency_ms=reg_lat,
                    tls_leaf_sha256=reg_tls,
                    finding="contradicts",
                    excerpt=f"npm security-holding tombstone for {package!r} (latest={latest_ver}): {summary_txt!r}",
                    structured={
                        "ecosystem": eco,
                        "package": package,
                        "latest_version": latest_ver,
                        "security_holding": True,
                    },
                )
            )
            contradictions.append(
                Contradiction(
                    code="PACKAGE_SECURITY_HOLDING",
                    authority=reg_authority,
                    field="package.security_status",
                    claimed=f"npm:{package}",
                    observed=f"npm security-holding tombstone (version={latest_ver})",
                    detail=(
                        f"Official npm registry marks package {package!r} as a security-holding "
                        f"tombstone (latest={latest_ver}), indicating prior removal by registry security."
                    ),
                    is_trap=True,
                )
            )
        elif version and not version_exists:
            evidence.append(
                build_response_evidence(
                    authority=reg_authority,
                    url=reg_url,
                    response=reg_resp,
                    latency_ms=reg_lat,
                    tls_leaf_sha256=reg_tls,
                    finding="contradicts",
                    excerpt=f"{eco} package {package!r} exists (latest={latest_ver}), but claimed version {version!r} not found",
                    structured={
                        "ecosystem": eco,
                        "package": package,
                        "latest_version": latest_ver,
                        "claimed_version": version,
                        "version_found": False,
                    },
                )
            )
            contradictions.append(
                Contradiction(
                    code="PACKAGE_VERSION_NOT_FOUND",
                    authority=reg_authority,
                    field="package.version",
                    claimed=f"{eco}:{package}@{version}",
                    observed=f"version {version!r} absent from {eco} registry (latest={latest_ver})",
                    detail=f"Version {version!r} is not published for {eco}:{package} (latest is {latest_ver}).",
                    is_trap=True,
                )
            )
        else:
            evidence.append(
                build_response_evidence(
                    authority=reg_authority,
                    url=reg_url,
                    response=reg_resp,
                    latency_ms=reg_lat,
                    tls_leaf_sha256=reg_tls,
                    finding="corroborates",
                    excerpt=f"{eco} package {package} latest={latest_ver} summary={summary_txt!r}",
                    structured={
                        "ecosystem": eco,
                        "package": package,
                        "latest_version": latest_ver,
                        "claimed_version": version,
                        "found": True,
                    },
                )
            )
    else:
        evidence.append(
            build_response_evidence(
                authority=reg_authority,
                url=reg_url,
                response=reg_resp,
                latency_ms=reg_lat,
                tls_leaf_sha256=reg_tls,
                finding="error",
            )
        )

    # 2. Google Open Source Insights (deps.dev)
    if deps_err or deps_resp is None:
        evidence.append(
            build_error_evidence(
                authority="deps_dev",
                url=deps_url,
                error=deps_err or "deps.dev request failed",
                latency_ms=deps_lat,
            )
        )
    elif deps_resp.status_code == 404:
        evidence.append(
            build_response_evidence(
                authority="deps_dev",
                url=deps_url,
                response=deps_resp,
                latency_ms=deps_lat,
                tls_leaf_sha256=deps_tls,
                finding="contradicts" if not package_exists else "neutral",
                excerpt=f"deps.dev HTTP 404 for {eco}:{package}",
                structured={"ecosystem": eco, "package": package, "found": False},
            )
        )
    elif deps_resp.status_code == 200:
        deps_data = deps_resp.json()
        vers = deps_data.get("versions") or []
        ver_strings = [str((v.get("versionKey") or {}).get("version", "")) for v in vers if isinstance(v, dict)]
        deps_has_ver = (version in ver_strings) if version else bool(ver_strings)
        evidence.append(
            build_response_evidence(
                authority="deps_dev",
                url=deps_url,
                response=deps_resp,
                latency_ms=deps_lat,
                tls_leaf_sha256=deps_tls,
                finding="corroborates" if deps_has_ver else "neutral",
                excerpt=f"deps.dev indexed {eco}:{package} ({len(ver_strings)} versions)",
                structured={
                    "ecosystem": eco,
                    "package": package,
                    "version_count": len(ver_strings),
                    "claimed_version_found": deps_has_ver,
                },
            )
        )
    else:
        evidence.append(
            build_response_evidence(
                authority="deps_dev",
                url=deps_url,
                response=deps_resp,
                latency_ms=deps_lat,
                tls_leaf_sha256=deps_tls,
                finding="error",
            )
        )

    # 3. Google OSV Vulnerability Graph
    if osv_err or osv_resp is None:
        evidence.append(
            build_error_evidence(
                authority="google_osv",
                url=OSV_QUERY_URL,
                error=osv_err or "OSV request failed",
                latency_ms=osv_lat,
            )
        )
    elif osv_resp.status_code == 200:
        osv_data = osv_resp.json()
        vulns = osv_data.get("vulns") or []
        vuln_ids = [str(v.get("id", "")) for v in vulns if isinstance(v, dict)]

        if version and vuln_ids:
            evidence.append(
                build_response_evidence(
                    authority="google_osv",
                    url=OSV_QUERY_URL,
                    response=osv_resp,
                    latency_ms=osv_lat,
                    tls_leaf_sha256=osv_tls,
                    finding="contradicts",
                    excerpt=f"Google OSV reports {len(vuln_ids)} vulnerabilities for {osv_eco}:{package}@{version}: {vuln_ids[:5]}",
                    structured={
                        "ecosystem": osv_eco,
                        "package": package,
                        "version": version,
                        "vuln_count": len(vuln_ids),
                        "vuln_ids": vuln_ids[:15],
                    },
                )
            )
            contradictions.append(
                Contradiction(
                    code="OSV_KNOWN_VULNERABILITY",
                    authority="google_osv",
                    field="package.vulnerabilities",
                    claimed=f"{eco}:{package}@{version} free of known vulnerabilities",
                    observed=f"{len(vuln_ids)} OSV advisories ({', '.join(vuln_ids[:5])})",
                    detail=(
                        f"Google OSV vulnerability database lists {len(vuln_ids)} advisories "
                        f"affecting {eco}:{package}@{version}: {', '.join(vuln_ids[:5])}."
                    ),
                    is_trap=True,
                )
            )
        else:
            # Google OSV returns HTTP 200 {} even for nonexistent packages — it NEVER proves
            # package existence and must remain 'neutral' when no advisories match.
            excerpt = (
                f"Google OSV queried {osv_eco}:{package}"
                + (f"@{version}" if version else "")
                + f": {len(vuln_ids)} advisories"
                + (" (historical across all versions)" if (not version and vuln_ids) else "")
            )
            evidence.append(
                build_response_evidence(
                    authority="google_osv",
                    url=OSV_QUERY_URL,
                    response=osv_resp,
                    latency_ms=osv_lat,
                    tls_leaf_sha256=osv_tls,
                    finding="neutral",
                    excerpt=excerpt,
                    structured={
                        "ecosystem": osv_eco,
                        "package": package,
                        "version": version,
                        "vuln_count": len(vuln_ids),
                        "vuln_ids": vuln_ids[:10],
                    },
                )
            )
    else:
        evidence.append(
            build_response_evidence(
                authority="google_osv",
                url=OSV_QUERY_URL,
                response=osv_resp,
                latency_ms=osv_lat,
                tls_leaf_sha256=osv_tls,
                finding="error",
            )
        )

    return evidence, contradictions


async def check_github_commit(
    client: httpx.AsyncClient,
    *,
    owner: str,
    repo: str,
    ref: str | None = None,
) -> ConnectorOutput:
    """Verify a GitHub repository and optional commit SHA against GitHub REST API + web endpoint."""
    evidence: list[SourceEvidence] = []
    contradictions: list[Contradiction] = []

    gh_headers: dict[str, str] = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("VERIFY_ANYTRUTH_GITHUB_TOKEN")
    if token:
        gh_headers["Authorization"] = f"Bearer {token}"

    repo_url = GITHUB_REPO_TMPL.format(owner=owner, repo=repo)
    repo_task = fetch_with_capture(client, "GET", repo_url, headers=gh_headers, timeout=22.0, retries=2)

    if ref:
        commit_api_url = GITHUB_COMMIT_TMPL.format(owner=owner, repo=repo, ref=quote(ref, safe=""))
        commit_web_url = GITHUB_COMMIT_WEB_TMPL.format(owner=owner, repo=repo, ref=quote(ref, safe=""))
        commit_task = fetch_with_capture(client, "GET", commit_api_url, headers=gh_headers, timeout=22.0, retries=2)
        web_task = fetch_with_capture(client, "HEAD", commit_web_url, timeout=22.0, retries=2)
        (repo_resp, repo_lat, repo_tls, repo_err), (com_resp, com_lat, com_tls, com_err), (
            web_resp,
            web_lat,
            web_tls,
            web_err,
        ) = await asyncio.gather(repo_task, commit_task, web_task)
    else:
        web_repo_url = f"https://github.com/{owner}/{repo}"
        web_task = fetch_with_capture(client, "HEAD", web_repo_url, timeout=22.0, retries=2)
        (repo_resp, repo_lat, repo_tls, repo_err), (web_resp, web_lat, web_tls, web_err) = (
            await asyncio.gather(repo_task, web_task)
        )
        com_resp = com_lat = com_tls = com_err = None  # type: ignore[assignment]
        commit_api_url = ""
        commit_web_url = web_repo_url

    # 1. Repo API check
    if repo_err or repo_resp is None:
        evidence.append(
            build_error_evidence(
                authority="github_repo_api",
                url=repo_url,
                error=repo_err or "GitHub repo API failed",
                latency_ms=repo_lat,
            )
        )
    elif repo_resp.status_code == 404:
        evidence.append(
            build_response_evidence(
                authority="github_repo_api",
                url=repo_url,
                response=repo_resp,
                latency_ms=repo_lat,
                tls_leaf_sha256=repo_tls,
                finding="contradicts",
                excerpt=f"GitHub API HTTP 404: repository {owner}/{repo} not found",
            )
        )
        contradictions.append(
            Contradiction(
                code="GITHUB_REPO_NOT_FOUND",
                authority="github_repo_api",
                field="github.repo",
                claimed=f"{owner}/{repo}",
                observed="HTTP 404 in GitHub API",
                detail=f"GitHub REST API returned HTTP 404 for repository {owner}/{repo}.",
                is_trap=True,
            )
        )
    elif repo_resp.status_code == 200:
        rd = repo_resp.json()
        evidence.append(
            build_response_evidence(
                authority="github_repo_api",
                url=repo_url,
                response=repo_resp,
                latency_ms=repo_lat,
                tls_leaf_sha256=repo_tls,
                finding="corroborates",
                excerpt=f"GitHub repo {rd.get('full_name')} default_branch={rd.get('default_branch')} stars={rd.get('stargazers_count')}",
                structured={
                    "full_name": rd.get("full_name"),
                    "default_branch": rd.get("default_branch"),
                    "stars": rd.get("stargazers_count"),
                    "archived": rd.get("archived"),
                },
            )
        )
    else:
        evidence.append(
            build_response_evidence(
                authority="github_repo_api",
                url=repo_url,
                response=repo_resp,
                latency_ms=repo_lat,
                tls_leaf_sha256=repo_tls,
                finding="error",
                excerpt=f"GitHub repo API returned HTTP {repo_resp.status_code}",
            )
        )

    # 2. Commit API check (when ref specified)
    if ref:
        if com_err or com_resp is None:
            evidence.append(
                build_error_evidence(
                    authority="github_commit_api",
                    url=commit_api_url,
                    error=com_err or "GitHub commit API failed",
                    latency_ms=float(com_lat or 0.0),
                )
            )
        elif com_resp.status_code in (404, 422):
            evidence.append(
                build_response_evidence(
                    authority="github_commit_api",
                    url=commit_api_url,
                    response=com_resp,
                    latency_ms=com_lat,
                    tls_leaf_sha256=com_tls,
                    finding="contradicts",
                    excerpt=f"GitHub API HTTP {com_resp.status_code}: commit {ref} not found in {owner}/{repo}",
                )
            )
            contradictions.append(
                Contradiction(
                    code="COMMIT_NOT_FOUND",
                    authority="github_commit_api",
                    field="github.commit",
                    claimed=f"{owner}/{repo}@{ref}",
                    observed=f"HTTP {com_resp.status_code} (commit not found in GitHub API)",
                    detail=f"GitHub API returned HTTP {com_resp.status_code} for commit {ref} in {owner}/{repo}.",
                    is_trap=True,
                )
            )
        elif com_resp.status_code == 200:
            cd = com_resp.json()
            sha = str(cd.get("sha", ""))
            commit_obj = cd.get("commit") or {}
            msg_first = str(commit_obj.get("message", "")).splitlines()[0][:120] if commit_obj.get("message") else ""
            author_date = ((commit_obj.get("author") or {}).get("date"))
            evidence.append(
                build_response_evidence(
                    authority="github_commit_api",
                    url=commit_api_url,
                    response=com_resp,
                    latency_ms=com_lat,
                    tls_leaf_sha256=com_tls,
                    finding="corroborates",
                    excerpt=f"GitHub commit {sha[:12]} date={author_date} msg={msg_first!r}",
                    structured={"sha": sha, "date": author_date, "message": msg_first},
                )
            )
        else:
            evidence.append(
                build_response_evidence(
                    authority="github_commit_api",
                    url=commit_api_url,
                    response=com_resp,
                    latency_ms=com_lat,
                    tls_leaf_sha256=com_tls,
                    finding="error",
                    excerpt=f"GitHub commit API returned HTTP {com_resp.status_code}",
                )
            )

    # 3. GitHub Web endpoint corroboration / rate-limit resilient backup
    if web_err or web_resp is None:
        evidence.append(
            build_error_evidence(
                authority="github_web",
                url=commit_web_url,
                error=web_err or "GitHub web HEAD failed",
                latency_ms=web_lat,
            )
        )
    elif web_resp.status_code == 404:
        evidence.append(
            build_response_evidence(
                authority="github_web",
                url=commit_web_url,
                response=web_resp,
                latency_ms=web_lat,
                tls_leaf_sha256=web_tls,
                finding="contradicts",
                excerpt=f"GitHub web HTTP 404 for {commit_web_url}",
            )
        )
        if not any(c.code in {"COMMIT_NOT_FOUND", "GITHUB_REPO_NOT_FOUND"} for c in contradictions):
            contradictions.append(
                Contradiction(
                    code="COMMIT_NOT_FOUND" if ref else "GITHUB_REPO_NOT_FOUND",
                    authority="github_web",
                    field="github.commit" if ref else "github.repo",
                    claimed=f"{owner}/{repo}" + (f"@{ref}" if ref else ""),
                    observed="HTTP 404 on github.com",
                    detail=f"GitHub web endpoint returned HTTP 404 for {commit_web_url}.",
                    is_trap=True,
                )
            )
    elif 200 <= web_resp.status_code < 300:
        evidence.append(
            build_response_evidence(
                authority="github_web",
                url=commit_web_url,
                response=web_resp,
                latency_ms=web_lat,
                tls_leaf_sha256=web_tls,
                finding="corroborates",
                excerpt=f"GitHub web HTTP {web_resp.status_code} verified {commit_web_url}",
                structured={"url": commit_web_url, "http_status": web_resp.status_code},
            )
        )
    else:
        evidence.append(
            build_response_evidence(
                authority="github_web",
                url=commit_web_url,
                response=web_resp,
                latency_ms=web_lat,
                tls_leaf_sha256=web_tls,
                finding="neutral",
                excerpt=f"GitHub web returned HTTP {web_resp.status_code}",
            )
        )

    return evidence, contradictions
