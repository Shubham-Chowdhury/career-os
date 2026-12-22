"""Independent HTTPS deployment verification with SSRF & byte-level checks (`T-702` Part 2B).

Derives every observation strictly from actual HTTP response bytes (never caller-supplied
expected digests). Uses Python 3.12 stdlib only; zero new dependencies. Live production
HTTP verification remains disabled while `for_production=True`.
"""

from __future__ import annotations

import ipaddress
import socket
from datetime import datetime
from typing import Literal, Protocol
from urllib.parse import urlparse

from pydantic import Field, StrictBool, StrictFloat, StrictInt, StrictStr, ValidationError

from careeros.errors import ReleaseError
from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel
from careeros.portfolio.models import PortfolioContent
from careeros.release.models import (
    CandidateApprovalBinding,
    DeploymentVerificationEvidence,
    compute_candidate_binding_digest,
    sha256_bytes,
)

_NO_CACHE_HEADERS: dict[str, str] = {
    "Cache-Control": "no-cache",
    "Pragma": "no-cache",
}


class HttpResponse(StrictBaseModel):
    """Minimal HTTP response contract returned by injectable transports."""

    status_code: StrictInt = Field(ge=100, le=599)
    body: bytes
    headers: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    final_url: NonEmptyStr = Field(max_length=1024)
    redirect_location: StrictStr | None = Field(default=None, max_length=1024)


class HttpArtifactTransportProtocol(Protocol):
    """Injectable HTTP GET transport for deterministic testing & future live verification."""

    @property
    def transport_kind(self) -> Literal["synthetic", "production"]: ...

    def fetch(
        self,
        *,
        url: str,
        headers: dict[str, str],
        timeout_seconds: float,
        max_bytes: int,
    ) -> HttpResponse: ...


class HostResolverProtocol(Protocol):
    """Injectable DNS resolver used to block SSRF to private/loopback/reserved addresses."""

    def resolve(self, host: str) -> tuple[str, ...]: ...


class SystemHostResolver:
    """Default stdlib DNS resolver (used only when live resolution is authorized)."""

    def resolve(self, host: str) -> tuple[str, ...]:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        return tuple(sorted({str(info[4][0]) for info in infos}))


class DisabledProductionHttpTransport:
    """Explicit production HTTP transport refusing live network calls while disabled."""

    @property
    def transport_kind(self) -> Literal["synthetic", "production"]:
        return "production"

    def fetch(
        self,
        *,
        url: str,
        headers: dict[str, str],
        timeout_seconds: float,
        max_bytes: int,
    ) -> HttpResponse:
        raise ReleaseError(
            "Production HTTP verification transport is disabled.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )


class HttpVerificationTarget(StrictBaseModel):
    """Explicit HTTPS target origin, host allowlist, URL mappings, and safety budgets."""

    portfolio_origin: NonEmptyStr = Field(max_length=256)
    allowed_hosts: frozenset[StrictStr]
    site_path: NonEmptyStr = Field(default="/", max_length=256)
    cv_url_path: NonEmptyStr = Field(default="/cv/resume.pdf", max_length=256)
    content_url_path: NonEmptyStr = Field(default="/data/content.json", max_length=256)
    artifact_url_paths: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    designated_cv_path: NonEmptyStr = Field(max_length=256)
    designated_content_path: NonEmptyStr = Field(max_length=256)
    max_response_bytes: StrictInt = Field(default=5_000_000, ge=1, le=20_000_000)
    timeout_seconds: StrictFloat = Field(default=10.0, gt=0.0, le=60.0)
    max_attempts: StrictInt = Field(default=3, ge=1, le=5)
    require_release_identity_header: StrictBool = True
    release_identity_header: NonEmptyStr = Field(default="x-careeros-deployment-id", max_length=128)
    commit_identity_header: NonEmptyStr = Field(default="x-careeros-commit-sha", max_length=128)


class HttpVerificationOutcome(StrictBaseModel):
    """Independent HTTP verification result derived strictly from observed response bytes."""

    verified: StrictBool
    errors: tuple[StrictStr, ...] = ()
    site_http_status: StrictInt | None = None
    cv_http_status: StrictInt | None = None
    observed_content_digest: Sha256Digest | None = None
    observed_cv_sha256: Sha256Digest | None = None
    observed_artifact_digests: dict[StrictStr, Sha256Digest] = Field(default_factory=dict)
    observed_deployment_id: StrictStr | None = None
    observed_commit_sha: StrictStr | None = None
    attempts_used: StrictInt = Field(ge=0)
    evidence: DeploymentVerificationEvidence | None = None


def _is_unsafe_ip(raw_ip: str) -> bool:
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError:
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_safe_https_url(
    url: str,
    *,
    portfolio_origin: str,
    allowed_hosts: frozenset[str],
    resolver: HostResolverProtocol | None = None,
) -> tuple[bool, str | None]:
    """Enforce HTTPS, exact origin/host allowlist, no userinfo, and SSRF IP protections."""
    origin_p = urlparse(portfolio_origin)
    if (
        origin_p.scheme != "https"
        or not origin_p.hostname
        or origin_p.username is not None
        or origin_p.password is not None
        or origin_p.query
        or origin_p.fragment
    ):
        return False, "invalid_portfolio_origin"

    parsed = urlparse(url)
    if parsed.scheme != "https":
        return False, "insecure_url_scheme"
    if parsed.username is not None or parsed.password is not None:
        return False, "embedded_url_credentials_forbidden"
    host = (parsed.hostname or "").lower()
    origin_host = origin_p.hostname.lower()
    allowed_norm = {h.lower() for h in allowed_hosts}
    if not host or host != origin_host or host not in allowed_norm:
        return False, "disallowed_or_cross_origin_host"
    if (parsed.port or 443) != (origin_p.port or 443):
        return False, "disallowed_or_cross_origin_host"

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if _is_unsafe_ip(host):
            return False, "unsafe_ip_address_blocked"

    if resolver is not None:
        try:
            addrs = resolver.resolve(host)
        except OSError:
            return False, "dns_resolution_failed"
        if not addrs or any(_is_unsafe_ip(addr) for addr in addrs):
            return False, "unsafe_resolved_ip_blocked"

    return True, None


def _build_url(origin: str, path: str) -> str:
    clean_origin = origin.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    return f"{clean_origin}{clean_path}"


def _header(headers: dict[str, str], name: str) -> str | None:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return None


def _safe_fetch(
    *,
    transport: HttpArtifactTransportProtocol,
    url: str,
    target: HttpVerificationTarget,
    resolver: HostResolverProtocol | None,
) -> tuple[HttpResponse | None, str | None]:
    ok, reason = validate_safe_https_url(
        url,
        portfolio_origin=target.portfolio_origin,
        allowed_hosts=target.allowed_hosts,
        resolver=resolver,
    )
    if not ok:
        return None, reason

    req_headers = dict(_NO_CACHE_HEADERS)

    try:
        resp = transport.fetch(
            url=url,
            headers=req_headers,
            timeout_seconds=target.timeout_seconds,
            max_bytes=target.max_response_bytes,
        )
    except TimeoutError:
        return None, "http_timeout"
    except ReleaseError as exc:
        return None, exc.code.lower()
    except OSError:
        return None, "http_transport_error"

    if resp.redirect_location is not None:
        ok_rd, rd_err = validate_safe_https_url(
            resp.redirect_location,
            portfolio_origin=target.portfolio_origin,
            allowed_hosts=target.allowed_hosts,
            resolver=resolver,
        )
        if not ok_rd:
            return None, f"unsafe_redirect:{rd_err}"

    ok_fin, fin_err = validate_safe_https_url(
        resp.final_url,
        portfolio_origin=target.portfolio_origin,
        allowed_hosts=target.allowed_hosts,
        resolver=resolver,
    )
    if not ok_fin:
        return None, f"unsafe_final_url:{fin_err}"

    if len(resp.body) > target.max_response_bytes:
        return None, "response_oversized"

    return resp, None


def verify_deployed_artifacts_http(
    *,
    transport: HttpArtifactTransportProtocol,
    target: HttpVerificationTarget,
    expected_binding: CandidateApprovalBinding,
    expected_deployment_target: str,
    expected_deployment_identifier: str,
    expected_commit_sha: str,
    verifier_id: str,
    evaluation_time: datetime,
    resolver: HostResolverProtocol | None = None,
    for_production: bool = True,
) -> HttpVerificationOutcome:
    """Verify deployed site, CV PDF, content JSON, artifacts, and release identity via HTTP."""
    if for_production or transport.transport_kind == "production":
        raise ReleaseError(
            "Production HTTP deployment verification is disabled.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )
    if not verifier_id or not verifier_id.strip():
        raise ReleaseError("verifier_id must be non-empty.", code="VERIFIER_ID_REQUIRED")

    last_outcome: HttpVerificationOutcome | None = None
    for attempt in range(1, target.max_attempts + 1):
        errors: list[str] = []
        observed_digests: dict[str, Sha256Digest] = {}
        site_status: int | None = None
        cv_status: int | None = None
        observed_content_digest: Sha256Digest | None = None
        observed_cv_sha: Sha256Digest | None = None
        obs_dep_id: str | None = None
        obs_commit_sha: str | None = None

        # 1. Fetch site root & verify release identity headers (HTTP 200 alone never suffices).
        site_url = _build_url(target.portfolio_origin, target.site_path)
        site_resp, site_err = _safe_fetch(
            transport=transport, url=site_url, target=target, resolver=resolver
        )
        if site_err is not None or site_resp is None:
            errors.append(f"site_fetch_failed:{site_err or 'empty'}")
        else:
            site_status = site_resp.status_code
            if site_status != 200:
                errors.append(f"site_http_status_{site_status}")
            obs_dep_id = _header(site_resp.headers, target.release_identity_header)
            obs_commit_sha = _header(site_resp.headers, target.commit_identity_header)
            if target.require_release_identity_header:
                if obs_dep_id != expected_deployment_identifier:
                    errors.append("release_identity_mismatch")
                if obs_commit_sha != expected_commit_sha:
                    errors.append("commit_identity_mismatch")

        # 2. Fetch canonical content JSON and derive digest from actual response bytes.
        content_url = _build_url(target.portfolio_origin, target.content_url_path)
        cnt_resp, cnt_err = _safe_fetch(
            transport=transport, url=content_url, target=target, resolver=resolver
        )
        if cnt_err is not None or cnt_resp is None:
            errors.append(f"content_fetch_failed:{cnt_err or 'empty'}")
        elif cnt_resp.status_code != 200:
            errors.append(f"content_http_status_{cnt_resp.status_code}")
        else:
            observed_digests[target.designated_content_path] = sha256_bytes(cnt_resp.body)
            try:
                parsed_content = PortfolioContent.model_validate_json(cnt_resp.body.decode("utf-8"))
            except (UnicodeDecodeError, ValidationError):
                errors.append("content_schema_invalid")
            else:
                observed_content_digest = parsed_content.compute_digest()
                if observed_content_digest != expected_binding.approved_content_digest:
                    errors.append("content_digest_mismatch")

        # 3. Fetch downloadable CV PDF and verify magic bytes + exact SHA-256.
        cv_url = _build_url(target.portfolio_origin, target.cv_url_path)
        cv_resp, cv_err = _safe_fetch(
            transport=transport, url=cv_url, target=target, resolver=resolver
        )
        if cv_err is not None or cv_resp is None:
            errors.append(f"cv_fetch_failed:{cv_err or 'empty'}")
        else:
            cv_status = cv_resp.status_code
            if cv_status != 200:
                errors.append(f"cv_http_status_{cv_status}")
            elif not cv_resp.body.startswith(b"%PDF-"):
                errors.append("cv_not_valid_pdf")
            else:
                observed_cv_sha = sha256_bytes(cv_resp.body)
                observed_digests[target.designated_cv_path] = observed_cv_sha
                if observed_cv_sha != expected_binding.cv_pdf_digest:
                    errors.append("cv_digest_mismatch")

        # 4. Fetch every additional public artifact declared in the approved manifest.
        for art_path in sorted(expected_binding.public_asset_digests):
            if art_path in {target.designated_cv_path, target.designated_content_path}:
                continue
            rel_url = target.artifact_url_paths.get(art_path)
            if not rel_url:
                errors.append(f"artifact_url_unmapped:{art_path}")
                continue
            art_url = _build_url(target.portfolio_origin, rel_url)
            art_resp, art_err = _safe_fetch(
                transport=transport, url=art_url, target=target, resolver=resolver
            )
            if art_err is not None or art_resp is None:
                errors.append(f"artifact_fetch_failed:{art_path}:{art_err or 'empty'}")
            elif art_resp.status_code != 200:
                errors.append(f"artifact_http_status_{art_resp.status_code}:{art_path}")
            else:
                observed_digests[art_path] = sha256_bytes(art_resp.body)

        if dict(sorted(observed_digests.items())) != dict(
            sorted(expected_binding.public_asset_digests.items())
        ):
            errors.append("artifact_inventory_mismatch")

        if not errors:
            assert site_status == 200 and cv_status == 200
            assert observed_content_digest is not None and observed_cv_sha is not None
            evidence = DeploymentVerificationEvidence(
                release_id=expected_binding.release_id,
                binding_digest=compute_candidate_binding_digest(expected_binding),
                expected_source_revision=expected_binding.expected_portfolio_revision,
                deployment_target=expected_deployment_target,
                target_commit_sha=expected_commit_sha,
                deployment_identifier=expected_deployment_identifier,
                expected_content_digest=expected_binding.approved_content_digest,
                observed_content_digest=observed_content_digest,
                expected_cv_sha256=expected_binding.cv_pdf_digest,
                observed_cv_sha256=observed_cv_sha,
                observed_artifact_digests=dict(sorted(observed_digests.items())),
                site_http_status=site_status,
                cv_http_status=cv_status,
                verified_at=evaluation_time,
                evidence_classification="synthetic",
                verifier_id=verifier_id,
            )
            return HttpVerificationOutcome(
                verified=True,
                errors=(),
                site_http_status=site_status,
                cv_http_status=cv_status,
                observed_content_digest=observed_content_digest,
                observed_cv_sha256=observed_cv_sha,
                observed_artifact_digests=dict(sorted(observed_digests.items())),
                observed_deployment_id=obs_dep_id,
                observed_commit_sha=obs_commit_sha,
                attempts_used=attempt,
                evidence=evidence,
            )

        last_outcome = HttpVerificationOutcome(
            verified=False,
            errors=tuple(sorted(set(errors))),
            site_http_status=site_status,
            cv_http_status=cv_status,
            observed_content_digest=observed_content_digest,
            observed_cv_sha256=observed_cv_sha,
            observed_artifact_digests=dict(sorted(observed_digests.items())),
            observed_deployment_id=obs_dep_id,
            observed_commit_sha=obs_commit_sha,
            attempts_used=attempt,
            evidence=None,
        )

    assert last_outcome is not None
    return last_outcome
