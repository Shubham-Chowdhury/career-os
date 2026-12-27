"""Gemini Developer API free-tier adapter with redirect, zero-cost & schema hardening."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any, Protocol
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, StrictStr, ValidationError, field_validator

from careeros.errors import InferenceError
from careeros.intelligence.models import (
    CandidateAssertion,
    InferenceProviderMetadata,
    InferenceRequest,
    InferenceResponse,
    ProviderKind,
    RenderedPrompt,
)
from careeros.knowledge.enums import ContributionScope

VERIFIED_FREE_TIER_MODELS = frozenset({"gemini-helium", "gemini-2.5-flash-lite"})
_GEMINI_HOST = "generativelanguage.googleapis.com"
_GEMINI_BASE_PATH = "/v1beta"
_MAX_WIRE_RESPONSE_BYTES = 131_072
_MAX_JSON_DEPTH = 20

_CANDIDATE_KINDS: tuple[str, ...] = (
    "claim",
    "project_summary",
    "career_bullet",
    "certification_summary",
)
_CANDIDATE_FACT_TYPES: tuple[str, ...] = (
    "project_summary",
    "technology_usage",
    "personal_contribution",
    "certification_summary",
    "general_claim",
)


def build_gemini_response_schema() -> dict[str, Any]:
    """Build Gemini OpenAPI 3.0 responseSchema synchronized with CandidateAssertion."""
    return {
        "type": "OBJECT",
        "properties": {
            "output_schema_version": {"type": "STRING"},
            "candidates": {
                "type": "ARRAY",
                "items": {
                    "type": "OBJECT",
                    "properties": {
                        "assertion_id": {"type": "STRING"},
                        "kind": {"type": "STRING", "enum": list(_CANDIDATE_KINDS)},
                        "subject_id": {"type": "STRING", "nullable": True},
                        "fact_type": {"type": "STRING", "enum": list(_CANDIDATE_FACT_TYPES)},
                        "factual_value": {"type": "STRING", "nullable": True},
                        "contribution_scope": {
                            "type": "STRING",
                            "enum": [scope.value for scope in ContributionScope],
                        },
                        "text": {"type": "STRING"},
                        "evidence_ids": {"type": "ARRAY", "items": {"type": "STRING"}},
                        "technologies": {"type": "ARRAY", "items": {"type": "STRING"}},
                        "target_project_id": {"type": "STRING", "nullable": True},
                    },
                    "required": [
                        "assertion_id",
                        "kind",
                        "fact_type",
                        "contribution_scope",
                        "text",
                        "evidence_ids",
                        "technologies",
                    ],
                },
            },
            "missing_information": {"type": "ARRAY", "items": {"type": "STRING"}},
        },
        "required": ["output_schema_version", "candidates", "missing_information"],
    }


class GeminiCredential:
    """Credential wrapper preventing accidental logging or repr exposure of API keys."""

    def __init__(self, api_key: str) -> None:
        cleaned = api_key.strip()
        if not cleaned:
            raise InferenceError("Gemini API key must not be empty.", code="MISSING_CREDENTIALS")
        self._api_key = cleaned

    def header_value(self) -> str:
        """Return raw API key strictly for the x-goog-api-key HTTP header."""
        return self._api_key

    def __repr__(self) -> str:
        return "GeminiCredential(***)"

    def __str__(self) -> str:
        return "GeminiCredential(***)"


class GeminiFreeTierConfig(BaseModel):
    """Zero-cost activation-gated configuration (disabled by default)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = False
    free_tier_verified: bool = False
    billing_protection_verified: bool = False
    disclosure_authorised: bool = False
    model: StrictStr = Field(default="gemini-helium", min_length=1, max_length=64)
    endpoint_base: StrictStr = Field(
        default=f"https://{_GEMINI_HOST}{_GEMINI_BASE_PATH}",
        min_length=1,
        max_length=128,
    )

    @field_validator("model")
    @classmethod
    def _validate_free_model(cls, value: str) -> str:
        if value not in VERIFIED_FREE_TIER_MODELS:
            raise ValueError(
                f"Model '{value}' is not in VERIFIED_FREE_TIER_MODELS; paid models are forbidden."
            )
        return value

    @field_validator("endpoint_base")
    @classmethod
    def _validate_endpoint(cls, value: str) -> str:
        parsed = urlparse(value)
        if (
            parsed.scheme != "https"
            or parsed.hostname != _GEMINI_HOST
            or parsed.port is not None
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.path.rstrip("/") != _GEMINI_BASE_PATH
        ):
            raise ValueError(
                "Gemini endpoint_base must be https://generativelanguage.googleapis.com/v1beta."
            )
        return value.rstrip("/")


class GeminiTransport(Protocol):
    """Transport protocol for Gemini REST API calls (real stdlib HTTPS or test double)."""

    def post_json(
        self,
        *,
        url: str,
        api_key: str,
        body: dict[str, Any],
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> tuple[int, dict[str, str], bytes]:
        """Execute HTTPS POST returning (status_code, lowercased_headers, raw_body)."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject all HTTP redirects so API keys and payloads never leave the approved origin."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        del req, fp, code, msg, headers, newurl
        raise InferenceError("Gemini HTTP redirect rejected.", code="REDIRECT_REJECTED")


class UrllibGeminiTransport:
    """Stdlib HTTPS transport with TLS verification, redirect blocking, and bounded reads."""

    def post_json(
        self,
        *,
        url: str,
        api_key: str,
        body: dict[str, Any],
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> tuple[int, dict[str, str], bytes]:
        parsed = urlparse(url)
        if (
            parsed.scheme != "https"
            or parsed.hostname != _GEMINI_HOST
            or parsed.port is not None
            or parsed.username is not None
            or parsed.password is not None
            or not parsed.path.startswith(f"{_GEMINI_BASE_PATH}/models/")
        ):
            raise InferenceError("Gemini target URL rejected by origin policy.", code="INVALID_URL")

        encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=encoded,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": api_key,
            },
        )
        ctx = ssl.create_default_context()
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            _NoRedirectHandler(),
        )
        try:
            with opener.open(req, timeout=timeout_seconds) as resp:
                raw = resp.read(max_response_bytes + 1)
                if len(raw) > max_response_bytes:
                    raise InferenceError(
                        "Gemini response exceeded maximum byte limit.",
                        code="RESPONSE_TOO_LARGE",
                    )
                headers = {k.lower(): v for k, v in resp.headers.items()}
                return int(resp.status), headers, raw
        except InferenceError:
            raise
        except urllib.error.HTTPError as exc:
            headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            return int(exc.code), headers, b""
        except (urllib.error.URLError, TimeoutError, OSError):
            raise InferenceError(
                "Gemini network transport failed or timed out.",
                code="PROVIDER_TRANSPORT_ERROR",
            ) from None


def _check_json_depth(node: Any, depth: int = 0) -> None:
    if depth > _MAX_JSON_DEPTH:
        raise ValueError("JSON nesting depth exceeded.")
    if isinstance(node, dict):
        for val in node.values():
            _check_json_depth(val, depth + 1)
    elif isinstance(node, list):
        for item in node:
            _check_json_depth(item, depth + 1)


def _strict_json_loads(
    raw_bytes: bytes,
    *,
    stage: str = "OUTER_JSON_INVALID",
) -> dict[str, Any]:
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise InferenceError(
            f"Gemini returned invalid UTF-8 [{stage}].",
            code="INVALID_PROVIDER_JSON",
        ) from None

    def _reject_nonfinite(const: str) -> Any:
        raise ValueError(f"Non-finite JSON constant: {const}")

    def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("Duplicate JSON key detected.")
            obj[k] = v
        return obj

    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_nonfinite,
            object_pairs_hook=_reject_dup_keys,
        )
        _check_json_depth(parsed)
    except (json.JSONDecodeError, ValueError):
        raise InferenceError(
            f"Gemini returned malformed, deep, or duplicate-key JSON [{stage}].",
            code="INVALID_PROVIDER_JSON",
        ) from None

    if not isinstance(parsed, dict):
        raise InferenceError(
            f"Gemini JSON root must be an object [{stage}].",
            code="INVALID_PROVIDER_JSON",
        )
    return parsed


class GeminiFreeTierProvider:
    """Gemini Developer API free-tier provider with zero-cost gate, retry & schema checks."""

    def __init__(
        self,
        *,
        config: GeminiFreeTierConfig | None = None,
        credential: GeminiCredential | None = None,
        transport: GeminiTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._config = config or GeminiFreeTierConfig()
        self._credential = credential
        self._transport = transport or UrllibGeminiTransport()
        self._clock = clock
        self._sleeper = sleeper

    @property
    def model_id(self) -> str:
        return self._config.model

    def generate(
        self,
        request: InferenceRequest,
        *,
        rendered_prompt: RenderedPrompt,
        deadline_monotonic: float,
    ) -> InferenceResponse:
        """Invoke Gemini REST API only when all zero-cost activation gates are verified."""
        if not self._config.enabled:
            raise InferenceError("Gemini provider is disabled by policy.", code="PROVIDER_DISABLED")
        if not (
            self._config.free_tier_verified
            and self._config.billing_protection_verified
            and self._config.disclosure_authorised
        ):
            raise InferenceError(
                "Gemini zero-cost activation gate is not fully verified.",
                code="ZERO_COST_GATE_UNVERIFIED",
            )
        if self._credential is None:
            raise InferenceError("Gemini API credential is missing.", code="MISSING_CREDENTIALS")

        url = f"{self._config.endpoint_base}/models/{self._config.model}:generateContent"
        generation_config: dict[str, Any] = {
            "responseMimeType": "application/json",
            "responseSchema": build_gemini_response_schema(),
            "maxOutputTokens": request.budget.max_output_tokens,
        }
        if self._config.model == "gemini-helium":
            generation_config["thinkingConfig"] = {
                "thinkingLevel": "MINIMAL",
                "includeThoughts": False,
            }
        else:
            generation_config["temperature"] = 0.1
        body: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": rendered_prompt.system_instruction}]},
            "contents": [{"role": "user", "parts": [{"text": rendered_prompt.data_payload_json}]}],
            "generationConfig": generation_config,
        }

        requests_used = 0
        total_waited = 0.0
        max_attempts = min(request.budget.max_requests, 1 + request.budget.max_retries)
        max_wire = min(_MAX_WIRE_RESPONSE_BYTES, request.budget.max_output_chars * 4)

        for attempt in range(max_attempts):
            remaining = deadline_monotonic - self._clock()
            if remaining <= 0:
                raise InferenceError(
                    "Inference deadline expired.",
                    code="PROVIDER_TIMEOUT",
                    requests_used=requests_used,
                )

            timeout = min(request.budget.request_timeout_seconds, remaining)
            requests_used += 1
            cred_header = self._credential.header_value()
            try:
                status, headers, raw_body = self._transport.post_json(
                    url=url,
                    api_key=cred_header,
                    body=body,
                    timeout_seconds=timeout,
                    max_response_bytes=max_wire,
                )
            except InferenceError as exc:
                raise InferenceError(
                    exc.message,
                    code=exc.code,
                    requests_used=requests_used,
                ) from None

            if status in {401, 403}:
                raise InferenceError(
                    "Gemini authentication failed.",
                    code="PROVIDER_AUTH_ERROR",
                    requests_used=requests_used,
                )
            if status == 404:
                raise InferenceError(
                    "Configured Gemini model unavailable.",
                    code="MODEL_UNAVAILABLE",
                    requests_used=requests_used,
                )
            if status == 429 or status >= 500:
                if attempt + 1 >= max_attempts:
                    code = "PROVIDER_RATE_LIMITED" if status == 429 else "PROVIDER_SERVER_ERROR"
                    raise InferenceError(
                        "Gemini free-tier request failed.",
                        code=code,
                        requests_used=requests_used,
                    )
                wait = request.budget.base_backoff_seconds * (2**attempt)
                if "retry-after" in headers:
                    try:
                        ra = float(headers["retry-after"])
                        if ra > 0:
                            wait = min(ra, request.budget.max_total_retry_wait_seconds)
                    except ValueError:
                        pass
                if (
                    total_waited + wait > request.budget.max_total_retry_wait_seconds
                    or self._clock() + wait >= deadline_monotonic
                ):
                    code = "PROVIDER_RATE_LIMITED" if status == 429 else "PROVIDER_SERVER_ERROR"
                    raise InferenceError(
                        "Retry wait budget exceeded.",
                        code=code,
                        requests_used=requests_used,
                    )
                total_waited += wait
                self._sleeper(wait)
                continue
            if status != 200:
                raise InferenceError(
                    f"Gemini returned HTTP {status}.",
                    code="PROVIDER_HTTP_ERROR",
                    requests_used=requests_used,
                )

            try:
                envelope = _strict_json_loads(raw_body, stage="OUTER_JSON_INVALID")
            except InferenceError as exc:
                raise InferenceError(
                    exc.message, code=exc.code, requests_used=requests_used
                ) from None
            candidates_raw = envelope.get("candidates")
            if not isinstance(candidates_raw, list) or not candidates_raw:
                raise InferenceError(
                    "Gemini returned no candidates [EMPTY_CANDIDATES].",
                    code="EMPTY_PROVIDER_RESPONSE",
                    requests_used=requests_used,
                )
            first = candidates_raw[0]
            if not isinstance(first, dict):
                raise InferenceError(
                    "Gemini candidate entry must be an object [CANDIDATE_ENVELOPE_INVALID].",
                    code="INVALID_PROVIDER_JSON",
                    requests_used=requests_used,
                )
            finish_reason = str(first.get("finishReason", ""))
            if finish_reason == "SAFETY":
                raise InferenceError(
                    "Gemini blocked response for safety.",
                    code="SAFETY_BLOCKED",
                    requests_used=requests_used,
                )
            if finish_reason == "MAX_TOKENS":
                raise InferenceError(
                    "Gemini response truncated at token limit.",
                    code="TRUNCATED_RESPONSE",
                    requests_used=requests_used,
                )
            if finish_reason != "STOP":
                raise InferenceError(
                    "Gemini returned unsupported finishReason.",
                    code="UNSUPPORTED_FINISH_REASON",
                    requests_used=requests_used,
                )

            content_obj = first.get("content")
            if not isinstance(content_obj, dict):
                raise InferenceError(
                    "Gemini candidate missing content object [CONTENT_PARTS_INVALID].",
                    code="INVALID_PROVIDER_JSON",
                    requests_used=requests_used,
                )
            content_parts = content_obj.get("parts")
            if not isinstance(content_parts, list) or not content_parts:
                raise InferenceError(
                    "Gemini candidate must contain content parts [CONTENT_PARTS_INVALID].",
                    code="INVALID_PROVIDER_JSON",
                    requests_used=requests_used,
                )
            text_parts: list[str] = []
            for part in content_parts:
                if (
                    not isinstance(part, dict)
                    or not set(part).issubset({"text", "thought", "thoughtSignature"})
                    or not isinstance(part.get("thought", False), bool)
                    or (
                        "thoughtSignature" in part and not isinstance(part["thoughtSignature"], str)
                    )
                    or ("text" in part and not isinstance(part["text"], str))
                    or ("text" not in part and not part.get("thoughtSignature"))
                ):
                    raise InferenceError(
                        "Gemini returned unsupported content part [CONTENT_PARTS_INVALID].",
                        code="INVALID_PROVIDER_JSON",
                        requests_used=requests_used,
                    )
                # Never interpret thought text or opaque thought signatures as answer content.
                if not part.get("thought", False) and "text" in part:
                    text_parts.append(part["text"])
            if not text_parts:
                raise InferenceError(
                    "Gemini returned no answer text [CONTENT_PARTS_INVALID].",
                    code="INVALID_PROVIDER_JSON",
                    requests_used=requests_used,
                )
            inner_text = "".join(text_parts)
            if len(inner_text) > request.budget.max_output_chars:
                raise InferenceError(
                    "Gemini output text exceeded max_output_chars.",
                    code="RESPONSE_TOO_LARGE",
                    requests_used=requests_used,
                )

            try:
                inner_obj = _strict_json_loads(
                    inner_text.encode("utf-8"),
                    stage="INNER_JSON_INVALID",
                )
            except InferenceError as exc:
                raise InferenceError(
                    exc.message, code=exc.code, requests_used=requests_used
                ) from None
            if inner_obj.get("output_schema_version") != request.output_schema_version:
                raise InferenceError(
                    "Gemini output_schema_version mismatch [SCHEMA_VERSION_MISMATCH].",
                    code="SCHEMA_VERSION_MISMATCH",
                    requests_used=requests_used,
                )

            raw_candidates_list = inner_obj.get("candidates")
            if not isinstance(raw_candidates_list, list):
                raise InferenceError(
                    "Gemini inner candidates must be a list [CANDIDATES_FIELD_INVALID].",
                    code="INVALID_PROVIDER_JSON",
                    requests_used=requests_used,
                )
            missing_raw = inner_obj.get("missing_information", [])
            if not isinstance(missing_raw, list) or not all(
                isinstance(item, str) for item in missing_raw
            ):
                raise InferenceError(
                    "Gemini missing_information must be strings [MISSING_INFORMATION_INVALID].",
                    code="INVALID_PROVIDER_JSON",
                    requests_used=requests_used,
                )

            try:
                parsed_candidates = [
                    CandidateAssertion.model_validate(item) for item in raw_candidates_list
                ]
            except ValidationError:
                raise InferenceError(
                    "Gemini candidate failed schema validation [CANDIDATE_MODEL_INVALID].",
                    code="INVALID_PROVIDER_JSON",
                    requests_used=requests_used,
                ) from None

            return InferenceResponse(
                candidates=parsed_candidates,
                missing_information=missing_raw,
                warnings=[],
                metadata=InferenceProviderMetadata(
                    provider=ProviderKind.GEMINI_FREE,
                    model=self._config.model,
                    prompt_version=request.prompt_version,
                    output_schema_version=request.output_schema_version,
                    requests_used=requests_used,
                    used_fallback=False,
                    cache_hit=False,
                ),
            )

        raise InferenceError("Inference budget exhausted.", code="BUDGET_EXHAUSTED")
