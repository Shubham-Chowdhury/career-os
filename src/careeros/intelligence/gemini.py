"""Gemini Developer API free-tier adapter with strict zero-cost & safety bounds."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any, Protocol
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, StrictStr, field_validator

from careeros.errors import InferenceError
from careeros.intelligence.models import (
    CandidateAssertion,
    InferenceProviderMetadata,
    InferenceRequest,
    InferenceResponse,
    ProviderKind,
    RenderedPrompt,
)

VERIFIED_FREE_TIER_MODELS = frozenset({"gemini-2.5-flash", "gemini-2.5-flash-lite"})
_GEMINI_HOST = "generativelanguage.googleapis.com"
_MAX_WIRE_RESPONSE_BYTES = 131_072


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
    """Configuration for Gemini Developer API free-tier adapter (disabled by default)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = False
    model: StrictStr = Field(default="gemini-2.5-flash", min_length=1, max_length=64)
    endpoint_base: StrictStr = Field(
        default=f"https://{_GEMINI_HOST}/v1beta",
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
        if parsed.scheme != "https" or parsed.hostname != _GEMINI_HOST:
            raise ValueError(
                "Gemini endpoint_base must use HTTPS on generativelanguage.googleapis.com."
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


class UrllibGeminiTransport:
    """Stdlib HTTPS transport using TLS verification and bounded response reads."""

    def post_json(
        self,
        *,
        url: str,
        api_key: str,
        body: dict[str, Any],
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> tuple[int, dict[str, str], bytes]:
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
        try:
            with urllib.request.urlopen(req, timeout=timeout_seconds, context=ctx) as resp:
                raw = resp.read(max_response_bytes + 1)
                if len(raw) > max_response_bytes:
                    raise InferenceError(
                        "Gemini response exceeded maximum byte limit.",
                        code="RESPONSE_TOO_LARGE",
                    )
                headers = {k.lower(): v for k, v in resp.headers.items()}
                return int(resp.status), headers, raw
        except urllib.error.HTTPError as exc:
            headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            return int(exc.code), headers, b""
        except (urllib.error.URLError, TimeoutError, OSError):
            raise InferenceError(
                "Gemini network transport failed or timed out.",
                code="PROVIDER_TRANSPORT_ERROR",
            ) from None


def _strict_json_loads(raw_bytes: bytes) -> dict[str, Any]:
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise InferenceError(
            "Gemini returned invalid UTF-8.", code="INVALID_PROVIDER_JSON"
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
    except (json.JSONDecodeError, ValueError):
        raise InferenceError(
            "Gemini returned malformed or duplicate-key JSON.",
            code="INVALID_PROVIDER_JSON",
        ) from None

    if not isinstance(parsed, dict):
        raise InferenceError("Gemini JSON root must be an object.", code="INVALID_PROVIDER_JSON")
    return parsed


class GeminiFreeTierProvider:
    """Gemini Developer API free-tier provider with strict retry and budget controls."""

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

    def generate(
        self,
        request: InferenceRequest,
        *,
        rendered_prompt: RenderedPrompt,
        deadline_monotonic: float,
    ) -> InferenceResponse:
        """Invoke Gemini REST API with strict budget, retry, and structured JSON checks."""
        if not self._config.enabled:
            raise InferenceError("Gemini provider is disabled by policy.", code="PROVIDER_DISABLED")
        if self._credential is None:
            raise InferenceError("Gemini API credential is missing.", code="MISSING_CREDENTIALS")

        url = f"{self._config.endpoint_base}/models/{self._config.model}:generateContent"
        body: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": rendered_prompt.system_instruction}]},
            "contents": [{"role": "user", "parts": [{"text": rendered_prompt.data_payload_json}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "maxOutputTokens": request.budget.max_output_tokens,
                "temperature": 0.1,
            },
        }

        requests_used = 0
        total_waited = 0.0
        max_attempts = min(request.budget.max_requests, 1 + request.budget.max_retries)
        max_wire = min(_MAX_WIRE_RESPONSE_BYTES, request.budget.max_output_chars * 4)

        for attempt in range(max_attempts):
            remaining = deadline_monotonic - self._clock()
            if remaining <= 0:
                raise InferenceError("Inference deadline expired.", code="PROVIDER_TIMEOUT")

            timeout = min(request.budget.request_timeout_seconds, remaining)
            requests_used += 1
            cred_header = self._credential.header_value()
            status, headers, raw_body = self._transport.post_json(
                url=url,
                api_key=cred_header,
                body=body,
                timeout_seconds=timeout,
                max_response_bytes=max_wire,
            )

            if status in {401, 403}:
                raise InferenceError("Gemini authentication failed.", code="PROVIDER_AUTH_ERROR")
            if status == 404:
                raise InferenceError(
                    "Configured Gemini model unavailable.",
                    code="MODEL_UNAVAILABLE",
                )
            if status == 429 or status >= 500:
                if attempt + 1 >= max_attempts:
                    code = "PROVIDER_RATE_LIMITED" if status == 429 else "PROVIDER_SERVER_ERROR"
                    raise InferenceError("Gemini free-tier request failed.", code=code)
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
                    raise InferenceError("Retry wait budget exceeded.", code=code)
                total_waited += wait
                self._sleeper(wait)
                continue
            if status != 200:
                raise InferenceError(f"Gemini returned HTTP {status}.", code="PROVIDER_HTTP_ERROR")

            envelope = _strict_json_loads(raw_body)
            candidates_raw = envelope.get("candidates")
            if not isinstance(candidates_raw, list) or not candidates_raw:
                raise InferenceError(
                    "Gemini returned no candidates.", code="EMPTY_PROVIDER_RESPONSE"
                )
            first = candidates_raw[0]
            if not isinstance(first, dict):
                raise InferenceError(
                    "Gemini candidate entry must be an object.",
                    code="INVALID_PROVIDER_JSON",
                )
            finish_reason = str(first.get("finishReason", ""))
            if finish_reason == "SAFETY":
                raise InferenceError("Gemini blocked response for safety.", code="SAFETY_BLOCKED")
            if finish_reason == "MAX_TOKENS":
                raise InferenceError(
                    "Gemini response truncated at token limit.",
                    code="TRUNCATED_RESPONSE",
                )

            content_obj = first.get("content")
            if not isinstance(content_obj, dict):
                raise InferenceError(
                    "Gemini candidate missing content object.",
                    code="INVALID_PROVIDER_JSON",
                )
            content_parts = content_obj.get("parts")
            if not isinstance(content_parts, list) or not content_parts:
                raise InferenceError(
                    "Gemini candidate missing content parts.",
                    code="INVALID_PROVIDER_JSON",
                )
            first_part = content_parts[0]
            if not isinstance(first_part, dict):
                raise InferenceError(
                    "Gemini content part must be an object.",
                    code="INVALID_PROVIDER_JSON",
                )
            inner_text = str(first_part.get("text", ""))
            if len(inner_text) > request.budget.max_output_chars:
                raise InferenceError(
                    "Gemini output text exceeded max_output_chars.",
                    code="RESPONSE_TOO_LARGE",
                )

            inner_obj = _strict_json_loads(inner_text.encode("utf-8"))
            schema_ver = inner_obj.get("output_schema_version")
            if schema_ver != request.output_schema_version:
                raise InferenceError(
                    "Gemini output_schema_version mismatch.",
                    code="SCHEMA_VERSION_MISMATCH",
                )

            raw_candidates_list = inner_obj.get("candidates", [])
            if not isinstance(raw_candidates_list, list):
                raise InferenceError(
                    "Gemini inner candidates must be a list.",
                    code="INVALID_PROVIDER_JSON",
                )
            parsed_candidates = [
                CandidateAssertion.model_validate(item) for item in raw_candidates_list
            ]
            return InferenceResponse(
                candidates=parsed_candidates,
                missing_information=[str(x) for x in inner_obj.get("missing_information", [])],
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
