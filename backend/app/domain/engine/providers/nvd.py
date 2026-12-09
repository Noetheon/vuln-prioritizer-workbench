"""NVD provider for CVE metadata and CVSS details."""

from __future__ import annotations

import os
import random
import time
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from threading import Lock
from typing import Final

import requests

from app.domain.engine.cache import FileCache
from app.domain.engine.config import (
    DEFAULT_NVD_API_KEY_ENV,
    HTTP_MAX_RETRIES,
    HTTP_TIMEOUT_SECONDS,
    NVD_API_URL,
    validate_env_var_name,
)
from app.domain.engine.models import NvdData
from app.domain.engine.security_redaction import redact_text
from app.domain.engine.utils import safe_float

DEFAULT_NVD_MAX_CONCURRENCY: Final = 4
# NVD allows 5 requests per rolling 30 seconds without an API key and 50 with one.
NVD_RATE_LIMIT_WINDOW_SECONDS: Final = 30.0
NVD_REQUESTS_PER_WINDOW_WITH_KEY: Final = 50
NVD_REQUESTS_PER_WINDOW_WITHOUT_KEY: Final = 5
# NVD answers rate-limited requests with 403 as well as 429.
_RETRYABLE_STATUS_CODES: Final = frozenset({403, 429, 500, 502, 503, 504})
_RATE_LIMIT_STATUS_CODES: Final = frozenset({403, 429})
NvdProgressCallback = Callable[[int, int, bool], None]
_NVD_PROGRESS_CALLBACK: ContextVar[NvdProgressCallback | None] = ContextVar(
    "vpw_nvd_progress_callback",
    default=None,
)


@contextmanager
def nvd_progress_scope(callback: NvdProgressCallback | None) -> Iterator[None]:
    """Bind a scoped progress callback for NVD batch fetches."""
    token = _NVD_PROGRESS_CALLBACK.set(callback)
    try:
        yield
    finally:
        _NVD_PROGRESS_CALLBACK.reset(token)


class RollingWindowRateLimiter:
    """Block until another request fits a provider's rolling request window."""

    def __init__(
        self,
        max_requests: int,
        window_seconds: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        """Initialize a limiter shared by every request thread of one provider."""
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(0.0, window_seconds)
        self._clock = clock
        self._sleep = sleep
        self._sent: deque[float] = deque()
        self._lock = Lock()

    @property
    def spacing_seconds(self) -> float:
        """Average spacing that keeps a steady stream inside the window."""
        return self.window_seconds / self.max_requests

    def acquire(self) -> float:
        """Reserve a request slot and return how long the caller waited."""
        waited = 0.0
        while True:
            with self._lock:
                now = self._clock()
                while self._sent and now - self._sent[0] >= self.window_seconds:
                    self._sent.popleft()
                if len(self._sent) < self.max_requests:
                    self._sent.append(now)
                    return waited
                delay = self.window_seconds - (now - self._sent[0])
            self._sleep(delay)
            waited += delay


@dataclass(slots=True, frozen=True)
class NvdFetchDiagnostics:
    """Data representation and logic for Nvd Fetch Diagnostics."""

    requested: int = 0
    cache_hits: int = 0
    network_fetches: int = 0
    failures: int = 0
    content_hits: int = 0
    empty_records: int = 0
    stale_cache_hits: int = 0
    degraded: bool = False


class NvdProvider:
    """Client for the NVD CVE API 2.0."""

    def __init__(
        self,
        session: requests.Session | None = None,
        api_key: str | None = None,
        timeout_seconds: int = HTTP_TIMEOUT_SECONDS,
        max_retries: int = HTTP_MAX_RETRIES,
        max_concurrency: int = DEFAULT_NVD_MAX_CONCURRENCY,
        cache: FileCache | None = None,
        session_factory: type[requests.Session] | None = None,
        rate_limiter: RollingWindowRateLimiter | None = None,
    ) -> None:
        """Initialize a new instance of NvdProvider."""
        self.session = session
        self.session_factory = session_factory or requests.Session
        self._shared_session_lock = Lock()
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.max_concurrency = max(1, max_concurrency)
        self.cache = cache
        self.rate_limiter = rate_limiter
        self.last_diagnostics = NvdFetchDiagnostics()

    @classmethod
    def from_env(
        cls,
        api_key_env: str = DEFAULT_NVD_API_KEY_ENV,
        session: requests.Session | None = None,
        cache: FileCache | None = None,
    ) -> NvdProvider:
        """From env method for NvdProvider."""
        validate_env_var_name(api_key_env, label="NVD API key environment variable name")
        api_key = os.getenv(api_key_env)
        return cls(
            session=session,
            api_key=api_key,
            cache=cache,
            max_concurrency=DEFAULT_NVD_MAX_CONCURRENCY if api_key else 1,
            rate_limiter=RollingWindowRateLimiter(
                NVD_REQUESTS_PER_WINDOW_WITH_KEY
                if api_key
                else NVD_REQUESTS_PER_WINDOW_WITHOUT_KEY,
                NVD_RATE_LIMIT_WINDOW_SECONDS,
            ),
        )

    def fetch_many(
        self,
        cve_ids: list[str],
        *,
        refresh: bool = False,
    ) -> tuple[dict[str, NvdData], list[str]]:
        """Fetch NVD data for each CVE with one request per identifier."""
        resolved: dict[str, NvdData] = {}
        warnings_by_cve: dict[str, list[str]] = {}
        pending_ids: list[str] = []
        seen_ids: set[str] = set()
        cache_hits = 0
        failures = 0
        stale_cache_hits = 0

        for cve_id in cve_ids:
            if cve_id in seen_ids:
                continue
            seen_ids.add(cve_id)
            try:
                cached = None if refresh else self._load_from_cache(cve_id)
                if cached is not None:
                    resolved[cve_id] = cached
                    cache_hits += 1
                    continue
            except Exception as exc:  # noqa: BLE001 - provider should degrade gracefully
                warnings_by_cve.setdefault(cve_id, []).append(
                    f"NVD cache load failed for {cve_id}: {self._safe_error_message(exc)}"
                )
            pending_ids.append(cve_id)

        if pending_ids:
            progress_callback = _NVD_PROGRESS_CALLBACK.get()
            total_pending = len(pending_ids)
            has_api_key = bool(self.api_key)
            if progress_callback is not None and total_pending > 0:
                progress_callback(0, total_pending, has_api_key)
            max_workers = min(self.max_concurrency, total_pending)
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                futures: dict[str, Future[NvdData]] = {
                    cve_id: executor.submit(self._fetch_and_cache_cve, cve_id)
                    for cve_id in pending_ids
                }
                completed_pending = 0
                for cve_id in pending_ids:
                    try:
                        resolved[cve_id] = futures[cve_id].result()
                    except Exception as exc:  # noqa: BLE001 - provider should degrade gracefully
                        safe_error = self._safe_error_message(exc)
                        try:
                            stale = self._load_from_cache(cve_id, allow_expired=True)
                        except Exception:  # noqa: BLE001 - invalid stale cache is not recoverable
                            stale = None
                        if stale is not None:
                            warnings_by_cve.setdefault(cve_id, []).append(
                                "NVD lookup failed for "
                                f"{cve_id}; using expired cached data: {safe_error}"
                            )
                            resolved[cve_id] = stale
                            stale_cache_hits += 1
                        else:
                            warnings_by_cve.setdefault(cve_id, []).append(
                                f"NVD lookup failed for {cve_id}: {safe_error}"
                            )
                            resolved[cve_id] = NvdData(cve_id=cve_id)
                        failures += 1
                    completed_pending += 1
                    if progress_callback is not None and (
                        completed_pending == total_pending or completed_pending % 5 == 0
                    ):
                        progress_callback(completed_pending, total_pending, has_api_key)

        results: dict[str, NvdData] = {}
        warnings: list[str] = []
        for cve_id in cve_ids:
            if cve_id in results:
                continue
            results[cve_id] = resolved.get(cve_id, NvdData(cve_id=cve_id))
            warnings.extend(warnings_by_cve.get(cve_id, []))

        content_hits = sum(1 for item in results.values() if has_nvd_content(item))
        self.last_diagnostics = NvdFetchDiagnostics(
            requested=len(cve_ids),
            cache_hits=cache_hits,
            network_fetches=len(pending_ids),
            failures=failures,
            content_hits=content_hits,
            empty_records=max(len(results) - content_hits, 0),
            stale_cache_hits=stale_cache_hits,
            degraded=failures > 0 or stale_cache_hits > 0,
        )

        return results, warnings

    def _load_from_cache(self, cve_id: str, *, allow_expired: bool = False) -> NvdData | None:
        """Load from cache method for NvdProvider."""
        if self.cache is None:
            return None
        cached_payload = self.cache.get_json("nvd", cve_id, allow_expired=allow_expired)
        if cached_payload is None:
            return None
        return NvdData.model_validate(cached_payload)

    def _store_in_cache(self, data: NvdData) -> None:
        """Store in cache method for NvdProvider."""
        if self.cache is None:
            return
        self.cache.set_json("nvd", data.cve_id, data.model_dump())

    def _fetch_and_cache_cve(self, cve_id: str) -> NvdData:
        """Fetch and cache cve method for NvdProvider."""
        payload = self._request_cve(cve_id)
        data = self.parse_payload(cve_id, payload)
        self._store_in_cache(data)
        return data

    def _request_cve(self, cve_id: str) -> dict:
        """Request cve method for NvdProvider."""
        headers = {"apiKey": self.api_key} if self.api_key else {}
        params = {"cveIds": cve_id}

        attempt = 0
        last_error: Exception | None = None
        while attempt < self.max_retries:
            attempt += 1
            if self.rate_limiter is not None:
                self.rate_limiter.acquire()
            try:
                response = self._session_get(params=params, headers=headers)
                if response.status_code == 404:
                    return {}
                if response.status_code in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                    time.sleep(self._retry_delay(response, attempt))
                    continue
                response.raise_for_status()
                return response.json()
            except requests.RequestException as exc:
                last_error = exc
                failed_response = getattr(exc, "response", None)
                status_code = getattr(failed_response, "status_code", None)
                if status_code in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                    time.sleep(self._retry_delay(failed_response, attempt))
                    continue
                break

        if last_error is not None:
            raise RuntimeError(self._safe_error_message(last_error)) from last_error
        raise RuntimeError("NVD request failed without a response")

    def _retry_delay(self, response: requests.Response | None, attempt: int) -> float:
        """Back off at least one request slot after NVD reports a rate limit."""
        delay = _retry_delay(response, attempt)
        status_code = getattr(response, "status_code", None)
        if status_code in _RATE_LIMIT_STATUS_CODES and self.rate_limiter is not None:
            return max(delay, self.rate_limiter.spacing_seconds)
        return delay

    def _safe_error_message(self, exc: BaseException) -> str:
        """Safe error message method for NvdProvider."""
        return _sanitize_error_message(str(exc), secrets=(self.api_key,))

    def _session_get(self, *, params: dict[str, str], headers: dict[str, str]) -> requests.Response:
        """Session get method for NvdProvider."""
        if self.session is not None:
            with self._shared_session_lock:
                return self.session.get(
                    NVD_API_URL,
                    params=params,
                    headers=headers,
                    timeout=self.timeout_seconds,
                )

        session = self.session_factory()
        try:
            return session.get(
                NVD_API_URL,
                params=params,
                headers=headers,
                timeout=self.timeout_seconds,
            )
        finally:
            session.close()

    @staticmethod
    def parse_payload(cve_id: str, payload: dict) -> NvdData:
        """Parse a single NVD response payload."""
        vulnerabilities = payload.get("vulnerabilities") or []
        if not vulnerabilities:
            return NvdData(cve_id=cve_id)

        cve = (vulnerabilities[0] or {}).get("cve") or {}
        score, severity, version, vector = _extract_cvss(cve.get("metrics") or {})

        cwes: list[str] = []
        for weakness in cve.get("weaknesses") or []:
            for description in weakness.get("description") or []:
                value = description.get("value")
                if value and value not in cwes:
                    cwes.append(value)

        references = []
        reference_tags: dict[str, list[str]] = {}
        for reference in cve.get("references") or []:
            url = reference.get("url")
            if not url:
                continue
            references.append(url)
            tags = [
                str(tag).strip()
                for tag in reference.get("tags") or []
                if tag is not None and str(tag).strip()
            ]
            if tags:
                reference_tags[url] = tags

        return NvdData(
            cve_id=cve_id,
            description=_pick_description(cve.get("descriptions") or []),
            cvss_base_score=score,
            cvss_severity=severity,
            cvss_version=version,
            cvss_vector=vector,
            vulnerability_status=cve.get("vulnStatus"),
            published=cve.get("published"),
            last_modified=cve.get("lastModified"),
            cwes=cwes,
            references=references,
            reference_tags=reference_tags,
        )


def _pick_description(descriptions: list[dict]) -> str | None:
    """Pick description function."""
    for description in descriptions:
        if description.get("lang") == "en" and description.get("value"):
            return description["value"]
    for description in descriptions:
        if description.get("value"):
            return description["value"]
    return None


def _extract_cvss(metrics: dict) -> tuple[float | None, str | None, str | None, str | None]:
    """Extract cvss function."""
    versions = {
        "cvssMetricV40": "4.0",
        "cvssMetricV31": "3.1",
        "cvssMetricV30": "3.0",
        "cvssMetricV2": "2.0",
    }
    for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric_key) or []
        if not entries:
            continue
        fallback: tuple[float | None, str | None, str | None, str | None] | None = None
        for metric in _ordered_metric_entries(entries):
            cvss_data = metric.get("cvssData") or {}
            score = safe_float(cvss_data.get("baseScore"))
            severity = cvss_data.get("baseSeverity") or metric.get("baseSeverity")
            vector = cvss_data.get("vectorString")
            candidate = (score, severity, versions[metric_key], vector)
            if score is not None:
                return candidate
            if severity and fallback is None:
                fallback = candidate
        if fallback is not None:
            return fallback
    return None, None, None, None


def _ordered_metric_entries(entries: Sequence[dict]) -> list[dict]:
    """Ordered metric entries function."""
    primary: list[dict] = []
    secondary: list[dict] = []
    for entry in entries:
        metric = entry or {}
        if str(metric.get("type") or "").lower() == "primary":
            primary.append(metric)
        else:
            secondary.append(metric)
    return primary + secondary


def _retry_delay(response: requests.Response | None, attempt: int) -> float:
    """Retry delay function."""
    headers = {} if response is None else getattr(response, "headers", {}) or {}
    retry_after = headers.get("Retry-After")
    if retry_after:
        try:
            return max(float(retry_after), 0.0)
        except ValueError:
            pass
    return float(attempt) + random.uniform(0.0, 0.25)


def _sanitize_error_message(message: str, *, secrets: Sequence[str | None]) -> str:
    """Sanitize error message function."""
    return redact_text(message, extra_secrets=secrets)


def has_nvd_content(item: NvdData) -> bool:
    """Has nvd content function."""
    return any(
        [
            item.description is not None,
            item.cvss_base_score is not None,
            item.cvss_severity is not None,
            item.cvss_version is not None,
            item.cvss_vector is not None,
            item.vulnerability_status is not None,
            item.published is not None,
            item.last_modified is not None,
            bool(item.cwes),
            bool(item.references),
            bool(item.reference_tags),
        ]
    )
