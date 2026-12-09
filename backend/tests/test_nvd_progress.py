"""Unit tests for NvdProvider live progress callback scope."""

from __future__ import annotations

import pytest

from app.domain.engine.models import NvdData
from app.domain.engine.providers.nvd import NvdProvider, nvd_progress_scope


def test_nvd_progress_scope_reports_batch_progress(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = NvdProvider(api_key="test-key", cache=None)
    monkeypatch.setattr(
        provider,
        "_fetch_and_cache_cve",
        lambda cve_id: NvdData(cve_id=cve_id, description="synthetic"),
    )

    events: list[tuple[int, int, bool]] = []
    cves = [f"CVE-2026-000{i}" for i in range(1, 8)]
    with nvd_progress_scope(lambda done, total, has_key: events.append((done, total, has_key))):
        records, warnings = provider.fetch_many(cves)

    assert len(records) == 7
    assert warnings == []
    assert events[0] == (0, 7, True)
    assert (5, 7, True) in events
    assert events[-1] == (7, 7, True)
