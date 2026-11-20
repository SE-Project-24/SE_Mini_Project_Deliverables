"""Shared test setup."""

import pytest


@pytest.fixture(autouse=True)
def _no_encryption_passphrase(monkeypatch):
    """Tests start with encryption at rest off; encryption tests turn it on themselves."""
    monkeypatch.delenv("PPS_ENCRYPTION_PASSPHRASE", raising=False)
