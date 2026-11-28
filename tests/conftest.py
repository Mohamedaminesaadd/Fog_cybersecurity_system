from __future__ import annotations

from collections.abc import Callable

import pytest

from fog_agent.config import Settings, load_settings

#: Minimal valid configuration for FOG-01 (synthetic, mirrors configs/fog-01.env).
BASE_ENV: dict[str, str] = {
    "NODE_ID": "FOG-01",
    "NODE_NAME": "fog-01",
    "NODE_IP": "10.8.0.1",
    "PEER_NODES": "FOG-02@10.8.0.3:8800,FOG-03@10.8.0.4:8800",
}


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """Remove every FogShield variable so the developer's shell cannot leak into tests."""
    for name in Settings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


@pytest.fixture
def settings_from_env(clean_env: pytest.MonkeyPatch) -> Callable[..., Settings]:
    """Build Settings from ``BASE_ENV`` plus overrides; an override of ``None`` unsets a variable."""

    def build(**overrides: str | None) -> Settings:
        for name, value in {**BASE_ENV, **overrides}.items():
            if value is None:
                clean_env.delenv(name, raising=False)
            else:
                clean_env.setenv(name, value)
        return load_settings()

    return build
