import pytest

from vpn.core.registry import build_registry


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    """A private DATA_DIR per test: tests never touch backend/data/."""
    d = tmp_path / "data"
    monkeypatch.setenv("VPN_DASHBOARD_DATA_DIR", str(d))
    return d


@pytest.fixture(scope="session")
def registry():
    return build_registry()
