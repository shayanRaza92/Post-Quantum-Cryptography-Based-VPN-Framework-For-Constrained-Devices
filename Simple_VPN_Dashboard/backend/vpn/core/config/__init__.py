"""Configuration: protocol constants (fixed), settings (editable), the persisted active/pending
configuration, local secrets, and read-only access to the original gateways' config.py.

Import the store and secrets from their modules (vpn.core.config.store / .secrets); they are
not imported here so that the registry can use the protocol constants without a cycle."""
from . import protocol
from .paths import BACKEND_DIR, DASHBOARD_DIR, ORIGINAL_GATEWAY_DIRS, REPO_ROOT, data_dir
from .settings import DashboardConfig, GatewaySettings

__all__ = ["protocol", "BACKEND_DIR", "DASHBOARD_DIR", "ORIGINAL_GATEWAY_DIRS", "REPO_ROOT", "data_dir",
           "DashboardConfig", "GatewaySettings"]
