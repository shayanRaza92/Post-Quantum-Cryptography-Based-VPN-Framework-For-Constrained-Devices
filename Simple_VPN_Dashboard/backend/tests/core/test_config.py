import json
import re
import stat
import subprocess
import sys

import pytest

from tests import originals
from vpn.core.config import GatewaySettings, protocol as P
from vpn.core.config.originals import load_gateway_seed, original_constants
from vpn.core.config.paths import BACKEND_DIR, REPO_ROOT
from vpn.core.config.secrets import SecretStore
from vpn.core.config.store import ConfigError, ConfigStore


# ============================================================================ protocol constants
@pytest.mark.parametrize("suite", ["classical", "mlkem512"])
def test_protocol_constants_equal_the_original_gateways(suite):
    o = original_constants(suite)
    assert P.PROTOCOL_VERSION == o["PROTOCOL_VERSION"]
    assert P.DEVICE_ID_LENGTH == o["DEVICE_ID_LENGTH"]
    assert P.CHALLENGE_NONCE_LENGTH == o["CHALLENGE_NONCE_LENGTH"]
    assert P.KEY_CONFIRM_LENGTH == o["KEY_CONFIRM_LENGTH"]
    assert P.AUTH_OK_TOKEN == o["AUTH_OK_TOKEN"] and P.AUTH_FAIL_TOKEN == o["AUTH_FAIL_TOKEN"]
    assert P.MSG4_SIZE == o["MSG4_AUTH_VERDICT_SIZE"]
    for name in ("SERVER_TRANSCRIPT_LABEL", "CLIENT_TRANSCRIPT_LABEL", "CLIENT_CONFIRM_LABEL",
                 "SERVER_CONFIRM_LABEL", "KEY_DERIVATION_INFO"):
        assert getattr(P, name) == o[name], name


def test_tunnel_constants_equal_the_original_secure_tunnel():
    o = originals.module_literals(originals.SECURE_TUNNEL)
    assert P.FRAME_HEADER_SIZE == o["HEADER_SIZE"] and P.GCM_TAG_SIZE == o["TAG_SIZE"]
    assert P.MAX_PLAINTEXT == o["MAX_PLAINTEXT"]
    assert (P.MSG_DATA, P.MSG_REKEY_REQ, P.MSG_REKEY_RESP) == (o["MSG_DATA"], o["MSG_REKEY_REQ"], o["MSG_REKEY_RESP"])
    assert P.REKEY_INFO == o["REKEY_INFO"] and P.SA_BIND_LABEL == o["SA_BIND_LABEL"]


@pytest.mark.parametrize("suite", ["classical", "mlkem512"])
def test_firmware_constants_equal_the_esp32_sketches(suite):
    assert originals.config_h_number(suite, "REKEY_AFTER_MESSAGES") == P.FIRMWARE_REKEY_AFTER_MESSAGES
    assert originals.config_h_number(suite, "REKEY_AFTER_MS") == P.FIRMWARE_REKEY_AFTER_S * 1000
    assert originals.config_h_number(suite, "REKEY_MIN_AGE_MS") == P.FIRMWARE_REKEY_MIN_AGE_S * 1000
    ino = (originals.SKETCHES[suite] / "esp32_client.ino").read_text(encoding="utf-8")
    assert re.search(r"#define AUTO_PING_INTERVAL_MS 0\b", ino)           # no automatic pings by default
    assert originals.config_h_number(suite, "PROTOCOL_VERSION") == P.PROTOCOL_VERSION


# ============================================================================ settings
@pytest.mark.parametrize("suite", ["classical", "mlkem512"])
def test_gateway_defaults_are_the_original_values(suite):
    o, s = original_constants(suite), GatewaySettings()
    assert s.port_for(suite) == o["PORT"] == originals.config_h_number(suite, "GATEWAY_PORT")
    assert s.host == "0.0.0.0"             # every adapter (the original config.py holds one laptop's IP)
    assert s.handshake_timeout_for(suite) == o["HANDSHAKE_TIMEOUT"]
    assert s.tunnel_idle_timeout == o["TUNNEL_IDLE_TIMEOUT"]
    assert s.max_concurrent_handshakes == o["MAX_CONCURRENT_HANDSHAKES"]
    assert s.rate_limit_window_sec == o["RATE_LIMIT_WINDOW_SEC"]
    assert s.rate_limit_max_per_ip == o["RATE_LIMIT_MAX_PER_IP"]
    assert s.max_handshakes_per_ip == o["MAX_HANDSHAKES_PER_IP"]
    assert s.allowlist_recheck_interval == o["ALLOWLIST_RECHECK_INTERVAL"]
    assert s.tunnel_poll_interval == o["TUNNEL_POLL_INTERVAL"]
    assert s.rekey_max_messages == o["REKEY_MAX_MESSAGES"]
    assert s.rekey_max_seconds == o["REKEY_MAX_SECONDS"]
    assert s.rekey_min_interval == o["REKEY_MIN_INTERVAL"]


@pytest.mark.parametrize("changes", [
    {"max_handshakes_per_ip": 9},                  # more than the global limit (8)
    {"rekey_max_messages": 1000},                  # boards rekey after 1,000 messages
    {"rekey_max_seconds": 300},                    # boards rekey after 300 s
    {"rekey_min_interval": 6},                     # boards wait 6 s between rekeys
    {"tunnel_idle_timeout": 2},                    # shorter than the ping interval allows
    {"ports": {"classical": 80}},
    {"handshake_timeout": {"mlkem512": 0.5}},
    {"unknown_setting": 1},
])
def test_invalid_gateway_settings_are_refused(changes):
    with pytest.raises(ValueError):
        GatewaySettings(**changes)


# ============================================================================ config store
def test_store_defaults_persist_and_reload(registry, data_dir):
    store = ConfigStore(registry)
    assert store.get().active_suite == "classical" and store.get().pending_suite is None
    store.update_gateway(ports={"classical": 9100, "mlkem512": 9200}, rekey_max_messages=3000)
    path = data_dir / "config.json"
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    again = ConfigStore(registry)
    assert again.get().gateway.port_for("classical") == 9100 and again.get().gateway.rekey_max_messages == 3000


def test_invalid_update_saves_nothing(registry, data_dir):
    store = ConfigStore(registry)
    store.update_gateway(ports={"classical": 9100, "mlkem512": 9200})
    with pytest.raises(ConfigError, match="max_handshakes_per_ip"):
        store.update_gateway(ports={"classical": 9300, "mlkem512": 9200}, max_handshakes_per_ip=50)
    assert ConfigStore(registry).get().gateway.port_for("classical") == 9100


def test_get_returns_a_copy(registry, data_dir):
    store = ConfigStore(registry)
    store.get().gateway.handshake_timeout["mlkem512"] = 99.0
    assert store.get().gateway.handshake_timeout["mlkem512"] == 15.0


def test_only_valid_pairs_can_be_selected(registry, data_dir):
    store = ConfigStore(registry)
    assert store.select_pair("ed25519", "ml-kem-512") == "mlkem512"
    assert store.get().pending_suite == "mlkem512" and store.get().active_suite == "classical"
    for auth, kex in [("ml-dsa-44", "ml-kem-512"), ("ml-dsa-44", "x25519"), ("rsa-3072", "x25519")]:
        with pytest.raises(ConfigError, match="not a supported pair"):
            store.select_pair(auth, kex)
    assert store.get().pending_suite == "mlkem512"          # a refused selection changes nothing


def test_selecting_the_active_pair_clears_pending(registry, data_dir):
    store = ConfigStore(registry)
    store.select_pair("ed25519", "ml-kem-512")
    assert store.select_pair("ed25519", "x25519") is None
    assert store.get().pending_suite is None


def test_apply_pending(registry, data_dir):
    store = ConfigStore(registry)
    with pytest.raises(ConfigError, match="no pending"):
        store.apply_pending()
    store.set_pending_suite("mlkem512")
    assert store.apply_pending() == ("classical", "mlkem512")
    cfg = ConfigStore(registry).get()
    assert (cfg.active_suite, cfg.pending_suite) == ("mlkem512", None)
    store.set_pending_suite("classical")
    store.clear_pending()
    assert store.get().pending_suite is None


@pytest.mark.parametrize("content", ['{"active_suite": "hybrid"}', "{not json", '{"active_suite": "mlkem512", "x": 1}'])
def test_bad_config_file_is_reported(registry, data_dir, content):
    data_dir.mkdir()
    (data_dir / "config.json").write_text(content)
    with pytest.raises(ConfigError):
        ConfigStore(registry)


def test_unknown_suite_cannot_be_pending(registry, data_dir):
    with pytest.raises(ConfigError):
        ConfigStore(registry).set_pending_suite("hybrid")


# ============================================================================ secrets
def test_wifi_credentials_are_stored_privately_and_never_shown(data_dir):
    secrets = SecretStore()
    assert secrets.masked() == {"wifi_configured": False, "wifi_ssid": None, "wifi_password": None}
    secrets.set_wifi("Lab Network 5G", "correct horse battery")
    path = data_dir / "secrets.json"
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    masked = secrets.masked()
    assert masked["wifi_configured"] and masked["wifi_password"] == "********"
    assert masked["wifi_ssid"].startswith("La") and "Network" not in masked["wifi_ssid"]
    assert "correct horse" not in json.dumps(masked) and "Lab Network" not in json.dumps(masked)
    wifi = SecretStore().get_wifi()
    assert (wifi.ssid, wifi.password) == ("Lab Network 5G", "correct horse battery")
    assert "correct horse" not in repr(wifi) and "Lab Network" not in str(wifi)
    secrets.clear_wifi()
    assert SecretStore().get_wifi() is None


@pytest.mark.parametrize("ssid,password", [
    ("", "longenough"), ("net", "short"), ("net", "x" * 64), ("a" * 33, "longenough"),
    ('bad"quote', "longenough"), ("net", "line\nbreak1"), ("net", "back\\slash"),
])
def test_invalid_wifi_credentials_are_refused(data_dir, ssid, password):
    with pytest.raises(ConfigError):
        SecretStore().set_wifi(ssid, password)


# ============================================================================ originals, data dir
def test_gateway_seed_is_read_from_the_original_config():
    seed = load_gateway_seed()
    assert isinstance(seed, bytes) and len(seed) == 32
    assert "SERVER_PRIVATE_SEED_HEX" not in original_constants("mlkem512")


def test_data_dir_is_git_ignored():
    rel = (BACKEND_DIR / "data" / "secrets.json").relative_to(REPO_ROOT)
    assert subprocess.run(["git", "-C", str(REPO_ROOT), "check-ignore", "-q", str(rel)]).returncode == 0


def test_board_ping_setting_and_idle_timeout():
    s = GatewaySettings()
    assert s.board_ping_interval == 0                                  # boards flashed by the dashboard: no pings
    assert s.idle_timeout() == P.FIRMWARE_REKEY_AFTER_S + 60           # wait for the 300 s rekey instead
    assert GatewaySettings(board_ping_interval=1.5).idle_timeout() == 30.0
    with pytest.raises(ValueError):
        GatewaySettings(board_ping_interval=0.5)
    with pytest.raises(ValueError):
        GatewaySettings(board_ping_interval=20, tunnel_idle_timeout=30)
