"""
Phase 5: teardown (refactored from the exit paths of VpnSession.handle_tunnel / run in
laptop_server/tunnel_session.py and VpnSession.terminate / SessionRegistry in session_registry.py).

Every way a session can end has a CloseReason, and every close is reported once with the
session's totals. TunnelWatchdog holds the checks the original tunnel loop runs before each read:
revocation (every allowlist_recheck_interval), maximum key age, idle timeout.
"""
from .teardown import CloseReason, TunnelWatchdog, close_socket, interrupt_socket, report_closed

__all__ = ["CloseReason", "TunnelWatchdog", "close_socket", "interrupt_socket", "report_closed"]
