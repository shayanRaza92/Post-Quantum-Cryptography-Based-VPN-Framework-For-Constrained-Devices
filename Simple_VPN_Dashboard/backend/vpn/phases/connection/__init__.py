"""
Phase 0: TCP connection (sequence diagram: "TCP 3-Way Handshake ... on Port 9000 (TCP_NODELAY)").

Refactored from VpnGateway / HandshakeSlot in laptop_server/server.py and
VpnSession.receive_exact in laptop_server/tunnel_session.py. Same rules:
  * per-IP sliding-window rate limit (RATE_LIMIT_MAX_PER_IP new connections per RATE_LIMIT_WINDOW_SEC)
  * at most MAX_CONCURRENT_HANDSHAKES handshakes in progress, at most MAX_HANDSHAKES_PER_IP per IP
  * handshake reads bounded by an overall deadline
"""
from .guard import ConnectionGuard, HandshakeSlot, configure_socket, recv_exact

__all__ = ["ConnectionGuard", "HandshakeSlot", "configure_socket", "recv_exact"]
