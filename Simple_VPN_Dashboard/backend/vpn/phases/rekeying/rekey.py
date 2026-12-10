from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, Tuple

from vpn.core.config import GatewaySettings
from vpn.core.config.protocol import MSG_REKEY_RESP, REKEY_EPOCH_SIZE
from vpn.core.events import Level, Phase, Status
from vpn.core.fingerprint import fingerprint
from vpn.core.registry import KeyExchangeAlgorithm, KeyExchangeError

from ..context import SessionContext, Stopwatch
from ..data_tunnel import SecureTunnel, TunnelError
from ..security_association import report_installed


class RekeyPolicy:
    def __init__(self, settings: GatewaySettings):
        self.settings = settings

    def check_request(self, tunnel: SecureTunnel, payload: bytes, share_size: int) -> Tuple[int, bytes]:
        """REKEY_REQ = [4B epoch][key share] -> (epoch, share). Raises TunnelError if refused."""
        if len(payload) != REKEY_EPOCH_SIZE + share_size:
            raise TunnelError(f"malformed REKEY_REQ ({len(payload)} bytes)")
        epoch = struct.unpack(">I", payload[:REKEY_EPOCH_SIZE])[0]
        if epoch != tunnel.epoch + 1:
            raise TunnelError(f"REKEY_REQ for epoch {epoch}, expected {tunnel.epoch + 1}")
        if tunnel.key_age < self.settings.rekey_min_interval:
            raise TunnelError(f"rekey requested after only {tunnel.key_age:.1f} s "
                              f"(minimum {self.settings.rekey_min_interval:.0f} s)")
        return epoch, payload[REKEY_EPOCH_SIZE:]

    def check_data_allowed(self, tunnel: SecureTunnel) -> None:
        """Raises TunnelError once a device has used one key for too long (it should have rekeyed)."""
        if tunnel.rx_seq > self.settings.rekey_max_messages:
            raise TunnelError(f"rekey policy: {tunnel.rx_seq} messages with one key "
                              f"(limit {self.settings.rekey_max_messages})")
        if tunnel.key_age > self.settings.rekey_max_seconds:
            raise TunnelError(f"rekey policy: key older than {int(self.settings.rekey_max_seconds)} s")


@dataclass(frozen=True)
class RekeyOutcome:
    epoch: int
    old_spi: str
    new_spi: str
    duration_ms: float
    request_bytes: int
    response_bytes: int


class Rekeyer:
    def __init__(self, algorithm: KeyExchangeAlgorithm, policy: RekeyPolicy):
        self.algorithm = algorithm
        self.policy = policy

    def handle(self, ctx: SessionContext, tunnel: SecureTunnel, payload: bytes, request_frame_bytes: int,
               send: Callable[[bytes], None]) -> RekeyOutcome:
        name = self.algorithm.info.name
        with Stopwatch() as t:
            try:
                epoch, share = self.policy.check_request(tunnel, payload, self.algorithm.client_share_size)
                try:
                    server_share, shared_secret = self.algorithm.respond(share)
                except KeyExchangeError as e:
                    raise TunnelError(f"invalid {name} key in REKEY_REQ: {e}") from None
            except TunnelError as e:
                ctx.emit(Phase.REKEYING, f"Rekey refused: {e}", level=Level.WARNING, status=Status.FAIL,
                         algorithm=name, bytes=request_frame_bytes,
                         details={"current_epoch": tunnel.epoch, "key_age_s": round(tunnel.key_age, 2)})
                raise
            old_sa = tunnel.sa
            old_rx_frames = tunnel.rx_seq
            response = tunnel.seal(struct.pack(">I", epoch) + server_share, MSG_REKEY_RESP)   # OLD keys
            send(response)
            new_sa = tunnel.rekey(shared_secret, epoch)
        ctx.emit(Phase.REKEYING,
                 f"Rekey to epoch {epoch} (requested by the device): {name}, SPI {old_sa.spi_hex} -> {new_sa.spi_hex}",
                 status=Status.OK, algorithm=name, duration_ms=t.ms, bytes=request_frame_bytes + len(response),
                 details={"epoch": epoch, "old_spi": old_sa.spi_hex, "new_spi": new_sa.spi_hex,
                          "frames_with_old_key": old_rx_frames, "request_frame_bytes": request_frame_bytes,
                          "response_frame_bytes": len(response),
                          "shared_secret_fingerprint": fingerprint(shared_secret)})
        report_installed(ctx, new_sa, tunnel.handshake_hash, replaced=old_sa)
        return RekeyOutcome(epoch, old_sa.spi_hex, new_sa.spi_hex, t.ms, request_frame_bytes, len(response))
