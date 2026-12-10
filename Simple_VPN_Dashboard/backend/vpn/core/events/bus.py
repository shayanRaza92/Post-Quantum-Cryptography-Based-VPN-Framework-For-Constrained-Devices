"""
The central event bus.

Publishers are the phase modules, which run in the gateway's per-session threads, plus the board
readers and benchmark runners. Subscribers are the WebSocket streams to the dashboard (asyncio)
and the storage writer (a plain callback).

  * publish()/emit() may be called from ANY thread and never blocks on a slow subscriber.
  * Plain callbacks run in the publishing thread. A failing callback is logged and skipped;
    it never breaks the VPN.
  * Async subscribers get their own bounded queue on their own event loop. If a dashboard tab
    cannot keep up, its oldest queued events are dropped (and counted), never the VPN's work.
  * The last `history` events are kept in memory for queries (Logs & Events page, timeline).
"""
from __future__ import annotations

import asyncio
import logging
import threading
from collections import deque
from typing import Callable, Iterable, List, Optional, Union

from .model import Event, Level, Phase

log = logging.getLogger(__name__)

Callback = Callable[[Event], None]


class AsyncSubscription:
    """An async iterator of events for one consumer (e.g. one WebSocket connection)."""

    def __init__(self, bus: "EventBus", loop: asyncio.AbstractEventLoop, maxsize: int):
        self._bus = bus
        self._loop = loop
        self._queue: asyncio.Queue = asyncio.Queue(maxsize=maxsize)
        self.dropped = 0
        self.closed = False

    def _put(self, event: Event) -> None:          # runs on the subscriber's loop
        if self.closed:
            return
        if self._queue.full():
            try:
                self._queue.get_nowait()
                self.dropped += 1
            except asyncio.QueueEmpty:
                pass
        self._queue.put_nowait(event)

    def _deliver(self, event: Event) -> None:      # runs on the publisher's thread
        try:
            self._loop.call_soon_threadsafe(self._put, event)
        except RuntimeError:                       # the loop is closed: this consumer is gone
            self.close()

    async def get(self) -> Event:
        return await self._queue.get()

    def __aiter__(self):
        return self

    async def __anext__(self) -> Event:
        if self.closed and self._queue.empty():
            raise StopAsyncIteration
        return await self._queue.get()

    def close(self) -> None:
        self.closed = True
        self._bus._remove_async(self)


class EventBus:
    def __init__(self, history: int = 5000, first_id: int = 1):
        """first_id: continue the id sequence of a persisted event log (ids stay unique across restarts)."""
        self._lock = threading.Lock()
        self._history: deque = deque(maxlen=history)
        self._next_id = max(1, int(first_id))
        self._callbacks: List[Callback] = []
        self._async: List[AsyncSubscription] = []

    # ------------------------------------------------------------------ publishing
    def publish(self, event: Event) -> Event:
        """Assigns the next event ID, stores the event and delivers it. Returns the stored event."""
        with self._lock:
            event = event.with_id(self._next_id)
            self._next_id += 1
            self._history.append(event)
            callbacks = list(self._callbacks)
            subscriptions = list(self._async)
        for cb in callbacks:
            try:
                cb(event)
            except Exception:                      # a broken subscriber must never break the VPN
                log.exception("event subscriber %r failed", cb)
        for sub in subscriptions:
            sub._deliver(event)
        return event

    def emit(self, phase: Phase, message: str, **fields) -> Event:
        """Shortcut: bus.emit(Phase.HANDSHAKE, "MSG 2 sent", bytes=3220, duration_ms=1.2, ...)."""
        return self.publish(Event(phase=phase, message=message, **fields))

    # ------------------------------------------------------------------ subscribing
    def subscribe(self, callback: Callback) -> Callable[[], None]:
        """Calls callback(event) for every new event, in the publishing thread. Returns unsubscribe()."""
        with self._lock:
            self._callbacks.append(callback)

        def unsubscribe():
            with self._lock:
                if callback in self._callbacks:
                    self._callbacks.remove(callback)
        return unsubscribe

    def subscribe_async(self, maxsize: int = 1000,
                        loop: Optional[asyncio.AbstractEventLoop] = None) -> AsyncSubscription:
        """For asyncio consumers. Call from inside the consumer's running event loop."""
        sub = AsyncSubscription(self, loop or asyncio.get_running_loop(), maxsize)
        with self._lock:
            self._async.append(sub)
        return sub

    def _remove_async(self, sub: AsyncSubscription) -> None:
        with self._lock:
            if sub in self._async:
                self._async.remove(sub)

    # ------------------------------------------------------------------ queries
    def recent(self, limit: int = 200, *,
               phase: Union[Phase, str, Iterable[Phase], None] = None,
               device: Optional[str] = None,
               session_id: Optional[str] = None,
               algorithm: Optional[str] = None,
               min_level: Optional[Level] = None,
               text: Optional[str] = None,
               after_id: Optional[int] = None) -> List[Event]:
        """The newest `limit` events matching every given filter, oldest first."""
        if isinstance(phase, str):                     # a single phase (Phase is a str enum)
            phase = [phase]
        phases = {Phase(p) for p in phase} if phase is not None else None
        min_rank = Level(min_level).rank if min_level is not None else None
        needle = text.lower() if text else None
        with self._lock:
            events = list(self._history)
        out = []
        for e in reversed(events):
            if after_id is not None and e.id <= after_id:
                break
            if phases is not None and e.phase not in phases:
                continue
            if device is not None and e.device != device:
                continue
            if session_id is not None and e.session_id != session_id:
                continue
            if algorithm is not None and e.algorithm != algorithm:
                continue
            if min_rank is not None and e.level.rank < min_rank:
                continue
            if needle is not None and needle not in e.message.lower() and needle not in (e.raw or "").lower():
                continue
            out.append(e)
            if len(out) >= limit:
                break
        out.reverse()
        return out

    @property
    def last_id(self) -> int:
        with self._lock:
            return self._next_id - 1
