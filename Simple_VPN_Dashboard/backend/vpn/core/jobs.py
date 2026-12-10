"""Background jobs (flashing, switching the pair, benchmarks): run in a thread, report progress,
can be cancelled. Their outcome is also reported as events."""
from __future__ import annotations

import secrets
import threading
import time
import traceback
from typing import Callable, Dict, List, Optional

from .events import EventBus, Level, Phase, Status


class Job:
    def __init__(self, kind: str, title: str):
        self.id = secrets.token_hex(6)
        self.kind = kind
        self.title = title
        self.state = "running"              # running / done / failed / cancelled
        self.progress: dict = {}
        self.result = None
        self.error: Optional[str] = None
        self.created = time.time()
        self.finished: Optional[float] = None
        self.cancel = threading.Event()

    def to_dict(self) -> dict:
        return {"id": self.id, "kind": self.kind, "title": self.title, "state": self.state,
                "progress": self.progress, "result": self.result, "error": self.error,
                "created": self.created, "finished": self.finished}


class JobManager:
    def __init__(self, bus: EventBus, keep: int = 100):
        self.bus = bus
        self.keep = keep
        self._jobs: Dict[str, Job] = {}
        self._lock = threading.Lock()
        self._exclusive: Dict[str, str] = {}        # resource -> job id (one flash per port, one switch)

    def start(self, kind: str, title: str, fn: Callable[[Job], object], resources: tuple = ()) -> Job:
        job = Job(kind, title)
        with self._lock:
            busy = [r for r in resources if r in self._exclusive]
            if busy:
                raise RuntimeError(f"busy: {', '.join(busy)} is used by another job")
            for r in resources:
                self._exclusive[r] = job.id
            self._jobs[job.id] = job
            if len(self._jobs) > self.keep:
                for old in sorted(self._jobs.values(), key=lambda j: j.created)[: len(self._jobs) - self.keep]:
                    if old.state != "running":
                        del self._jobs[old.id]

        def run():
            try:
                job.result = fn(job)
                job.state = "cancelled" if job.cancel.is_set() else "done"
            except Exception as e:                  # reported, never raised into the server
                job.state = "cancelled" if job.cancel.is_set() else "failed"
                job.error = f"{type(e).__name__}: {e}"[:500]
                self.bus.emit(Phase.GATEWAY if kind == "switch" else (Phase.BENCHMARK if kind == "benchmark" else Phase.DEVICES),
                              f"{title}: {job.state} ({job.error})", level=Level.ERROR, status=Status.FAIL,
                              details={"job": job.id}, raw="".join(traceback.format_exc(limit=3))[-2000:])
            finally:
                job.finished = time.time()
                with self._lock:
                    for r in resources:
                        self._exclusive.pop(r, None)
        threading.Thread(target=run, daemon=True, name=f"job-{kind}-{job.id}").start()
        return job

    def get(self, job_id: str) -> Optional[Job]:
        return self._jobs.get(job_id)

    def list(self) -> List[dict]:
        with self._lock:
            return [j.to_dict() for j in sorted(self._jobs.values(), key=lambda j: -j.created)]

    def wait(self, job_id: str, timeout: float = 60.0) -> Job:
        end = time.monotonic() + timeout
        job = self._jobs[job_id]
        while job.state == "running" and time.monotonic() < end:
            time.sleep(0.05)
        return job
